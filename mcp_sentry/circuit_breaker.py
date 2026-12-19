"""
Deterministic Infinite-Loop & Session Budget Circuit Breaker for MCP Agents.
Prevents runaway token/API credit burn with O(1) sliding window tracking.
"""

import hashlib
import json
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass
class BudgetState:
    allowed: bool
    reason: str = ""
    session_calls: int = 0
    calls_last_minute: int = 0
    identical_calls_in_window: int = 0


class CircuitBreaker:
    def __init__(
        self,
        max_identical_calls: int = 3,
        window_seconds: float = 60.0,
        max_session_calls: int = 200,
        max_calls_per_minute: int = 60,
        max_keys: int = 4096,
    ):
        self.max_identical_calls = max_identical_calls
        self.window_seconds = window_seconds
        self.max_session_calls = max_session_calls
        self.max_calls_per_minute = max_calls_per_minute
        self.max_keys = max(16, int(max_keys))

        self._call_history: "OrderedDict[str, deque]" = OrderedDict()
        self._session_minute_window: Dict[str, deque] = {}
        self._session_totals: Dict[str, int] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _fingerprint(session_id: str, tool_name: str, arguments: Any) -> str:
        arg_str = json.dumps(arguments, sort_keys=True, ensure_ascii=False) if arguments else ""
        return hashlib.sha256(f"{session_id}::{tool_name}::{arg_str}".encode("utf-8")).hexdigest()

    def check_and_record(
        self, tool_name: str, arguments: Any, session_id: str = "default"
    ) -> BudgetState:
        now = time.time()
        fp = self._fingerprint(session_id, tool_name, arguments)

        with self._lock:
            # 1. Session total budget check
            total = self._session_totals.get(session_id, 0)
            if total >= self.max_session_calls:
                return BudgetState(
                    allowed=False,
                    reason=f"Session call budget exhausted ({total}/{self.max_session_calls} calls)",
                    session_calls=total,
                )

            # 2. Per-minute sliding rate limit
            min_dq = self._session_minute_window.setdefault(session_id, deque())
            while min_dq and now - min_dq[0] > 60.0:
                min_dq.popleft()
            if len(min_dq) >= self.max_calls_per_minute:
                return BudgetState(
                    allowed=False,
                    reason=f"Rate limit exceeded ({len(min_dq)}/{self.max_calls_per_minute} calls/min)",
                    session_calls=total,
                    calls_last_minute=len(min_dq),
                )

            # 3. Identical-call infinite loop check (bounded LRU + TTL)
            dq = self._call_history.get(fp)
            if dq is None:
                dq = deque()
                self._call_history[fp] = dq
            else:
                self._call_history.move_to_end(fp)
            while dq and now - dq[0] > self.window_seconds:
                dq.popleft()
            if len(dq) >= self.max_identical_calls:
                return BudgetState(
                    allowed=False,
                    reason=f"Infinite loop detected: '{tool_name}' called {len(dq)} identical times within {self.window_seconds}s",
                    session_calls=total,
                    calls_last_minute=len(min_dq),
                    identical_calls_in_window=len(dq),
                )

            # Record allowed call
            dq.append(now)
            while len(self._call_history) > self.max_keys:
                self._call_history.popitem(last=False)
            min_dq.append(now)
            self._session_totals[session_id] = total + 1

            return BudgetState(
                allowed=True,
                session_calls=total + 1,
                calls_last_minute=len(min_dq),
                identical_calls_in_window=len(dq),
            )


@dataclass
class _ToolBreakerEntry:
    state: str = "CLOSED"
    failures: int = 0
    opened_at: float = 0.0
    last_error: str = ""
    total_calls: int = 0
    total_timeouts: int = 0


class ToolCircuitBreaker:
    """
    Per-tool CLOSED / OPEN / HALF_OPEN circuit breaker.
    Isolates slow or failing upstream tools so one bad tool never latches healthy tools.
    """

    def __init__(self, failure_threshold: int = 2, cooldown_seconds: float = 30.0):
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = float(cooldown_seconds)
        self._lock = threading.Lock()
        self._tools: Dict[str, _ToolBreakerEntry] = {}

    def allow(self, tool_name: str, now: Optional[float] = None) -> Tuple[bool, str, float]:
        ts = time.time() if now is None else now
        with self._lock:
            entry = self._tools.setdefault(tool_name, _ToolBreakerEntry())
            entry.total_calls += 1
            if entry.state == "OPEN":
                elapsed = ts - entry.opened_at
                if elapsed >= self.cooldown_seconds:
                    entry.state = "HALF_OPEN"
                    return True, "HALF_OPEN", 0.0
                return False, "OPEN", max(0.0, self.cooldown_seconds - elapsed)
            return True, entry.state, 0.0

    def record_success(self, tool_name: str) -> None:
        with self._lock:
            entry = self._tools.setdefault(tool_name, _ToolBreakerEntry())
            entry.state = "CLOSED"
            entry.failures = 0
            entry.last_error = ""

    def record_failure(
        self,
        tool_name: str,
        reason: str,
        is_timeout: bool = False,
        now: Optional[float] = None,
    ) -> str:
        ts = time.time() if now is None else now
        with self._lock:
            entry = self._tools.setdefault(tool_name, _ToolBreakerEntry())
            entry.failures += 1
            entry.last_error = reason
            if is_timeout:
                entry.total_timeouts += 1
            if entry.state == "HALF_OPEN" or entry.failures >= self.failure_threshold:
                entry.state = "OPEN"
                entry.opened_at = ts
            return entry.state

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {
                name: {
                    "state": e.state,
                    "failures": e.failures,
                    "total_calls": e.total_calls,
                    "total_timeouts": e.total_timeouts,
                    "last_error": e.last_error,
                }
                for name, e in self._tools.items()
            }
