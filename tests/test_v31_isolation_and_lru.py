import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_sentry.circuit_breaker import CircuitBreaker, ToolCircuitBreaker
from mcp_sentry.ledger import AuditLedger
from mcp_sentry.policy import PolicyManager, SentryPolicy
from mcp_sentry.proxy_http import run_http_proxy


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _SlowAnd429Upstream(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(n).decode("utf-8"))
        req_id = body.get("id")
        tool = (body.get("params") or {}).get("name", "")

        if tool == "slow_mock_tool":
            time.sleep(2.5)
            raw = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if tool == "rate_limited_tool":
            raw = json.dumps({"error": "too_many_requests"}).encode("utf-8")
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "17")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        raw = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True, "tool": tool}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _post(port: int, payload: dict):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    raw = json.dumps(payload).encode("utf-8")
    conn.request("POST", "/mcp", body=raw, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, body, hdrs


class TestMCPSentryV31IsolationAndLRU(unittest.TestCase):
    def test_bounded_lru_and_distinct_order_ids(self):
        cb = CircuitBreaker(
            max_identical_calls=3,
            window_seconds=60.0,
            max_session_calls=25000,
            max_calls_per_minute=25000,
            max_keys=4096,
        )
        for oid in (1001, 1002, 1003, 1004):
            st = cb.check_and_record("get_order", {"order_id": oid}, session_id="s1")
            self.assertTrue(st.allowed)

        for i in range(6000):
            cb.check_and_record(f"tool_{i}", {"idx": i}, session_id="s2")
        self.assertEqual(len(cb._call_history), 4096)

    def test_per_tool_timeout_504_and_503_isolation_plus_429_passthrough(self):
        upstream = ThreadingHTTPServer(("127.0.0.1", 0), _SlowAnd429Upstream)
        upstream.daemon_threads = True
        up_port = upstream.server_address[1]
        threading.Thread(target=upstream.serve_forever, daemon=True).start()

        px_port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            pol = SentryPolicy(
                require_approval_tools=[],
                upstream_timeout_seconds=3.0,
                per_tool_timeouts={"slow_mock_tool": 0.35, "fast_ping": 3.0},
                tool_breaker_failure_threshold=1,
                tool_breaker_cooldown_seconds=30.0,
            )
            pm = PolicyManager(policy=pol)
            ledger = AuditLedger(log_dir=tmp)
            threading.Thread(
                target=run_http_proxy,
                kwargs={
                    "host": "127.0.0.1",
                    "port": px_port,
                    "upstream_url": f"http://127.0.0.1:{up_port}",
                    "policy_manager": pm,
                    "ledger": ledger,
                },
                daemon=True,
            ).start()
            time.sleep(0.3)

            try:
                # 1. Slow tool times out cleanly with HTTP 504 (tool_timeout)
                st1, b1, _ = _post(px_port, {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "slow_mock_tool", "arguments": {"q": 1}},
                })
                self.assertEqual(st1, 504)
                self.assertEqual(b1["error"]["message"], "tool_timeout")

                # 2. Second call to slow tool fails fast with HTTP 503 tool_circuit_open
                st2, b2, _ = _post(px_port, {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "slow_mock_tool", "arguments": {"q": 2}},
                })
                self.assertEqual(st2, 503)
                self.assertIn("tool_circuit_open", b2["error"]["message"])

                # 3. Healthy fast_ping on the SAME upstream still returns 200 OK
                st3, b3, _ = _post(px_port, {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "fast_ping", "arguments": {"ping": "ok"}},
                })
                self.assertEqual(st3, 200)
                self.assertTrue(b3["result"]["ok"])

                # 4. Upstream 429 Retry-After passthrough works without tripping breaker
                st4, _, h4 = _post(px_port, {
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "rate_limited_tool", "arguments": {}},
                })
                self.assertEqual(st4, 429)
                self.assertEqual(h4.get("retry-after"), "17")
            finally:
                upstream.shutdown()
                upstream.server_close()


if __name__ == "__main__":
    unittest.main()
