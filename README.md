# 🛡️ AgentWall (MCP-Sentry v3.1)

**Zero-dependency, sub-millisecond security firewall, per-tool fault-isolation circuit breaker, and 1-second file rollback for MCP agents (Claude Code, Cursor, Windsurf).**

[![Version](https://img.shields.io/badge/version-3.1.0-emerald.svg)](https://github.com/yepinggu66/mcp-sentry/releases)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(Pure%20Python)-blue.svg)](#quick-start)
[![Benchmark](https://img.shields.io/badge/Red--Team%20Wargame-30%2F30%20Blocked-brightgreen.svg)](REDTEAM_AUDIT_REPORT.md)
[![License](https://img.shields.io/badge/License-MIT%20Core%20%2F%20Pro-amber.svg)](#community-mit-vs-developer-pro)
[![Live Demo](https://img.shields.io/badge/Live%20Simulator-useagentwall.com-10b981.svg)](https://useagentwall.com)
[![yepinggu66/mcp-sentry MCP server](https://glama.ai/mcp/servers/yepinggu66/mcp-sentry/badges/score.svg)](https://glama.ai/mcp/servers/yepinggu66/mcp-sentry)

> 🌐 **[Live Attack Simulator](https://useagentwall.com)** · ⚡ **[Unlock Developer Pro ($49 one-time payment, includes 12 months of updates)](https://www.paypal.com/ncp/payment/PLB-EB5B2TPB75N9)** · 🏆 **[Security Challenge](SECURITY_CHALLENGE.md)**

---

## Why AgentWall?

Giving coding agents local shell, database, and third-party MCP server access is powerful—until a poisoned tool description leaks your `.env`, an infinite retry loop burns $300 in API tokens overnight, or a hallucinated command wipes your repo.

AgentWall wraps any stdio or HTTP MCP server with **zero external dependencies** and **0.031 ms average latency**:

- **Tool Poisoning & Rug-Pull Protection**: Blocks hidden `<IMPORTANT>` prompt injections, zero-width Unicode payloads, and mid-session schema mutations via SHA-256 hash-locking.
- **Per-Tool Timeout & Fault-Isolation Circuit Breaker (v3.1)**: Configurable `per_tool_timeouts`, accurate `HTTP 504 (tool_timeout)` / `429 Retry-After` passthrough, and per-tool `CLOSED/OPEN/HALF_OPEN` circuit breakers (`HTTP 503` fail-fast) so one slow tool never latches healthy tools on the same upstream.
- **Zero-Token Dead-Loop Circuit Breaker (Bounded LRU)**: Canonical sorted-JSON SHA-256 fingerprinting with a thread-safe bounded LRU + TTL window (`max_loop_keys=4096`) stops runaway retry loops with zero false trips and bounded memory.
- **In-Flight Secret DLP**: Masks OpenAI, Anthropic, AWS, GitHub PATs, private keys, and DB URIs before egress.
- **1-Second Time-Machine Rollback (Pro)**: ShadowVault snapshots files before agent mutations so `mcp-sentry rollback` restores corrupted files instantly.
- **Smart USD Token Diet (Pro)**: Compresses bloated MCP tool responses on the fly to cut redundant token bills by 60%+.
- **HITL Approval Webhooks & Audit Ledger (Pro)**: Approve risky tool calls from Slack/Discord with a tamper-evident SHA-256 audit trail.

---

## Quick Start (30 Seconds)

```bash
git clone https://github.com/yepinggu66/mcp-sentry.git
cd mcp-sentry

# Run the built-in 24-vector red-team benchmark locally (a separate 30-scenario wargame is in scripts/redteam_wargame.py)
python -m mcp_sentry bench
```

Wrap any MCP server in your `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcp-sentry",
      "args": ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./"]
    }
  }
}
```

---

## Community (MIT) vs. Developer Pro

| Feature | Community (MIT — $0) | Developer Pro ($49 one-time payment, includes 12 months of updates) | Team ($299/year) |
| :--- | :---: | :---: | :---: |
| Zero-dependency Python stdio/HTTP Firewall | ✅ | ✅ | ✅ |
| Tool Poisoning & Rug-Pull Hash-Lock | ✅ | ✅ | ✅ |
| Dead-Loop Circuit Breaker & `.env` DLP | ✅ | ✅ | ✅ |
| 24-Vector Red-Team Benchmark (`bench`) | ✅ | ✅ | ✅ |
| **1-Second ShadowVault File Rollback** | — | ✅ | ✅ |
| **Smart USD Token Diet (60%+ Compression)** | — | ✅ | ✅ |
| **Self-Evolving AST Immunity & Canary Honeypot** | — | ✅ | ✅ |
| **Slack / Discord HITL Approval Webhooks** | — | ✅ | ✅ |
| **Signed SOC2 Audit Dossiers & 15 Seats** | — | — | ✅ |

- 👉 **[Get Developer Pro ($49 one-time payment, includes 12 months of updates, via PayPal)](https://www.paypal.com/ncp/payment/PLB-EB5B2TPB75N9)**
- 📧 Team / Enterprise Licensing: `yepinggu6@gmail.com`
