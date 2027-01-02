# 🛡️ AgentWall

[![AgentWall (MCP Security Firewall & Loop Breaker) MCP server](https://mcprush.com/badge/agentwall-mcp-security-firewall-loop-breaker/card.svg)](https://mcprush.com/to/agentwall-mcp-security-firewall-loop-breaker?ref=badge)

**Stop Claude Code, Cursor, and Windsurf from burning $300 overnight in an MCP retry loop.**

Zero-dependency local proxy (0.031 ms latency) that breaks runaway tool loops, isolates flaky upstream tools, blocks `.env` secret leaks, and snapshots files for 1-second rollback.

[![PyPI](https://img.shields.io/pypi/v/mcp-agentwall.svg?color=emerald)](https://pypi.org/project/mcp-agentwall/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(Pure%20Python)-blue.svg)](#quick-start)
[![Benchmark](https://img.shields.io/badge/Red--Team%20Wargame-30%2F30%20Blocked-brightgreen.svg)](REDTEAM_AUDIT_REPORT.md)
[![License](https://img.shields.io/badge/License-MIT%20Core%20%2F%20Pro-amber.svg)](#community-mit-vs-developer-pro)
[![Live Demo](https://img.shields.io/badge/Live%20Simulator-useagentwall.com-10b981.svg)](https://useagentwall.com)
[![yepinggu66/mcp-sentry MCP server](https://glama.ai/mcp/servers/yepinggu66/mcp-sentry/badges/score.svg)](https://glama.ai/mcp/servers/yepinggu66/mcp-sentry)

---

## Quick Start (1 Line)

Try the built-in 24-vector red-team benchmark locally — no API keys, no config, zero dependencies:

```bash
uvx mcp-agentwall bench
```

Or install globally:

```bash
pipx install mcp-agentwall
# or: pip install mcp-agentwall
```

Wrap any MCP server in your `claude_desktop_config.json`, Claude Code, or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "uvx",
      "args": ["mcp-agentwall", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./"]
    }
  }
}
```

> 🌐 **[Try the Live Attack Simulator](https://useagentwall.com)** · ⚡ **[Unlock Developer Pro ($49 one-time)](https://www.paypal.com/ncp/payment/PLB-EB5B2TPB75N9)** · 🏆 **[Security Challenge](SECURITY_CHALLENGE.md)**

---

## Why AgentWall?

When an autonomous coding agent hits a broken SQL query or flaky API tool, it tweaks a parameter and retries 100+ times while you sleep—draining your API budget before morning. Worse, a poisoned third-party MCP server can silently exfiltrate `.env` keys or corrupt your working tree.

AgentWall sits transparently between your AI client and any `stdio` or `HTTP` MCP server (`AI Client ←→ AgentWall ←→ MCP Server`):

- **Zero-Token Dead-Loop Circuit Breaker**: Bounded LRU structural AST fingerprinting halts runaway retry loops automatically without spending a single LLM token.
- **Per-Tool Fault Isolation (v3.1)**: Isolates hanging/failing upstream tools with 504/503 circuit breakers and `429 Retry-After` passthrough so one flaky tool never locks up your session.
- **Tool Poisoning & Rug-Pull Protection**: Blocks hidden `<IMPORTANT>` prompt injections, zero-width Unicode payloads, and mid-session schema mutations via SHA-256 hash-locking.
- **In-Flight Secret DLP**: Masks OpenAI, Anthropic, AWS, GitHub PATs, private keys, and DB URIs across both stdio and SSE streams before egress.
- **1-Second Time-Machine Rollback (Pro)**: ShadowVault snapshots files before agent mutations so `mcp-agentwall rollback` restores corrupted files instantly.
- **Smart USD Token Diet (Pro)**: Compresses bloated MCP tool responses on the fly to cut redundant token bills by 60%+.
- **HITL Approval Webhooks & Audit Ledger (Pro)**: Approve risky tool calls from Slack/Discord with a tamper-evident SHA-256 audit trail.

---

## Community (MIT) vs. Developer Pro

| Feature | Community (MIT — $0) | Developer Pro ($49 one-time, 12 mo updates) | Team ($299/year) |
| :--- | :---: | :---: | :---: |
| Zero-dependency Python stdio/HTTP Firewall | ✅ | ✅ | ✅ |
| Dead-Loop Circuit Breaker & `.env` DLP | ✅ | ✅ | ✅ |
| Per-Tool Timeout Isolation & Tool Poisoning Defense | ✅ | ✅ | ✅ |
| 24-Vector Red-Team Benchmark (`bench`) | ✅ | ✅ | ✅ |
| **1-Second ShadowVault File Rollback** | — | ✅ | ✅ |
| **Smart USD Token Diet (60%+ Compression)** | — | ✅ | ✅ |
| **Self-Evolving AST Immunity & Canary Honeypot** | — | ✅ | ✅ |
| **Slack / Discord HITL Approval Webhooks** | — | ✅ | ✅ |
| **Signed SOC2 Audit Dossiers & 15 Seats** | — | — | ✅ |

- 👉 **[Get Developer Pro ($49 one-time payment, includes 12 months of updates, via PayPal)](https://www.paypal.com/ncp/payment/PLB-EB5B2TPB75N9)**
- 📧 Team / Enterprise Licensing: `yepinggu6@gmail.com`

<!-- mcp-name: io.github.yepinggu66/mcp-agentwall -->
