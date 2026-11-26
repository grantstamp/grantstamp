# Changelog

## 0.1.0 (2026-11-26)

First public prototype.

- Two packages from one repository: `grantstamp` (client, CLI, MCP server, agent hook, website; Apache-2.0) and `grantstamp-server` (registry; AGPL-3.0-only). The client never depends on the server.

- Layered fingerprints: SHA-256, content-defined chunks, strings, symbols, code winnowing, image dHash, embedded markers, and signed `grantstamp.json` manifests.
- Registry server (FastAPI) on SQLite or Postgres. It supports owner keys and domain verification, stamps with per-use policies, checks graded in confidence bands, licensee tokens, signed receipts, a hash-chained transparency log, alerts and webhooks (JSON, Slack, Discord), disputes, rate limits with proof-of-work relief, and k-anonymity exact lookup.
- RFC 9421 HTTP Message Signatures (Ed25519) for owners and agents, with Web Bot Auth key-directory discovery.
- `grantstamp` command-line tool, MCP server, and Claude Code PreToolUse hook.
- Website with an in-browser file check that matches the Python features bit for bit.
- Benchmark: recompiled, stripped, patched, ported and decompiled variants all match high or exact. There were no medium-or-higher cross-matches between different source packages in a 400-binary sample.
