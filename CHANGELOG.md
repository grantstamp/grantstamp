# Changelog

## Unreleased

- Registry: answer `HEAD` wherever `GET` is served, so uptime monitors and link checkers no longer get 405.

## 0.1.2 (2026-11-26)

- Registry server: reconnects to Postgres after hosted databases (such as Neon) pause and close idle connections, and recovers after a failed statement instead of failing every later request. A new Postgres test kills the server's connection mid-run.
- Release workflow: a re-run after a partial upload skips files already on PyPI.
- Announce workflow: fixed a YAML error that failed it on every push.
- Archiving: Zenodo and citation metadata (`.zenodo.json`, `CITATION.cff`). Each GitHub release now gets a DOI.

## 0.1.0 (2026-11-26)

First public prototype.

- Two packages from one repository: `grantstamp` (client, CLI, MCP server, agent hook, website; Apache-2.0) and `grantstamp-server` (registry; AGPL-3.0-only). The client never depends on the server.

- Layered fingerprints: SHA-256, content-defined chunks, strings, symbols, code winnowing, image dHash, embedded markers, and signed `grantstamp.json` manifests.
- Registry server (FastAPI) on SQLite or Postgres. It supports owner keys and domain verification, stamps with per-use policies, checks graded in confidence bands, licensee tokens, signed receipts, a hash-chained transparency log, alerts and webhooks (JSON, Slack, Discord), disputes, rate limits with proof-of-work relief, and k-anonymity exact lookup.
- RFC 9421 HTTP Message Signatures (Ed25519) for owners and agents, with Web Bot Auth key-directory discovery.
- `grantstamp` command-line tool, MCP server, and Claude Code PreToolUse hook.
- Website with an in-browser file check that matches the Python features bit for bit.
- Benchmark: recompiled, stripped, patched, ported and decompiled variants all match high or exact. There were no medium-or-higher cross-matches between different source packages in a 400-binary sample.
