# Security policy

Report vulnerabilities privately through GitHub's "Report a vulnerability" button on this repository, or by email to the address on the project website. Please do not open public issues for security problems.

We aim to acknowledge reports within 3 days and to fix critical issues within 14 days. We credit reporters who want credit.

In scope: the registry server, the client libraries, the MCP server, the Claude Code hook, the website's in-browser checker, and the protocol design. Examples include signature bypasses, ways to read server-side fingerprints, oracle or probing techniques that defeat the mitigations in [docs/threat-model.md](docs/threat-model.md), SSRF, and false-claim attacks.

Out of scope: denial of service by volume against the public prototype, and findings that require a compromised owner key.
