# Integrations for AI agents and tools

Every integration fingerprints files **locally** and sends only digests to the registry. Set `GRANTSTAMP_REGISTRY` to the registry URL; the default is `https://registry.grantstamp.org`.

## Claude Code

**MCP server (the agent can call `check_ownership` itself):**

```bash
pip install grantstamp          # or use uvx, see below
claude mcp add grantstamp -e GRANTSTAMP_REGISTRY=https://registry.grantstamp.org -- grantstamp-mcp
```

To share it with a team, copy [claude-code/mcp.json](claude-code/mcp.json) to `.mcp.json` in the project root instead.

**Hook (enforced, runs before every Read, Edit, Write or Bash call on a binary or game file):** merge [claude-code/settings.json](claude-code/settings.json) into `.claude/settings.json` (project) or `~/.claude/settings.json` (user). A deny from the owner blocks the tool call and tells Claude why. An ask makes Claude Code ask you. Allows and files with no claim are silent. See [claude-code/README.md](claude-code/README.md).

## Claude Desktop

Add [claude-desktop/claude_desktop_config.json](claude-desktop/claude_desktop_config.json) to your Claude Desktop config:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

Restart Claude Desktop. `uvx` needs [uv](https://docs.astral.sh/uv/). Without it, run `pip install grantstamp` and use `"command": "grantstamp-mcp"` with no args (give the full path if the app cannot find it).

## Cursor

Copy [cursor/mcp.json](cursor/mcp.json) to `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project).

## VS Code (agent mode)

Copy [vscode/mcp.json](vscode/mcp.json) to `.vscode/mcp.json` in the workspace.

## Any agent, over HTTP

```bash
grantstamp fingerprint path/to/file --out bundle.json        # digests only
jq -n --slurpfile b bundle.json '{bundle: $b[0], use: "port"}' > check.json
curl -s https://registry.grantstamp.org/v1/check -H 'content-type: application/json' -d @check.json
```

From Python:

```python
from grantstamp.client import Client
from grantstamp.fingerprint import fingerprint

res = Client().check(fingerprint("game.exe"), use="decompile")
print(res["verdict"]["decision"], res["verdict"]["guidance"])
```

## AI providers (higher limits, full evidence)

1. Create an agent key and register it: `grantstamp keygen --role agent && grantstamp agent register --name "Your Product" --url https://your.domain`.
2. Sign requests with RFC 9421 HTTP Message Signatures. The Python client does this automatically when `~/.grantstamp/agent.key` exists. The format is compatible with IETF Web Bot Auth. If you publish your keys at `https://your.domain/.well-known/http-message-signatures-directory` and send `Signature-Agent: "https://your.domain"`, the registry discovers them without manual registration.
3. Ask the registry operator to mark your agent as *trusted* to receive scores and per-layer evidence.
4. Add the behaviour guidance in [agent-instructions.md](agent-instructions.md) to your system prompt or tool policy.
