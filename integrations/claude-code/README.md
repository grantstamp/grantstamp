# Grantstamp hook for Claude Code

`grantstamp-hook` is a PreToolUse hook. Before Claude Code reads, edits, writes or runs a shell command on a binary or game file, the hook fingerprints the file locally, checks the registry, and applies the owner's policy:

| Owner's decision for the inferred use | Hook output | Effect in Claude Code |
| --- | --- | --- |
| deny (high or exact match) | `permissionDecision: "deny"` with the registry's guidance, which links the stamp page and its contact | the tool call is blocked; Claude sees why |
| ask (or a medium-confidence deny) | `permissionDecision: "ask"` | Claude Code asks you to approve |
| allow, licensed, or no claim | nothing | the call proceeds |

The hook infers the use from the tool:
- Read means **analyze**.
- Edit and Write mean **modify**.
- Bash with objdump, r2, ghidra, nm, strings and similar tools means **decompile**.
- Bash with recompilers or wine means **port**.

## Install

```bash
pip install grantstamp
```

Then merge `settings.json` (in this folder) into `.claude/settings.json` (project) or `~/.claude/settings.json` (user):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Read|Edit|MultiEdit|Write|Bash",
        "hooks": [ { "type": "command", "command": "grantstamp-hook", "timeout": 30 } ] }
    ]
  }
}
```

Type `/hooks` in Claude Code to confirm that it is loaded.

## Options

- `GRANTSTAMP_REGISTRY`: the registry URL.
- `GRANTSTAMP_HOOK_FAIL_CLOSED=1`: block when the registry cannot be reached. By default the hook fails open.
- Licence tokens: save the owner's token as `~/.grantstamp/licenses/<name>.jws` and the hook sends it automatically.
- Answers are cached for an hour in `~/.grantstamp/hook-cache.json`, per file hash, use, registry and set of saved licence tokens. A failed check is never cached, so the next tool call tries again.
- The hook sees the files a tool call names, follows chained commands, `cd`, redirections, wildcards and folders, and reads the scripts a command runs for file paths written in them. Binaries and files with a Grantstamp notice are checked in full; other text files first get a private exact-copy lookup (five hex digits of the hash), and only registered copies are checked in full. `GRANTSTAMP_HOOK_TEXT=0` skips text files; `full` checks them all.
- It cannot see a file whose name a script builds while it runs, so keep the MCP server's instructions on as well.

## Try it

```bash
echo '{"tool_name":"Bash","cwd":"'"$PWD"'","tool_input":{"command":"objdump -d game.exe"}}' | grantstamp-hook
```
