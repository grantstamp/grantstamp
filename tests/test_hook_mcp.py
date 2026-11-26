import asyncio
import os

from conftest import make_client
from grantstamp import hook
from grantstamp.fingerprint import REF_CAP, Options, fingerprint


def test_hook_targets(tmp_path):
    exe = tmp_path / "game.exe"
    exe.write_bytes(b"MZ" + os.urandom(4000))
    txt = tmp_path / "notes.md"
    txt.write_text("hello " * 200)
    ev = {"tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {"command": "objdump -d game.exe notes.md"}}
    assert hook.targets(ev) == [(exe, "decompile")]
    ev = {"tool_name": "Read", "cwd": str(tmp_path), "tool_input": {"file_path": str(txt)}}
    assert hook.targets(ev) == []
    ev = {"tool_name": "Edit", "cwd": str(tmp_path), "tool_input": {"file_path": "game.exe"}}
    assert hook.targets(ev) == [(exe, "modify")]


def test_hook_denies_and_formats_output(tmp_path, monkeypatch):
    exe = tmp_path / "game.exe"
    exe.write_bytes(b"MZ" + os.urandom(4000))
    monkeypatch.setattr(hook, "check_target", lambda p, use: {
        "decision": "deny", "band": "high", "guidance": "The owner does not permit 'decompile'.", "stamp": "stamp_x"})
    out = hook.decide({"tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {"command": "r2 -A game.exe"}})
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse" and hso["permissionDecision"] == "deny"
    assert "does not permit" in hso["permissionDecisionReason"]
    monkeypatch.setattr(hook, "check_target", lambda p, use: {"decision": "allow", "band": "none", "guidance": ""})
    exe.write_bytes(b"MZ" + os.urandom(4000))  # new hash, no cache hit
    assert hook.decide({"tool_name": "Read", "cwd": str(tmp_path), "tool_input": {"file_path": "game.exe"}}) is None


def test_hook_end_to_end_against_registry(registry, owner, builds, monkeypatch):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    owner["client"].register(b, title="Starfall Courier", policy={"preset": "standard"})
    import grantstamp.client as client_mod

    real = client_mod.Client
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, timeout=8, **kw: real("http://testserver", key, http=registry["http"]))
    ev = {"tool_name": "Bash", "cwd": str(builds["stripped"].parent),
          "tool_input": {"command": f"objdump -d {builds['stripped'].name}"}}
    out = hook.decide(ev)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_mcp_tools(registry, owner, builds, monkeypatch):
    from grantstamp import mcp_server

    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    owner["client"].register(b, title="Starfall Courier", policy={"preset": "standard"})
    monkeypatch.setattr(mcp_server, "_client", lambda: make_client(registry))
    res = mcp_server.check_ownership(str(builds["clang_O3"] if "clang_O3" in builds else builds["debug_O0"]),
                                     intended_use="port")
    assert res["decision"] == "deny" and res["owner"]["name"] == "Starfall Studio"
    assert mcp_server.check_ownership("/nonexistent/file")["error"]
    s = mcp_server.fingerprint_summary(str(builds["release"]))
    assert s["files"] == 1 and s["features"]["strings"] > 10
    tools = asyncio.run(mcp_server.server.list_tools())
    names = {t.name for t in tools}
    assert {"check_ownership", "fingerprint_summary", "get_stamp", "verify_license_token"} <= names
