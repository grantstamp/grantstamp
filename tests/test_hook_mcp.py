import asyncio
import os

from conftest import confirm_origin, make_client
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
    sid = owner["client"].register(b, title="Starfall Courier", policy={"preset": "standard"})["stamp"]["id"]
    confirm_origin(registry, sid)
    import grantstamp.client as client_mod

    real = client_mod.Client
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, timeout=8, **kw: real("http://testserver", key, http=registry["http"]))
    for name, expected in (("release", "deny"), ("stripped", "ask")):   # another build is not the file confirmed
        ev = {"tool_name": "Bash", "cwd": str(builds[name].parent), "tool_input": {"command": f"objdump -d {builds[name].name}"}}
        out = hook.decide(ev)
        assert out["hookSpecificOutput"]["permissionDecision"] == expected, name


def test_mcp_tools(registry, owner, builds, monkeypatch):
    from grantstamp import mcp_server

    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    owner["client"].register(b, title="Starfall Courier", policy={"preset": "standard"})
    monkeypatch.setattr(mcp_server, "_client", lambda: make_client(registry))
    res = mcp_server.check_ownership(str(builds["clang_O3"] if "clang_O3" in builds else builds["debug_O0"]),
                                     intended_use="port")
    assert res["decision"] == "ask" and res["owner_written"]["owner_name"] == "Starfall Studio"
    assert res["policy_for_use"]["via"] == "origin" and res["policy_for_use"]["owner_action"] == "deny"
    assert res["policy_for_use"]["origin"] is None
    assert res["stamp"]["page"].endswith(res["stamp"]["id"]) and "Starfall" not in res["guidance"]
    assert res["accountability"]["level"] is None and res["matches"][0]["decision"] == "ask"
    assert mcp_server.check_ownership("/nonexistent/file")["error"]
    s = mcp_server.fingerprint_summary(str(builds["release"]))
    assert s["files"] == 1 and s["features"]["strings"] > 10
    tools = asyncio.run(mcp_server.server.list_tools())
    names = {t.name for t in tools}
    assert {"check_ownership", "fingerprint_summary", "get_stamp", "verify_license_token"} <= names


def test_hook_follows_shell_chains_folders_and_scripts(tmp_path):
    build = tmp_path / "build"
    (build / "sub").mkdir(parents=True)
    exe = build / "game.exe"
    exe.write_bytes(b"MZ" + os.urandom(4000))
    pak = build / "sub" / "data.pak"
    pak.write_bytes(os.urandom(4000))
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "patch.py").write_text("import pefile\nopen('../build/game.exe', 'rb')\n")

    def plan(cmd):
        ev = {"tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {"command": cmd}}
        return [(p, use) for p, use, _m in hook.plan(ev)]

    assert plan("cd build && xxd game.exe | head") == [(exe, "decompile")]
    assert plan("cat < build/game.exe > /tmp/copy") == [(exe, "analyze")]
    assert plan("r2 -A build/*.exe") == [(exe, "decompile")]
    assert plan("binwalk build") == [(exe, "decompile"), (pak, "decompile")]
    assert plan("timeout 30 python3 tools/patch.py") == [(exe, "decompile")]   # pefile: reads the binary's code
    assert plan("FOO=1 sudo strings --encoding=l build/game.exe") == [(exe, "decompile")]
    assert plan('echo "unterminated') == []


def test_hook_checks_text_files_by_exact_copy_first(registry, owner, tmp_path, monkeypatch):
    import grantstamp.client as client_mod

    story = tmp_path / "story.txt"
    story.write_text("On night one the courier crossed the river. " * 40)
    other = tmp_path / "other.txt"
    other.write_text("Gardening tips for July. " * 60)
    marked = tmp_path / "level.lua"
    marked.write_text("-- " + "x" * 600 + "\n-- GRANTSTAMP:1:stamp_0000000000000000\n")
    confirm_origin(registry, owner["client"].register(fingerprint(story), title="Story",
                                                      policy={"preset": "standard"})["stamp"]["id"])
    real = client_mod.Client
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, timeout=8, **kw: real("http://testserver", key, http=registry["http"]))
    full = []
    real_check = hook.check_target
    monkeypatch.setattr(hook, "check_target", lambda p, use: full.append(p) or real_check(p, use))

    def read(p):
        return hook.decide({"tool_name": "Read", "cwd": str(tmp_path), "tool_input": {"file_path": str(p)}})

    assert read(other) is None and full == []                                  # an unregistered text file: no check
    assert read(story) is None and full == [story]                             # analyze is allowed, but it was checked
    out = hook.decide({"tool_name": "Edit", "cwd": str(tmp_path), "tool_input": {"file_path": str(story)}})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert [m for _p, _u, m in hook.plan({"tool_name": "Read", "cwd": str(tmp_path),
                                          "tool_input": {"file_path": str(marked)}})] == ["full"]
    monkeypatch.setenv("GRANTSTAMP_HOOK_TEXT", "0")
    assert hook.plan({"tool_name": "Read", "cwd": str(tmp_path), "tool_input": {"file_path": str(other)}}) == []
