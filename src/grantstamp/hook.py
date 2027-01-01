# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Claude Code PreToolUse hook: check ownership before a protected file is
read, edited or handed to a shell command.

Install (see integrations/claude-code/README.md):
  "hooks": {"PreToolUse": [{"matcher": "Read|Edit|MultiEdit|Write|Bash",
            "hooks": [{"type": "command", "command": "grantstamp-hook"}]}]}

Which files: the file a Read, Grep or Edit names; for Bash, every path in each command of the line (after
cd, through redirections, wildcards and folders) and the paths written in a script the line runs. Binaries
and files with a Grantstamp notice are checked in full. Other text files first get a private exact-copy
lookup (five hex digits of the hash); GRANTSTAMP_HOOK_TEXT=0 skips them, =full checks them in full.

Behaviour:
  owner policy deny  -> permissionDecision "deny" with the registry's guidance, which links the stamp page
  owner policy ask   -> permissionDecision "ask" (Claude Code asks the user)
  allow / no claim   -> no output (the tool call proceeds)
  registry offline   -> proceeds, unless GRANTSTAMP_HOOK_FAIL_CLOSED=1
Answers are cached for an hour in ~/.grantstamp/hook-cache.json, per file hash, use, registry and set of saved
licence tokens. A failed check is never cached.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import sys
import time
from pathlib import Path
from typing import Any

from . import brand
from .util import home_dir

WATCH_EXT = {
    ".exe", ".dll", ".sys", ".so", ".dylib", ".bin", ".elf", ".xex", ".xbe", ".nro", ".nso", ".nsp", ".xci",
    ".pak", ".rpf", ".pck", ".wad", ".bsa", ".ba2", ".vpk", ".assets", ".bundle", ".unity3d", ".uasset",
    ".umap", ".utoc", ".ucas", ".apk", ".aab", ".ipa", ".jar", ".class", ".dex", ".wasm", ".rom", ".img",
    ".iso", ".fw", ".hex", ".safetensors", ".gguf", ".onnx", ".pt", ".ckpt",
}
DECOMPILE_TOOLS = {"objdump", "readelf", "r2", "radare2", "rizin", "ghidra", "analyzeheadless", "retdec",
                   "retdec-decompiler", "ida", "ida64", "idat", "binwalk", "dnspy", "ilspycmd", "jadx", "apktool",
                   "uncompyle6", "pycdc", "x64dbg", "gdb", "lldb", "nm", "strings", "hexdump", "xxd", "capstone"}
PORT_TOOLS = {"rexglue", "xenon-recomp", "n64recomp", "recomp", "wine", "box64", "fex"}
MODIFY_TOOLS = {"patch", "bspatch", "xdelta3", "upx", "objcopy", "dd", "sed"}
CACHE_TTL = 3600
MIN_SIZE = 512


INTERPRETERS = {"python", "python3", "py", "node", "deno", "bun", "ruby", "perl", "bash", "sh", "zsh", "pwsh",
                "powershell", "lua", "php"}
WRAPPERS = {"sudo", "env", "time", "nohup", "exec", "nice", "timeout", "xargs", "command", "doas"}
SCRIPT_DECOMPILE = ("capstone", "lief", "pefile", "r2pipe", "angr", "unicorn", "pyghidra", "elftools", "keystone")
SCRIPT_WRITES = ('"wb"', "'wb'", '"r+b"', "'r+b'", '"ab"', "'ab'", "write_bytes(", "fs.writeFile", "WriteAllBytes")
MARKER = b"GRANTSTAMP:1:"
MAX_TARGETS = 8
MAX_SCRIPT = 512 * 1024


def _is_binary(p: Path) -> bool:
    try:
        with open(p, "rb") as fh:
            return b"\x00" in fh.read(4096)
    except OSError:
        return False


def _marked(p: Path) -> bool:
    """Carries a Grantstamp notice, or sits in a folder shipped with a Grantstamp manifest."""
    try:
        with open(p, "rb") as fh:
            head = fh.read(256 * 1024)
    except OSError:
        return False
    if MARKER in head or MARKER.decode().encode("utf-16-le") in head:
        return True
    for parent in list(p.parents)[:4]:
        if (parent / brand.MANIFEST_FILENAME).is_file():
            return True
    return False


def _mode(p: Path) -> str | None:
    """How to check a file: "full" (fingerprint and check), "exact" (a private exact-copy lookup first), or None."""
    try:
        if not p.is_file() or p.stat().st_size < MIN_SIZE:
            return None
    except OSError:
        return None
    if p.name == brand.MANIFEST_FILENAME:
        return None
    if p.suffix.lower() in WATCH_EXT or _is_binary(p) or _marked(p):
        return "full"
    text = os.environ.get(brand.ENV_PREFIX + "HOOK_TEXT", "exact").lower()
    return None if text in ("0", "off", "no") else "full" if text == "full" else "exact"


def _watch(p: Path) -> bool:  # kept for callers of 0.3.1
    return _mode(p) == "full"


def _words(command: str) -> list[list[str]]:
    """The simple commands of a shell line: split at ;, &&, ||, | and new lines, with redirections kept."""
    segments: list[list[str]] = []
    for line in command.splitlines() or [command]:
        lex = shlex.shlex(line, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        lex.commenters = ""
        try:
            tokens = list(lex)
        except ValueError:
            tokens = line.split()
        cur: list[str] = []
        for tok in tokens:
            if tok and set(tok) <= set(";&|()"):
                if cur:
                    segments.append(cur)
                cur = []
            else:
                cur.append(tok)
        if cur:
            segments.append(cur)
    return segments


def _literals(code: str) -> list[str]:
    """Quoted strings in a script that look like paths."""
    import re

    out = []
    for m in re.finditer(r"""(?:r|b|f|rb|br)?(["'])((?:(?!\1)[^\\\n]|\\.){1,400})\1""", code):
        s = m.group(2)
        if ("/" in s or "\\" in s or "." in s) and not s.startswith(("http:", "https:")) and " " not in s.strip():
            out.append(s)
    return out[:500]


def targets(event: dict[str, Any]) -> list[tuple[Path, str]]:
    """Return (path, use) pairs this tool call would touch, for files checked in full."""
    return [(p, use) for p, use, mode in plan(event) if mode == "full"]


def plan(event: dict[str, Any]) -> list[tuple[Path, str, str]]:
    """Return (path, use, mode) for each file this tool call would touch (see ``_mode``)."""
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or os.getcwd())
    out: list[tuple[Path, str, str]] = []
    seen: set[Path] = set()

    def add(raw: str, use: str, base: Path, depth: int = 0) -> None:
        if len(out) >= MAX_TARGETS or not raw or len(raw) > 4096:
            return
        if any(ch in raw for ch in "*?["):
            import glob

            for g in sorted(glob.glob(str(base / os.path.expanduser(raw)) if not os.path.isabs(raw) else raw))[:50]:
                add(g, use, base, depth)
            return
        p = Path(os.path.expanduser(raw))
        if not p.is_absolute():
            p = base / p
        try:
            p = p.resolve()
        except OSError:
            return
        if p in seen:
            return
        seen.add(p)
        if p.is_dir() and depth == 0:  # a folder handed to a tool: look at what is in it
            n = 0
            for dirpath, dirnames, filenames in os.walk(p):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "node_modules")[:50]
                for f in sorted(filenames):
                    n += 1
                    if n > 400 or len(out) >= MAX_TARGETS:
                        return
                    add(os.path.join(dirpath, f), use, base, depth + 1)
            return
        mode = _mode(p)
        if mode:
            out.append((p, use, mode))

    if tool in ("Read", "NotebookRead") and (inp.get("file_path") or inp.get("notebook_path")):
        add(inp.get("file_path") or inp.get("notebook_path"), "analyze", cwd)
    elif tool == "Grep" and inp.get("path") and Path(cwd / inp["path"]).is_file():
        add(inp["path"], "analyze", cwd)
    elif tool in ("Edit", "MultiEdit", "Write", "NotebookEdit") and (inp.get("file_path") or inp.get("notebook_path")):
        add(inp.get("file_path") or inp.get("notebook_path"), "modify", cwd)
    elif tool == "Bash" and inp.get("command"):
        segments = _words(inp["command"])
        progs: set[str] = set()
        jobs: list[tuple[list[str], Path]] = []
        base = cwd
        for seg in segments:
            words = [w for w in seg]
            while words and ("=" in words[0] and not words[0].startswith("=") or Path(words[0]).name in WRAPPERS
                             or words[0].rstrip("smhd").isdigit()):
                words = words[1:]
            if not words:
                continue
            prog = Path(words[0]).name.lower().removesuffix(".exe")
            if prog == "cd" and len(words) > 1:  # later commands run in that folder
                nxt = Path(os.path.expanduser(words[1]))
                base = nxt if nxt.is_absolute() else base / nxt
                continue
            progs.add(prog)
            jobs.append((words, base))
            if prog.rstrip("0123456789.") in INTERPRETERS:  # a script may open files the command line never names
                code, script_dir = "", base
                rest = words[1:]
                for i, w in enumerate(rest):
                    if w in ("-c", "-e", "--eval", "-Command") and i + 1 < len(rest):
                        code = rest[i + 1]
                        break
                    if not w.startswith("-"):
                        sp = Path(os.path.expanduser(w))
                        sp = sp if sp.is_absolute() else base / sp
                        try:
                            if sp.is_file() and sp.stat().st_size <= MAX_SCRIPT:
                                code, script_dir = sp.read_text(errors="replace"), sp.parent
                        except OSError:
                            pass
                        break
                if code:
                    low = code.lower()
                    if any(x in low for x in SCRIPT_DECOMPILE) or any(x in low for x in DECOMPILE_TOOLS if len(x) > 3):
                        progs.add("objdump")
                    elif any(x in code for x in SCRIPT_WRITES):
                        progs.add("patch")
                    for lit in _literals(code):
                        jobs.append(([prog, lit], script_dir))
        use = ("decompile" if progs & DECOMPILE_TOOLS else "port" if progs & PORT_TOOLS
               else "modify" if progs & MODIFY_TOOLS else "analyze")
        for words, wbase in jobs:
            for w in words[1:]:
                if w in ("<", ">", ">>", "<<", "2>", "&>"):
                    continue
                if w.startswith("-"):
                    if w.startswith("--") and "=" in w:
                        add(w.split("=", 1)[1], use, wbase)
                    continue
                add(w, use, wbase)
    return out[:MAX_TARGETS]


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _cache() -> tuple[Path, dict[str, Any]]:
    path = home_dir() / "hook-cache.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    now = time.time()
    return path, {k: v for k, v in data.items() if now - v.get("t", 0) < CACHE_TTL}


def check_target(p: Path, use: str) -> dict[str, Any]:
    from .client import Client
    from .crypto import load_private_key
    from .fingerprint import fingerprint
    from .util import default_registry

    keyfile = home_dir() / "agent.key"
    key = load_private_key(keyfile) if keyfile.exists() else None
    tokens = []
    tdir = home_dir() / "licenses"
    if tdir.exists():
        tokens = [x.read_text().strip() for x in sorted(tdir.glob("*.jws"))]
    c = Client(os.environ.get(brand.ENV_PREFIX + "REGISTRY") or default_registry(), key, timeout=8, busy_tries=0)
    from .fingerprint import Options

    res = c.check_with_tokens(fingerprint(p, Options(recipes=c.recipes())), use=use, tokens=tokens)
    v = res["verdict"]
    return {"decision": v["decision"], "band": v["band"], "guidance": v["guidance"], "stamp": v.get("stamp")}


def exact_copy(sha: str, cache: dict[str, Any]) -> bool:
    """Whether any stamp claims this exact file. Sends only the first five hex digits of its hash, so the registry
    learns nothing about which file it is. The answer for a prefix is cached with the rest, for that registry."""
    from .client import Client, is_among
    from .util import default_registry

    registry = os.environ.get(brand.ENV_PREFIX + "REGISTRY") or default_registry()
    key = f"range:{registry}:{sha[:5]}"
    listed = cache.get(key)
    if listed is None:
        listed = Client(registry, None, timeout=4, busy_tries=0).claimed_like(sha[:5])
        if not listed["more"]:
            cache[key] = {"t": time.time(), **listed}
    return is_among(sha, listed)


def _cache_scope() -> str:
    """Decisions depend on the registry and on the licence tokens saved: a new token must take effect at once."""
    from .util import default_registry

    tdir = home_dir() / "licenses"
    tokens = sorted(x.read_text().strip() for x in tdir.glob("*.jws")) if tdir.exists() else []
    reg = os.environ.get(brand.ENV_PREFIX + "REGISTRY") or default_registry()
    return hashlib.sha256(("\n".join([reg, *tokens])).encode()).hexdigest()[:12]


def decide(event: dict[str, Any]) -> dict[str, Any] | None:
    from .client import NotAllListed

    found = plan(event)
    if not found:
        return None
    cache_path, cache = _cache()
    worst: dict[str, Any] | None = None
    rank = {"deny": 3, "ask": 2, "allow": 1, "none": 0, "no-claim": 0}
    scope = _cache_scope()
    for p, use, mode in found:
        try:
            sha = _sha(p)
        except OSError:
            continue
        key = f"{sha}:{use}:{scope}"
        if key in cache:
            res = cache[key]["r"]
        else:
            try:
                if mode == "exact" and not exact_copy(sha, cache):
                    res = {"decision": "no-claim", "band": "none", "guidance": ""}  # not a registered file
                else:
                    res = check_target(p, use)
            except Exception as exc:  # noqa: BLE001
                if os.environ.get(brand.ENV_PREFIX + "HOOK_FAIL_CLOSED") == "1":
                    res = {"decision": "deny", "band": "unknown",
                           "guidance": f"{brand.BRAND} could not check ownership ({exc}); blocked by policy."}
                elif isinstance(exc, NotAllListed):   # the registry is there, and its answer is no "no" (0.7.9)
                    res = {"decision": "ask", "band": "unknown",
                           "guidance": "The registry cannot say whether this file is registered, since it holds too "
                                       "many whose hashes start like its own. `grantstamp check` checks it in full."}
                else:
                    continue
            else:
                cache[key] = {"t": time.time(), "r": res}  # failures are never cached: the next call tries again
        res = {**res, "path": str(p), "use": use}
        if worst is None or rank.get(res["decision"], 0) > rank.get(worst["decision"], 0):
            worst = res
    try:
        cache_path.write_text(json.dumps(cache))
    except OSError:
        pass
    if not worst or worst["decision"] not in ("deny", "ask"):
        return None
    reason = f"{brand.BRAND}: {Path(worst['path']).name} ({worst['use']}): {worst['guidance']}"
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": worst["decision"],
                                   "permissionDecisionReason": reason}}


def main() -> None:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        sys.exit(0)
    out = decide(event)
    if out:
        print(json.dumps(out))
    sys.exit(0)


if __name__ == "__main__":
    main()
