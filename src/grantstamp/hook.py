# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Claude Code PreToolUse hook: check ownership before a protected file is
read, edited or handed to a shell command.

Install (see integrations/claude-code/README.md):
  "hooks": {"PreToolUse": [{"matcher": "Read|Edit|MultiEdit|Write|Bash",
            "hooks": [{"type": "command", "command": "grantstamp-hook"}]}]}

Behaviour:
  owner policy deny  -> permissionDecision "deny" with the owner's contact
  owner policy ask   -> permissionDecision "ask" (Claude Code asks the user)
  allow / no claim   -> no output (the tool call proceeds)
  registry offline   -> proceeds, unless GRANTSTAMP_HOOK_FAIL_CLOSED=1
Results are cached per file hash and use for an hour in ~/.grantstamp/hook-cache.json.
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


def _is_binary(p: Path) -> bool:
    try:
        with open(p, "rb") as fh:
            return b"\x00" in fh.read(4096)
    except OSError:
        return False


def _watch(p: Path) -> bool:
    try:
        if not p.is_file() or p.stat().st_size < MIN_SIZE:
            return False
    except OSError:
        return False
    if p.name == brand.MANIFEST_FILENAME:
        return False
    return p.suffix.lower() in WATCH_EXT or _is_binary(p)


def targets(event: dict[str, Any]) -> list[tuple[Path, str]]:
    """Return (path, use) pairs this tool call would touch."""
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or os.getcwd())
    out: list[tuple[Path, str]] = []

    def add(raw: str, use: str) -> None:
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = cwd / p
        if _watch(p):
            out.append((p, use))

    if tool == "Read" and inp.get("file_path"):
        add(inp["file_path"], "analyze")
    elif tool in ("Edit", "MultiEdit", "Write", "NotebookEdit") and (inp.get("file_path") or inp.get("notebook_path")):
        add(inp.get("file_path") or inp.get("notebook_path"), "modify")
    elif tool == "Bash" and inp.get("command"):
        try:
            words = shlex.split(inp["command"])
        except ValueError:
            words = inp["command"].split()
        progs = {Path(w).name.lower() for w in words}
        use = ("decompile" if progs & DECOMPILE_TOOLS else "port" if progs & PORT_TOOLS
               else "modify" if progs & MODIFY_TOOLS else "analyze")
        for w in words:
            if w.startswith("-") or len(w) > 4096:
                continue
            add(w, use)
    return out[:8]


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
    c = Client(os.environ.get(brand.ENV_PREFIX + "REGISTRY") or default_registry(), key, timeout=8)
    res = c.check(fingerprint(p), use=use, license_tokens=tokens)
    v = res["verdict"]
    return {"decision": v["decision"], "band": v["band"], "guidance": v["guidance"], "stamp": v.get("stamp")}


def decide(event: dict[str, Any]) -> dict[str, Any] | None:
    found = targets(event)
    if not found:
        return None
    cache_path, cache = _cache()
    worst: dict[str, Any] | None = None
    rank = {"deny": 3, "ask": 2, "allow": 1, "none": 0, "no-claim": 0}
    for p, use in found:
        try:
            key = f"{_sha(p)}:{use}"
        except OSError:
            continue
        if key in cache:
            res = cache[key]["r"]
        else:
            try:
                res = check_target(p, use)
            except Exception as exc:  # noqa: BLE001
                if os.environ.get(brand.ENV_PREFIX + "HOOK_FAIL_CLOSED") == "1":
                    res = {"decision": "deny", "band": "unknown",
                           "guidance": f"{brand.BRAND} could not check ownership ({exc}); blocked by policy."}
                else:
                    continue
            cache[key] = {"t": time.time(), "r": res}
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
