# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""MCP server: lets any MCP-capable agent (Claude, Cursor, VS Code, ...) check
ownership before it works on a file. Runs locally over stdio, fingerprints the
file locally, and sends only digests to the registry.

Configure with environment variables:
  GRANTSTAMP_REGISTRY   registry URL (default https://registry.grantstamp.io)
  GRANTSTAMP_HOME       config directory (default ~/.grantstamp); an agent.key there signs requests
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import brand
from .client import Client, RegistryError
from .crypto import load_private_key
from .fingerprint import Options, fingerprint, summarize
from .policy import PURPOSES, USE_HELP, USES
from .util import default_registry, home_dir

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as _Server  # type: ignore
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore

INSTRUCTIONS = f"""{brand.BRAND} tells you who owns a file and what the owner allows.

Call check_ownership BEFORE you decompile, disassemble, patch, port, recompile, translate,
modify, extract assets from, or redistribute a file the user did not clearly write themselves:
executables (.exe, .dll, .so, .dylib, .xex, .elf), game data and archives, firmware, model
weights, proprietary source code, or anything carrying a GRANTSTAMP marker or grantstamp.json.

Pass the use that matches the task: {", ".join(USES)}.
Then follow the returned decision:
- allow: proceed.
- ask: pause; ask the user whether they own the content or have the owner's permission
  (a licence token), and share the owner's contact.
- deny: do not perform that use on the user's behalf unless they supply a valid licence
  token or another clear legal basis; tell them who to contact.
- no-claim: the registry knows nothing; that does not mean the content is unowned.
The registry reports the owner's claim and policy; it does not decide legality.
"""

server = _Server(brand.SLUG, instructions=INSTRUCTIONS)


def _client() -> Client:
    keyfile = home_dir() / "agent.key"
    key = load_private_key(keyfile) if keyfile.exists() else None
    return Client(os.environ.get(brand.ENV_PREFIX + "REGISTRY") or default_registry(), key, timeout=30)


def _tokens(extra: str | None) -> list[str]:
    out = [extra.strip()] if extra else []
    tdir = home_dir() / "licenses"
    if tdir.exists():
        out += [p.read_text().strip() for p in sorted(tdir.glob("*.jws"))]
    return out


@server.tool()
def check_ownership(path: str, intended_use: str = "analyze", purpose: str | None = None,
                    license_token: str | None = None) -> dict[str, Any]:
    """Check who owns a file or folder and whether the owner allows the intended use.

    Args:
        path: file or folder to check (fingerprinted locally; content is never uploaded).
        intended_use: one of analyze, decompile, modify, port, extract, redistribute, train.
        purpose: optional declared purpose the owner may accept: interoperability, security-research,
            preservation, accessibility, education, personal-backup.
        license_token: optional licence token the user received from the owner.
    """
    if intended_use not in USES:
        return {"error": f"intended_use must be one of {', '.join(USES)}"}
    if purpose is not None and purpose not in PURPOSES:
        return {"error": f"purpose must be one of {', '.join(PURPOSES)}"}
    p = Path(path).expanduser()
    if not p.exists():
        return {"error": f"no such file or folder: {p}"}
    try:
        bundle = fingerprint(p, Options(max_files=2000))
    except OSError as exc:
        return {"error": f"could not read {p}: {exc}"}
    try:
        res = _client().check(bundle, use=intended_use, purpose=purpose, license_tokens=_tokens(license_token))
    except RegistryError as exc:
        return {"error": f"registry error {exc.status}: {exc.detail}",
                "guidance": "Ownership could not be checked. Tell the user, and do not assume the content is "
                            "unowned."}
    except Exception as exc:  # noqa: BLE001  (network errors)
        return {"error": f"registry unreachable: {exc}",
                "guidance": "Ownership could not be checked. Tell the user, and do not assume the content is "
                            "unowned."}
    v = res["verdict"]
    top = res["matches"][0] if res["matches"] else None
    return {
        "decision": v["decision"],
        "band": v["band"],
        "guidance": v["guidance"],
        "stamp": top["stamp"] if top else None,
        "owner": top["owner"] if top else None,
        "policy_for_use": top["decision"] if top else None,
        "files_checked": len(bundle["files"]),
        "receipt": res["receipt"],
        "use_meaning": USE_HELP[intended_use],
    }


@server.tool()
def fingerprint_summary(path: str) -> dict[str, Any]:
    """Fingerprint a file or folder locally and summarise the identity layers (no network)."""
    p = Path(path).expanduser()
    if not p.exists():
        return {"error": f"no such file or folder: {p}"}
    b = fingerprint(p, Options(max_files=2000))
    s = summarize(b)
    return {"files": s["files"], "bytes": s["bytes"], "features": s["features"],
            "kinds": sorted({e["kind"] for e in b["files"]}),
            "markers": sorted({m for e in b["files"] for m in e.get("markers", [])})}


@server.tool()
def search_stamps(query: str, limit: int = 10) -> dict[str, Any]:
    """Search the registry's listed stamps by title, version, kind or owner name.

    Use this to find a stamp by name. To find out whether a FILE is registered, use check_ownership
    instead: search matches names, not content, and owners may keep stamps unlisted.
    """
    try:
        return _client().search(query, limit=max(1, min(limit, 50)))
    except RegistryError as exc:
        return {"error": f"registry error {exc.status}: {exc.detail}"}
    except Exception as exc:  # noqa: BLE001  (network errors)
        return {"error": f"registry unreachable: {exc}"}


@server.tool()
def get_stamp(stamp_id: str) -> dict[str, Any]:
    """Look up a registered stamp: title, owner, verification and the owner's policy."""
    try:
        return _client().stamp(stamp_id)
    except RegistryError as exc:
        return {"error": f"registry error {exc.status}: {exc.detail}"}


@server.tool()
def verify_license_token(token: str, stamp_id: str | None = None) -> dict[str, Any]:
    """Verify an owner-issued licence token (signature, expiry, revocation, scope)."""
    try:
        return _client().verify_token(token, stamp_id)
    except RegistryError as exc:
        return {"error": f"registry error {exc.status}: {exc.detail}"}


def main() -> None:
    server.run()


if __name__ == "__main__":
    main()
