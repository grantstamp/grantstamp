# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Owner policies: what an owner allows, per intended use, and how decisions are made.

A policy never claims what the law permits. It records what the owner says,
so a cooperating agent can follow it, ask, or point the user to a licence.
"""

from __future__ import annotations

import re

from typing import Any

from .util import shown

USES = ("analyze", "decompile", "modify", "port", "extract", "redistribute", "train")
USE_HELP = {
    "analyze": "read, inspect or explain the content",
    "decompile": "disassemble, decompile or reverse engineer it",
    "modify": "patch, edit or create modified versions",
    "port": "recompile, translate or run it on another platform",
    "extract": "pull out assets, data or code for reuse",
    "redistribute": "copy, share, upload or publish it",
    "train": "use it to train or fine-tune AI models",
}
ACTIONS = ("allow", "ask", "deny")
PURPOSES = (
    "interoperability",
    "security-research",
    "preservation",
    "accessibility",
    "education",
    "personal-backup",
)
# What each declared purpose can unlock. Nobody checks a declaration, so a purpose lifts a deny or an ask only
# for reading and decompiling, plus modifying for accessibility work. No purpose unlocks extracting, porting,
# redistributing or training: those need the owner's licence.
PURPOSE_USES: dict[str, tuple[str, ...]] = {
    "interoperability": ("analyze", "decompile"),
    "security-research": ("analyze", "decompile"),
    "preservation": ("analyze", "decompile"),
    "accessibility": ("analyze", "decompile", "modify"),
    "education": ("analyze", "decompile"),
    "personal-backup": ("analyze",),
}

PRESETS: dict[str, dict[str, Any]] = {
    "all-rights-reserved": {
        "default": "deny",
        "uses": {"analyze": "ask"},
        "accept_purposes": [],
    },
    "standard": {
        "default": "ask",
        "uses": {
            "analyze": "allow",
            "decompile": "deny",
            "modify": "deny",
            "port": "deny",
            "extract": "deny",
            "redistribute": "deny",
            "train": "deny",
        },
        "accept_purposes": ["interoperability", "security-research"],
    },
    "modding-friendly": {
        "default": "ask",
        "uses": {
            "analyze": "allow",
            "modify": "allow",
            "extract": "ask",
            "decompile": "ask",
            "port": "deny",
            "redistribute": "deny",
            "train": "deny",
        },
        "accept_purposes": ["interoperability", "security-research", "preservation", "accessibility"],
    },
    "open": {
        "default": "allow",
        "uses": {"train": "ask"},
        "accept_purposes": list(PURPOSES),
    },
}


class PolicyError(ValueError):
    pass


def normalize_policy(policy: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and fill defaults. Returns a new dict safe to store and sign."""
    if policy and not isinstance(policy, dict):   # dict() would take a list of texts apart, letter by letter (0.7.8)
        raise TypeError("a policy is an object")
    p = dict(policy or PRESETS["standard"])
    if "preset" in p:
        base = PRESETS.get(p["preset"]) if isinstance(p["preset"], str) else None
        if base is None:
            raise PolicyError(f"unknown preset {shown(p['preset'])}")
        merged = {**base, **{k: v for k, v in p.items() if k != "preset"}}
        merged["uses"] = {**base.get("uses", {}), **p.get("uses", {})}
        p = merged
    default = p.get("default", "ask")
    if default not in ACTIONS:
        raise PolicyError("default must be allow, ask or deny")
    uses_in = p.get("uses") or {}
    if not isinstance(uses_in, dict):
        raise PolicyError("uses must be an object")
    uses: dict[str, str] = {}
    for u, a in uses_in.items():
        if u not in USES:
            raise PolicyError(f"unknown use {shown(u)}; expected one of {', '.join(USES)}")
        if a not in ACTIONS:
            raise PolicyError(f"action for {u!r} must be allow, ask or deny")
        uses[u] = a
    purposes = p.get("accept_purposes") or []
    if not isinstance(purposes, list) or any(x not in PURPOSES for x in purposes):
        raise PolicyError(f"accept_purposes must be a subset of {', '.join(PURPOSES)}")
    out: dict[str, Any] = {
        "default": default,
        "uses": {u: uses.get(u, default) for u in USES},
        "accept_purposes": sorted(set(purposes)),
    }
    limits = {"message": 500, "contact": 300, "license_url": 500, "request_url": 500, "aipref": 2000, "rsl": 2000}
    for field, most in limits.items():
        v = p.get(field)
        if v is None:
            continue
        if not isinstance(v, str) or len(v) > most:
            raise PolicyError(f"{field} must be a string of at most {most} characters")
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise PolicyError(f"{field} must be a single line of text")
        v = v.strip()
        if field == "contact" and not (re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v) or v.startswith("https://")):
            raise PolicyError("contact must be an email address or an https link")
        if field.endswith("_url") and not v.startswith("https://"):
            raise PolicyError(f"{field} must be an https link")
        out[field] = v
    return out


def evaluate(
    policy: dict[str, Any],
    use: str,
    *,
    purpose: str | None = None,
    licensed_uses: set[str] | None = None,
) -> dict[str, Any]:
    """Decide what the owner's policy says for ``use``.

    Returns {action, via, use, message?, contact?, license_url?, request_url?}
    ``via`` is "license", "purpose" or "policy". A declared purpose that the owner accepts unlocks only the
    uses listed for it in ``PURPOSE_USES``.
    """
    if use not in USES:
        raise PolicyError(f"unknown use {shown(use)}")
    p = normalize_policy(policy)
    action = p["uses"].get(use, p["default"])
    via = "policy"
    if licensed_uses and (use in licensed_uses or "*" in licensed_uses):
        action, via = "allow", "license"
    elif action != "allow" and purpose and purpose in p["accept_purposes"] and use in PURPOSE_USES[purpose]:
        action, via = "allow", "purpose"
    out: dict[str, Any] = {"action": action, "via": via, "use": use}
    if purpose:
        out["purpose"] = purpose
        if action != "allow" and purpose in p["accept_purposes"]:
            out["purpose_covers_use"] = False  # accepted by the owner, but not for this use
    for field in ("message", "contact", "license_url", "request_url"):
        if field in p:
            out[field] = p[field]
    return out
