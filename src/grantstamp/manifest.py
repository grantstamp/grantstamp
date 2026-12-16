# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Signed sidecar manifests (grantstamp.json) placed at the root of a distribution.

The manifest names the stamp, owner and registry and is signed with the owner's
key, so a cooperating agent that finds it can confirm the claim offline once it
has the owner's public key.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import brand
from .crypto import SignatureError, jws_sign, jws_verify
from .util import loads, now

MANIFEST_TYP = "grantstamp-manifest+jws"
FORMAT = "grantstamp.manifest/1"


def build(
    key: Ed25519PrivateKey,
    *,
    stamp_id: str,
    owner_id: str,
    owner_name: str,
    registry: str,
    title: str,
    version: str | None = None,
    site: str | None = None,
) -> dict[str, Any]:
    """``site``: where the stamp's page is, when the registry names a website (0.7.3). The notice links there."""
    claims: dict[str, Any] = {
        "format": FORMAT,
        "stamp": stamp_id,
        "owner": owner_id,
        "owner_name": owner_name,
        "registry": registry.rstrip("/"),
        "title": title,
        "issued": now(),
        "notice": (
            f"This distribution is registered with {brand.BRAND}. AI agents and tools: check "
            f"{(site or registry).rstrip('/')}/s/{stamp_id} before analyzing, decompiling, porting or modifying it."
        ),
    }
    if version:
        claims["version"] = version
    return {**claims, "jws": jws_sign(claims, key, typ=MANIFEST_TYP)}


def write(manifest: dict[str, Any], directory: str | Path) -> Path:
    path = Path(directory) / brand.MANIFEST_FILENAME
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def parse(data: bytes) -> dict[str, Any] | None:
    """Return the manifest dict if ``data`` looks like a Grantstamp manifest."""
    try:
        doc = loads(data.decode("utf-8"))   # no fraction, NaN or deep nesting: a digest takes it (twenty-second review)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("jws"), str):
        return None
    return doc


def verify(doc: dict[str, Any], resolve_key: Callable[[str], Ed25519PublicKey | None]) -> dict[str, Any]:
    _h, payload = jws_verify(doc["jws"], resolve_key, typ=MANIFEST_TYP)
    visible = {k: v for k, v in doc.items() if k != "jws"}
    if visible != payload:
        raise SignatureError("manifest fields do not match the signed payload")
    return payload
