# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Peer registries: the other registries this one accepts identity attestations and imported stamps from.

The operator lists them in GRANTSTAMP_PEERS, as a JSON list of objects:

    url       the peer's public address, as it names itself in what it signs
    policy    the peer's log policy, as served at /v1/log/policy (lines may be separated by ';')
    jwks      the peer's registry keys, as in its descriptor at /.well-known/grantstamp

Everything about a peer comes from this list. Nothing is taken from a file that is being imported:
a forged file could otherwise bring its own keys.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from grantstamp import note
from grantstamp.crypto import jwk_to_public_key, thumbprint


@dataclass(frozen=True)
class Peer:
    url: str
    policy: note.Policy
    keys: dict[str, Ed25519PublicKey]

    @property
    def origin(self) -> str:
        return self.policy.logs[0].name

    def key(self, kid: str) -> Ed25519PublicKey | None:
        return self.keys.get(kid)


def parse_peers(text: str) -> dict[str, Peer]:
    """GRANTSTAMP_PEERS as a dict keyed by each peer's address. Raises ValueError on anything malformed."""
    if not text.strip():
        return {}
    try:
        items = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"GRANTSTAMP_PEERS is not JSON: {exc}") from exc
    if not isinstance(items, list):
        raise ValueError("GRANTSTAMP_PEERS must be a JSON list")
    peers: dict[str, Peer] = {}
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not all(isinstance(item.get(k), (str, dict)) for k in ("url", "policy", "jwks")):
            raise ValueError(f"peer {i + 1} needs url, policy and jwks")
        url = str(item["url"]).rstrip("/")
        if not url.startswith(("https://", "http://")):
            raise ValueError(f"peer {i + 1}: url must be an http(s) address")
        policy = note.Policy.parse(str(item["policy"]).replace(";", "\n"))
        if len(policy.logs) != 1:
            raise ValueError(f"peer {url}: the policy must name exactly one log key")
        keys: dict[str, Ed25519PublicKey] = {}
        for jwk in (item["jwks"] or {}).get("keys", []) if isinstance(item["jwks"], dict) else []:
            pub = {k: v for k, v in jwk.items() if k in ("kty", "crv", "x")}
            keys[thumbprint(pub)] = jwk_to_public_key(pub)
        if not keys:
            raise ValueError(f"peer {url}: jwks names no key")
        if url in peers:
            raise ValueError(f"peer {url} is listed twice")
        peer = Peer(url, policy, keys)
        if any(p.origin == peer.origin for p in peers.values()):   # moves are kept by log: one entry per log
            raise ValueError(f"peer {url}: another peer serves the same log, {peer.origin}")
        peers[url] = peer
    return peers


def describe(peers: dict[str, Peer]) -> list[dict[str, Any]]:
    """What the descriptor says about the peers: who they are, not their keys."""
    return [{"url": p.url, "log": p.origin} for p in peers.values()]
