# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The list of registries a client checks against, signed by the project, after The Update Framework (TUF).

There are two kinds of signed document.

- A root names the keys that sign lists, and how many of them must sign: k of n. It also names its own keys
  and their threshold. A new root must be signed by enough keys of the old root and of the new one. So one key
  lost or stolen never hands over the list. Each release ships a root, and clients walk forward from it.
- A list names the registries, and what a client pins for each. It has a number, and names the hash of the
  list before it. A client never accepts a list with a lower number than one it has accepted, or one that does
  not follow from it.

A user's own additions and drops stay on the user's machine, on top of the signed list.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .crypto import jwk_to_public_key, sign_bytes, thumbprint, verify_bytes
from .util import b64url, b64url_decode, canonical_json, digest_json

ROOT_TYPE = "grantstamp-root"
LIST_TYPE = "grantstamp-registries"


class ListError(ValueError):
    pass


def sign(doc: dict[str, Any], keys: list) -> dict[str, Any]:
    """Sign a root or a list with each of the given private keys."""
    data = canonical_json(doc)
    return {"signed": doc, "signatures": [{"keyid": thumbprint(k), "sig": b64url(sign_bytes(k, data))} for k in keys]}


def digest(envelope: dict[str, Any]) -> str:
    """The hash a later list names: of the signed part, without the signatures."""
    return "sha256:" + digest_json(envelope["signed"])


def _signed_by(envelope: dict[str, Any], keys: list[dict[str, Any]], threshold: int, what: str) -> None:
    """At least threshold different keys among these signed it."""
    try:
        data = canonical_json(envelope["signed"])
        sigs = list(envelope.get("signatures") or [])
    except (KeyError, TypeError, ValueError) as e:
        raise ListError(f"{what}: not a signed document ({e})") from None
    by_id = {thumbprint(k): k for k in keys}
    good: set[str] = set()
    for s in sigs:
        kid = s.get("keyid") if isinstance(s, dict) else None
        if kid in by_id and kid not in good:
            try:
                if verify_bytes(jwk_to_public_key(by_id[kid]), b64url_decode(str(s.get("sig", ""))), data):
                    good.add(kid)
            except (ValueError, TypeError):
                pass
    if len(good) < threshold:
        raise ListError(f"{what}: signed by {len(good)} of the keys it needs, not {threshold}")


def _keys(value: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ListError(f"{what}: a list of keys is needed")
    out = []
    for k in value:
        if not (isinstance(k, dict) and k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and k.get("x")):
            raise ListError(f"{what}: only Ed25519 keys")
        try:
            jwk_to_public_key(k)
        except Exception:  # noqa: BLE001
            raise ListError(f"{what}: a key that does not load") from None
        out.append({"kty": "OKP", "crv": "Ed25519", "x": k["x"]})
    if len({thumbprint(k) for k in out}) != len(out):
        raise ListError(f"{what}: the same key twice")
    return out


def _threshold(value: Any, keys: list, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= len(keys):
        raise ListError(f"{what}: the threshold must be between 1 and the number of keys")
    return value


def _version(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ListError(f"{what}: the version must be a whole number from 1")
    return value


@dataclass(frozen=True)
class Root:
    version: int
    root_keys: list[dict[str, Any]]
    root_threshold: int
    list_keys: list[dict[str, Any]]
    list_threshold: int

    @classmethod
    def parse(cls, envelope: dict[str, Any]) -> "Root":
        d = envelope.get("signed") if isinstance(envelope, dict) else None
        if not isinstance(d, dict) or d.get("_type") != ROOT_TYPE:
            raise ListError("not a root")
        root_keys, list_keys = _keys(d.get("root_keys"), "root"), _keys(d.get("list_keys"), "root")
        return cls(_version(d.get("version"), "root"), root_keys, _threshold(d.get("root_threshold"), root_keys, "root"),
                   list_keys, _threshold(d.get("list_threshold"), list_keys, "root"))


def first_root(envelope: dict[str, Any]) -> Root:
    """The root a release ships. It must be signed by enough of its own keys."""
    root = Root.parse(envelope)
    _signed_by(envelope, root.root_keys, root.root_threshold, f"root {root.version}")
    return root


def walk_roots(trusted: Root, newer: list[dict[str, Any]]) -> Root:
    """Move from a trusted root through newer ones, one version at a time. Each must be signed by enough keys of
    the root before it, and by enough of its own."""
    current = trusted
    for envelope in newer:
        new = Root.parse(envelope)
        if new.version != current.version + 1:
            raise ListError(f"root {new.version} does not follow root {current.version}")
        _signed_by(envelope, current.root_keys, current.root_threshold, f"root {new.version}, by root {current.version}")
        _signed_by(envelope, new.root_keys, new.root_threshold, f"root {new.version}, by itself")
        current = new
    return current


@dataclass(frozen=True)
class Registry:
    url: str
    log: dict[str, Any]          # what the registry's descriptor says under "log": origin, vkey, witnesses, quorum
    keys: list[dict[str, Any]]   # the keys it signs with
    next_keys: list[dict[str, Any]]
    anchors: str                 # where its anchors are published
    retired: bool                # its token key is not here: the registry signs it with one of its keys, and logs it

    @classmethod
    def parse(cls, d: Any) -> "Registry":
        if not isinstance(d, dict):
            raise ListError("a registry entry must be an object")
        url = str(d.get("url") or "").rstrip("/")
        p = urlparse(url)
        if p.scheme != "https" or not p.netloc or p.query or p.fragment:
            raise ListError(f"{url or 'a registry'}: the address must be https")
        log = d.get("log")
        if not isinstance(log, dict) or not log.get("origin") or not log.get("vkey"):
            raise ListError(f"{url}: the log's origin and key are needed")
        anchors = str(d.get("anchors") or "").rstrip("/")
        if anchors and urlparse(anchors).scheme != "https":
            raise ListError(f"{url}: the anchors address must be https")
        nxt = d.get("next_keys") or []
        return cls(url, log, _keys(d.get("keys"), url), _keys(nxt, url) if nxt else [], anchors,
                   bool(d.get("retired", False)))


@dataclass(frozen=True)
class RegistryList:
    version: int
    previous: str | None
    issued: int
    registries: tuple[Registry, ...]
    digest: str
    envelope: dict[str, Any]

    @classmethod
    def parse(cls, envelope: dict[str, Any]) -> "RegistryList":
        d = envelope.get("signed") if isinstance(envelope, dict) else None
        if not isinstance(d, dict) or d.get("_type") != LIST_TYPE:
            raise ListError("not a list of registries")
        regs = d.get("registries")
        if not isinstance(regs, list):
            raise ListError("the list holds no registries")
        parsed = tuple(Registry.parse(r) for r in regs)
        if len({r.url for r in parsed}) != len(parsed):
            raise ListError("the same registry twice")
        prev = d.get("previous")
        if prev is not None and not (isinstance(prev, str) and prev.startswith("sha256:")):
            raise ListError("previous must be the hash of the list before")
        issued = d.get("issued")
        if not isinstance(issued, int) or isinstance(issued, bool):
            raise ListError("issued must be a time in seconds")
        return cls(_version(d.get("version"), "list"), prev, issued, parsed, digest(envelope), envelope)


def accept(envelope: dict[str, Any], root: Root, seen: RegistryList | None = None,
           between: list[dict[str, Any]] = (), newest_known: int = 0) -> RegistryList:
    """Check a new list against the current root and the last list accepted.

    It must be signed by enough list keys, not be older than the newest list this release knows, and follow from
    the list already accepted, through every list between the two. The lists between need no signatures: the
    new list's signature covers the hash of the one before it, and so on back."""
    new = RegistryList.parse(envelope)
    _signed_by(envelope, root.list_keys, root.list_threshold, f"list {new.version}")
    if new.version < newest_known:
        raise ListError(f"list {new.version} is older than list {newest_known}, which this release knows")
    if seen is None:
        return new
    if new.version < seen.version:
        raise ListError(f"list {new.version} is older than list {seen.version}, already accepted")
    if new.version == seen.version:
        if new.digest != seen.digest:
            raise ListError(f"two different lists numbered {new.version}")
        return seen
    chain = [RegistryList.parse(e) for e in between] + [new]
    before = seen
    for lst in chain:
        if lst.version != before.version + 1 or lst.previous != before.digest:
            raise ListError(f"list {lst.version} does not follow list {before.version}")
        before = lst
    return new


def effective(lst: RegistryList, local: dict[str, Any] | None = None) -> list[Registry]:
    """The registries a check goes to: the signed list without retired registries and the user's drops, with the
    user's own additions."""
    local = local or {}
    drops = {str(u).rstrip("/") for u in local.get("drop", [])}
    out = [r for r in lst.registries if not r.retired and r.url not in drops]
    have = {r.url for r in out}
    for d in local.get("add", []):
        r = Registry.parse(d)
        if r.url not in have and r.url not in drops:
            out.append(r)
            have.add(r.url)
    return out
