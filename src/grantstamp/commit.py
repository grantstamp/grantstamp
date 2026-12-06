# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What an upload commits to, so that its place in line can be shown later (0.7 design, Section 3).

Each upload logs one root. Under it, each file and layer has a Merkle tree over leaves. A leaf holds one value:
the file's own SHA-256, the file's whole image hash, or one feature. It names its file and layer, and it has a
salt of its own, made from a secret seed that the registry keeps for the upload. The leaves of one file and layer
go in the order of their hashes, so a leaf's place says nothing about its value. Each file and layer then becomes
one leaf of the upload's tree. That leaf also holds how many leaves it has, and what the registry grades with:
the layer's sampling rate and how many features the owner sent, or for recipes, each recipe's. So a prover can
neither claim fewer leaves to stay under a cap nor change those numbers later.

Opening one leaf shows its value, its salt and the paths up to the upload's root, and nothing about any other
value, in that file or another. The verifier picks which leaves to open: the features its own files matched.
Parts go in the order of their file and layer, and an opening also shows the parts just before and after its
own. So it shows that its file and layer has no second part, which could hold more leaves than the cap.

Leaves and inner nodes are hashed as in RFC 6962, with different first bytes, so neither can pass for the other.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any, Iterable, Mapping

from . import tlog
from .util import canonical_json

FILE = "file"          # the layer whose one leaf is the file's own SHA-256
IMAGE = "image"        # the layer whose one leaf is the file's whole 64-bit image hash
SEED_BYTES = 32
SALT_BYTES = 16
MAX_LEAVES = 262_144   # leaves in one file and layer, and in each recipe of a file: what a registration keeps
META_KEYS = {"s", "k", "recipes"}
_LAYER = re.compile(r"[a-z][a-z0-9]{0,31}")
_VALUE = re.compile(r"[0-9a-f]{16}|[0-9a-f]{64}")

Part = tuple[Iterable[str], Mapping[str, Any]]   # a file and layer: its values, and what its part leaf also holds


class OpeningError(ValueError):
    pass


def new_seed() -> bytes:
    return secrets.token_bytes(SEED_BYTES)


def salt(seed: bytes, file: int, layer: str, value: str) -> bytes:
    """A leaf's own salt. Without the seed, one salt says nothing about another, in this file or any other."""
    return hmac.new(seed, f"{file}\0{layer}\0{value}".encode(), hashlib.sha256).digest()[:SALT_BYTES]


def leaf(file: int, layer: str, value: str, salt_: bytes) -> bytes:
    return tlog.leaf_hash(canonical_json({"file": file, "layer": layer, "salt": salt_.hex(), "value": value}))


def part_leaf(file: int, layer: str, root: bytes, n: int, meta: Mapping[str, Any]) -> bytes:
    """One file and layer as a leaf of the upload's tree: its root, how many leaves it has, and what grading
    uses from it."""
    if set(meta) - META_KEYS:
        raise ValueError(f"a part holds only {sorted(META_KEYS)} beside its root")
    return tlog.leaf_hash(canonical_json({**meta, "file": file, "layer": layer, "n": n, "root": root.hex()}))


def feature_value(h: int) -> str:
    """A feature as a leaf holds it: 16 hex digits, as clients send them."""
    return format(h & 0xFFFF_FFFF_FFFF_FFFF, "016x")


def _count(x: Any) -> int | None:
    return x if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else None


def cap(layer: str, meta: Mapping[str, Any]) -> int:
    """How many leaves a file and layer may have: one for the file's hashes, and never more than the count of
    features that grading divides by, k, nor MAX_LEAVES for each recipe. A part with more leaves than its k
    would let a registry grade a file "high" on a few shared features (0.7, found in review): the leaves are what
    the upload held, and k is what grading counts it held. An honest upload never has more, since its leaves are
    its features without repeats or background ones."""
    if layer in (FILE, IMAGE):
        return 1
    if layer == "recipe":
        recipes = meta.get("recipes") or {}
        ks = [_count(v[1]) if isinstance(v, (list, tuple)) and len(v) == 2 else None for v in recipes.values()]
        if not recipes or None in ks:
            return 0
        return min(MAX_LEAVES * len(recipes), sum(ks))
    if "k" in meta:
        k = _count(meta["k"])
        return 0 if k is None else min(MAX_LEAVES, k)
    return MAX_LEAVES


def _check(file: int, layer: str, value: str) -> None:
    if not isinstance(file, int) or file < 0 or not _LAYER.fullmatch(layer) or not _VALUE.fullmatch(value):
        raise OpeningError("a leaf names a file by number, a layer in lower case, and a value in hex")


def _root(leaves: list[bytes]) -> bytes:
    """The RFC 6962 root of a list of leaf hashes, without keeping the inner nodes."""
    if not leaves:
        return tlog.EMPTY_ROOT
    stack: list[tuple[int, bytes]] = []
    for h in leaves:
        size, node = 1, h
        while stack and stack[-1][0] == size:
            node = tlog.node_hash(stack.pop()[1], node)
            size *= 2
        stack.append((size, node))
    node = stack.pop()[1]
    while stack:
        node = tlog.node_hash(stack.pop()[1], node)
    return node


def _parts(seed: bytes, files: list[Mapping[str, Part]]):
    """Each file and layer in order: (file, layer, its values with their leaf hashes in leaf order, meta)."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"a seed is {SEED_BYTES} bytes")
    for i, layers in enumerate(files):
        for layer in sorted(layers):
            values, meta = layers[layer]
            values = set(values)
            if not values:
                continue
            for v in values:
                _check(i, layer, v)
            yield i, layer, sorted((leaf(i, layer, v, salt(seed, i, layer, v)), v) for v in values), dict(meta)


def root_and_parts(seed: bytes, files: list[Mapping[str, Part]]) -> tuple[bytes, int]:
    """What an upload's log entry needs: its root and how many files and layers are under it. This keeps only
    one file and layer in memory at a time."""
    tops = [part_leaf(i, layer, _root([h for h, _ in hashed]), len(hashed), meta)
            for i, layer, hashed, meta in _parts(seed, files)]
    return _root(tops), len(tops)


class Upload:
    """The commitment of one upload, held whole, to open leaves. files[i] maps each layer of file i to its values
    and to what its part leaf also holds."""

    def __init__(self, seed: bytes, files: list[Mapping[str, Part]]):
        self.seed = seed
        self._parts = []
        for i, layer, hashed, meta in _parts(seed, files):
            self._parts.append((i, layer, tlog.MemoryTree(h for h, _ in hashed),
                                {v: k for k, (_, v) in enumerate(hashed)}, meta))
        self._tree = tlog.MemoryTree(part_leaf(i, layer, t.at().root(), len(t.leaves), meta)
                                     for i, layer, t, _, meta in self._parts)

    @property
    def parts(self) -> int:
        return len(self._parts)

    def root(self) -> bytes:
        return self._tree.at().root()

    def logged(self) -> dict[str, Any]:
        """What the upload's log entry holds."""
        return {"root": self.root().hex(), "parts": self.parts}

    def open(self, file: int, layer: str, value: str) -> dict[str, Any]:
        """The opening of one leaf, for a verifier who already holds its value."""
        for k, (i, lay, tree, where, meta) in enumerate(self._parts):
            if i != file or lay != layer:
                continue
            if value not in where:
                raise OpeningError("this upload holds no such value in that file and layer")
            at, part = where[value], tree.at()
            return {"file": file, "layer": layer, "value": value, "salt": salt(self.seed, i, layer, value).hex(),
                    "leaf": at, "n": len(tree.leaves), "path": [p.hex() for p in part.inclusion_proof(at)],
                    "part": k, "part_root": part.root().hex(), "meta": meta,
                    "part_path": [p.hex() for p in self._tree.at().inclusion_proof(k)],
                    "before": self._shown(k - 1), "after": self._shown(k + 1)}
        raise OpeningError("this upload has no such file and layer")

    def _shown(self, k: int) -> dict[str, Any] | None:
        """A neighbouring part as an opening shows it: its file and layer, root, count and meta, and its path."""
        if not 0 <= k < len(self._parts):
            return None
        i, layer, tree, _, meta = self._parts[k]
        return {"file": i, "layer": layer, "root": tree.at().root().hex(), "n": len(tree.leaves), "meta": meta,
                "path": [p.hex() for p in self._tree.at().inclusion_proof(k)]}


def check_opening(opening: Mapping[str, Any], logged: Mapping[str, Any]) -> dict[str, Any]:
    """Check one opened leaf against the commitment an upload's log entry holds. Returns what it shows: the file,
    layer and value, and the part it is in with its root, count and what grading uses from it."""
    try:
        file, layer, value = opening["file"], str(opening["layer"]), str(opening["value"])
        _check(file, layer, value)
        salt_, n, at, k = bytes.fromhex(opening["salt"]), int(opening["n"]), int(opening["leaf"]), int(opening["part"])
        part_root, meta = bytes.fromhex(opening["part_root"]), dict(opening.get("meta") or {})
        path = [bytes.fromhex(p) for p in opening["path"]]
        part_path = [bytes.fromhex(p) for p in opening["part_path"]]
        root, parts = bytes.fromhex(logged["root"]), int(logged["parts"])
        if len(salt_) != SALT_BYTES:
            raise OpeningError(f"a salt is {SALT_BYTES} bytes")
        here = leaf(file, layer, value, salt_)
        top = part_leaf(file, layer, part_root, n, meta)
    except OpeningError:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise OpeningError(f"not an opening: {e!r}") from None
    if not tlog.verify_inclusion(at, n, here, path, part_root):
        raise OpeningError("the leaf is not under the root of its file and layer")
    if not tlog.verify_inclusion(k, parts, top, part_path, root):
        raise OpeningError("that file and layer is not under the upload's root")
    for side, at_k in (("before", k - 1), ("after", k + 1)):
        near = opening.get(side)
        if not 0 <= at_k < parts:
            if near is not None:
                raise OpeningError(f"the part {side} the first or last one cannot exist")
            continue
        try:
            nf, nl = near["file"], str(near["layer"])
            nhash = part_leaf(nf, nl, bytes.fromhex(near["root"]), int(near["n"]), dict(near.get("meta") or {}))
            npath = [bytes.fromhex(p) for p in near["path"]]
        except (KeyError, TypeError, ValueError, UnicodeError) as e:
            raise OpeningError(f"the part {side} cannot be read: {e!r}") from None
        if not isinstance(nf, int) or not tlog.verify_inclusion(at_k, parts, nhash, npath, root):
            raise OpeningError(f"the part {side} is not under the upload's root")
        if (side == "before" and not (nf, nl) < (file, layer)) or (side == "after" and not (file, layer) < (nf, nl)):
            raise OpeningError(f"file {file} has more than one part for the layer {layer}")
    return {"file": file, "layer": layer, "value": value, "part": k, "part_root": part_root.hex(), "n": n,
            "meta": meta}


def check_openings(openings: Iterable[Mapping[str, Any]], logged: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Check openings of one upload together. All openings of one file and layer must show the same part, and
    that part must stay under its cap. So a prover cannot spread one file and layer over parts to pass the cap."""
    seen: dict[tuple[int, str], tuple[int, str, int, str]] = {}
    out = []
    for o in openings:
        got = check_opening(o, logged)
        key = (got["file"], got["layer"])
        this = (got["part"], got["part_root"], got["n"], canonical_json(got["meta"]).decode())
        if seen.setdefault(key, this) != this:
            raise OpeningError(f"file {key[0]} has more than one part for the layer {key[1]}")
        if got["n"] > cap(got["layer"], got["meta"]):
            raise OpeningError(f"file {key[0]} has {got['n']} leaves in {key[1]}, over its cap")
        out.append(got)
    return out
