# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What an upload commits to, so that its place in line can be shown later (0.7 design, Section 3).

Each upload logs one root. Under it, each file and layer has a Merkle tree over leaves. A leaf holds one value:
the file's own SHA-256, or one feature. It names its layer, and it has a salt of its own, made from a secret seed
that the registry keeps for the upload. The leaves of one file and layer go in the order of their hashes, so a
leaf's place says nothing about its value. Each file and layer then becomes one leaf of the upload's tree, and
that leaf also holds how many leaves it has. So the cap on leaves can be checked.

Opening one leaf shows its value, its salt and the paths up to the upload's root, and nothing about any other
value. The verifier picks which leaves to open: the features its own files matched.

Leaves and inner nodes are hashed as in RFC 6962, with different first bytes, so neither can pass for the other.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Iterable

from . import tlog
from .util import canonical_json

FILE = "file"        # the layer whose one leaf is the file's own SHA-256
SEED_BYTES = 32
SALT_BYTES = 16


class OpeningError(ValueError):
    pass


def new_seed() -> bytes:
    return secrets.token_bytes(SEED_BYTES)


def salt(seed: bytes, layer: str, value: str) -> bytes:
    """A leaf's own salt. Without the seed, one salt says nothing about another."""
    return hmac.new(seed, layer.encode() + b"\0" + value.encode(), hashlib.sha256).digest()[:SALT_BYTES]


def leaf(layer: str, value: str, salt_: bytes) -> bytes:
    return tlog.leaf_hash(canonical_json({"layer": layer, "salt": salt_.hex(), "value": value}))


def part_leaf(file: int, layer: str, root: bytes, n: int) -> bytes:
    """One file and layer as a leaf of the upload's tree: its root, and how many leaves it has."""
    return tlog.leaf_hash(canonical_json({"file": file, "layer": layer, "n": n, "root": root.hex()}))


def feature_value(h: int) -> str:
    """A feature as a leaf holds it: 16 hex digits, as clients send them."""
    return format(h & 0xFFFF_FFFF_FFFF_FFFF, "016x")


class Upload:
    """The commitment of one upload. files[i] maps each layer to the values of file i in that layer. The file's
    own SHA-256 goes under the layer FILE."""

    def __init__(self, seed: bytes, files: list[dict[str, Iterable[str]]]):
        if len(seed) != SEED_BYTES:
            raise ValueError(f"a seed is {SEED_BYTES} bytes")
        self.seed = seed
        self._parts: list[tuple[int, str, tlog.MemoryTree, dict[str, int]]] = []
        for i, layers in enumerate(files):
            for layer in sorted(layers):
                values = set(layers[layer])
                if not values:
                    continue
                hashed = sorted((leaf(layer, v, salt(seed, layer, v)), v) for v in values)
                where = {v: k for k, (_, v) in enumerate(hashed)}
                self._parts.append((i, layer, tlog.MemoryTree(h for h, _ in hashed), where))
        self._tree = tlog.MemoryTree(part_leaf(i, layer, t.at().root(), len(t.leaves))
                                     for i, layer, t, _ in self._parts)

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
        for k, (i, lay, tree, where) in enumerate(self._parts):
            if i != file or lay != layer:
                continue
            if value not in where:
                raise OpeningError("this upload holds no such value in that file and layer")
            at, part = where[value], tree.at()
            return {"file": file, "layer": layer, "value": value, "salt": salt(self.seed, layer, value).hex(),
                    "leaf": at, "n": len(tree.leaves), "path": [p.hex() for p in part.inclusion_proof(at)],
                    "part": k, "part_root": part.root().hex(),
                    "part_path": [p.hex() for p in self._tree.at().inclusion_proof(k)]}
        raise OpeningError("this upload has no such file and layer")


def check_opening(opening: dict[str, Any], logged: dict[str, Any]) -> tuple[int, str, str, int]:
    """Check one opened leaf against the commitment an upload's log entry holds. Returns the file, the layer, the
    value and how many leaves that file and layer has, which the caller holds to the layer's cap."""
    try:
        file, layer, value = int(opening["file"]), str(opening["layer"]), str(opening["value"])
        salt_, n, at, k = bytes.fromhex(opening["salt"]), int(opening["n"]), int(opening["leaf"]), int(opening["part"])
        part_root = bytes.fromhex(opening["part_root"])
        path = [bytes.fromhex(p) for p in opening["path"]]
        part_path = [bytes.fromhex(p) for p in opening["part_path"]]
        root, parts = bytes.fromhex(logged["root"]), int(logged["parts"])
    except (KeyError, TypeError, ValueError) as e:
        raise OpeningError(f"not an opening: {e!r}") from None
    if len(salt_) != SALT_BYTES:
        raise OpeningError(f"a salt is {SALT_BYTES} bytes")
    if not tlog.verify_inclusion(at, n, leaf(layer, value, salt_), path, part_root):
        raise OpeningError("the leaf is not under the root of its file and layer")
    if not tlog.verify_inclusion(k, parts, part_leaf(file, layer, part_root, n), part_path, root):
        raise OpeningError("that file and layer is not under the upload's root")
    return file, layer, value, n
