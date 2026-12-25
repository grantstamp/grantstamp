# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The registry's log as a Merkle tree, so that anyone can serve it and nobody can change it.

Hashing and proofs follow RFC 6962 and RFC 9162 (section 2.1). The static layout follows
c2sp.org/tlog-tiles: the tree is published as "tiles" of 256 hashes and "entry bundles", which any
web host or CDN can serve, and from which a client can compute any proof it needs.

Every proof here is computed from a single function that returns the hash of a complete subtree.
That function can read from memory (the registry), or from tiles fetched from an untrusted mirror
(a client). Clients never need the server to compute a proof for them.
"""

from __future__ import annotations

import hashlib
from typing import Callable, Iterable, Sequence

HASH_SIZE = 32
TILE_HEIGHT = 8
TILE_WIDTH = 1 << TILE_HEIGHT          # 256 hashes in a full tile
EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


# A subtree oracle returns the hash of the complete subtree of 2**level leaves that starts at leaf
# index * 2**level. Proofs only ever ask for subtrees that are complete in the tree being proven.
Subtree = Callable[[int, int], bytes]


class Tree:
    """Proofs over a tree of a given size, computed from any subtree oracle."""

    def __init__(self, size: int, subtree: Subtree):
        if size < 0:
            raise ValueError("negative tree size")
        self.size = size
        self.subtree = subtree

    def range_hash(self, start: int, end: int) -> bytes:
        """MTH(D[start:end]) for the ranges that RFC 6962 proofs use (start is aligned to the split)."""
        n = end - start
        if n <= 0:
            if n == 0 and start == 0:
                return EMPTY_ROOT
            raise ValueError("empty or negative range")
        if n & (n - 1) == 0 and start % n == 0:
            return self.subtree(n.bit_length() - 1, start // n)
        k = _split(n)
        return node_hash(self.range_hash(start, start + k), self.range_hash(start + k, end))

    def root(self) -> bytes:
        return self.range_hash(0, self.size)

    def inclusion_proof(self, index: int) -> list[bytes]:
        """PATH(m, D[n]) from RFC 6962 section 2.1.1."""
        if not 0 <= index < self.size:
            raise ValueError("leaf index outside the tree")
        proof: list[bytes] = []

        def path(m: int, start: int, end: int) -> None:
            n = end - start
            if n <= 1:
                return
            k = _split(n)
            if m < k:
                path(m, start, start + k)
                proof.append(self.range_hash(start + k, end))
            else:
                path(m - k, start + k, end)
                proof.append(self.range_hash(start, start + k))

        path(index, 0, self.size)
        return proof

    def consistency_proof(self, old_size: int) -> list[bytes]:
        """PROOF(m, D[n]) from RFC 6962 section 2.1.2. Empty when old_size is 0 or equal to the size."""
        if not 0 <= old_size <= self.size:
            raise ValueError("old size larger than the tree")
        if old_size in (0, self.size):
            return []
        proof: list[bytes] = []

        def subproof(m: int, start: int, end: int, whole: bool) -> None:
            n = end - start
            if m == n:
                if not whole:
                    proof.append(self.range_hash(start, end))
                return
            k = _split(n)
            if m <= k:
                subproof(m, start, start + k, whole)
                proof.append(self.range_hash(start + k, end))
            else:
                subproof(m - k, start + k, end, False)
                proof.append(self.range_hash(start, start + k))

        subproof(old_size, 0, self.size, True)
        return proof


class MemoryTree:
    """A tree held in memory (the registry side, and full auditors). The hashes of its leaves and of every complete
    subtree are held packed, level by level: 64 bytes for each leaf in all, and four times as much before 0.7.8."""

    def __init__(self, leaves: Iterable[bytes] = ()):
        hashes = list(leaves)
        if any(len(h) != HASH_SIZE for h in hashes):
            raise ValueError(f"a leaf's hash is {HASH_SIZE} bytes")
        row = bytearray().join(hashes)
        self._levels = [row]
        while len(row) >= 2 * HASH_SIZE:
            row = bytearray().join([hashlib.sha256(b"\x01" + row[i:i + 2 * HASH_SIZE]).digest()
                                    for i in range(0, len(row) - HASH_SIZE, 2 * HASH_SIZE)])
            self._levels.append(row)

    def __len__(self) -> int:
        return len(self._levels[0]) // HASH_SIZE

    def append(self, leaf: bytes) -> int:
        if len(leaf) != HASH_SIZE:
            raise ValueError(f"a leaf's hash is {HASH_SIZE} bytes")
        index = n = len(self)
        new = [leaf]                 # and each subtree that this leaf completes, smallest first
        while n & 1:
            new.append(node_hash(self._levels[len(new) - 1][-HASH_SIZE:], new[-1]))
            n >>= 1
        while len(self._levels) < len(new):
            self._levels.append(bytearray())
        for level in reversed(range(len(new))):   # the leaf last, so that whoever reads meanwhile finds the subtrees
            self._levels[level] += new[level]     # of every leaf there is
        return index

    def subtree(self, level: int, index: int) -> bytes:
        start = index * HASH_SIZE
        h = bytes(self._levels[level][start:start + HASH_SIZE]) if level < len(self._levels) else b""
        if len(h) != HASH_SIZE:
            raise ValueError("subtree is not complete")
        return h

    def at(self, size: int | None = None) -> Tree:
        size = len(self) if size is None else size
        if size > len(self):
            raise ValueError("tree is smaller than that")
        return Tree(size, self.subtree)

    # tiles, as c2sp.org/tlog-tiles lays them out
    def tile(self, level: int, index: int, size: int | None = None) -> bytes:
        size = len(self) if size is None else size
        width = tile_width(level, index, size)
        if width == 0:
            raise ValueError("no such tile at this tree size")
        start = index * TILE_WIDTH
        return b"".join(self.subtree(level * TILE_HEIGHT, start + i) for i in range(width))


# ---------------------------------------------------------------- verification (RFC 9162 2.1.3.2, 2.1.4.2)
def verify_inclusion(index: int, size: int, leaf: bytes, proof: Sequence[bytes], root: bytes) -> bool:
    if not 0 <= index < size or any(len(p) != HASH_SIZE for p in proof):
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes,
                       proof: Sequence[bytes]) -> bool:
    if old_size < 0 or old_size > new_size or any(len(p) != HASH_SIZE for p in proof):
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    if old_size == 0:
        return not proof  # the empty tree is consistent with every tree
    if not proof:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


# ---------------------------------------------------------------- tiles
def tile_width(level: int, index: int, size: int) -> int:
    """How many hashes tile (level, index) holds at this tree size: 256 when full, 0 when absent."""
    count = size >> (level * TILE_HEIGHT)      # complete subtrees of height 8*level
    return max(0, min(TILE_WIDTH, count - index * TILE_WIDTH))


def index_path(index: int) -> str:
    """Tile index as zero-padded groups of three digits: 1234067 -> x001/x234/067."""
    if index < 0:
        raise ValueError("negative tile index")
    digits = str(index)
    digits = "0" * (-len(digits) % 3) + digits
    groups = [digits[i:i + 3] for i in range(0, len(digits), 3)]
    return "/".join(["x" + g for g in groups[:-1]] + [groups[-1]])


def parse_index_path(parts: Sequence[str]) -> int:
    if not parts or any(len(p) != (4 if i < len(parts) - 1 else 3) for i, p in enumerate(parts)):
        raise ValueError("bad tile index")
    digits = ""
    for i, p in enumerate(parts):
        if i < len(parts) - 1:
            if p[0] != "x":
                raise ValueError("bad tile index")
            p = p[1:]
        if not p.isdigit() or not p.isascii():
            raise ValueError("bad tile index")
        digits += p
    if len(parts) > 1 and digits.startswith("000"):
        raise ValueError("bad tile index")  # one spelling per index
    return int(digits)


def tile_path(level: int | str, index: int, width: int) -> str:
    """'tile/<L>/<N>[.p/<W>]', or 'tile/entries/<N>[.p/<W>]' when level is 'entries'."""
    suffix = "" if width == TILE_WIDTH else f".p/{width}"
    return f"tile/{level}/{index_path(index)}{suffix}"


def parse_tile_path(path: str) -> tuple[str | int, int, int]:
    """'tile/2/x001/005.p/7' -> (2, 1005, 7). The level is 'entries' for entry bundles."""
    parts = path.strip("/").split("/")
    if len(parts) < 3 or parts[0] != "tile":
        raise ValueError("not a tile path")
    level: str | int = parts[1]
    if level != "entries":
        if not level.isascii() or not level.isdigit() or (len(level) > 1 and level[0] == "0") or int(level) > 63:
            raise ValueError("bad tile level")
        level = int(level)
    rest = parts[2:]
    width = TILE_WIDTH
    if len(rest) >= 2 and rest[-2].endswith(".p"):
        w = rest[-1]
        if not w.isascii() or not w.isdigit() or w[0] == "0" or not 1 <= int(w) < TILE_WIDTH:
            raise ValueError("bad partial width")
        width = int(w)
        rest = rest[:-2] + [rest[-2][:-2]]
    return level, parse_index_path(rest), width


def tile_paths(size: int) -> list[tuple[int, int, int]]:
    """Every (level, index, width) tile that a tree of this size publishes."""
    out = []
    level = 0
    while size >> (level * TILE_HEIGHT):
        count = size >> (level * TILE_HEIGHT)
        for index in range((count + TILE_WIDTH - 1) // TILE_WIDTH):
            out.append((level, index, tile_width(level, index, size)))
        level += 1
    return out


def encode_bundle(entries: Sequence[bytes]) -> bytes:
    out = bytearray()
    for e in entries:
        if len(e) > 0xFFFF:
            raise ValueError("log entry too large for an entry bundle")
        out += len(e).to_bytes(2, "big") + e
    return bytes(out)


def decode_bundle(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise ValueError("truncated entry bundle")
        n = int.from_bytes(data[i:i + 2], "big")
        if i + 2 + n > len(data):
            raise ValueError("truncated entry bundle")
        out.append(data[i + 2:i + 2 + n])
        i += 2 + n
    return out


class TileTree:
    """A subtree oracle over tiles fetched from an untrusted source: fetch(path) -> bytes.

    Nothing is trusted before it is tied to the signed root. On first use, the partial tile at each
    level (the tree's right edge) is fetched, and the root computed from them must equal the signed
    root. Every full tile fetched after that must hash to its entry in its parent tile, which is
    checked the same way, up to the edge. (The Go reference does the same: sumdb/tlog, ReadHashes.)
    """

    def __init__(self, size: int, fetch: Callable[[str], bytes], root: bytes):
        self.size = size
        self.fetch = fetch
        self.root_hash = root
        self._tiles: dict[tuple[int, int], list[bytes]] = {}   # authenticated tiles only
        self._edge_checked = False
        # each(path): every place's copy of a tile in turn. Set, a full tile is the first copy that matches its
        # parent, so a place that serves a wrong one is passed over for the next.
        self.each: Callable[[str], Iterable[bytes]] | None = None

    def _raw(self, level: int, index: int) -> list[bytes]:
        width = tile_width(level, index, self.size)
        if width == 0:
            raise ValueError("tile does not exist at this size")
        data = self.fetch(tile_path(level, index, width))
        if len(data) != width * HASH_SIZE:
            raise ValueError(f"tile {tile_path(level, index, width)} has the wrong length")
        return [data[i:i + HASH_SIZE] for i in range(0, len(data), HASH_SIZE)]

    @staticmethod
    def _reduce(hashes: list[bytes]) -> bytes:
        while len(hashes) > 1:
            hashes = [node_hash(hashes[i], hashes[i + 1]) for i in range(0, len(hashes), 2)]
        return hashes[0]

    def _check_edge(self) -> None:
        if self._edge_checked:
            return
        if self.size == 0:
            if self.root_hash != EMPTY_ROOT:
                raise ValueError("an empty tree has the empty root")
            self._edge_checked = True
            return
        edge = {(lv, i): self._raw(lv, i) for lv, i, w in tile_paths(self.size) if w < TILE_WIDTH}

        def from_edge(level: int, index: int) -> bytes:
            tl, r = divmod(level, TILE_HEIGHT)
            first = index << r
            tile = edge.get((tl, first // TILE_WIDTH))
            if tile is None:
                raise ValueError("the root needs a hash outside the edge tiles")  # cannot happen for a valid size
            return self._reduce(tile[first % TILE_WIDTH:first % TILE_WIDTH + (1 << r)])

        if Tree(self.size, from_edge).root() != self.root_hash:
            raise ValueError("the tiles do not add up to the signed root")
        self._tiles.update(edge)
        self._edge_checked = True

    def _tile(self, level: int, index: int) -> list[bytes]:
        self._check_edge()
        key = (level, index)
        if key in self._tiles:
            return self._tiles[key]
        if tile_width(level, index, self.size) != TILE_WIDTH:
            raise ValueError("tile does not exist at this size")   # every partial tile is on the edge
        parent = self._tile(level + 1, index // TILE_WIDTH)
        path = tile_path(level, index, TILE_WIDTH)
        copies = iter(self.each(path)) if self.each is not None else None
        while True:
            if copies is None:
                hashes = self._raw(level, index)
            else:
                data = next(copies, None)
                if data is None:
                    raise ValueError(f"no place serves tile {path} as its parent has it")
                if len(data) != TILE_WIDTH * HASH_SIZE:
                    continue
                hashes = [data[i:i + HASH_SIZE] for i in range(0, len(data), HASH_SIZE)]
            if self._reduce(hashes) == parent[index % TILE_WIDTH]:
                break
            if copies is None:
                raise ValueError(f"tile {path} does not match its parent")
        self._tiles[key] = hashes
        return hashes

    def subtree(self, level: int, index: int) -> bytes:
        tile_level, r = divmod(level, TILE_HEIGHT)
        first = index << r                     # first hash at the tile's level
        tile = self._tile(tile_level, first // TILE_WIDTH)
        hashes = tile[first % TILE_WIDTH:first % TILE_WIDTH + (1 << r)]
        if len(hashes) != 1 << r:
            raise ValueError("subtree is not complete in this tile")
        return self._reduce(hashes)

    def tree(self) -> Tree:
        self._check_edge()
        return Tree(self.size, self.subtree)
