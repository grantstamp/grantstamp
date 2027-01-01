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
Grading counts only opened leaves, and a part may hold no more leaves than grading counts, so a second part for
one file and layer gains nothing. Openings show no neighbouring parts (revised on 6 December 2026, after a
review found that neighbours proved less than they seemed to).

Hosts serve what opens a file's leaves without the registry: for each file, a head and pages of leaf hashes
(Paged). A page holds PAGE leaf hashes in order, a whole subtree of its part, and the head lists each page's
first hash and root, and the part's path to the upload's root. A verifier computes its own leaf's hash, fetches
the one page that would hold it, and checks it up to the root the upload's commitment entry holds (check_paged).

Leaves and inner nodes are hashed as in RFC 6962, with different first bytes, so neither can pass for the other.

From 0.7 an upload's tree is padded to a power of two, at least 8, with leaves made from the seed, so the count
of parts its public commitment entry holds says only roughly how many files an upload has. Uploads committed
before 0.7 have no padding, and check the same way: an opening proves its leaf under whatever count was logged.

A file whose owner let go of it is closed (0.7.10): its values are deleted, and of its parts only their leaves in the
upload's tree are kept. So the upload's other files still open, and nobody can open that one again.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import re
import secrets
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from . import tlog
from .util import canonical_json

FILE = "file"          # the layer whose one leaf is the file's own SHA-256
IMAGE = "image"        # the layer whose one leaf is the file's whole 64-bit image hash
SEED_BYTES = 32
SALT_BYTES = 16
MAX_LEAVES = 262_144   # leaves in one file and layer, and in each recipe of a file: what a registration keeps
PAGE = 2048            # leaf hashes in one page of opening data: a power of two, so each page is a whole subtree
MIN_PARTS = 8          # an upload's tree is padded to a power of two, at least this (0.7)
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols", "prose")   # prose since 0.7.5
MAP_LAYERS = (FILE, *SIM_LAYERS)   # what a map holds, so what openings serve
HASH_BYTES = 32
META_KEYS = {"s", "k", "recipes"}
_LAYER = re.compile(r"[a-z][a-z0-9]{0,31}")
_VALUE = re.compile(r"[0-9a-f]{16}|[0-9a-f]{64}")

Part = tuple[Iterable[str], Mapping[str, Any]]   # a file and layer: its values, and what its part leaf also holds


class Closed(tuple[bytes, ...]):
    """What is kept of a closed file, in place of its parts: the leaf of each in the upload's tree, in their order. It
    says nothing of the file, since each leaf under those has a salt."""


class OpeningError(ValueError):
    pass


def new_seed() -> bytes:
    return secrets.token_bytes(SEED_BYTES)


def salt(seed: bytes, file: int, layer: str, value: str) -> bytes:
    """A leaf's own salt. Without the seed, one salt says nothing about another, in this file or any other."""
    return hmac.new(seed, f"{file}\0{layer}\0{value}".encode(), hashlib.sha256).digest()[:SALT_BYTES]


def leaf(file: int, layer: str, value: str, salt_: bytes) -> bytes:
    return tlog.leaf_hash(canonical_json({"file": file, "layer": layer, "salt": salt_.hex(), "value": value}))


def leaves(seed: bytes, file: int, layer: str, values: Iterable[str]) -> list[tuple[bytes, str]]:
    """The hash of each value's leaf(), with its own salt(), and the value, in the leaves' order. What those two do is
    written out here, for values that _check() passes: a large upload has over a million leaves, and calls to the two
    took nearly half of its time (0.7.8)."""
    return sorted((hashed, v) for v, hashed in _hashed(seed, file, layer, values))


def _hashed(seed: bytes, file: int, layer: str, values: Iterable[str]) -> Iterator[tuple[str, bytes]]:
    """Each value, with the hash of its leaf."""
    named, begins = f"{file}\0{layer}\0", f'\0{{"file":{file},"layer":"{layer}","salt":"'   # \0 begins a leaf (tlog)
    for v in values:
        yield v, hashlib.sha256((begins + hmac.digest(seed, (named + v).encode(), "sha256")[:SALT_BYTES].hex()
                                 + f'","value":"{v}"}}').encode()).digest()


def _in_order(packed: bytearray) -> bytes | bytearray:
    """Hashes of 32 bytes each, one after the other, put in order, each once."""
    import numpy as np   # here: most that import this module commit to nothing

    rows = np.frombuffer(packed, dtype=f"S{HASH_BYTES}")   # compared byte by byte, all of one length
    rows.sort()
    new = np.ones(len(rows), dtype=bool)
    new[1:] = rows[1:] != rows[:-1]
    return packed if new.all() else rows[new].tobytes()


def _digests(seed: bytes, file: int, layer: str, values: Iterable[str]) -> bytes | bytearray:
    """The hashes that leaves() gives, one after the other, without the values. A file's owners' procedures can have a
    million features together, and each took some 265 bytes with its text (0.7.8)."""
    packed = bytearray()

    def checked() -> Iterator[str]:
        for v in values:
            _check(file, layer, v)
            yield v
    for _v, hashed in _hashed(seed, file, layer, checked()):
        packed += hashed
    return _in_order(packed)


def _each(packed: bytes | bytearray) -> Iterator[bytes]:
    return (bytes(packed[k:k + HASH_BYTES]) for k in range(0, len(packed), HASH_BYTES))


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


def _root(leaves: Iterable[bytes]) -> bytes:
    """The RFC 6962 root of some leaf hashes, without keeping the inner nodes."""
    stack: list[tuple[int, bytes]] = []
    for h in leaves:
        size, node = 1, h
        while stack and stack[-1][0] == size:
            node = tlog.node_hash(stack.pop()[1], node)
            size *= 2
        stack.append((size, node))
    if not stack:
        return tlog.EMPTY_ROOT
    node = stack.pop()[1]
    while stack:
        node = tlog.node_hash(stack.pop()[1], node)
    return node


def _by_layer(seed: bytes, files: Iterable[Mapping[str, Part]]) -> Iterator[tuple[int, str, Iterable[str], dict]]:
    """Each file and layer in order: (file, layer, its values, meta)."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"a seed is {SEED_BYTES} bytes")
    for i, layers in enumerate(files):
        for layer in sorted(layers):
            values, meta = layers[layer]
            yield i, layer, values, dict(meta)


def _parts(seed: bytes, files: Iterable[Mapping[str, Part]]
           ) -> Iterator[tuple[int, str, list[tuple[bytes, str]], dict]]:
    """_by_layer(), with the values' leaf hashes in leaf order. A file and layer with no value is no part."""
    for i, layer, values, meta in _by_layer(seed, files):
        values = set(values)
        for v in values:
            _check(i, layer, v)
        if values:
            yield i, layer, leaves(seed, i, layer, values), meta


def pads(seed: bytes, count: int, pad: bool = True) -> list[bytes]:
    """The padding of an upload's tree of count parts: leaves made from the seed, to a power of two, at least
    MIN_PARTS. They hold no file and layer, so none can be opened as one."""
    if not pad:
        return []
    size = max(MIN_PARTS, 1 << (count - 1).bit_length() if count > 1 else 1)
    return [tlog.leaf_hash(canonical_json({"pad": j, "salt": hmac.new(seed, f"pad {j}".encode(), hashlib.sha256)
                                                              .digest()[:SALT_BYTES].hex()}))
            for j in range(count, size)]


def close(seed: bytes, file: int, layers: Mapping[str, Part]) -> Closed:
    """What to keep of a file of an upload whose values are deleted. ``file``: its place in the upload."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"a seed is {SEED_BYTES} bytes")
    return Closed(part_leaf(file, layer, _root(_each(packed)), len(packed) // HASH_BYTES, layers[layer][1])
                  for layer in sorted(layers) if (packed := _digests(seed, file, layer, layers[layer][0])))


def root_and_parts(seed: bytes, files: Iterable[Mapping[str, Part]], pad: bool = True) -> tuple[bytes, int]:
    """What an upload's log entry needs: its root and how many leaves its tree has, padding included. This keeps
    only the hashes of one file and layer in memory at a time, and one file's values when ``files`` makes them as they
    are asked for."""
    tops = [part_leaf(i, layer, _root(_each(packed)), len(packed) // HASH_BYTES, meta)
            for i, layer, values, meta in _by_layer(seed, files) if (packed := _digests(seed, i, layer, values))]
    tops += pads(seed, len(tops), pad)
    return _root(tops), len(tops)


class Upload:
    """The commitment of one upload, held whole, to open leaves. files[i] maps each layer of file i to its values
    and to what its part leaf also holds, or is what is kept of a closed file."""

    def __init__(self, seed: bytes, files: Sequence[Mapping[str, Part] | Closed], pad: bool = True):
        self.seed = seed
        self._parts = []
        tops: list[bytes] = []
        closed = {i: x for i, x in enumerate(files) if isinstance(x, Closed)}
        for i, layer, hashed, meta in _parts(seed, [{} if isinstance(x, Closed) else x for x in files]):
            tops += [leaf_ for j in sorted(closed) if j < i for leaf_ in closed.pop(j)]
            tree = tlog.MemoryTree(h for h, _ in hashed)
            self._parts.append((len(tops), i, layer, tree, {v: k for k, (_, v) in enumerate(hashed)}, meta))
            tops.append(part_leaf(i, layer, tree.at().root(), len(tree), meta))
        tops += [leaf_ for j in sorted(closed) for leaf_ in closed[j]]
        self._tree = tlog.MemoryTree(tops + pads(seed, len(tops), pad))

    @property
    def parts(self) -> int:
        return len(self._tree)

    def root(self) -> bytes:
        return self._tree.at().root()

    def logged(self) -> dict[str, Any]:
        """What the upload's log entry holds."""
        return {"root": self.root().hex(), "parts": self.parts}

    def open(self, file: int, layer: str, value: str) -> dict[str, Any]:
        """The opening of one leaf, for a verifier who already holds its value."""
        for k, i, lay, tree, where, meta in self._parts:
            if i != file or lay != layer:
                continue
            if value not in where:
                raise OpeningError("this upload holds no such value in that file and layer")
            at, part = where[value], tree.at()
            return {"file": file, "layer": layer, "value": value, "salt": salt(self.seed, i, layer, value).hex(),
                    "leaf": at, "n": len(tree), "path": [p.hex() for p in part.inclusion_proof(at)],
                    "part": k, "part_root": part.root().hex(), "meta": meta,
                    "part_path": [p.hex() for p in self._tree.at().inclusion_proof(k)]}
        raise OpeningError("this upload has no such file and layer")


def page_roots(hashes: Sequence[bytes]) -> list[tuple[bytes, bytes]]:
    """Each page's first leaf hash and root."""
    return [(hashes[j], _root(list(hashes[j:j + PAGE]))) for j in range(0, len(hashes), PAGE)]


class Paged:
    """An upload's commitment, served file by file (0.7). parts_of(i) gives file i's parts, as an upload's files
    list does, or what is kept of it once it is closed. Each leaf is hashed once. The leaves of the layers a map
    holds stay in memory, one upload at a time, with one leaf for each file and layer of the upload's own tree.
    pad: as root_and_parts, or None to take whichever of the two gives the root that was logged (see match)."""

    def __init__(self, seed: bytes, count: int, parts_of: Callable[[int], Mapping[str, Part] | Closed],
                 pad: bool = True):
        if len(seed) != SEED_BYTES:
            raise ValueError(f"a seed is {SEED_BYTES} bytes")
        self.seed, self.count = seed, count
        self._where: dict[tuple[int, str], int] = {}
        self._kept: dict[tuple[int, str], tuple[list[bytes], dict[str, Any]]] = {}
        self._tops: list[bytes] = []
        for i in range(count):
            layers = parts_of(i)
            if isinstance(layers, Closed):
                self._tops += layers
                continue
            for layer in sorted(layers):
                values, meta = layers[layer]
                hashes = list(_each(_digests(seed, i, layer, values)))
                if not hashes:
                    continue
                self._where[(i, layer)] = len(self._tops)
                self._tops.append(part_leaf(i, layer, _root(hashes), len(hashes), dict(meta)))
                if layer in MAP_LAYERS:
                    self._kept[(i, layer)] = (hashes, dict(meta))
        self.pad(pad)

    def pad(self, pad: bool) -> None:
        self._tree = tlog.MemoryTree(self._tops + pads(self.seed, len(self._tops), pad))
        self.parts = len(self._tree)

    def match(self, root_hex: str, parts: int) -> bool:
        """Whether this upload, padded or not, makes the root and count that were logged. Leaves the matching
        tree in place: uploads from before 0.7 were not padded."""
        for pad in (True, False):
            self.pad(pad)
            if self.root().hex() == root_hex and self.parts == parts:
                return True
        return False

    def root(self) -> bytes:
        return self._tree.at().root()

    def logged(self) -> dict[str, Any]:
        return {"root": self.root().hex(), "parts": self.parts}

    def file(self, i: int) -> tuple[dict[str, Any], dict[str, list[bytes]]]:
        """File i's head, and its pages of leaf hashes, for each layer a map holds."""
        view = self._tree.at()
        head: dict[str, Any] = {"file": i, "layers": {}}
        pages: dict[str, list[bytes]] = {}
        for (f, layer), (hashes, meta) in sorted(self._kept.items()):
            if f != i:
                continue
            k = self._where[(i, layer)]
            head["layers"][layer] = {"part": k, "n": len(hashes), "meta": meta,
                                     "pages": [[a.hex(), r.hex()] for a, r in page_roots(hashes)],
                                     "path": [p.hex() for p in view.inclusion_proof(k)]}
            pages[layer] = [b"".join(hashes[j:j + PAGE]) for j in range(0, len(hashes), PAGE)]
        return head, pages


def _whole(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def grading_ok(layer: str, n: int, meta: Mapping[str, Any]) -> bool:
    """What a part says grading uses, in the shape each layer a map holds has it: a file's hash is one leaf with
    nothing else, and a similarity layer has its sampling rate and its count of features, which no fewer leaves
    than it holds can make. A part without a count would escape the cap (found in review, 6 December 2026)."""
    if layer == FILE:
        return n == 1 and dict(meta) == {}
    if layer in SIM_LAYERS:
        s, k = meta.get("s"), meta.get("k")
        return set(meta) == {"s", "k"} and _whole(s) and _whole(k) and 0 <= s <= 63 and 1 <= n <= k <= MAX_LEAVES
    return False


def find_page(head_layer: Mapping[str, Any], leaf_hash: bytes) -> int:
    """The page that would hold a leaf hash: pages are in order of their leaves' hashes."""
    try:
        firsts = [bytes.fromhex(p[0]) for p in head_layer["pages"]]
    except (KeyError, TypeError, ValueError, IndexError) as e:
        raise OpeningError(f"not a head: {e!r}") from None
    return max(0, bisect.bisect_right(firsts, leaf_hash) - 1)


def check_paged(head_layer: Mapping[str, Any], page_no: int, page: bytes, *, file: int, layer: str, value: str,
                salt_: bytes, logged: Mapping[str, Any]) -> dict[str, Any]:
    """Check one leaf, opened from a file's head and one page, against the commitment its upload logged:
    {"root", "parts"}. page holds the page's leaf hashes, without padding. Returns what check_opening returns."""
    try:
        _check(file, layer, value)
        n, k, meta, parts = head_layer["n"], head_layer["part"], head_layer["meta"], logged["parts"]
        if not all(_whole(x) for x in (n, k, page_no, parts)) or not isinstance(meta, dict):
            raise OpeningError("a head whose numbers are not whole numbers")
        pages = [(bytes.fromhex(f), bytes.fromhex(r)) for f, r in head_layer["pages"]]
        path = [bytes.fromhex(p) for p in head_layer["path"]]
        root = bytes.fromhex(logged["root"])
    except OpeningError:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError, OverflowError) as e:
        raise OpeningError(f"not a head: {e!r}") from None
    if not grading_ok(layer, n, meta):
        raise OpeningError(f"a part whose count or grading numbers for {layer} are not as a map's layer has them")
    if len(salt_) != SALT_BYTES:
        raise OpeningError(f"a salt is {SALT_BYTES} bytes")
    if n < 1 or len(pages) != (n + PAGE - 1) // PAGE or not 0 <= page_no < len(pages):
        raise OpeningError("a head whose pages do not fit its count of leaves")
    if any(len(f) != HASH_BYTES or len(r) != HASH_BYTES for f, r in pages) \
            or any(a[0] >= b[0] for a, b in zip(pages, pages[1:])):
        raise OpeningError("a head whose pages are not in order")
    if len(page) != HASH_BYTES * min(PAGE, n - page_no * PAGE):
        raise OpeningError("a page with the wrong number of leaf hashes")
    hashes = [page[x:x + HASH_BYTES] for x in range(0, len(page), HASH_BYTES)]
    if any(a >= b for a, b in zip(hashes, hashes[1:])):
        raise OpeningError("a page whose leaves are not in order")
    if hashes[0] != pages[page_no][0] or _root(hashes) != pages[page_no][1]:
        raise OpeningError("a page that is not the one its head names")
    here = leaf(file, layer, value, salt_)
    at = bisect.bisect_left(hashes, here)
    if at == len(hashes) or hashes[at] != here:
        raise OpeningError("the leaf is not in its page")
    part_root = _root([r for _, r in pages])   # pages are whole subtrees, so their roots make the part's root
    try:
        top = part_leaf(file, layer, part_root, n, meta)
    except (ValueError, TypeError) as e:
        raise OpeningError(f"not a head: {e}") from None
    if not tlog.verify_inclusion(k, parts, top, path, root):
        raise OpeningError("that file and layer is not under the upload's root")
    if n > cap(layer, meta):
        raise OpeningError(f"file {file} has {n} leaves in {layer}, over its cap")
    return {"file": file, "layer": layer, "value": value, "part": k, "part_root": part_root.hex(), "n": n,
            "meta": meta}


def portable(head_layer: Mapping[str, Any], page_no: int, page: bytes, *, file: int, layer: str, value: str,
             salt_: bytes) -> dict[str, Any]:
    """One leaf, opened from a file's head and one page, as an opening that check_opening reads with the upload's
    logged commitment alone. So a proof can carry it after the map's opening data for the week is gone (0.7).
    Each page is a whole subtree of its part, so the leaf's path is its path in the page, then the page's path
    among the pages. Check the leaf with check_paged first: this only rewrites what that checked."""
    hashes = [page[x:x + HASH_BYTES] for x in range(0, len(page), HASH_BYTES)]
    here = leaf(file, layer, value, salt_)
    at = bisect.bisect_left(hashes, here)
    if at == len(hashes) or hashes[at] != here:
        raise OpeningError("the leaf is not in its page")
    roots = [bytes.fromhex(r) for _f, r in head_layer["pages"]]
    path = tlog.MemoryTree(hashes).at().inclusion_proof(at) + tlog.MemoryTree(roots).at().inclusion_proof(page_no)
    return {"file": file, "layer": layer, "value": value, "salt": salt_.hex(), "leaf": page_no * PAGE + at,
            "n": head_layer["n"], "path": [p.hex() for p in path], "part": head_layer["part"],
            "part_root": _root(roots).hex(), "meta": dict(head_layer["meta"]), "part_path": list(head_layer["path"])}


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
    return {"file": file, "layer": layer, "value": value, "part": k, "part_root": part_root.hex(), "n": n,
            "meta": meta}


def check_openings(openings: Iterable[Mapping[str, Any]], logged: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Check openings of one upload together. All openings of one file and layer must show the same part, and
    that part must stay under its cap. Grading counts only what is opened, so a second part elsewhere gains
    nothing."""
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
