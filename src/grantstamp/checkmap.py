# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The check map, read from untrusted hosts and verified against the witnessed log.

The registry publishes the map (see grantstamp_server.nodemap): tokens of every registered feature, sorted,
each with a sealed entry, in a Merkle tree, plus sealed records of files and stamps, all committed to by a
map.generation entry in the transparency log. This module finds the current generation in a verified log,
checks every file a host serves against that entry, looks tokens up with proof of presence or absence, and
opens what the features a check holds can open (grantstamp.sealmap). Mirrors use it to copy maps.
grantstamp_server.nodecheck uses it to answer checks.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import secrets
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx

from . import commit, maptokens, note, oprf, sealmap, tlog
from .mirror import LogError, OpenedLog, Source, _write_atomic, raise_for_status
from .util import canonical_json, digest_json, loads

TOKEN_BYTES = 16
BLINDED_PER_CALL = 65_536   # elements in one call to a token service, as the service allows
PADDED_AT_LEAST = 64        # each layer's count of blinded elements is padded to a power of two, at least this
TOKEN_ANSWER_LIMIT = 32 << 20   # bytes: an answer for a full call, or 200,000 features sent as they are, is under 10 MB
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols", "prose")   # what a client sends: a map holds its format's
WHOLE_MAP_BUNDLES = 64      # a map of up to this many bundles (16,384 tokens) is fetched whole by every check
NOTICE_LIMIT = 1 << 20      # bytes: what a notice, or the pointer to it, can be at most
BUNDLE_LIMIT = tlog.TILE_WIDTH * (2 + TOKEN_BYTES + sealmap.SEALED_EXTRA + 2 + sealmap.ITEM_BYTES * sealmap.MAX_ITEMS)
TILE_LIMIT = tlog.TILE_WIDTH * 32

DOCS = (sealmap.FILE_DOC, "index.json", sealmap.STAMP_DOC)   # what a check reads
NOTICE_DOCS = (*DOCS, sealmap.OPEN_DOC)   # what a notice's digests cover: the index of opening files too (0.7)

class MapError(LogError):
    """A host served something that does not match what the log commits to."""


@dataclass
class MapView:
    generation: int
    notice: dict[str, Any]
    files: list[bytes]          # sealed file records, by handle
    stamps: list[bytes]         # sealed stamp records, by handle
    index: list[str]
    source: Source
    tiles: tlog.TileTree
    raw: dict[str, bytes] = field(default_factory=dict)   # the exact bytes checked, by file name
    _index: dict[str, tuple[str, int]] | None = None
    bad: set[str] = field(default_factory=set)   # places that served a wrong bundle: not read again for this map

    def openings(self) -> dict[str, tuple[str, int]]:
        """The index of this week's opening files, checked against the notice: {name: (sha256, length)}. Read only
        when asked: a check does not need it, an order proof and a mirror do."""
        if sealmap.OPEN_DOC not in self.raw:
            data = fetch_checked(self.source, f"map/{self.generation}/{sealmap.OPEN_DOC}",
                                 self.notice["digests"][sealmap.OPEN_DOC], self.notice["sizes"][sealmap.OPEN_DOC])
            if data is None:
                raise MapError("no host served the index of opening files that the notice names")
            self.raw[sealmap.OPEN_DOC] = data
        if self._index is None:   # read once: a mirror asks for it once for each file it copies
            try:
                self._index = sealmap.read_opening_index(self.raw[sealmap.OPEN_DOC])
            except sealmap.SealedError as exc:
                raise MapError(f"the index of opening files cannot be read: {exc}") from None
        return self._index

    def open_opening(self, key: bytes, what: str) -> bytes:
        """A head or a page of this week's opening data, opened with its key, from the first place whose copy
        opens. Only the registry could seal one under the key, so a check needs no index for them."""
        epoch = int(self.notice["epoch"])
        path = f"map/{sealmap.OPEN_DIR}/{epoch}/{sealmap.opening_name(key, epoch, what)}"
        for base in self.source.where:
            try:
                data = self.source._one(base, path, limit=sealmap.OPEN_FILE_MAX)
                if data is not None:
                    return sealmap.open_opening(key, epoch, what, data)
            except (httpx.HTTPError, OSError, sealmap.SealedError):
                continue
        raise MapError(f"no host served opening data that opens with its key ({what})")

    def opening_file(self, name: str) -> bytes:
        """One opening file that the index lists, from the first place that has it exactly."""
        listed = self.openings().get(name)
        if listed is None:
            raise MapError("an opening file the index does not list")
        data = fetch_checked(self.source, f"map/{sealmap.OPEN_DIR}/{self.notice['epoch']}/{name}", "sha256:" + listed[0],
                             listed[1])
        if data is None:
            raise MapError(f"no host served the opening file {name} as the index lists it")
        return data

    def read_from(self, source: Source) -> None:
        """Read the rest of this generation from these places: each bundle, tile and opening file from the first
        place whose copy checks, so that a place that serves a wrong one is passed over for the next (0.7)."""
        self.source = source
        self.tiles.each = lambda p: (data for _base, data in copies(source, f"map/{self.generation}/{p}", TILE_LIMIT))

    def _bundle(self, i: int) -> list[tuple[str, bytes]]:
        return self._checked_bundle(i)[1]

    def _checked_bundle(self, i: int) -> tuple[bytes, list[tuple[str, bytes]]]:
        """A bundle's bytes and leaves, after every check: in the tree, sorted, not overlapping. Each place's copy
        in turn: the first that passes every check."""
        path = f"map/{self.generation}/" + tlog.tile_path("entries", i, tlog.tile_width(0, i, self.notice["map"]["size"]))
        why: MapError | None = None
        for base, data in copies(self.source, path, BUNDLE_LIMIT, skip=self.bad):
            try:
                return self._check_bundle(i, data)
            except MapError as exc:
                why = exc
                self.bad.add(base)   # one wrong copy is enough: a place cannot make a check read junk for each bundle
        if why is not None:
            raise why
        raise MapError(f"no place serves map bundle {i}")

    def _check_bundle(self, i: int, data: bytes) -> tuple[bytes, list[tuple[str, bytes]]]:
        size = self.notice["map"]["size"]
        width = tlog.tile_width(0, i, size)
        try:
            raw = tlog.decode_bundle(data)
        except ValueError as exc:
            raise MapError(f"map bundle {i} cannot be read: {exc}") from None
        if len(raw) != width:
            raise MapError(f"map bundle {i} has the wrong number of leaves")
        out = []
        for j, leaf in enumerate(raw):
            if tlog.leaf_hash(leaf) != self.tiles.subtree(0, i * tlog.TILE_WIDTH + j):
                raise MapError(f"map leaf {i * tlog.TILE_WIDTH + j} does not match the logged root")
            if len(leaf) < TOKEN_BYTES + sealmap.SEALED_EXTRA:
                raise MapError(f"map leaf {i * tlog.TILE_WIDTH + j} is too short to hold an entry")
            out.append((leaf[:TOKEN_BYTES].hex(), leaf[TOKEN_BYTES:]))
        toks = [t for t, _ in out]
        if toks != sorted(set(toks)) or toks[0] != self.index[i]:
            raise MapError(f"map bundle {i} is not in order")
        if i + 1 < len(self.index) and toks[-1] >= self.index[i + 1]:
            raise MapError(f"map bundle {i} overlaps the next one")   # else absence would not be proven
        return data, out

    def lookup(self, tokens: set[str]) -> dict[str, bytes]:
        """token -> its sealed entry, for the tokens present. Every other token is proven absent: it falls
        inside a verified, sorted bundle without being in it (or before the first leaf).

        A small map is fetched whole, every bundle in order, whatever the tokens. So a host cannot tell which
        parts a check needed, and so which registered files it came near."""
        found: dict[str, bytes] = {}
        wanted: dict[int, set[str]] = {i: set() for i in range(len(self.index))} \
            if len(self.index) <= WHOLE_MAP_BUNDLES else {}
        for t in tokens:
            i = bisect.bisect_right(self.index, t) - 1
            if i >= 0:
                wanted.setdefault(i, set()).add(t)
        for i, ts in sorted(wanted.items()):
            leaves = dict(self._bundle(i))
            for t in ts:
                if t in leaves:
                    found[t] = leaves[t]
        return found


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def latest_entry(opened: OpenedLog) -> dict[str, Any] | None:
    """The newest map.generation entry, read from the end of the verified log."""
    size = opened.checkpoint.size
    for i in range((size - 1) // tlog.TILE_WIDTH, -1, -1):
        for raw in reversed(opened.bundle(i)):
            e = loads(raw)
            if e["kind"] == "map.generation":
                return e
    return None


def open_map(opened: OpenedLog, hosts: Source, *, now: int | None = None, pointer: Source | None = None) -> MapView:
    """The current map generation, every byte checked against the log. pointer: where to read which generation is
    newest, when hosts lists places that may hold an older copy first (0.6.10). A generation's files never change,
    so they may come from any place."""
    entry = latest_entry(opened)
    if entry is None:
        raise MapError("the log has no check map yet")
    now = int(time.time()) if now is None else now
    try:
        hint = loads((pointer or hosts).get("map/latest.json", limit=NOTICE_LIMIT))
        gen = int(hint["generation"])
        notice = loads(hosts.get(f"map/{gen}/notice.json", limit=NOTICE_LIMIT))
        if digest_json(notice) != entry["digest"] and gen > 1:
            # A host can be one generation ahead of the log a check trusts: the registry logs a new map, and the
            # witnesses cosign it some minutes later. Hosts keep the generation before, so use that one.
            try:
                before = loads(hosts.get(f"map/{gen - 1}/notice.json", limit=NOTICE_LIMIT))
            except FileNotFoundError:
                before = None
            if isinstance(before, dict) and digest_json(before) == entry["digest"]:
                gen, notice = gen - 1, before
    except (FileNotFoundError, ValueError, KeyError, TypeError) as exc:
        raise MapError(f"no host served the current map: {exc}") from exc
    if digest_json(notice) != entry["digest"]:
        raise MapError("the host's map is not the one the log names as current (old, or changed)")
    if notice.get("generation") != gen or gen < 1:
        raise MapError("the host serves the map under another generation number")
    if notice.get("expires", 0) < now:
        raise MapError("the current map has expired: the registry has not published a new one in time")
    if notice.get("token_bytes") != TOKEN_BYTES or notice.get("format") not in sealmap.FORMATS:
        raise MapError("unsupported map format: a newer grantstamp may read it")
    shares, common = notice.get("shares"), notice.get("common_owners")
    if not isinstance(shares, dict) or sorted(shares) != sorted(sealmap.layers_of(notice["format"])) or \
            not all(isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 1000 for v in shares.values()) or \
            not isinstance(common, int) or isinstance(common, bool) or common < 2:
        raise MapError("the notice does not say how its records open")
    raw = {}
    sizes = notice.get("sizes")
    if sorted(notice.get("digests", {})) != sorted(NOTICE_DOCS) or not isinstance(sizes, dict) \
            or sorted(sizes) != sorted(NOTICE_DOCS) \
            or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in sizes.values()) \
            or not all(isinstance(v, str) for v in notice["digests"].values()):
        raise MapError("the notice does not describe the map's files")
    for name in DOCS:
        want = notice["digests"][name]
        data = hosts.get(f"map/{gen}/{name}", limit=sizes[name])
        if _sha(data) != want:
            raise MapError(f"map file {name} does not match the logged notice")
        raw[name] = data
    try:
        index = loads(raw["index.json"])
        files, stamps = sealmap.decode_files(raw[sealmap.FILE_DOC]), sealmap.decode_stamps(raw[sealmap.STAMP_DOC])
        if not isinstance(index, list) or not all(isinstance(t, str) and len(t) == 2 * TOKEN_BYTES for t in index):
            raise ValueError("an index of tokens")
    except ValueError as exc:
        raise MapError(f"the map's files cannot be read: {exc}") from None
    if len(files) != notice.get("files") or len(stamps) != notice.get("stamps"):
        raise MapError("the map's records do not add up to its notice")
    roots = notice.get("records")   # so that one record can later be shown by a path alone (0.7)
    if not isinstance(roots, dict) or roots.get("files_root") != sealmap.records_root(files).hex() \
            or roots.get("stamps_root") != sealmap.records_root(stamps).hex():
        raise MapError("the notice's roots over the records are not the map's")
    size, root = notice["map"]["size"], note._unb64(notice["map"]["root"])
    tiles = tlog.TileTree(size, lambda p: hosts.get(f"map/{gen}/{p}", limit=TILE_LIMIT), root)
    try:
        tiles.tree()
    except ValueError as exc:
        raise MapError(f"the map's tiles do not add up to the logged root: {exc}") from exc
    if not isinstance(index, list) or len(index) != (size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH \
            or index != sorted(set(index)):
        raise MapError("the map index has the wrong length or is not in order")
    return MapView(gen, notice, files, stamps, index, hosts, tiles, raw)


@dataclass
class Opened:
    """What a check's features opened in a sealed map."""
    holders: dict[str, list[int]]          # token -> the handles of the files its entry names
    files: dict[int, dict[str, Any]]       # handle -> the file's record, for the files that opened
    stamps: dict[int, dict[str, Any]]      # stamp handle -> the stamp's record, for the stamps that opened
    markers: dict[str, int]                # token of a marker -> the stamp handle its entry names
    common: set[str] = field(default_factory=set)   # tokens of features the registry holds but ignores
    salts: dict[tuple[int, str], bytes] = field(default_factory=dict)   # (handle, token) -> the leaf's salt, masked
    record_keys: dict[int, int] = field(default_factory=dict)   # handle -> the key its record opened with

    def salt(self, handle: int, token: str, layer: str) -> bytes | None:
        """The salt of the file's leaf for the feature behind this token, unmasked, or None if not known."""
        masked, key = self.salts.get((handle, token)), self.record_keys.get(handle)
        if masked is None or key is None:
            return None
        return sealmap.mask(masked, key, layer, bytes.fromhex(token))


def open_entries(view: MapView, found: dict[str, bytes], outputs: dict[str, bytes], layers: dict[str, str],
                 markers: set[str] = frozenset()) -> Opened:   # type: ignore[assignment]
    """Open the entries a check found, then every file record whose key they rebuild, then those files' stamp
    records, and the stamps found by their markers (docs/design/0.7-sealed-map.md, A check through hosts).

    outputs: token -> the function's whole output, kept from the token service's answer. layers: token -> its
    layer. markers: the tokens a check asked for as markers. An item names a stamp when its handle's top bit is
    set: it counts only for a token asked as a marker, and an item that names a file only for any other. An
    entry the check found but cannot open is an error in the map, which the log holds."""
    gen, kid, need = view.generation, str(view.notice["key_id"]), view.notice["shares"]
    holders: dict[str, list[int]] = {}
    exact: dict[int, list[int]] = {}
    shares: dict[tuple[int, str], dict[int, int]] = {}
    stamp_keys: dict[int, list[bytes]] = {}
    marker_of: dict[str, int] = {}
    common: set[str] = set()
    salts: dict[tuple[int, str], bytes] = {}
    for tok, sealed in sorted(found.items()):
        try:
            items = sealmap.decode_entry(sealmap.unseal(sealmap.entry_keys(outputs[tok], gen),
                                                        sealmap.context(kid, gen, "entry", tok), sealed))
        except (KeyError, ValueError) as exc:
            raise MapError(f"the map's entry for token {tok} does not open: {exc}") from None
        stamp_items = [(h & ~sealmap.STAMP_ITEM, v) for h, v, _s in items if h & sealmap.STAMP_ITEM]
        for h, _v, masked in items:
            if not h & sealmap.STAMP_ITEM:
                salts[(h, tok)] = masked
        items = [(h, v) for h, v, _s in items if not h & sealmap.STAMP_ITEM]
        if tok in markers:
            if len(stamp_items) == 1:
                marker_of[tok] = stamp_items[0][0]
                stamp_keys.setdefault(stamp_items[0][0], []).append(stamp_items[0][1])
            continue
        if not items:   # held by too many owners or files to say anything: it opens nothing
            if not stamp_items:
                common.add(tok)
            continue
        holders[tok] = [h for h, _v in items]
        layer = layers[tok]
        for h, v in items:
            if layer == "exact":
                exact.setdefault(h, []).append(sealmap.value_int(v))
            else:
                shares.setdefault((h, layer), {})[sealmap.x_of(bytes.fromhex(tok))] = sealmap.value_int(v)
    candidates: dict[int, set[int]] = {h: set(ks) for h, ks in exact.items()}
    for (h, layer), points in sorted(shares.items()):
        if len(points) >= need[layer]:
            ordered = sorted(points.items())
            base = ordered[:need[layer]]
            key = sealmap.recover(base)
            if any(sealmap.at(base, x) != y for x, y in ordered[need[layer]:]):
                raise MapError(f"the map's shares for file {h} do not agree")   # every share lies on one line
            candidates.setdefault(h, set()).add(key)
    files: dict[int, dict[str, Any]] = {}
    record_keys: dict[int, int] = {}
    for h, keys in sorted(candidates.items()):
        if not 0 <= h < len(view.files):
            raise MapError("a map entry names a file the map does not have")
        if len(keys) != 1:
            raise MapError(f"the map gives file {h} two record keys")
        key = keys.pop() % oprf.ORDER
        try:
            files[h] = sealmap.decode_file_record(sealmap.unseal(
                sealmap.file_keys(key, gen), sealmap.context(kid, gen, "file", str(h)), view.files[h]),
                view.notice["format"])
            record_keys[h] = key
        except sealmap.SealedError as exc:   # a key the map gave, or as many shares as open a record: it must open
            raise MapError(f"the map's record of file {h} does not open with the key the map gives for it: {exc}") from None
    for rec in files.values():
        stamp_keys.setdefault(rec["stamp"], []).append(rec["stamp_key"])
    stamps: dict[int, dict[str, Any]] = {}
    for sh, keys in sorted(stamp_keys.items()):
        if not 0 <= sh < len(view.stamps):
            raise MapError("the map names a stamp it does not have")
        if len(set(keys)) != 1:
            raise MapError(f"the map gives stamp {sh} two keys")
        try:
            stamps[sh] = sealmap.decode_stamp_record(sealmap.unseal(
                sealmap.stamp_keys(keys[0], gen), sealmap.context(kid, gen, "stamp", str(sh)), view.stamps[sh]),
                view.notice["format"])
        except sealmap.SealedError as exc:
            raise MapError(f"the map's stamp record {sh} does not open with the key the map gives for it: {exc}") from None
    if len({st["name"] for st in stamps.values()}) != len(stamps):
        raise MapError("the map names two stamps alike")
    return Opened(holders, files, stamps, marker_of, common, salts, record_keys)


def features(bundle: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"exact": [], **{n: [] for n in SIM_LAYERS}}
    for e in bundle.get("files", []):
        out["exact"].append(str(e["sha256"]).lower())
        for n in SIM_LAYERS:
            out[n] += [str(h).lower() for h in (e.get(n) or {}).get("h", [])]
    return {k: sorted(set(v)) for k, v in out.items()}


def get_tokens(registry: str, epoch: int, feats: dict[str, list[str]], http: httpx.Client,
               token_key: bytes | None = None) -> dict[str, list[str]]:
    return ask_tokens(registry, epoch, feats, http, token_key=token_key)["tokens"]


def feature_bytes(layer: str, text: str) -> bytes:
    """A feature as the token service works on it: SHA-256 for exact, a 64-bit value for the rest."""
    raw = bytes.fromhex(text)
    if len(raw) != (32 if layer == "exact" else 8):
        raise ValueError(f"bad {layer} feature")
    return raw


def padded(n: int) -> int:
    """How many elements a client sends for n features of one layer: a power of two, at least PADDED_AT_LEAST, also
    for a layer with none. The token service sees only this, so a count cannot match the size of one registered
    file and say which file was checked (0.7 design, Section 5)."""
    return max(PADDED_AT_LEAST, 1 << (n - 1).bit_length()) if n > 1 else PADDED_AT_LEAST


def plan(counts: dict[str, int]) -> list[dict[str, tuple[int, int, int]]]:
    """The calls a client makes for so many features of each layer. In each call, for each layer: the features
    it carries, from start to end, and how many elements it sends. A layer's count is padded first, then split
    into parts of BLINDED_PER_CALL, so every part of a large layer is full. Parts go into calls whole."""
    if BLINDED_PER_CALL & (BLINDED_PER_CALL - 1) or not PADDED_AT_LEAST <= BLINDED_PER_CALL:
        raise ValueError("BLINDED_PER_CALL must be a power of two, at least PADDED_AT_LEAST")
    calls: list[dict[str, tuple[int, int, int]]] = []
    call: dict[str, tuple[int, int, int]] = {}
    used = 0
    for layer, n in counts.items():
        total = padded(n)
        for start in range(0, total, BLINDED_PER_CALL):
            size = min(BLINDED_PER_CALL, total - start)
            if call and used + size > BLINDED_PER_CALL:
                calls.append(call)
                call, used = {}, 0
            call[layer] = (min(start, n), min(start + size, n), size)
            used += size
    if call:
        calls.append(call)
    return calls


def _answer(http: httpx.Client, url: str, body: dict[str, Any]) -> dict[str, Any]:
    """The token service's answer to one call, read no further than an answer can be, as loads reads JSON. Its
    current map generation must be a number, as the answer passes it on."""
    with http.stream("POST", url, json=body) as r:
        raise_for_status(r)
        raw = bytearray()
        for part in r.iter_bytes():
            raw += part
            if len(raw) > TOKEN_ANSWER_LIMIT:
                raise MapError("the token service answered with more than an answer can be")
    try:
        answer = loads(bytes(raw))
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise MapError("the token service did not answer with an object")
    gen = answer.get("generation")
    if gen is not None and (not isinstance(gen, int) or isinstance(gen, bool)):
        raise MapError("the token service named its current map with something other than a number")
    return answer


def ask_tokens(registry: str, epoch: int, feats: dict[str, list[str]], http: httpx.Client, *,
               token_key: bytes | None = None, key_generation: int | None = None) -> dict[str, Any]:
    """The registry's answer: tokens, the key id they were made with, and its current map generation.

    With a token key, taken from a map notice that the log holds, the features go blinded (0.7). The token
    service never sees them, and each layer's answer must come with a proof that this very key made it. So a
    service cannot answer with another key, even one with the same short id. Without a key, as for maps from
    before 0.7, the features go as they are. key_generation: for a map of an earlier key, which the service answers
    for blinded features only, a few at a time (0.7)."""
    if token_key is None:
        answer = _answer(http, registry.rstrip("/") + "/v1/tokens", {"epoch": epoch, **feats})
        got = answer.get("tokens")
        if not isinstance(got, dict) or any(len(got.get(layer) or []) != len(values) for layer, values in feats.items()):
            raise MapError("the token service answered with the wrong number of tokens")
        return answer
    try:
        key_id = maptokens.key_id(oprf.element(token_key))
    except ValueError:
        raise MapError("the map's notice names a token key that is not one") from None
    tokens: dict[str, list[str]] = {layer: [] for layer in feats}
    outputs: dict[str, list[str]] = {layer: [] for layer in feats}
    answer: dict[str, Any] = {}
    for call in plan({layer: len(values) for layer, values in feats.items()}):
        states = {}
        for layer, (start, end, size) in call.items():   # padding: features of the right size that match nothing
            inputs = [feature_bytes(layer, v) for v in feats[layer][start:end]]
            inputs += [secrets.token_bytes(32 if layer == "exact" else 8) for _ in range(size - len(inputs))]
            states[layer] = oprf.blind(inputs, maptokens.info(layer, epoch), token_key)
        body: dict[str, Any] = {"epoch": epoch, "blinded": {layer: [e.hex() for e in st.elements]
                                                            for layer, st in states.items()}}
        if key_generation is not None:
            body["key_generation"] = key_generation
        answer = _answer(http, registry.rstrip("/") + "/v1/tokens", body)
        if answer.get("key_id") != key_id:
            raise MapError("the token service used a key other than the one the map was made with")
        for layer, st in states.items():
            try:
                out = oprf.finalize(st, [bytes.fromhex(x) for x in answer["evaluated"][layer]],
                                    bytes.fromhex(answer["proofs"][layer]))
            except (KeyError, TypeError, ValueError) as exc:   # a proof that does not hold is a ValueError too
                raise MapError(f"the token service's answer for {layer} does not hold: {exc}") from None
            start, end, _ = call[layer]
            tokens[layer] += [maptokens.token(o).hex() for o in out[:end - start]]
            outputs[layer] += [o.hex() for o in out[:end - start]]   # the rest opens the entry filed under the token
    return {**{k: v for k, v in answer.items() if k not in ("evaluated", "proofs")}, "tokens": tokens,
            "outputs": outputs}


def copy_generation(view: MapView, dest: str | Path) -> int:
    """Copy a verified generation into a mirror folder. Returns the number of files written."""
    dest = Path(dest)
    gdir = dest / "map" / str(view.generation)
    n = 0
    files = ["notice.json", *view.notice["digests"]]
    size = view.notice["map"]["size"]
    files += [tlog.tile_path(lv, i, w) for lv, i, w in tlog.tile_paths(size)]
    files += [tlog.tile_path("entries", i, tlog.tile_width(0, i, size))
              for i in range((size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH)]
    index = view.openings()     # so view.raw holds the index too, checked
    for name in files:          # only bytes that were checked are written
        target = gdir / name
        if not target.is_file():
            if name == "notice.json":
                data = canonical_json(view.notice)
            elif name in view.raw:
                data = view.raw[name]
            elif name.startswith("tile/entries/"):
                data = view._checked_bundle(int(tlog.parse_tile_path(name)[1]))[0]
            else:
                lv, i, w = tlog.parse_tile_path(name)
                data = b"".join(view.tiles.subtree(int(lv) * tlog.TILE_HEIGHT, i * tlog.TILE_WIDTH + k) for k in range(w))
            _write_atomic(target, data)
            n += 1
    week = dest / "map" / sealmap.OPEN_DIR / str(view.notice["epoch"])
    for name, (digest, length) in index.items():   # this week's opening data, each file as the index lists it
        target = week / name
        if target.is_file() and target.stat().st_size == length and _sha(target.read_bytes()) == "sha256:" + digest:
            continue
        _write_atomic(target, view.opening_file(name))
        n += 1
    _write_atomic(dest / "map" / "latest.json", json.dumps({"generation": view.generation}).encode())
    kept = []
    for old in (dest / "map").iterdir():   # keep the current generation and the one before it
        if old.is_dir() and old.name.isdigit() and int(old.name) < view.generation - 1:
            shutil.rmtree(old)
        elif old.is_dir() and old.name.isdigit():
            try:
                kept.append(int(json.loads((old / "notice.json").read_bytes())["epoch"]))
            except (OSError, ValueError, KeyError, TypeError):
                continue
    weeks = dest / "map" / sealmap.OPEN_DIR
    for old in weeks.iterdir() if weeks.is_dir() and kept else ():   # and the weeks of opening data they list
        if old.is_dir() and old.name.isdigit() and int(old.name) < min(kept):
            shutil.rmtree(old)
    return n


def copies(hosts: Source, path: str, limit: int, skip: set[str] = frozenset()) -> Iterator[tuple[str, bytes]]:
    """Each place's copy of a file in turn, with the place, for a caller that checks each: a place that fails, or
    that the caller skips, is passed over."""
    for base in hosts.where:
        if base in skip:
            continue
        try:
            data = hosts._one(base, path, limit=limit)
        except (httpx.HTTPError, OSError):
            continue
        if data is not None:
            yield base, data


def fetch_checked(hosts: Source, path: str, digest: str, length: int) -> bytes | None:
    """An immutable file from the first place that has it exactly as logged: its SHA-256 and length. A place
    that fails, or serves other bytes, is passed over for the next."""
    for base in hosts.where:
        try:
            data = hosts._one(base, path, limit=length)
        except (httpx.HTTPError, OSError):
            continue
        if data is not None and len(data) == length and _sha(data) == digest:
            return data
    return None


# ---------------------------------------------------------------- openings (0.7, Sections 3 and 4)
COMMIT_KINDS = ("stamp.commit", "stamp.roots")    # entries that hold an upload's commitment, with public payloads
UPLOAD_KINDS = ("stamp.registered", "stamp.files")
PAYLOADS_LIMIT = 64 << 20


def _entry_at(opened: OpenedLog, seq: int) -> dict[str, Any]:
    """One log entry, checked against the signed tree."""
    if not 0 < seq <= opened.checkpoint.size:
        raise MapError(f"entry {seq} is not in the log as signed")
    one = getattr(opened, "entry", None)   # a log read for a proof gives one entry, and needs of its bundle only that
    try:
        if one is not None:
            e = one(seq)
        else:
            e = loads(opened.bundle((seq - 1) // tlog.TILE_WIDTH)[(seq - 1) % tlog.TILE_WIDTH])
    except (LogError, ValueError, IndexError, FileNotFoundError) as exc:
        raise MapError(f"entry {seq} cannot be read: {exc}") from None
    if not isinstance(e, dict) or e.get("seq") != seq:
        raise MapError(f"entry {seq} is not where the log puts it")
    return e


def _payload(places: Source, seq: int, digest: str) -> Any:
    """An entry's public payload, from the first place whose copy is exactly what the log holds: a mirror's
    payload file for the entry's tile, or the registry's route."""
    tile = (seq - 1) // tlog.TILE_WIDTH
    for base in places.where:
        for path in (f"payloads/{tile}.json", f"v1/log/commits?after={seq - 1}&limit=1"):
            try:
                raw = places._one(base, path, limit=PAYLOADS_LIMIT)
                got = loads(raw) if raw else None
            except (httpx.HTTPError, OSError, ValueError):
                continue
            if isinstance(got, dict) and isinstance(got.get("commits"), list):   # the registry's answer
                got = {str(c.get("seq")): c.get("payload") for c in got["commits"] if isinstance(c, dict)}
            p = got.get(str(seq)) if isinstance(got, dict) else None
            if isinstance(p, dict) and digest_json(p) == digest:
                return p
    raise MapError(f"no place served the payload of entry {seq} as the log holds it")


def logged_commitment(opened: OpenedLog, places: Source | None, seq: int, payload: Any = None) -> dict[str, Any]:
    """The commitment that entry seq holds, and the upload it is for, all as the signed log holds them: its root,
    its count of parts, the upload's entry, and the subject both entries name. A "stamp.roots" entry is its own
    upload. A "stamp.commit" entry names an upload of the same subject before it. payload: the entry's payload as
    a proof carries it, which must be exactly what the log holds, in place of reading it from places."""
    e = _entry_at(opened, seq)
    if e.get("kind") not in COMMIT_KINDS:
        raise MapError(f"entry {seq} holds no upload's commitment")
    if payload is not None:
        if not isinstance(payload, dict) or digest_json(payload) != e.get("digest"):
            raise MapError(f"the payload given for entry {seq} is not the one the log holds")
        p = payload
    elif places is None:
        raise MapError(f"no place to read the payload of entry {seq} from")
    else:
        p = _payload(places, seq, str(e.get("digest")))
    c = p.get("commit") if isinstance(p.get("commit"), dict) else {}
    root, parts = c.get("root"), c.get("parts")
    if not (isinstance(root, str) and len(root) == 64 and all(ch in "0123456789abcdef" for ch in root)
            and isinstance(parts, int) and not isinstance(parts, bool) and parts > 0):
        raise MapError(f"entry {seq} holds no commitment that can be read")
    upload = seq
    if e["kind"] == "stamp.commit":
        upload = p.get("upload")
        if not isinstance(upload, int) or isinstance(upload, bool) or not 0 < upload < seq:
            raise MapError(f"entry {seq} names no upload before it")
        u = _entry_at(opened, upload)
        if u.get("kind") not in UPLOAD_KINDS or same_stamp(u.get("subject"), e.get("subject")) is None:
            raise MapError(f"entry {seq} names an entry that is no upload of the same stamp")
    # An upload logs its commitment in the very next entry. One logged later, such as for an upload from before
    # 0.7, shows the commitment only from its own entry on: as the earlier of two uploads, it dates from there.
    moved = p.get("moved", False) is not False   # an import of a stamp that moved here: its files are older
    return {"root": root, "parts": parts, "upload": upload, "entry": seq, "subject": canonical_subject(e.get("subject")),
            "kind": e["kind"], "dates_from": upload if seq in (upload, upload + 1) else seq, "moved": moved,
            "payload": p}


def canonical_subject(subject: Any) -> str:
    """A stamp as the log names it, whether it was listed or not when an entry was logged: an unlisted stamp is
    named by the SHA-256 of its id, so both forms come to that."""
    s = str(subject)
    return s if s.startswith("sha256:") else "sha256:" + hashlib.sha256(s.encode()).hexdigest()


def same_stamp(a: Any, b: Any) -> str | None:
    """The canonical subject both name, or None if they name different stamps."""
    ca, cb = canonical_subject(a), canonical_subject(b)
    return ca if ca == cb else None


def matched_features(sealed: Opened, feats: dict[str, list[str]], toks: dict[str, list[str]]) -> dict[int, list[tuple[str, str, str]]]:
    """For each file whose record opened, the check's own features that its entries named: (token, layer, value)."""
    by_tok = {t: (layer, v) for layer in toks for v, t in zip(feats.get(layer, []), toks[layer])}
    out: dict[int, list[tuple[str, str, str]]] = {}
    for tok, handles in sealed.holders.items():
        if tok not in by_tok:
            continue
        layer, v = by_tok[tok]
        for h in handles:
            if h in sealed.files:
                out.setdefault(h, []).append((tok, layer, v))
    return out


def open_leaves(view: MapView, sealed: Opened, matched: dict[int, list[tuple[str, str, str]]],
                commitment: Callable[[bytes, int], dict[str, Any]], *, portable: bool = False) -> dict[str, Any]:
    """Open the leaves a check matched, file by file, under each file's upload commitment (0.7).

    matched: handle -> [(token, layer, value)], the features the check computed from its own files and found in
    entries that name that file, its exact hash among them (matched_features). commitment(log id, entry) gives
    the commitment entry the file's record names, as the signed log holds it (logged_commitment), or raises
    MapError. Each file's head and the pages its leaves are in come from hosts, and open only with the key the
    file's record holds. What grading uses must be what the record says, and must stay under the cap.

    Which stamp an upload belongs to: for a listed stamp, the record's name must be the stamp the commitment
    entry names. An unlisted stamp is known in the map only by an alias, which cannot be tied to the log, so
    its opening names the stamp only as the log does ("subject"), and the caller must not take it as the alias's.
    Two records that name one place in one upload open nothing.

    Returns {"files": {handle: its upload, the entry its date counts from, whether it came with a stamp that
    moved here, and the opened leaves}, "errors": {handle: why not}}. portable: each opened leaf also comes as
    an opening that its upload's commitment alone checks (commit.portable), with the commitment entry's payload,
    for a proof to carry."""
    files: dict[int, dict[str, Any]] = {}
    errors: dict[int, str] = {}
    places: dict[tuple[bytes, int, int], list[int]] = {}
    for h, rec in sealed.files.items():
        up = rec.get("upload")
        if up:
            places.setdefault((up["log"], up["entry"], up["place"]), []).append(h)
    for h, feats in sorted(matched.items()):
        rec = sealed.files.get(h)
        up = rec.get("upload") if rec else None
        if not up:
            errors[h] = "its record names no upload whose leaves can be opened"
            continue
        try:
            if len(places[(up["log"], up["entry"], up["place"])]) > 1:
                raise MapError("two records name the same place in one upload")
            logged = commitment(up["log"], up["entry"])
            st = sealed.stamps.get(rec["stamp"])
            if st is None:
                raise MapError("its stamp's record did not open")
            listed = bool(st.get("listed"))
            if listed and same_stamp(st.get("name"), logged.get("subject")) is None:
                raise MapError("its commitment entry names another stamp")
            key, place = up["key"], up["place"]
            head = loads(view.open_opening(key, "head"))
            if not isinstance(head, dict) or head.get("file") != place or not isinstance(head.get("layers"), dict):
                raise MapError("its opening data is for another file")
            pages: dict[tuple[str, int], bytes] = {}
            leaves = []
            for tok, layer, value in sorted(set(feats)):
                cl = commit.FILE if layer == "exact" else layer
                salt = sealed.salt(h, tok, layer)
                hl = head["layers"].get(cl)
                if salt is None or not isinstance(hl, dict) or not isinstance(hl.get("n"), int) \
                        or isinstance(hl.get("n"), bool):
                    raise MapError(f"its opening data does not cover a feature it matched in {layer}")
                meta = hl.get("meta")
                if cl != commit.FILE and (not isinstance(meta, dict) or
                                          (meta.get("s"), meta.get("k")) != tuple(rec["layers"].get(cl, (None, None)))):
                    raise MapError(f"its commitment grades {layer} with numbers other than its record's")
                j = commit.find_page(hl, commit.leaf(place, cl, value, salt))
                if (cl, j) not in pages:
                    raw = view.open_opening(key, f"page {cl} {j}")
                    here = commit.HASH_BYTES * min(commit.PAGE, hl["n"] - j * commit.PAGE)
                    if here <= 0 or any(raw[here:]):
                        raise MapError("a page that holds more than its head counts")
                    pages[(cl, j)] = raw[:here]
                got = commit.check_paged(hl, j, pages[(cl, j)], file=place, layer=cl, value=value, salt_=salt,
                                         logged=logged)
                if portable:
                    got["opening"] = commit.portable(hl, j, pages[(cl, j)], file=place, layer=cl, value=value,
                                                     salt_=salt)
                leaves.append(got)
        except (MapError, sealmap.SealedError, commit.OpeningError, ValueError, KeyError, TypeError,
                OverflowError) as exc:
            errors[h] = str(exc)[:300]
            continue
        files[h] = {"log": up["log"].hex(), "entry": up["entry"], "upload": logged["upload"],
                    "dates_from": logged["dates_from"], "subject": logged["subject"], "place": place,
                    "stamp": st["name"] if listed else None, "kind": logged["kind"], "moved": logged["moved"],
                    "leaves": leaves, **({"payload": logged["payload"]} if portable else {})}
    return {"files": files, "errors": errors}


# ---------------------------------------------------------------- first maps (0.7, docs/design/0.7-order-proofs.md)
FIRST_MAPS_FORMAT = "grantstamp.first-maps/1"
TOKEN_KEY_KIND = "token.key"


def _doc_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def check_notice(notice: Any) -> None:
    """What a sealed map's notice must hold for a client to read it, whenever it was made: the format, the
    shares and common owners, the files its digests cover and their lengths, and its roots over records."""
    if not isinstance(notice, dict) or notice.get("format") not in sealmap.FORMATS \
            or notice.get("token_bytes") != TOKEN_BYTES:
        raise MapError("a notice of a format this grantstamp does not read")
    shares, common, sizes, digests = (notice.get(k) for k in ("shares", "common_owners", "sizes", "digests"))
    if not isinstance(shares, dict) or sorted(shares) != sorted(sealmap.layers_of(notice["format"])) or \
            not all(isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 1000 for v in shares.values()) or \
            not isinstance(common, int) or isinstance(common, bool) or common < 2:
        raise MapError("the notice does not say how its records open")
    if not isinstance(digests, dict) or sorted(digests) != sorted(NOTICE_DOCS) or not isinstance(sizes, dict) \
            or sorted(sizes) != sorted(NOTICE_DOCS) \
            or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in sizes.values()):
        raise MapError("the notice does not describe the map's files")
    roots = notice.get("records")
    if not isinstance(roots, dict) or not all(isinstance(roots.get(k), str) and len(roots[k]) == 64
                                               for k in ("files_root", "stamps_root")):
        raise MapError("the notice holds no roots over its records")


FIRST_MAPS_PAGE = 50   # documents the registry's route gives at a time


def first_map_docs(opened: OpenedLog, places: Source, after: int) -> Iterator[tuple[int, dict[str, Any]]]:
    """As first_map_copies, without the place."""
    for seq, _base, doc in first_map_copies(opened, places, after):
        yield seq, doc


def first_map_copies(opened: OpenedLog, places: Source, after: int) -> Iterator[tuple[int, str, dict[str, Any]]]:
    """The first-map documents of the map generations logged after entry `after`, oldest first, and for each, every
    place's copy in turn, with the place: mirrors' files first, then the registry's route, read 50 documents at a
    time. A copy counts only if it is for its entry and holds the notice the entry logs, if any. So a place that
    serves a wrong or empty copy hides nothing that another place serves: the caller tries the next copy."""
    tiles: dict[tuple[str, int], dict[str, Any] | None] = {}
    routed: dict[str, dict[int, Any]] = {}

    def from_file(base: str, tile: int, seq: int) -> Any:
        if (base, tile) not in tiles:
            try:
                raw = places._one(base, f"first-maps/{tile}.json", limit=PAYLOADS_LIMIT)
                got = loads(raw) if raw else None
            except (httpx.HTTPError, OSError, ValueError):
                got = None
            tiles[(base, tile)] = got if isinstance(got, dict) else None
        return (tiles[(base, tile)] or {}).get(str(seq))

    def from_route(base: str, seq: int) -> Any:
        if not base.startswith(("https://", "http://")):
            return None   # a folder has no routes
        held = routed.setdefault(base, {})
        if seq not in held:
            got = None
            for per_page in (FIRST_MAPS_PAGE, 1):   # a page too long to read: its documents one at a time
                try:
                    raw = places._one(base, f"v1/log/first-maps?after={seq - 1}&limit={per_page}", limit=PAYLOADS_LIMIT)
                    got = loads(raw) if raw else None
                    break
                except OSError:
                    continue
                except (httpx.HTTPError, ValueError):
                    break
            held[seq] = None   # asked: not asked again whatever came back
            for x in (got or {}).get("first_maps") or [] if isinstance(got, dict) else []:
                if isinstance(x, dict) and isinstance(x.get("seq"), int) and x["seq"] >= seq:
                    held[x["seq"]] = x.get("doc")
        return held.get(seq)

    for e in opened.entries(after):
        if e.get("kind") != "map.generation":
            continue
        tile = (e["seq"] - 1) // tlog.TILE_WIDTH
        for base in places.where:
            d = from_file(base, tile, e["seq"])
            if d is None:
                d = from_route(base, e["seq"])
            if not (isinstance(d, dict) and d.get("format") == FIRST_MAPS_FORMAT and d.get("map_entry") == e["seq"]):
                continue
            if "notice" in d and digest_json(d["notice"]) != e.get("digest"):
                continue
            yield e["seq"], base, d


def open_entry_evidence(notice: dict[str, Any], index: list[str], ev: dict[str, Any], tok: bytes,
                        out: bytes) -> dict[str, Any]:
    """What one map's entry for a file's exact hash held, from evidence alone, as a check of that map would have
    read it (0.7). ev holds the entry's leaf with its path under the map's root, and the records it names and their
    stamps' records, each with its path under the notice's roots: {"leaf", "data", "path", "records": [{"handle",
    "sealed", "path"}], "stamps": [the same]}. tok and out: the hash's token in the map's week and key, and the rest
    of its output, from the token service.

    The leaf must be filed under the token, sit under the map's root, and be in the bundle a lookup by that token
    reads. It must open with the output, name each file once and no stamp, and give keys below the group's order.
    Every record it names must be in the evidence, sit under the files root and open with the key the entry gives.
    Each of their stamps' records must be in the evidence too, and no other, sit under the stamps root and open
    with the one key its files give. Returns {"items": [(handle, value)], "files": {handle: record},
    "stamps": {handle: record}}. Raises MapError, ValueError or KeyError."""
    gen, kid = int(notice["generation"]), str(notice["key_id"])
    size, root = int(notice["map"]["size"]), note._unb64(notice["map"]["root"])
    files_root = bytes.fromhex(notice["records"]["files_root"])
    stamps_root = bytes.fromhex(notice["records"]["stamps_root"])
    i, leaf = int(ev["leaf"]), bytes.fromhex(ev["data"])
    if leaf[:TOKEN_BYTES] != tok:
        raise MapError("the evidence's entry is filed under another token than this file's hash")
    if not tlog.verify_inclusion(i, size, tlog.leaf_hash(leaf), [bytes.fromhex(p) for p in ev["path"]], root):
        raise MapError("the evidence's entry is not in the map")
    if bisect.bisect_right(index, tok.hex()) - 1 != i // tlog.TILE_WIDTH:
        raise MapError("the entry is not where a lookup in that map looks for it")
    items = sealmap.decode_entry(sealmap.unseal(sealmap.entry_keys(out, gen),
                                                sealmap.context(kid, gen, "entry", tok.hex()), leaf[TOKEN_BYTES:]))
    records = {int(r["handle"]): r for r in ev["records"]}
    handles = [h for h, _v, _s in items]
    if not items or any(h & sealmap.STAMP_ITEM for h in handles) or len(set(handles)) != len(handles) \
            or set(handles) != set(records) or len(records) != len(ev["records"]) \
            or any(sealmap.value_int(v) >= oprf.ORDER for _h, v, _s in items):
        raise MapError("an entry that a check would refuse, or that names other files than the evidence shows")
    files: dict[int, dict[str, Any]] = {}
    for h, v, _salt in items:
        sealed = bytes.fromhex(records[h]["sealed"])
        if not sealmap.check_record(sealed, h, int(notice["files"]), [bytes.fromhex(p) for p in records[h]["path"]],
                                    files_root):
            raise MapError("a record that is not in the map")
        files[h] = sealmap.decode_file_record(sealmap.unseal(sealmap.file_keys(sealmap.value_int(v), gen),
                                                             sealmap.context(kid, gen, "file", str(h)), sealed),
                                              notice["format"])
    keys: dict[int, set[int]] = {}
    for rec in files.values():
        keys.setdefault(rec["stamp"], set()).add(rec["stamp_key"])
    given = {int(x["handle"]): x for x in ev["stamps"]}
    if set(given) != set(keys) or len(given) != len(ev["stamps"]) or any(len(k) != 1 for k in keys.values()):
        raise MapError("the evidence's stamp records are not those of the files the entry names, under one key each")
    stamps: dict[int, dict[str, Any]] = {}
    for sh, (key,) in sorted(keys.items()):
        sealed = bytes.fromhex(given[sh]["sealed"])
        if not sealmap.check_record(sealed, sh, int(notice["stamps"]), [bytes.fromhex(p) for p in given[sh]["path"]],
                                    stamps_root):
            raise MapError("the stamp's record is not in the map")
        stamps[sh] = sealmap.decode_stamp_record(sealmap.unseal(sealmap.stamp_keys(key, gen),
                                                                sealmap.context(kid, gen, "stamp", str(sh)), sealed),
                                                 notice["format"])
    if len({st["name"] for st in stamps.values()}) != len(stamps):
        raise MapError("the map names two stamps alike")   # as open_entries refuses it
    return {"items": [(h, v) for h, v, _s in items], "files": files, "stamps": stamps}


def check_bundle(notice: dict[str, Any], index: list[str], ev: dict[str, Any], bundle: str) -> None:
    """That the bundle a lookup by the evidence's token reads is one a check accepts, as MapView._checked_bundle
    checks it: its leaves in order, each long enough to hold an entry, within its place in the index, the
    evidence's leaf among them. The evidence's path, rebuilt from the bundle's leaves for the part within it, ties
    the whole bundle to the map's root: a bundle is one node of the map's tree. Raises MapError."""
    size = int(notice["map"]["size"])
    i = int(ev["leaf"])
    b, j = divmod(i, tlog.TILE_WIDTH)
    try:
        raw = tlog.decode_bundle(bytes.fromhex(bundle))
    except ValueError as exc:
        raise MapError(f"the evidence's bundle cannot be read: {exc}") from None
    if len(raw) != tlog.tile_width(0, b, size) or not 0 <= j < len(raw) or raw[j] != bytes.fromhex(ev["data"]):
        raise MapError("the evidence's bundle is not the one its leaf is in")
    lower = tlog.MemoryTree(tlog.leaf_hash(x) for x in raw).at().inclusion_proof(j)
    if [bytes.fromhex(p) for p in ev["path"][:len(lower)]] != lower:
        raise MapError("the evidence's bundle is not the one its path goes through")
    if any(len(x) < TOKEN_BYTES + sealmap.SEALED_EXTRA for x in raw):
        raise MapError("a leaf of the evidence's bundle is too short to hold an entry")
    toks = [x[:TOKEN_BYTES].hex() for x in raw]
    if toks != sorted(set(toks)) or toks[0] != index[b] or (b + 1 < len(index) and toks[-1] >= index[b + 1]):
        raise MapError("the evidence's bundle is not in order, or not where the index puts it")


def _logged_map(opened: OpenedLog, m: int, notice: Any, index: Any, shares: dict[str, int] | None = None) -> None:
    """That entry m of the log is a map generation whose notice this is, one a client reads, logged within the time
    the notice gives, under the token key the log held then (a check then used no other), and that the index is
    the map's. Raises MapError."""
    e = _entry_at(opened, m)
    if e.get("kind") != "map.generation" or digest_json(notice) != e.get("digest"):
        raise MapError("the evidence's notice is not the one the log holds at its entry")
    check_notice(notice)
    if not int(notice["made"]) <= int(e["ts"]) < int(notice["expires"]):
        raise MapError("a map logged outside the time its notice gives")
    key_at = None
    for x in opened.entries():
        if x["seq"] >= m:
            break
        if x.get("kind") == TOKEN_KEY_KIND:
            key_at = x.get("subject")
    if key_at != str(notice["key_id"]):
        raise MapError("a map made with a token key the log did not hold then")
    if not isinstance(index, list) or _sha(_doc_json(index)) != notice["digests"]["index.json"]:
        raise MapError("the evidence's index is not the map's")
    size = int(notice["map"]["size"])   # what open_map and a check refuse in a map, they refuse here too
    if not all(isinstance(t, str) and len(t) == 2 * TOKEN_BYTES and all(c in "0123456789abcdef" for c in t)
               for t in index) or len(index) != (size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH \
            or index != sorted(set(index)):
        raise MapError("the map's index has the wrong length or is not in order")
    try:
        key_id = maptokens.key_id(oprf.element(bytes.fromhex(notice["tokens"]["key"])))
    except (KeyError, TypeError, ValueError):
        raise MapError("the map's notice names a token key that is not one") from None
    if key_id != notice["key_id"]:
        raise MapError("the map's notice names a key id that is not its token key's")
    if shares is not None and notice["shares"] != sealmap.held_shares(shares, notice["format"]):
        raise MapError("the map's thresholds are not the ones this grantstamp grades with")


def check_held(held: dict[str, Any], opened: OpenedLog, sha256: str,
               token: Callable[[dict[str, Any], str], tuple[bytes, bytes]],
               shares: dict[str, int] | None = None) -> dict[str, Any]:
    """Who held a file's exact hash in a map a check read, from evidence alone (0.7): the map generation the log
    holds at held["map_entry"], read as a check of it would read it, the bundle a lookup by the hash's token reads,
    and its entry for the token with the records it names (open_entry_evidence). opened: the registry's log,
    opened under its pinned policy. token and shares as for check_first_map. Returns {"map_entry", "generation",
    "items", "files", "stamps"}. Raises MapError."""
    try:
        m, notice = int(held["map_entry"]), held["notice"]
        _logged_map(opened, m, notice, held.get("index"), shares)
        tok, out = token(notice, sha256)
        got = open_entry_evidence(notice, held["index"], held, tok, out)
        check_bundle(notice, held["index"], held, held["bundle"])
    except MapError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, LogError, sealmap.SealedError) as exc:
        raise MapError(f"evidence of who held the file that does not hold: {exc}") from None
    return {"map_entry": m, "generation": int(notice["generation"]), **got}


def entry_evidence(view: MapView, tok: str) -> dict[str, Any] | None:
    """The evidence of a map's entry for one token, for a proof to carry: its leaf with its path under the map's
    root, and the records it names and their stamps' records, each with its path. None when the map holds no
    entry for it. What open_entry_evidence reads."""
    b = bisect.bisect_right(view.index, tok) - 1
    if b < 0:
        return None
    leaves = view._bundle(b)
    at = next((j for j, (t, _sealed) in enumerate(leaves) if t == tok), None)
    if at is None:
        return None
    i = b * tlog.TILE_WIDTH + at
    data = bytes.fromhex(tok) + leaves[at][1]
    bundle = tlog.encode_bundle([bytes.fromhex(t) + sealed for t, sealed in leaves])
    return {"leaf": i, "data": data.hex(), "path": [p.hex() for p in view.tiles.tree().inclusion_proof(i)],
            "bundle": bundle.hex()}


def with_records(ev: dict[str, Any], view: MapView, handles: list[int], stamps: list[int]) -> dict[str, Any]:
    """ev with the sealed records of these files and stamps, each with its path under the notice's roots."""
    files_tree = tlog.MemoryTree(tlog.leaf_hash(x) for x in view.files).at()
    stamps_tree = tlog.MemoryTree(tlog.leaf_hash(x) for x in view.stamps).at()
    return {**ev,
            "records": [{"handle": h, "sealed": view.files[h].hex(),
                         "path": [p.hex() for p in files_tree.inclusion_proof(h)]} for h in sorted(handles)],
            "stamps": [{"handle": sh, "sealed": view.stamps[sh].hex(),
                        "path": [p.hex() for p in stamps_tree.inclusion_proof(sh)]} for sh in sorted(stamps)]}


def _copies(x: Any) -> list[str]:
    """The copies a merged document holds of one piece: places may serve different bytes under one name."""
    return [x] if isinstance(x, str) else [y for y in x if isinstance(y, str)] if isinstance(x, list) else []


def _first_map_body(body: dict[str, Any], doc: dict[str, Any], notice: dict[str, Any], opened: OpenedLog,
                    stamp_id: str, commit_entry: int, place: int, tok: bytes, out: bytes) -> str:
    """The checks of one opened piece of first-map evidence. Returns the bundle that held."""
    if body.get("commit_entry") != commit_entry or body.get("stamp_id") != stamp_id or place not in body["places"]:
        raise MapError("the evidence is for another upload, stamp or file")
    sh = int(body["stamp"]["handle"])
    got = open_entry_evidence(notice, doc["index"], {**body, "stamps": [body["stamp"]]}, tok, out)
    if set(got["stamps"]) != {sh}:
        raise MapError("the hash was held by another stamp in that map")
    log_id = sealmap.log_id(opened.checkpoint.origin)
    mine = [rec for rec in got["files"].values() if rec["upload"]
            and (rec["upload"]["log"], rec["upload"]["entry"], rec["upload"]["place"]) == (log_id, commit_entry, place)]
    if len(mine) != 1:
        raise MapError("no single record in that map names this file's upload and place, under one stamp key")
    st = got["stamps"][sh]
    if not (st["listed"] and st["status"] == "active" and st["exclusive"] and st["name"] == stamp_id):
        raise MapError("in that map the stamp was not this one, listed, active and exclusive")
    why = MapError("the document does not hold the bundle the evidence's leaf is in")
    for bundle in _copies((doc.get("bundles") or {}).get(str(int(body["leaf"]) // tlog.TILE_WIDTH))):
        try:
            check_bundle(notice, doc["index"], body, bundle)
            return bundle
        except MapError as exc:
            why = exc
    raise why


def check_first_map(doc: dict[str, Any], opened: OpenedLog, sha256: str, *, stamp_id: str, commit_entry: int,
                    place: int, token: Callable[[dict[str, Any], str], tuple[bytes, bytes]],
                    shares: dict[str, int] | None = None) -> dict[str, Any]:
    """Check that the map generation a first-map document belongs to let checks find a listed stamp's claim on a
    file, by its exact hash, from that map alone, as a check then would have read it (docs/design/0.7-order-proofs.md).

    doc: the document of the generation's entry M. opened: the stamp's log, opened under its pinned policy.
    sha256: the hash of the verifier's own file. stamp_id, commit_entry, place: the stamp, its upload's commitment
    entry and the file's place in it, as the file's opening showed them. token(notice, sha256) gives the hash's
    token and output in the map's week and key, asked of the token service blinded. shares: the thresholds this
    grantstamp grades with, which the map's must be. A merged document may hold several copies of a piece, and
    any one that holds will do. Returns M, from which the upload dates, the generation, when the map was made and
    expires, and the evidence and bundle that held. Raises MapError when the evidence does not hold."""
    try:
        if doc.get("format") != FIRST_MAPS_FORMAT or commit_entry not in doc.get("uploads", []):
            raise MapError("no first-map evidence for this upload in that map")
        m, notice = doc["map_entry"], doc["notice"]
        _logged_map(opened, m, notice, doc.get("index"), shares)
        c = _entry_at(opened, commit_entry)
        if c.get("kind") not in COMMIT_KINDS or same_stamp(c.get("subject"), stamp_id) is None or not m > commit_entry:
            raise MapError("the commitment entry is not this stamp's, or comes after the map")
        gen = int(notice["generation"])
        tok, out = token(notice, sha256)
        name = sealmap.first_map_name(out, gen, commit_entry)
        why = MapError("no first-map evidence for this file in that map")
        for blob in _copies((doc.get("blobs") or {}).get(name)):
            try:
                body = loads(sealmap.open_first_map(out, gen, name, bytes.fromhex(blob)))
                bundle = _first_map_body(body, doc, notice, opened, stamp_id, commit_entry, place, tok, out)
            except MapError as exc:
                why = exc
                continue
            except (ValueError, TypeError, KeyError) as exc:   # a copy that does not read: the next may
                why = MapError(f"first-map evidence that does not read: {exc}")
                continue
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError, sealmap.SealedError) as exc:
                why = MapError(f"first-map evidence that does not hold: {exc}")
                continue
            return {"map_entry": m, "generation": gen, "made": int(notice["made"]), "expires": int(notice["expires"]),
                    "blob": blob, "bundle": bundle, "leaf": int(body["leaf"])}
        raise why
    except MapError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, LogError, sealmap.SealedError) as exc:
        raise MapError(f"first-map evidence that does not hold: {exc}") from None


def token_in(registry: str, http: httpx.Client) -> Callable[[dict[str, Any], str], tuple[bytes, bytes]]:
    """A token callback for check_first_map: the hash's token and output in a notice's week and key, asked of the
    registry's token service blinded, with its proof checked against the key the notice names."""
    def ask(notice: dict[str, Any], sha256: str) -> tuple[bytes, bytes]:
        t = notice.get("tokens") or {}
        got = ask_tokens(registry, int(notice["epoch"]), {"exact": [sha256]}, http, token_key=bytes.fromhex(t["key"]),
                         key_generation=int(t["key_generation"]))
        return bytes.fromhex(got["tokens"]["exact"][0]), bytes.fromhex(got["outputs"]["exact"][0])
    return ask
