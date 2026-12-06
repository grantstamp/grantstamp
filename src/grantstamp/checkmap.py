# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The check map, read from untrusted hosts and verified against the witnessed log.

The registry publishes the map (see grantstamp_server.nodemap): blinded tokens of every registered
feature, sorted, in a Merkle tree, plus small JSON files, all committed to by a map.generation entry
in the transparency log. This module finds the current generation in a verified log, checks every
file a host serves against that entry, and looks tokens up with proof of presence or absence.
Mirrors use it to copy maps. grantstamp_server.nodecheck uses it to answer checks.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from . import note, tlog
from .mirror import LogError, OpenedLog, Source, _write_atomic
from .util import canonical_json, digest_json

TOKEN_BYTES = 16
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols")
WHOLE_MAP_BUNDLES = 64      # a map of up to this many bundles (16,384 tokens) is fetched whole by every check

DOCS = ("files.json", "index.json", "owners.json", "stamps.json")   # what a notice's digests cover

class MapError(LogError):
    """A host served something that does not match what the log commits to."""


@dataclass
class MapView:
    generation: int
    notice: dict[str, Any]
    files: list[dict[str, Any]]
    stamps: dict[str, Any]
    owners: dict[str, Any]
    index: list[str]
    source: Source
    tiles: tlog.TileTree
    raw: dict[str, bytes] = field(default_factory=dict)   # the exact bytes checked, by file name

    def _bundle(self, i: int) -> list[tuple[str, list[int]]]:
        return self._checked_bundle(i)[1]

    def _checked_bundle(self, i: int) -> tuple[bytes, list[tuple[str, list[int]]]]:
        """A bundle's bytes and leaves, after every check: in the tree, sorted, not overlapping."""
        size = self.notice["map"]["size"]
        width = tlog.tile_width(0, i, size)
        data = self.source.get(f"map/{self.generation}/" + tlog.tile_path("entries", i, width))
        raw = tlog.decode_bundle(data)
        if len(raw) != width:
            raise MapError(f"map bundle {i} has the wrong number of leaves")
        out = []
        for j, leaf in enumerate(raw):
            if tlog.leaf_hash(leaf) != self.tiles.subtree(0, i * tlog.TILE_WIDTH + j):
                raise MapError(f"map leaf {i * tlog.TILE_WIDTH + j} does not match the logged root")
            tok, refs = json.loads(leaf)
            out.append((tok, refs))
        toks = [t for t, _ in out]
        if toks != sorted(set(toks)) or toks[0] != self.index[i]:
            raise MapError(f"map bundle {i} is not in order")
        if i + 1 < len(self.index) and toks[-1] >= self.index[i + 1]:
            raise MapError(f"map bundle {i} overlaps the next one")   # else absence would not be proven
        if any(not isinstance(r, int) or not 0 <= r < len(self.files) for _t, refs in out for r in refs):
            raise MapError(f"map bundle {i} names a file the map does not have")
        return data, out

    def lookup(self, tokens: set[str]) -> dict[str, list[int]]:
        """token -> file references, for the tokens present. Every other token is proven absent: it falls
        inside a verified, sorted bundle without being in it (or before the first leaf).

        A small map is fetched whole, every bundle in order, whatever the tokens. So a host cannot tell which
        parts a check needed, and so which registered files it came near."""
        found: dict[str, list[int]] = {}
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
            e = json.loads(raw)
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
        hint = json.loads((pointer or hosts).get("map/latest.json"))
        gen = int(hint["generation"])
        notice = json.loads(hosts.get(f"map/{gen}/notice.json"))
        if digest_json(notice) != entry["digest"] and gen > 1:
            # A host can be one generation ahead of the log a check trusts: the registry logs a new map, and the
            # witnesses cosign it some minutes later. Hosts keep the generation before, so use that one.
            try:
                before = json.loads(hosts.get(f"map/{gen - 1}/notice.json"))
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
    if notice.get("token_bytes") != TOKEN_BYTES:
        raise MapError("unsupported map format")
    docs, raw = {}, {}
    if sorted(notice.get("digests", {})) != sorted(DOCS):
        raise MapError("the notice does not describe the map's files")
    for name, want in notice["digests"].items():
        data = hosts.get(f"map/{gen}/{name}")
        if _sha(data) != want:
            raise MapError(f"map file {name} does not match the logged notice")
        docs[name], raw[name] = json.loads(data), data
    size, root = notice["map"]["size"], note._unb64(notice["map"]["root"])
    tiles = tlog.TileTree(size, lambda p: hosts.get(f"map/{gen}/{p}"), root)
    try:
        tiles.tree()
    except ValueError as exc:
        raise MapError(f"the map's tiles do not add up to the logged root: {exc}") from exc
    index = docs["index.json"]
    if len(index) != (size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH or index != sorted(set(index)):
        raise MapError("the map index has the wrong length or is not in order")
    if any(f.get("stamp") not in docs["stamps.json"] for f in docs["files.json"]):
        raise MapError("the map names a file of a stamp it does not describe")
    return MapView(gen, notice, docs["files.json"], docs["stamps.json"], docs["owners.json"], docs["index.json"],
                   hosts, tiles, raw)


def features(bundle: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"exact": [], **{n: [] for n in SIM_LAYERS}}
    for e in bundle.get("files", []):
        out["exact"].append(str(e["sha256"]).lower())
        for n in SIM_LAYERS:
            out[n] += [str(h).lower() for h in (e.get(n) or {}).get("h", [])]
    return {k: sorted(set(v)) for k, v in out.items()}


def get_tokens(registry: str, epoch: int, feats: dict[str, list[str]], http: httpx.Client) -> dict[str, list[str]]:
    return ask_tokens(registry, epoch, feats, http)["tokens"]


def ask_tokens(registry: str, epoch: int, feats: dict[str, list[str]], http: httpx.Client) -> dict[str, Any]:
    """The registry's answer: tokens, the key id they were made with, and its current map generation."""
    r = http.post(registry.rstrip("/") + "/v1/tokens", json={"epoch": epoch, **feats})
    r.raise_for_status()
    answer = r.json()
    got = answer.get("tokens") or {}
    for layer, values in feats.items():
        if len(got.get(layer, [])) != len(values):
            raise MapError("the token service answered with the wrong number of tokens")
    return answer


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
    _write_atomic(dest / "map" / "latest.json", json.dumps({"generation": view.generation}).encode())
    for old in (dest / "map").iterdir():   # keep the current generation and the one before it
        if old.is_dir() and old.name.isdigit() and int(old.name) < view.generation - 1:
            shutil.rmtree(old)
    return n
