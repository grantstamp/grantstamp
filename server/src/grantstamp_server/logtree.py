# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""The transparency log as a tiled Merkle tree that anyone can mirror and nobody can quietly change.

The registry keeps its hash-chained log (version 0.3 clients still check it). The same entries are
also the leaves of an RFC 6962 Merkle tree, published the way c2sp.org/tlog-tiles describes:

    <public URL>/log/checkpoint               the tree size and root, signed by the registry and
                                              cosigned by witnesses
    <public URL>/log/tile/<L>/<N>[.p/<W>]     hashes, 256 to a tile
    <public URL>/log/tile/entries/<N>[...]    the entries themselves

Every file is static and immutable except the checkpoint, so a CDN or any mirror can serve them.
A client checks a mirror's checkpoint against the pinned registry key and the witness policy, then
checks every tile and entry against that checkpoint. A mirror can refuse to answer. It cannot lie.
"""

from __future__ import annotations

import base64
import logging
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from grantstamp import note, tlog
from grantstamp.util import canonical_json

logger = logging.getLogger("grantstamp.log")

LEAF_FIELDS = ("seq", "ts", "kind", "subject", "digest", "prev", "hash")
PUSH_EVERY = 600          # seconds between pushes to witnesses when nothing changed (they re-date their cosignature)
KEEP_SIZES = 48           # cosigned sizes kept per witness


def leaf_bytes(entry: dict[str, Any]) -> bytes:
    """A log entry as a leaf of the tree: its fixed fields as canonical JSON (never the salt)."""
    return canonical_json({k: entry[k] for k in LEAF_FIELDS})


def origin_for(public_url: str) -> str:
    u = urlparse(public_url)
    return (u.netloc + u.path).rstrip("/") + "/log"


def witness_policy(text: str) -> note.Policy:
    """Witnesses, groups and the quorum from settings. Lines may be separated by newlines or ';'."""
    text = (text or "").replace(";", "\n").strip()
    return note.Policy.parse(text + "\n" if text else "quorum none\n")


class LogTree:
    def __init__(self, store: Any, public_url: str, origin: str = "", witnesses: str = "", mirrors: str = ""):
        self.store = store
        self.public_url = public_url.rstrip("/")
        self.origin = origin or origin_for(public_url)
        self.signer = note.Signer(self.origin, note.SIG_ED25519, store.registry_key())
        self.policy = witness_policy(witnesses)
        self.policy.logs = [self.signer.verifier]
        self.policy.log_urls = {self.origin: self.public_url + "/log"}
        self.mirrors = [m.strip().rstrip("/") for m in (mirrors or "").replace(";", ",").split(",") if m.strip()]
        self._lock = threading.Lock()
        self._tree = tlog.MemoryTree()   # the hashes alone. The entries are in the database (0.7.8)
        self._pushed: dict[str, tuple[int, float]] = {}   # witness name -> (size pushed, when)
        self._pushing = threading.Lock()
        self.push_client: httpx.Client | None = None       # tests put a fake network here

    # ------------------------------------------------------------ the tree
    def sync(self) -> int:
        """Load entries appended since the last call. Returns the tree size."""
        with self._lock:
            while True:
                rows = self.store.log_entries(after=len(self._tree), limit=5000)
                if not rows:
                    return len(self._tree)
                for r in rows:
                    if r["seq"] != len(self._tree) + 1:
                        raise RuntimeError(f"log sequence gap at {r['seq']}")
                    self._tree.append(tlog.leaf_hash(leaf_bytes(r)))

    def size(self) -> int:
        return self.sync()

    def root(self, size: int) -> bytes:
        # loaded entries never change, so only a size beyond them needs the database. Before 0.6.9 every root
        # read the database: serving the checkpoint took one read for each cosignature kept, 96 by then
        if size > len(self._tree):
            self.sync()
        return self._tree.at(size).root()

    def checkpoint(self, size: int | None = None) -> note.Checkpoint:
        n = self.sync() if size is None else size
        return note.Checkpoint(self.origin, n, self.root(n))

    def signed(self, size: int | None = None) -> str:
        return note.sign_note(self.checkpoint(size).text, self.signer)

    def _holds(self, entries: int) -> int:
        """The tree's size, once it holds so many entries, if there are as many. One that holds them reads nothing."""
        return len(self._tree) if entries <= len(self._tree) else self.sync()

    def tile(self, level: int, index: int, width: int) -> bytes:
        n = self._holds((index * tlog.TILE_WIDTH + width) << (level * tlog.TILE_HEIGHT))
        if width > tlog.tile_width(level, index, n):
            raise KeyError("no such tile")
        return self._tree.tile(level, index, ((index * tlog.TILE_WIDTH + width) << (level * tlog.TILE_HEIGHT)))

    def bundle(self, index: int, width: int) -> bytes:
        start = index * tlog.TILE_WIDTH
        if width > tlog.tile_width(0, index, self._holds(start + width)):
            raise KeyError("no such bundle")
        return tlog.encode_bundle([leaf_bytes(r) for r in self.store.log_entries(after=start, limit=width)])

    def inclusion(self, seq: int, size: int | None = None) -> dict[str, Any]:
        n = self.sync() if size is None else size
        return {"index": seq - 1, "size": n,
                "proof": [base64.b64encode(h).decode() for h in self._tree.at(n).inclusion_proof(seq - 1)]}

    # ------------------------------------------------------------ witnesses
    def served(self) -> str:
        """The checkpoint to publish: the newest one the witness quorum has cosigned (or the newest,
        when no quorum is configured), with every cosignature the registry holds for it."""
        n = self.sync()
        rows = self.store.db.query("SELECT witness, size, root, ts, line FROM log_cosigs ORDER BY size DESC")
        names = {v.vkey: name for name, v in self.policy.witnesses.items()}
        by_size: dict[int, dict[str, str]] = {}
        for r in rows:
            if r["size"] <= n and r["witness"] in names and \
                    r["root"] == base64.b64encode(self.root(r["size"])).decode():
                by_size.setdefault(r["size"], {})[r["witness"]] = r["line"]
        if self.policy.quorum == "none":
            size = n
        else:
            good = [z for z, lines in by_size.items() if self.policy.satisfied({names[w] for w in lines})]
            size = max(good) if good else n
        return self.signed(size) + "".join(by_size.get(size, {}).values())

    def accept(self, cosigned_note: str) -> int:
        """Store witness cosignatures on one of this log's checkpoints. Returns how many were stored."""
        text, _ = note.verify_note(cosigned_note, [self.signer.verifier])
        cp = note.Checkpoint.parse(text)
        n = self.sync()
        if cp.origin != self.origin or cp.size > n or cp.root != self.root(cp.size):
            raise ValueError("that checkpoint is not one of this log's")
        lines = note.collect_cosignatures(cosigned_note, cp, list(self.policy.witnesses.values()))
        soon = int(time.time()) + 300
        lines = {k: v for k, v in lines.items() if v[0] <= soon}   # a cosignature dated in the future is not kept
        root = base64.b64encode(cp.root).decode()
        for vkey, (ts, line) in lines.items():
            self.store.db.execute(
                "INSERT INTO log_cosigs (witness, size, root, ts, line) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (witness, size) DO UPDATE SET ts = excluded.ts, line = excluded.line, root = excluded.root "
                "WHERE excluded.ts > log_cosigs.ts", (vkey, cp.size, root, ts, line))
            self.store.db.execute(
                "DELETE FROM log_cosigs WHERE witness = ? AND size NOT IN "
                "(SELECT size FROM log_cosigs WHERE witness = ? ORDER BY size DESC LIMIT ?)", (vkey, vkey, KEEP_SIZES))
        return len(lines)

    def push(self, client: httpx.Client | None = None) -> dict[str, str]:
        """Send the newest checkpoint to every witness with a URL (c2sp.org/tlog-witness add-checkpoint)."""
        explicit = client is not None
        if not self._pushing.acquire(timeout=60 if explicit else 0):   # the sweep never waits; a caller may
            return {}
        try:
            n = self.sync()
            out: dict[str, str] = {}
            client = client or self.push_client
            own = client is None
            client = client or httpx.Client(timeout=20)
            try:
                for name, url in self.policy.witness_urls.items():
                    last = self._pushed.get(name)
                    if last and last[0] == n and time.time() - last[1] < PUSH_EVERY:
                        continue
                    out[name] = self._push_one(client, name, url.rstrip("/"), n)
            finally:
                if own:
                    client.close()
            return out
        finally:
            self._pushing.release()

    def _push_one(self, client: httpx.Client, name: str, url: str, n: int) -> str:
        v = self.policy.witnesses[name]
        row = self.store.db.one("SELECT MAX(size) AS size FROM log_cosigs WHERE witness = ?", (v.vkey,))
        old = int(row["size"] or 0) if row else 0
        signed = self.signed(n)
        for _attempt in range(2):
            proof = self._tree.at(n).consistency_proof(old) if old <= n else []
            body = f"old {old}\n" + "".join(base64.b64encode(h).decode() + "\n" for h in proof) + "\n" + signed
            try:
                r = client.post(url + "/add-checkpoint", content=body.encode())
            except httpx.HTTPError as exc:
                logger.warning("witness %s unreachable: %s", name, exc)
                return "unreachable"
            if r.status_code == 409 and r.text.strip().isdigit() and int(r.text.strip()) != old:
                old = int(r.text.strip())  # the witness has seen a different size: prove from that one
                if old > n:
                    logger.error("witness %s claims size %s, larger than the log (%s)", name, old, n)
                    return "ahead of the log"
                continue
            if r.status_code != 200:
                logger.warning("witness %s answered %s: %s", name, r.status_code, r.text[:200])
                return f"refused ({r.status_code})"
            try:
                stored = self.accept(signed + r.text)
            except ValueError as exc:
                logger.warning("witness %s returned an unusable cosignature: %s", name, exc)
                return "bad cosignature"
            self._pushed[name] = (n, time.time())
            return "cosigned" if stored else "no cosignature from the expected key"
        return "conflict"

    # ------------------------------------------------------------ what clients pin
    def policy_text(self) -> str:
        return self.policy.text()

    def describe(self) -> dict[str, Any]:
        return {"origin": self.origin, "vkey": self.signer.verifier.vkey,
                "prefixes": [self.public_url + "/log", *self.mirrors], "policy": "/v1/log/policy",
                "witnesses": {n: v.vkey for n, v in self.policy.witnesses.items()}, "quorum": self.policy.quorum}
