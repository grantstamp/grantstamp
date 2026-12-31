# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Data access for the registry: owners, keys, domains, agents, stamps, files,
features, events, alerts, the transparency log, revocations and disputes."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import zlib
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from grantstamp import brand, claims, commit, tlog
from grantstamp.crypto import (bare_jwk, generate_key, jwk_to_public_key, jws_sign, private_key_from_pem,
                               private_key_to_pem, public_jwk, thumbprint)
from grantstamp.fingerprint.image import bands as dhash_bands
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import canonical_json, digest_json, i64_to_u64, iso, new_id, now, sha256_hex
from grantstamp.fingerprint.background import filter_layer
from .atrest import INDEXED, SEALED, AtRest, SealError
from .bundles import numbers
from .db import Database, Lookup, Resting

logger = logging.getLogger("grantstamp")

# What was checked about who stands behind an owner account, strongest first, and how a stamp page says it.
LEVELS = ("publisher", "identity", "operator", "attested", "account")
LEVEL_LABEL = {
    "publisher": "Publisher proven with a code-signing certificate",
    "identity": "Identity verified through LinkedIn",
    "operator": "Identity checked by the registry operator",
    "attested": "Identity checked by another registry, not by this one",
    "account": "A LinkedIn sign-in stands behind this account. Identity not checked.",
}
PUBLIC_NAME_LEVELS = ("publisher", "operator")  # names the registry checked; LinkedIn names stay private


# Log entries about people get a random salt, so a digest cannot be used to confirm a guess. "public": the
# salt is published with the entry while what it covers is public; "private": the registry keeps it.
def private_subject(subject: str) -> str:
    """How the log names a stamp while it is unlisted: by the SHA-256 of its id. The public log then
    cannot be used to find unlisted stamps, and anyone who has the id can still find their entries."""
    return "sha256:" + sha256_hex(subject.encode())


SALTED_KINDS = {"owner.created": "public", "owner.identity": "public", "owner.contact": "public",
                "owner.updated": "public", "owner.key_replaced": "public", "dispute.answered": "private",
                "dispute.appealed": "private"}


# stamp entries whose payload is kept beside the log (log_openings). The payloads hold nothing that is
# not public in the stamp's record. Owner entries are salted instead, so they can be made unlinkable.
# A beacon's payload is Bitcoin's block headers, public too.
OPENED_KINDS = frozenset({"stamp.registered", "stamp.files", "stamp.attested", "stamp.policy", "stamp.status",
                          "stamp.listing", "registry.arbiters", "bitcoin.beacon", "stamp.roots", "token.key",
                          "registries.root", "registries.list", "stamp.commit", "stamp.disclaimed"})
REGISTRIES_KINDS = ("registries.root", "registries.list")   # the project's signed list of registries (0.7)
UPLOAD_KINDS = frozenset({"stamp.registered", "stamp.files"})   # a beacon goes right before each of these
COMMIT_KIND = "stamp.commit"   # an upload's commitment in an entry of its own, with a public payload (0.7)
COMMIT_KINDS = (COMMIT_KIND, "stamp.roots")   # "stamp.roots" is its own upload: files committed later


def feature_rows(e: dict[str, Any]) -> dict[int, Any]:
    """The features stored for one uploaded file: layer id -> its features as an int64 array, the bits of each as a
    signed number. Recipe features, the similarity layers without background features, and the image hash's bands.
    Each once, however often the upload listed it: a feature listed twenty times is still one feature."""
    rows: dict[int, Any] = {}

    def keep(layer: str, hashes: Any) -> None:
        if len(hashes):
            rows[LAYER_IDS[layer]] = np.unique(hashes).view(np.int64)
    own = [numbers(lay["h"]) for lay in (e.get("recipes") or {}).values()]
    if own:   # features are salted with the recipe's digest by whoever computed them
        keep("recipe", np.concatenate(own))
    for name in SIM_LAYER_NAMES:
        lay = e.get(name)
        if lay:
            keep(name, filter_layer(name, numbers(lay["h"])))   # its background removed at once (twelfth review)
    if e.get("dhash"):
        from .matching import informative  # here: matching imports this module

        # A flat image's hash counts for nothing, and its bands would find only such hashes (0.7.7 review). Bands
        # an older release stored stay: their uploads' commitments hold them, and matching passes over them.
        if informative(e["dhash"]):
            keep("dhash", np.array(dhash_bands(e["dhash"]), dtype=np.uint64))
    return rows


class _Values:
    """Stored features as the texts that leaves hold (commit.feature_value), made as they are asked for, so that a
    file's layers are not all held as texts at once (0.7.8)."""

    def __init__(self, features: Any) -> None:
        self.features = features   # int64, the bits of each feature as a signed number

    def __iter__(self) -> Iterator[str]:
        for lo in range(0, len(self.features), 5000):
            digits = self.features[lo:lo + 5000].astype(">i8").tobytes().hex()
            yield from (digits[i:i + 16] for i in range(0, len(digits), 16))


def parts_of(sha256: str, dhash: str | None, features: dict[int, Any],
             meta: dict[str, dict[str, Any]]) -> dict[str, "commit.Part"]:
    """What one file's leaves hold: its SHA-256, its whole image hash, and each stored feature by layer, as
    feature_rows() gives them, with what grading uses from each layer."""
    values: dict[str, Iterable[str]] = {commit.FILE: [sha256.lower()]}
    if dhash:
        values[commit.IMAGE] = [format(int(dhash, 16), "016x")]
    values.update({LAYER_NAMES[layer]: _Values(h) for layer, h in features.items()})
    return {layer: (vs, meta.get(layer, {})) for layer, vs in values.items()}


def file_parts(e: dict[str, Any]) -> dict[str, "commit.Part"]:
    """What one uploaded file commits to, from the request alone, as the registry will store it."""
    meta = {name: {"s": int(e[name]["s"]), "k": len(e[name]["h"])} for name in SIM_LAYER_NAMES if e.get(name)}
    if e.get("recipes"):
        meta["recipe"] = {"recipes": {rid: [int(lay["s"]), len(lay["h"])] for rid, lay in sorted(e["recipes"].items())}}
    return parts_of(str(e["sha256"]), e.get("dhash"), feature_rows(e), meta)


def closed_in(kept: str | None) -> dict[int, commit.Closed]:
    """What an upload's row keeps of its files that were let go of, by their places in the upload (0.7.10)."""
    return {int(i): commit.Closed(bytes.fromhex(tops[k:k + 64]) for k in range(0, len(tops), 64))
            for i, tops in json.loads(kept or "{}").items()}


def fair_share(has: Iterable[int], most: int) -> int:
    """The largest share that each may keep, so that all together keep at most so many: those who have less than it keep
    what they have, and leave the rest to the others."""
    some = sorted(has)
    for i, n in enumerate(some):
        if n * (len(some) - i) > most:
            return most // (len(some) - i)
        most -= n
    return some[-1] if some else 0


def salted_digest(payload: Any, salt: str | None) -> str:
    return digest_json(payload if salt is None else {"payload": payload, "salt": salt})


def identity_level(provider: str, categories: list[str]) -> str:
    if provider == "attested":  # what a peer registry checked, carried here by the owner: never more than that
        return "attested"
    if provider == "publisher":
        return "publisher"
    if provider == "operator":
        return "operator"
    return "identity" if "IDENTITY" in categories else "account"


LAYER_IDS = {"chunks": 1, "strings": 2, "winnow": 3, "dhash": 4, "symbols": 5, "recipe": 6, "prose": 7}
LAYER_NAMES = {v: k for k, v in LAYER_IDS.items()}
# The features of a layer that files hold. The + keeps the layer out of the choice of an index: SQLite took the one on
# (layer, h), and read all of the layer to find 20 files.
_BY_FILE = Lookup("feats", "h", "file_id", "+layer = ?")
SIM_LAYER_NAMES = ("chunks", "strings", "winnow", "symbols", "prose")   # prose since 0.7.5
# each similarity layer's sampling rate and feature count, as a file's row holds them
LAYER_COLUMNS = ", ".join(f"{n}_s, {n}_k" for n in SIM_LAYER_NAMES)
FEATURE_SUM = "COALESCE(SUM(" + " + ".join(f"COALESCE({n}_k, 0)" for n in SIM_LAYER_NAMES) + "), 0) AS n"
# What a file, an image's hash and a stamp count as in the quotas, besides their features. Through 0.7.7 only features
# counted, so a registry took any number of files without one. In the database a feature takes some 87 bytes with its
# index, a file some 400, the four bands of an image's hash as much as four features, and a stamp with its entries,
# claims and commitment some 5,000 (0.7.8)
FILE_FEATURES, IMAGE_FEATURES, STAMP_FEATURES = 5, 4, 50


def counted(files: list[dict[str, Any]]) -> int:
    """What the files of an upload count as in the quotas, in features (Store._held)."""
    return sum(FILE_FEATURES + (IMAGE_FEATURES if e.get("dhash") else 0) +
               sum(len(e[k]["h"]) for k in SIM_LAYER_NAMES if e.get(k)) +
               sum(len(lay["h"]) for lay in (e.get("recipes") or {}).values()) for e in files)


LOG_GENESIS = "0" * 64
LOG_LOCK = 0x67736C6F67   # what a process holds in Postgres while it adds to the log (0.7.8)
EVIDENCE_LOCK = 0x6773657669   # and while it drops or withdraws first-map evidence, after LOG_LOCK if it takes both
LISTS_LOCK = 0x67736C73   # and while it changes who lists a file, or whom that asks: before any other of these (0.7.10)
LOG_PAGE = 1000           # entries of the log that are read at once, for an answer that can hold very many (0.7.8)
WAITING_DOMAINS = 100     # domains of one owner that wait to be proven (0.7.8)
CHECK_ALERTS = ("match", "probing")   # alerts about checks. One check can make thousands, so others go first
# What the operator, an arbiter or a date decided about an owner's stamps or keys. These are few, and some must be
# answered in days, so they go before all others (0.7.8)
RULINGS = ("notice", "lapsed", "decided", "appealed", "appeal_decided", "recovery-approved", "key-replaced")
KIND_RANK = f"CASE WHEN kind IN {RULINGS} THEN 0 WHEN kind IN {CHECK_ALERTS} THEN 2 ELSE 1 END"
ALERTS_LISTED = 100   # of each kind, the newest, so that no kind hides another (0.7.8)
# What owners are told of the lists of others changes once in so many seconds, for all of them together. It is done with
# the lists in parts of about so many rows, and at most so many owners are asked at once (Store.renew_lists, 0.7.10)
WEEK, ROWS_AT_ONCE, ASKED_AT_ONCE = 7 * 86400, 20_000, 500
# The files of an owner's questions that one answer looks at, and the stamps that one answer names for an owner's files,
# each file by itself (0.7.10)
QUESTIONS_READ, CLAIMS_LISTED = 1000, 5000
LET_GO = 2   # files.third_party of a file that its owner let go of: it carries no claim, as one signed by others
# How many files' features are read at once to let go of them, and how often it is tried when something changes the
# same stamp meanwhile (Store.closing, 0.7.10)
CLOSED_AT_ONCE, CLOSE_TRIES = 1000, 5
# The cases that hold what an owner takes out of a stamp meanwhile (Store.bar)
HOLDING = ("noticed", "answered", "appealed", "upheld", "lapsed")
UNTOLD = "untold"   # the note of a request to recover a key that log and owner hear of once it is proven (0.7.8)
LOGHEAD_TYP = "grantstamp-loghead+jws"
RECEIPT_TYP = "grantstamp-receipt+jws"


@dataclass(frozen=True)
class Closing:
    """What letting go of some files of a stamp does, worked out beforehand (Store.closing)."""

    rows: dict[int, int | None]   # the rows that claim them, each with the entry of its upload
    before: dict[int, int]        # by upload: how long the text is that it kept of its files until now
    kept: dict[int, str]          # and the text that it keeps from then on


# A file whose bytes can be a copy of another's: of 1 KiB or more (matching.MIN_EXACT_BYTES), and no third-party file
_CAN_COPY = "{f}.size >= 1024 AND COALESCE({f}.third_party, 0) = 0"
# Of a question (q) to an owner about a file: the other owners who list it, as this one may know (s), and whether a live
# stamp of the owner claims it
_LISTED = "s.sha256 = q.sha256 AND s.shown = 1 AND s.owner_id <> q.owner_id"
_CLAIMED = ("EXISTS (SELECT 1 FROM files f JOIN stamps d ON d.id = f.stamp_id WHERE f.sha256 = q.sha256 AND f.owner_id "
            f"= q.owner_id AND d.status IN ('active', 'conflict') AND {_CAN_COPY.format(f='f')})")
# In a DELETE of questions: those about files that no stamp of the owner holds any more, but for one that is withdrawn
_CLAIMS_NO_MORE = ("NOT EXISTS (SELECT 1 FROM files f JOIN stamps d ON d.id = f.stamp_id WHERE f.sha256 = "
                   "questions.sha256 AND f.owner_id = questions.owner_id AND COALESCE(f.third_party, 0) = 0 AND "
                   "d.status <> 'withdrawn')")


class NoRegistryKey(RuntimeError):
    """The database holds no registry key, and none was given."""


class Contents(Sequence[dict[str, Any]]):
    """Contents that a stamp and other owners' files hold, each once, in the order that the stamp got them. Each reads
    as an upload holds a file: a hash, a size, and for a signed-only file its key. ``place``: where each stands first
    among all of the stamp's files, as its owner numbers them. A stamp can hold hundreds of thousands, and they take
    some 60 bytes each here, where the file as a dict takes 500 (0.7.8)."""

    def __init__(self, batches: Iterable[Sequence[Any]]) -> None:
        sha, size, key, place = bytearray(), array("q"), array("i"), array("q")
        keys: dict[str, int] = {}
        for rows in batches:
            rows = [r for r in rows if re.fullmatch("[0-9a-f]{64}", r["sha256"])]   # other text is a copy of nothing
            sha += bytes.fromhex("".join(r["sha256"] for r in rows))
            size.extend(int(r["size"]) for r in rows)
            key.extend(keys.setdefault(r["cond_key"], len(keys)) if r["cond_key"] else -1 for r in rows)
            place.extend(int(r["place"]) for r in rows)
        o = np.argsort(np.array(place, dtype=np.int64))
        self.sha, self.size, self.key = np.frombuffer(sha, dtype="V32")[o], np.array(size)[o], np.array(key)[o]
        self.place = np.array(place, dtype=np.int64)[o]
        self.keys = [{"key": k} for k in keys]   # one object for each, however many files it signed

    def __len__(self) -> int:
        return len(self.sha)

    def __getitem__(self, i: Any) -> Any:
        if isinstance(i, slice):
            return [self[x] for x in range(*i.indices(len(self)))]
        f = {"sha256": self.sha[i].tobytes().hex(), "size": int(self.size[i])}
        if self.key[i] >= 0:
            f["signed_by"] = f["signed_reported"] = self.keys[self.key[i]]
        return f

    def digest(self) -> str:
        """grantstamp.util.digest_json() of {"files": these}, some at a time."""
        h = hashlib.sha256(b'{"files":[')
        for i in range(0, len(self), 5000):
            h.update((b"," if i else b"") + canonical_json(self[i:i + 5000])[1:-1])
        h.update(b"]}")
        return h.hexdigest()


def _parts(ids: list[str], size: int = 500) -> list[list[str]]:
    """ids in parts small enough for one IN (...) each."""
    return [ids[i:i + size] for i in range(0, len(ids), size)]


def _marks(part: list[str]) -> str:
    return ", ".join("?" * len(part))

class Store:
    def __init__(self, db: Database, registry_key_pem: str | None = None, *, make_key: bool = True):
        """make_key: whether a database with no registry key gets one, as on a registry's first start. Operator
        commands pass False. They never make a key, since a key made there would seal what the registry cannot
        open, and they never seal anything before the registry itself has, with the key it checked."""
        self.db = db
        self._registry_key_pem = registry_key_pem
        self._make_key = make_key
        self._registry_key: Ed25519PrivateKey | None = None
        self._at_rest: AtRest | None = None
        self._secret: bytes | None = None
        self._daily: tuple[str, bytes] | None = None
        self.domain_min_age = 90 * 86400  # seconds; set from Settings.domain_min_age_days
        self.added: Counter[str] = Counter()   # rows that checks added to a table since trim_checks()
        self.before_upload: Callable[[], None] | None = None   # logs a beacon (beacons.py), when it is on
        self.after_append: Callable[[], None] | None = None   # told once a new entry is committed (edge.py reads it)

    # ------------------------------------------------------------ meta / keys
    def meta_get(self, k: str) -> str | None:
        row = self.db.one("SELECT v FROM meta WHERE k = ?", (k,))
        return row["v"] if row else None

    def meta_set(self, k: str, v: str) -> None:
        self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (k, v))

    def registry_key(self, pem_override: str | None = None) -> Ed25519PrivateKey:
        if self._registry_key is None:
            pem_override = pem_override or self._registry_key_pem
            if pem_override:
                self._registry_key = private_key_from_pem(pem_override)
            else:
                pem = self.meta_get("registry_key_pem")
                if pem is None:
                    if not self._make_key or self.meta_get("at_rest_check") is not None:   # a key sealed it before
                        raise NoRegistryKey("this database holds no registry key. Set GRANTSTAMP_REGISTRY_KEY to the "
                                            "key the registry runs with")
                    key = generate_key()
                    self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING",
                                    ("registry_key_pem", private_key_to_pem(key).decode()))
                    pem = self.meta_get("registry_key_pem")
                self._registry_key = private_key_from_pem(pem)  # type: ignore[arg-type]
        return self._registry_key

    def at_rest(self) -> AtRest:
        """What seals private data in this database, with a key from the registry key. It first opens the value
        that the registry sealed at its first start with sealing, so that another registry key stops here, before
        it seals anything the registry could not open, or fails to open what the registry sealed."""
        if self._at_rest is None:
            seal = AtRest(self.registry_key())
            check = self.meta_get("at_rest_check")
            if check is None and not self._make_key:
                raise SealError("the registry has not sealed this database yet. Start it once with this version "
                                "first: operator commands then follow the key it was started with")
            if check is not None:
                try:
                    seal.open(check, field="check", row="registry")
                except SealError as exc:
                    raise SealError("this database was sealed with another registry key. Run the registry, and "
                                    "its operator commands, with the key it was started with "
                                    "(GRANTSTAMP_REGISTRY_KEY)") from exc
            self._at_rest = seal
        return self._at_rest

    def _kept_sealed(self, value: str | None, field: str, row: str, *, check: bool) -> str | None:
        """A value as it should be kept: sealed. With check, a value that only looks sealed, but does not open with
        the key that the check value proved right, is plain text from before sealing, and is sealed too."""
        seal = self.at_rest()
        if not value or not isinstance(value, str):
            return value
        if seal.is_sealed(value):
            if not check:
                return value
            try:
                seal.open(value, field=field, row=row)
                return value
            except SealError:
                pass
        return seal.seal(value, field=field, row=row)

    def keep_less(self, *, compact: bool = False) -> dict[str, int]:
        """Seal what is kept at rest and drop file paths. Runs at every start, and in the sweep, so it also catches
        rows that a registry before 0.6.7 wrote while a deploy ran both. It first checks that the registry key opens
        what an earlier start sealed, so a registry started with another key stops here, before it could seal
        anything twice or send alerts it cannot read.

        The first run looks at every row. Later runs look only at rows not yet sealed. compact: after the first
        run changed anything, rewrite the tables, so that the plain values it replaced leave no copy in the
        database's free space."""
        seal = self.at_rest()                     # another registry key stops here
        if self.meta_get("at_rest_check") is None:
            self.meta_set("at_rest_check", seal.seal("grantstamp", field="check", row="registry") or "")
        done = {"paths": 0, "owners": 0, "identities": 0, "cases": 0, "agents": 0}
        first = self.meta_get("at_rest") != "v1"
        mark = f"{SEALED}%"
        with self.db.transaction():
            done["paths"] = int((self.db.one("SELECT COUNT(*) AS n FROM files WHERE path <> ''") or {}).get("n") or 0)
            if done["paths"]:
                self.db.execute("UPDATE files SET path = '' WHERE path <> ''")
            owners = self.db.query("SELECT id, contact, webhook_url FROM owners" + (
                "" if first else " WHERE (contact <> '' AND contact NOT LIKE ?) OR (webhook_url <> '' AND "
                                 "webhook_url NOT LIKE ?)"), () if first else (mark, mark))
            for o in owners:
                new = {f: self._kept_sealed(o[f], f, o["id"], check=first) for f in ("contact", "webhook_url")}
                if new != {f: o[f] for f in new}:
                    self.db.execute("UPDATE owners SET contact = ?, webhook_url = ? WHERE id = ?",
                                    (new["contact"], new["webhook_url"], o["id"]))
                    done["owners"] += 1
            ids = self.db.query("SELECT owner_id, provider, subject, name, profile_url, note FROM identities" + (
                "" if first else " WHERE subject NOT LIKE ? OR (name <> '' AND name NOT LIKE ?) OR (profile_url <> '' "
                                 "AND profile_url NOT LIKE ?) OR (note <> '' AND note NOT LIKE ?)"),
                () if first else (f"{INDEXED}%", mark, mark, mark))
            for r in ids:
                row = f"{r['owner_id']}:{r['provider']}"
                new = {f: self._kept_sealed(r[f], f, row, check=first) for f in ("name", "profile_url", "note")}
                new["subject"] = r["subject"] if r["subject"].startswith(INDEXED) else \
                    seal.index(r["subject"], field=r["provider"])
                if new != {f: r[f] for f in new}:
                    self.db.execute("UPDATE identities SET subject = ?, name = ?, profile_url = ?, note = ? "
                                    "WHERE owner_id = ? AND provider = ?",
                                    (new["subject"], new["name"], new["profile_url"], new["note"], r["owner_id"],
                                     r["provider"]))
                    done["identities"] += 1
            cases = self.db.query("SELECT id, claimant, contact FROM disputes" + (
                "" if first else " WHERE (claimant <> '' AND claimant NOT LIKE ?) OR (contact <> '' AND "
                                 "contact NOT LIKE ?)"), () if first else (mark, mark))
            for c in cases:
                new = {f: self._kept_sealed(c[f], f, c["id"], check=first) for f in ("claimant", "contact")}
                if new != {f: c[f] for f in new}:
                    self.db.execute("UPDATE disputes SET claimant = ?, contact = ? WHERE id = ?",
                                    (new["claimant"], new["contact"], c["id"]))
                    done["cases"] += 1
            agents = self.db.query("SELECT id, contact FROM agents" + (
                "" if first else " WHERE contact <> '' AND contact NOT LIKE ?"), () if first else (mark,))
            for a in agents:
                new_contact = self._kept_sealed(a["contact"], "contact", a["id"], check=first)
                if new_contact != a["contact"]:
                    self.db.execute("UPDATE agents SET contact = ? WHERE id = ?", (new_contact, a["id"]))
                    done["agents"] += 1
            self.meta_set("at_rest", "v1")
        if first and compact and any(done.values()):
            self.db.compact(("files", "owners", "identities", "disputes", "agents"))
        return done

    def secret(self) -> bytes:
        if self._secret is None:
            v = self.meta_get("server_secret")
            if v is None:
                self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING",
                                ("server_secret", secrets.token_hex(32)))
                v = self.meta_get("server_secret")
            self._secret = bytes.fromhex(v)  # type: ignore[arg-type]
        return self._secret

    def principal_hash(self, text: str) -> str:
        """A stable pseudonym for a caller, for rate limits within this process. Never stored."""
        return hmac.new(self.secret(), text.encode(), hashlib.sha256).hexdigest()[:20]

    def daily_key(self) -> bytes:
        """A random key for today. Keys older than two days are deleted, so stored caller ids cannot be linked
        back to an address or across days once their key is gone."""
        day = time.strftime("%Y-%m-%d", time.gmtime())
        if self._daily and self._daily[0] == day:
            return self._daily[1]
        k = f"caller_key:{day}"
        v = self.meta_get(k)
        if v is None:
            self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING", (k, secrets.token_hex(32)))
            v = self.meta_get(k)
        self._daily = (day, bytes.fromhex(v))  # type: ignore[arg-type]
        return self._daily[1]

    def caller_id(self, principal: str, owner_id: str) -> str:
        """The id an owner sees for a caller: different for every owner, and changing every day."""
        return hmac.new(self.daily_key(), f"{owner_id}|{principal}".encode(), hashlib.sha256).hexdigest()[:20]

    def trim_checks(self, events: int, alerts: int) -> None:
        """Keep at most about so many events, and alerts about checks. This history has a room of its own. Past it the
        oldest rows go, of the owners who have most of them: each owner keeps as many as fit when all have the same
        share. So checks of one owner's stamps, however many, cost only that owner's history (0.7.8)."""
        for table, which, most in (("events", "TRUE", events), ("alerts", f"kind IN {CHECK_ALERTS}", alerts)):
            self.added[table] = 0
            has = {r["owner_id"]: int(r["n"]) for r in self.db.query(
                f"SELECT owner_id, COUNT(*) AS n FROM {table} WHERE {which} GROUP BY owner_id")}
            if sum(has.values()) <= most:
                continue
            each = fair_share(has.values(), most * 9 // 10)   # and some room for the next ones
            for oid in [o for o, n in has.items() if n > each]:
                self.db.execute(f"DELETE FROM {table} WHERE {which} AND owner_id = ? AND ts < COALESCE((SELECT ts FROM "
                                f"{table} WHERE {which} AND owner_id = ? ORDER BY ts DESC LIMIT 1 OFFSET ?), 0)",
                                (oid, oid, max(0, each - 1)))

    def purge_old(self, days: int) -> dict[str, int]:
        """Delete events and alerts older than the retention period, and caller keys older than two days."""
        cutoff = now() - days * 86400
        n_events = self.db.one("SELECT COUNT(*) AS n FROM events WHERE ts < ?", (cutoff,))
        n_alerts = self.db.one("SELECT COUNT(*) AS n FROM alerts WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
        keep_days = {time.strftime("%Y-%m-%d", time.gmtime(time.time() - d * 86400)) for d in (0, 1)}
        for row in self.db.query("SELECT k FROM meta WHERE k LIKE ?", ("caller_key:%",)):
            if row["k"].split(":", 1)[1] not in keep_days:
                self.db.execute("DELETE FROM meta WHERE k = ?", (row["k"],))
        return {"events": int(n_events["n"]) if n_events else 0, "alerts": int(n_alerts["n"]) if n_alerts else 0}

    def add_key(self, kid: str, ptype: str, pid: str, jwk: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT INTO keys (kid, ptype, pid, jwk, created) VALUES (?, ?, ?, ?, ?)",
            (kid, ptype, pid, json.dumps(bare_jwk(jwk)), now()),
        )

    def key_free(self, kid: str) -> bool:
        """Whether a key can still be registered: none was, not even one replaced since, and no proven recovery waits to
        give it an account (0.7.8)."""
        return not self.db.one("SELECT 1 AS x FROM keys WHERE kid = ?", (kid,)) and not self.db.one(
            "SELECT 1 AS x FROM recoveries WHERE kid = ? AND status = 'approved'", (kid,))

    def key_info(self, kid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM keys WHERE kid = ? AND revoked IS NULL", (kid,))
        if not row:
            return None
        row["jwk"] = json.loads(row["jwk"])
        return row

    def public_key(self, kid: str) -> Ed25519PublicKey | None:
        info = self.key_info(kid)
        return jwk_to_public_key(info["jwk"]) if info else None

    def former_keys(self, pid: str) -> list[dict[str, Any]]:
        """Keys replaced by a recovery. Claims they signed before that still count."""
        rows = self.db.query("SELECT kid, jwk, created, revoked FROM keys WHERE pid = ? AND revoked IS NOT NULL "
                             "ORDER BY created", (pid,))
        return [{"kid": r["kid"], "jwk": json.loads(r["jwk"]), "created": r["created"], "revoked": r["revoked"]}
                for r in rows]

    def keys_for(self, pid: str) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT kid, jwk, created FROM keys WHERE pid = ? AND revoked IS NULL", (pid,))
        return [{"kid": r["kid"], "jwk": json.loads(r["jwk"]), "created": r["created"]} for r in rows]

    # ------------------------------------------------------------ transparency log
    def log_append(self, kind: str, subject: str, payload: Any) -> dict[str, Any]:
        return self.log_append_all([(kind, subject, payload)])[0]

    def log_append_all(self, new: Sequence[tuple[str, str, Any]]) -> list[dict[str, Any]]:
        """An entry for each kind, subject and payload, in this order, with as many statements for many as for one. Each
        entry names the one before it. So where two processes share a database, as while a new version starts or an
        operator's command runs, one waits for what the other logs to be committed (0.7.8)."""
        if self.before_upload is not None and any(kind in UPLOAD_KINDS for kind, _s, _p in new):
            self.before_upload()
        named = [subject for _k, subject, _p in new if subject.startswith(brand.ID_STAMP + "_")]
        unlisted = {r["id"] for r in self.db.in_batches(   # an unlisted stamp is not named in the public log
            "SELECT id FROM stamps WHERE listed = 0 AND id IN ({IN})", list(dict.fromkeys(named)))}
        entries: list[dict[str, Any]] = []
        salts, openings = [], []
        with self.db.transaction():
            if self.db.dialect == "postgres":   # SQLite has one writer at a time
                self.db.query("SELECT pg_advisory_xact_lock(?)", (LOG_LOCK,))
            last = self.db.one("SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1") or {"seq": 0, "hash": LOG_GENESIS}
            t = now()
            for kind, subject, payload in new:
                salted = SALTED_KINDS.get(kind)
                salt = secrets.token_hex(16) if salted is not None else None
                entry = {"seq": last["seq"] + 1, "ts": t, "kind": kind,
                         "subject": private_subject(subject) if subject in unlisted else subject,
                         "digest": salted_digest(payload, salt), "prev": last["hash"]}
                entry["hash"] = sha256_hex(canonical_json(entry))
                if salt:  # kept beside the log, so the digest can be checked while the data is public, then forgotten
                    salts.append((entry["seq"], salt, 1 if salted == "public" else 0))
                if kind in OPENED_KINDS:
                    openings.append((entry["seq"], canonical_json(payload).decode()))
                entries.append(entry)
                last = entry
            self.db.insert("log_salts", ("seq", "salt", "public"), salts)
            self.db.insert("log_openings", ("seq", "payload"), openings)
            columns = ("seq", "ts", "kind", "subject", "digest", "prev", "hash")
            self.db.insert("log", columns, [[e[c] for c in columns] for e in entries])
            if self.after_append is not None:
                self.db.after_commit(self.after_append)
        return entries

    def registries_logged(self, kind: str) -> list[dict[str, Any]]:
        """Every root, or every list of registries, that this log holds, oldest first."""
        rows = self.db.query("SELECT o.payload FROM log l JOIN log_openings o ON o.seq = l.seq WHERE l.kind = ? "
                             "ORDER BY l.seq", (kind,))
        return [json.loads(r["payload"]) for r in rows]

    def registries_file(self, subject: str) -> bytes | None:
        """A logged root or list, by the hash of its signed part, as the log keeps it."""
        row = self.db.one("SELECT o.payload FROM log l JOIN log_openings o ON o.seq = l.seq "
                          "WHERE l.kind IN (?, ?) AND l.subject = ?", (*REGISTRIES_KINDS, subject))
        return row["payload"].encode() if row else None

    _LOG_SELECT = ("SELECT l.*, CASE WHEN s.public = 1 THEN s.salt END AS salt FROM log l "
                   "LEFT JOIN log_salts s ON s.seq = l.seq ")

    @staticmethod
    def _without_empty_salt(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for r in rows:
            if r.get("salt") is None:
                r.pop("salt", None)
        return rows

    def log_entries(self, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return self._without_empty_salt(self.db.query(self._LOG_SELECT + "WHERE l.seq > ? ORDER BY l.seq LIMIT ?",
                                                      (after, min(limit, 5000))))

    def log_range(self, after: int, limit: int) -> Iterator[list[dict[str, Any]]]:
        """log_entries(), LOG_PAGE at a time."""
        while limit > 0:
            some = min(limit, LOG_PAGE)
            rows = self.log_entries(after, some)
            yield rows
            if len(rows) < some:
                return
            after, limit = rows[-1]["seq"], limit - some

    def log_head(self, public_url: str) -> dict[str, Any]:
        last = self.db.one("SELECT seq, hash, ts FROM log ORDER BY seq DESC LIMIT 1")
        head = {"registry": public_url, "seq": last["seq"] if last else 0,
                "hash": last["hash"] if last else LOG_GENESIS, "at": now()}
        return {**head, "jws": jws_sign(head, self.registry_key(), typ=LOGHEAD_TYP)}

    # ------------------------------------------------------------ owners and domains
    def create_owner(self, name: str, contact: str | None, url: str | None, jwk: dict[str, Any]) -> dict[str, Any]:
        oid, jwk = new_id(brand.ID_OWNER), bare_jwk(jwk)
        with self.db.transaction():
            self.db.execute("INSERT INTO owners (id, name, contact, url, created) VALUES (?, ?, ?, ?, ?)",
                            (oid, name, self.at_rest().seal(contact, field="contact", row=oid), url, now()))
            self.add_key(thumbprint(jwk), "owner", oid, jwk)
            self.log_append("owner.created", oid, {"name": name, "jwk": jwk})
        return self.owner(oid)  # type: ignore[return-value]

    def owner_row(self, oid: str) -> dict[str, Any] | None:
        """An owner account as kept, without its private contact and webhook address, which stay sealed. For
        everything that does not need them, so that a value that does not open never stops anything else."""
        row = self.db.one("SELECT * FROM owners WHERE id = ?", (oid,))
        if row:
            row.pop("contact", None)
            row.pop("webhook_url", None)
        return row

    def owner(self, oid: str) -> dict[str, Any] | None:
        """An owner account as kept, with its private contact and webhook address opened. Operator use only."""
        row = self.db.one("SELECT * FROM owners WHERE id = ?", (oid,))
        if row:
            for f in ("contact", "webhook_url"):
                row[f] = self.at_rest().open(row.get(f), field=f, row=oid)
        return row

    def set_private_contact(self, oid: str, contact: str) -> None:
        self.db.execute("UPDATE owners SET contact = ? WHERE id = ?",
                        (self.at_rest().seal(contact, field="contact", row=oid), oid))

    def owner_public(self, oid: str) -> dict[str, Any] | None:
        o = self.owners_public([oid]).get(oid)
        if not o:
            return None
        return {**o, "keys": [{"kid": k["kid"], "jwk": k["jwk"]} for k in self.keys_for(oid)],
                "codesign_keys": self.codesign_keys(oid)}

    def owners_public(self, oids: Iterable[str], names: int | None = None) -> dict[str, dict[str, Any]]:
        """owner_public() for many owners, without their keys, in three reads for every 500 or so. An owner that does
        not exist is left out. A check or an upload names each stamp's owner so, not one by one (0.7.8). ``names``: how
        many of an owner's domains to name at most, of those that count, with their total when there are more."""
        rows = self.db.in_batches("SELECT id, name, url, status, created, public_contact, terms FROM owners "
                                  "WHERE id IN ({IN})", list(dict.fromkeys(oids)))
        ids = [o["id"] for o in rows]
        idents = self.identities_of(ids)
        proven: dict[str, dict[str, Any]] = {}
        if names is None:
            for oid, these in self.verified_domains_of(ids).items():
                proven[oid] = {"domains": these, "verified_domains": [d["domain"] for d in these if not d["new"]]}
        else:
            for oid, (first, total) in self._first_domains(ids, names).items():
                proven[oid] = {"verified_domains": first,
                               **({"verified_domains_total": total} if total > len(first) else {})}
        out = {}
        for o in rows:
            out[o["id"]] = {
                "id": o["id"], "name": o["name"], "url": o["url"], "status": o["status"], "created": o["created"],
                **proven[o["id"]],
                "verified": bool(proven[o["id"]]["verified_domains"]),
                "identity": self.identity_from(idents[o["id"]]),
                "public_contact": o["public_contact"],
                "terms": o["terms"],
            }
        return out

    def webhooks_of(self, oids: Iterable[str]) -> dict[str, tuple[str, str]]:
        """The webhook address and format of each of these owners that has one. An address that does not open is left
        out, and logged: its owner's alerts are not sent, and no other owner's wait."""
        out = {}
        for o in self.db.in_batches("SELECT id, webhook_url, webhook_format FROM owners WHERE webhook_url IS NOT NULL "
                                    "AND id IN ({IN})", list(dict.fromkeys(oids))):
            try:
                url = self.at_rest().open(o["webhook_url"], field="webhook_url", row=o["id"])
            except SealError:
                logger.error("the webhook address of %s does not open", o["id"])
                continue
            if url:
                out[o["id"]] = (url, o["webhook_format"] or "json")
        return out

    # ------------------------------------------------------------ identity on record and contact
    def identities(self, oid: str, *, include_expired: bool = False) -> list[dict[str, Any]]:
        """Everything on record about who stands behind an owner account, strongest first. Operator use only:
        it includes names that LinkedIn supplied, which are never published. Expired attestations count for
        nothing, and are left out unless asked for."""
        return self.identities_of([oid], include_expired=include_expired)[oid]

    def identities_of(self, oids: Iterable[str], *, include_expired: bool = False,
                      at: int | None = None) -> dict[str, list[dict[str, Any]]]:
        """identities() for many owners, in one read for every 500. A list or a map build reads them so, not
        once for each owner. at: the time that decides what has expired, now unless given. A map build gives
        the time in its notice, so building again gives the same map."""
        ids = list(dict.fromkeys(oids))
        out: dict[str, list[dict[str, Any]]] = {oid: [] for oid in ids}
        for part in _parts(ids):
            rows = self.db.query("SELECT owner_id, provider, subject, name, profile_url, categories, verified_at, note, "
                                 f"expires FROM identities WHERE owner_id IN ({_marks(part)}) "
                                 "AND (expires IS NULL OR expires > ? OR ?) ORDER BY verified_at",
                                 (*part, now() if at is None else at, include_expired))
            for row in rows:
                oid = row.pop("owner_id")
                for f in ("name", "profile_url", "note"):
                    row[f] = self.at_rest().open(row[f], field=f, row=f"{oid}:{row['provider']}")
                row["categories"] = json.loads(row["categories"])
                row["level"] = identity_level(row["provider"], row["categories"])
                out[oid].append(row)
        for rows in out.values():
            rows.sort(key=lambda r: LEVELS.index(r["level"]))
        return out

    def verified_domains_of(self, oids: Iterable[str], *, at: int | None = None) -> dict[str, list[dict[str, Any]]]:
        """Each owner's verified domains, oldest first, in one read for every 500. A domain registered very
        recently proves little: it is marked new, and does not count yet. at: the time that decides what is new,
        now unless given, as for identities_of."""
        ids = list(dict.fromkeys(oids))
        out: dict[str, list[dict[str, Any]]] = {oid: [] for oid in ids}
        when = now() if at is None else at
        for part in _parts(ids):
            for d in self.db.query("SELECT owner_id, domain, method, verified_at, registered_at FROM domains "
                                   f"WHERE owner_id IN ({_marks(part)}) AND verified_at IS NOT NULL "
                                   "ORDER BY verified_at, domain", tuple(part)):
                d["new"] = d["registered_at"] is not None and d["registered_at"] > when - self.domain_min_age
                out[d.pop("owner_id")].append(d)
        return out

    def _first_domains(self, oids: list[str], most: int) -> dict[str, tuple[list[str], int]]:
        """The first of each owner's domains that count, oldest first, and how many there are (0.7.8)."""
        out: dict[str, tuple[list[str], int]] = {oid: ([], 0) for oid in oids}
        for r in self.db.in_batches(
                "SELECT owner_id, domain, total FROM (SELECT owner_id, domain, ROW_NUMBER() OVER (PARTITION BY "
                "owner_id ORDER BY verified_at, domain) AS turn, COUNT(*) OVER (PARTITION BY owner_id) AS total "
                f"FROM domains WHERE {self._COUNTS} AND owner_id IN ({{IN}})) x WHERE turn <= {int(most)} "
                "ORDER BY turn", oids, [now() - self.domain_min_age]):
            out[r["owner_id"]] = out[r["owner_id"]][0] + [r["domain"]], int(r["total"])
        return out

    # a domain that was proven, and was not registered too recently to count
    _COUNTS = "verified_at IS NOT NULL AND (registered_at IS NULL OR registered_at <= ?)"

    def owners_verified(self, oids: Iterable[str]) -> set[str]:
        """Which of these owners proved a domain that counts (0.7.8)."""
        return {r["owner_id"] for r in self.db.in_batches(
            f"SELECT DISTINCT owner_id FROM domains WHERE {self._COUNTS} AND owner_id IN ({{IN}})", list(oids),
            [now() - self.domain_min_age], self.db.wide)}

    def domains_proven(self, oid: str) -> int:
        """How many domains an owner has proven."""
        row = self.db.one("SELECT COUNT(*) AS n FROM domains WHERE owner_id = ? AND verified_at IS NOT NULL", (oid,))
        return int(row["n"]) if row else 0

    def identity(self, oid: str) -> dict[str, Any] | None:
        """Who stands behind an owner account, as published: what was checked, and a name only where the
        registry checked it (an operator's check, or the organisation in a code-signing certificate)."""
        return self.identity_from(self.identities(oid))

    @staticmethod
    def identity_from(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        """identity(), from rows that identities() or identities_of() already read."""
        if not rows:
            return None
        top = rows[0]
        out: dict[str, Any] = {"provider": top["provider"], "level": top["level"], "verified_at": top["verified_at"],
                               "name": top["name"] if top["level"] in PUBLIC_NAME_LEVELS else None,
                               "label": LEVEL_LABEL[top["level"]]}
        if top["provider"] == "attested":
            checked = top["categories"][0] if top["categories"] and top["categories"][0] in LEVEL_LABEL else "account"
            out.update(attested_by=top["note"], attested_level=checked,
                       name=top["name"] or None if checked in PUBLIC_NAME_LEVELS else None,
                       label=f"{LEVEL_LABEL[checked].rstrip('.')}, at {top['note']}. This registry did not check it.")
        elif top["level"] == "publisher":
            out["issuer"] = top["note"]
            out["label"] = f"{LEVEL_LABEL['publisher']} from {top['note'] or 'a certificate authority'}"
        return out

    def erase_identity(self, oid: str, provider: str | None = None) -> int:
        """Delete identity records (all, or one provider's), for example on a deletion request. Expired ones
        go too: they still hold a name and a link to another registry."""
        rows = [r for r in self.db.query("SELECT provider FROM identities WHERE owner_id = ?", (oid,))
                if provider in (None, r["provider"])]
        with self.db.transaction():
            for r in rows:
                self.db.execute("DELETE FROM identities WHERE owner_id = ? AND provider = ?", (oid, r["provider"]))
                self.log_append("owner.identity_erased", oid, {"provider": r["provider"]})
            if provider in (None, "publisher"):   # the keys a publisher proof recorded go with it (0.7.2)
                for k in self.db.query("SELECT key FROM codesign_keys WHERE owner_id = ?", (oid,)):
                    before = self._key_holders(k["key"])
                    self.db.execute("DELETE FROM codesign_keys WHERE owner_id = ? AND key = ?", (oid, k["key"]))
                    self.db.execute("DELETE FROM codesign_pins WHERE owner_id = ? AND key = ?", (oid, k["key"]))
                    self.log_append("owner.key_withdrawn", oid, {"key": k["key"], "by": "erased"})
                    self._standing_changed(k["key"], before)
            # forget the salts of the identity entries: their digests can then no longer confirm a guessed name
            self.db.execute("DELETE FROM log_salts WHERE seq IN (SELECT seq FROM log WHERE subject = ? AND "
                            "kind = 'owner.identity')", (oid,))
        return len(rows)

    def accept_terms(self, oid: str, version: str) -> None:
        """The owner accepts these Terms. Accepted already, nothing changes and nothing is logged again (0.7.8)."""
        with self.db.transaction():
            if self.db.one("SELECT 1 AS x FROM owners WHERE id = ? AND terms = ?", (oid, version)):
                return
            self.db.execute("UPDATE owners SET terms = ?, terms_at = ? WHERE id = ?", (version, now(), oid))
            self.log_append("owner.terms", oid, {"version": version})

    def identity_holder(self, provider: str, subject: str) -> str | None:
        """The owner account a verified person already stands behind, if any."""
        row = self.db.one("SELECT owner_id FROM identities WHERE provider = ? AND subject = ?",
                          (provider, self.at_rest().index(subject, field=provider)))
        return row["owner_id"] if row else None

    def has_identity(self, oid: str, provider: str, subject: str | None) -> bool:
        """Whether this person, by the subject the provider gave, stands behind this owner account."""
        return bool(subject) and self.db.one(
            "SELECT 1 AS x FROM identities WHERE owner_id = ? AND provider = ? AND subject = ?",
            (oid, provider, self.at_rest().index(subject, field=provider))) is not None   # type: ignore[arg-type]

    def set_identity(self, oid: str, provider: str, subject: str, name: str, profile_url: str | None,
                     categories: list[str], note: str | None = None, expires: int | None = None) -> None:
        level = identity_level(provider, categories)
        logged: dict[str, Any] = {"provider": provider, "level": level}
        if level in PUBLIC_NAME_LEVELS:  # names from LinkedIn are not written to the public log, even hashed
            logged["name"] = name
        with self.db.transaction():
            self.db.execute("DELETE FROM identities WHERE owner_id = ? AND provider = ?", (oid, provider))
            seal, row = self.at_rest(), f"{oid}:{provider}"
            self.db.execute(
                "INSERT INTO identities (owner_id, provider, subject, name, profile_url, categories, note, verified_at, "
                "expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (oid, provider, seal.index(subject, field=provider), seal.seal(name, field="name", row=row) or "",
                 seal.seal(profile_url, field="profile_url", row=row), json.dumps(sorted(categories)),
                 seal.seal(note, field="note", row=row), now(), expires))
            # said already, by the last such entry, which can still be opened: the same again needs no other (0.7.8)
            last = self.db.one("SELECT l.digest, s.salt FROM log l JOIN log_salts s ON s.seq = l.seq WHERE "
                               "l.subject = ? AND l.kind = 'owner.identity' ORDER BY l.seq DESC LIMIT 1", (oid,))
            if last is None or salted_digest(logged, last["salt"]) != last["digest"]:
                self.log_append("owner.identity", oid, logged)

    def set_public_contact(self, oid: str, contact: str) -> None:
        """A new contact. The same one changes nothing, and is not logged again (0.7.8)."""
        with self.db.transaction():
            if self.db.one("SELECT 1 AS x FROM owners WHERE id = ? AND public_contact = ?", (oid, contact)):
                return
            self.db.execute("UPDATE owners SET public_contact = ? WHERE id = ?", (contact, oid))
            self.log_append("owner.contact", oid, {"public_contact": contact})

    def set_webhook(self, oid: str, url: str | None, fmt: str) -> None:
        self.db.execute("UPDATE owners SET webhook_url = ?, webhook_format = ? WHERE id = ?",
                        (self.at_rest().seal(url, field="webhook_url", row=oid), fmt, oid))

    def domain_challenge(self, oid: str, domain: str, kid: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (oid, domain))
        if row:
            return row
        challenge = f"grantstamp-verify={oid}:{kid}"
        with self.db.transaction():
            self.db.execute("INSERT INTO domains (owner_id, domain, challenge, created) VALUES (?, ?, ?, ?)",
                            (oid, domain, challenge, now()))
            # of those that wait to be proven, the newest stay. Asked for again, an older one gets the same challenge
            self.db.execute("DELETE FROM domains WHERE owner_id = ? AND verified_at IS NULL AND domain <> ? AND domain "
                            "NOT IN (SELECT domain FROM domains WHERE owner_id = ? AND verified_at IS NULL "
                            "ORDER BY created DESC, domain LIMIT ?)", (oid, domain, oid, WAITING_DOMAINS))
        return self.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (oid, domain))  # type: ignore

    def mark_domain_verified(self, oid: str, domain: str, method: str, registered_at: int | None = None) -> None:
        logged: dict[str, Any] = {"domain": domain, "method": method}
        if registered_at is not None:
            logged["registered"] = registered_at
        with self.db.transaction():
            self.db.execute("UPDATE domains SET verified_at = ?, method = ?, registered_at = ? "
                            "WHERE owner_id = ? AND domain = ?", (now(), method, registered_at, oid, domain))
            self.log_append("domain.verified", oid, logged)

    def domain_owners(self, domain: str) -> list[str]:
        rows = self.db.query("SELECT owner_id FROM domains WHERE domain = ? AND verified_at IS NOT NULL", (domain,))
        return [r["owner_id"] for r in rows]

    # ------------------------------------------------------------ agents
    def create_agent(self, name: str, url: str | None, contact: str | None, jwk: dict[str, Any],
                     trust: str = "registered", directory: bool = False) -> dict[str, Any]:
        """``directory``: its key came from the key directory at its address."""
        aid = new_id(brand.ID_AGENT)
        with self.db.transaction():
            self.db.execute("INSERT INTO agents (id, name, url, contact, trust, created, directory) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (aid, name, url, self.at_rest().seal(contact, field="contact", row=aid), trust, now(),
                             now() if directory else None))
            self.add_key(thumbprint(jwk), "agent", aid, jwk)
        return self.agent(aid)  # type: ignore[return-value]

    def agent(self, aid: str, *, private: bool = False) -> dict[str, Any] | None:
        """An agent as kept. Its contact, which stays sealed, comes opened only when asked for (operator use)."""
        return self._agent(self.db.one("SELECT * FROM agents WHERE id = ?", (aid,)), private)

    def agent_at(self, urls: Sequence[str], kids: Sequence[str]) -> dict[str, Any] | None:
        """The agent whose key directory is at one of these addresses and lists these keys: one that came with its
        directory, or that has one of the keys. An agent can name any address when it registers itself, so that alone
        says nothing about whose it is (0.7.8)."""
        ours, theirs = (", ".join("?" * len(x)) for x in (urls, kids))
        return self._agent(self.db.one(
            f"SELECT a.* FROM agents a WHERE a.url IN ({ours}) AND (a.directory IS NOT NULL OR EXISTS (SELECT 1 FROM "
            f"keys k WHERE k.pid = a.id AND k.kid IN ({theirs}))) ORDER BY a.created, a.id LIMIT 1",
            (*urls, *kids)), False)

    def showed_directory(self, aid: str) -> None:
        self.db.execute("UPDATE agents SET directory = ? WHERE id = ?", (now(), aid))

    def _agent(self, row: dict[str, Any] | None, private: bool) -> dict[str, Any] | None:
        if row:
            if private:
                row["contact"] = self.at_rest().open(row.get("contact"), field="contact", row=row["id"])
            else:
                row.pop("contact", None)
        return row

    # ------------------------------------------------------------ lost-key recovery
    def create_recovery(self, oid: str, kid: str, jwk: dict[str, Any], told: bool = True) -> dict[str, Any]:
        """``told``: False for a request past those of a day that the log and the owner hear of at once. They hear of it
        once it is proven, so that requests of strangers never keep out the owner's own (0.7.8)."""
        rid = new_id("rcv")
        with self.db.transaction():
            self.db.execute("INSERT INTO recoveries (id, owner_id, kid, jwk, status, note, created) VALUES "
                            "(?, ?, ?, ?, ?, ?, ?)",
                            (rid, oid, kid, json.dumps(bare_jwk(jwk)), "pending", None if told else UNTOLD, now()))
            if told:
                self._tell_of_recovery(oid, rid, kid)
        return self.recovery(rid)  # type: ignore[return-value]

    def _tell_of_recovery(self, oid: str, rid: str, kid: str, note: str | None = UNTOLD) -> None:
        if note == UNTOLD:
            self.log_append("owner.recovery_requested", oid, {"recovery": rid, "kid": kid})
            self.create_alert(oid, None, "recovery-requested", {"recovery": rid, "kid": kid})

    def recovery(self, rid: str, *, hold: bool = False) -> dict[str, Any] | None:
        """A recovery. ``hold``, in a transaction: no one else changes it until that ends, as for dispute()."""
        lock = " FOR UPDATE" if hold and self.db.dialect == "postgres" else ""
        row = self.db.one(f"SELECT * FROM recoveries WHERE id = ?{lock}", (rid,))
        if row:
            row["jwk"] = json.loads(row["jwk"])
        return row

    def recovery_holds_moves(self, oid: str, days: int) -> str | None:
        """Why the owner's stamps cannot move now, because of a key recovery: one that was proven and waits to
        take effect, or one that was proven and then cancelled in the last ``days`` days. A cancelled one counts
        because the key that cancels may be the stolen one."""
        t = now()
        if self.db.one("SELECT 1 AS x FROM recoveries WHERE owner_id = ? AND status = 'approved'", (oid,)):
            return "a proven recovery of this owner's key waits to take effect"
        row = self.db.one("SELECT MAX(cancelled) AS c FROM recoveries WHERE owner_id = ? AND status = 'cancelled' "
                          "AND approved IS NOT NULL AND cancelled > ?", (oid, t - days * 86400))
        if row and row["c"]:
            return (f"a proven recovery of this owner's key was cancelled. Stamps can move again from "
                    f"{iso(row['c'] + days * 86400)}, so that the registry operator can look first")
        return None

    def open_recoveries(self, oid: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT id, owner_id, kid, status, method, created, effective FROM recoveries WHERE status IN ('pending', 'approved')"
        return self.db.query(sql + (" AND owner_id = ?" if oid else "") + " ORDER BY created", (oid,) if oid else ())

    def lapse_recoveries(self, days: int) -> None:
        """A request to recover a key that nobody proved in so many days waits no more (0.7.8)."""
        self.db.execute("UPDATE recoveries SET status = 'lapsed' WHERE status = 'pending' AND created < ?",
                        (now() - days * 86400,))

    def approve_recovery(self, rid: str, method: str, days: int, note: str | None = None) -> dict[str, Any] | None:
        """Let a recovery take effect in ``days`` days. None, and nothing changes, if it no longer waits for that: the
        proof took a while, and it was cancelled meanwhile, or its key was registered for another account (0.7.8)."""
        t = now()
        with self.db.transaction():
            rec = self.recovery(rid, hold=True)
            if not rec or rec["status"] != "pending" or not self.key_free(rec["kid"]):
                return None
            self._tell_of_recovery(rec["owner_id"], rid, rec["kid"], rec["note"])
            self.db.execute("UPDATE recoveries SET status = 'approved', method = ?, note = ?, approved = ?, "
                            "effective = ? WHERE id = ?", (method, note, t, t + days * 86400, rid))
            self.log_append("owner.recovery_approved", rec["owner_id"], {"recovery": rid, "method": method})
            self.create_alert(rec["owner_id"], None, "recovery-approved",
                              {"recovery": rid, "method": method, "effective": t + days * 86400,
                               "cancel": f"grantstamp owner recover --cancel {rid}"})
            return self.recovery(rid)

    def cancel_recovery(self, rid: str, by: str) -> bool:
        """False, and nothing changes, if it is neither pending nor approved any more."""
        with self.db.transaction():
            rec = self.recovery(rid, hold=True)
            if not rec or rec["status"] not in ("pending", "approved"):
                return False
            self._tell_of_recovery(rec["owner_id"], rid, rec["kid"], rec["note"])
            self.db.execute("UPDATE recoveries SET status = 'cancelled', note = ?, cancelled = ? WHERE id = ?",
                            (by, now(), rid))
            self.log_append("owner.recovery_cancelled", rec["owner_id"], {"recovery": rid, "by": by})
            return True

    def apply_due_recoveries(self) -> list[str]:
        """Replace the owner's keys with the recovered key once the waiting period has passed, the earliest first. One
        that cannot be applied is cancelled, and one that fails is logged, so neither holds up the others (0.7.8)."""
        due = self.db.query("SELECT id FROM recoveries WHERE status = 'approved' AND effective <= ? ORDER BY effective",
                            (now(),))
        return [r["id"] for r in due if self._alone(f"recovery {r['id']}", lambda: self._recover(r["id"]))]

    def _recover(self, rid: str) -> bool:
        rec = self.recovery(rid, hold=True)
        if not rec or rec["status"] != "approved":   # cancelled, or superseded by one of the same owner
            return False
        oid = rec["owner_id"]
        if self.db.one("SELECT 1 AS x FROM keys WHERE kid = ?", (rec["kid"],)):   # it has its own account
            self.cancel_recovery(rid, "registry: the new key was registered for an account of its own")
            return False
        old, jwk = [k["kid"] for k in self.keys_for(oid)], bare_jwk(rec["jwk"])   # one from before 0.7.8 may hold more
        self.db.execute("UPDATE keys SET revoked = ? WHERE pid = ? AND revoked IS NULL", (now(), oid))
        self.add_key(rec["kid"], "owner", oid, jwk)
        self.db.execute("UPDATE recoveries SET status = 'done' WHERE id = ?", (rid,))
        self.db.execute("UPDATE recoveries SET status = 'cancelled', note = 'superseded' WHERE owner_id = ? "
                        "AND status IN ('pending', 'approved') AND id <> ?", (oid, rid))
        self.log_append("owner.key_replaced", oid, {"jwk": jwk})
        self.create_alert(oid, None, "key-replaced", {"recovery": rid, "new_kid": rec["kid"], "old": old})
        return True

    def set_agent_limit(self, aid: str, per_minute: int | None) -> None:
        with self.db.transaction():
            self.db.execute("UPDATE agents SET rate_limit = ? WHERE id = ?", (per_minute or None, aid))
            self.log_append("agent.limit", aid, {"per_minute": per_minute or None})

    def set_agent_trust(self, aid: str, trust: str) -> None:
        with self.db.transaction():
            self.db.execute("UPDATE agents SET trust = ? WHERE id = ?", (trust, aid))
            self.log_append("agent.trust", aid, {"trust": trust})

    # ------------------------------------------------------------ stamps and files
    def create_stamp(self, owner_id: str, title: str, version: str | None, kind: str | None,
                    description: str | None, policy: dict[str, Any], listed: bool = True,
                    exclusive: bool = True) -> str:
        sid = new_id(brand.ID_STAMP)
        t = now()
        self.db.execute(
            "INSERT INTO stamps (id, owner_id, title, version, kind, description, policy, status, listed, "
            "exclusive, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)",
            (sid, owner_id, title, version, kind, description, json.dumps(policy), 1 if listed else 0,
             1 if exclusive else 0, t, t),
        )
        return sid

    def stamp(self, sid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM stamps WHERE id = ?", (sid,))
        if row:
            row["policy"] = json.loads(row["policy"])
        return row

    def hold_evidence(self) -> None:
        """In a transaction: no other process drops or withdraws first-map evidence until that ends. It comes before
        any row of the evidence, and after the log's lock where a transaction takes both, so the two never wait for each
        other (thirteenth review, 0.7.8)."""
        if self.db.dialect == "postgres":
            self.db.query("SELECT pg_advisory_xact_lock(?)", (EVIDENCE_LOCK,))

    def hold_lists(self) -> None:
        """In a transaction, before it holds anything else: no other process changes who lists a file, or whom that
        asks, until this ends. The weekly step counts the lists anew. While a new version starts, one process could
        count them as another let go of files, and write the older count over the newer one (0.7.10)."""
        if self.db.dialect == "postgres":
            self.db.query("SELECT pg_advisory_xact_lock(?)", (LISTS_LOCK,))

    def hold_stamp(self, sid: str) -> dict[str, Any]:
        """In a transaction: no one else changes this stamp until that ends, as for dispute() (0.7.8). Returns what it
        is by now: its status, and of how many files it let go."""
        return self.db.one("SELECT status, COALESCE(disclaimed, 0) AS disclaimed FROM stamps WHERE id = ?"
                           + " FOR UPDATE" * (self.db.dialect == "postgres"), (sid,)) or {}

    def stamps_of(self, sids: Iterable[str], whole: bool = False) -> dict[str, dict[str, Any]]:
        """What an answer says of each of many stamps, in one read for some thousands. One that does not exist is left
        out. A policy can take 25 KB, most of it an owner's own texts. So a policy here has only what it decides, and
        the texts come too when ``whole``, for the few stamps that an answer describes. Policies alike are one. A
        hosted Postgres, whose plan counts what it sends, leaves the texts out of a long policy itself (0.7.8)."""
        out: dict[str, dict[str, Any]] = {}
        policies: dict[str, dict[str, Any]] = {}   # by their text
        decides = ("default", "uses", "accept_purposes")
        policy_of = "policy" if whole or self.db.dialect != "postgres" else (
            "CASE WHEN octet_length(policy) <= 1000 THEN policy ELSE (SELECT json_strip_nulls(json_build_object(" +
            ", ".join(f"'{k}', p -> '{k}'" for k in decides) +
            "))::text FROM (SELECT policy::json AS p OFFSET 0) AS x) END AS policy")
        ask = f"SELECT id, owner_id, status, created, exclusive, title, version, {policy_of} FROM stamps WHERE id IN "
        for rows in self.db.in_batches_iter(ask + "({IN})", list(dict.fromkeys(sids)),
                                            size=300 if whole or self.db.dialect != "postgres" else self.db.wide):
            for r in rows:
                policy = json.loads(r["policy"])
                if not whole:
                    policy = {k: policy[k] for k in decides if k in policy}
                text = r["policy"] if whole else json.dumps(policy)
                out[r["id"]] = {**r, "policy": policies.setdefault(text, policy)}
        return out

    def stamp_owners(self, sids: Iterable[str]) -> dict[str, str]:
        """The owner of each of these stamps, of those that are here."""
        return {r["id"]: r["owner_id"] for r in self.db.in_batches(
            "SELECT id, owner_id FROM stamps WHERE id IN ({IN})", list(dict.fromkeys(sids)))}

    def pending_policies(self, sids: Iterable[str]) -> Iterator[tuple[str, dict[str, Any]]]:
        """Each of these stamps whose owner has asked for a policy that waits for others to ask for it too, and what
        the owner asked for. It can take 70 KB, so some are read at a time (0.7.8)."""
        for rows in self.db.in_batches_iter("SELECT id, pending_policy FROM stamps WHERE pending_policy IS NOT NULL "
                                            "AND id IN ({IN})", list(dict.fromkeys(sids)), size=100):
            for r in rows:
                yield r["id"], json.loads(r["pending_policy"])

    def has_stamps(self, oid: str) -> bool:
        """Whether an owner has a stamp, withdrawn ones included."""
        return self.db.one("SELECT 1 AS x FROM stamps WHERE owner_id = ? LIMIT 1", (oid,)) is not None

    def stamps_for_owner(self, oid: str) -> list[dict[str, Any]]:
        """The owner's stamps, oldest first, as a list of them says each. An owner can have thousands, and a policy can
        take 25 KB, so those are not read (0.7.8). Which of two came first within one second, the log says (0.7.10)."""
        return self.db.query("SELECT id, title, version, status, listed, created, origin IS NOT NULL AS moved_in "
                             "FROM stamps d WHERE owner_id = ? ORDER BY created, (SELECT MIN(u.seq) FROM "
                             "upload_commits u WHERE u.stamp_id = d.id)", (oid,))

    def stamp_public(self, sid: str) -> dict[str, Any] | None:
        d = self.stamp(sid)
        if not d:
            return None
        return {
            "id": d["id"], "title": d["title"], "version": d["version"], "kind": d["kind"],
            "description": d["description"], "status": d["status"], "conflict_with": d["conflict_with"],
            "files": d["files"], "bytes": d["bytes"], "created": d["created"], "updated": d["updated"],
            "listed": bool(d["listed"]), "exclusive": bool(d["exclusive"]), "owner_signed": self.owner_signed(sid),
            "policy": d["policy"], "owner": self.owner_public(d["owner_id"]),
            "recipes": self.stamp_recipes(sid),
            **self.stamp_file_notes(sid),
            # both on the owner's signed word (0.7.9): files that carry no claim, and what they were asked beforehand.
            # None where this registry keeps no such list: it stored the stamp before 0.7.9, or purged its files
            "shipped": None if d["shipped"] is None else int(d["shipped"]),
            "report": json.loads(d["report"]) if d["report"] else None,
            # how many of its different files the owner let go of since, each on their signed word (0.7.10)
            "disclaimed": int(d["disclaimed"] or 0),
            "case": self.case_for_stamp(sid),
            **({"origin": json.loads(d["origin"])} if d.get("origin") else {}),
        }

    def record_move(self, sid: str, origin: dict[str, Any]) -> None:
        """A stamp moved here: where it came from, kept with it. Each origin stamp can move here once, ever."""
        self.db.execute("INSERT INTO moves (origin_registry, origin_stamp, stamp_id, at) VALUES (?, ?, ?, ?)",
                        (origin["log"], origin["stamp"], sid, now()))   # keyed by the log, whatever its address
        self.db.execute("UPDATE stamps SET origin = ? WHERE id = ?", (json.dumps(origin, sort_keys=True), sid))

    def stamps_to_move(self, sids: list[str]) -> dict[str, dict[str, Any]]:
        """What a move ticket needs to know of each of these stamps, in one read of each table: also the signed claims
        that registered it, whether an arbiter is acting on a case about it, and the cases nobody reviewed yet."""
        out = {r["id"]: {**r, "policy": json.loads(r["policy"]), "registered": [], "under_way": False, "open": []}
               for r in self.db.in_batches("SELECT id, owner_id, status, origin, policy, listed, exclusive, disclaimed "
                                           "FROM stamps WHERE id IN ({IN})", sids)}
        for r in self.db.in_batches("SELECT stamp_id, jws FROM claims WHERE act = 'register' AND stamp_id IN ({IN}) "
                                    "ORDER BY id", list(out)):
            out[r["stamp_id"]]["registered"].append(r["jws"])
        for r in self.db.in_batches("SELECT id, stamp_id, status FROM disputes WHERE status IN ('noticed', 'answered', "
                                    "'appealed', 'open') AND stamp_id IN ({IN}) ORDER BY created", list(out)):
            if r["status"] == "open":
                out[r["stamp_id"]]["open"].append(r["id"])
            else:
                out[r["stamp_id"]]["under_way"] = True
        return out

    def moved_here(self, log: str, origin_stamp: str) -> str | None:
        row = self.db.one("SELECT stamp_id FROM moves WHERE origin_registry = ? AND origin_stamp = ?",
                          (log, origin_stamp))
        return row["stamp_id"] if row else None

    # ------------------------------------------------------------ code-signing keys (0.7.2)
    def add_codesign_key(self, oid: str, key: str, publisher: str, issuer: str | None) -> list[str]:
        """Record that this owner proved control of a code-signing key, by signing a challenge with it. Returns the
        other owners who proved the same key: while there are any, it gives origin to none of them."""
        publisher, issuer = str(publisher)[:200], (str(issuer)[:200] if issuer else None)
        with self.db.transaction():
            before = self._key_holders(key)
            self.db.execute("DELETE FROM codesign_keys WHERE owner_id = ? AND key = ?", (oid, key))
            self.db.execute("INSERT INTO codesign_keys (owner_id, key, publisher, issuer, proven_at) "
                            "VALUES (?, ?, ?, ?, ?)", (oid, key, publisher, issuer, now()))
            self.log_append("owner.key", oid, {"key": key, "publisher": publisher, "issuer": issuer})
            self._standing_changed(key, before, exclude=oid)
        return sorted(h for h in self._key_holders(key) if h != oid)

    def _key_holders(self, key: str) -> list[str]:
        return sorted({r["owner_id"] for r in self.db.query("SELECT owner_id FROM codesign_keys WHERE key = ?", (key,))})

    def _standing_changed(self, key: str, before: list[str], exclude: str | None = None) -> None:
        """A key gives origin only while one account holds it. When that changes for the other holders, the log
        says so under each of them, so that copies of their stamps' pages kept in a cache are dropped (edge.py)."""
        after = self._key_holders(key)
        if (len(before) == 1) == (len(after) == 1):
            return
        for o in sorted((set(before) & set(after)) - {exclude}):
            self.log_append("owner.key_standing", o, {"key": key, "standing": len(after) == 1})

    def withdraw_codesign_key(self, oid: str, key: str, by: str) -> bool:
        """Forget that this owner proved a key. by: "owner" or "operator". When it was the owner's last key, the
        publisher identity it gave goes too. Returns whether there was such a key."""
        with self.db.transaction():
            if not self.db.one("SELECT 1 AS x FROM codesign_keys WHERE owner_id = ? AND key = ?", (oid, key)):
                return False
            before = self._key_holders(key)
            self.db.execute("DELETE FROM codesign_keys WHERE owner_id = ? AND key = ?", (oid, key))
            self.db.execute("DELETE FROM codesign_pins WHERE owner_id = ? AND key = ?", (oid, key))   # given up
            self.log_append("owner.key_withdrawn", oid, {"key": key, "by": by})
            self._standing_changed(key, before)
            if not self.db.one("SELECT 1 AS x FROM codesign_keys WHERE owner_id = ?", (oid,)):
                for r in self.db.query("SELECT provider FROM identities WHERE owner_id = ? AND provider = 'publisher'",
                                       (oid,)):
                    self.db.execute("DELETE FROM identities WHERE owner_id = ? AND provider = ?", (oid, r["provider"]))
                    self.log_append("owner.identity_erased", oid, {"provider": r["provider"]})
        return True

    def pin_key(self, key: str, oid: str) -> None:
        """The operator decided that this owner holds the key (0.7.2): no other account can prove it while they do."""
        with self.db.transaction():
            self.db.execute("DELETE FROM codesign_pins WHERE key = ?", (key,))
            self.db.execute("INSERT INTO codesign_pins (key, owner_id, at) VALUES (?, ?, ?)", (key, oid, now()))
            self.log_append("owner.key_settled", oid, {"key": key})

    def key_pin(self, key: str) -> str | None:
        """The owner the operator decided holds this key, if any."""
        r = self.db.one("SELECT owner_id FROM codesign_pins WHERE key = ?", (key,))
        return r["owner_id"] if r else None

    # another owner proved the key of row k too: asked with the rows that need it, and the answer stops at the first
    _SHARED = "EXISTS (SELECT 1 FROM codesign_keys k2 WHERE k2.key = k.key AND k2.owner_id <> k.owner_id)"

    def codesign_keys(self, oid: str) -> list[dict[str, Any]]:
        """The code-signing keys this owner proved, oldest first, each with whether it gives origin: it does when
        no other owner proved the same key. One read."""
        rows = self.db.query("SELECT k.key, k.publisher, k.issuer, k.proven_at, "
                             f"CASE WHEN {self._SHARED} THEN 1 ELSE 0 END AS shared "
                             "FROM codesign_keys k WHERE k.owner_id = ? ORDER BY k.proven_at, k.key", (oid,))
        return [{**{f: r[f] for f in ("key", "publisher", "issuer", "proven_at")}, "standing": not r["shared"]}
                for r in rows]

    def codesign_keys_of(self, oids: Iterable[str]) -> dict[str, set[str]]:
        """Every key each of these owners proved, whoever else proved it, in one read for some thousands (0.7.8)."""
        out: dict[str, set[str]] = {oid: set() for oid in oids}
        for r in self.db.in_batches("SELECT owner_id, key FROM codesign_keys WHERE owner_id IN ({IN})", list(out),
                                    size=self.db.wide):
            out[r["owner_id"]].add(r["key"])
        return out

    def codesign_standing(self, oids: Iterable[str]) -> dict[str, set[str]]:
        """For each owner, the keys they proved that no other owner proved: the keys that give origin. One read for
        some thousands."""
        ids = list(dict.fromkeys(oids))
        out: dict[str, set[str]] = {oid: set() for oid in ids}
        for r in (self.db.in_batches(f"SELECT k.owner_id, k.key FROM codesign_keys k WHERE NOT {self._SHARED} "
                                     "AND k.owner_id IN ({IN})", ids, size=self.db.wide) if ids else []):
            out[r["owner_id"]].add(r["key"])
        return out

    # ------------------------------------------------------------ third-party files and confirmed origin (0.7.2)
    def stamp_file_notes(self, sid: str) -> dict[str, Any]:
        """What a stamp's page says about its files beyond the claim: the third-party files it lists, by the
        publishers the registrant's copy of grantstamp read on them, and how many files an arbiter confirmed."""
        out: dict[str, Any] = {}
        # one read for both counts, and a second only when there are third-party files to name
        row = self.db.one("SELECT SUM(CASE WHEN third_party = 1 THEN 1 ELSE 0 END) AS third, "
                          "SUM(CASE WHEN origin IS NOT NULL THEN 1 ELSE 0 END) AS confirmed, "
                          "SUM(CASE WHEN cond_key IS NOT NULL THEN 1 ELSE 0 END) AS cond "
                          "FROM files WHERE stamp_id = ?", (sid,)) or {}
        if int(row.get("third") or 0):
            names = set()
            for r in self.db.query("SELECT DISTINCT publisher FROM files WHERE stamp_id = ? AND third_party = 1 "
                                   "AND publisher IS NOT NULL LIMIT 200", (sid,)):
                try:
                    who = json.loads(r["publisher"]).get("publisher")
                except (TypeError, ValueError, AttributeError):
                    who = None
                if isinstance(who, str) and who:
                    names.add(who[:200])
            out["third_party"] = {"files": int(row["third"]), "publishers": sorted(names)[:20]}
        if int(row.get("confirmed") or 0):
            out["origin_confirmed_files"] = int(row["confirmed"])
        if int(row.get("cond") or 0):   # registered over an earlier stamp: they count for copies the owner signed
            out["signed_only_files"] = int(row["cond"])
        return out

    def set_origin(self, sid: str, shas: list[str], statement: str | None) -> int:
        """Mark (or, with statement None, unmark) a stamp's claimed files with these exact hashes as confirmed by
        an arbiter's statement, given by its digest. Returns how many files changed."""
        ids = [r["id"] for r in self.db.in_batches(
            "SELECT id FROM files WHERE stamp_id = ? AND COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})",
            sorted(set(shas)), prefix=[sid])]
        self.db.execute_in("UPDATE files SET origin = ? WHERE id IN ({IN})", ids, [statement])
        return len(ids)

    def shared_contents(self, sid: str, oid: str, files: int) -> Contents:
        """What a stamp of this owner's holds that other owners' files hold too, byte for byte, or a suspended stamp of
        its own: all that its policy must agree with others' on, or a case. Most stamps share nothing. A stamp that
        holds the same bytes in many files has them once, and one of very many ``files`` is read in parts, by its
        hashes (0.7.8)."""
        parts = 1 + files // 50_000
        cuts = [f"{i * 16**4 // parts:04x}" for i in range(1, parts)]
        return Contents(self.db.query(
            "SELECT m.sha256, m.cond_key, m.size, m.place FROM (SELECT f.sha256, f.cond_key, MAX(f.size) AS size, "
            "MIN(f.place) AS place FROM (SELECT sha256, cond_key, size, third_party, ROW_NUMBER() OVER (ORDER BY id) "
            f"- 1 AS place FROM files WHERE stamp_id = ?) f WHERE {_CAN_COPY.format(f='f')} AND f.sha256 >= ? "
            "AND f.sha256 < ? GROUP BY f.sha256, f.cond_key) m WHERE EXISTS (SELECT 1 FROM files o WHERE "
            f"o.sha256 = m.sha256 AND {_CAN_COPY.format(f='o')} AND (o.owner_id <> ? OR o.stamp_id IN (SELECT id FROM "
            "stamps WHERE owner_id = ? AND status = 'suspended')))", (sid, lo, hi, oid, oid), raw=True)
            for lo, hi in zip(["", *cuts], [*cuts, "g"]))

    def shares_with(self, sid: str, others: Sequence[str]) -> set[str]:
        """Which of these stamps held a file of this one's, byte for byte, before that file came here, where neither
        file is signed-only. So an upload of this stamp found them, unless others held that file first, or the stamp
        was suspended then (0.7.8)."""
        plain = f"{_CAN_COPY} AND {{f}}.cond_key IS NULL"
        return {r["stamp_id"] for r in self.db.in_batches(
            "SELECT DISTINCT o.stamp_id FROM (SELECT f.sha256, MAX(f.id) AS last FROM files f WHERE f.stamp_id = ? AND "
            f"{plain.format(f='f')} GROUP BY f.sha256) m JOIN files o ON o.sha256 = m.sha256 AND o.id < m.last "
            f"WHERE {plain.format(f='o')} AND o.stamp_id IN ({{IN}})", others, [sid], self.db.wide)}

    def signed_only(self, shas: Sequence[str], but: str) -> Iterator[tuple[str, set[str]]]:
        """Which of these hashes each other owner registered as signed-only, with a key that the owner still holds
        alone. Each hash comes once for an owner, some at a time. Few files are, and one statement finds that none is
        (0.7.8)."""
        twins = ("FROM files f JOIN stamps s ON s.id = f.stamp_id WHERE f.cond_key IS NOT NULL AND "
                 "COALESCE(f.third_party, 0) = 0 AND s.status IN ('active', 'conflict') AND f.owner_id <> ? "
                 "AND f.sha256 IN ({IN})")
        who = {(r["owner_id"], r["cond_key"]) for r in self.db.in_batches(
            f"SELECT DISTINCT f.owner_id, f.cond_key {twins}", shas, [but], self.db.wide)}
        standing = self.codesign_standing({o for o, _k in who})
        who = {(o, k) for o, k in who if k in standing[o]}
        for rows in self.db.in_batches_iter(f"SELECT DISTINCT f.sha256, f.owner_id, f.cond_key {twins}", shas, [but],
                                            max(1, min(self.db.wide, 100_000 // len(who)))) if who else ():
            theirs: dict[str, set[str]] = defaultdict(set)
            for r in rows:
                if (r["owner_id"], r["cond_key"]) in who:
                    theirs[r["owner_id"]].add(r["sha256"])
            yield from theirs.items()

    def claimed_shas(self, sid: str, shas: list[str]) -> set[str]:
        """Which of these exact hashes the stamp claims: its files that are not third-party files."""
        return {r["sha256"] for r in self.db.in_batches(
            "SELECT DISTINCT sha256 FROM files WHERE stamp_id = ? AND COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})",
            sorted(set(shas)), [sid], self.db.wide)} if shas else set()

    def add_origin_statement(self, sid: str, kid: str, act: str, jws: str, iat: int) -> None:
        self.db.execute("INSERT INTO origin_statements (stamp_id, kid, act, jws, at, iat) VALUES (?, ?, ?, ?, ?, ?)",
                        (sid, kid, act, jws, now(), iat))

    def last_origin_iat(self, sid: str) -> int:
        """When the newest statement applied to this stamp's origin was signed: an older one comes too late."""
        r = self.db.one("SELECT MAX(iat) AS iat FROM origin_statements WHERE stamp_id = ?", (sid,))
        return int(r["iat"] or 0) if r else 0

    def origin_statements(self, sid: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT kid, act, jws, at FROM origin_statements WHERE stamp_id = ? ORDER BY id", (sid,))

    def case_for_stamp(self, sid: str) -> dict[str, Any] | None:
        """The case that currently affects a stamp: one under review after a notice, or the one that ended
        in its suspension."""
        return self.cases_for([sid])[sid]

    def cases_for(self, sids: Iterable[str]) -> dict[str, dict[str, Any] | None]:
        """case_for_stamp() for many stamps, in one read for some thousands."""
        found: dict[str, list[dict[str, Any]]] = {sid: [] for sid in sids}
        for r in self.db.in_batches("SELECT stamp_id, id, status, respond_by, notice_at, resolved, appeal FROM "
                                    "disputes WHERE stamp_id IN ({IN}) AND status IN ('noticed', 'answered', "
                                    "'appealed', 'upheld', 'lapsed')", list(found), size=self.db.wide):
            found[r["stamp_id"]].append(r)

        def newest(rows: list[dict[str, Any]], when: str) -> dict[str, Any] | None:   # ties settled by id
            return max(rows, key=lambda r: (r[when] is not None, r[when] or 0, r["id"]), default=None)

        out: dict[str, dict[str, Any] | None] = {}
        for sid, rows in found.items():
            row = newest([r for r in rows if r["status"] in ("noticed", "answered")], "notice_at")
            if row:
                out[sid] = {"id": row["id"], "status": "under_review", "respond_by": row["respond_by"],
                            "answered": row["status"] == "answered"}
                continue
            row = newest([r for r in rows if r["status"] == "appealed"], "resolved")
            if row:
                out[sid] = {"id": row["id"], "status": "under_appeal", "appeal_by": json.loads(row["appeal"])["by"]}
                continue
            row = newest([r for r in rows if r["status"] in ("upheld", "lapsed")], "resolved")
            out[sid] = {"id": row["id"], "status": row["status"], "resolved": row["resolved"]} if row else None
        return out

    def badge_view(self, sid: str) -> dict[str, Any] | None:
        """What a badge shows, in three reads: the stamp's status, a case under review, and how its owner was
        checked. Badges sit in READMEs and are fetched often, so they skip the rest of the stamp's page."""
        row = self.db.one("SELECT status, owner_id FROM stamps WHERE id = ?", (sid,))
        if not row:
            return None
        return {"status": row["status"], "case": self.case_for_stamp(sid),
                "owner": {"identity": self.identity_from(self.identities(row["owner_id"]))}}

    def set_pending_policy(self, sid: str, pending: dict[str, Any] | None) -> None:
        self.db.execute("UPDATE stamps SET pending_policy = ? WHERE id = ?",
                        (json.dumps(pending) if pending is not None else None, sid))

    # ------------------------------------------------------------ owner-defined fingerprint procedures
    def known_recipes(self, rids: Iterable[str]) -> set[str]:
        """Which of these procedures are published here."""
        return {r["digest"] for r in self.db.in_batches("SELECT digest FROM recipes WHERE digest IN ({IN})",
                                                        sorted(rids))}

    def recipe(self, rid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM recipes WHERE digest = ?", (rid,))
        return {"digest": rid, **json.loads(row["doc"]), "published_by": row["owner_id"], "published": row["created"]} \
            if row else None

    def publish_recipe(self, oid: str, rid: str, doc: dict[str, Any]) -> None:
        if self.db.one("SELECT 1 AS x FROM recipes WHERE digest = ?", (rid,)):
            return
        self.db.execute("INSERT INTO recipes (digest, owner_id, name, doc, created) VALUES (?, ?, ?, ?, ?)",
                        (rid, oid, doc["name"], json.dumps(doc, sort_keys=True), now()))
        self.log_append("recipe.published", oid, {"digest": rid, "name": doc["name"]})

    def owner_recipes(self, oid: str) -> int:
        row = self.db.one("SELECT COUNT(*) AS n FROM recipes WHERE owner_id = ?", (oid,))
        return int(row["n"]) if row else 0

    def stamp_recipes(self, sid: str) -> list[dict[str, Any]]:
        return self.recipes_of([sid])[sid]

    def recipes_of(self, sids: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
        """stamp_recipes() for many stamps, in one read for every 900 (0.7.8)."""
        out: dict[str, list[dict[str, Any]]] = {sid: [] for sid in sids}
        for r in self.db.in_batches("SELECT sr.stamp_id, r.digest, r.name, r.doc FROM stamp_recipes sr JOIN recipes r "
                                    "ON r.digest = sr.digest WHERE sr.stamp_id IN ({IN}) ORDER BY r.name", list(out)):
            out[r["stamp_id"]].append({"digest": r["digest"], "name": r["name"],
                                       "about": json.loads(r["doc"]).get("about", "")})
        return out

    def active_recipes(self, limit: int = 200) -> list[dict[str, Any]]:
        """Recipes used by at least one live stamp, most used first: what an agent should run."""
        rows = self.db.query(
            "SELECT r.digest, r.doc, COUNT(DISTINCT s.owner_id) AS n FROM stamp_recipes sr JOIN stamps s ON s.id = sr.stamp_id "
            "JOIN recipes r ON r.digest = sr.digest WHERE s.status = 'active' "
            "GROUP BY r.digest, r.doc, r.created ORDER BY n DESC, r.created LIMIT ?", (limit,))
        return [{"digest": r["digest"], **json.loads(r["doc"])} for r in rows]

    def set_listed(self, sid: str, listed: bool) -> None:
        self.db.execute("UPDATE stamps SET listed = ?, updated = ? WHERE id = ?", (1 if listed else 0, now(), sid))
        self.log_append("stamp.listing", sid, {"listed": listed})

    def search_stamps(self, q: str = "", owner_id: str | None = None, before: int | None = None,
                      limit: int = 20) -> list[dict[str, Any]]:
        """Listed, active stamps, newest first. ``q`` matches the title, version, kind or owner name."""
        where = ["s.listed = 1", "s.status = 'active'", "o.status = 'active'"]
        params: list[Any] = []
        for word in q.lower().split()[:6]:
            like = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(LOWER(s.title) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(s.version, '')) LIKE ? ESCAPE '\\' "
                         "OR LOWER(COALESCE(s.kind, '')) LIKE ? ESCAPE '\\' OR LOWER(o.name) LIKE ? ESCAPE '\\')")
            params += [like, like, like, like]
        if owner_id:
            where.append("s.owner_id = ?")
            params.append(owner_id)
        if before:
            where.append("s.created < ?")
            params.append(before)
        rows = self.db.query(
            "SELECT s.id, s.title, s.version, s.kind, s.files, s.created, s.owner_id, o.name AS owner_name "
            "FROM stamps s JOIN owners o ON o.id = s.owner_id WHERE " + " AND ".join(where) +
            " ORDER BY s.created DESC, s.id LIMIT ?", (*params, max(1, min(limit, 50))))
        # the same rules as the stamp page: a new domain does not count, and the level says what was checked.
        # Every owner on the page is read at once: two reads, however many owners (0.7)
        oids = [r["owner_id"] for r in rows]
        domains, idents = self.verified_domains_of(oids), self.identities_of(oids)

        def who(oid: str) -> dict[str, Any] | None:
            ident = self.identity_from(idents[oid])
            return {"level": ident["level"], "label": ident["label"]} if ident else None

        return [{"id": r["id"], "title": r["title"], "version": r["version"], "kind": r["kind"],
                 "files": r["files"], "created": r["created"],
                 "owner": {"id": r["owner_id"], "name": r["owner_name"],
                           "verified": any(not d["new"] for d in domains[r["owner_id"]]), "identity": who(r["owner_id"])}}
                for r in rows]

    # ------------------------------------------------------------ owner claims and proofs
    def add_claim(self, sid: str, act: str, kid: str, jws: str) -> None:
        self.add_claims([(sid, act, kid, jws)])

    def add_claims(self, new: Iterable[tuple[str, str, str, str]]) -> None:
        """What owners signed, each for a stamp, an act and a key, in the order they are kept."""
        t = now()
        self.db.insert("claims", ("stamp_id", "act", "kid", "jws", "ts"), [(*c, t) for c in new])

    def files_claims(self, sid: str, most: int) -> list[str]:
        """What the owner signed for the newest later uploads of a stamp, one for each, at most ``most``."""
        return [r["jws"] for r in self.db.query("SELECT jws FROM claims WHERE stamp_id = ? AND act = 'files' ORDER BY "
                                                "id DESC LIMIT ?", (sid, most))]

    def count_third_party(self, sid: str, shas: list[str]) -> int:
        """How many of these files of a stamp carry no claim, since another publisher signed them (0.7.9)."""
        rows = self.db.in_batches("SELECT sha256 FROM files WHERE stamp_id = ? AND third_party = 1 "
                                  "AND sha256 IN ({IN})", list(dict.fromkeys(shas)), (sid,))
        held = {r["sha256"] for r in rows}
        return sum(h in held for h in shas)

    def claims_for(self, sid: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT act, kid, jws, ts FROM claims WHERE stamp_id = ? ORDER BY id", (sid,))

    def _most_needed(self, kind: str, place: str, text: str, first: tuple[str, str, str]) -> str:
        """Two columns for the rows of a stamp: how many there are (n), and how many bytes a row's text takes with those
        of the rows needed more (upto). A mirror, an audit and a move read them from a proof, and none of them can do
        without the registration, the attestations and the newest row of each kind, which says how the stamp is now.
        Next come the uploads, which a move takes along, and then the others, the newest first (0.7.8)."""
        need = (f"CASE WHEN {kind} IN ('{first[0]}', '{first[1]}') OR newest = 1 THEN 0 "
                f"WHEN {kind} = '{first[2]}' THEN 1 ELSE 2 END")
        return (f"COUNT(*) OVER () AS n, SUM({self._bytes(text)}) OVER (ORDER BY {need}, {place} DESC "
                "ROWS UNBOUNDED PRECEDING) AS upto")

    def times_claimed(self, sid: str, act: str) -> int:
        row = self.db.one("SELECT COUNT(*) AS n FROM claims WHERE stamp_id = ? AND act = ?", (sid, act))
        return int(row["n"])  # type: ignore[index]

    def newest_claims(self, sid: str, most: int) -> tuple[list[dict[str, Any]], int, int]:
        """What the owner signed about a stamp, oldest first, as much as ``most`` bytes hold of what is needed most, how
        many claims there are, and the bytes of those."""
        needed = self._most_needed("act", "id", "jws", ("register", "attest", "files"))
        rows = self.db.query(
            f"SELECT act, kid, jws, ts, n, upto FROM (SELECT x.*, {needed} FROM (SELECT id, act, kid, jws, ts, "
            "ROW_NUMBER() OVER (PARTITION BY act ORDER BY id DESC) AS newest FROM claims WHERE stamp_id = ?) x) y "
            "WHERE upto <= ? ORDER BY id", (sid, most))
        return [{k: r[k] for k in ("act", "kid", "jws", "ts")} for r in rows], *self._most_read(rows)

    def newest_openings(self, sid: str, most: int) -> tuple[dict[str, Any], int, int]:
        """The payloads behind the log entries about a stamp, by entry, as many as ``most`` bytes hold of what is needed
        most, how many there are, and the bytes of those."""
        needed = self._most_needed("kind", "seq", "payload", ("stamp.registered", "stamp.attested", "stamp.files"))
        rows = self.db.query(
            f"SELECT seq, payload, n, upto FROM (SELECT x.*, {needed} FROM (SELECT o.seq, l.kind, o.payload, "
            "ROW_NUMBER() OVER (PARTITION BY l.kind ORDER BY o.seq DESC) AS newest FROM log l JOIN log_openings o "
            "ON o.seq = l.seq WHERE l.subject IN (?, ?)) x) y WHERE upto <= ? ORDER BY seq",
            (sid, private_subject(sid), most))
        return {str(r["seq"]): json.loads(r["payload"]) for r in rows}, *self._most_read(rows)

    @staticmethod
    def _most_read(rows: Sequence[dict[str, Any]]) -> tuple[int, int]:
        """How many rows there are in all, and the bytes of the texts of these (_most_needed)."""
        return (int(rows[0]["n"]), max(int(r["upto"]) for r in rows)) if rows else (0, 0)

    def logged_since(self, subject: str, kinds: Sequence[str], since: int) -> int:
        """How many entries of these kinds the log has about a stamp or an owner since a time."""
        row = self.db.one(f"SELECT COUNT(*) AS n FROM log WHERE subject IN (?, ?) AND kind IN "
                          f"({', '.join('?' for _ in kinds)}) AND ts >= ?",
                          (subject, private_subject(subject), *kinds, since))
        return int(row["n"])  # type: ignore[index]

    def owner_signed(self, sid: str) -> bool:
        return self.db.one("SELECT 1 AS x FROM claims WHERE stamp_id = ? AND act IN ('register', 'attest') LIMIT 1",
                           (sid,)) is not None

    def _keep_openings(self, stamps: dict[str, dict[str, Any]], set_by: dict[str, dict[str, Any]]) -> None:
        """Before the policies of these stamps change, keep the payload behind the entry that set each, if it was logged
        before payloads were kept. Only what has the logged digest is kept."""
        have = {r["seq"] for r in self.db.in_batches("SELECT seq FROM log_openings WHERE seq IN ({IN})",
                                                     sorted(e["seq"] for e in set_by.values()))}
        old = {sid: e for sid, e in set_by.items() if e["seq"] not in have}
        signed: dict[str, list[str]] = {sid: [] for sid in old}
        for r in self.db.in_batches("SELECT stamp_id, jws FROM claims WHERE act = 'register' AND stamp_id IN ({IN}) "
                                    "ORDER BY id", list(old)):
            signed[r["stamp_id"]].append("sha256:" + sha256_hex(r["jws"].encode()))
        rows = []
        for sid, e in old.items():
            d = stamps[sid]
            may: list[Any] = [json.loads(d["policy"])]
            if e["kind"] == "stamp.registered":
                base = {"owner": d["owner_id"], "title": d["title"], "bundle": d["digest"],
                        **({"sent": d["sent"]} if d.get("sent") else {}), "policy": may[0]}
                may = [base, *({**base, "claim": c} for c in signed[sid])]
            rows += [(e["seq"], canonical_json(c).decode()) for c in may if digest_json(c) == e["digest"]][:1]
        self.db.insert("log_openings", ("seq", "payload"), rows, "ON CONFLICT (seq) DO NOTHING")

    # which entries are about a subject: for a stamp, those of cases about it too. Its values: about()
    _ABOUT = ("l.subject IN (SELECT CAST(? AS TEXT) UNION ALL SELECT CAST(? AS TEXT) UNION ALL "
              "SELECT id FROM disputes WHERE stamp_id = ?)")

    def log_pages(self, subject: str) -> Iterator[list[dict[str, Any]]]:
        """Log entries about a subject, LOG_PAGE at a time. The plus signs keep a database from reading the whole log in
        order, to find the few of one subject."""
        about = (subject, private_subject(subject), subject)
        rows = self._without_empty_salt(self.db.query(
            self._LOG_SELECT + f"WHERE {self._ABOUT} ORDER BY +l.seq LIMIT ?", (*about, LOG_PAGE)))
        if rows:
            yield rows
        if len(rows) == LOG_PAGE:   # where the others begin and end, in one read, and then each page by its entries
            pages = self.db.query("SELECT MIN(seq) AS first, MAX(seq) AS last FROM (SELECT l.seq, (ROW_NUMBER() OVER "
                                  f"(ORDER BY +l.seq) - 1) / {LOG_PAGE:d} AS page FROM log l WHERE {self._ABOUT} AND "
                                  "+l.seq > ?) x GROUP BY page ORDER BY 1", (*about, rows[-1]["seq"]))
            # by the entries' numbers: SQLite would take the index of the subjects, and go through all of them each time
            of = self._ABOUT if self.db.dialect == "postgres" else self._ABOUT.replace("l.subject IN", "+l.subject IN")
            for p in pages:
                yield self._without_empty_salt(self.db.query(
                    self._LOG_SELECT + f"WHERE l.seq BETWEEN ? AND ? AND {of} ORDER BY l.seq",
                    (p["first"], p["last"], *about)))

    def log_for(self, subject: str) -> list[dict[str, Any]]:
        """Log entries about a subject, all at once."""
        return [e for page in self.log_pages(subject) for e in page]

    def log_ends(self, subject: str, most: int) -> tuple[list[dict[str, Any]], int]:
        """The first entry about a subject and its newest, ``most`` in all, and how many are between them."""
        rows = self.db.query(
            "SELECT * FROM (SELECT l.*, ROW_NUMBER() OVER (ORDER BY +l.seq) AS place, COUNT(*) OVER () AS n FROM log l "
            f"WHERE {self._ABOUT}) x WHERE place = 1 OR place > n - ? ORDER BY seq",
            (subject, private_subject(subject), subject, most - 1))
        return rows, int(rows[0]["n"]) - len(rows) if rows else 0

    def owner_domains(self, oid: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT domain, method, challenge, verified_at FROM domains "
                             "WHERE owner_id = ? AND verified_at IS NOT NULL ORDER BY domain", (oid,))

    def _held(self, owners: str = "TRUE", params: Sequence[Any] = ()) -> dict[bool, int]:
        """What the live stamps of some owners hold, in features, by whether the owner proved a domain that counts: the
        features of the layers and of owners' procedures, and what their files, their images' hashes and the stamps
        themselves count as. A file that a stamp let go of counts as one still, and no more than that, so that no
        statement takes room. A withdrawn stamp keeps which files those were, unless its files were purged, so they
        count there too (0.7.10, the last look). ``owners``: a condition on owner_id."""
        proved = f"owner_id IN (SELECT owner_id FROM domains WHERE {self._COUNTS}) AS proved"
        out = {True: 0, False: 0}
        own = 0
        params = (now() - self.domain_min_age, *params)
        for r in self.db.query(f"SELECT {proved}, COUNT(*) AS files, COUNT(dhash) AS images, COUNT(recipes) AS own, "
                               f"{FEATURE_SUM} FROM files WHERE {owners} GROUP BY 1", params):
            out[bool(r["proved"])] += int(r["n"]) + FILE_FEATURES * int(r["files"]) + IMAGE_FEATURES * int(r["images"])
            own += int(r["own"])
        for r in self.db.query(f"SELECT {proved}, COALESCE(SUM(CASE WHEN status != 'withdrawn' THEN 1 ELSE 0 END), 0) "
                               "AS n, COALESCE(SUM(CASE WHEN status != 'withdrawn' THEN shipped WHEN files > 0 THEN "
                               f"disclaimed ELSE 0 END), 0) AS listed FROM stamps WHERE {owners} GROUP BY 1", params):
            out[bool(r["proved"])] += STAMP_FEATURES * int(r["n"]) + FILE_FEATURES * int(r["listed"])
        if own and self.db.dialect == "postgres":   # each of a file's procedures: its rate, and how many features
            for r in self.db.query(f"SELECT {proved}, SUM((r.value ->> 1)::bigint) AS n FROM files, "
                                   f"json_each(recipes::json) AS r WHERE recipes IS NOT NULL AND {owners} GROUP BY 1",
                                   params):
                out[bool(r["proved"])] += int(r["n"] or 0)
        elif own:
            for r in self.db.query(f"SELECT {proved}, recipes FROM files WHERE recipes IS NOT NULL AND {owners}",
                                   params, raw=True):
                out[bool(r["proved"])] += sum(int(x[1]) for x in json.loads(r["recipes"]).values() if x)
        return out

    def owner_usage(self, oid: str) -> dict[str, int]:
        """What an owner's live stamps hold. ``features`` is what the quotas count (_held)."""
        row = self.db.one("SELECT COUNT(*) AS stamps, COALESCE(SUM(files), 0) AS files FROM stamps "
                          "WHERE owner_id = ? AND status != 'withdrawn'", (oid,))
        return {"stamps": int(row["stamps"]), "files": int(row["files"]),  # type: ignore[index]
                "features": sum(self._held("owner_id = ?", (oid,)).values())}

    def features_stored(self) -> dict[str, int]:
        """What the whole registry holds, and what owners with no verified domain hold of it, in features (_held)."""
        held = self._held()
        return {"total": sum(held.values()), "unverified": held[False]}

    def purge_files(self, sid: str, *, let_go: bool = False) -> None:
        """Delete a stamp's fingerprints (after the owner withdraws it). The stamp record and log stay. ``let_go``: and
        which files it let go of, as an operator does it to free all the room that a stamp takes."""
        with self.db.transaction():
            self.hold_lists()   # for a caller that holds something by now, this is held too (hold_lists)
            self.hold_evidence()
            self.db.execute("DELETE FROM feats WHERE file_id IN (SELECT id FROM files WHERE stamp_id = ?)", (sid,))
            self.db.execute("DELETE FROM stamp_markers WHERE stamp_id = ?", (sid,))
            self.db.execute("DELETE FROM files WHERE stamp_id = ?", (sid,))
            self._unlist(sid, let_go)
            # and what could tell which files the owner's statements are about, as somebody who guesses them could
            self.db.execute("UPDATE disclaimers SET salt = '' WHERE stamp_id = ?", (sid,))
            self.db.execute("UPDATE stamps SET shipped = NULL WHERE id = ?", (sid,))   # nor does it count, but what
            # the stamp let go of stays, and does (_unlist, _held)
            self.db.execute(f"DELETE FROM questions WHERE owner_id = (SELECT owner_id FROM stamps WHERE id = ?) AND "
                            f"{_CLAIMS_NO_MORE}", (sid,))
            self.db.execute("DELETE FROM upload_commits WHERE stamp_id = ?", (sid,))   # the seeds open nothing now
            # a withdrawn stamp cannot be the earlier side: its first-map evidence goes, as far as this registry holds
            # it. What was written before 0.7.8 is in the documents of its generations, with that of other stamps
            # A mirror keeps what it copied. So what was served of a map whose file in a mirror can still grow goes on
            # counting in that file's room, as in an owner's and everyone's, until drop_evidence() lets it go as it
            # lets any go. Nothing of it is served, and it covers no hash (thirteenth review, 0.7.8). What 0.7.7 wrote
            # leaves its document, and counts in its row from then on (fourteenth review)
            before = self._tile_begins()[0]
            for r in self.db.query("SELECT seq, map_entry, names FROM first_maps WHERE stamp_id = ? AND packed IS NULL "
                                   "AND names <> '[]' AND hashes <> '[]'", (sid,)):
                row = self.db.one("SELECT doc FROM first_map_docs WHERE map_entry = ?", (r["map_entry"],))
                taken = 0
                if row:
                    doc = json.loads(row["doc"])
                    blobs = doc.get("blobs") or {}
                    for name in json.loads(r["names"]):
                        if name in blobs:   # as the document held it, with a comma
                            taken += len(json.dumps({name: blobs.pop(name)}, separators=(",", ":"))) - 1
                    self.db.execute("UPDATE first_map_docs SET doc = ? WHERE map_entry = ?",
                                    (json.dumps(doc, sort_keys=True, separators=(",", ":")), r["map_entry"]))
                if taken and int(r["map_entry"]) > before:
                    self.db.execute("UPDATE first_maps SET size = ? WHERE seq = ? AND stamp_id = ? AND map_entry = ?",
                                    (taken, r["seq"], sid, r["map_entry"]))
            self.db.execute("UPDATE first_maps SET packed = NULL, hashes = '[]' WHERE stamp_id = ? AND map_entry > ? "
                            "AND COALESCE(size, 0) > 0", (sid, before))
            self.db.execute("DELETE FROM first_maps WHERE stamp_id = ? AND NOT (map_entry > ? AND COALESCE(size, 0) "
                            "> 0)", (sid, before))

    def database_bytes(self) -> int:
        """What the database takes. SQLite uses the pages of deleted rows again, so those do not count."""
        row = self.db.one("SELECT pg_database_size(current_database()) AS n" if self.db.dialect == "postgres" else
                          "SELECT (page_count - freelist_count) * page_size AS n FROM pragma_page_count(), "
                          "pragma_freelist_count(), pragma_page_size()")
        return int(row["n"])  # type: ignore[index]

    def owner_verified(self, oid: str) -> bool:
        return bool(self.owners_verified([oid]))

    def take_pending(self, sids: list[str]) -> None:
        """Give each of these stamps the policy its owner asked for, with what the owner signed, in this order. In a
        transaction. Some at a time, since each can take 70 KB (0.7.8)."""
        for i in range(0, len(sids), 100):
            asked = dict(self.pending_policies(sids[i:i + 100]))
            self.update_policies({sid: asked[sid]["policy"] for sid in sids[i:i + 100]})
            self.add_claims([(sid, "policy", asked[sid]["kid"], asked[sid]["token"]) for sid in sids[i:i + 100]
                             if asked[sid].get("token")])

    def update_policies(self, policies: dict[str, dict[str, Any]]) -> None:
        """A new policy for each of these stamps, which no longer waits for one. In one transaction, and with as many
        round trips to the database for many stamps as for one (0.7.8)."""
        with self.db.transaction():
            rows = {r["id"]: r for r in self.db.in_batches(
                "SELECT id, owner_id, title, digest, sent, policy FROM stamps WHERE id IN ({IN})", list(policies))}
            whose = {subject: sid for sid in rows for subject in (sid, private_subject(sid))}
            set_by: dict[str, dict[str, Any]] = {}   # the entry that set the policy being replaced
            for e in self.db.in_batches("SELECT seq, kind, subject, digest FROM log WHERE kind IN ('stamp.registered', "
                                        "'stamp.policy') AND subject IN ({IN})", list(whose)):
                sid = whose[e["subject"]]
                if sid not in set_by or e["seq"] > set_by[sid]["seq"]:
                    set_by[sid] = e
            self._keep_openings(rows, set_by)
            self.db.executemany("UPDATE stamps SET policy = ?, updated = ?, pending_policy = NULL WHERE id = ?",
                                [(json.dumps(policy), now(), sid) for sid, policy in policies.items()])
            self.log_append_all([("stamp.policy", sid, policy) for sid, policy in policies.items()])

    def set_stamp_status(self, sid: str, status: str, conflict_with: str | None = None,
                         cause: dict[str, Any] | None = None) -> None:
        """``cause`` names the case and the arbiter's statement behind the change, when there is one. It is
        kept with the stamp too, so that a case restores only a stamp that a case suspended."""
        kept = cause or {"by": "registry"}   # never empty from 0.6.0 on: an empty cause means "before 0.6.0"
        with self.db.transaction():
            self.db.execute("UPDATE stamps SET status = ?, conflict_with = COALESCE(?, conflict_with), updated = ?, "
                            "status_cause = ? WHERE id = ?",
                            (status, conflict_with, now(), json.dumps(kept, sort_keys=True), sid))
            self.log_append("stamp.status", sid, {"status": status, "conflict_with": conflict_with, **(cause or {})})

    def infer_status_causes(self) -> int:
        """Stamps suspended before 0.6.0 kept no cause. Where a case still keeps such a stamp suspended (upheld
        or lapsed, or under appeal from either), name that case, marked as inferred, so that the case can
        restore the stamp if its owner wins. Runs once, when the registry first starts on 0.6.0: later changes
        always record a cause. Returns how many were marked."""
        if self.meta_get("status_causes_inferred"):
            return 0
        n = 0
        for row in self.db.query("SELECT id FROM stamps WHERE status = 'suspended' AND status_cause IS NULL"):
            cases = self.other_suspending_cases(row["id"], "")
            if cases:
                self.db.execute("UPDATE stamps SET status_cause = ? WHERE id = ?",
                                (json.dumps({"case": sorted(cases)[-1], "inferred": True}, sort_keys=True), row["id"]))
                n += 1
        self.meta_set("status_causes_inferred", str(now()))
        return n

    def suspended_by_a_case(self, sid: str) -> bool:
        """The stamp is suspended because of a case, not by the operator, a purge or its owner."""
        d = self.stamp(sid) or {}
        cause = json.loads(d.get("status_cause") or "null") or {}
        return d.get("status") == "suspended" and bool(cause.get("case"))

    def arbiters_required(self) -> bool:
        """Whether the log's latest list of arbiters names any. A list whose contents were not kept counts as
        naming some, so that the operator's commands fail closed."""
        row = self.db.one("SELECT o.payload FROM log l LEFT JOIN log_openings o ON o.seq = l.seq "
                          "WHERE l.kind = 'registry.arbiters' ORDER BY l.seq DESC LIMIT 1")
        if not row:
            return False
        if row["payload"] is None:
            return True
        return bool(json.loads(row["payload"]).get("arbiters", {}).get("keys"))

    def arbiters_logged(self) -> list[dict[str, Any]]:
        """The arbiters' keys as the log last recorded them. The operator's own commands follow the log, not
        whatever the operator's shell happens to say."""
        row = self.db.one("SELECT o.payload FROM log l JOIN log_openings o ON o.seq = l.seq "
                          "WHERE l.kind = 'registry.arbiters' ORDER BY l.seq DESC LIMIT 1")
        return json.loads(row["payload"]).get("arbiters", {}).get("keys", []) if row else []

    def statement_used(self, digest: str) -> bool:
        return self.db.one("SELECT 1 AS x FROM used_statements WHERE digest = ?", (digest,)) is not None

    def use_statement(self, digest: str, case_id: str) -> None:
        self.db.execute("INSERT INTO used_statements (digest, case_id, at) VALUES (?, ?, ?)", (digest, case_id, now()))

    def holding_case(self, sid: str, appeal_days: int) -> dict[str, Any] | None:
        """A case that suspended this stamp and is not final yet: under appeal, or decided within the time to
        appeal. While any one holds, the suspended stamp still blocks conflicting registrations."""
        return self.holding_cases([sid], appeal_days).get(sid)

    def holding_cases(self, sids: Iterable[str], appeal_days: int) -> dict[str, dict[str, Any]]:
        """holding_case() for many stamps, in one read for every 900. A stamp that no case holds is left out (0.7.8)."""
        out: dict[str, dict[str, Any]] = {}
        for row in self._without_claimant(self.db.in_batches(
                "SELECT * FROM disputes WHERE stamp_id IN ({IN}) AND status IN ('upheld', 'lapsed', 'appealed') "
                "ORDER BY resolved DESC", list(dict.fromkeys(sids)))):
            if row["stamp_id"] in out or row.get("appeal_decided"):
                continue
            if row["status"] == "appealed" and json.loads(row["appeal"] or "{}").get("from") == "rejected":
                continue          # the claimant appeals a rejection: this case never suspended the stamp
            if row["status"] == "appealed" or now() <= int(row["resolved"] or 0) + appeal_days * 86400:
                out[row["stamp_id"]] = row
        return out

    def other_suspending_cases(self, sid: str, except_case: str) -> list[str]:
        """Other cases whose outcome keeps this stamp suspended: upheld or lapsed, or under appeal from one."""
        out = []
        for row in self.db.query("SELECT id, status, appeal FROM disputes WHERE stamp_id = ? AND id != ?",
                                 (sid, except_case)):
            if row["status"] in ("upheld", "lapsed") or (
                    row["status"] == "appealed" and json.loads(row["appeal"] or "{}").get("from") in ("upheld", "lapsed")):
                out.append(row["id"])
        return out

    def add_files(self, sid: str, owner_id: str, files: list[dict[str, Any]],
                  ids: list[int] | None = None) -> dict[str, int]:
        """Store file records and their features. Background features are dropped. With ids, also collect each
        file's id, in order. A few statements store any number of files (0.7.8)."""
        columns = ("id", "stamp_id", "owner_id", "path", "size", "kind", "sha256",
                   *(f"{k}_{x}" for k in SIM_LAYER_NAMES for x in ("s", "k")), "dhash", "recipes", "publisher",
                   "third_party", "cond_key")
        rows: list[tuple[Any, ...]] = []
        procedures: dict[str, None] = {}
        marks: list[tuple[str, int]] = []
        n_feats = added_bytes = held = 0
        with self.db.transaction():
            fids = self.db.new_ids("files", len(files))
            for fid, e in zip(fids, files):
                # a third-party file is listed, and carries no claim: no features, no procedures, no marker (0.7.2)
                third = bool(e.get("third_party"))
                lay = {k: (None if third else e.get(k)) for k in SIM_LAYER_NAMES}
                own = {} if third else (e.get("recipes") or {})
                rows.append((
                    fid, sid, owner_id, "", int(e.get("size", 0)), e.get("kind"),   # no path: a registry needs none
                    str(e["sha256"]).lower(),
                    *(x for k in SIM_LAYER_NAMES
                      for x in ((lay[k]["s"], len(lay[k]["h"])) if lay[k] else (None, None))),
                    None if third else e.get("dhash"),
                    json.dumps({rid: [int(lay_["s"]), len(lay_["h"])] for rid, lay_ in sorted(own.items())})
                    if own else None,
                    json.dumps(e["signed_reported"], sort_keys=True) if e.get("signed_reported") else None,
                    (LET_GO if e["third_party"] == LET_GO else 1) if third else 0,
                    None if third else e.get("conditional_on")))
                procedures.update(dict.fromkeys(own))
                if sid in ([] if third else e.get("markers", []) or []):
                    marks.append((sid, fid))
                if not e.get("member") and "!/" not in str(e.get("path", "")):   # a file inside an archive
                    added_bytes += int(e.get("size", 0))                         # is counted in the archive
            self.db.insert("files", columns, rows)
            del rows
            self.db.insert("stamp_recipes", ("stamp_id", "digest"), [(sid, rid) for rid in procedures],
                           "ON CONFLICT (stamp_id, digest) DO NOTHING")
            self.db.insert("stamp_markers", ("stamp_id", "file_id"), marks)
            part: list[Any] = []   # rows of (layer, value, file id), some 100,000 to a statement
            for fid, e in [*zip(fids, files), (0, {})]:   # and once more, for the last ones
                if part and (held >= 100_000 or not fid):
                    self.db.insert_numbers("feats", ("layer", "h", "file_id"), list(np.concatenate(part, axis=1)))
                    part, held = [], 0
                for layer, h in ({} if e.get("third_party") else feature_rows(e)).items():
                    part.append(np.stack([np.full(len(h), layer), h, np.full(len(h), fid)]))
                    held += len(h)
                    n_feats += len(h)
            self.db.execute("UPDATE stamps SET files = files + ?, bytes = bytes + ?, updated = ? WHERE id = ?",
                            (len(files), added_bytes, now(), sid))
        if ids is not None:
            ids.extend(fids)
        return {"files": len(files), "features": n_feats}

    # ------------------------------------------------------------ what each upload commits to (from 0.6.4)
    def keep_commitment(self, seq: int, sid: str, seed: bytes, root: bytes, parts: int, file_ids: list[int],
                        entry: int | None = None) -> None:
        """The seed stays here: it makes every leaf's salt, so it is what lets the registry open one leaf later.
        Each file notes the entry that commits to it. entry: the entry that holds the commitment, public."""
        self.db.execute("INSERT INTO upload_commits (seq, stamp_id, seed, root, parts, files, entry) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (seq, sid, seed.hex(), root.hex(), parts, json.dumps(file_ids), entry))
        self.db.execute_in("UPDATE files SET commit_seq = ? WHERE id IN ({IN})", file_ids, [seq])

    def log_commitment(self, upload: int, sid: str, seed: bytes, root: bytes, parts: int,
                       file_ids: list[int], moved: bool = False) -> dict[str, Any]:
        """An upload's commitment, in an entry of its own right after the upload, in its transaction (0.7). Its
        payload holds only the root, the count of parts and the upload's entry, and is public. An unlisted stamp's
        registration holds its title, so its commitment could not be read from that entry. moved: the upload is
        an import of a stamp that moved here, whose files are older than this entry, so it dates nothing."""
        entry = self.log_append(COMMIT_KIND, sid, {"commit": {"root": root.hex(), "parts": parts}, "upload": upload,
                                                   **({"moved": True} if moved else {})})
        # the first upload is the registration: every path that ranks matches breaks a tie by it (0.7.2)
        self.db.execute("UPDATE stamps SET seq = ? WHERE id = ? AND seq IS NULL", (upload, sid))
        self.keep_commitment(upload, sid, seed, root, parts, file_ids, entry=entry["seq"])
        return entry

    def commitments_for(self, stamp_ids: list[str]) -> list[dict[str, Any]]:
        """Every upload commitment of these stamps: its upload's entry, the entry that holds it, its seed, root,
        count of parts, its files' ids in their places, and how long the text is that is kept of those that were let go
        of (closed_of)."""
        rows = self.db.in_batches("SELECT seq, stamp_id, seed, root, parts, files, entry, LENGTH(closed) AS closed "
                                  "FROM upload_commits WHERE stamp_id IN ({IN})", stamp_ids) if stamp_ids else []
        return [{"seq": int(r["seq"]), "stamp_id": r["stamp_id"], "seed": bytes.fromhex(r["seed"]), "root": r["root"],
                 "parts": int(r["parts"]), "files": [int(f) for f in json.loads(r["files"])],
                 "entry": int(r["entry"]) if r["entry"] is not None else None, "closed": int(r["closed"] or 0)}
                for r in sorted(rows, key=lambda r: int(r["seq"]))]

    def closed_of(self, uploads: Iterable[int]) -> dict[int, dict[int, commit.Closed]]:
        """What is kept of the files of these uploads that were let go of (closed_in), by the uploads' entries. It can
        be megabytes for one, so a map reads it for a few at a time (0.7.10)."""
        return {int(r["seq"]): closed_in(r["closed"]) for r in self.db.in_batches(
            "SELECT seq, closed FROM upload_commits WHERE closed IS NOT NULL AND seq IN ({IN})", list(uploads))}

    def registration_commit(self, sid: str) -> dict[str, Any] | None:
        """What the stamp's registration logged as its commitment, so a mirror can recompute that entry's digest."""
        row = self.db.one("SELECT u.root, u.parts FROM upload_commits u JOIN log l ON l.seq = u.seq "
                          "WHERE u.stamp_id = ? AND l.kind = 'stamp.registered'", (sid,))
        return {"root": row["root"], "parts": int(row["parts"])} if row else None

    def evidenced(self, stamp_ids: list[str]) -> tuple[dict[int, int], dict[int, int]]:
        """For these stamps' uploads: when the first first-map evidence was written, and when the first build tried,
        with or without evidence."""
        first: dict[int, int] = {}
        tried: dict[int, int] = {}
        for r in self.db.in_batches(
                "SELECT seq, MIN(made) AS tried, MIN(CASE WHEN hashes <> '[]' THEN made END) AS first FROM first_maps "
                "WHERE stamp_id IN ({IN}) GROUP BY seq, stamp_id", stamp_ids):
            tried[int(r["seq"])] = int(r["tried"])
            if r["first"] is not None:
                first[int(r["seq"])] = int(r["first"])
        return first, tried

    def evidence_hashes(self, stamp_ids: list[str]) -> dict[str, dict[int, set[str]]]:
        """For each of these stamps, the hashes that each upload's evidence covers. The first row of an upload that
        covers one names it."""
        done: dict[str, dict[int, set[str]]] = {}
        for r in self.db.in_batches("SELECT seq, stamp_id, hashes FROM first_maps WHERE hashes <> '[]' AND stamp_id IN "
                                    "({IN})", stamp_ids):
            done.setdefault(r["stamp_id"], {}).setdefault(int(r["seq"]), set()).update(json.loads(r["hashes"]))
        return done

    def keep_first_maps(self, map_entry: int, notice: dict[str, Any], made: dict[str, Any]) -> None:
        """A generation's first-map evidence, in the transaction that logs it: one document, with the bundles that the
        evidence needs packed, and one row for each upload it covers, with its evidence packed."""
        doc = {"format": "grantstamp.first-maps/1", "map_entry": map_entry, "uploads": sorted(made["commits"])}
        if made["commits"]:
            doc.update(notice=notice, index=made["index"], blobs={}, bundles={})
        self.db.execute("INSERT INTO first_map_docs (map_entry, doc, packed, size, unproven) VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT (map_entry) DO NOTHING", (map_entry, json.dumps(
                            doc, sort_keys=True, separators=(",", ":")), made["packed"], made["size"],
                            made.get("unproven", 0)))
        self.db.executemany(
            "INSERT INTO first_maps (seq, stamp_id, map_entry, made, hashes, names, packed, size) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (seq, stamp_id, map_entry) DO NOTHING",
            [(u["upload"], u["stamp_id"], map_entry, int(notice["made"]), json.dumps(u["hashes"]),
              json.dumps(u["names"]), u["packed"], u["size"]) for u in made["uploads"]])
        # a stamp withdrawn while the map was built takes its evidence with it. A withdrawal logs before it deletes, and
        # the entry of this map is logged already, so one of the two sees the other's rows (0.7.8)
        self.db.execute("DELETE FROM first_maps WHERE map_entry = ? AND stamp_id IN "
                        "(SELECT id FROM stamps WHERE status = 'withdrawn')", (map_entry,))

    def _bytes(self, column: str) -> str:
        """The bytes that a text or a blob takes. LENGTH counts a text's characters."""
        return f"OCTET_LENGTH({column})" if self.db.dialect == "postgres" else f"LENGTH(CAST({column} AS BLOB))"

    def _tile_begins(self) -> tuple[int, int]:
        """The last entry of the log before those that share a file of a mirror with the next one, and how many of
        those there are."""
        last = self.db.one("SELECT COALESCE(MAX(seq), 0) AS n FROM log")
        place = int(last["n"]) % tlog.TILE_WIDTH  # type: ignore[index]
        return int(last["n"]) - place, place  # type: ignore[index]

    def _doc_bytes(self) -> str:
        """The bytes of a map's document of first-map evidence, without that of its uploads."""
        return f"{self._bytes('doc')} + COALESCE(size, 0)"

    def evidence_held(self) -> tuple[dict[str, int], int, int, int, int]:
        """How many bytes of first-map evidence are kept, as they are served: each owner's, all, and those of the maps
        whose entries share a file of a mirror with the next one. The bundles of a map, and what older versions kept,
        count in the last two alone. Then how many entries of the log that file holds so far, and the bytes of the
        bundles that owners without a verified domain brought (0.7.8)."""
        owners = {r["owner_id"]: int(r["n"]) for r in self.db.query(
            "SELECT s.owner_id, SUM(f.size) AS n FROM first_maps f JOIN stamps s ON s.id = f.stamp_id "
            "WHERE f.size > 0 GROUP BY s.owner_id")}
        held, here, (before, place) = 0, 0, self._tile_begins()
        for table, size in (("first_maps", "size"), ("first_map_docs", self._doc_bytes())):
            r = self.db.one(f"SELECT COALESCE(SUM({size}), 0) AS n, COALESCE(SUM(CASE WHEN map_entry > ? THEN {size} "
                            f"ELSE 0 END), 0) AS here FROM {table}", (before,))
            held, here = held + int(r["n"]), here + int(r["here"])  # type: ignore[index]
        brought = self.db.one("SELECT COALESCE(SUM(unproven), 0) AS n FROM first_map_docs")
        return owners, held, here, place, int(brought["n"])  # type: ignore[index]

    def drop_evidence(self, most: Sequence[int], until: int) -> None:
        """Make room for the evidence of the next maps. ``most``: nodemap.evidence_rooms(). Once more than half of a
        room is taken, its oldest evidence goes, until three eighths are left: an owner's own, that of all without a
        verified domain, or everyone's with the maps' bundles. Only maps made before ``until`` lose any, and none
        whose file in a mirror can still grow, as mirrors keep what they have. A row that names hashes stays without
        its evidence, so that no upload gets its first evidence twice (0.7.8)."""
        by_owner, held, _here, _place, brought = self.evidence_held()
        if held <= most[3] // 2 and brought + sum(by_owner.values()) <= most[2] // 2 \
                and max(by_owner.values(), default=0) <= min(most[:2]) // 2:
            return   # whoever has a domain
        verified = self.owners_verified(list(by_owner))
        unproven = brought + sum(n for oid, n in by_owner.items() if oid not in verified)
        full = [oid for oid, n in by_owner.items() if n > most[oid in verified] // 2]
        if held <= most[3] // 2 and unproven <= most[2] // 2 and not full:
            return
        last = self.db.one("SELECT COALESCE(MAX(seq), 0) AS n FROM log WHERE kind = 'map.generation' AND ts < ? "
                           "AND seq <= ?", (until, self._tile_begins()[0]))
        old = int(last["n"])  # type: ignore[index]
        rows = [(int(r["map_entry"]), r["owner_id"], int(r["n"])) for r in self.db.query(
            "SELECT f.map_entry, s.owner_id, SUM(f.size) AS n FROM first_maps f JOIN stamps s ON s.id = f.stamp_id "
            "WHERE f.size > 0 AND f.map_entry <= ? GROUP BY f.map_entry, s.owner_id ORDER BY f.map_entry", (old,))]
        docs = [(int(r["map_entry"]), "", int(r["n"])) for r in self.db.query(
            f"SELECT map_entry, {self._doc_bytes()} AS n FROM first_map_docs WHERE map_entry <= ?", (old,))]
        theirs = [(int(r["map_entry"]), "", int(r["n"])) for r in self.db.query(
            "SELECT map_entry, unproven AS n FROM first_map_docs WHERE map_entry <= ? AND unproven > 0", (old,))]

        def goes(those: Iterable[tuple[int, str, int]], takes: int, room: int) -> int:
            """The last map that loses evidence, of those in order."""
            to = 0
            for m, _of, n in those if takes > room // 2 else ():
                if takes <= room * 3 // 8:
                    break
                to, takes = m, takes - n
            return to
        whose = "size > 0 AND stamp_id IN (SELECT id FROM stamps WHERE owner_id"
        cuts: list[tuple[int, str, tuple[Any, ...]]] = [
            (goes(sorted([*rows, *docs]), held, most[3]), "TRUE", ()),
            (goes(sorted([*theirs, *(r for r in rows if r[1] not in verified)]), unproven, most[2]),
             f"{whose} NOT IN (SELECT owner_id FROM domains WHERE {self._COUNTS}))", (now() - self.domain_min_age,)),
            *((goes([r for r in rows if r[1] == oid], by_owner[oid], most[oid in verified]), f"{whose} = ?)", (oid,))
              for oid in full)]
        with self.db.transaction():
            self.hold_evidence()   # a withdrawal at once would take its rows and documents in another order
            if cuts[1][0]:   # the bundles of those maps stay for whoever else needs them, as everyone's
                self.db.execute("UPDATE first_map_docs SET unproven = 0 WHERE map_entry <= ?", (cuts[1][0],))
            for to, which, of in cuts:
                if to:
                    which = f"WHERE map_entry <= ? AND names <> '[]' AND {which} AND hashes"
                    self.db.execute(f"DELETE FROM first_maps {which} = '[]'", (to, *of))
                    self.db.execute(f"UPDATE first_maps SET packed = NULL, names = '[]', size = 0 {which} <> '[]'",
                                    (to, *of))
            self.db.execute("DELETE FROM first_map_docs WHERE map_entry <= ? AND NOT EXISTS (SELECT 1 FROM "
                            "first_maps f WHERE f.map_entry = first_map_docs.map_entry AND f.names <> '[]')", (old,))

    def first_map_sizes(self, after: int, limit: int, max_bytes: int | None = None) -> dict[int, int]:
        """Each map generation's entry after `after`, oldest first, with the bytes that its document of first-map
        evidence takes. With max_bytes, the list stops before they pass that many, but holds at least one."""
        rows = self.db.query(
            f"SELECT l.seq, COALESCE({self._bytes('d.doc')}, 0) + COALESCE(d.size, 0) + (SELECT "
            "COALESCE(SUM(f.size), 0) FROM first_maps f WHERE f.map_entry = l.seq AND f.packed IS NOT NULL) AS size "
            "FROM log l LEFT JOIN first_map_docs d ON d.map_entry = l.seq "
            "WHERE l.kind = 'map.generation' AND l.seq > ? ORDER BY l.seq LIMIT ?", (after, limit))
        sizes: dict[int, int] = {}
        for r in rows:
            if sizes and max_bytes is not None and sum(sizes.values()) + int(r["size"]) > max_bytes:
                break
            sizes[int(r["seq"])] = int(r["size"])
        return sizes

    def first_map_doc(self, seq: int) -> dict[str, Any]:
        """The document of first-map evidence that a map generation's entry has. One that wrote none gets an empty
        document, so that a mirror knows there is nothing to copy."""
        doc: dict[str, Any] = {"format": "grantstamp.first-maps/1", "map_entry": seq, "uploads": []}
        parts = self.db.binary("SELECT doc, packed FROM first_map_docs WHERE map_entry = ?", (seq,))
        if parts:
            doc = json.loads(parts[0]["doc"])
        parts += self.db.binary("SELECT packed FROM first_maps WHERE map_entry = ? ORDER BY seq, stamp_id", (seq,))
        for r in parts:
            for part, held in json.loads(zlib.decompress(r["packed"])).items() if r["packed"] else ():
                doc[part].update(held)
        return doc

    def map_generation_at(self, *seqs: int) -> bool:
        """Whether any of these log entries is a map generation's."""
        marks = ",".join("?" for _ in seqs)
        return self.db.one(f"SELECT 1 AS one FROM log WHERE kind = 'map.generation' AND seq IN ({marks}) LIMIT 1",
                           tuple(seqs)) is not None

    def parts_by_file(self, file_ids: list[int]) -> dict[int, dict[str, commit.Part]]:
        """What stored files commit to, by their ids, read back the way file_parts reads a request. A few reads
        for any number of files."""
        rows = {r["id"]: r for r in self.db.in_batches(
            f"SELECT id, sha256, dhash, recipes, {LAYER_COLUMNS} FROM files WHERE id IN ({{IN}})", file_ids)}
        feats: dict[int, dict[int, Any]] = {f: {} for f in file_ids}
        ids = np.array(sorted(rows), dtype=np.int64)
        for start in range(0, len(ids), self.db.many):
            some = ids[start:start + self.db.many]
            for layer in LAYER_NAMES:   # as arrays: a stamp can hold a million features (0.7.8)
                at, h = self.db.found(_BY_FILE, some, [layer])
                o = np.argsort(at, kind="stable")
                at, h = at[o], h[o]
                cuts = np.flatnonzero(np.r_[True, at[1:] != at[:-1]]).tolist() if len(at) else []
                for a, b in zip(cuts, [*cuts[1:], len(at)]):
                    feats[int(some[at[a]])][layer] = h[a:b]
        out = {}
        for f in file_ids:
            if f not in rows:
                continue
            r = rows[f]
            meta = {name: {"s": int(r[f"{name}_s"]), "k": int(r[f"{name}_k"])}
                    for name in SIM_LAYER_NAMES if r[f"{name}_s"] is not None}
            if r["recipes"]:
                meta["recipe"] = {"recipes": {rid: [int(x[0]), int(x[1])] for rid, x in json.loads(r["recipes"]).items()}}
            out[f] = parts_of(r["sha256"], r["dhash"], feats[f], meta)
        return out

    def _stored_parts(self, file_ids: list[int]) -> list[dict[str, commit.Part]]:
        """What a set of stored files commits to, in the order given."""
        got = self.parts_by_file(file_ids)
        return [got[f] for f in file_ids if f in got]

    def upload_commitment(self, seq: int, sid: str) -> "commit.Upload | None":
        """An upload's commitment, made again from what is stored. None when it kept none, or its files were purged.
        Uploads from 0.7 have a padded tree, and those before it do not."""
        row = self.db.one("SELECT seed, root, files, closed FROM upload_commits WHERE seq = ? AND stamp_id = ?",
                          (seq, sid))
        if row is None:
            return None
        ids, closed = json.loads(row["files"]), closed_in(row["closed"])
        stored = self.parts_by_file(ids)
        parts = [closed.get(i) or stored[f] for i, f in enumerate(ids) if f in stored]
        for pad in (True, False):
            upload = commit.Upload(bytes.fromhex(row["seed"]), parts, pad=pad)
            if upload.root().hex() == row["root"]:
                return upload
        return None

    def commit_old_uploads(self, stamps: int = 50) -> list[dict[str, Any]]:
        """Files that no commitment covers, from before 0.6.4 or moved here, get their roots: one log entry for each
        stamp, a few stamps at a time, each stamp at once. As the earlier of two uploads, such files date from that
        entry. Then uploads from 0.6.4 to 0.6.10 of listed stamps, whose commitment sits in their own entry's
        payload, get it in an entry of its own (0.7). As the earlier of two, such an upload dates from that entry.
        An unlisted stamp's upload from before 0.7 gets none: its count of files was never public, and the
        commitment was not padded. Safe to run again: it picks up where it stopped."""
        todo = self.db.query("SELECT DISTINCT stamp_id FROM files WHERE commit_seq IS NULL ORDER BY stamp_id LIMIT ?",
                             (stamps,))
        made = []
        for r in todo:
            sid = r["stamp_id"]
            ids = [x["id"] for x in self.db.query("SELECT id FROM files WHERE stamp_id = ? AND commit_seq IS NULL "
                                                  "ORDER BY id", (sid,))]
            seed = commit.new_seed()
            root, parts = commit.root_and_parts(seed, self._stored_parts(ids))
            with self.db.transaction():
                entry = self.log_append("stamp.roots", sid, {"commit": {"root": root.hex(), "parts": parts}})
                self.keep_commitment(entry["seq"], sid, seed, root, parts, ids, entry=entry["seq"])
            made.append(entry)
        late = self.db.query("SELECT u.seq, u.stamp_id, u.root, u.parts, l.kind FROM upload_commits u "
                             "JOIN log l ON l.seq = u.seq JOIN stamps s ON s.id = u.stamp_id "
                             "WHERE u.entry IS NULL AND (s.listed = 1 OR l.kind = 'stamp.roots') ORDER BY u.seq LIMIT ?",
                             (stamps,))
        for r in late:   # an unlisted stamp's upload keeps its count of parts private: it waits until it is listed
            with self.db.transaction():
                if r["kind"] == "stamp.roots":   # its own entry holds it
                    seq = int(r["seq"])
                else:
                    e = self.log_append(COMMIT_KIND, r["stamp_id"], {"commit": {"root": r["root"], "parts": int(r["parts"])},
                                                                      "upload": int(r["seq"])})
                    seq = e["seq"]
                    made.append(e)
                self.db.execute("UPDATE upload_commits SET entry = ? WHERE seq = ? AND stamp_id = ?",
                                (seq, r["seq"], r["stamp_id"]))
        return made

    def set_stamp_digest(self, sid: str, digest: str, sent: str | None = None,
                         report: dict[str, Any] | None = None) -> None:
        """What was registered, by its digest as stored and as sent, and what the owner's claim says of their report
        (claims.report_of)."""
        self.db.execute("UPDATE stamps SET digest = ?, sent = ?, report = ? WHERE id = ?",
                        (digest, sent, json.dumps(report) if report else None, sid))

    def add_shipped(self, sid: str, oid: str, shas: Sequence[str]) -> None:
        """List files that the owner ships and does not claim, by their hashes, none too. Nothing that a check, a
        conflict or a map asks for reads this table (0.7.9)."""
        if shas:
            self.db.insert("shipped", ("stamp_id", "sha256"), [(sid, h) for h in shas])
            self._list(oid, shas, 1, 0)
        self.db.execute("UPDATE stamps SET shipped = ? WHERE id = ?", (len(shas), sid))

    def _list(self, oid: str, shas: Iterable[str], n: int, let_go: int) -> None:
        """Note that so many more stamps of an owner list each of these files, or let go of it."""
        self.db.insert("lists", ("sha256", "owner_id", "n", "let_go", "shown"),
                       [(h, oid, n, let_go, 0) for h in sorted(shas)],   # in one order everywhere, as for two servers
                       "ON CONFLICT (sha256, owner_id) DO UPDATE SET n = lists.n + excluded.n, "
                       "let_go = lists.let_go + excluded.let_go")

    def _unlist(self, sid: str, let_go: bool = False) -> None:
        """A stamp's lists go with it. What others are told of a file changes only with the next week. What the stamp
        let go of stays: its owner signed that those files are not theirs, and their later stamps go by that too. Else
        the next release claims them again (0.7.10, the last look). ``let_go``: that goes too."""
        rest = "" if let_go else " AND disclaimed IS NULL"
        here = ("owner_id = (SELECT owner_id FROM stamps WHERE id = ?) AND sha256 IN (SELECT sha256 FROM shipped "
                f"WHERE stamp_id = ?{rest})")
        if let_go:
            self.db.execute(f"UPDATE lists SET let_go = let_go - 1 WHERE {here} AND sha256 IN (SELECT sha256 FROM "
                            "shipped WHERE stamp_id = ? AND disclaimed IS NOT NULL)", (sid, sid, sid))
        self.db.execute(f"UPDATE lists SET n = n - 1 WHERE {here}", (sid, sid))
        self.db.execute(f"DELETE FROM lists WHERE n <= 0 AND shown = 0 AND {here}", (sid, sid))
        self.db.execute(f"DELETE FROM shipped WHERE stamp_id = ?{rest}", (sid,))

    def shipped_of(self, sid: str) -> list[str]:
        """The hashes of what a stamp's owner ships and does not claim, for the owner alone. Also of what the stamp let
        go of (0.7.10)."""
        return [r["sha256"] for r in self.db.query("SELECT sha256 FROM shipped WHERE stamp_id = ? ORDER BY sha256",
                                                   (sid,))]

    # ------------------------------------------------------------ files that others say are not theirs (0.7.10)
    def listed_elsewhere(self, oid: str, shas: Iterable[str]) -> dict[str, int]:
        """Which of these files other owners list as shipped and not theirs, and how many owners each, as it stood when
        the week began."""
        return {r["sha256"]: int(r["owners"]) for r in self.db.in_batches(
            "SELECT sha256, COUNT(*) AS owners FROM lists WHERE shown = 1 AND owner_id <> ? AND sha256 IN ({IN}) "
            "GROUP BY sha256", list(dict.fromkeys(shas)), [oid], self.db.wide)}

    def disowned(self, oid: str, shas: Iterable[str]) -> dict[str, int]:
        """Which of these files the owner said are not theirs. For one that a stamp let go of, by a statement that they
        signed, the log's entry of the newest one. It holds for good, also over what their stamps claimed since: a
        program from before 0.7.10 claims such a file without a word. Only what the owner answers after they were
        told of it counts over it, in their answers (0.7.10, the last look). 0 for the others, which stand in the list
        that came with a stamp, and are claimed in no live stamp."""
        said = {r["sha256"]: int(r["let_go"]) > 0 for r in self.db.in_batches(
            "SELECT sha256, let_go FROM lists WHERE owner_id = ? AND n > 0 AND sha256 IN ({IN})",
            list(dict.fromkeys(shas)), [oid], self.db.wide)}
        again, last = set(self.claims_of(oid, [h for h, signed in said.items() if not signed])), {}
        if signed := [h for h, x in said.items() if x]:
            last = {r["sha256"]: int(r["at"]) for r in self.db.in_batches(
                "SELECT x.sha256, MAX(x.disclaimed) AS at FROM shipped x JOIN stamps l ON l.id = x.stamp_id WHERE "
                "l.owner_id = ? AND x.disclaimed IS NOT NULL AND x.sha256 IN ({IN}) GROUP BY x.sha256", signed, [oid],
                self.db.wide)}
        return {h: last.get(h, 0) for h in said if h not in again}

    def claims_of(self, oid: str, shas: Iterable[str], sid: str | None = None, but: str = "") -> dict[
            str, tuple[int, str]]:
        """Which of these files this owner's live stamps claim, or one stamp alone: each with how many of the stamps,
        and one of them. Not those that are too small to be a copy of another. ``but``: a stamp that does not count."""
        return {r["sha256"]: (int(r["n"]), r["stamp_id"]) for r in self.db.in_batches(
            "SELECT f.sha256, COUNT(DISTINCT f.stamp_id) AS n, MAX(f.stamp_id) AS stamp_id FROM files f JOIN stamps d "
            "ON d.id = f.stamp_id WHERE f.owner_id = ? AND f.stamp_id <> ? AND d.status IN ('active', 'conflict') AND "
            f"{_CAN_COPY.format(f='f')} {'AND f.stamp_id = ? ' * (sid is not None)}AND f.sha256 IN ({{IN}}) "
            "GROUP BY f.sha256", list(dict.fromkeys(shas)), [oid, but, *([sid] if sid is not None else [])],
            self.db.wide)}

    def still_claimed(self, sid: str, oid: str, shas: Iterable[str]) -> None:
        """A stamp says of these files that they are not its owner's. Where another live stamp of theirs claims one,
        that is a question for them. The client that registers shows it at once, so it counts as asked about."""
        self.mark_asked({(oid, sha): now() for sha in self.claims_of(oid, shas, but=sid)})

    def mark_asked(self, when: Mapping[tuple[str, str], int]) -> None:
        """When each of these owners was asked about each of these files, 0 for not yet. Who was asked before is not
        asked again, and who is asked now need not be asked later."""
        if when:
            self.db.insert("questions", ("owner_id", "sha256", "asked"), [(*x, t) for x, t in sorted(when.items())],
                           "ON CONFLICT (owner_id, sha256) DO UPDATE SET asked = excluded.asked "
                           "WHERE questions.asked = 0 AND excluded.asked > 0")

    def renew_lists(self) -> list[dict[str, Any]]:
        """Once a week: tell of the lists of all owners as they stood when the week began, note who claims one of those
        files, and ask them whether it is theirs: one alert for each owner, about what is new since the last time.
        Returns the alerts.

        The log is public, and gives the second of each registration. If a list counted at once, the owner of a file
        would see in the log whose it is, and so would anybody who asks about a file every day. Now they see that it is
        one of a week. That hides little in a week with few registrations, so the documents say so.

        Whatever stops this in the middle, the next call does all of it again."""
        week = now() // WEEK * WEEK
        if int(self.meta_get("lists_shown") or 0) >= week:
            return []
        start: str | None = ""
        while start is not None:   # a part at a time, so that requests go on in between. By the rows, and not by the
            # first digits: nobody checks that a listed hash is one of a real file, so many of them can begin alike
            end = self.db.one("SELECT sha256 FROM shipped WHERE sha256 > ? ORDER BY sha256 LIMIT 1 OFFSET ?",
                              (start, ROWS_AT_ONCE))
            self._renew(start, end["sha256"] if end else "g", week)
            start = end["sha256"] if end else None
        made: list[dict[str, Any]] = []
        while (some := self._ask_some()) is not None:
            made += some
        self.meta_set("lists_shown", str(week))
        return made

    def _renew(self, start: str, end: str, week: int) -> None:
        """renew_lists() for the files whose hashes lie between these two, the first one among them. Counted anew from
        the lists that stamps hold now, so that whatever an older registry wrote on this database counts too."""
        part, those = (start, end), "{0}.sha256 >= ? AND {0}.sha256 < ?"   # named for each table that is read
        with self.db.transaction():
            self.hold_lists()
            self.db.execute(f"DELETE FROM lists WHERE {those.format('lists')} AND NOT EXISTS (SELECT 1 FROM shipped x "
                            f"JOIN stamps l ON l.id = x.stamp_id WHERE {those.format('x')} AND x.sha256 = lists.sha256 "
                            "AND l.owner_id = lists.owner_id)", (*part, *part))
            self.db.execute(
                "INSERT INTO lists (sha256, owner_id, n, let_go, shown) SELECT x.sha256, l.owner_id, COUNT(*), "
                "COUNT(x.disclaimed), CASE WHEN MIN(COALESCE(t.ts, l.created)) < ? AND MIN(o.status) = 'active' THEN 1 "
                "ELSE 0 END FROM shipped x JOIN stamps l ON l.id = x.stamp_id JOIN owners o ON o.id = l.owner_id "
                "LEFT JOIN disclaimers t ON t.stamp_id = x.stamp_id AND t.seq = x.disclaimed "
                f"WHERE {those.format('x')} GROUP BY x.sha256, l.owner_id ORDER BY x.sha256, l.owner_id "
                "ON CONFLICT (sha256, owner_id) DO UPDATE SET n = excluded.n, let_go = excluded.let_go, shown = "
                "excluded.shown WHERE lists.n <> excluded.n OR lists.let_go <> excluded.let_go OR lists.shown <> "
                "excluded.shown", (week, *part))
            # who claims one of them and was not asked about it, but for files that show whose they are: signed with a
            # key that their owner proved, or confirmed by an arbiter. Each owner and file once, before it is looked for
            # who else lists it: thousands of an owner's stamps can hold a file that dozens of others list
            # What a client reports of a signer is a text of some thousand bytes, so none is read into memory. Its key
            # stands in it as add_files() writes it, and a quote within another value has a backslash there
            due = ("SELECT c.owner_id, c.sha256 FROM (SELECT DISTINCT f.owner_id, f.sha256 FROM files f JOIN stamps d "
                   f"ON d.id = f.stamp_id WHERE {those.format('f')} AND f.sha256 IN (SELECT l.sha256 FROM lists l "
                   f"WHERE {those.format('l')} AND l.shown = 1) AND f.origin IS NULL AND {_CAN_COPY.format(f='f')} AND "
                   "d.status IN ('active', 'conflict') AND (f.publisher IS NULL OR NOT EXISTS (SELECT 1 FROM "
                   "codesign_keys k WHERE k.owner_id = f.owner_id AND f.publisher LIKE '%\"key\": \"' || k.key || "
                   "'\"%'))) c WHERE EXISTS (SELECT 1 FROM lists s WHERE s.sha256 = c.sha256 AND s.shown = 1 AND "
                   "s.owner_id <> c.owner_id) AND NOT EXISTS (SELECT 1 FROM questions q WHERE q.owner_id = c.owner_id "
                   "AND q.sha256 = c.sha256)")
            self.db.execute("INSERT INTO questions (owner_id, sha256, asked) SELECT x.owner_id, x.sha256, 0 FROM ("
                            f"{due}) x WHERE 1 = 1 ORDER BY 1, 2 "   # so that SQLite takes the ON below for no join
                            "ON CONFLICT (owner_id, sha256) DO NOTHING", (*part, *part))

    def _ask_some(self) -> list[dict[str, Any]] | None:
        """Ask some of the owners who are to be asked: one alert for each, however many files it is about and of their
        stamps hold them. It says how many files and other owners, and names none of those. A file that nobody lists
        any more, or that the owner claims no more, waits no longer. None when nobody is left to ask."""
        with self.db.transaction():
            self.hold_lists()   # two servers on one database do this one after the other: nobody is asked twice
            due = [r["owner_id"] for r in self.db.query(
                "SELECT DISTINCT owner_id FROM questions WHERE asked = 0 ORDER BY owner_id LIMIT ?", (ASKED_AT_ONCE,))]
            if not due:
                return None
            counts = {r["owner_id"]: r for r in self.db.in_batches(
                "SELECT q.owner_id, COUNT(DISTINCT q.sha256) AS files, COUNT(DISTINCT s.owner_id) AS owners FROM "
                f"questions q JOIN lists s ON {_LISTED} WHERE q.asked = 0 AND {_CLAIMED} AND q.owner_id IN ({{IN}}) "
                "GROUP BY q.owner_id", due)}
            made = self.create_alerts((oid, None, "asked", {k: int(c[k]) for k in ("files", "owners")})
                                      for oid, c in counts.items())
            still = f"EXISTS (SELECT 1 FROM lists s WHERE {_LISTED}) AND {_CLAIMED}".replace("q.", "questions.")
            self.db.execute_in(f"UPDATE questions SET asked = ? WHERE asked = 0 AND {still} AND owner_id IN ({{IN}})",
                               due, [now()])
            self.db.execute_in("DELETE FROM questions WHERE asked = 0 AND owner_id IN ({IN})", due)
        return made

    def questions(self, oid: str, after: str = "", sid: str | None = None) -> tuple[list[dict[str, Any]], str | None]:
        """The files that this owner's live stamps claim, or one stamp alone, and that others list as not theirs, or
        this owner in another stamp. Each with how many other owners list it, whether this owner does, how many of the
        owner's stamps claim it, and one of those. In the order of their hashes, from the one after ``after`` on. The
        second value is the last one that was looked at, when there are more."""
        rows = self.db.query(
            f"SELECT q.sha256, (SELECT COUNT(*) FROM lists s WHERE {_LISTED}) AS owners, (SELECT COUNT(*) FROM lists o "
            "WHERE o.owner_id = q.owner_id AND o.sha256 = q.sha256 AND o.n > 0) AS own FROM questions q WHERE "
            "q.owner_id = ? AND q.sha256 > ? ORDER BY q.sha256 LIMIT ?", (oid, after, QUESTIONS_READ + 1))
        more = rows[QUESTIONS_READ - 1]["sha256"] if len(rows) > QUESTIONS_READ else None
        rows = [r for r in rows[:QUESTIONS_READ] if r["owners"] or r["own"]]
        held = self.claims_of(oid, [r["sha256"] for r in rows], sid)
        return [{"sha256": r["sha256"], "owners": int(r["owners"]), "own": bool(r["own"]),
                 "stamps": held[r["sha256"]][0], "stamp": held[r["sha256"]][1]} for r in rows
                if r["sha256"] in held], more

    def claiming(self, oid: str, shas: Iterable[str], after: tuple[str, str] = ("", "")) -> tuple[
            dict[str, list[str]], tuple[str, str] | None]:
        """Which live stamps of this owner claim each of these files. An owner can have thousands of stamps with the
        same files, so an answer names CLAIMS_LISTED of them at most, each file by itself. They come in the order of the
        hashes and of the stamps' ids, from the one after ``after`` on. The second value is the last one, when there
        can be more."""
        live = ("FROM files f JOIN stamps d ON d.id = f.stamp_id WHERE f.owner_id = ? AND d.status IN ('active', "
                "'conflict') AND COALESCE(f.third_party, 0) = 0 AND ")
        # most of what a client asks about is claimed nowhere, and that is found at once
        held = sorted(r["sha256"] for r in self._against(
            ("sha256",), [(h,) for h in sorted(set(shas)) if h >= after[0]],
            f"SELECT asked.sha256 FROM asked WHERE EXISTS (SELECT 1 {live}f.sha256 = asked.sha256)", (oid,)))
        out: dict[str, list[str]] = {}
        left, some = CLAIMS_LISTED, 20   # files at a time: more while few stamps claim them, and fewer where many do
        while held and left:
            ask, held, found = held[:some], held[some:], 0
            for r in self.db.in_batches(
                    f"SELECT * FROM (SELECT DISTINCT f.sha256, f.stamp_id {live}(f.sha256 > ? OR f.sha256 = ? AND "
                    f"f.stamp_id > ?) AND f.sha256 IN ({{IN}}) ORDER BY f.sha256, f.stamp_id LIMIT {left}) x", ask,
                    [oid, after[0], after[0], after[1]]):
                out.setdefault(r["sha256"], []).append(r["stamp_id"])
                after, left, found = (r["sha256"], r["stamp_id"]), left - 1, found + 1
            some = min(some * 5, 900) if found < 1000 else max(some // 5, 5)
        return out, None if left else after

    def closing(self, sid: str, shas: Iterable[str]) -> "Closing":
        """What it takes to let go of these files of a stamp. For each upload with one of them, that is what stays of
        its files in place of their values: their leaves in its tree (commit.Closed). All of their features are read and
        hashed for it, which takes seconds for a large file. So it is worked out before the transaction, for which
        everybody else waits, and as_read() says in it whether anything changed since."""
        rows = self._claiming_rows(sid, shas)
        uploads: dict[int, set[int]] = defaultdict(set)
        for f, seq in rows.items():
            if seq is not None:   # one from before 0.6.4 gets its commitment later, as it is then
                uploads[seq].add(f)
        seeds, tops, before = {}, {}, {}
        todo: list[tuple[int, int, int]] = []   # the upload, the file's place in it, and the file
        for some in self.db.in_batches_iter("SELECT seq, seed, files, closed FROM upload_commits WHERE stamp_id = ? "
                                            "AND seq IN ({IN})", sorted(uploads), [sid], 200):
            for up in some:
                seq = int(up["seq"])
                seeds[seq], tops[seq] = bytes.fromhex(up["seed"]), json.loads(up["closed"] or "{}")
                before[seq] = len(up["closed"] or "")
                todo += [(seq, i, f) for i, f in enumerate(map(int, json.loads(up["files"]))) if f in uploads[seq]]
        for k in range(0, len(todo), CLOSED_AT_ONCE):
            parts = self.parts_by_file([f for _seq, _i, f in todo[k:k + CLOSED_AT_ONCE]])
            for seq, i, f in todo[k:k + CLOSED_AT_ONCE]:
                tops[seq][str(i)] = b"".join(commit.close(seeds[seq], i, parts[f])).hex()
        return Closing(rows, before, {seq: json.dumps(x, separators=(",", ":")) for seq, x in tops.items()})

    def _claiming_rows(self, sid: str, shas: Iterable[str]) -> dict[int, int | None]:
        """The rows of a stamp that claim these files, by their ids, each with the entry of its upload."""
        return {int(r["id"]): None if r["commit_seq"] is None else int(r["commit_seq"]) for r in self.db.in_batches(
            "SELECT id, commit_seq FROM files WHERE stamp_id = ? AND COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})",
            sorted(set(shas)), [sid], self.db.wide)}

    def as_read(self, sid: str, shas: Sequence[str], ready: "Closing") -> bool:
        """Whether the stamp is still as closing() read it. An upload or another statement changes that, as one that
        another process took meanwhile. What is kept of an upload's files only grows."""
        return self._claiming_rows(sid, shas) == ready.rows and {
            int(r["seq"]): int(r["n"] or 0) for r in self.db.in_batches(
                "SELECT seq, LENGTH(closed) AS n FROM upload_commits WHERE stamp_id = ? AND seq IN ({IN})",
                sorted(ready.before), [sid], self.db.wide)} == ready.before

    def let_go(self, sid: str, oid: str, shas: Iterable[str], kid: str, jws: str, salt: str, ready: "Closing") -> int:
        """The owner signed that these files of a stamp, by their hashes, are not theirs. The stamp still lists each,
        and claims it no longer, as with a file that somebody else signed: no check, conflict, lookup or map finds it.
        All that the registry holds of it goes, but for its hash, and the leaves of its parts in its upload's tree, with
        which the upload's other files still open. In a transaction. ``ready``: closing() of these files, which
        as_read() found unchanged. Returns the entry that logs it."""
        shas = list(dict.fromkeys(shas))
        self._shut(sid, ready)
        self.db.execute_in(f"DELETE FROM questions WHERE owner_id = ? AND {_CLAIMS_NO_MORE} AND sha256 IN ({{IN}})",
                           shas, [oid])
        return self.keep_disclaimers(sid, oid, [(shas, kid, jws, salt)])[0]

    def _shut(self, sid: str, ready: "Closing") -> None:
        """Take the values of the files of closing() out, and their claim."""
        self.db.executemany("UPDATE upload_commits SET closed = ? WHERE seq = ? AND stamp_id = ?",
                            [(tops, seq, sid) for seq, tops in ready.kept.items()])
        ids = sorted(ready.rows)
        self.db.execute_in("DELETE FROM feats WHERE file_id IN ({IN})", ids)
        self.db.execute_in("DELETE FROM stamp_markers WHERE stamp_id = ? AND file_id IN ({IN})", ids, [sid])
        gone = ", ".join(f"{n}_{x} = NULL" for n in SIM_LAYER_NAMES for x in ("s", "k"))
        self.db.execute_in(f"UPDATE files SET third_party = {LET_GO}, {gone}, dhash = NULL, recipes = NULL, "
                           "publisher = NULL, origin = NULL, cond_key = NULL WHERE id IN ({IN})", ids)

    def close_again(self, sid: str | None = None) -> int:
        """A file that a stamp let go of can be claimed in it once more. A registry from before 0.7.10 on this database
        takes it back, as while a new version starts, or after it was set back. Then it goes again: what the owner
        signed about it stands. Of one stamp, or of all that got an upload since the last time. Returns how many files
        it was."""
        top, stamps = int((self.db.one("SELECT MAX(seq) AS n FROM log") or {}).get("n") or 0), [sid] if sid else []
        if sid is None:   # an entry of the log is there for all once a later one is (log_append_all)
            if (since := int(self.meta_get("closed_again") or 0)) >= top:
                return 0
            stamps = [r["stamp_id"] for r in self.db.query(
                "SELECT DISTINCT u.stamp_id FROM upload_commits u JOIN disclaimers t ON t.stamp_id = u.stamp_id AND "
                "t.seq < u.seq WHERE u.seq > ?", (since,))]
        back: dict[str, list[str]] = defaultdict(list)
        for r in self.db.in_batches(
                "SELECT DISTINCT f.stamp_id, f.sha256 FROM files f JOIN shipped x ON x.stamp_id = f.stamp_id AND "
                "x.sha256 = f.sha256 WHERE COALESCE(f.third_party, 0) = 0 AND f.commit_seq > x.disclaimed AND "
                "f.stamp_id IN ({IN})", stamps):
            back[r["stamp_id"]].append(r["sha256"])
        left = 0
        for one, shas in back.items():
            for _ in range(CLOSE_TRIES):
                ready = self.closing(one, shas)
                with self.db.transaction():
                    self.hold_stamp(one)
                    if self.as_read(one, shas, ready):
                        self._shut(one, ready)
                        self.db.execute("UPDATE stamps SET updated = ? WHERE id = ?", (now(), one))
                        break
            else:
                left += 1
        if back:   # no entry of the log tells the check map of it (nodemap.MapService.needs_build)
            self.meta_set("map_outdated", str(top))
        if sid is None and not left:
            self.meta_set("closed_again", str(top))
        return sum(map(len, back.values()))

    def keep_disclaimers(self, sid: str, oid: str, said: Sequence[tuple[Sequence[str], str, str, str]]) -> list[int]:
        """Log and keep what an owner signed about files that a stamp lets go of: for each claim its files, the id of
        its key, its text and its salt. The stamp lists the files as shipped and not claimed from now on. In a
        transaction, with as many statements for a hundred claims as for one, since a stamp moves here with all of its
        own. Returns the entries."""
        seqs = [int(e["seq"]) for e in self.log_append_all([
            ("stamp.disclaimed", sid, {"claim": "sha256:" + sha256_hex(jws.encode()), "files": len(shas)})
            for shas, _kid, jws, _salt in said])]
        self.db.insert("disclaimers", ("stamp_id", "seq", "kid", "jws", "salt", "n", "ts"),
                       [(sid, seq, kid, jws, salt, len(shas), now())
                        for seq, (shas, kid, jws, salt) in zip(seqs, said)])
        of = {h: seq for seq, (shas, *_rest) in zip(seqs, said) for h in shas}
        listed = {r["sha256"] for r in self.db.in_batches(   # it claimed some of them, and listed them too
            "SELECT sha256 FROM shipped WHERE stamp_id = ? AND sha256 IN ({IN})", list(of), [sid], self.db.wide)}
        self.db.insert("shipped", ("stamp_id", "sha256", "disclaimed"), [(sid, h, seq) for h, seq in of.items()],
                       "ON CONFLICT (stamp_id, sha256) DO UPDATE SET disclaimed = excluded.disclaimed")
        self._list(oid, [h for h in of if h not in listed], 1, 1)
        self._list(oid, sorted(listed), 0, 1)
        self.db.execute("UPDATE stamps SET disclaimed = COALESCE(disclaimed, 0) + ?, updated = ? WHERE id = ?",
                        (sum(len(shas) for shas, *_rest in said), now(), sid))
        return seqs

    def let_go_of(self, sid: str, shas: Iterable[str]) -> set[str]:
        """Which of these files the stamp's owner let go of. They cannot come back into it."""
        return {r["sha256"] for r in self.db.in_batches(
            "SELECT sha256 FROM shipped WHERE stamp_id = ? AND disclaimed IS NOT NULL AND sha256 IN ({IN})",
            list(dict.fromkeys(shas)), [sid], self.db.wide)}

    def void_markers(self, marked: Iterable[tuple[str, str]]) -> set[tuple[str, str]]:
        """Of these stamps and files, each a file that carries the stamp's marker, those where the stamp let go of the
        file. Its owner signed that the file is not theirs, so the marker in it says nothing."""
        pairs = sorted(x for x in set(marked) if "\0" not in x[0] + x[1])
        return {(r["stamp_id"], r["sha256"]) for r in self._against(
            ("stamp_id", "sha256"), pairs, "SELECT x.stamp_id, x.sha256 FROM asked JOIN shipped x ON x.stamp_id = "
            "asked.stamp_id AND x.sha256 = asked.sha256 WHERE x.disclaimed IS NOT NULL")} if pairs else set()

    def let_go_known(self, sid: str) -> int:
        """Of how many files the registry knows that the stamp let go of them. After a purge, of none."""
        return int(self.db.one("SELECT COUNT(*) AS n FROM shipped WHERE stamp_id = ? AND disclaimed IS NOT NULL",
                               (sid,))["n"])   # type: ignore[index]

    def claims_n(self, sid: str) -> int:
        """How many different files a stamp claims."""
        return int(self.db.one("SELECT COUNT(DISTINCT sha256) AS n FROM files WHERE stamp_id = ? AND "
                               "COALESCE(third_party, 0) = 0", (sid,))["n"])   # type: ignore[index]

    def disclaimers(self, sid: str) -> list[dict[str, Any]]:
        """What the owner signed about files that the stamp let go of, oldest first."""
        return self.db.query("SELECT seq, kid, jws, ts FROM disclaimers WHERE stamp_id = ? ORDER BY seq", (sid,))

    def disclaimers_whole(self, sid: str, after: int = 0) -> tuple[list[dict[str, Any]], int | None]:
        """The same for the owner alone: also the hashes of the files, and the salt that the statement's digest of them
        has. Those after an entry of the log, as many as cover claims.MAX_DISCLAIMED files together, and at least one.
        The second value is the last one's entry when there are more."""
        rows = self.db.query("SELECT seq, kid, jws, salt, n, ts FROM disclaimers WHERE stamp_id = ? AND seq > ? ORDER "
                             "BY seq", (sid, after))
        fit = max(1, int(np.searchsorted(np.cumsum([int(r["n"]) for r in rows]), claims.MAX_DISCLAIMED, "right")))
        files: dict[int, list[str]] = defaultdict(list)
        for f in self.db.in_batches("SELECT disclaimed, sha256 FROM shipped WHERE stamp_id = ? AND disclaimed IN "
                                    "({IN}) ORDER BY sha256", [int(r["seq"]) for r in rows[:fit]], [sid], self.db.wide):
            files[int(f["disclaimed"])].append(f["sha256"])
        return [{k: r[k] for k in ("seq", "kid", "jws", "salt", "ts")} | {"files": files[int(r["seq"])]}
                for r in rows[:fit]], int(rows[fit - 1]["seq"]) if len(rows) > fit else None

    # What an owner takes out of a stamp while a case holds it, by letting go or by withdrawing it, the same account
    # does not register again. Else either would undo a decision, or run from one (0.7.10)
    def bar(self, sid: str, shas: Iterable[str] | None = None) -> None:
        """Keep the hashes of these files of a stamp, or of all that it claims, where a case about it is under way or
        went against it, or the operator suspended it. Before they are taken out."""
        d = self.db.one("SELECT status FROM stamps WHERE id = ?", (sid,)) or {}
        held = d.get("status") == "suspended" and not self.suspended_by_a_case(sid)
        if not held and not self.db.one("SELECT 1 AS x FROM disputes WHERE stamp_id = ? AND status IN "
                                        f"{HOLDING} LIMIT 1", (sid,)):
            return
        keep_ = (f"INSERT INTO barred (owner_id, sha256, stamp_id, held) SELECT DISTINCT owner_id, sha256, stamp_id, "
                 f"{int(held)} FROM files f WHERE f.stamp_id = ? AND COALESCE(f.third_party, 0) = 0 "
                 "{SOME}ON CONFLICT (owner_id, sha256, stamp_id) DO NOTHING")
        if shas is None:
            self.db.execute(keep_.replace("{SOME}", ""), (sid,))
        else:
            self.db.execute_in(keep_.replace("{SOME}", "AND f.sha256 IN ({IN}) "), list(dict.fromkeys(shas)), [sid])

    def barred(self, oid: str, shas: Iterable[str]) -> dict[str, str]:
        """Which of these files this owner took out of a stamp that a case still holds, each with that stamp."""
        return {r["sha256"]: r["stamp_id"] for r in self.db.in_batches(
            "SELECT b.sha256, b.stamp_id FROM barred b WHERE b.owner_id = ? AND (b.held = 1 OR EXISTS (SELECT 1 FROM "
            f"disputes c WHERE c.stamp_id = b.stamp_id AND c.status IN {HOLDING})) AND b.sha256 IN ({{IN}}) "
            "ORDER BY b.stamp_id", list(dict.fromkeys(shas)), [oid], self.db.wide)}

    def unbar(self, sid: str) -> None:
        """The operator decided about this stamp anew."""
        self.db.execute("DELETE FROM barred WHERE stamp_id = ?", (sid,))

    def exact_suffixes(self, prefix: str, limit: int = 5000) -> tuple[list[str], bool]:
        """The hashes with this prefix that active stamps claim, each without the prefix, and whether there are more
        than so many. A client asks this first, so that it sends a full check only for a file that may match. Files that
        carry no claim are left out (0.7.9)."""
        rows = self.db.query(
            "SELECT DISTINCT f.sha256 FROM files f JOIN stamps d ON d.id = f.stamp_id WHERE f.sha256 >= ? AND "
            "f.sha256 < ? AND COALESCE(f.third_party, 0) = 0 AND d.status = 'active' ORDER BY f.sha256 LIMIT ?",
            (prefix, prefix + "g", limit + 1))
        return [r["sha256"][len(prefix):] for r in rows[:limit]], len(rows) > limit

    # ------------------------------------------------------------ events and alerts
    # A check writes and asks for every stamp it found at once: for each by itself, a check that found a dozen took
    # over a hundred statements (0.7.8).
    def record_events(self, found: Sequence[tuple[Any, ...]]) -> dict[str, int]:
        """What a check found, for the owners of its stamps to see: for each stamp (its id, its owner, band, score, the
        caller's id for that owner, what kind of caller, use, decision, the digest of what was sent). Returns, for each
        stamp found below high, how often that caller found it so in the last hour, this time included. A row that began
        before then counts whole, so some can be nearly two hours old.

        A caller that finds a stamp again within the same hour, in the same band and with the same decision, is counted
        in the row that is there. So a check that is repeated all day leaves a row for each hour, where it left one for
        each time (0.7.8). A row that stands for checks of several uses, or of different files, names none of them."""
        if not found:
            return {}
        t = now()
        hour = t - t % 3600
        use, qd = found[0][6], found[0][8]   # the same for all that one check finds
        there: dict[str, Any] = {r["stamp_id"]: r for r in self._against(
            ("stamp_id", "principal", "band", "decision"), [(x[0], x[4], x[2], x[7]) for x in found],
            "SELECT e.stamp_id, MAX(CASE WHEN e.ts >= ? AND e.band = asked.band AND e.decision = asked.decision "
            "THEN e.id END) AS id, SUM(CASE WHEN e.band IN ('medium', 'low') AND COALESCE(e.last, e.ts) >= ? "
            "THEN COALESCE(e.n, 1) ELSE 0 END) AS misses FROM asked JOIN events e ON e.stamp_id = asked.stamp_id AND "
            "e.principal = asked.principal WHERE e.ts >= ? GROUP BY e.stamp_id", (hour, t - 3600, hour - 3600))}
        again = {sid: r["id"] for sid, r in there.items() if r["id"] is not None}
        self.db.execute_in("UPDATE events SET n = COALESCE(n, 1) + 1, last = ?, use_ = CASE WHEN use_ = ? THEN use_ "
                           "END, qd = CASE WHEN qd = ? THEN qd END WHERE id IN ({IN})", sorted(again.values()),
                           [t, use, qd])
        self.db.insert("events", ("ts", "stamp_id", "owner_id", "band", "score", "principal", "ptype", "use_",
                                  "decision", "qd", "n", "last"), [(t, *x, 1, t) for x in found if x[0] not in again])
        self.added["events"] += len(found) - len(again)
        return {x[0]: int(there[x[0]]["misses"] if x[0] in there else 0) + 1 for x in found
                if x[2] in ("medium", "low")}

    def _against(self, names: Sequence[str], rows: Sequence[Sequence[str]], sql: str,
                 params: Sequence[Any] = ()) -> Iterator[dict[str, Any]]:
        """The rows of a query that joins ``asked``, a table of these rows of text: some thousands at a time on
        Postgres, each column as one array, and 200 on SQLite."""
        pg = self.db.dialect == "postgres"
        size, one = self.db.wide if pg else 200, f"({', '.join('?' * len(names))})"
        for i in range(0, len(rows), size):
            part = rows[i:i + size]
            table = f"VALUES {', '.join([one] * len(part))}"
            given: list[Any] = [x for r in part for x in r]
            if pg:
                table = f"SELECT * FROM unnest({', '.join(['?::text[]'] * len(names))})"
                given = [list(column) for column in zip(*part)]
            yield from self.db.query(f"WITH asked({', '.join(names)}) AS ({table}) {sql}", [*given, *params])

    def alerted(self, asked: Sequence[tuple[str, str, str]], kind: str, since: int) -> set[str]:
        """The stamps among these (owner, stamp, what an alert says) whose owner got an alert of this kind since then
        that says so. An owner's alerts are read once, however many of the owner's stamps are asked for. Read once for
        each, the time grew with the square of their number (0.7.8)."""
        said = [(o, sid, f"%{says}%") for o, sid, says in asked]
        told = {(r["owner_id"], r["stamp_id"], r["said"]) for r in self._against(
            ("owner_id", "said"), sorted({(o, who) for o, _sid, who in said}),
            "SELECT DISTINCT a.owner_id, a.stamp_id, asked.said FROM asked JOIN alerts a ON a.owner_id = asked.owner_id "
            "WHERE a.kind = ? AND a.ts >= ? AND a.detail LIKE asked.said", (kind, since))}
        return {x[1] for x in said if x in told}

    def told_of(self, new_stamp: str, owners: Iterable[str], since: int) -> set[tuple[str, str, str]]:
        """What these owners were told of ``new_stamp``, made at ``since``: the owner, the stamp of theirs and the kind
        of alert. Each owner's alerts from then on are read once (0.7.8)."""
        return {(r["owner_id"], r["stamp_id"], r["kind"]) for r in self._against(
            ("owner_id",), sorted((o,) for o in owners),
            "SELECT DISTINCT a.owner_id, a.stamp_id, a.kind FROM asked JOIN alerts a ON a.owner_id = asked.owner_id "
            "WHERE a.ts >= ? AND a.detail LIKE ?", (since - 3600, f'%"new_stamp": "{new_stamp}"%'))}

    def create_alert(self, owner_id: str, stamp_id: str | None, kind: str, detail: dict[str, Any]) -> dict[str, Any]:
        return self.create_alerts([(owner_id, stamp_id, kind, detail)])[0]

    def create_alerts(self, wanted: Iterable[tuple[str, str | None, str, dict[str, Any]]]) -> list[dict[str, Any]]:
        """An alert for each (owner, stamp, kind, detail)."""
        t = now()
        made = [{"id": new_id(brand.ID_ALERT), "ts": t, "owner_id": o, "stamp_id": sid, "kind": kind, "detail": detail}
                for o, sid, kind, detail in wanted]
        self.db.insert("alerts", ("id", "ts", "owner_id", "stamp_id", "kind", "detail"),
                       [(a["id"], t, a["owner_id"], a["stamp_id"], a["kind"], json.dumps(a["detail"])) for a in made])
        self.added["alerts"] += sum(a["kind"] in CHECK_ALERTS for a in made)
        return made

    def propose_policy(self, sid: str, wanted: Sequence[tuple[str, str, dict[str, Any]]]) -> list[dict[str, Any]]:
        """Tell the owners of some stamps that this stamp's owner asks for a policy. Only its last proposal counts, so
        an alert about an earlier one goes, and an owner who was told the same is not told again (0.7.8)."""
        said = {(o, s): detail for o, s, detail in wanted}
        old, same = [], set()
        for r in self._against(("owner_id",), sorted({(o,) for o, _s in said}),
                               "SELECT a.id, a.owner_id, a.stamp_id, a.detail FROM asked JOIN alerts a ON "
                               "a.owner_id = asked.owner_id WHERE a.kind = 'policy-proposed' AND a.detail LIKE ?",
                               (f'%"from_stamp": "{sid}"%',)):
            to = (r["owner_id"], r["stamp_id"])
            if to in said and to not in same and json.loads(r["detail"]) == said[to]:
                same.add(to)
            else:
                old.append(r["id"])
        self.db.execute_in("DELETE FROM alerts WHERE id IN ({IN})", old)
        return self.create_alerts((o, s, "policy-proposed", detail) for (o, s), detail in said.items()
                                  if (o, s) not in same)

    def undelivered_alerts(self, since: int, limit: int = 200, but: Sequence[str] = ()) -> list[dict[str, Any]]:
        """Alerts that no server took to send yet: the first of every owner, then the second of each, and so on, so that
        no owner's alerts keep another's waiting. Rulings come first, and alerts about checks, of which one check can
        make thousands, last. ``but``: owners whose alerts wait for their address, and take no place here (0.7.8)."""
        if not self.meta_get("alerts_sent_v1"):  # alerts from before 0.3 were delivered when they were made
            self.db.execute("UPDATE alerts SET sent = ts WHERE sent IS NULL")
            self.meta_set("alerts_sent_v1", "1")
        names: list[Any] = list(but)[:900]   # as many as every SQLite takes. The sweep asks for the others again
        out = f"AND owner_id NOT IN ({', '.join('?' * len(names))})" if names else ""
        if self.db.dialect == "postgres" and names:
            out, names = "AND owner_id <> ALL(?::text[])", [list(but)]
        rows = self.db.query(f"SELECT * FROM (SELECT a.*, {KIND_RANK} AS kind_rank, ROW_NUMBER() OVER (PARTITION BY "
                             f"owner_id ORDER BY {KIND_RANK}, ts, id) AS turn FROM alerts a WHERE sent IS NULL AND "
                             f"ts >= ? {out}) x ORDER BY turn, kind_rank, ts, id LIMIT ?", (since, *names, limit))
        for r in rows:
            r["detail"] = json.loads(r["detail"])
            del r["turn"], r["kind_rank"]
        return rows

    def pass_over_alerts(self) -> None:
        """Alerts of owners with no webhook wait for nothing: they count as sent."""
        self.db.execute("UPDATE alerts SET sent = ? WHERE sent IS NULL AND owner_id IN "
                        "(SELECT id FROM owners WHERE webhook_url IS NULL)", (now(),))

    def mark_alerts_sent(self, ids: list[str]) -> None:
        self.db.execute_in("UPDATE alerts SET sent = ? WHERE id IN ({IN})", ids, [now()])

    def take_alerts(self, ids: list[str]) -> list[str]:
        """Take these alerts to send, and return those that no other server took first, in this order (0.7.8)."""
        if not ids:
            return []
        marks = ", ".join("?" for _ in ids)
        # In a transaction, also where one statement would do. When the connection was lost, that statement ran again on
        # a new one, found the alerts taken, and nobody sent them
        with self.db.transaction():
            if self.db.dialect == "postgres":
                rows = self.db.query(f"UPDATE alerts SET sent = ? WHERE sent IS NULL AND id IN ({marks}) RETURNING id",
                                     (now(), *ids))
            else:   # SQLite has one writer at a time, and RETURNING only from 3.35
                rows = self.db.query(f"SELECT id FROM alerts WHERE sent IS NULL AND id IN ({marks})", tuple(ids))
                self.mark_alerts_sent([r["id"] for r in rows])
        mine = {r["id"] for r in rows}
        return [x for x in ids if x in mine]

    def give_back_alerts(self, ids: list[str]) -> None:
        """Alerts taken and not sent after all: they wait again."""
        self.db.execute_in("UPDATE alerts SET sent = NULL WHERE id IN ({IN})", ids)

    def alerts_for(self, owner_id: str, since: int = 0,
                   most: int = ALERTS_LISTED) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """An owner's alerts since then, the newest first: of each kind the newest so many. So the notice of a case is
        among them, however many checks there were. And how many more there are, by kind (0.7.8)."""
        rows = self.db.query(
            "SELECT * FROM (SELECT a.*, ROW_NUMBER() OVER (PARTITION BY kind ORDER BY ts DESC, id DESC) AS turn, "
            "COUNT(*) OVER (PARTITION BY kind) AS of_kind FROM alerts a WHERE owner_id = ? AND ts >= ?) x "
            "WHERE turn <= ? ORDER BY ts DESC, id DESC", (owner_id, since, most))
        more = {r["kind"]: int(r["of_kind"]) - most for r in rows if int(r["of_kind"]) > most}
        for r in rows:
            r["detail"] = json.loads(r["detail"])
            del r["turn"], r["of_kind"]
        return rows, more

    def event_summary(self, owner_id: str, since: int) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT stamp_id, band, decision, SUM(COALESCE(n, 1)) AS n, MAX(COALESCE(last, ts)) AS last FROM events "
            "WHERE owner_id = ? AND ts >= ? AND COALESCE(last, ts) >= ? GROUP BY stamp_id, band, decision "
            "ORDER BY last DESC", (owner_id, since - 3600, since))   # a row stands for up to an hour (record_events)
        return [{**r, "n": int(r["n"])} for r in rows]

    # ------------------------------------------------------------ tokens and disputes
    def revoke(self, jti: str, owner_id: str) -> None:
        """An owner revokes a token they issued. The row is kept under the owner and the token's id together, so
        another owner's revocation of the same id neither counts nor stands in the way (0.6.10). Before, any
        owner could revoke any token, and could keep its issuer from revoking it. Revoked already, nothing changes and
        nothing is logged again (0.7.8)."""
        with self.db.transaction():
            if self.is_revoked(jti, owner_id):
                return
            self.db.execute("INSERT INTO revocations (jti, owner_id, ts) VALUES (?, ?, ?) ON CONFLICT (jti) DO NOTHING",
                            (f"{owner_id}:{jti}", owner_id, now()))
            self.log_append("token.revoked", owner_id, {"jti": jti})

    def is_revoked(self, jti: str, issuer: str | None) -> bool:
        """Whether the token's own issuer revoked it. Rows from before 0.6.10 hold the id alone."""
        if not issuer:
            return False
        return self.db.one("SELECT jti FROM revocations WHERE owner_id = ? AND (jti = ? OR jti = ?)",
                           (issuer, jti, f"{issuer}:{jti}")) is not None

    def create_dispute(self, stamp_id: str, claimant: str, contact: str, reason: str,
                       evidence: list[str]) -> dict[str, Any]:
        did = new_id(brand.ID_DISPUTE)
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO disputes (id, stamp_id, claimant, contact, reason, evidence, status, created) "
                "VALUES (?, ?, ?, ?, ?, ?, 'open', ?)",
                (did, stamp_id, self.at_rest().seal(claimant, field="claimant", row=did),
                 self.at_rest().seal(contact, field="contact", row=did), reason, json.dumps(evidence), now()))
            self.log_append("dispute.opened", did, {"stamp": stamp_id})  # the claimant is not in the public log
        return self.dispute(did)  # type: ignore[return-value]

    def open_cases(self, sid: str) -> int:
        """How many cases about a stamp nobody has looked at yet."""
        row = self.db.one("SELECT COUNT(*) AS n FROM disputes WHERE stamp_id = ? AND status = 'open'", (sid,))
        return int(row["n"])  # type: ignore[index]

    def dispute(self, did: str, *, hold: bool = False) -> dict[str, Any] | None:
        """A case, with the claimant's name and contact opened: for the operator, and for the stamp's owner once
        a notice was issued. ``hold``: as hold_case()."""
        if hold:
            self.hold_case(did)
        row = self.db.one("SELECT * FROM disputes WHERE id = ?", (did,))
        if row:
            row["evidence"] = json.loads(row["evidence"] or "[]")
            for f in ("claimant", "contact"):
                row[f] = self.at_rest().open(row.get(f), field=f, row=did)
        return row

    def hold_case(self, did: str) -> str | None:
        """In a transaction: no one else changes this case or its stamp until that ends (0.7.8). Returns the case's
        status. An owner's answer, an arbiter's statement, the sweep and the operator's commands can come at the same
        moment, and two cases can be about one stamp. Whatever changes a stamp's status holds the stamp first, so that
        no two of them wait for each other."""
        lock = ""   # SQLite has one writer at a time
        if self.db.dialect == "postgres":
            self.db.query("SELECT s.id FROM stamps s JOIN disputes d ON d.stamp_id = s.id WHERE d.id = ? "
                          "FOR UPDATE OF s", (did,))
            lock = " FOR UPDATE"
        row = self.db.one(f"SELECT status FROM disputes WHERE id = ?{lock}", (did,))
        return row["status"] if row else None

    def open_case(self, row: dict[str, Any]) -> dict[str, Any]:
        """A case row with the claimant's name and contact opened, for the operator."""
        return {**row, **{f: self.at_rest().open(row.get(f), field=f, row=row["id"]) for f in ("claimant", "contact")}}

    @staticmethod
    def _without_claimant(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for r in rows:
            r.pop("claimant", None)
            r.pop("contact", None)
        return rows

    @staticmethod
    def _signed(signed: tuple[str, str] | None) -> dict[str, str]:
        """What the log records about an arbiter's signed statement: who, and the statement's digest."""
        return {"arbiter": signed[0], "statement": "sha256:" + sha256_hex(signed[1].encode())} if signed else {}

    def issue_notice(self, did: str, days: int, sent_to: str, signed: tuple[str, str] | None = None) -> dict[str, Any]:
        """The operator found merit in a case and formally asks the stamp's owner to answer by a date.
        ``sent_to`` records where the operator sent the notice; a notice nobody was sent never lapses."""
        t = now()
        self.db.execute("UPDATE disputes SET status = 'noticed', notice_at = ?, respond_by = ?, notice_sent_to = ?, "
                        "notice_jws = ? WHERE id = ?", (t, t + days * 86400, sent_to, signed[1] if signed else None, did))
        d = self.dispute(did)
        self.log_append("dispute.notice", did, {"stamp": d["stamp_id"], "respond_by": d["respond_by"],  # type: ignore[index]
                                                **self._signed(signed)})
        return d  # type: ignore[return-value]

    def record_response(self, did: str, statement: str, evidence: list[str]) -> None:
        self.db.execute("UPDATE disputes SET status = 'answered', response = ?, responded_at = ? WHERE id = ?",
                        (json.dumps({"statement": statement, "evidence": evidence}), now(), did))
        self.log_append("dispute.answered", did, {"statement": digest_json(statement)})

    def lapse_overdue_notices(self) -> list[dict[str, Any]]:
        """Suspend stamps whose owners let an operator notice pass unanswered. Returns the lapsed cases. One that fails
        is logged, and holds up no other (0.7.8)."""
        rows = self._without_claimant(self.db.query("SELECT * FROM disputes WHERE status = 'noticed' AND respond_by < ? "
                                                    "AND notice_sent_to IS NOT NULL", (now(),)))
        return [d for d in rows if self._alone(f"the lapse of case {d['id']}", lambda: self._lapse(d))]

    def _alone(self, what: str, work: Callable[[], Any]) -> Any:
        """One of several pieces of the sweep's work, in a transaction of its own. One that fails is logged."""
        try:
            with self.db.transaction():
                return work()
        except Resting:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("%s failed", what)
            return None

    def _lapse(self, d: dict[str, Any]) -> bool:
        if self.hold_case(d["id"]) != "noticed":   # answered a moment before
            return False
        self.db.execute("UPDATE disputes SET status = 'lapsed', resolution = ?, resolved = ? WHERE id = ?",
                        ("no answer to the notice by the date given", now(), d["id"]))
        if (self.stamp(d["stamp_id"]) or {}).get("status") in ("active", "conflict"):
            self.set_stamp_status(d["stamp_id"], "suspended", cause={"case": d["id"], "lapsed": True})
        self.log_append("dispute.lapsed", d["id"], {"stamp": d["stamp_id"]})
        stamp = self.stamp(d["stamp_id"])
        if stamp:
            self.create_alert(stamp["owner_id"], d["stamp_id"], "lapsed",
                              {"case": d["id"], "detail": "no answer to the notice by the date given; "
                                                          "the stamp is suspended"})
        return True

    def resolve_dispute(self, did: str, status: str, resolution: str, *, reopened: bool = False,
                        without_notice: bool = False, signed: tuple[str, str] | None = None) -> None:
        self.db.execute("UPDATE disputes SET status = ?, resolution = ?, resolved = ?, decision_jws = ? WHERE id = ?",
                        (status, resolution, now(), signed[1] if signed else None, did))
        logged: dict[str, Any] = {"status": status, "resolution": resolution, **self._signed(signed)}
        if without_notice:
            logged["without_notice"] = True
        self.log_append("dispute.reopened" if reopened else "dispute.resolved", did, logged)

    def record_appeal(self, did: str, appeal: dict[str, Any], signed: tuple[str, str] | None = None) -> None:
        self.db.execute("UPDATE disputes SET status = 'appealed', appeal = ?, appeal_jws = ? WHERE id = ?",
                        (json.dumps(appeal), signed[1] if signed else None, did))
        self.log_append("dispute.appealed", did, {"by": appeal["by"], "statement": digest_json(appeal["statement"]),
                                                  **self._signed(signed)})

    def decide_appeal(self, did: str, status: str, resolution: str, signed: tuple[str, str] | None) -> None:
        self.db.execute("UPDATE disputes SET status = ?, resolution = ?, appeal_decision_jws = ?, appeal_decided = ? "
                        "WHERE id = ?", (status, resolution, signed[1] if signed else None, now(), did))
        self.log_append("dispute.appeal_decided", did, {"status": status, "resolution": resolution,
                                                        **self._signed(signed)})

    # ------------------------------------------------------------ stats
    def stats(self) -> dict[str, int]:
        def count(sql: str, params: Sequence[Any] = ()) -> int:
            row = self.db.one(sql, params)
            return int(row["n"]) if row else 0

        return {
            "owners": count("SELECT COUNT(*) AS n FROM owners"),
            "verified_owners": count("SELECT COUNT(DISTINCT owner_id) AS n FROM domains WHERE verified_at IS NOT NULL"),
            "stamps": count("SELECT COUNT(*) AS n FROM stamps WHERE status = 'active'"),
            "files": count("SELECT COUNT(*) AS n FROM files"),
            "agents": count("SELECT COUNT(*) AS n FROM agents"),
            "log_entries": count("SELECT COUNT(*) AS n FROM log"),
            "checks_7d": self.counter_sum("checks", 7),
            "matched_checks_7d": count("SELECT COALESCE(SUM(COALESCE(n, 1)), 0) AS n FROM events WHERE ts >= ?",
                                       (now() - 7 * 86400,)),
        }

    def bump(self, name: str) -> None:
        import time as _t

        day = _t.strftime("%Y-%m-%d", _t.gmtime())
        self.db.execute("INSERT INTO counters (day, name, n) VALUES (?, ?, 1) "
                        "ON CONFLICT (day, name) DO UPDATE SET n = counters.n + 1", (day, name))

    def counter_sum(self, name: str, days: int) -> int:
        import time as _t

        since = _t.strftime("%Y-%m-%d", _t.gmtime(now() - (days - 1) * 86400))
        row = self.db.one("SELECT COALESCE(SUM(n), 0) AS n FROM counters WHERE name = ? AND day >= ?", (name, since))
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------ registry identity
    def registry_jwks(self) -> dict[str, Any]:
        jwk = public_jwk(self.registry_key())
        return {"keys": [{**jwk, "kid": thumbprint(jwk), "use": "sig", "alg": "EdDSA"}]}


def rate_filter(hashes: list[int], s: int) -> list[int]:
    return [h for h in hashes if keep(h, s)]


def u64(v: int) -> int:
    return i64_to_u64(v)
