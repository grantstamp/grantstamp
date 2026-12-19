# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The rows that can count for anyone, marked in the database, so that a search reads only those (0.7.7).

A feature counts for the files of the first owners to hold it here, at most MAX_HOLDERS of them
(matching.first_holders). The search for conflicts also asks for the first MAX_HOLDERS files of suspended stamps
(matching.held_and_more). An exact hash counts the same way. Every other file that holds a feature counts for
nothing. Through 0.7.6 a search still read them all, and chose among them. In the lab's replay of 151 public
repositories (E12), the registration searches read 8.5 times the rows that count. Rows per uploaded file grew from
265 with up to 25 stamps to 3,001 with 125 to 151, and the database took 55 to 67 percent of the time (D8).

So each row of feats, and each file for its exact hash, has a mark: counted. A search reads only marked rows. The
rule kept here is that every row that can count is marked. A row marked when it counts for no one costs a read and
changes nothing. A search still picks the first holders from what it reads, and first_holders() of any set that
holds the rows that count, within all the rows, gives the rows that count. A row is marked when it is stored. Its
mark is cleared only where the registry has worked out, from every row that might count, that it counts for no one:

- the rows of a new upload, against the marked rows of each of their features (count_new). A new file comes after
  every file stored before it, so the marked rows decide on their own.
- after a stamp's files may count less, as when it is suspended, withdrawn or purged: each feature they were marked
  for is counted again from all of its rows (recount), since a later file may take their place.
- every row, when the rule first holds or changes (tighten).

Files that may count more, as when a stamp is restored or suspended, are marked again, which is always safe.

Marks follow a rule: how many owners share a feature (common_owners) and matching's limits. The rule is kept in
meta. Where it differs from the code's limits or a search's own common_owners, no mark is cleared, and a search
reads every row, as through 0.7.6. Only the fingerprint layers are marked this way. Image hashes and owners'
procedures count for every file that holds them, so their rows stay marked.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterable
from itertools import pairwise
from typing import Any

import numpy as np

from . import matching
from .db import Database
from .store import LAYER_IDS

logger = logging.getLogger("grantstamp.holders")

RULE_KEY = "holders_rule"     # the rule the marks follow
TIGHT_KEY = "holders_tight"   # the rule under which every row was last counted again
ASKED = ("suspended",)        # the statuses a search asks for besides HOLDING: the search for conflicts asks for it
FEATURE_LAYERS = tuple(LAYER_IDS[n] for n in matching.SIM_LAYERS)   # the layers first_holders() decides
LOCK_KEY = 0x67730707         # Postgres: one writer of marks at a time, across processes
STARTUP_ROWS = 2_000_000      # a registry with more rows is counted again by `grantstamp admin count-holders`


def rule(common_owners: int) -> str:
    """The rule marks follow, with the code's limits as they are now."""
    return (f"owners={int(common_owners)};holders={matching.MAX_HOLDERS};per_key={matching.COND_PER_KEY};"
            f"keys={matching.COND_ALL};exact={matching.MIN_EXACT_BYTES};holding={','.join(matching.HOLDING)};"
            f"asked={','.join(ASKED)}")


def _meta(db: Database, key: str) -> str | None:
    row = db.one("SELECT v FROM meta WHERE k = ?", (key,))
    return row["v"] if row else None


def _meta_set(db: Database, key: str, value: str) -> None:
    db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (key, value))


def reads_marked(db: Database, common_owners: int, statuses: Iterable[str]) -> bool:
    """Whether a search may read the marked rows alone. No rule yet means no mark was ever cleared."""
    if not set(statuses) <= set(matching.HOLDING) | set(ASKED):
        return False
    got = _meta(db, RULE_KEY)
    return got is None or got == rule(common_owners)


def owners_of_rule(db: Database) -> int | None:
    """The common_owners the marks follow, while the code's limits are still the rule's. Otherwise None, and no
    mark may be cleared."""
    got = _meta(db, RULE_KEY)
    if not got:
        return None
    try:
        c = int(dict(p.split("=", 1) for p in got.split(";"))["owners"])
    except (KeyError, ValueError):
        return None
    return c if rule(c) == got else None


def lock(db: Database) -> None:
    """Within a transaction: one writer of marks at a time. SQLite's writers wait for each other already."""
    if db.dialect == "postgres":
        db.execute("SELECT pg_advisory_xact_lock(?)", (LOCK_KEY,))


# ------------------------------------------------------------------ which rows count
def counting(group: np.ndarray, fid: np.ndarray, info: dict[int, tuple[str, str | None, str]],
             common_owners: int) -> np.ndarray:
    """Which rows count, for rows sorted by group and then by file id, each file once in a group. info names each
    file that is not third-party: (owner, the key a signed-only file counts for, its stamp's status). A file it does
    not name counts for nothing. The rows that count are those first_holders() keeps of the HOLDING files, and the
    first MAX_HOLDERS files of suspended stamps, as held_and_more() takes them for a search that asks."""
    n = len(fid)
    out = np.zeros(n, dtype=bool)
    if not n or not info:
        return out
    ids = np.array(sorted(info), dtype=np.int64)
    owner_code: dict[str, int] = {}
    f_own = np.array([owner_code.setdefault(info[int(f)][0], len(owner_code)) for f in ids], dtype=np.int64)
    f_cond = np.array([bool(info[int(f)][1]) for f in ids], dtype=bool)
    f_holds = np.array([info[int(f)][2] in matching.HOLDING for f in ids], dtype=bool)
    f_susp = np.array([info[int(f)][2] in ASKED for f in ids], dtype=bool)
    at = np.minimum(np.searchsorted(ids, fid), len(ids) - 1)
    known = ids[at] == fid
    holds = known & f_holds[at]
    susp = known & f_susp[at]
    cond = holds & f_cond[at]
    own = np.where(holds, f_own[at], -1)
    starts = np.flatnonzero(np.r_[True, group[1:] != group[:-1]])
    ng = len(starts)
    g = np.repeat(np.arange(ng), np.diff(np.r_[starts, n]))
    n_hold = np.bincount(g, weights=holds, minlength=ng)
    n_cond = np.bincount(g, weights=cond, minlength=ng)
    o = np.lexsort((own, g))
    g2, k2 = g[o], own[o]
    new_owner = np.r_[True, (g2[1:] != g2[:-1]) | (k2[1:] != k2[:-1])] & (k2 >= 0)
    n_owners = np.bincount(g2, weights=new_owner, minlength=ng)
    simple = (n_cond == 0) & (n_hold <= matching.MAX_HOLDERS) & (n_owners <= common_owners - 1)
    out |= holds & simple[g]
    for gi in np.flatnonzero(~simple & (n_hold > 0)).tolist():
        a = int(starts[gi])
        b = int(starts[gi + 1]) if gi + 1 < ng else n
        rows = [i for i in range(a, b) if holds[i]]
        kept = set(matching.first_holders([int(fid[i]) for i in rows], {int(fid[i]): info[int(fid[i])][0] for i in rows},
                                          common_owners, {int(fid[i]): info[int(fid[i])][1] for i in rows}))
        for i in rows:
            if int(fid[i]) in kept:
                out[i] = True
    # the files of suspended stamps: the first MAX_HOLDERS of each group, by id
    cs = np.cumsum(susp)
    before = np.r_[0, cs][starts][g]
    out |= susp & ((cs - before) <= matching.MAX_HOLDERS)
    return out


def _info(db: Database, fids: Iterable[int]) -> dict[int, tuple[str, str | None, str]]:
    ids = sorted({int(f) for f in fids})
    if not ids:
        return {}
    return {int(r["id"]): (r["owner_id"], r["cond_key"], r["status"]) for r in db.in_batches(
        "SELECT f.id, f.owner_id, f.cond_key, s.status FROM files f JOIN stamps s ON s.id = f.stamp_id "
        "WHERE COALESCE(f.third_party, 0) = 0 AND f.id IN ({IN})", ids)}


def _exact_info(db: Database, fids: Iterable[int]) -> dict[int, tuple[str, str | None, str]]:
    """As _info, for exact hashes: a file under MIN_EXACT_BYTES holds no exact hash (matching)."""
    ids = sorted({int(f) for f in fids})
    if not ids:
        return {}
    return {int(r["id"]): (r["owner_id"], r["cond_key"], r["status"]) for r in db.in_batches(
        "SELECT f.id, f.owner_id, f.cond_key, s.status FROM files f JOIN stamps s ON s.id = f.stamp_id "
        "WHERE COALESCE(f.third_party, 0) = 0 AND f.size >= ? AND f.id IN ({IN})", ids,
        prefix=[matching.MIN_EXACT_BYTES])}


# ------------------------------------------------------------------ reading
def feature_rows(db: Database, layer_id: int, hs: list[int], *, everything: bool = False) -> list[Any]:
    """The rows (h, file_id) of these features in one layer: the marked ones, or with everything all of them. Each
    query names its mark, so that it reads one of the two partial indexes."""
    out = db.in_batches("SELECT h, file_id FROM feats WHERE counted = 1 AND layer = ? AND h IN ({IN})", hs,
                        prefix=[layer_id], raw=True)
    if everything:
        out += db.in_batches("SELECT h, file_id FROM feats WHERE counted = 0 AND layer = ? AND h IN ({IN})", hs,
                             prefix=[layer_id], raw=True)
    return out


def exact_rows(db: Database, shas: list[str], *, everything: bool = False) -> list[Any]:
    """The files that may hold these exact hashes, as feature_rows() reads features."""
    cols = "SELECT id, stamp_id, owner_id, sha256, origin, cond_key FROM files WHERE "
    rest = "size >= ? AND COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})"
    out = db.in_batches(cols + "counted = 1 AND " + rest, shas, prefix=[matching.MIN_EXACT_BYTES])
    if everything:
        out += db.in_batches(cols + "counted = 0 AND " + rest, shas, prefix=[matching.MIN_EXACT_BYTES])
    return out


def _all_rows(db: Database, layer_id: int, hs: list[int]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Every row of these features, with its mark: (h, file id, counted), sorted by h and file id, each pair once."""
    got = [(int(r["h"]), int(r["file_id"]), 1) for r in db.in_batches(
        "SELECT h, file_id FROM feats WHERE counted = 1 AND layer = ? AND h IN ({IN})", hs, prefix=[layer_id], raw=True)]
    got += [(int(r["h"]), int(r["file_id"]), 0) for r in db.in_batches(
        "SELECT h, file_id FROM feats WHERE counted = 0 AND layer = ? AND h IN ({IN})", hs, prefix=[layer_id], raw=True)]
    return _sorted(got)


def _sorted(got: list[tuple[int, int, int]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    if not got:
        z = np.zeros(0, dtype=np.int64)
        return z, z, z
    a = np.array(got, dtype=np.int64)
    o = np.lexsort((-a[:, 2], a[:, 1], a[:, 0]))   # a pair stored twice: its marked row first
    a = a[o]
    once = np.r_[True, (a[1:, 0] != a[:-1, 0]) | (a[1:, 1] != a[:-1, 1])]
    return a[once, 0], a[once, 1], a[once, 2]


def _set_feature_marks(db: Database, layer_id: int, h: np.ndarray, f: np.ndarray, want: np.ndarray,
                       have: np.ndarray) -> tuple[int, int]:
    up = [(int(f_), layer_id, int(h_)) for h_, f_ in zip(h[want & (have == 0)], f[want & (have == 0)])]
    down = [(int(f_), layer_id, int(h_)) for h_, f_ in zip(h[~want & (have == 1)], f[~want & (have == 1)])]
    if up:
        db.executemany("UPDATE feats SET counted = 1 WHERE file_id = ? AND layer = ? AND h = ?", up)
    if down:
        db.executemany("UPDATE feats SET counted = 0 WHERE file_id = ? AND layer = ? AND h = ?", down)
    return len(up), len(down)


# ------------------------------------------------------------------ keeping the marks
def count_new(db: Database, rows: list[tuple[int, int, int]], files: list[tuple[int, str, int, bool]]) -> int:
    """Clear the marks of a new upload's rows that count for no one. rows: (layer, h, file id) as stored. files: (id,
    sha256, size, third-party) of the upload's files. Within the upload's transaction, after its rows are stored.
    Only the older marked rows of the upload's features are read: a feature no older row is marked for counts for
    every new file that holds it, unless more than MAX_HOLDERS do, or a new file is signed-only or of a stamp that
    holds nothing. Returns how many marks were cleared."""
    c = owners_of_rule(db)
    if c is None or not files:
        return 0
    lock(db)
    new = np.array(sorted({int(f[0]) for f in files}), dtype=np.int64)
    low = int(new[0])
    later = db.one("SELECT COUNT(*) AS n FROM files WHERE id >= ?", (low,))
    if int(later["n"]) != len(new):   # type: ignore[index]
        logger.warning("files came after this upload's first file: its marks stay")
        return 0
    info_new = _info(db, new.tolist())
    every = c < 2 or any(k or status not in matching.HOLDING for _o, k, status in info_new.values())
    cleared = 0
    arr = np.array(rows, dtype=np.int64).reshape(-1, 3)
    for lid in FEATURE_LAYERS:
        m = arr[:, 0] == lid
        if not m.any():
            continue
        xh, xf = arr[m, 1], arr[m, 2]
        uh, cnt = np.unique(xh, return_counts=True)
        older = db.in_batches("SELECT h, file_id FROM feats WHERE counted = 1 AND layer = ? AND file_id < ? AND h IN ({IN})",
                              uh.tolist(), prefix=[lid, low], raw=True)
        oh = np.fromiter((int(r["h"]) for r in older), dtype=np.int64, count=len(older))
        of = np.fromiter((int(r["file_id"]) for r in older), dtype=np.int64, count=len(older))
        decide = uh if every else np.unique(np.concatenate([oh, uh[cnt > matching.MAX_HOLDERS]]))
        if not len(decide):
            continue
        xm = np.isin(xh, decide)
        h, f = np.concatenate([oh, xh[xm]]), np.concatenate([of, xf[xm]])
        o = np.lexsort((f, h))
        h, f = h[o], f[o]
        want = counting(h, f, {**info_new, **_info(db, of.tolist())}, c)
        drop = (f >= low) & ~want
        if drop.any():
            db.executemany("UPDATE feats SET counted = 0 WHERE file_id = ? AND layer = ? AND h = ?",
                           [(int(f_), lid, int(h_)) for h_, f_ in zip(h[drop], f[drop])])
            cleared += int(drop.sum())
    # exact hashes: a small or third-party file holds none
    never = [int(i) for i, _s, size, third in files if third or int(size) < matching.MIN_EXACT_BYTES]
    held = [(int(i), str(s).lower()) for i, s, size, third in files if not third and int(size) >= matching.MIN_EXACT_BYTES]
    shas = sorted({s for _i, s in held})
    if shas:
        cols = ("SELECT id, sha256 FROM files WHERE counted = 1 AND id < ? AND size >= ? AND "
                "COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})")
        older_x = [(r["sha256"], int(r["id"])) for r in db.in_batches(cols, shas, prefix=[low, matching.MIN_EXACT_BYTES])]
        per: dict[str, int] = defaultdict(int)
        for _i, s in held:
            per[s] += 1
        pick = set(shas) if every else {s for s, _i in older_x} | {s for s, n in per.items() if n > matching.MAX_HOLDERS}
        if pick:
            code = {s: k for k, s in enumerate(sorted(pick))}
            got = [(code[s], i) for s, i in older_x if s in code] + [(code[s], i) for i, s in held if s in code]
            a = np.array(sorted(got), dtype=np.int64).reshape(-1, 2)
            want = counting(a[:, 0], a[:, 1], _exact_info(db, a[:, 1].tolist()), c)
            never += [int(x) for x in a[(a[:, 1] >= low) & ~want, 1]]
    for i in range(0, len(never), 900):
        db.execute(f"UPDATE files SET counted = 0 WHERE id IN ({','.join('?' for _ in never[i:i + 900])})",
                   never[i:i + 900])
    return cleared + len(never)


def marked_groups(db: Database, fids: list[int]) -> tuple[dict[int, set[int]], set[str]]:
    """The features these files are marked for, by layer, and their marked exact hashes."""
    groups: dict[int, set[int]] = defaultdict(set)
    shas: set[str] = set()
    if not fids:
        return groups, shas
    for r in db.in_batches("SELECT layer, h FROM feats WHERE counted = 1 AND file_id IN ({IN})", sorted(fids)):
        if int(r["layer"]) in FEATURE_LAYERS:
            groups[int(r["layer"])].add(int(r["h"]))
    for r in db.in_batches("SELECT sha256 FROM files WHERE counted = 1 AND id IN ({IN})", sorted(fids)):
        shas.add(r["sha256"])
    return groups, shas


def recount(db: Database, groups: dict[int, set[int]], shas: set[str], *, all_of_them: bool = False) -> tuple[int, int]:
    """Count these features and exact hashes again from all their rows, and mark exactly the rows that count.
    Unless all_of_them, only those with an unmarked row, since a feature whose rows are all marked is already safe.
    Returns the marks set and cleared."""
    c = owners_of_rule(db)
    if c is None:
        return 0, 0
    lock(db)
    up = down = 0
    for lid, hs_ in sorted(groups.items()):
        hs = sorted(hs_)
        if not all_of_them:
            hs = sorted({int(r["h"]) for r in db.in_batches(
                "SELECT h FROM feats WHERE counted = 0 AND layer = ? AND h IN ({IN})", hs, prefix=[lid], raw=True)})
        if not hs:
            continue
        h, f, have = _all_rows(db, lid, hs)
        want = counting(h, f, _info(db, f.tolist()), c)
        u, d = _set_feature_marks(db, lid, h, f, want, have)
        up, down = up + u, down + d
    if shas:
        rows = db.in_batches("SELECT id, sha256, counted FROM files WHERE sha256 IN ({IN})", sorted(shas))
        code = {s: k for k, s in enumerate(sorted(shas))}
        got = [(code[r["sha256"]], int(r["id"]), int(r["counted"])) for r in rows if r["sha256"] in code]
        if got:
            a = np.array(got, dtype=np.int64)
            a = a[np.lexsort((a[:, 1], a[:, 0]))]
            want = counting(a[:, 0], a[:, 1], _exact_info(db, a[:, 1].tolist()), c)
            ups = [int(x) for x in a[want & (a[:, 2] == 0), 1]]
            downs = [int(x) for x in a[~want & (a[:, 2] == 1), 1]]
            for ids, v in ((ups, 1), (downs, 0)):
                for i in range(0, len(ids), 900):
                    db.execute(f"UPDATE files SET counted = {v} WHERE id IN ({','.join('?' for _ in ids[i:i + 900])})",
                               ids[i:i + 900])
            up, down = up + len(ups), down + len(downs)
    return up, down


def on_status(db: Database, sid: str, old: str | None, new: str) -> None:
    """After a stamp's status changed from old to new, within the same transaction."""
    if owners_of_rule(db) is None or old == new:
        return
    holding = set(matching.HOLDING)
    less = (old in holding and new not in holding) or (old in ASKED and new not in ASKED)
    more = (new in holding and old not in holding) or (new in ASKED and old not in ASKED)
    if not (less or more):
        return
    lock(db)
    fids = [int(r["id"]) for r in db.query("SELECT id FROM files WHERE stamp_id = ?", (sid,))]
    if not fids:
        return
    groups, shas = marked_groups(db, fids) if less else ({}, set())
    if more:   # they may count now: marked, which is always safe
        for i in range(0, len(fids), 900):
            part = fids[i:i + 900]
            marks = ",".join("?" for _ in part)
            db.execute(f"UPDATE feats SET counted = 1 WHERE counted = 0 AND file_id IN ({marks})", part)
            db.execute(f"UPDATE files SET counted = 1 WHERE counted = 0 AND size >= ? AND COALESCE(third_party, 0) = 0 "
                       f"AND id IN ({marks})", [matching.MIN_EXACT_BYTES, *part])
    if less:   # another file may take their place
        recount(db, groups, shas)


def mark_everything(db: Database) -> None:
    """Every row may count again: safe whatever the rule, and what a search read through 0.7.6."""
    db.execute("UPDATE feats SET counted = 1 WHERE counted = 0")
    db.execute("UPDATE files SET counted = 1 WHERE counted = 0")


def follow(db: Database, common_owners: int) -> None:
    """Make the marks follow the rule for these common_owners. When they followed another rule, every row is marked
    again first, which is safe whatever either rule says."""
    want = rule(common_owners)
    with db.transaction():
        lock(db)
        got = _meta(db, RULE_KEY)
        if got != want:
            if got is not None:
                mark_everything(db)
            _meta_set(db, RULE_KEY, want)


def adopt(db: Database, common_owners: int, *, tighten_rows: int = STARTUP_ROWS) -> bool:
    """At the registry's start: follow the rule, then, once for each rule, count every row again, if the registry
    holds at most tighten_rows marked rows. Returns whether every row has been counted under this rule."""
    follow(db, common_owners)
    if _meta(db, TIGHT_KEY) == rule(common_owners):
        return True
    n = int(db.one("SELECT COUNT(*) AS n FROM feats WHERE counted = 1")["n"])   # type: ignore[index]
    if n > tighten_rows:
        logger.warning("the registry holds %d marked rows: run `grantstamp admin count-holders` to read fewer", n)
        return False
    tighten(db)
    return True


def tighten(db: Database, bucket_rows: int = 500_000) -> tuple[int, int]:
    """Count every feature and exact hash again, and mark exactly the rows that count. In parts, each in its own
    transaction. Returns the marks set and cleared."""
    c = owners_of_rule(db)
    if c is None:
        return 0, 0
    up = down = 0
    for lid in FEATURE_LAYERS:
        n = 0
        for v in (1, 0):
            row = db.one(f"SELECT COUNT(*) AS n FROM feats WHERE counted = {v} AND layer = ?", (lid,))
            n += int(row["n"]) if row else 0
        parts = max(1, -(-n // bucket_rows))
        edges = [-(1 << 63) + (k * (1 << 64)) // parts for k in range(parts)] + [1 << 63]
        for lo, hi in pairwise(edges):
            with db.transaction():
                lock(db)
                got = []
                for v in (1, 0):
                    sql = f"SELECT h, file_id FROM feats WHERE counted = {v} AND layer = ? AND h >= ?" + \
                          (" AND h < ?" if hi < (1 << 63) else "")
                    got += [(int(r["h"]), int(r["file_id"]), v) for r in
                            db.query(sql, (lid, lo, hi) if hi < (1 << 63) else (lid, lo), raw=True)]
                h, f, have = _sorted(got)
                want = counting(h, f, _info(db, f.tolist()), c)
                u, d = _set_feature_marks(db, lid, h, f, want, have)
                up, down = up + u, down + d
    with db.transaction():
        lock(db)
        rows = db.query("SELECT id, sha256, counted FROM files")
        shas = sorted({r["sha256"] for r in rows})
        code = {s: k for k, s in enumerate(shas)}
        if rows:
            a = np.array([(code[r["sha256"]], int(r["id"]), int(r["counted"])) for r in rows], dtype=np.int64)
            a = a[np.lexsort((a[:, 1], a[:, 0]))]
            want = counting(a[:, 0], a[:, 1], _exact_info(db, a[:, 1].tolist()), c)
            for ids, v in (([int(x) for x in a[want & (a[:, 2] == 0), 1]], 1),
                           ([int(x) for x in a[~want & (a[:, 2] == 1), 1]], 0)):
                for i in range(0, len(ids), 900):
                    db.execute(f"UPDATE files SET counted = {v} WHERE id IN ({','.join('?' for _ in ids[i:i + 900])})",
                               ids[i:i + 900])
                if v:
                    up += len(ids)
                else:
                    down += len(ids)
        _meta_set(db, TIGHT_KEY, _meta(db, RULE_KEY) or "")
    return up, down


def audit(db: Database) -> dict[str, int]:
    """Every row that counts, and whether it is marked: missing counts rows that count and are not marked, which
    must be none. extra counts marked rows that count for no one."""
    c = owners_of_rule(db)
    out = {"missing": 0, "extra": 0, "rows": 0}
    if c is None:
        return out
    for lid in FEATURE_LAYERS:
        got = [(int(r["h"]), int(r["file_id"]), v) for v in (1, 0) for r in db.query(
            f"SELECT h, file_id FROM feats WHERE counted = {v} AND layer = ?", (lid,), raw=True)]
        h, f, have = _sorted(got)
        want = counting(h, f, _info(db, f.tolist()), c)
        out["missing"] += int((want & (have == 0)).sum())
        out["extra"] += int((~want & (have == 1)).sum())
        out["rows"] += len(h)
    rows = db.query("SELECT id, sha256, counted FROM files")
    if rows:
        code = {s: k for k, s in enumerate(sorted({r["sha256"] for r in rows}))}
        a = np.array([(code[r["sha256"]], int(r["id"]), int(r["counted"])) for r in rows], dtype=np.int64)
        a = a[np.lexsort((a[:, 1], a[:, 0]))]
        want = counting(a[:, 0], a[:, 1], _exact_info(db, a[:, 1].tolist()), c)
        out["missing"] += int((want & (a[:, 2] == 0)).sum())
        out["extra"] += int((~want & (a[:, 2] == 1)).sum())
    return out
