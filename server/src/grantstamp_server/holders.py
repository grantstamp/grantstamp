# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The rows that can count for anyone, marked in the database, so that a search reads only those (0.7.7).

A feature counts for the files of the first owners to hold it here, at most MAX_HOLDERS of them
(matching.first_holders). The search for conflicts also asks for the first MAX_HOLDERS files of suspended stamps
(matching.held_and_more). An exact hash and an owner's procedure count the same way. Every other file that holds a
feature counts for nothing. Through 0.7.6 a search still read them all, and chose among them. In the lab's replay
of 151 public repositories (E12), the registration searches read 7.3 times the rows that count. Rows read per
uploaded file grew from 265 with up to 25 stamps to 3,001 with 125 to 151 (D8).

So each row of feats, and each file for its exact hash, has a mark: counted. A search reads only marked rows. The
rule kept here is that every row that can count is marked. A row marked that counts for no one costs a read and
changes nothing. A search still picks the first holders from what it reads, and first_holders() of any set that
holds the rows that count, within all the rows, gives the rows that count: a file the full set leaves out never
changes what the full set keeps.

Marks are kept in these places only:

- The rows of a new upload get their marks as they are stored (marks_for_new), from the older marked rows of each
  of their features. A new file comes after every file stored before it, so those rows decide on their own. Uploads
  take a lock, and an upload after whose first file another file was stored keeps every mark.
- When a stamp's files may count for less, as when it is suspended, withdrawn or purged, each feature they were
  marked for is counted again from all of its rows (recount), since a later file may take their place.
- When a stamp's files start to hold again, as when it is restored, its owner may be among the first owners again,
  so every row of every file of that owner is marked. No other owner's file can count for more then.
- When the rule changes, every row is marked again. Every row is counted again when a registry first starts under a
  rule, if it is small enough, and with `grantstamp admin count-holders` (tighten).

Each stamp keeps the status its marks were kept for (marks_status). A release before 0.7.7 that changes a status, or
purges a stamp, on the same database leaves the two apart. While any stamp's are apart, a search reads every row, and
the registry puts the marks right when it starts and as it sweeps (heal).

Status changes, purges and new rules add one to a count kept in meta (holders_gen). A search reads it before and
after it reads, and reads again, every row, when it changed in between: it may have read the marks of one state and
the statuses of another.

The marks follow a rule: how many owners share a feature (common_owners), matching's limits, and the layers below.
The rule is kept in meta. Where it differs from the code's or a search's own, no mark is cleared, and a search reads
every row, as through 0.7.6. Image hashes count for every file that holds them, so their rows stay marked.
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
GEN_KEY = "holders_gen"       # one more at each change of who may count: status changes, purges, new rules
ASKED = ("suspended",)        # the statuses a search asks for besides HOLDING: the search for conflicts asks for it
FEATURE_LAYERS = tuple(LAYER_IDS[n] for n in (*matching.SIM_LAYERS, "recipe"))   # those first_holders() decides
VERSION = 1                   # of how marks are kept: a new one marks every row again
LOCK_KEY = 0x67730707         # Postgres: one writer of marks at a time, across processes
STARTUP_ROWS = 2_000_000      # a registry with more rows is counted again by `grantstamp admin count-holders`
BATCH = 900

# A stamp whose marks were kept for another status than its own, as an older release leaves it (db.py indexes it)
STALE = {"sqlite": "status IS NOT marks_status", "postgres": "status IS DISTINCT FROM marks_status"}


def rule(common_owners: int) -> str:
    """The rule marks follow, with the code's limits as they are now."""
    return (f"v={VERSION};owners={int(common_owners)};holders={matching.MAX_HOLDERS};per_key={matching.COND_PER_KEY};"
            f"keys={matching.COND_ALL};exact={matching.MIN_EXACT_BYTES};holding={','.join(matching.HOLDING)};"
            f"asked={','.join(ASKED)};layers={','.join(str(x) for x in FEATURE_LAYERS)}")


def _meta(db: Database, key: str) -> str | None:
    row = db.one("SELECT v FROM meta WHERE k = ?", (key,))
    return row["v"] if row else None


def _meta_set(db: Database, key: str, value: str) -> None:
    db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (key, value))


def _bump(db: Database) -> None:
    _meta_set(db, GEN_KEY, str(int(_meta(db, GEN_KEY) or 0) + 1))


def generation(db: Database) -> str:
    return _meta(db, GEN_KEY) or "0"


def stale_stamps(db: Database) -> list[dict[str, Any]]:
    return db.query(f"SELECT id, status, marks_status FROM stamps WHERE {STALE[db.dialect]}")


def search_view(db: Database, common_owners: int, statuses: Iterable[str]) -> tuple[bool, str]:
    """For a search: whether it may read the marked rows alone, and the count to compare once it has read. No rule
    yet means no mark was ever cleared."""
    gen = generation(db)
    if not set(statuses) <= set(matching.HOLDING) | set(ASKED):
        return False, gen
    got = _meta(db, RULE_KEY)
    if got is not None and got != rule(common_owners):
        return False, gen
    if db.one(f"SELECT 1 AS x FROM stamps WHERE {STALE[db.dialect]} LIMIT 1"):
        return False, gen
    return True, gen


def reads_marked(db: Database, common_owners: int, statuses: Iterable[str]) -> bool:
    return search_view(db, common_owners, statuses)[0]


def owners_of_rule(db: Database) -> int | None:
    """The common_owners the marks follow, while the code's rule is still the one kept. Otherwise None, and no mark
    may be cleared."""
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
    """Which rows count, for rows sorted by group and then by file id. info names each file that is not third-party:
    (owner, the key a signed-only file counts for, its stamp's status). A file it does not name counts for nothing.
    The rows that count are those first_holders() keeps of the HOLDING files, and the first MAX_HOLDERS files of
    suspended stamps, as held_and_more() takes them for a search that asks. A file stored twice in one group, as
    registries before 0.6.6 kept some, is one file there, and its rows count or not together."""
    n = len(fid)
    out = np.zeros(n, dtype=bool)
    if not n or not info:
        return out
    same = np.r_[False, (group[1:] == group[:-1]) & (fid[1:] == fid[:-1])]
    if same.any():
        once = ~same
        return counting(group[once], fid[once], info, common_owners)[np.cumsum(once) - 1]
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


def _info(db: Database, fids: Iterable[int], *, exact: bool = False) -> dict[int, tuple[str, str | None, str]]:
    """What counting() needs to know of these files. For exact hashes, a file under MIN_EXACT_BYTES holds none."""
    ids = sorted({int(f) for f in fids})
    if not ids:
        return {}
    size = "AND f.size >= ? " if exact else ""
    return {int(r["id"]): (r["owner_id"], r["cond_key"], r["status"]) for r in db.in_batches(
        "SELECT f.id, f.owner_id, f.cond_key, s.status FROM files f JOIN stamps s ON s.id = f.stamp_id "
        f"WHERE COALESCE(f.third_party, 0) = 0 {size}AND f.id IN ({{IN}})", ids,
        prefix=[matching.MIN_EXACT_BYTES] if exact else [])}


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


def _arrays(rows: list[Any], marked: int = 0) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    n = len(rows)
    h = np.fromiter((int(r["h"]) for r in rows), dtype=np.int64, count=n)
    f = np.fromiter((int(r["file_id"]) for r in rows), dtype=np.int64, count=n)
    return h, f, np.full(n, marked, dtype=np.int8)


def _order(parts: list[tuple[np.ndarray, np.ndarray, np.ndarray]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    h = np.concatenate([p[0] for p in parts])
    f = np.concatenate([p[1] for p in parts])
    m = np.concatenate([p[2] for p in parts])
    o = np.lexsort((f, h))
    return h[o], f[o], m[o]


def _all_rows(db: Database, layer_id: int, hs: list[int]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Every row of these features, with its mark: (h, file id, counted), sorted by h and file id."""
    return _order([_arrays(db.in_batches(f"SELECT h, file_id FROM feats WHERE counted = {v} AND layer = ? AND "
                                         "h IN ({IN})", hs, prefix=[layer_id], raw=True), v) for v in (1, 0)])


def _set_feature_marks(db: Database, layer_id: int, h: np.ndarray, f: np.ndarray, want: np.ndarray,
                       have: np.ndarray) -> tuple[int, int]:
    """Set the marks that differ from want, feature by feature. Each statement names the mark it changes, so it reads
    that partial index, and the rows of that feature alone. Returns the marks set and cleared."""
    done = {1: 0, 0: 0}
    for to in (1, 0):
        pick = (want if to else ~want) & (have != to)
        if not pick.any():
            continue
        hp, fp = h[pick], f[pick]
        cut = np.flatnonzero(np.r_[True, hp[1:] != hp[:-1], True]).tolist()
        single = []
        for a, b in pairwise(cut):
            if b - a == 1:
                single.append((layer_id, int(hp[a]), int(fp[a])))
                continue
            ids = [int(x) for x in fp[a:b]]
            for i in range(0, len(ids), BATCH):
                part = ids[i:i + BATCH]
                db.execute(f"UPDATE feats SET counted = {to} WHERE counted = {1 - to} AND layer = ? AND h = ? "
                           f"AND file_id IN ({','.join('?' for _ in part)})", [layer_id, int(hp[a]), *part])
        if single:
            db.executemany(f"UPDATE feats SET counted = {to} WHERE counted = {1 - to} AND layer = ? AND h = ? "
                           "AND file_id = ?", single)
        done[to] = int(pick.sum())
    return done[1], done[0]


def _set_file_marks(db: Database, ids: list[int], to: int) -> None:
    for i in range(0, len(ids), BATCH):
        part = ids[i:i + BATCH]
        db.execute(f"UPDATE files SET counted = {to} WHERE id IN ({','.join('?' for _ in part)})", part)


def _exact_marks(db: Database, rows: list[Any], c: int) -> tuple[list[int], list[int]]:
    """For files rows (id, sha256, counted): those to mark and those to clear, counted from all of them."""
    if not rows:
        return [], []
    code = {s: k for k, s in enumerate(sorted({r["sha256"] for r in rows}))}
    a = np.array([(code[r["sha256"]], int(r["id"]), int(r["counted"])) for r in rows], dtype=np.int64)
    a = a[np.lexsort((a[:, 1], a[:, 0]))]
    want = counting(a[:, 0], a[:, 1], _info(db, a[:, 1].tolist(), exact=True), c)
    return [int(x) for x in a[want & (a[:, 2] == 0), 1]], [int(x) for x in a[~want & (a[:, 2] == 1), 1]]


# ------------------------------------------------------------------ keeping the marks
def marks_for_new(db: Database, rows: list[tuple[int, int, int]], files: list[tuple[int, str, int, bool]]
                  ) -> tuple[np.ndarray, list[int]]:
    """The marks of a new upload, worked out before its feature rows are stored: for each of rows, (layer, h, file
    id), whether it may count, and the upload's files that hold no exact hash that counts. files: (id, sha256, size,
    third-party), stored already. Within the upload's transaction. Only the older marked rows of the upload's
    features are read. A feature that no older row is marked for counts for every new file that holds it, unless
    more than MAX_HOLDERS of them do, or a new file is signed-only or of a stamp that holds nothing. Where the rule
    does not hold, or a file was stored after the upload's first, every row is marked."""
    mark = np.ones(len(rows), dtype=bool)
    c = owners_of_rule(db)
    if c is None or not files:
        return mark, []
    lock(db)
    new = np.array(sorted({int(f[0]) for f in files}), dtype=np.int64)
    low = int(new[0])
    later = db.one("SELECT COUNT(*) AS n FROM files WHERE id >= ?", (low,))
    if int(later["n"]) != len(new):   # type: ignore[index]
        logger.warning("files came after this upload's first file: its marks stay")
        return mark, []
    info_new = _info(db, new.tolist())
    every = c < 2 or any(k or status not in matching.HOLDING for _o, k, status in info_new.values())
    arr = np.array(rows, dtype=np.int64).reshape(-1, 3)
    for lid in FEATURE_LAYERS:
        at_rows = np.flatnonzero(arr[:, 0] == lid)
        if not len(at_rows):
            continue
        xh, xf = arr[at_rows, 1], arr[at_rows, 2]
        uh, cnt = np.unique(xh, return_counts=True)
        oh, of, _m = _arrays(db.in_batches("SELECT h, file_id FROM feats WHERE counted = 1 AND layer = ? AND "
                                           "file_id < ? AND h IN ({IN})", uh.tolist(), prefix=[lid, low], raw=True))
        decide = uh if every else np.unique(np.concatenate([oh, uh[cnt > matching.MAX_HOLDERS]]))
        if not len(decide):
            continue
        xm = np.isin(xh, decide)
        h = np.concatenate([oh, xh[xm]])
        f = np.concatenate([of, xf[xm]])
        where = np.concatenate([np.full(len(oh), -1, dtype=np.int64), at_rows[xm]])
        o = np.lexsort((f, h))
        want = counting(h[o], f[o], {**info_new, **_info(db, of.tolist())}, c)
        w = where[o]
        mine = w >= 0
        mark[w[mine]] = want[mine]
    # exact hashes: a small or third-party file holds none
    never = [int(i) for i, _s, size, third in files if third or int(size) < matching.MIN_EXACT_BYTES]
    held = [(int(i), str(s).lower()) for i, s, size, third in files if not third and int(size) >= matching.MIN_EXACT_BYTES]
    shas = sorted({s for _i, s in held})
    if shas:
        older_x = [(r["sha256"], int(r["id"])) for r in db.in_batches(
            "SELECT id, sha256 FROM files WHERE counted = 1 AND id < ? AND size >= ? AND COALESCE(third_party, 0) = 0 "
            "AND sha256 IN ({IN})", shas, prefix=[low, matching.MIN_EXACT_BYTES])]
        per: dict[str, int] = defaultdict(int)
        for _i, s in held:
            per[s] += 1
        pick = set(shas) if every else {s for s, _i in older_x} | {s for s, k in per.items() if k > matching.MAX_HOLDERS}
        if pick:
            code = {s: k for k, s in enumerate(sorted(pick))}
            got = [(code[s], i) for s, i in older_x if s in code] + [(code[s], i) for i, s in held if s in code]
            a = np.array(sorted(got), dtype=np.int64).reshape(-1, 2)
            want = counting(a[:, 0], a[:, 1], _info(db, a[:, 1].tolist(), exact=True), c)
            never += [int(x) for x in a[(a[:, 1] >= low) & ~want, 1]]
    return mark, never


def set_new_file_marks(db: Database, never: list[int]) -> None:
    """The upload's files that hold no exact hash that counts (marks_for_new)."""
    _set_file_marks(db, never, 0)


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
    Within a transaction. Returns the marks set and cleared."""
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
        ups, downs = _exact_marks(db, db.in_batches("SELECT id, sha256, counted FROM files WHERE sha256 IN ({IN})",
                                                    sorted(shas)), c)
        _set_file_marks(db, ups, 1)
        _set_file_marks(db, downs, 0)
        up, down = up + len(ups), down + len(downs)
    return up, down


def _mark_files(db: Database, fids: list[int]) -> None:
    """Every row of these files may count: marked, which is always safe."""
    for i in range(0, len(fids), BATCH):
        part = fids[i:i + BATCH]
        marks = ",".join("?" for _ in part)
        db.execute(f"UPDATE feats SET counted = 1 WHERE counted = 0 AND file_id IN ({marks})", part)
        db.execute(f"UPDATE files SET counted = 1 WHERE counted = 0 AND size >= ? AND COALESCE(third_party, 0) = 0 "
                   f"AND id IN ({marks})", [matching.MIN_EXACT_BYTES, *part])


def on_status(db: Database, sid: str, old: str | None, new: str) -> None:
    """After a stamp's status changed to new, within the same transaction. old is the status its marks were kept
    for, which None leaves unknown, as for a stamp an older release made: then its files may count for less too.
    Records the status its marks are kept for from now on."""
    db.execute("UPDATE stamps SET marks_status = ? WHERE id = ?", (new, sid))
    if old == new:
        return
    holding, asked = set(matching.HOLDING), set(ASKED)
    less = old is None or (old in holding and new not in holding) or (old in asked and new not in asked)
    enters = new in holding and old not in holding
    joins = new in asked and old not in asked
    if not (less or enters or joins):
        return
    lock(db)
    _bump(db)
    if owners_of_rule(db) is None:
        return
    fids = [int(r["id"]) for r in db.query("SELECT id FROM files WHERE stamp_id = ?", (sid,))]
    groups, shas = marked_groups(db, fids) if less else ({}, set())
    if enters:   # its owner may be among the first owners again: every file of that owner may count again
        stamp = db.one("SELECT owner_id FROM stamps WHERE id = ?", (sid,))
        if stamp:
            _mark_files(db, [int(r["id"]) for r in db.query(
                "SELECT f.id FROM files f JOIN stamps s ON s.id = f.stamp_id WHERE s.owner_id = ?",
                (stamp["owner_id"],))])
        db.execute("DELETE FROM meta WHERE k = ?", (TIGHT_KEY,))
    elif joins:   # its files may take suspended places, which gives no other file more
        _mark_files(db, fids)
        db.execute("DELETE FROM meta WHERE k = ?", (TIGHT_KEY,))
    if less:   # another file may take their place
        recount(db, groups, shas)


def before_purge(db: Database, sid: str) -> tuple[dict[int, set[int]], set[str]]:
    """Before a stamp's rows are deleted, within the same transaction: what to count again once they are gone."""
    lock(db)
    _bump(db)
    return marked_groups(db, [int(r["id"]) for r in db.query("SELECT id FROM files WHERE stamp_id = ?", (sid,))])


def mark_everything(db: Database) -> None:
    """Every row may count again: safe whatever the rule, and what a search read through 0.7.6."""
    db.execute("UPDATE feats SET counted = 1 WHERE counted = 0")
    db.execute("UPDATE files SET counted = 1 WHERE counted = 0")
    db.execute("DELETE FROM meta WHERE k = ?", (TIGHT_KEY,))


def heal(db: Database) -> int:
    """Put right the marks of stamps whose status changed without them, as a release before 0.7.7 changes it. A stamp
    that held, and holds no files now, may have been purged that way: what its files held is not known any more, so
    every row is marked again. Returns how many stamps were put right."""
    if not stale_stamps(db):
        return 0
    with db.transaction():
        lock(db)
        _bump(db)
        stale = stale_stamps(db)
        counted = set(matching.HOLDING) | set(ASKED)
        if any(r["marks_status"] in counted and not db.one("SELECT 1 AS x FROM files WHERE stamp_id = ? LIMIT 1",
                                                            (r["id"],)) for r in stale):
            mark_everything(db)
            db.execute(f"UPDATE stamps SET marks_status = status WHERE {STALE[db.dialect]}")
        else:
            for r in stale:
                on_status(db, r["id"], r["marks_status"], r["status"])
    logger.warning("marks put right for %d stamps whose status an older release changed", len(stale))
    return len(stale)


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
            _bump(db)


def adopt(db: Database, common_owners: int, *, tighten_rows: int = STARTUP_ROWS) -> bool:
    """At the registry's start: follow the rule, put right what an older release changed, then, once for each rule,
    count every row again, if the registry holds at most tighten_rows marked rows. Returns whether every row has been
    counted under this rule since."""
    follow(db, common_owners)
    heal(db)
    if _meta(db, TIGHT_KEY) == rule(common_owners):
        return True
    n = int(db.one("SELECT COUNT(*) AS n FROM feats WHERE counted = 1")["n"])   # type: ignore[index]
    if n > tighten_rows:
        logger.warning("the registry holds %d marked rows: run `grantstamp admin count-holders` to read fewer", n)
        return False
    return tighten(db)[2]


def _buckets(db: Database, lid: int, bucket_rows: int) -> list[tuple[int, int | None]]:
    n = 0
    for v in (1, 0):
        row = db.one(f"SELECT COUNT(*) AS n FROM feats WHERE counted = {v} AND layer = ?", (lid,))
        n += int(row["n"]) if row else 0
    parts = max(1, -(-n // bucket_rows))
    edges = [-(1 << 63) + (k * (1 << 64)) // parts for k in range(parts)]
    return [(lo, hi) for lo, hi in pairwise(edges)] + [(edges[-1], None)]


def _bucket_rows(db: Database, lid: int, lo: int, hi: int | None) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    parts = []
    for v in (1, 0):
        sql = f"SELECT h, file_id FROM feats WHERE counted = {v} AND layer = ? AND h >= ?"
        parts.append(_arrays(db.query(sql + " AND h < ?", (lid, lo, hi), raw=True) if hi is not None else
                             db.query(sql, (lid, lo), raw=True), v))
    return _order(parts)


def tighten(db: Database, bucket_rows: int = 500_000) -> tuple[int, int, bool]:
    """Count every feature and exact hash again, and mark exactly the rows that count. In parts, each in its own
    transaction, each under the rule it began with: if the rule changes meanwhile, it stops. Returns the marks set and
    cleared, and whether it counted everything."""
    c = owners_of_rule(db)
    if c is None:
        return 0, 0, False
    want_rule = rule(c)
    up = down = 0
    for lid in FEATURE_LAYERS:
        for lo, hi in _buckets(db, lid, bucket_rows):
            with db.transaction():
                lock(db)
                if _meta(db, RULE_KEY) != want_rule:
                    return up, down, False
                h, f, have = _bucket_rows(db, lid, lo, hi)
                want = counting(h, f, _info(db, f.tolist()), c)
                u, d = _set_feature_marks(db, lid, h, f, want, have)
                up, down = up + u, down + d
    with db.transaction():
        lock(db)
        if _meta(db, RULE_KEY) != want_rule:
            return up, down, False
        ups, downs = _exact_marks(db, db.query("SELECT id, sha256, counted FROM files"), c)
        _set_file_marks(db, ups, 1)
        _set_file_marks(db, downs, 0)
        up, down = up + len(ups), down + len(downs)
        if not stale_stamps(db):
            _meta_set(db, TIGHT_KEY, want_rule)
    return up, down, True


def audit(db: Database, bucket_rows: int = 500_000) -> dict[str, int]:
    """Every row that counts, and whether it is marked: missing counts rows that count and are not marked, which
    must be none. extra counts marked rows that count for no one. Read in parts, as tighten() reads."""
    c = owners_of_rule(db)
    out = {"missing": 0, "extra": 0, "rows": 0}
    if c is None:
        return out
    for lid in FEATURE_LAYERS:
        for lo, hi in _buckets(db, lid, bucket_rows):
            h, f, have = _bucket_rows(db, lid, lo, hi)
            want = counting(h, f, _info(db, f.tolist()), c)
            out["missing"] += int((want & (have == 0)).sum())
            out["extra"] += int((~want & (have == 1)).sum())
            out["rows"] += len(h)
    ups, downs = _exact_marks(db, db.query("SELECT id, sha256, counted FROM files"), c)
    out["missing"] += len(ups)
    out["extra"] += len(downs)
    return out
