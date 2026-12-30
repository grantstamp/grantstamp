# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Tiny database layer that runs the same SQL on SQLite (default) and Postgres.

SQL is written with ``?`` placeholders and translated for psycopg. One
connection guarded by a lock is plenty for a single-instance prototype; move to
a pool (and Postgres) when traffic grows.
"""

from __future__ import annotations

import contextvars
import heapq
import itertools
import logging
import re
import sqlite3
import struct
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from numbers import Integral
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

import numpy as np

logger = logging.getLogger("grantstamp")


# The thread of the event loop that answers the network, set by the app for each request. The routes' loop and the
# worker threads see it too, but run in other threads.
NETWORK: contextvars.ContextVar[int | None] = contextvars.ContextVar("network", default=None)
# The network that a use of the connection is for: those that wait for it take turns by it (ConnectionLock). The app
# sets it for each request, the widest network of its sender. Work of the registry's own has "" (0.7.8)
SHARE: contextvars.ContextVar[str] = contextvars.ContextVar("share", default="")
# When the request began, so that of one network's uses that wait the oldest request's come first (ConnectionLock)
BEGAN: contextvars.ContextVar[float] = contextvars.ContextVar("began", default=0.0)
# The thread of the routes' loop, while a route runs there that takes no turn in it, as it never waits for the
# database in that loop (offloop.py, FREE). A use there is an error in the tests, as on the network's loop (0.7.8)
FREE_LOOP: contextvars.ContextVar[int | None] = contextvars.ContextVar("free_loop", default=None)


# The threads whose uses of the connection stand for a line of many networks: the lookups' loop, the worker of the
# request in matching's turn, and the sweep, which the request that finds it due waits for (offloop, app.in_turn,
# app.sweep_if_due). They have every other use, in the order they come, so one waits for at most one use of the
# networks for each of them. With a line of their own among the networks, all the networks that waited for them
# shared one network's turns (eighteenth review)
FOR_MANY: set[int] = set()


class ConnectionLock:
    """The lock of the one connection. An upload's transaction can hold it for many seconds, so the event loop that
    answers the network must never wait for it (offloop.py). ``strict``: in development and in the tests, a use there
    is an error, so that no new route can bring the wait back. In production it is served, and said once in the log.

    Uses that wait for it take turns by the network of their request (SHARE), as matching does (app.Gate), so that
    one network's many uses leave each other network its turns (sixteenth review of 0.7.8). The threads in FOR_MANY
    have every other turn, and the networks the rest. Of one network's, the use of the request that began first comes
    first (BEGAN). Taken in the order they came, uses of requests that began together shared it alike, so all of them
    ended together, and none let another in meanwhile: an honest lookup beside 32 waited 42 seconds (eighteenth
    review). The one that lets it go hands it on, so none can take it again before those that wait. The thread that
    holds it may take it again."""

    def __init__(self) -> None:
        self._mutex = threading.Lock()
        self._holder: int | None = None   # the thread that holds it, and how many times
        self._depth = 0
        self._lines: dict[str, list[tuple[float, int, threading.Event, int]]] = {}   # by network: when its request
        # began, the order it came, and the waiter, a heap
        self._seq = itertools.count()
        self._many: deque[tuple[threading.Event, int]] = deque()   # of the threads in FOR_MANY
        self._many_last = False   # the last that it was handed to was one of those
        self.strict = False
        self._said = False

    def __enter__(self) -> None:
        me = threading.get_ident()
        if NETWORK.get() == me and (self.strict or not self._said):
            if self.strict:
                raise RuntimeError("the database was used on the event loop that answers the network (offloop.py)")
            self._said = True
            logger.warning("the database is used on the event loop that answers the network", stack_info=True)
        if FREE_LOOP.get() == me and (self.strict or not self._said):
            if self.strict:
                raise RuntimeError("a route that takes no turn used the database in the routes' loop (offloop.py)")
            self._said = True
            logger.warning("a route that takes no turn in the routes' loop uses the database there", stack_info=True)
        with self._mutex:
            if self._holder == me:
                self._depth += 1
                return
            if self._holder is None:
                self._holder, self._depth = me, 1
                return
            turn = threading.Event()
            if me in FOR_MANY:
                self._many.append((turn, me))
            else:
                heapq.heappush(self._lines.setdefault(SHARE.get(), []), (BEGAN.get(), next(self._seq), turn, me))
        try:
            turn.wait()
        except BaseException:   # it stops waiting: if it was handed the lock meanwhile, it hands it on
            with self._mutex:
                if self._holder != me:
                    if (turn, me) in self._many:
                        self._many.remove((turn, me))
                    for line in self._lines.values():
                        for waiter in [w for w in line if w[2] is turn]:
                            line.remove(waiter)
                            heapq.heapify(line)
                    self._lines = {k: v for k, v in self._lines.items() if v}
                    raise
            self.__exit__()
            raise

    def __exit__(self, *exc: Any) -> None:
        with self._mutex:
            self._depth -= 1
            if self._depth:
                return
            self._holder = None
            if self._many and (not self._many_last or not self._lines):
                turn, who = self._many.popleft()
                self._many_last = True
            elif self._lines:
                share = next(iter(self._lines))   # the network that waited longest since its last turn
                line = self._lines.pop(share)
                _began, _n, turn, who = heapq.heappop(line)   # its request that began first
                if line:
                    self._lines[share] = line   # its next one comes after one of each other network
                self._many_last = False
            else:
                return
            self._holder, self._depth = who, 1
            turn.set()


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS owners (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  contact TEXT,
  url TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  webhook_url TEXT,
  webhook_format TEXT,
  created BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS keys (
  kid TEXT PRIMARY KEY,
  ptype TEXT NOT NULL,
  pid TEXT NOT NULL,
  jwk TEXT NOT NULL,
  created BIGINT NOT NULL,
  revoked BIGINT
);
CREATE INDEX IF NOT EXISTS keys_pid ON keys (pid);

CREATE TABLE IF NOT EXISTS domains (
  owner_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  challenge TEXT NOT NULL,
  method TEXT,
  verified_at BIGINT,
  created BIGINT NOT NULL,
  PRIMARY KEY (owner_id, domain)
);
CREATE INDEX IF NOT EXISTS domains_domain ON domains (domain);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT,
  contact TEXT,
  trust TEXT NOT NULL DEFAULT 'registered',
  created BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS stamps (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  title TEXT NOT NULL,
  version TEXT,
  kind TEXT,
  description TEXT,
  policy TEXT NOT NULL,
  status TEXT NOT NULL,
  conflict_with TEXT,
  files INTEGER NOT NULL DEFAULT 0,
  bytes BIGINT NOT NULL DEFAULT 0,
  digest TEXT,
  created BIGINT NOT NULL,
  updated BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS stamps_owner ON stamps (owner_id);

CREATE TABLE IF NOT EXISTS files (
  id {AUTOID},
  stamp_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  path TEXT NOT NULL,
  size BIGINT NOT NULL,
  kind TEXT,
  sha256 TEXT NOT NULL,
  chunks_s INTEGER, chunks_k INTEGER,
  strings_s INTEGER, strings_k INTEGER,
  winnow_s INTEGER, winnow_k INTEGER,
  symbols_s INTEGER, symbols_k INTEGER,
  dhash TEXT
);
CREATE INDEX IF NOT EXISTS files_sha ON files (sha256);
CREATE INDEX IF NOT EXISTS files_stamp ON files (stamp_id);

CREATE TABLE IF NOT EXISTS feats (
  layer SMALLINT NOT NULL,
  h BIGINT NOT NULL,
  file_id BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS feats_lh ON feats (layer, h);
CREATE INDEX IF NOT EXISTS feats_file ON feats (file_id);

CREATE TABLE IF NOT EXISTS shipped (
  stamp_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  PRIMARY KEY (stamp_id, sha256)
);

CREATE TABLE IF NOT EXISTS stamp_markers (
  stamp_id TEXT NOT NULL,
  file_id BIGINT NOT NULL
);

-- who ships a file and does not claim it: the table above, once for each owner and file, however many of the owner's
-- stamps list it (0.7.10). An owner is asked about files that others list, and no more than how many they are. The log
-- is public, and gives the second of each registration. So what others are told changes once a week, for all lists
-- together (Store.renew_lists).
-- n: how many of the owner's stamps list the file now. let_go: how many of those claimed it before, and let go of it.
-- shown: whether others are told, which stands as it was when the week began
CREATE TABLE IF NOT EXISTS lists (
  sha256 TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  n INTEGER NOT NULL,
  let_go INTEGER NOT NULL,
  shown INTEGER NOT NULL,
  PRIMARY KEY (sha256, owner_id)
);

-- what an owner signed about files of a stamp that are not theirs after all (0.7.10), by the log entry that holds its
-- digest. The salt opens the list of hashes that it covers, which are those in "shipped" that name this entry
CREATE TABLE IF NOT EXISTS disclaimers (
  stamp_id TEXT NOT NULL,
  seq BIGINT NOT NULL,
  kid TEXT NOT NULL,
  jws TEXT NOT NULL,
  salt TEXT NOT NULL,
  n INTEGER NOT NULL,
  ts BIGINT NOT NULL,
  PRIMARY KEY (stamp_id, seq)
);

-- what an owner took out of a stamp while a case held it, so that the same account does not register it again (0.7.10).
-- held: the operator had suspended the stamp without a case, so no case says when it ends
CREATE TABLE IF NOT EXISTS barred (
  owner_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  stamp_id TEXT NOT NULL,
  held INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (owner_id, sha256, stamp_id)
);

-- the files that an owner claims and others list as not theirs, or the owner in another stamp, by their hashes: when
-- the owner was asked whether each is theirs, or 0 where that comes with the next week (0.7.10). By the hash, since an
-- owner can have the same file in hundreds of stamps, and is asked once
CREATE TABLE IF NOT EXISTS questions (
  owner_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  asked BIGINT NOT NULL,
  PRIMARY KEY (owner_id, sha256)
);

CREATE TABLE IF NOT EXISTS events (
  id {AUTOID},
  ts BIGINT NOT NULL,
  stamp_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  band TEXT NOT NULL,
  score DOUBLE PRECISION,
  principal TEXT NOT NULL,
  ptype TEXT NOT NULL,
  use_ TEXT,
  decision TEXT,
  qd TEXT
);
CREATE INDEX IF NOT EXISTS events_owner_ts ON events (owner_id, ts);
CREATE INDEX IF NOT EXISTS events_stamp_principal ON events (stamp_id, principal, ts);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  ts BIGINT NOT NULL,
  owner_id TEXT NOT NULL,
  stamp_id TEXT,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alerts_owner_ts ON alerts (owner_id, ts);

CREATE TABLE IF NOT EXISTS log (
  seq BIGINT PRIMARY KEY,
  ts BIGINT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  digest TEXT NOT NULL,
  prev TEXT NOT NULL,
  hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recoveries (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  kid TEXT NOT NULL,
  jwk TEXT NOT NULL,
  status TEXT NOT NULL,
  method TEXT,
  note TEXT,
  created BIGINT NOT NULL,
  approved BIGINT,
  effective BIGINT
);

CREATE TABLE IF NOT EXISTS log_salts (
  seq BIGINT PRIMARY KEY,
  salt TEXT NOT NULL,
  public INTEGER NOT NULL DEFAULT 1
);

-- the exact payload behind each stamp entry of the log, so anyone can check it against the logged digest
CREATE TABLE IF NOT EXISTS log_openings (
  seq BIGINT PRIMARY KEY,
  payload TEXT NOT NULL
);

-- what each upload commits to (0.7): the secret seed that makes its leaves' salts, its root, and its files in order
CREATE TABLE IF NOT EXISTS upload_commits (
  seq BIGINT NOT NULL,
  stamp_id TEXT NOT NULL,
  seed TEXT NOT NULL,
  root TEXT NOT NULL,
  parts BIGINT NOT NULL,
  files TEXT NOT NULL,
  PRIMARY KEY (seq, stamp_id)
);

-- first-map evidence (0.7, docs/design/0.7-order-proofs.md): for each map generation's log entry, a document of
-- sealed evidence that only someone holding a file can find and open, and for each upload and generation that
-- got evidence, when, with the hashes it covers (private, so a later upload of the stamp skips them)
CREATE TABLE IF NOT EXISTS first_map_docs (
  map_entry BIGINT PRIMARY KEY,
  doc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS first_maps (
  seq BIGINT NOT NULL,
  stamp_id TEXT NOT NULL,
  map_entry BIGINT NOT NULL,
  made BIGINT NOT NULL,
  hashes TEXT NOT NULL,
  names TEXT NOT NULL,
  PRIMARY KEY (seq, stamp_id, map_entry)
);

-- Bitcoin block headers the registry checked itself, from the block it started at (beacons, 0.7)
CREATE TABLE IF NOT EXISTS btc_headers (
  hash TEXT PRIMARY KEY,
  height BIGINT NOT NULL,
  raw TEXT NOT NULL
);

-- witness cosignatures on checkpoints of the tiled log (c2sp.org/tlog-cosignature), the newest per size
CREATE TABLE IF NOT EXISTS log_cosigs (
  witness TEXT NOT NULL,
  size BIGINT NOT NULL,
  root TEXT NOT NULL,
  ts BIGINT NOT NULL,
  line TEXT NOT NULL,
  PRIMARY KEY (witness, size)
);

CREATE TABLE IF NOT EXISTS revocations (
  jti TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  ts BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS counters (
  day TEXT NOT NULL,
  name TEXT NOT NULL,
  n BIGINT NOT NULL,
  PRIMARY KEY (day, name)
);

CREATE TABLE IF NOT EXISTS recipes (
  digest TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  doc TEXT NOT NULL,
  created BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS stamp_recipes (
  stamp_id TEXT NOT NULL,
  digest TEXT NOT NULL,
  PRIMARY KEY (stamp_id, digest)
);
CREATE TABLE IF NOT EXISTS identities (
  owner_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  subject TEXT NOT NULL,
  name TEXT NOT NULL,
  profile_url TEXT,
  categories TEXT NOT NULL,
  note TEXT,
  verified_at BIGINT NOT NULL,
  PRIMARY KEY (owner_id, provider)
);
CREATE INDEX IF NOT EXISTS identities_subject ON identities (provider, subject);

CREATE TABLE IF NOT EXISTS claims (
  id {AUTOID},
  stamp_id TEXT NOT NULL,
  act TEXT NOT NULL,
  kid TEXT NOT NULL,
  jws TEXT NOT NULL,
  ts BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS claims_stamp ON claims (stamp_id, id);

CREATE TABLE IF NOT EXISTS moves (
  origin_registry TEXT NOT NULL,
  origin_stamp TEXT NOT NULL,
  stamp_id TEXT NOT NULL,
  at BIGINT NOT NULL,
  PRIMARY KEY (origin_registry, origin_stamp)
);

CREATE TABLE IF NOT EXISTS used_statements (
  digest TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  at BIGINT NOT NULL
);

-- Code-signing keys an owner proved to control, by the SHA-256 of the public key (0.7.2). A key that two or
-- more owners proved gives origin to none of them.
CREATE TABLE IF NOT EXISTS codesign_keys (
  owner_id TEXT NOT NULL,
  key TEXT NOT NULL,
  publisher TEXT NOT NULL,
  issuer TEXT,
  proven_at BIGINT NOT NULL,
  PRIMARY KEY (owner_id, key)
);
CREATE INDEX IF NOT EXISTS codesign_keys_key ON codesign_keys (key);

-- A key whose holder the operator decided (0.7.2): no other account can prove it until the holder gives it up.
CREATE TABLE IF NOT EXISTS codesign_pins (
  key TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  at BIGINT NOT NULL
);

-- An arbiter's signed statements about where a stamp's exact files come from (0.7.2).
CREATE TABLE IF NOT EXISTS origin_statements (
  id {AUTOID},
  stamp_id TEXT NOT NULL,
  kid TEXT NOT NULL,
  act TEXT NOT NULL,
  jws TEXT NOT NULL,
  at BIGINT NOT NULL,
  iat BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS origin_statements_stamp ON origin_statements (stamp_id, id);

CREATE TABLE IF NOT EXISTS disputes (
  id TEXT PRIMARY KEY,
  stamp_id TEXT NOT NULL,
  claimant TEXT NOT NULL,
  contact TEXT NOT NULL,
  reason TEXT NOT NULL,
  evidence TEXT,
  status TEXT NOT NULL,
  resolution TEXT,
  created BIGINT NOT NULL,
  resolved BIGINT
);
"""

# Columns added after 0.1. CREATE TABLE IF NOT EXISTS leaves existing tables alone,
# so each new column is added here when it is missing: (table, column, definition).
COLUMNS = [
    ("stamps", "listed", "INTEGER NOT NULL DEFAULT 1"),
    ("stamps", "exclusive", "INTEGER NOT NULL DEFAULT 1"),
    ("owners", "public_contact", "TEXT"),
    ("domains", "registered_at", "BIGINT"),
    ("files", "recipes", "TEXT"),
    ("files", "publisher", "TEXT"),
    ("stamps", "pending_policy", "TEXT"),
    ("owners", "terms", "TEXT"),
    ("owners", "terms_at", "BIGINT"),
    ("disputes", "notice_sent_to", "TEXT"),
    ("alerts", "sent", "BIGINT"),
    ("agents", "rate_limit", "BIGINT"),
    ("disputes", "notice_at", "BIGINT"),
    ("disputes", "respond_by", "BIGINT"),
    ("disputes", "response", "TEXT"),
    ("disputes", "responded_at", "BIGINT"),
    ("stamps", "sent", "TEXT"),
    ("identities", "expires", "BIGINT"),
    ("stamps", "origin", "TEXT"),
    ("disputes", "notice_jws", "TEXT"),
    ("disputes", "decision_jws", "TEXT"),
    ("files", "commit_seq", "BIGINT"),
    ("upload_commits", "entry", "BIGINT"),   # the entry that holds the commitment, public (0.7)
    ("disputes", "appeal", "TEXT"),
    ("disputes", "appeal_jws", "TEXT"),
    ("disputes", "appeal_decision_jws", "TEXT"),
    ("disputes", "appeal_decided", "BIGINT"),
    ("stamps", "status_cause", "TEXT"),
    ("recoveries", "cancelled", "BIGINT"),
    # 1: signed by a key its owner has not proven, so no claim (0.7.2). 2: its owner let go of it (0.7.10)
    ("files", "third_party", "INTEGER"),
    ("files", "origin", "TEXT"),           # the arbiter's statement that confirmed this exact file's origin (0.7.2)
    ("files", "cond_key", "TEXT"),         # a claim that counts only for copies signed with this key (0.7.2)
    ("stamps", "seq", "BIGINT"),           # the log entry that registered the stamp: ties between stamps (0.7.2)
    ("files", "dispute_key", "TEXT"),      # in a client's store from a check map only: the key disputing it (0.7.2)
    ("files", "prose_s", "INTEGER"),       # the prose layer's sampling rate and feature count (0.7.5)
    ("files", "prose_k", "INTEGER"),
    ("first_maps", "packed", "BYTEA"),     # the evidence itself, compressed. Before, the generation's document held it
    ("first_maps", "size", "BIGINT"),      # and the bytes that it takes as it is served (0.7.8)
    ("first_map_docs", "packed", "BYTEA"),   # the same for the bundles of the map that its evidence needs, once each
    ("first_map_docs", "size", "BIGINT"),
    ("first_map_docs", "unproven", "BIGINT"),   # the bytes of those that owners without a verified domain brought
    ("events", "n", "INTEGER"),            # how many checks a row stands for, one when empty, and when the last of them
    ("events", "last", "BIGINT"),          # came (0.7.8, Store.record_events)
    ("agents", "directory", "BIGINT"),     # when a key directory at its address showed that it is its own (0.7.8)
    ("stamps", "shipped", "INTEGER"),      # how many files it lists as shipped and not claimed, in the table shipped
    ("stamps", "report", "TEXT"),          # what the owner's claim says of the report that they answered (0.7.9)
    ("stamps", "disclaimed", "INTEGER"),   # how many of its different files the owner let go of since (0.7.10)
    # the entry of the owner's statement that let go of it, of a file that the stamp claimed before. The stamp's row of
    # the file goes with a purge and says 1 where somebody else signed the file, so this is what keeps it out (0.7.10)
    ("shipped", "disclaimed", "BIGINT"),
    ("upload_commits", "closed", "TEXT"),  # of its files that were let go of: their leaves in its tree, by their places
]

# Indexes made after the columns that they need, of which some came later
INDEXES = [
    "CREATE INDEX IF NOT EXISTS stamps_listed ON stamps (listed, created)",
    "CREATE INDEX IF NOT EXISTS log_subject ON log (subject)",
    "CREATE INDEX IF NOT EXISTS disputes_stamp ON disputes (stamp_id)",
    "CREATE INDEX IF NOT EXISTS upload_commits_stamp ON upload_commits (stamp_id)",
    "CREATE INDEX IF NOT EXISTS first_maps_stamp ON first_maps (stamp_id)",
    "CREATE INDEX IF NOT EXISTS first_maps_entry ON first_maps (map_entry)",
    "CREATE INDEX IF NOT EXISTS files_uncommitted ON files (stamp_id) WHERE commit_seq IS NULL",
    # the signed-only files alone, which few are: who else registered the bytes of a file so (matching.TWINS)
    "CREATE INDEX IF NOT EXISTS files_signed ON files (sha256) WHERE cond_key IS NOT NULL",
    # the lists by their files, some at a time (Store.renew_lists), and the owners who are to be asked (0.7.10)
    "CREATE INDEX IF NOT EXISTS shipped_sha ON shipped (sha256)",
    "CREATE INDEX IF NOT EXISTS questions_wait ON questions (owner_id) WHERE asked = 0",
    # the alerts that wait to be sent, which every sweep asks for
    "CREATE INDEX IF NOT EXISTS alerts_unsent ON alerts (owner_id, ts) WHERE sent IS NULL",
]
SCHEMA_NAMES = re.compile(r"CREATE (?:TABLE|(?:UNIQUE )?INDEX) IF NOT EXISTS (\w+)")
MIGRATE_TRIES = 5

# What to do once, when a column is first added: (table, column) -> statement.
# A file registered before 0.7.2 keeps its claim, signed or not: its owner's word can make agents ask, never refuse,
# and it still holds its place. Origin is worked out at each check from the key on the checked file, so once its
# owner proves the key, a signed copy shows origin with nothing registered again.
ON_ADD = {
    # a stamp's first upload is its registration: the entry its first commitment names. Stamps from before 0.6.4
    # have none: 0, so that a later upload does not stand in for it, and they break ties by their id as before
    ("stamps", "seq"): "UPDATE stamps SET seq = COALESCE((SELECT MIN(u.seq) FROM upload_commits u WHERE "
                       "u.stamp_id = stamps.id), 0)",
}

AUTOID = {
    "sqlite": "INTEGER PRIMARY KEY AUTOINCREMENT",
    "postgres": "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
}


class _Int8s(bytes):
    """A list of whole numbers as one bigint[], in the binary form that Postgres takes."""


def _packed(values: Any) -> _Int8s:
    """An int64 array as an _Int8s: one dimension of these many elements, each with its length and its value. psycopg
    took 1 to 3 microseconds to write each number of a list, half the time of a read (0.7.8)."""
    body = np.empty(len(values), dtype=[("length", ">i4"), ("value", ">i8")])
    body["length"], body["value"] = 8, values
    return _Int8s(struct.pack(">5i", 1, 0, 20, len(values), 1) + body.tobytes())   # 20: the type number of bigint


@lru_cache(maxsize=1)
def _packed_dumper() -> Any:
    """What tells psycopg to send an _Int8s as it is."""
    from psycopg import pq  # type: ignore
    from psycopg.adapt import Dumper  # type: ignore

    class PackedDumper(Dumper):
        format = pq.Format.BINARY
        oid = 1016   # the type number of bigint[]

        def dump(self, obj: Any) -> Any:
            return obj

    return PackedDumper


@dataclass(frozen=True)
class Lookup:
    """A way to find whole numbers by a value: the ``number`` of each row of ``table`` whose ``value`` is asked for and
    that meets ``where``. For example, the files that hold each of a list of features (Database.found)."""
    table: str
    number: str
    value: str
    where: str


class Resting(Exception):
    """The database may not be woken now. The wake budget (wake.py) rests until ``until``."""

    def __init__(self, until: float):
        super().__init__(f"resting until {until:.0f}")
        self.until = until


class Database:
    def __init__(self, url: str):
        self.url = url
        self.lock = ConnectionLock()
        self.conn: Any   # a psycopg or a sqlite3 connection, by the dialect
        if url.startswith(("postgres://", "postgresql://")):
            self.dialect = "postgres"
            self._connect()
        else:
            path = url[len("sqlite:///"):] if url.startswith("sqlite:///") else url
            if path != ":memory:":
                Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            self.dialect = "sqlite"
            self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=OFF")
        self._in_tx = 0
        self._committed: list[Callable[[], None]] = []   # told once the transaction they wrote in commits
        self._last_used = time.monotonic()
        # The wake budget (wake.py) sets these for a database that sleeps when idle, as Postgres on Neon does.
        self.on_use = None   # called with False as each use starts and True as it ends, to count its awake time
        self.may_use = None  # asked before each use: None to go ahead, or when it may be used again (Resting)
        self.migrate()

    # ------------------------------------------------------------ connection health (Postgres)
    # Hosted Postgres (Neon, Supabase, ...) pauses idle databases and closes their
    # connections, and any failed statement leaves a Postgres connection unusable
    # until rollback. The registry keeps one connection, so it checks it before use
    # and reconnects instead of failing every later request.
    IDLE_PROBE_SECONDS = 30.0

    def _connect(self) -> None:
        import psycopg  # type: ignore
        from psycopg.rows import dict_row  # type: ignore

        # Autocommit: a read or a single write outside a transaction is one round trip, not three (BEGIN, the
        # statement, COMMIT). A hosted database is far away, about 57 ms each way from the first registry's host.
        # A transaction says BEGIN itself (0.7).
        self.conn = psycopg.connect(self.url, autocommit=True, row_factory=dict_row, connect_timeout=20,
                                    keepalives=1, keepalives_idle=30, keepalives_interval=10, keepalives_count=3)
        self.conn.adapters.register_dumper(_Int8s, _packed_dumper())

    def _reconnect(self) -> None:
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass
        self._connect()

    def _ensure_connection(self) -> None:
        """Called with the lock held, outside any transaction, before each use."""
        if self.may_use is not None:
            until = self.may_use()
            if until is not None:
                raise Resting(until)
        if self.dialect == "postgres":
            self._probe()
        if self.on_use is not None:
            self.on_use(False)

    def _probe(self) -> None:
        import psycopg  # type: ignore

        if self.conn.closed or getattr(self.conn, "broken", False):
            self._reconnect()
        elif self.conn.info.transaction_status in (psycopg.pq.TransactionStatus.INERROR,
                                                   psycopg.pq.TransactionStatus.INTRANS):
            self.conn.rollback()   # a transaction left open: with autocommit, nothing else would end it
        elif time.monotonic() - self._last_used > self.IDLE_PROBE_SECONDS:
            try:
                self.conn.execute("SELECT 1")
                self.conn.commit()
            except psycopg.Error:
                self._reconnect()
        self._last_used = time.monotonic()

    @staticmethod
    def _is_connection_error(exc: BaseException) -> bool:
        import psycopg  # type: ignore

        # OperationalError covers closed sockets and server shutdowns (incl. AdminShutdown).
        return isinstance(exc, (psycopg.OperationalError, psycopg.InterfaceError))

    def _recover(self) -> None:
        """After a failed statement outside a transaction: leave the connection usable."""
        if self.dialect != "postgres":
            return
        try:
            if self.conn.closed or getattr(self.conn, "broken", False):
                self._reconnect()
            else:
                self.conn.rollback()
        except Exception:  # noqa: BLE001
            self._reconnect()

    # ------------------------------------------------------------ helpers
    def _sql(self, sql: str) -> str:
        """Placeholders are "?" in both dialects. psycopg reads "%" as the start of one, so a "%" written into the
        SQL itself, as in a LIKE pattern, is doubled for Postgres (0.7: one was, and only Postgres refused it)."""
        return sql.replace("%", "%%").replace("?", "%s") if self.dialect == "postgres" else sql

    def migrate(self) -> None:
        """Make what the schema lacks. A statement that creates a table or an index takes a lock on its table, even
        when it is there already, and a request of 0.7.8 writes several tables in one transaction. The two could wait
        for each other, and Postgres then ends one of them. So the schema is looked at first, which takes no lock, and
        nothing runs where nothing lacks: at every start of the server, and of each `grantstamp admin` command. A
        migration that meets a lock tries again (thirteenth review of 0.7.8)."""
        for attempt in range(MIGRATE_TRIES):
            if not self._lacks():
                return
            try:
                self._make()
                return
            except Exception as exc:
                if attempt == MIGRATE_TRIES - 1 or getattr(exc, "sqlstate", None) not in ("40P01", "55P03"):
                    raise
                time.sleep(1 + attempt)

    def _lacks(self) -> bool:
        """Whether a table, a column or an index of the schema is missing."""
        names = set(SCHEMA_NAMES.findall(SCHEMA + ";".join(INDEXES)))
        if self.dialect == "postgres":
            have = {r["n"] for r in self.query(
                "SELECT table_name AS n FROM information_schema.tables WHERE table_schema = current_schema() UNION "
                "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()")}
            columns = {(r["t"], r["c"]) for r in self.query(
                "SELECT table_name AS t, column_name AS c FROM information_schema.columns "
                "WHERE table_schema = current_schema()")}
        else:
            have = {r["n"] for r in self.query("SELECT name AS n FROM sqlite_master WHERE type IN ('table', 'index')")}
            columns = {(r["t"], r["c"]) for r in self.query(
                "SELECT m.name AS t, p.name AS c FROM sqlite_master m JOIN pragma_table_info(m.name) p "
                "WHERE m.type = 'table'")}
        return bool(names - have) or any((table, column) not in columns for table, column, _d in COLUMNS)

    def _make(self) -> None:
        ddl = SCHEMA.replace("{AUTOID}", AUTOID[self.dialect])
        with self.transaction():
            if self.dialect == "postgres":   # rather than wait behind a long request
                self._raw_execute("SET LOCAL lock_timeout = '10s'", ())
            for stmt in [s.strip() for s in ddl.split(";") if s.strip()]:
                self._raw_execute(stmt, ())
            for table, column, definition in COLUMNS:
                if column not in self._columns(table):
                    self._raw_execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}", ())
                    if (table, column) in ON_ADD:
                        self._raw_execute(ON_ADD[(table, column)], ())
            for stmt in INDEXES:
                self._raw_execute(stmt, ())

    def _columns(self, table: str) -> set[str]:
        if self.dialect == "postgres":
            cur = self._raw_execute(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = ?", (table,))
        else:
            cur = self._raw_execute(f"PRAGMA table_info({table})", ())
        return {dict(r)["name"] for r in cur.fetchall()}

    def _raw_execute(self, sql: str, params: Sequence[Any]):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), tuple(params))
        return cur

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self.lock:
            outer = self._in_tx == 0
            if outer:
                self._ensure_connection()
            try:
                if outer and self.dialect == "sqlite":
                    self.conn.execute("BEGIN IMMEDIATE")
                elif outer:
                    self.conn.execute("BEGIN")   # the connection autocommits, so a transaction begins itself
            except BaseException:
                if outer:
                    self._recover()
                    self._ended()   # a use that failed at its start still began
                raise
            self._in_tx += 1
            try:
                yield
            except BaseException:
                self._in_tx -= 1
                if outer:
                    self._committed.clear()   # what they would be told of is gone
                    try:
                        self.conn.rollback()
                    except Exception:  # noqa: BLE001  (connection lost mid-transaction)
                        self._recover()
                    self._ended()
                raise
            else:
                self._in_tx -= 1
                if outer:
                    told, self._committed = self._committed, []
                    try:
                        self.conn.commit()
                    finally:
                        self._ended()   # a commit that fails still kept the database awake
                    for tell in told:
                        try:
                            tell()
                        except Exception:  # noqa: BLE001  (what is committed stays committed)
                            logger.exception("a call after a commit failed")

    def after_commit(self, tell: Callable[[], None]) -> None:
        """Call ``tell`` once what this transaction wrote is committed. Outside a transaction, at once. If the whole
        transaction rolls back, never. Work that a savepoint undid still tells, which costs only a needless read."""
        with self.lock:
            if self._in_tx == 0:
                tell()
            else:
                self._committed.append(tell)

    @contextmanager
    def savepoint(self) -> Iterator[None]:
        """Work that may fail without failing the transaction around it. On Postgres an error aborts the whole
        transaction, so inside one this work runs under a savepoint, and a failure rolls back only this work.
        Outside a transaction it is a transaction of its own."""
        with self.lock:
            if self._in_tx == 0:
                with self.transaction():
                    yield
                return
            name = f"sp{self._in_tx}"
            self._raw_execute(f"SAVEPOINT {name}", ())
            try:
                yield
            except BaseException:
                try:
                    self._raw_execute(f"ROLLBACK TO SAVEPOINT {name}", ())
                    self._raw_execute(f"RELEASE SAVEPOINT {name}", ())
                except Exception:  # noqa: BLE001  (the connection is gone: the transaction around fails by itself)
                    pass
                raise
            else:
                self._raw_execute(f"RELEASE SAVEPOINT {name}", ())

    def _ended(self) -> None:
        """A use of the database ended: a long one keeps it awake longer than its start says."""
        if self.on_use is not None:
            self.on_use(True)

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        if self.dialect == "postgres":
            with self.lock:
                if not self._in_tx:   # one statement, committed as it runs: one round trip
                    self._ensure_connection()
                    try:
                        self._raw_execute(sql, params)
                    except BaseException:
                        self._recover()
                        raise
                    finally:
                        self._ended()
                    return
        with self.transaction():
            self._raw_execute(sql, params)

    def compact(self, tables: Sequence[str]) -> None:
        """Rewrite these tables, so that values replaced in them leave no copy in the database's free space. SQLite
        rewrites the whole file. Postgres rewrites each table (VACUUM FULL), which locks it while it runs. A hosted
        Postgres may still keep older pages in its own history, for its restore window."""
        with self.lock:
            if self._in_tx:
                raise RuntimeError("compact runs outside a transaction")
            self._ensure_connection()
            try:
                if self.dialect == "sqlite":
                    self.conn.execute("VACUUM")
                    self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                else:   # outside any transaction, as VACUUM must be: the connection autocommits
                    for t in tables:
                        if not t.isidentifier():
                            raise ValueError("a table name")
                        self.conn.execute(f"VACUUM FULL {t}")
            finally:
                self._ended()

    def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> None:
        rows = [tuple(r) for r in rows]
        if not rows:
            return
        with self.transaction():
            cur = self.conn.cursor()
            cur.executemany(self._sql(sql), rows)

    # executemany() sends each row by itself, and a hosted database is a round trip away for each batch of them. An
    # upload of 5,000 files took over 15,000 statements so. The three below take a few for any number of rows (0.7.8).

    def insert(self, table: str, columns: Sequence[str], rows: Iterable[Sequence[Any]], then: str = "") -> None:
        """Rows of a table, some thousands of values in one statement. ``then``: what follows the values, such as
        ON CONFLICT."""
        rows = [tuple(r) for r in rows]
        if not rows:
            return
        each = max(1, (30_000 if self.dialect == "postgres" else 900) // len(columns))
        one = f"({', '.join('?' * len(columns))})"
        with self.transaction() if len(rows) > each else self.lock:
            for i in range(0, len(rows), each):
                part = rows[i:i + each]
                self.execute(f"INSERT INTO {table} ({', '.join(columns)}) VALUES {', '.join([one] * len(part))} {then}",
                             [x for r in part for x in r])

    def insert_numbers(self, table: str, columns: Sequence[str], arrays: Sequence[Any]) -> None:
        """Rows of whole numbers, given as an int64 array for each column: 100,000 rows in one statement on Postgres."""
        n = len(arrays[0])
        names = ", ".join(columns)
        if self.dialect != "postgres":
            marks = ", ".join("?" * len(columns))
            for i in range(0, n, 100_000):
                self.executemany(f"INSERT INTO {table} ({names}) VALUES ({marks})",
                                 zip(*(a[i:i + 100_000].tolist() for a in arrays)))
            return
        with self.transaction() if n > 100_000 else self.lock:
            for i in range(0, n, 100_000):
                self.execute(f"INSERT INTO {table} ({names}) SELECT * FROM unnest({', '.join('?' * len(columns))})",
                             [_packed(a[i:i + 100_000]) for a in arrays])

    def new_ids(self, table: str, n: int) -> list[int]:
        """The ids that the next n rows of a table take, in their order, for a caller that inserts the rows itself in
        the same transaction."""
        if not self._in_tx:
            raise RuntimeError("new_ids() belongs in the transaction that inserts the rows")
        if self.dialect == "postgres":
            return sorted(int(r["id"]) for r in self.query(
                "SELECT nextval(pg_get_serial_sequence(?, 'id')) AS id FROM generate_series(1, ?)", (table, n)))
        last = self.one("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,))   # and inserting them moves it on
        first = int(last["seq"]) + 1 if last else 1
        return list(range(first, first + n))

    def execute_in(self, sql: str, values: Any, prefix: Sequence[Any] = ()) -> None:
        """A statement with an IN ({IN}), over ``values`` in batches."""
        with self.transaction() if len(values) > self.wide else self.lock:
            for ask, params in self._batches(sql, values, prefix, self.wide):
                self.execute(ask, params)

    def query(self, sql: str, params: Sequence[Any] = (), *, raw: bool = False) -> list[Any]:
        """Rows as dicts. raw: rows as the driver gives them, which can be read by column name on both drivers,
        for a caller that reads many rows and keeps none (0.7.7)."""
        def read() -> list[Any]:
            rows = self._raw_execute(sql, params).fetchall()   # on Postgres, autocommitted
            return list(rows) if raw else [dict(r) for r in rows]
        return self._reading(read)

    def binary(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """query(), for rows that hold blobs: Postgres sends them as they are, where in a text each byte takes two
        (0.7.8)."""
        if self.dialect != "postgres":
            return self.query(sql, params)
        return self._reading(lambda: self.conn.cursor(binary=True).execute(self._sql(sql), tuple(params)).fetchall())

    def _reading(self, read: Callable[[], Any]) -> Any:
        """Run a read with the connection held. Outside a transaction, one that finds the connection lost runs again on
        a new one."""
        with self.lock:
            if self._in_tx:
                return read()
            self._ensure_connection()
            try:
                for attempt in (1, 2):
                    try:
                        return read()
                    except Exception as exc:  # noqa: BLE001
                        self._recover()
                        lost = self.dialect == "postgres" and self._is_connection_error(exc)
                        if attempt == 2 or not lost:
                            raise
                raise AssertionError("unreachable")
            finally:
                self._ended()

    def found(self, what: Lookup, values: Any, params: Sequence[Any] = (), most: int | None = None) -> Any:
        """The numbers of the rows that have each of these values: (place of the value in values, number), as two int64
        arrays, for a caller that reads many rows. None when there are more than ``most``. ``values``: an int64
        array or a list of texts, each value once. ``params``: those of what.where.

        They never become Python rows. Postgres sends them packed, 12 bytes a row where a row of a plain query took some
        40, and SQLite gives them as one text (0.7.8). On Postgres each value's rows are found by themselves, through
        the index. For a long list the planner would otherwise read the whole table."""
        return self._reading(lambda: self._found(what, what.number, "", values, params, most))

    def counts(self, what: Lookup, values: Any, params: Sequence[Any] = ()) -> Any:
        """How many rows have each of these values, as an int64 array in the order of values."""
        out = np.zeros(len(values), dtype=np.int64)
        at, n = self._reading(lambda: self._found(what, "COUNT(*)", "", values, params, None))
        out[at] = n
        return out

    def page(self, what: Lookup, value: Any, params: Sequence[Any], after: int, most: int) -> Any:
        """Of the rows that have this value, the first ``most`` numbers larger than ``after``, in their order."""
        values = [value] if isinstance(value, str) else np.array([value], dtype=np.int64)
        return self._reading(lambda: self._found(what, what.number, f" AND {what.number} > ? ORDER BY {what.number} "
                                                 "LIMIT ?", values, [*params, after, most], None))[1]

    def _found(self, what: Lookup, number: str, then: str, values: Any, params: Sequence[Any],
               most: int | None) -> Any:
        limit = "" if most is None else f" LIMIT {most + 1}"   # one row more than asked for shows that there are more
        if self.dialect == "postgres":
            from psycopg.rows import tuple_row  # type: ignore

            text = isinstance(values, list)
            each = (f"SELECT q.n - 1, t.x FROM unnest(?::{'text' if text else 'bigint'}[]) WITH ORDINALITY AS q(v, n) "
                    f"CROSS JOIN LATERAL (SELECT {number} FROM {what.table} WHERE {what.value} = q.v AND {what.where}"
                    f"{then} OFFSET 0) AS t(x){limit}")
            fits = "TRUE" if most is None else f"COUNT(*) <= {most}"
            n, rows = self.conn.cursor(binary=True, row_factory=tuple_row).execute(self._sql(
                f"SELECT COUNT(*), CASE WHEN {fits} THEN string_agg(int4send(a::int4) || int8send(b), ''::bytea) END "
                f"FROM ({each}) AS p(a, b)"), (values if text else _packed(values), *params)).fetchone()
            if most is not None and n > most:
                return None
            got = np.frombuffer(rows or b"", dtype=[("place", ">i4"), ("number", ">i8")])
            return got["place"].astype(np.int64), got["number"].astype(np.int64)
        asked = values if isinstance(values, list) else values.tolist()
        group = f" GROUP BY {what.value}" if number != what.number else ""
        rows = (f"SELECT {what.value} AS v, {number} AS x FROM {what.table} WHERE {what.value} IN "
                f"({','.join('?' * len(asked))}) AND {what.where}{group}{then}")
        params = (*asked, *params)
        none = np.zeros(0, dtype=np.int64)
        if not isinstance(values, list):
            # All rows as one text. Python's driver gives the interpreter up at every row, and beside a busy thread a
            # read of 1,463 rows took 8 seconds so, and 31 ms as one text (0.7.8, app.SWITCH_SECONDS).
            cap = 5_000_000 if most is None else most   # a text of SQLite's holds a billion characters
            n, text = self.conn.execute(f"SELECT COUNT(*), group_concat(v || ',' || x) FROM "
                                        f"(SELECT * FROM ({rows}) LIMIT {cap + 1})", params).fetchone()
            if n <= cap:
                got = np.fromstring(text, dtype=np.int64, sep=",").reshape(-1, 2) if n else none.reshape(-1, 2)
                o = np.argsort(values, kind="stable")
                return o[np.searchsorted(values, got[:, 0], sorter=o)], got[:, 1]
            if most is not None:
                return None
        place = {v: i for i, v in enumerate(asked)}
        lite = self.conn.cursor()
        lite.row_factory = None   # tuples, not rows by column name
        lite.execute(rows + limit, params)
        n, first, second = 0, [none], [none]
        while some := lite.fetchmany(20_000):
            n += len(some)
            first.append(np.array([place[r[0]] for r in some], dtype=np.int64))
            second.append(np.array([r[1] for r in some], dtype=np.int64))
        return None if most is not None and n > most else (np.concatenate(first), np.concatenate(second))

    def grouped(self, sql: str, column: str, ids: Any, once: bool = False) -> Iterator[tuple[dict[str, Any], Any]]:
        """The rows of a statement that groups the rows of these ids, each with the ids of its group as an int64 array.
        In ``sql``, {IDS} stands for those of ``column`` in a group, and IN ({IN}) for the ones asked for. ``once``:
        each id once in a group, however many of its rows have it. Many rows that say the same come as one, with 8
        bytes for each id on Postgres (0.7.8)."""
        pg, distinct = self.dialect == "postgres", "DISTINCT " if once else ""
        sql = sql.replace("{IDS}", f"string_agg({distinct}int8send({column}), ''::bytea) AS ids" if pg
                          else f"group_concat({distinct}{column}) AS ids")
        for i in range(0, len(ids), self.many):
            part = ids[i:i + self.many]
            if pg:
                ask = self._sql(sql.replace("IN ({IN})", "= ANY(?)"))
                for r in self._reading(lambda: self.conn.cursor(binary=True).execute(ask, (_packed(part),)).fetchall()):
                    yield r, np.frombuffer(r["ids"], dtype=">i8").astype(np.int64)
            else:
                for r in self.query(sql.replace("{IN}", ",".join("?" * len(part))), part.tolist()):
                    yield r, np.array([int(x) for x in str(r["ids"]).split(",")], dtype=np.int64)

    def one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def insert_returning_id(self, sql: str, params: Sequence[Any]) -> int:
        with self.transaction():
            cur = self._raw_execute(sql + " RETURNING id", params)
            row = cur.fetchone()
            return int(row["id"] if isinstance(row, dict) else row[0])

    @property
    def many(self) -> int:
        """How many values one statement asks for whose answer is packed (found, grouped). A hosted Postgres is a round
        trip away from the registry, about 57 ms from the first one's host, and finds 32,768 features in 40 to 80 ms.
        Older SQLite takes 999 parameters (0.7.8)."""
        return 32_768 if self.dialect == "postgres" else 900

    @property
    def wide(self) -> int:
        """How many values one statement of a request asks for whose answer is rows: fewer, since each becomes a
        Python object (0.7.8)."""
        return 8192 if self.dialect == "postgres" else 900

    def in_batches(self, sql_template: str, values: Any, prefix: Sequence[Any] = (), size: int = 900, *,
                   raw: bool = False) -> list[Any]:
        """Run ``sql_template`` (with an ``IN ({IN})``) over ``values`` in batches."""
        return [r for rows in self.in_batches_iter(sql_template, values, prefix, size, raw=raw) for r in rows]

    def in_batches_iter(self, sql_template: str, values: Any, prefix: Sequence[Any] = (), size: int = 900, *,
                        raw: bool = False) -> Iterator[list[Any]]:
        """in_batches(), a batch of rows at a time, so that a caller that reads many rows keeps only a smaller form of
        each batch (0.7.8). ``values`` is a list or a NumPy array: each batch goes as Python values."""
        for ask, params in self._batches(sql_template, values, prefix, size):
            yield self.query(ask, params, raw=raw)

    def _batches(self, sql: str, values: Any, prefix: Sequence[Any], size: int) -> Iterator[tuple[str, list[Any]]]:
        """The statement for each batch of values, and its parameters. On Postgres a batch is one array, whatever its
        length."""
        for i in range(0, len(values), size):
            batch = values[i:i + size]
            batch = batch.tolist() if hasattr(batch, "tolist") else list(batch)
            if self.dialect == "postgres":
                kind = "bigint" if isinstance(batch[0], Integral) else "text"
                yield sql.replace("IN ({IN})", f"= ANY(?::{kind}[])"), [*prefix, batch]
            else:
                yield sql.replace("{IN}", ",".join("?" * len(batch))), [*prefix, *batch]

    def close(self) -> None:
        with self.lock:
            self.conn.close()
