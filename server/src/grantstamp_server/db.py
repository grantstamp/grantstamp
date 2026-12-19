# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Tiny database layer that runs the same SQL on SQLite (default) and Postgres.

SQL is written with ``?`` placeholders and translated for psycopg. One
connection guarded by a lock is plenty for a single-instance prototype; move to
a pool (and Postgres) when traffic grows.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

logger = logging.getLogger("grantstamp")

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
CREATE INDEX IF NOT EXISTS feats_file ON feats (file_id);

CREATE TABLE IF NOT EXISTS stamp_markers (
  stamp_id TEXT NOT NULL,
  file_id BIGINT NOT NULL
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
    ("files", "third_party", "INTEGER"),   # 1: signed by a key its owner has not proven, so no claim (0.7.2)
    ("files", "origin", "TEXT"),           # the arbiter's statement that confirmed this exact file's origin (0.7.2)
    ("files", "cond_key", "TEXT"),         # a claim that counts only for copies signed with this key (0.7.2)
    ("stamps", "seq", "BIGINT"),           # the log entry that registered the stamp: ties between stamps (0.7.2)
    ("files", "dispute_key", "TEXT"),      # in a client's store from a check map only: the key disputing it (0.7.2)
    ("files", "prose_s", "INTEGER"),       # the prose layer's sampling rate and feature count (0.7.5)
    ("files", "prose_k", "INTEGER"),
    ("feats", "counted", "SMALLINT NOT NULL DEFAULT 1"),   # the row may count for someone (holders.py, 0.7.7)
    ("files", "counted", "SMALLINT NOT NULL DEFAULT 1"),   # the file may count for its exact hash (0.7.7)
    ("stamps", "marks_status", "TEXT"),   # the status the marks of its files were kept for (holders.py, 0.7.7)
]

# What to do once, when a column is first added: (table, column) -> statement.
# A file registered before 0.7.2 keeps its claim, signed or not: its owner's word can make agents ask, never refuse,
# and it still holds its place. Origin is worked out at each check from the key on the checked file, so once its
# owner proves the key, a signed copy shows origin with nothing registered again.
ON_ADD = {
    # a stamp's first upload is its registration: the entry its first commitment names. Stamps from before 0.6.4
    # have none: 0, so that a later upload does not stand in for it, and they break ties by their id as before
    ("stamps", "seq"): "UPDATE stamps SET seq = COALESCE((SELECT MIN(u.seq) FROM upload_commits u WHERE "
                       "u.stamp_id = stamps.id), 0)",
    # every row is marked when the marks are added, which is right for any status
    ("stamps", "marks_status"): "UPDATE stamps SET marks_status = status",
}

AUTOID = {
    "sqlite": "INTEGER PRIMARY KEY AUTOINCREMENT",
    "postgres": "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
}


class Resting(Exception):
    """The database may not be woken now. The wake budget (wake.py) rests until ``until``."""

    def __init__(self, until: float):
        super().__init__(f"resting until {until:.0f}")
        self.until = until


class Database:
    def __init__(self, url: str):
        self.url = url
        self.lock = threading.RLock()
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
        ddl = SCHEMA.replace("{AUTOID}", AUTOID[self.dialect])
        with self.transaction():
            for stmt in [s.strip() for s in ddl.split(";") if s.strip()]:
                self._raw_execute(stmt, ())
            for table, column, definition in COLUMNS:
                if column not in self._columns(table):
                    self._raw_execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}", ())
                    if (table, column) in ON_ADD:
                        self._raw_execute(ON_ADD[(table, column)], ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS stamps_listed ON stamps (listed, created)", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS log_subject ON log (subject)", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS upload_commits_stamp ON upload_commits (stamp_id)", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS first_maps_stamp ON first_maps (stamp_id)", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS files_uncommitted ON files (stamp_id) WHERE commit_seq IS NULL", ())
            # a search reads only the rows that may count (holders.py, 0.7.7), and counting again reads the rest. The
            # two indexes hold what the one on (layer, h) held, so the indexes of feats grow by nothing
            self._raw_execute("CREATE INDEX IF NOT EXISTS feats_counted ON feats (layer, h) WHERE counted = 1", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS feats_uncounted ON feats (layer, h) WHERE counted = 0", ())
            self._raw_execute("DROP INDEX IF EXISTS feats_lh", ())
            self._raw_execute("CREATE INDEX IF NOT EXISTS files_sha_counted ON files (sha256) WHERE counted = 1", ())
            # stamps whose status changed without their marks, as a release before 0.7.7 changes it (holders.heal)
            stale = "status IS NOT marks_status" if self.dialect == "sqlite" else "status IS DISTINCT FROM marks_status"
            self._raw_execute(f"CREATE INDEX IF NOT EXISTS stamps_marks_stale ON stamps (id) WHERE {stale}", ())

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

    def query(self, sql: str, params: Sequence[Any] = (), *, raw: bool = False) -> list[Any]:
        """Rows as dicts. raw: rows as the driver gives them, which can be read by column name on both drivers,
        for a caller that reads many rows and keeps none (0.7.7)."""
        with self.lock:
            if self._in_tx:
                rows = self._raw_execute(sql, params).fetchall()
                return list(rows) if raw else [dict(r) for r in rows]
            self._ensure_connection()
            try:
                for attempt in (1, 2):
                    try:
                        rows = self._raw_execute(sql, params).fetchall()   # on Postgres, autocommitted
                        return list(rows) if raw else [dict(r) for r in rows]
                    except Exception as exc:  # noqa: BLE001
                        self._recover()
                        lost = self.dialect == "postgres" and self._is_connection_error(exc)
                        if attempt == 2 or not lost:
                            raise
                raise AssertionError("unreachable")
            finally:
                self._ended()

    def one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def insert_returning_id(self, sql: str, params: Sequence[Any]) -> int:
        with self.transaction():
            cur = self._raw_execute(sql + " RETURNING id", params)
            row = cur.fetchone()
            return int(row["id"] if isinstance(row, dict) else row[0])

    def in_batches(self, sql_template: str, values: list[Any], prefix: Sequence[Any] = (), size: int = 900, *,
                   raw: bool = False):
        """Run ``sql_template`` (with ``{IN}`` placeholder) over ``values`` in batches."""
        out: list[Any] = []
        for i in range(0, len(values), size):
            batch = values[i:i + size]
            marks = ",".join("?" for _ in batch)
            out.extend(self.query(sql_template.replace("{IN}", marks), list(prefix) + list(batch), raw=raw))
        return out

    def close(self) -> None:
        with self.lock:
            self.conn.close()
