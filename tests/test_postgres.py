"""Run the core registry flow against Postgres when GRANTSTAMP_TEST_PG is set,
e.g. GRANTSTAMP_TEST_PG=postgresql://dm@127.0.0.1:54329/grantstamp"""

import calendar
import os
import time
import uuid

import pytest

PG = os.environ.get("GRANTSTAMP_TEST_PG")
pytestmark = pytest.mark.skipif(not PG, reason="set GRANTSTAMP_TEST_PG to a Postgres URL to run")



def midday():
    """A clock at noon UTC today, running on from there. Late in a UTC day, a registry that starts with nothing
    saved assumes most of the day's share is spent, and rests until the next tick. With this clock the wake budget
    acts as in the middle of a day, whenever the tests run."""
    g, start = time.gmtime(), time.time()
    noon = calendar.timegm((g.tm_year, g.tm_mon, g.tm_mday, 12, 0, 0))
    return lambda: noon + (time.time() - start)

def test_postgres_flow(builds):
    import psycopg
    from fastapi.testclient import TestClient

    from grantstamp.client import Client
    from grantstamp.crypto import generate_key
    from grantstamp.fingerprint import REF_CAP, Options, fingerprint
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"
    try:
        app = create_app(Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False),
                         clock=midday())
        http = TestClient(app)
        owner = Client("http://testserver", generate_key(), http=http)
        owner.create_owner("PG Studio")
        res = owner.register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="Starfall Courier",
                             policy={"preset": "standard"})
        assert res["stored"]["features"] > 0
        anon = Client("http://testserver", None, http=http)
        assert anon.check(fingerprint(builds["release"]), use="port")["verdict"]["band"] == "exact"
        assert anon.check(fingerprint(builds["stripped"]), use="port")["verdict"]["band"] in ("high", "exact")
        assert anon.verify_log()["ok"]
        assert owner.alerts()["alerts"]

        # 0.2: claims, audit, search, listing, status and withdrawal on Postgres
        sid = res["stamp"]["id"]
        assert res["stamp"]["owner_signed"] and res["receipt"]
        rep = anon.audit([sid], check_dns=False)
        assert rep["ok"] and rep["stamps"][0]["owner_signed"], rep
        assert [r["id"] for r in anon.search("starfall 100%_")["results"]] == []
        assert [r["id"] for r in anon.search("STARFALL pg")["results"]] == [sid]
        owner.set_listed(sid, False)
        assert anon.search("starfall")["results"] == [] and anon.search(sid)["results"][0]["id"] == sid
        app.state.cache.pop("status", None)     # it may be 10 seconds old, and a client asks before it registers
        st = anon.status()
        assert st["database"]["engine"] == "postgres" and st["database"]["bytes"] > 0 and st["log"]["seq"] >= 2
        store = app.state.store
        assert store.owner_usage(res["stamp"]["owner"]["id"])["features"] > 0
        owner.withdraw(sid)
        assert store.owner_usage(res["stamp"]["owner"]["id"]) == {"stamps": 0, "files": 0, "features": 0}
        assert anon.check(fingerprint(builds["release"]), use="port")["verdict"]["band"] == "none"
        assert anon.audit([sid], check_dns=False)["ok"]
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_survives_dropped_connection(builds):
    """Hosted Postgres (e.g. Neon) pauses idle databases and closes connections;
    a failed statement must not poison later requests either."""
    import psycopg
    from fastapi.testclient import TestClient

    from grantstamp.client import Client
    from grantstamp.crypto import generate_key
    from grantstamp.fingerprint import fingerprint
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"

    def kill_registry_connections():
        with psycopg.connect(PG, autocommit=True) as admin:
            admin.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                          "WHERE datname = current_database() AND pid <> pg_backend_pid()")

    try:
        app = create_app(Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False),
                         clock=midday())
        http = TestClient(app)
        assert http.get("/v1/stats").status_code == 200
        db = app.state.store.db if hasattr(app.state, "store") else None

        # 1. Connection closed by the server between requests: reads recover by retrying.
        kill_registry_connections()
        assert http.get("/v1/stats").status_code == 200

        # 2. Same, followed by a write: the idle probe reconnects before the transaction.
        kill_registry_connections()
        if db is not None:
            db.IDLE_PROBE_SECONDS = 0
        owner = Client("http://testserver", generate_key(), http=http)
        owner.create_owner("PG Studio")
        anon = Client("http://testserver", None, http=http)
        assert anon.check(fingerprint(builds["release"]), use="port")["verdict"]["band"] == "none"

        # 3. A failed statement leaves the connection usable.
        if db is not None:
            with pytest.raises(Exception):
                db.query("SELECT * FROM no_such_table")
            assert db.one("SELECT 1 AS x")["x"] == 1
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_0_1_database_is_upgraded_in_place():
    import psycopg

    from grantstamp_server.db import Database

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
        conn.execute(f"""CREATE TABLE {schema}.stamps (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL,
            version TEXT, kind TEXT, description TEXT, policy TEXT NOT NULL, status TEXT NOT NULL, conflict_with TEXT,
            files INTEGER NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0, digest TEXT,
            created BIGINT NOT NULL, updated BIGINT NOT NULL)""")
        conn.execute(f"INSERT INTO {schema}.stamps (id, owner_id, title, policy, status, created, updated) "
                     "VALUES ('stamp_0000000000000001', 'own_0000000000000001', 'Before', '{}', 'active', 1, 1)")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"
    try:
        db = Database(url)
        assert db.one("SELECT listed FROM stamps WHERE id = 'stamp_0000000000000001'") == {"listed": 1}
        assert db.query("SELECT * FROM claims") == []
        db.close()
        Database(url).close()  # a second start changes nothing
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_status_polls_let_the_database_sleep():
    """On Postgres the database sleeps when idle. After real work, a status page that polls every minute reads it
    only within the first minute, and its polls never count as work."""
    import psycopg
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"
    try:
        app = create_app(Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False),
                         clock=midday())
        http, cache, db = TestClient(app), app.state.cache, app.state.store.db
        assert app.state.database_sleeps is True
        assert http.get("/v1/log/head").status_code == 200       # real work
        reads, real = [], db.query
        db.query = lambda *a, **k: reads.append(a[0]) or real(*a, **k)
        work = cache["work"][0]
        for _ in range(10):                                        # ten polls, a minute apart
            for name in ("work", "status", "status:swept", "stats", "stats:swept"):
                if name in cache:
                    cache[name] = (cache[name][0] - 61, cache[name][1])
            assert http.get("/v1/status").json()["database"]["ok"]
            assert http.get("/v1/stats").status_code == 200
        assert reads == [] and cache["work"][0] < work - 600
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_wake_budget_counts_saves_and_survives_a_restart():
    """On Postgres the registry counts its database's awake time from its own uses, saves the count with the
    sweep, takes it up again after a restart, and rests when the day's share is spent: in the middleware for
    requests, and in the database layer for a request that waits past the window before its first use."""
    import calendar
    import json
    import time

    import psycopg
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"
    settings = Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False)
    try:
        app = create_app(settings, clock=midday())
        http, meter, db = TestClient(app), app.state.wake, app.state.store.db
        assert db.on_use is not None and db.may_use is not None
        g = time.gmtime()                                     # nothing was saved: an even share so far is assumed
        days = calendar.monthrange(g.tm_year, g.tm_mon)[1]
        assert meter.before_today == pytest.approx(app.state.budget.month_seconds * (g.tm_mday - 1) / days)
        assert meter.day_seconds >= app.state.budget.idle   # and the start counted
        app.state.cache.pop("sweep", None)
        assert http.get("/v1/log/head").status_code == 200                           # real work, and a sweep
        saved = json.loads(app.state.store.meta_get("wake"))
        assert saved["day_seconds"] >= app.state.budget.idle and saved["month"] == meter.month

        # A clock the test turns: 10:07 UTC on the fifth of next month.
        y, m = (g.tm_year + 1, 1) if g.tm_mon == 12 else (g.tm_year, g.tm_mon + 1)
        ten = calendar.timegm((y, m, 5, 10, 0, 0))
        now = [ten + 7 * 60]
        app.state.clock = lambda: now[0]
        app.state.cache.pop("work", None)
        app.state.cache["sweep"] = (1e18, [])                 # no sweep: each request uses only what it asks
        idle = app.state.budget.idle
        assert http.get("/v1/log/head").status_code == 200
        assert meter.day_seconds == pytest.approx(idle, abs=2)              # a new day: woken once
        now[0] += 1000                                         # asleep again: the next request wakes it
        assert http.get("/v1/log/head").status_code == 200
        assert meter.day_seconds == pytest.approx(2 * idle, abs=2)
        now[0] += 10                                           # still awake: only the time since counts
        assert http.get("/v1/log/head").status_code == 200
        assert meter.day_seconds == pytest.approx(2 * idle + 10, abs=2)

        meter.day_seconds = 20 * 3600                          # the day's share spent
        r = http.get("/v1/log/head")                           # 10:23:50, between windows
        assert r.status_code == 503 and r.json()["resting"]["until"] == ten + 1800
        now[0] = ten + 1800 + 60                               # 10:31, in the window
        assert http.get("/v1/log/head").status_code == 200
        now[0] = ten + 1800 + 179                              # let in at 10:32:59, its first use at 10:33:35

        def late(real=db._ensure_connection):
            now[0] = ten + 1800 + 215
            return real()

        db._ensure_connection = late
        try:
            r = http.get("/v1/log/head", headers={"origin": "https://grantstamp.io"})
        finally:
            del db._ensure_connection
        assert r.status_code == 503 and r.json()["resting"]["until"] == ten + 3600
        assert r.headers["access-control-allow-origin"] == "*"

        today = time.gmtime()                                  # a saved count that no assumption could give
        mine = {"day": time.strftime("%Y-%m-%d", today), "day_seconds": 77777.0, "month": time.strftime("%Y-%m", today),
                "month_seconds": 999999.0, "before_today": 922222.0, "awake_until": 0}
        db.may_use = None                                      # this app's clock rests: write past its gate
        app.state.store.meta_set("wake", json.dumps(mine))
        again = create_app(settings)                                                  # a restart takes it up
        assert again.state.wake.before_today == 922222 and again.state.wake.day_seconds >= 77777
        assert again.state.wake.month_seconds >= 999999
        off = create_app(Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False,
                                  db_budget_cu_hours=0))
        assert off.state.store.db.on_use is None and off.state.store.db.may_use is None   # no budget: no count
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_seals_rows_kept_before_and_rewrites_the_tables():
    import psycopg

    from grantstamp_server.app import create_app
    from grantstamp_server.atrest import SEALED
    from grantstamp_server.config import Settings

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}"
    try:
        settings = Settings(db_url=url, public_url="http://testserver", dev=True, require_identity=False)
        store = create_app(settings, clock=midday()).state.store
        store.db.execute("INSERT INTO owners (id, name, contact, url, webhook_url, created) VALUES (?, ?, ?, ?, ?, 0)",
                         ("owner_old", "Old", "old@example.org", None, "https://hooks.example/old"))
        store.db.execute("INSERT INTO files (stamp_id, owner_id, path, size, kind, sha256) VALUES "
                         "('stamp_old', 'owner_old', 'secret/plans.txt', 10, 'text', ?)", ("ab" * 32,))
        store.meta_set("at_rest", "")
        again = create_app(settings, clock=midday()).state.store              # seals, then VACUUM FULL
        raw = again.db.one("SELECT contact, webhook_url FROM owners WHERE id = 'owner_old'")
        assert raw["contact"].startswith(SEALED) and again.owner("owner_old")["contact"] == "old@example.org"
        assert again.db.one("SELECT path FROM files WHERE stamp_id = 'stamp_old'")["path"] == ""
        again.db.execute("INSERT INTO meta (k, v) VALUES ('after', 'compact') ON CONFLICT (k) DO NOTHING")
        assert again.meta_get("after") == "compact"                            # the connection works on after it
    finally:
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_a_read_or_a_single_write_is_one_statement_and_a_transaction_begins_itself(tmp_path):
    """On a hosted database far away, each statement is a round trip. Before 0.7 every read was three: BEGIN, the
    statement and COMMIT. The connection now autocommits, and only a transaction sends BEGIN and COMMIT."""
    import psycopg

    from grantstamp_server.db import Database

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    db = None
    try:
        db = Database(PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}")
        idle = psycopg.pq.TransactionStatus.IDLE
        trace = tmp_path / "trace"
        with open(trace, "w") as fh:
            db.conn.pgconn.trace(fh.fileno())
            db.query("SELECT COUNT(*) AS n FROM log")
            assert db.conn.info.transaction_status == idle            # nothing left open by a read
            db.execute("INSERT INTO meta (k, v) VALUES ('probe', '1') ON CONFLICT (k) DO UPDATE SET v = excluded.v")
            assert db.conn.info.transaction_status == idle            # nor by a single write
            with db.transaction():
                db.execute("UPDATE meta SET v = '2' WHERE k = 'probe'")
                assert db.one("SELECT v FROM meta WHERE k = 'probe'")["v"] == "2"
            db.conn.pgconn.untrace()
        sent = [line.split("\t")[-1].strip().strip('"').split()[0] for line in trace.read_text().splitlines()
                if "\tF\t" in line and ("\tQuery\t" in line or "\tParse\t" in line)]
        assert sent == ["SELECT", "INSERT", "BEGIN", "UPDATE", "SELECT", "COMMIT"], sent
        with pytest.raises(psycopg.Error):
            db.query("SELECT * FROM no_such_table")
        assert db.one("SELECT v FROM meta WHERE k = 'probe'")["v"] == "2"   # a failed read leaves it usable
        with pytest.raises(RuntimeError):
            with db.transaction():
                db.execute("UPDATE meta SET v = '3' WHERE k = 'probe'")
                raise RuntimeError("undo")
        assert db.one("SELECT v FROM meta WHERE k = 'probe'")["v"] == "2"   # a failed transaction is rolled back
    finally:
        if db is not None:
            db.close()   # so nothing it holds keeps the schema from being dropped
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_postgres_what_changes_a_stamps_status_comes_one_after_the_other():
    """The server and the operator's commands are two processes. A decision about a case can change its stamp's status,
    and so can a withdrawal, or a decision about another case of the same stamp. So each holds the stamp first. The
    second waits until the first is done, and then reads what that one left (0.7.8). SQLite has one writer anyway."""
    import threading

    import psycopg

    from grantstamp.crypto import generate_key, public_jwk
    from grantstamp_server.db import Database
    from grantstamp_server.store import Store

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    stores = []
    try:
        for _ in range(2):
            stores.append(Store(Database(PG + ("&" if "?" in PG else "?") + f"options=-csearch_path%3D{schema}")))
        one, two = stores
        oid = one.create_owner("o", None, None, public_jwk(generate_key()))["id"]
        sid = one.create_stamp(oid, "t", "1", None, None, {"default": "ask"})
        cases = [one.create_dispute(sid, "Pat", "pat@claims.example", f"mine {i}", [])["id"] for i in range(2)]
        for first, then in ((lambda: one.dispute(cases[0], hold=True), lambda: two.dispute(cases[1], hold=True)),
                            (lambda: one.dispute(cases[0], hold=True), lambda: two.hold_stamp(sid)),
                            (lambda: one.hold_stamp(sid), lambda: two.dispute(cases[0], hold=True))):
            one.set_stamp_status(sid, "active")
            seen = []

            def other():
                with two.db.transaction():
                    then()
                    seen.append(two.stamp(sid)["status"])
            t = threading.Thread(target=other)
            with one.db.transaction():
                first()
                t.start()
                time.sleep(0.4)
                assert not seen
                one.set_stamp_status(sid, "suspended")
            t.join(30)
            assert seen == ["suspended"]
    finally:
        for store in stores:
            store.db.close()
        with psycopg.connect(PG, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")
