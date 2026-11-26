"""Run the core registry flow against Postgres when GRANTSTAMP_TEST_PG is set,
e.g. GRANTSTAMP_TEST_PG=postgresql://dm@127.0.0.1:54329/grantstamp"""

import os
import uuid

import pytest

PG = os.environ.get("GRANTSTAMP_TEST_PG")
pytestmark = pytest.mark.skipif(not PG, reason="set GRANTSTAMP_TEST_PG to a Postgres URL to run")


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
        app = create_app(Settings(db_url=url, public_url="http://testserver", dev=True))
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
        app = create_app(Settings(db_url=url, public_url="http://testserver", dev=True))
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
