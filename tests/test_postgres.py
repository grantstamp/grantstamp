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
