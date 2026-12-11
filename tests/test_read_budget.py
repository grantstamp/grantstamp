"""Every public request reads the database a fixed number of times, however much the registry holds (0.7).

On the free plans each read takes about 170 ms, because the database and the registry run in different places.
So a request that reads once for each row it shows takes seconds. Until 0.6.9, serving the checkpoint read once
for each cosignature kept: 96 reads and 17 seconds, and mirror jobs timed out. Until 0.7, the list of stamps
read four times for each owner on the page, and a map build a few times for each stamp.
"""
import json
import os
import random
import uuid

import pytest

from conftest import FakeVerifier, make_client
from grantstamp import note, witness
from grantstamp.client import Client
from grantstamp.crypto import generate_key, private_key_to_pem
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.beacons import KIND as BEACON
    from grantstamp_server.config import Settings
    from grantstamp_server.nodemap import epoch_of
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")

POLICY = {"preset": "standard", "contact": "legal@studio.example"}

# The most reads each request may make. None of them may grow with the data.
BUDGET = {
    "healthz": 0, "status": 4, "stats": 8, "log tail": 1, "log page": 1, "log head": 1, "log policy": 0,
    "checkpoint latest": 1, "checkpoint": 2, "tile": 1, "entries tile": 1, "proof": 2, "map latest": 0,
    # owner, stamp, stamp proof and stamp page: one more from 0.7.2, for the owner's code-signing keys
    "map notice": 0, "owner": 6, "stamp": 11, "stamp proof": 16, "stamp page": 13, "badge": 3, "stamps": 3,
    "beacons": 1, "tokens key": 0, "recipes": 1, "pow": 0, "well-known": 0, "status page": 0, "stamps page": 0,
    "home": 0, "tokens": 0, "check": 21,
}
KEPT = ("sweep", "purge", "beacons", "roots", "seal")   # the sweep's own timers: everything else is a cached answer


class World:
    """A registry with a witness and a map, which grows on request, and counts every read and write."""

    def __init__(self, tmp_path, db_url: str):
        self.tmp = tmp_path
        w_text, w_vkey = witness.new_key("w2.example/witness")
        settings = Settings(db_url=db_url, public_url="http://testserver", dev=True,
                            require_identity=False, registry_key_pem=private_key_to_pem(generate_key()).decode(),
                            witness_policy=f"witness W2 {w_vkey}; quorum W2", log_origin="testserver/log",
                            map_enabled=True, map_dir=str(tmp_path / "maps"),
                            db_budget_cu_hours=100_000.0)   # counted as on Neon, but never spent: a fresh registry
        self.app = create_app(settings, verifier=FakeVerifier())   # late in a day would otherwise rest at once
        self.app.state.log_tree.push_client = None
        self.http = TestClient(self.app)
        self.store, self.tree, self.maps = self.app.state.store, self.app.state.log_tree, self.app.state.maps
        self.logs = note.Policy.parse(self.http.get("/v1/log/policy").text).logs
        self.wstate, self.wsigner = witness.State(tmp_path / "w.json"), witness.load_signer(w_text)
        self.rng = random.Random(7)
        self.owners: list[tuple] = []
        self.stamps: list[str] = []
        self.first = None
        self.reads: list[str] = []
        db = self.store.db
        for name in ("query", "execute", "executemany"):   # one() reads through query()
            real = getattr(db, name)
            setattr(db, name, lambda sql, *a, _real=real, **k: self.reads.append(sql) or _real(sql, *a, **k))

    def folder(self):
        d = self.tmp / f"work{len(self.stamps)}"
        d.mkdir()
        for i in range(3):
            (d / f"f{i}.c").write_text("\n".join(f"int v{len(self.stamps)}_{i}_{j} = {self.rng.randrange(10**9)};"
                                                for j in range(400)))
        return d

    def sign_files(self, publishers: int) -> None:
        """The first stamp's files, signed by this many publishers, as the registry records verified signatures."""
        rows = self.store.db.query("SELECT id FROM files WHERE stamp_id = ? ORDER BY id", (self.stamps[0],))
        for i, r in enumerate(rows):
            who = {"publisher": f"Publisher {i % publishers}", "issuer": "Test CA"}
            self.store.db.execute("UPDATE files SET publisher = ? WHERE id = ?", (json.dumps(who), r["id"]))

    def grow(self, owners: int, stamps: int, beacons: int) -> None:
        for _ in range(owners):
            c = make_client({"http": self.http}, generate_key())
            n = len(self.owners)
            self.owners.append((c, c.create_owner(f"Studio {n}", f"s{n}@example.org", None)["owner"]["id"]))
        for k in range(stamps):
            c, _ = self.owners[k % len(self.owners)]
            b = fingerprint(self.folder(), Options(cap=REF_CAP))
            self.first = self.first or b
            sid = c.register(b, title=f"Work {len(self.stamps)}", version="1.0", policy=POLICY,
                             listed=k % 2 == 0)["stamp"]["id"]
            self.stamps.append(sid)
        for i in range(beacons):
            self.store.log_append(BEACON, f"{self.rng.randrange(16 ** 64):064x}", {"height": 800000 + i})
            witness.cosign_once("http://testserver", self.logs, self.wstate, self.wsigner, http=self.http)
        self.reads.clear()
        self.maps.refresh(force=True)
        self.build_reads = len(self.reads)

    def measure(self) -> dict[str, tuple[int, int]]:
        n = self.tree.size()
        gen = json.loads(self.http.get("/map/latest.json").text)["generation"]
        oid, sid = self.owners[0][1], self.stamps[0]
        gets = {"healthz": "/healthz", "status": "/v1/status", "stats": "/v1/stats",
                "log tail": f"/v1/log?after={max(0, n - 5)}&limit=5", "log page": "/v1/log?after=0&limit=50",
                "log head": "/v1/log/head", "log policy": "/v1/log/policy", "checkpoint latest": "/v1/log/checkpoint/latest",
                "checkpoint": "/log/checkpoint", "tile": f"/log/tile/0/000.p/{n}", "entries tile": f"/log/tile/entries/000.p/{n}",
                "proof": f"/v1/log/proof/{n}", "map latest": "/map/latest.json", "map notice": f"/map/{gen}/notice.json",
                "owner": f"/v1/owners/{oid}", "stamp": f"/v1/stamps/{sid}", "stamp proof": f"/v1/stamps/{sid}/proof",
                "stamp page": f"/s/{sid}", "badge": f"/s/{sid}/badge.svg", "stamps": "/v1/stamps",
                "beacons": "/v1/bitcoin/beacons", "tokens key": "/v1/tokens/key", "recipes": "/v1/recipes", "pow": "/v1/pow",
                "well-known": "/.well-known/grantstamp", "status page": "/status", "stamps page": "/stamps", "home": "/"}
        anonymous = Client("http://testserver", None, http=self.http, solve_pow=True)
        calls = {label: (lambda p=path: self.http.get(p)) for label, path in gets.items()}
        calls["tokens"] = lambda: self.http.post("/v1/tokens", json={"epoch": epoch_of(), "exact": ["ab" * 32]})
        calls["check"] = lambda: anonymous.check(self.first)
        self.http.get("/v1/log?after=0&limit=1")   # the sweep, when due, runs here and is not counted
        out = {}
        for label, call in calls.items():
            for k in [k for k in self.app.state.cache if k not in KEPT]:
                self.app.state.cache.pop(k, None)
            self.reads.clear()
            r = call()
            code = 200 if isinstance(r, dict) else r.status_code
            out[label] = (code, len(self.reads))
        return out


@pytest.fixture(params=["sqlite", "postgres"])
def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path}/r.db"
        return
    pg = os.environ.get("GRANTSTAMP_TEST_PG")
    if not pg:
        pytest.skip("set GRANTSTAMP_TEST_PG to a Postgres URL to run")
    import psycopg

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(pg, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    try:
        yield pg + ("&" if "?" in pg else "?") + f"options=-csearch_path%3D{schema}"
    finally:
        with psycopg.connect(pg, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_no_public_request_reads_more_as_the_registry_grows(tmp_path, db_url):
    w = World(tmp_path, db_url)
    w.grow(owners=1, stamps=2, beacons=3)
    w.sign_files(1)
    small, small_build = w.measure(), w.build_reads
    w.grow(owners=2, stamps=6, beacons=4)
    w.sign_files(3)                                   # more publishers on the same stamp read no more
    large, large_build = w.measure(), w.build_reads
    assert large_build <= small_build, f"a map build reads more with more stamps: {small_build}, then {large_build}"
    assert set(large) == set(BUDGET)
    assert {k: v[0] for k, v in large.items() if v[0] != 200} == {}
    grew = {k: (small[k][1], large[k][1]) for k in BUDGET if large[k][1] > small[k][1]}
    over = {k: (large[k][1], BUDGET[k]) for k in BUDGET if large[k][1] > BUDGET[k]}
    assert not grew, f"reads that grow with the data (small, large): {grew}"
    assert not over, f"reads over budget (reads, budget): {over}"
