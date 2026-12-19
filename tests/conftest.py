import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "server" / "src"))


def _all_on_postgres(base: str) -> None:
    """GRANTSTAMP_TEST_ALL_PG=postgresql://...: every registry a test makes keeps its rows on Postgres, as the hosted
    registry does, each database path in a schema of its own. So a registry that restarts on the same path finds its
    rows again, and two registries in one test stay apart. The schemas are this run's own, named for it, and they
    are dropped when it ends: another run's, or anything else in the database, is never touched."""
    import atexit
    import hashlib
    import secrets

    import psycopg

    from grantstamp_server import db as dbmod

    run = "gsrun_" + secrets.token_hex(6) + "_"
    made: list[str] = []
    real = dbmod.Database.__init__
    fresh = iter(range(1 << 62))

    def init(self, url: str) -> None:
        if not url.startswith(("postgres://", "postgresql://")):
            path = url[len("sqlite:///"):] if url.startswith("sqlite:///") else url
            where = f"memory-{next(fresh)}" if path == ":memory:" else str(Path(path).expanduser().resolve())
            schema = run + hashlib.sha256(where.encode()).hexdigest()[:24]
            if schema not in made:
                with psycopg.connect(base, autocommit=True) as c:
                    c.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
                made.append(schema)
            url = f"{base}{'&' if '?' in base else '?'}options=-csearch_path%3D{schema}&application_name={run}"
            self.moved_for_tests = True
        real(self, url)

    def drop() -> None:
        """This run's connections first, since a test may leave one in a transaction, then its schemas."""
        try:
            with psycopg.connect(base, autocommit=True) as c:
                c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = %s "
                          "AND pid <> pg_backend_pid()", (run,))
                c.execute("SET lock_timeout = '10s'")
                for schema in made:
                    try:
                        c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
                    except psycopg.Error:
                        pass
        except psycopg.Error:
            pass
    dbmod.Database.__init__ = init
    atexit.register(drop)

    from grantstamp_server import app as appmod
    from grantstamp_server.wake import WakeMeter
    real_app = appmod.create_app

    def create_app(*args, **kwargs):
        """A registry moved here starts as on SQLite: awake, with nothing counted against its budget, and no gate
        before each use of the database. A Postgres that sleeps counts its waking on the wall clock, and a fresh
        one assumes an even share of the day spent so far, so late in a UTC day it would rest at once. A test that
        plays a sleeping database says so itself (tests/test_wake.py, tests/test_server.py). A test's own Postgres
        keeps all of it, and with it the paths a hosted Postgres runs: tests/test_postgres.py."""
        app = real_app(*args, **kwargs)
        if getattr(app.state.store.db, "moved_for_tests", False):
            app.state.database_sleeps = False
            app.state.wake = WakeMeter(app.state.budget.idle)
            app.state.store.db.on_use = None    # no count, and no gate before each use: as on SQLite
            app.state.store.db.may_use = None
        return app
    appmod.create_app = create_app


if os.environ.get("GRANTSTAMP_TEST_ALL_PG"):
    _all_on_postgres(os.environ["GRANTSTAMP_TEST_ALL_PG"])

_opened: list = []   # weak references to the registries opened in the running test (marks_hold)


def _track_registries() -> None:
    try:
        from grantstamp_server import db as dbmod
    except ImportError:  # pragma: no cover
        return
    import weakref

    real = dbmod.Database.__init__

    def init(self, url: str) -> None:
        real(self, url)
        _opened.append(weakref.ref(self))
    dbmod.Database.__init__ = init


_track_registries()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """marks_hold: once a test has passed, every registry it opened and its fixtures still hold marks each row that
    counts for someone (holders.py, 0.7.7). A search reads only marked rows, so a row that counts and is not marked
    would lose a match. A registry whose marks were never cleared has none missing, so only the others are counted
    again. Registries are held weakly, so one the test let go is closed as before: Postgres takes only so many
    connections. Tests that make many registries check each one themselves (tests/test_holders.py,
    tests/test_matching_bulk.py)."""
    _opened.clear()
    result = yield
    try:
        from grantstamp_server import holders
    except ImportError:  # pragma: no cover
        return result
    for ref in _opened:
        db = ref()
        if db is None:
            continue
        try:
            cleared = db.one("SELECT 1 AS x FROM feats WHERE counted = 0 LIMIT 1") or \
                db.one("SELECT 1 AS x FROM files WHERE counted = 0 LIMIT 1")
        except Exception:  # noqa: BLE001  (a database the test closed or dropped: nothing to read)
            cleared = None
        if cleared:
            got = holders.audit(db)
            assert got["missing"] == 0, f"rows that count are not marked: {got}"
    return result


# A test of SQLite itself: with every registry on Postgres there is no SQLite to test.
sqlite_only = pytest.mark.skipif(bool(os.environ.get("GRANTSTAMP_TEST_ALL_PG")),
                                 reason="a test of SQLite itself, and GRANTSTAMP_TEST_ALL_PG keeps every registry on Postgres")

from grantstamp.client import Client  # noqa: E402
from grantstamp.crypto import generate_key  # noqa: E402

try:  # the registry server is a separate (AGPL) package; client-only setups skip its tests
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    TestClient = create_app = Settings = None

GAME_C = ROOT / "examples" / "toygame" / "src" / "game.c"


class FakeVerifier:
    """Domain verification without the network: domains listed here pass."""

    def __init__(self):
        self.ok: dict[str, str] = {}

    def verify(self, domain, challenge):
        return "dns" if self.ok.get(domain) == challenge else None


@pytest.fixture()
def registry(tmp_path):
    if create_app is None:
        pytest.skip("grantstamp-server not installed (pip install -e ./server)")
    verifier = FakeVerifier()
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True, require_identity=False)
    app = create_app(settings, verifier=verifier)
    http = TestClient(app)
    return {"app": app, "http": http, "verifier": verifier, "settings": settings}


def make_client(registry, key=None):
    return Client("http://testserver", key, http=registry["http"], solve_pow=True)


def confirm_origin(registry, sid):
    """What an arbiter's statement does (0.7.2), for tests that are about something else: every file the stamp
    claims is marked as one whose origin an arbiter confirmed, so a byte-for-byte copy of it shows origin and its
    owner's deny holds. test_origin.py tests the statements themselves."""
    store = registry["app"].state.store
    shas = [r["sha256"] for r in store.db.query(
        "SELECT sha256 FROM files WHERE stamp_id = ? AND COALESCE(third_party, 0) = 0", (sid,))]
    store.set_origin(sid, shas, "sha256:" + "0" * 64)


@pytest.fixture()
def owner(registry):
    key = generate_key()
    c = make_client(registry, key)
    res = c.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")
    oid = res["owner"]["id"]
    ch = c.add_domain(oid, "starfall.example")
    registry["verifier"].ok["starfall.example"] = ch["challenge"]
    c.verify_domain(oid, "starfall.example")
    return {"key": key, "client": c, "id": oid}


def _cc():
    for cc in ("gcc", "clang", "cc"):
        if shutil.which(cc):
            return cc
    return None


@pytest.fixture(scope="session")
def builds(tmp_path_factory):
    """Compile the toy game several ways (the 'leak and port' simulation)."""
    cc = _cc()
    if cc is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("builds")
    variants = {
        "release": [cc, "-O2"],
        "debug_O0": [cc, "-O0", "-g"],
        "size_Os": [cc, "-Os"],
    }
    if shutil.which("clang"):
        variants["clang_O3"] = ["clang", "-O3"]
    paths = {}
    for name, cmd in variants.items():
        p = out / f"starfall_{name}"
        subprocess.run(cmd + ["-o", str(p), str(GAME_C), "-lm"], check=True)
        paths[name] = p
    stripped = out / "starfall_release_stripped"
    shutil.copy(paths["release"], stripped)
    subprocess.run(["strip", str(stripped)], check=False)
    paths["stripped"] = stripped
    return paths


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    yield
