import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "server" / "src"))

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
