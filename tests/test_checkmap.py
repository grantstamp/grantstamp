# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Checks answered by untrusted hosts from the blinded check map.

The registry's own answer is the reference. A host that changes, hides, adds or replays anything
must be caught, and the map must hold nothing a host could use to recognise a file by itself.
"""

import json
import shutil

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import checkmap, mirror, note, tlog
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, entry_from_bytes, fingerprint

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.nodecheck import check as node_check
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard", "contact": "licensing@starfall.example"}   # public: agents are told where to ask


@pytest.fixture()
def reg(tmp_path):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                        require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps"))
    app = create_app(settings, verifier=FakeVerifier())
    http = TestClient(app)
    r = {"app": app, "http": http, "verifier": app.state.settings, "maps": app.state.maps, "tmp": tmp_path}
    key = generate_key()
    c = make_client(r, key)
    oid = c.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    r.update(owner={"client": c, "id": oid})
    return r


def policy_of(r):
    return note.Policy.parse(r["http"].get("/v1/log/policy").text)


def via_hosts(r, bundle, use="port", hosts=None, log=None, **kw):
    http = r["http"]
    return node_check(bundle, use, registry="http://testserver", log=log or mirror.Source("http://testserver/log", http=http),
                      hosts=hosts or mirror.Source("http://testserver", http=http), policy=policy_of(r), http=http, **kw)


def register(r, builds, name="release", title="Starfall Courier", listed=True, full=False):
    b = fingerprint(builds[name], Options() if full else Options(cap=REF_CAP))
    return r["owner"]["client"].register(b, title=title, version="0.9.4", policy=POLICY, listed=listed)["stamp"]


def test_hosts_answer_as_the_registry_does(reg, builds):
    sid = register(reg, builds)["id"]
    reg["maps"].refresh(force=True)
    anon = make_client(reg)
    for name in ("release", "debug_O0", "size_Os", "stripped"):
        b = fingerprint(builds[name])
        want = anon.check(b, use="port")["verdict"]
        got = via_hosts(reg, b)
        assert (got["verdict"]["decision"], got["verdict"]["band"], got["verdict"]["stamp"]) == \
               (want["decision"], want["band"], want["stamp"]), name
    assert via_hosts(reg, fingerprint(builds["release"]), use="analyze")["verdict"]["decision"] == "allow"
    unrelated = {"files": [{"path": "#0", "sha256": "ab" * 32, "strings": {"s": 0, "h": ["%016x" % i for i in range(50)]}}]}
    assert via_hosts(reg, unrelated)["verdict"] == {"decision": "no-claim", "band": "none", "stamp": None}
    assert sid


def test_the_map_holds_nothing_a_host_could_recognise_a_file_by(reg, builds):
    register(reg, builds)
    register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    notice = reg["maps"].refresh(force=True)
    blob = b"".join(p.read_bytes() for p in (reg["tmp"] / "maps").rglob("*") if p.is_file())
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    raw = [b["files"][0]["sha256"], *b["files"][0]["strings"]["h"][:200], *b["files"][0]["chunks"]["h"][:50]]
    assert not any(x.encode() in blob for x in raw)                     # no hash of the file, in any form
    stamps = json.loads((reg["tmp"] / "maps" / str(notice["generation"]) / "stamps.json").read_text())
    hidden = [k for k in stamps if k.startswith("unlisted_")]
    assert len(hidden) == 1 and "title" not in stamps[hidden[0]] and b"Unlisted Build" not in blob
    assert b"Starfall Studio" not in blob and b"legal@starfall.example" not in blob   # no owner names or contacts
    # the unlisted stamp still matches, under its alias
    got = via_hosts(reg, fingerprint(builds["debug_O0"]))
    assert any(m["stamp"]["id"] == hidden[0] and m["band"] == "exact" for m in got["matches"])


def test_a_mirror_is_a_host(reg, builds, tmp_path):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=reg["http"]), dest, policy_of(reg),
                      registry="http://testserver", audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["map_files_written"] > 0 and (dest / "map" / "latest.json").is_file()
    got = via_hosts(reg, fingerprint(builds["release"]), hosts=mirror.Source(str(dest)))
    assert got["verdict"]["decision"] == "deny" and got["verdict"]["band"] == "exact"


def _copy_host(reg, tmp_path, name):
    """A host folder holding the registry's current map, for tampering with."""
    d = tmp_path / name
    gen = json.loads(reg["http"].get("/map/latest.json").text)["generation"]
    shutil.copytree(reg["tmp"] / "maps" / str(gen), d / "map" / str(gen))
    (d / "map" / "latest.json").write_text(json.dumps({"generation": gen}))
    return d, gen


def test_a_host_cannot_change_hide_or_replay_anything(reg, builds, tmp_path):
    sid = register(reg, builds)["id"]
    reg["maps"].refresh(force=True)
    b = fingerprint(builds["release"])

    # a changed policy in stamps.json
    d, gen = _copy_host(reg, tmp_path, "policy")
    f = d / "map" / str(gen) / "stamps.json"
    doc = json.loads(f.read_text())
    doc[sid]["policy"]["uses"]["port"] = "allow"
    f.write_text(json.dumps(doc))
    with pytest.raises(checkmap.MapError, match="stamps.json"):
        via_hosts(reg, b, hosts=mirror.Source(str(d)))

    # a hidden match: a leaf removed from its bundle
    d, gen = _copy_host(reg, tmp_path, "hide")
    size = json.loads((d / "map" / str(gen) / "notice.json").read_text())["map"]["size"]
    bundle = d / "map" / str(gen) / tlog.tile_path("entries", 0, tlog.tile_width(0, 0, size))
    leaves = tlog.decode_bundle(bundle.read_bytes())
    bundle.write_bytes(tlog.encode_bundle(leaves[:-1]))
    with pytest.raises(checkmap.MapError):
        via_hosts(reg, b, hosts=mirror.Source(str(d)))

    # an added match: a leaf's file list changed
    d, gen = _copy_host(reg, tmp_path, "add")
    size = json.loads((d / "map" / str(gen) / "notice.json").read_text())["map"]["size"]
    bundle = d / "map" / str(gen) / tlog.tile_path("entries", 0, tlog.tile_width(0, 0, size))
    leaves = tlog.decode_bundle(bundle.read_bytes())
    tok, refs = json.loads(leaves[0])
    leaves[0] = json.dumps([tok, refs + [0]], separators=(",", ":")).encode()
    bundle.write_bytes(tlog.encode_bundle(leaves))
    with pytest.raises(checkmap.MapError, match="logged root"):
        via_hosts(reg, b, hosts=mirror.Source(str(d)))

    # a replayed map: after the stamp is withdrawn, an old copy is no longer the one the log names
    old, _ = _copy_host(reg, tmp_path, "old")
    reg["owner"]["client"].withdraw(sid)
    reg["maps"]._last_try = 0
    reg["maps"].refresh()
    with pytest.raises(checkmap.MapError, match="not the one the log names"):
        via_hosts(reg, b, hosts=mirror.Source(str(old)))
    assert via_hosts(reg, b)["verdict"]["decision"] == "no-claim"      # the current map no longer has it


def test_withdrawn_tokens_kept_by_a_host_match_nothing_after_the_key_changes(reg, builds, tmp_path):
    sid = register(reg, builds)["id"]
    reg["maps"].refresh(force=True)
    kept, gen = _copy_host(reg, tmp_path, "kept")
    reg["owner"]["client"].withdraw(sid)
    maps = reg["maps"]
    maps.key.rotate()
    maps.refresh(force=True)
    # a client with fresh tokens, pointed at the copy a host kept: nothing in it matches any more
    b = fingerprint(builds["release"])
    epoch = json.loads((kept / "map" / str(gen) / "notice.json").read_text())["epoch"]
    feats = checkmap.features(b)
    toks = checkmap.get_tokens("http://testserver", epoch, feats, reg["http"])
    stale = mirror.Source(str(kept))
    old_notice = json.loads(stale.get(f"map/{gen}/notice.json"))
    view = checkmap.MapView(gen, old_notice, json.loads(stale.get(f"map/{gen}/files.json")), {}, {},
                            json.loads(stale.get(f"map/{gen}/index.json")), stale,
                            tlog.TileTree(old_notice["map"]["size"], lambda p: stale.get(f"map/{gen}/{p}"),
                                          __import__("base64").b64decode(old_notice["map"]["root"])))
    assert view.lookup({t for layer in toks.values() for t in layer}) == {}


def test_the_token_service_counts_features(reg, builds):
    http = reg["http"]
    many = {"strings": ["%016x" % i for i in range(9000)]}
    codes = [http.post("/v1/tokens", json=many).status_code for _ in range(4)]
    assert codes[0] == 200 and 429 in codes                              # 30 a minute, 9,000 features cost 10
    assert http.post("/v1/tokens", json={"epoch": 1, "strings": []}).status_code == 400
    assert http.post("/v1/tokens", json={"exact": ["zz"]}).status_code in (400, 429)


def test_presence_and_absence_are_right_at_every_bundle_boundary(reg, builds):
    import random
    rng = random.Random(3)
    big = fingerprint(builds["release"], Options(cap=REF_CAP))
    big["files"][0]["strings"]["h"] += ["%016x" % rng.getrandbits(64) for _ in range(1500)]   # a bigger build
    reg["owner"]["client"].register(big, title="Big Build", policy=POLICY)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=http), policy_of(reg))
    view = checkmap.open_map(opened, mirror.Source("http://testserver", http=http))
    size = view.notice["map"]["size"]
    assert size > 2 * tlog.TILE_WIDTH                                     # several bundles
    truth = {}
    for i in range(len(view.index)):
        truth.update(dict(view._bundle(i)))
    keys = sorted(truth)

    def near(tok, d):   # the token d steps away, as 32 hex digits
        return "%032x" % max(0, min(2 ** 128 - 1, int(tok, 16) + d))
    probes = set(keys[:3] + keys[-3:]) | {"0" * 32, "f" * 32}
    for first in view.index:
        probes |= {first, near(first, -1), near(first, 1)}
    probes |= {"%032x" % rng.getrandbits(128) for _ in range(300)} | set(rng.sample(keys, 50))
    got = view.lookup(probes)
    assert got == {t: truth[t] for t in probes if t in truth}


# ---------------------------------------------------------------- freshness, rollback, key changes, paths
def _full_copy(reg, dest):
    """A host with its own copy of the log and the map, as a mirror holds them."""
    http = reg["http"]
    mirror.pull(mirror.Source("http://testserver/log", http=http), dest, policy_of(reg), registry="http://testserver",
                audit_record=mirror.record_problems)
    return mirror.Source(str(dest), http=http)


def test_a_host_may_lag_a_little_but_never_hide_a_change_for_long_or_go_back(reg, builds, tmp_path):
    from grantstamp_server.nodecheck import check_any

    sid = register(reg, builds)["id"]
    reg["maps"].refresh(force=True)
    http = reg["http"]
    host = _full_copy(reg, tmp_path / "host")
    b = fingerprint(builds["release"])
    gen = json.loads(host.get("map/latest.json"))["generation"]
    made = json.loads(host.get(f"map/{gen}/notice.json"))["made"]
    assert via_hosts(reg, b, hosts=host, log=host, use_last_seen=False)["verdict"]["decision"] == "deny"

    reg["owner"]["client"].withdraw(sid)       # the registry moves on, the host keeps its copy
    reg["maps"]._last_try = 0
    reg["maps"].refresh()
    # within max_age of the host's map, its answer is still taken: the bound is max_age
    assert via_hosts(reg, b, hosts=host, log=host, use_last_seen=False)["verdict"]["decision"] == "deny"
    # past it, the host is refused, and the next host in line (here the registry) answers
    later = made + 7200 + 1
    with pytest.raises(checkmap.MapError, match="registry is at map"):
        via_hosts(reg, b, hosts=host, log=host, use_last_seen=False, now=later)
    registry_pair = (mirror.Source("http://testserver/log", http=http), mirror.Source("http://testserver", http=http))
    res = check_any(b, "port", registry="http://testserver", candidates=[(host, host), registry_pair],
                    policy=policy_of(reg), http=http, now=later, use_last_seen=False)
    assert res["verdict"]["decision"] == "no-claim" and res["host"] == "http://testserver"
    assert len(res["skipped"]) == 1 and "registry is at map" in res["skipped"][0]

    # once this computer has seen the newer log, the host's older copy is refused outright
    assert via_hosts(reg, b)["verdict"]["decision"] == "no-claim"
    with pytest.raises(mirror.LogError, match="behind"):
        via_hosts(reg, b, hosts=host, log=host)


def test_a_host_that_is_gone_is_skipped_like_one_that_lies(reg, builds, tmp_path):
    from grantstamp_server.nodecheck import check_any

    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    good = _full_copy(reg, tmp_path / "good")
    b = fingerprint(builds["release"])
    gone = mirror.Source(str(tmp_path / "never-made"))                       # a host with nothing to serve
    partial_dir = tmp_path / "partial"                                       # a host that lost its check map
    shutil.copytree(tmp_path / "good", partial_dir)
    shutil.rmtree(partial_dir / "map")
    partial = mirror.Source(str(partial_dir), http=http)
    res = check_any(b, "port", registry="http://testserver", candidates=[(gone, gone), (partial, partial), (good, good)],
                    policy=policy_of(reg), http=http)
    assert res["verdict"]["decision"] == "deny" and res["host"] == str(tmp_path / "good")
    assert len(res["skipped"]) == 2 and all("not found" in why for why in res["skipped"])
    with pytest.raises(checkmap.MapError, match="no host gave an answer"):
        check_any(b, "port", registry="http://testserver", candidates=[(gone, gone)], policy=policy_of(reg), http=http)


def test_a_restart_brings_the_same_map_back_without_a_new_log_entry(reg, builds):
    from grantstamp_server.nodemap import MapService

    from grantstamp_server.beacons import KIND as BEACON

    register(reg, builds)
    first = reg["maps"].refresh(force=True)
    store = reg["maps"].store
    store.log_append(BEACON, "0" * 64, {"height": 800000})   # an hourly beacon came before the restart (0.6.9)
    entries = lambda: store.db.one("SELECT COUNT(*) AS n FROM log WHERE kind = 'map.generation'")["n"]  # noqa: E731
    n = entries()
    gdir = reg["tmp"] / "maps" / str(first["generation"])
    before = {p.relative_to(gdir): p.read_bytes() for p in gdir.rglob("*") if p.is_file()}

    shutil.rmtree(reg["tmp"] / "maps")                 # a host without a disk of its own, after a restart
    again = MapService(store, reg["tmp"] / "maps")
    assert again.refresh() is None and entries() == n
    assert {p.relative_to(gdir): p.read_bytes() for p in gdir.rglob("*") if p.is_file()} == before
    assert again.refresh() is None and entries() == n   # and nothing more on the next look
    got = via_hosts(reg, fingerprint(builds["release"]))
    assert got["verdict"]["decision"] == "deny" and got["generation"] == first["generation"]

    # when the registry did change while the files were gone, a new generation is built and logged as usual
    shutil.rmtree(reg["tmp"] / "maps")
    register(reg, builds, "debug_O0", "Another Build")
    later = MapService(store, reg["tmp"] / "maps")
    made = later.refresh()
    assert made is not None and made["generation"] == first["generation"] + 1 and entries() == n + 1


def test_a_new_token_key_takes_effect_at_once_everywhere(reg, builds, tmp_path):
    from grantstamp_server import admin

    register(reg, builds)
    reg["maps"].refresh(force=True)
    b = fingerprint(builds["release"])
    host = _full_copy(reg, tmp_path / "host")
    assert via_hosts(reg, b, hosts=host, log=host, use_last_seen=False)["verdict"]["decision"] == "deny"
    # the operator rotates the key from the command line, while the web server keeps running
    app = reg["app"]
    admin.map_command(app.state.store, app.state.settings, "rotate-map-key", out=str(reg["tmp"] / "maps"))
    assert via_hosts(reg, b)["verdict"]["decision"] == "deny"           # no stale key in the web server
    with pytest.raises(checkmap.MapError, match="rotated"):
        via_hosts(reg, b, hosts=host, log=host, use_last_seen=False)     # a copy made with the old key


def test_the_map_route_serves_map_files_and_nothing_else(reg, builds, tmp_path):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    gen = json.loads(http.get("/map/latest.json").text)["generation"]
    notice = json.loads(http.get(f"/map/{gen}/notice.json").text)
    size = notice["map"]["size"]
    assert http.get(f"/map/{gen}/" + tlog.tile_path(0, 0, tlog.tile_width(0, 0, size))).status_code == 200
    secret = tmp_path / "secret.txt"
    secret.write_text("not a map file")
    for path in (f"/map/{gen}/{secret}", f"/map/{gen}//etc/passwd", f"/map/{gen}/%2e%2e/r.db",
                 f"/map/{gen}/tile/00/000", f"/map/{gen}/tile/0/000.p/0", "/map/0/notice.json",
                 f"/map/{gen}/notice.json.bak", f"/map/{gen}/tile/\u0661/000"):
        r = http.get(path)
        assert r.status_code == 404 and b"not a map file" not in r.content, path


def test_a_mirror_copies_only_the_bytes_it_checked_under_the_right_number(reg, builds, tmp_path):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    seen = {}

    class Flip(mirror.Source):          # honest the first time, other bytes after that
        def get(self, path, *, first_only=False):
            data = super().get(path, first_only=first_only)
            seen[path] = seen.get(path, 0) + 1
            if seen[path] > 1 and path.endswith("stamps.json"):
                return b'{"stamp_x":{}}'
            return data
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=http), policy_of(reg))
    view = checkmap.open_map(opened, Flip("http://testserver", http=http))
    dest = tmp_path / "copy"
    checkmap.copy_generation(view, dest)
    gen = view.generation
    assert (dest / "map" / str(gen) / "stamps.json").read_bytes() == http.get(f"/map/{gen}/stamps.json").content
    # a host that serves the current map under another number is refused
    d, gen = _copy_host(reg, tmp_path, "renumbered")
    shutil.move(str(d / "map" / str(gen)), str(d / "map" / str(gen + 5)))
    (d / "map" / "latest.json").write_text(json.dumps({"generation": gen + 5}))
    with pytest.raises(checkmap.MapError, match="generation number"):
        via_hosts(reg, fingerprint(builds["release"]), hosts=mirror.Source(str(d)))


def test_exact_hashes_cost_what_a_check_costs_and_the_answer_names_the_current_map(reg, builds):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    gen = json.loads(http.get("/map/latest.json").text)["generation"]
    ans = http.post("/v1/tokens", json={"strings": ["%016x" % 1]}).json()
    assert ans["generation"] == gen and ans["key_id"] == json.loads(http.get(f"/map/{gen}/notice.json").text)["key_id"]
    assert http.post("/v1/tokens", json={"exact": ["%064x" % i for i in range(2500)]}).status_code == 429


def test_the_web_server_refuses_a_map_too_big_to_build_before_loading_it_and_keeps_two(reg, builds):
    from grantstamp_server.nodemap import MapService

    register(reg, builds)
    small = MapService(reg["app"].state.store, reg["tmp"] / "small", limit=10)
    with pytest.raises(RuntimeError, match="more than 10"):
        small.refresh(force=True)
    for _ in range(3):
        reg["maps"].refresh(force=True)
    kept = sorted(int(p.name) for p in (reg["tmp"] / "maps").iterdir() if p.name.isdigit())
    assert len(kept) == 2 and kept[1] == kept[0] + 1


def test_a_check_fetches_a_small_map_whole(reg, builds, monkeypatch):
    # A host learns nothing from which bundles a check fetches: while the map is small, every check fetches all of
    # them, in order, whatever it holds.
    import random
    register(reg, builds)
    rnd = random.Random(7)                                                 # enough tokens for a few bundles
    text = ["\n".join(f"line {rnd.randrange(10**12)} of the notes" for _ in range(300)).encode() for _ in range(4)]
    reg["owner"]["client"].register({"files": [entry_from_bytes(t, f"notes{i}.txt") for i, t in enumerate(text)]},
                                    title="Notes", policy=POLICY)
    notice = reg["maps"].refresh(force=True)
    bundles = (notice["map"]["size"] + 255) // 256
    assert 1 < bundles <= checkmap.WHOLE_MAP_BUNDLES

    def fetched(bundle):
        got, real = [], mirror.Source.get

        def get(self, path, **kw):
            if "/tile/entries/" in path:
                got.append(path)
            return real(self, path, **kw)
        with monkeypatch.context() as m:
            m.setattr(mirror.Source, "get", get)
            via_hosts(reg, bundle, use_last_seen=False)
        return got
    near = fetched(fingerprint(builds["release"]))
    far = fetched({"files": [entry_from_bytes(b"nothing like the game at all, " * 30, "x.txt")]})
    assert near == far and len(near) == bundles                            # the same parts, for any file
    monkeypatch.setattr(checkmap, "WHOLE_MAP_BUNDLES", 1)                  # a large map: only what is needed
    assert len(fetched({"files": [entry_from_bytes(b"nothing like the game at all, " * 30, "x.txt")]})) < bundles


def test_a_beacon_makes_no_new_map_and_a_change_does(reg, builds):
    from grantstamp_server.beacons import KIND as BEACON
    register(reg, builds)
    maps, store = reg["maps"], reg["app"].state.store
    first = maps.refresh(force=True)
    store.log_append(BEACON, "0" * 64, {"height": 800000})   # what the hourly Bitcoin beacon logs
    assert not maps.needs_build()                          # before 0.6.8, every beacon made a new generation
    register(reg, builds, "debug_O0", "Starfall Courier Debug")
    assert maps.needs_build()
    assert maps.refresh(force=True)["generation"] == first["generation"] + 1


def test_a_host_one_generation_ahead_of_the_log_is_still_used(reg, builds):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=http), policy_of(reg))   # the log a check trusts
    register(reg, builds, "debug_O0", "Starfall Courier Debug")
    newer = reg["maps"].refresh(force=True)                 # logged, but after the log the check trusts
    assert json.loads(http.get("/map/latest.json").text)["generation"] == newer["generation"]
    view = checkmap.open_map(opened, mirror.Source("http://testserver", http=http))
    assert view.generation == newer["generation"] - 1      # the one the trusted log names, which the host keeps



def test_a_mirror_fetches_a_map_from_the_registry_once_and_then_from_its_own_copy(reg, builds, tmp_path):
    """0.6.10: every run fetched the whole map from the registry again, against its allowance of outbound traffic."""
    register(reg, builds)
    reg["maps"].refresh(force=True)
    http = reg["http"]
    asked = []
    real = http.send

    def counting(request, *a, **kw):   # every request goes through here, streamed or not
        asked.append(str(request.url))
        return real(request, *a, **kw)

    http.send = counting
    first = tmp_path / "first"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), first, policy_of(reg),
                      registry="http://testserver", audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["map_files_written"] > 0
    map_files = [u for u in asked if "/map/" in u and not u.endswith("/map/latest.json")]
    assert map_files                                               # the first run takes the new map from the registry
    asked.clear()
    second = tmp_path / "second"                                   # the next run starts empty, as a kit's run does
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), second, policy_of(reg), also=[str(first)],
                      registry="http://testserver", audit_record=mirror.record_problems)
    files = lambda d: {p.relative_to(d): p.read_bytes() for p in (d / "map").rglob("*") if p.is_file()}   # noqa: E731
    assert rep["problems"] == [] and rep["map_files_written"] > 0 and files(second) == files(first)
    assert [u for u in asked if "/map/" in u] == ["http://testserver/map/latest.json"]   # only which one is newest
    got = via_hosts(reg, fingerprint(builds["release"]), hosts=mirror.Source(str(second)))
    assert got["verdict"]["decision"] == "deny"
    # a published copy that fails a check is read again from the registry
    gen = json.loads(http.get("/map/latest.json").text)["generation"]
    broken = tmp_path / "broken"
    shutil.copytree(first, broken)
    victim = next(p for p in (broken / "map" / str(gen)).iterdir() if p.name == "index.json")
    victim.write_text("[]")
    third = tmp_path / "third"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), third, policy_of(reg), also=[str(broken)],
                      registry="http://testserver", audit_record=mirror.record_problems)
    assert rep["problems"] == [] and json.loads((third / "map" / str(gen) / "index.json").read_text()) != []
    http.send = real
