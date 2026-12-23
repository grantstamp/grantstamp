# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Checks answered by untrusted hosts from the blinded check map.

The registry's own answer is the reference. A host that changes, hides, adds or replays anything
must be caught, and the map must hold nothing a host could use to recognise a file by itself.
"""

import json
import shutil

import httpx
import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, confirm_origin, make_client
from grantstamp import checkmap, mirror, note, sealmap, tlog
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


def register(r, builds, name="release", title="Starfall Courier", listed=True, full=False, origin=True):
    """origin: an arbiter confirmed that the stamp's files come from its owner (0.7.2), so an exact copy denies,
    through the map as at the registry. These tests are about hosts and maps, which carry that too."""
    b = fingerprint(builds[name], Options() if full else Options(cap=REF_CAP))
    st = r["owner"]["client"].register(b, title=title, version="0.9.4", policy=POLICY, listed=listed)["stamp"]
    if origin:
        confirm_origin(r, st["id"])
    return st


def test_hosts_answer_as_the_registry_does(reg, builds):
    limits = reg["app"].state.settings.limits   # ten anonymous checks spend about 31 of the 30 tokens a minute holds,
    for name in limits:                         # so the last one passed or not by how long the others took
        limits[name] = 10 ** 6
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


def test_unlisted_stamps_registered_in_the_same_second_rank_alike_through_the_map(reg, builds, tmp_path):
    """A tie is broken by the entry that registered each stamp, which the map holds too: an unlisted stamp is
    named by an alias there, so an id would rank them one way at the registry and another way through the map."""
    store = reg["app"].state.store
    limits = reg["app"].state.settings.limits
    for name in limits:                                         # this test opens many accounts and checks often
        limits[name] = 10 ** 6
    for k in range(6):          # each pair ranks by chance without the entry: six pairs all agree 1 time in 64
        f = tmp_path / f"shared{k}.bin"
        f.write_bytes(bytes([65 + k]) * 4096)                    # an exact copy only: few features to look up
        b = fingerprint(f, Options(cap=REF_CAP))
        sids = []
        for who in ("A", "B"):
            c = make_client(reg, generate_key())
            c.create_owner(f"Owner {who}{k}", f"{who.lower()}{k}@example.com", None)
            sids.append(c.register(b, title="x", policy=POLICY, exclusive=False, listed=False)["stamp"]["id"])
        store.db.execute("UPDATE stamps SET created = ? WHERE id IN (?, ?)", (1_800_000_000, *sids))   # one second
        notice = reg["maps"].refresh(force=True)
        alias = {reg["maps"].key.alias(notice["epoch"], s_): s_ for s_ in sids}
        q = fingerprint(f)
        want = make_client(reg).check(q, use="port")
        got = via_hosts(reg, q)
        assert alias.get(got["verdict"]["stamp"]) == want["verdict"]["stamp"]
        assert [alias.get(m["stamp"]["id"]) for m in got["matches"]] == [m["stamp"]["id"] for m in want["matches"]]


def test_a_flood_beside_signed_only_files_never_stops_a_map_being_made(reg, builds):
    """A fingerprint counts for at most as many files as one map entry names, signed-only ones included."""
    from grantstamp_server.matching import MAX_HOLDERS

    store = reg["app"].state.store
    one = fingerprint(builds["release"], Options(cap=REF_CAP))["files"][0]
    reg["owner"]["client"].register({"files": [{**one, "path": f"copy{i}"} for i in range(MAX_HOLDERS)]},
                                    title="Flood", policy=POLICY, exclusive=False)
    c = make_client(reg, generate_key())
    oid = c.create_owner("Key Holder", "k@example.com", None)["owner"]["id"]
    sid = c.register({"files": [{**one, "path": "signed"}]}, title="Signed", policy=POLICY, exclusive=False)["stamp"]["id"]
    store.db.execute("UPDATE files SET cond_key = ? WHERE stamp_id = ?", ("ab" * 32, sid))   # as if signed-only
    store.add_codesign_key(oid, "ab" * 32, "Key Holder", None)
    assert reg["maps"].refresh(force=True)["format"] == "sealed3"


def test_the_map_holds_nothing_a_host_could_recognise_a_file_by(reg, builds):
    """A sealed map (0.7): a host sees tokens, sealed entries and sealed records, and nothing it could read."""
    listed = register(reg, builds)
    unlisted = register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    notice = reg["maps"].refresh(force=True)
    gdir = reg["tmp"] / "maps" / str(notice["generation"])
    blob = b"".join(p.read_bytes() for p in (reg["tmp"] / "maps").rglob("*") if p.is_file())
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    raw = [b["files"][0]["sha256"], *b["files"][0]["strings"]["h"][:200], *b["files"][0]["chunks"]["h"][:50]]
    assert not any(x.encode() in blob or bytes.fromhex(x) in blob for x in raw)   # no hash of the file, in any form
    for secret in (listed["id"], unlisted["id"], reg["owner"]["id"], "Starfall", "Unlisted Build", "licensing@",
                   "legal@starfall.example", "unlisted_"):
        assert secret.encode() not in blob, secret    # no stamps, owners, aliases, titles or contacts
    sealed = b"".join(p.read_bytes() for p in (reg["tmp"] / "maps").rglob("*") if p.is_file() and p.name != "notice.json")
    assert not any(word in sealed for word in (b"policy", b"owner", b"exclusive", b"status", b"port"))   # nor records
    assert sorted(p.name for p in gdir.iterdir() if p.is_file()) == ["files.bin", "index.json", "notice.json",
                                                                     "openings.json", "stamps.bin"]
    assert notice["format"] == "sealed3" and notice["stamps"] == 2 and notice["files"] >= 2
    # opening data (0.7): a head for each file and pages of leaf hashes, sealed, under names that say nothing, in
    # lengths of a few sizes, all listed in an index the notice covers
    week = reg["tmp"] / "maps" / sealmap.OPEN_DIR / str(notice["epoch"])
    held = {p.name: p.read_bytes() for p in week.iterdir()}
    index = sealmap.read_opening_index((gdir / sealmap.OPEN_DOC).read_bytes())
    assert sorted(held) == sorted(index) and len(held) > notice["files"]
    assert all(len(d) - sealmap.SEALED_EXTRA in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) for d in held.values())
    assert all(checkmap._sha(d) == "sha256:" + index[n][0] for n, d in held.items())
    assert len((gdir / "files.bin").read_bytes()) == notice["files"] * sealmap.FILE_SEALED_BYTES   # each one length
    # the unlisted stamp still matches, under its alias, once the file's own features open it
    got = via_hosts(reg, fingerprint(builds["debug_O0"]))
    assert any(m["stamp"]["id"].startswith("unlisted_") and m["band"] == "exact" for m in got["matches"])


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

    # a changed stamp record in stamps.bin
    d, gen = _copy_host(reg, tmp_path, "policy")
    f = d / "map" / str(gen) / "stamps.bin"
    data = bytearray(f.read_bytes())
    data[-20] ^= 1
    f.write_bytes(bytes(data))
    with pytest.raises(checkmap.MapError, match="stamps.bin"):
        via_hosts(reg, b, hosts=mirror.Source(str(d)))

    # a hidden match: a leaf removed from its bundle
    d, gen = _copy_host(reg, tmp_path, "hide")
    size = json.loads((d / "map" / str(gen) / "notice.json").read_text())["map"]["size"]
    bundle = d / "map" / str(gen) / tlog.tile_path("entries", 0, tlog.tile_width(0, 0, size))
    leaves = tlog.decode_bundle(bundle.read_bytes())
    bundle.write_bytes(tlog.encode_bundle(leaves[:-1]))
    with pytest.raises(checkmap.MapError):
        via_hosts(reg, b, hosts=mirror.Source(str(d)))

    # an added match: a leaf's sealed entry changed
    d, gen = _copy_host(reg, tmp_path, "add")
    size = json.loads((d / "map" / str(gen) / "notice.json").read_text())["map"]["size"]
    bundle = d / "map" / str(gen) / tlog.tile_path("entries", 0, tlog.tile_width(0, 0, size))
    leaves = tlog.decode_bundle(bundle.read_bytes())
    leaves[0] = leaves[0][:16] + bytes(len(leaves[0]) - 16)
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
    maps.key.generation += 1          # what a new GRANTSTAMP_TOKEN_KEY_GENERATION and a restart do
    maps.refresh(force=True)
    # a client with fresh tokens, pointed at the copy a host kept: nothing in it matches any more
    b = fingerprint(builds["release"])
    epoch = json.loads((kept / "map" / str(gen) / "notice.json").read_text())["epoch"]
    feats = checkmap.features(b)
    toks = checkmap.get_tokens("http://testserver", epoch, feats, reg["http"])
    stale = mirror.Source(str(kept))
    old_notice = json.loads(stale.get(f"map/{gen}/notice.json"))
    view = checkmap.MapView(gen, old_notice, [], [], json.loads(stale.get(f"map/{gen}/index.json")), stale,
                            tlog.TileTree(old_notice["map"]["size"], lambda p: stale.get(f"map/{gen}/{p}"),
                                          __import__("base64").b64decode(old_notice["map"]["root"])))
    assert view.lookup({t for layer in toks.values() for t in layer}) == {}


def test_the_token_service_counts_features(reg, builds):
    http = reg["http"]
    many = {"strings": ["%016x" % i for i in range(5000)]}
    codes = [http.post("/v1/tokens", json=many).status_code for _ in range(4)]
    assert codes[0] == 200 and 429 in codes                              # 30 a minute, 5,000 features cost 21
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


def test_a_new_token_key_comes_with_a_new_generation_in_the_settings(reg, builds, tmp_path):
    from grantstamp_server import admin

    register(reg, builds)
    reg["maps"].refresh(force=True)
    b = fingerprint(builds["release"])
    host = _full_copy(reg, tmp_path / "host")
    assert via_hosts(reg, b, hosts=host, log=host, use_last_seen=False)["verdict"]["decision"] == "deny"
    app = reg["app"]
    with pytest.raises(SystemExit, match="GRANTSTAMP_TOKEN_KEY_GENERATION"):   # the command says how, from 0.7
        admin.map_command(app.state.store, app.state.settings, "rotate-map-key", out=str(reg["tmp"] / "maps"))
    app.state.maps.key.generation += 1                                  # a new generation, and a restart
    reg["maps"].refresh(force=True)
    assert via_hosts(reg, b)["verdict"]["decision"] == "deny"           # no stale key in the web server
    with pytest.raises(checkmap.MapError, match="key other than the one the map was made with"):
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
        def get(self, path, *, first_only=False, **kw):
            data = super().get(path, first_only=first_only, **kw)
            seen[path] = seen.get(path, 0) + 1
            if seen[path] > 1 and path.endswith("stamps.bin"):
                return b"\0" * 64
            return data
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=http), policy_of(reg))
    view = checkmap.open_map(opened, Flip("http://testserver", http=http))
    dest = tmp_path / "copy"
    checkmap.copy_generation(view, dest)
    gen = view.generation
    assert (dest / "map" / str(gen) / "stamps.bin").read_bytes() == http.get(f"/map/{gen}/stamps.bin").content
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
    store = reg["app"].state.store
    small = MapService(store, reg["tmp"] / "small", limit=10)
    asked, real = [], store.db._raw_execute
    store.db._raw_execute = lambda sql, params: asked.append(sql) or real(sql, params)
    with pytest.raises(RuntimeError, match="more than 10, the most to build here"):
        small.refresh(force=True)
    store.db._raw_execute = real
    assert not any("sha256" in x or "FROM feats" in x for x in asked)   # it was weighed by the database alone
    for _ in range(3):
        reg["maps"].refresh(force=True)
    kept = sorted(int(p.name) for p in (reg["tmp"] / "maps").iterdir() if p.name.isdigit())
    assert len(kept) == 2 and kept[1] == kept[0] + 1


def test_a_registrys_operator_sets_how_large_a_map_its_server_builds(tmp_path):
    from grantstamp_server.nodemap import BUILD_LIMIT

    for limit, most in ((0, BUILD_LIMIT), (7, 7)):
        s = Settings(db_url=f"sqlite:///{tmp_path}/{limit}.db", public_url="http://testserver", dev=True,
                     map_enabled=True, map_dir=str(tmp_path / f"maps{limit}"), map_limit=limit)
        assert create_app(s).state.maps.limit == most


def test_a_maps_weight_counts_files_stamps_and_policies_besides_features(reg):
    """Files of a kilobyte or more get an entry each, and no quota counts them. A map of 150,000 files without a feature
    took 414 MB, where the limit saw none (0.7.8)."""
    from grantstamp_server.nodemap import (FEATURE_BYTES, FILE_WEIGHT, POLICY_CHARS, STAMP_WEIGHT, MapService,
                                           map_weight)

    c = make_client(reg, generate_key())
    oid = c.create_owner("Weigh")["owner"]["id"]
    store = reg["app"].state.store
    assert map_weight(store.db) == 0
    files = [{"path": f"f{i}", "sha256": "%064x" % (i + 1), "size": 4096} for i in range(40)]
    files[0]["chunks"] = {"s": 0, "h": ["%016x" % (j + 99) for j in range(12)]}
    sid = c.register({"files": files}, title="t", policy={"preset": "standard", "aipref": "a" * 1500})["stamp"]["id"]
    chars = len(store.db.one("SELECT policy FROM stamps")["policy"])
    weight = 12 + FILE_WEIGHT * 40 + STAMP_WEIGHT + chars // POLICY_CHARS
    assert map_weight(store.db) == weight and chars // POLICY_CHARS >= 10
    asked = []
    MapService(store, reg["tmp"] / "fits", limit=weight, need=asked.append).refresh(force=True)
    assert asked[0] == FEATURE_BYTES * weight   # before anything is read
    with pytest.raises(RuntimeError, match=f"as much as {weight} features do, more than {weight - 1}, "):
        MapService(store, reg["tmp"] / "not", limit=weight - 1).refresh(force=True)
    c.withdraw(sid)
    assert map_weight(store.db) == 0 and oid


# ---------------------------------------------------------------- blinded tokens (0.7)
def _key(r):
    return r["maps"].key.public


def test_blinded_tokens_are_the_tokens_the_map_holds(reg, builds, monkeypatch):
    from grantstamp_server.nodemap import epoch_of
    register(reg, builds)
    notice = reg["maps"].refresh(force=True)
    assert notice["tokens"]["key"] == _key(reg).hex()                    # the logged notice names the whole key
    b = fingerprint(builds["release"])
    feats = checkmap.features(b)
    plain = checkmap.ask_tokens("http://testserver", epoch_of(), feats, reg["http"])
    blind = checkmap.ask_tokens("http://testserver", epoch_of(), feats, reg["http"], token_key=_key(reg))
    assert blind["tokens"] == {layer: plain["tokens"][layer] for layer in feats}
    assert blind["key_id"] == plain["key_id"] == reg["maps"].key.key_id() and blind["generation"] == plain["generation"]
    monkeypatch.setattr(checkmap, "BLINDED_PER_CALL", 64)                # many small calls give the same tokens
    monkeypatch.setattr(checkmap, "PADDED_AT_LEAST", 2)
    assert checkmap.ask_tokens("http://testserver", epoch_of(), feats, reg["http"], token_key=_key(reg))["tokens"] \
        == blind["tokens"]
    monkeypatch.undo()
    sent, real_stream = [], reg["http"].stream

    def stream(method, url, **kw):   # a client reads the token service's answer as it comes, up to a limit
        if url.endswith("/v1/tokens"):
            sent.append(kw["json"])
        return real_stream(method, url, **kw)
    monkeypatch.setattr(reg["http"], "stream", stream)
    assert via_hosts(reg, b)["verdict"]["decision"] == "deny"              # a check blinds by itself, for a 0.7 map
    assert sent and all("blinded" in body and set(body) == {"epoch", "blinded"} for body in sent)


DEEP_LIST = "[" * 2_000 + "]" * 2_000


@pytest.mark.parametrize("answer,why", [
    ('{"tokens": {"exact": ["00"]}, "generation": %s}' % DEEP_LIST, "did not answer with an object"),
    ('{"tokens": {"exact": ["00"]}, "generation": 7.5}', "did not answer with an object"),
    ('{"tokens": {"exact": ["00"]}, "generation": "7"}', "something other than a number"),
    ('{"tokens": {"exact": ["00"]}, "generation": true}', "something other than a number"),
    ('{"tokens": {"exact": ["00"]}, "generation": [7]}', "something other than a number"),
    ("[1]", "did not answer with an object")], ids=["deep", "float", "text", "true", "list", "not an object"])
def test_a_token_answer_that_does_not_read_as_the_protocol_writes_it_is_refused(answer, why):
    """The token service's answer goes into a check's answer, which is printed and kept. One nested too deep, or
    with a number or text no digest takes, or a current map named by something other than a number, is refused."""
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=answer.encode())))
    with pytest.raises(checkmap.MapError, match=why):
        checkmap.ask_tokens("https://registry.test", 1, {"exact": ["ab" * 32]}, http)


def test_a_token_answer_is_read_no_further_than_an_answer_can_be(monkeypatch):
    body = b'{"tokens": {"exact": ["' + b"0" * 5_000 + b'"]}, "generation": 7}'
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body)))
    assert checkmap.ask_tokens("https://registry.test", 1, {"exact": ["ab" * 32]}, http)["generation"] == 7
    monkeypatch.setattr(checkmap, "TOKEN_ANSWER_LIMIT", 1_000)
    with pytest.raises(checkmap.MapError, match="more than an answer can be"):
        checkmap.ask_tokens("https://registry.test", 1, {"exact": ["ab" * 32]}, http)


def test_a_proof_reads_first_map_documents_one_at_a_time_when_a_page_is_too_long(monkeypatch):
    """No place has copied a generation's first-map document, and the registry's page of them is longer than a
    page can be read. The documents are asked for one at a time."""
    import types

    docs = {5: {"format": checkmap.FIRST_MAPS_FORMAT, "map_entry": 5, "uploads": [9], "pad": "a" * 600},
            7: {"format": checkmap.FIRST_MAPS_FORMAT, "map_entry": 7, "uploads": [9], "pad": "b" * 600}}
    asked = []

    def handler(request):
        if request.url.path != "/v1/log/first-maps":
            return httpx.Response(404)   # the registry keeps no copy as a file
        after, limit = int(request.url.params["after"]), int(request.url.params["limit"])
        asked.append(limit)
        page = [{"seq": n, "doc": docs[n]} for n in sorted(docs) if n > after][:limit]
        return httpx.Response(200, json={"first_maps": page})
    places = mirror.Source("https://registry.test", http=httpx.Client(transport=httpx.MockTransport(handler)))
    opened = types.SimpleNamespace(entries=lambda after=0: iter([{"seq": n, "kind": "map.generation", "digest": "x"}
                                                                 for n in (5, 7) if n > after]))
    monkeypatch.setattr(checkmap, "PAYLOADS_LIMIT", 1_000)   # two documents are longer: one is not
    got = [(m, d["pad"][0]) for m, _base, d in checkmap.first_map_copies(opened, places, 0)]
    assert got == [(5, "a"), (7, "b")] and asked[0] == checkmap.FIRST_MAPS_PAGE and 1 in asked, (got, asked)


def test_calls_are_planned_so_the_service_sees_only_powers_of_two():
    assert [checkmap.padded(n) for n in (0, 1, 2, 63, 64, 65, 1000, 4096, 4097, 65_536)] == \
        [64, 64, 64, 64, 64, 128, 1024, 4096, 8192, 65_536]
    assert checkmap.plan({"exact": 1, "chunks": 0}) == [{"exact": (0, 1, 64), "chunks": (0, 0, 64)}]
    big = checkmap.plan({"exact": 3, "winnow": 66_000})                  # padded to 131,072 first, then split
    assert big == [{"exact": (0, 3, 64)}, {"winnow": (0, 65_536, 65_536)}, {"winnow": (65_536, 66_000, 65_536)}]
    edge = checkmap.plan({"chunks": 32_769, "strings": 65_536, "exact": 1})
    assert edge == [{"chunks": (0, 32_769, 65_536)}, {"strings": (0, 65_536, 65_536)}, {"exact": (0, 1, 64)}]
    for counts in ({"a": 5, "b": 130, "c": 70}, {"a": 40_000, "b": 1, "c": 25_000, "d": 100_000}):
        calls = checkmap.plan(counts)
        assert all(sum(size for _, _, size in call.values()) <= checkmap.BLINDED_PER_CALL for call in calls)
        assert all(size & (size - 1) == 0 for call in calls for _, _, size in call.values())
        for layer, n in counts.items():                                  # every feature goes, once, in order
            spans = [call[layer][:2] for call in calls if layer in call]
            assert spans[0][0] == 0 and spans[-1][1] == n and all(a[1] == b[0] for a, b in zip(spans, spans[1:]))


def test_a_client_pads_each_layer_so_its_count_names_no_file(reg, builds, monkeypatch):
    from grantstamp_server.nodemap import epoch_of
    register(reg, builds)
    reg["maps"].refresh(force=True)
    feats = checkmap.features(fingerprint(builds["release"]))
    sent, real_stream = [], reg["http"].stream

    def stream(method, url, **kw):
        if url.endswith("/v1/tokens") and "blinded" in kw["json"]:
            sent.append({layer: len(v) for layer, v in kw["json"]["blinded"].items()})
        return real_stream(method, url, **kw)
    monkeypatch.setattr(reg["http"], "stream", stream)
    got = checkmap.ask_tokens("http://testserver", epoch_of(), feats, reg["http"], token_key=_key(reg))
    assert {layer: len(v) for layer, v in got["tokens"].items()} == {layer: len(v) for layer, v in feats.items()}
    assert {layer: n for call in sent for layer, n in call.items()} == {layer: checkmap.padded(len(v)) for layer, v in feats.items()}
    with pytest.raises(ValueError, match="power of two"):
        monkeypatch.setattr(checkmap, "BLINDED_PER_CALL", 100)
        checkmap.plan({"exact": 1})


def test_a_client_refuses_an_answer_it_cannot_check(reg, builds, monkeypatch):
    import grantstamp_server.app as appmod
    from grantstamp import oprf
    from grantstamp_server import nodemap
    register(reg, builds)
    reg["maps"].refresh(force=True)
    feats = checkmap.features(fingerprint(builds["release"]))
    epoch = nodemap.epoch_of()
    other = oprf.generate_key_pair()[1]
    with pytest.raises(checkmap.MapError, match="key other than the one the map was made with"):
        checkmap.ask_tokens("http://testserver", epoch, feats, reg["http"], token_key=other)
    with pytest.raises(checkmap.MapError, match="not one"):
        checkmap.ask_tokens("http://testserver", epoch, feats, reg["http"], token_key=b"\xff" * 32)

    class Other:                                                           # a service that uses another key,
        secret = oprf.generate_key_pair()[0]                               # though it names the right one
    monkeypatch.setattr(appmod, "blinded_for", lambda key, e, blinded: nodemap.blinded_for(Other, e, blinded))
    with pytest.raises(checkmap.MapError, match="does not hold"):
        checkmap.ask_tokens("http://testserver", epoch, feats, reg["http"], token_key=_key(reg))
    monkeypatch.undo()
    import httpx
    for body in ([1, 2], "text", None):                                    # an answer that is not an object
        fake = httpx.Client(transport=httpx.MockTransport(lambda req, body=body: httpx.Response(200, json=body)))
        with pytest.raises(checkmap.MapError, match="object"):
            checkmap.ask_tokens("http://fake", epoch, feats, fake, token_key=_key(reg))
        with pytest.raises(checkmap.MapError, match="object"):
            checkmap.ask_tokens("http://fake", epoch, feats, fake)


def test_the_token_service_refuses_blinded_input_it_cannot_use(reg, monkeypatch):
    from grantstamp_server import nodemap
    from grantstamp_server.nodemap import epoch_of
    monkeypatch.setattr(nodemap, "MAX_FEATURES", 3)                       # the cap, small enough to reach here
    http, epoch = reg["http"], epoch_of()
    good = checkmap.oprf.blind([b"\x00" * 8], b"x", _key(reg)).elements[0].hex()
    assert http.post("/v1/tokens", json={"epoch": epoch, "blinded": {"chunks": [good]}}).status_code == 200
    for blinded in ({}, [], "x", {"nolayer": [good]}, {"exact": []}, {"exact": [1]}, {"exact": ["zz"]},
                    {"exact": ["00" * 32]}, {"exact": ["ff" * 32]}, {"exact": [good] * 4}):
        assert http.post("/v1/tokens", json={"epoch": epoch, "blinded": blinded}).status_code == 400, blinded
    plain = {"strings": ["%016x" % i for i in range(4)]}                  # features as they are keep their own cap
    assert http.post("/v1/tokens", json={"epoch": epoch, **plain}).status_code == 200
    monkeypatch.setattr(nodemap, "MAX_PLAIN", 3)
    assert http.post("/v1/tokens", json={"epoch": epoch, **plain}).status_code == 400


def test_a_blinded_call_costs_what_the_same_features_cost_as_they_are(reg):
    from grantstamp_server.nodemap import epoch_of, price
    assert price({"exact": [0] * 50, "chunks": [0] * 250}) == price({"exact": [0] * 50, "winnow": [0] * 250}) == 3
    http, epoch = reg["http"], epoch_of()
    many = [checkmap.oprf.blind([b"\x00" * 8], b"x", _key(reg)).elements[0].hex()] * 5000   # 21 units each
    codes = [http.post("/v1/tokens", json={"epoch": epoch, "blinded": {"strings": many}}).status_code for _ in range(3)]
    assert codes[0] == 200 and 429 in codes                              # 30 a minute, as for features as they are


def test_a_busy_token_service_says_when_to_come_back(tmp_path, monkeypatch):
    import grantstamp_server.app as appmod
    monkeypatch.setattr(appmod, "TOKEN_SLOTS", 0)                         # every slot taken
    monkeypatch.setattr(appmod, "TOKEN_WAIT", 0.05)
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, map_enabled=True, map_dir=str(tmp_path / "map")))
    r = TestClient(app).post("/v1/tokens", json={"strings": ["%016x" % 1]})
    assert r.status_code == 503 and r.headers["retry-after"] == "15"
    with pytest.raises(ValueError, match="TOKEN_KEY_GENERATION"):
        create_app(Settings(db_url=f"sqlite:///{tmp_path}/z.db", public_url="http://testserver", dev=True,
                            require_identity=False, map_enabled=True, token_key_generation=0))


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
        got, real = [], mirror.Source._one   # each read of one place, however the reader goes through places

        def one(self, base, path, limit=None):
            if "/tile/entries/" in path:
                got.append(path)
            return real(self, base, path, limit)
        with monkeypatch.context() as m:
            m.setattr(mirror.Source, "_one", one)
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


def test_a_map_of_another_format_is_built_again(reg, builds, monkeypatch):
    """The ninth review: back on 0.7.5 after a rollback, a registry kept serving 0.7.4's sealed2 map until something
    new was logged, so checks through maps could not grade prose. A notice of another format asks for a new map."""
    from grantstamp import sealmap
    register(reg, builds)
    maps = reg["maps"]
    maps.refresh(force=True)
    assert not maps.needs_build()
    monkeypatch.setattr(sealmap, "FORMAT", "sealed-next")
    assert maps.needs_build()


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



def _poll(http, path, want=200, seconds=10.0):
    import time as time_

    end = time_.monotonic() + seconds
    while True:
        r = http.get(path)
        if r.status_code == want or time_.monotonic() > end:
            return r
        time_.sleep(0.05)


def test_after_a_restart_the_map_comes_back_with_no_other_work(reg, builds, monkeypatch):
    """0.7: map and token requests do not run the sweep. A registry that restarted brings its map back at start,
    and a map request nudges the map service when nothing is held. Neither builds a new generation."""
    register(reg, builds)
    first = reg["maps"].refresh(force=True)
    store = reg["app"].state.store
    count = lambda: store.db.one("SELECT COUNT(*) AS n FROM log WHERE kind = 'map.generation'")["n"]  # noqa: E731
    n = count()
    shutil.rmtree(reg["tmp"] / "maps")                             # a restart on a host without a disk of its own
    settings = reg["app"].state.settings
    again = create_app(settings, verifier=FakeVerifier())          # brings the map back at start
    monkeypatch.setattr(again.state, "database_sleeps", True)      # as on Postgres: map requests run no sweep
    http = TestClient(again)
    got = _poll(http, "/map/latest.json")
    assert got.status_code == 200 and got.json()["generation"] == first["generation"] and count() == n

    # nothing held again, and the files gone: a map request asks the map service to catch up
    shutil.rmtree(reg["tmp"] / "maps")
    again.state.maps._latest = None
    got = _poll(http, "/map/latest.json")
    assert got.status_code == 200 and got.json()["generation"] == first["generation"] and count() == n

    # a new epoch: the map held is of the last one, so a map request has the next one built
    from grantstamp_server import nodemap

    later = nodemap.epoch_of() + 1
    monkeypatch.setattr(nodemap, "epoch_of", lambda ts=None: later)
    again.state.maps._last_try = 0.0
    import time as time_

    end = time_.monotonic() + 10
    while json.loads(http.get("/map/latest.json").text)["generation"] == first["generation"] and time_.monotonic() < end:
        time_.sleep(0.05)
    assert json.loads(http.get(f"/map/{first['generation'] + 1}/notice.json").text)["epoch"] == later


def test_a_restore_after_a_domain_came_of_age_gives_the_same_map(reg, builds, monkeypatch):
    """A map's owners are read as of the time in its notice. So a domain that comes of age, which logs nothing,
    does not stop a restart from bringing back the same generation."""
    from grantstamp_server import store as store_mod

    register(reg, builds)
    store = reg["app"].state.store
    made_at = store_mod.now()
    store.db.execute("INSERT INTO domains (owner_id, domain, challenge, method, verified_at, created, registered_at) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)",            # verified, but new at the build: not counted yet
                     (reg["owner"]["id"], "starfall.example", "c", "dns", made_at - 60, made_at - 120,
                      made_at - store.domain_min_age + 3600))
    first = reg["maps"].refresh(force=True)
    later = made_at + 2 * 3600                                     # an hour after the build, it counts
    monkeypatch.setattr(store_mod, "now", lambda: later)
    assert store.owner_public(reg["owner"]["id"])["verified"] is True
    shutil.rmtree(reg["tmp"] / "maps")
    assert reg["maps"].restore() is not None and reg["maps"].latest()["notice"]["generation"] == first["generation"]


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
