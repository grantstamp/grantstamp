# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Beacons: the registry follows Bitcoin through sources it does not trust, and logs the newest block it knows
right before each upload and once an hour, with every header since the beacon before."""

import os
import threading
import time

import httpx
import pytest

from conftest import FakeVerifier, make_client
from grantstamp.bitcoin import Chain, HeaderError, check_beacon, links
from grantstamp.crypto import generate_key
from grantstamp.util import digest_json
from test_bitcoin import EASY, grow, mine

try:
    import grantstamp_server.app as appmod
    from grantstamp_server.beacons import Beacons
    from grantstamp_server.config import Settings
    from grantstamp_server.app import create_app
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    appmod = None

PIN = mine(None, int(time.time()) - 7200)   # recent: a beacon never names a block hours old


class Source:
    """An Esplora server, in memory: the blocks of one branch by height."""

    def __init__(self, blocks):
        self.blocks = dict(blocks)
        self.error: Exception | None = None

    def tip_height(self):
        if self.error:
            raise self.error
        return max(self.blocks)

    def page(self, height):
        return [(n, self.blocks[n]) for n in range(height - 9, height + 1) if n in self.blocks]


def branch(miner, start, n, tag=0):
    """n new blocks after start, by height."""
    return {miner.height(h.hash): h for h in grow(miner, start, n, tag=tag)}


@pytest.fixture()
def world(tmp_path, monkeypatch):
    if appmod is None:
        pytest.skip("grantstamp-server not installed")
    miner = Chain(PIN, 800, EASY)
    blocks = {800: PIN, **branch(miner, PIN, 12)}
    sources = {"http://a": Source(blocks), "http://b": Source(blocks)}
    clock = {"now": time.time()}
    made = []

    def factory(store, urls):
        bc = Beacons(store, urls, pin=(800, PIN.raw.hex()), params=EASY,
                     open_source=lambda u: sources[u], clock=lambda: clock["now"])
        bc.run = bc.tick                     # the tests run the sweep's work themselves, when they choose
        bc.tick = lambda: None
        made.append(bc)
        return bc

    monkeypatch.setattr(appmod, "Beacons", factory)
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                        require_identity=False, bitcoin_sources="http://a,http://b")
    verifier = FakeVerifier()
    http = TestClient(create_app(settings, verifier=verifier))
    key = generate_key()
    client = make_client({"http": http}, key)
    oid = client.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    verifier.ok["starfall.example"] = client.add_domain(oid, "starfall.example")["challenge"]
    client.verify_domain(oid, "starfall.example")
    return {"miner": miner, "blocks": blocks, "sources": sources, "clock": clock, "beacons": made[0], "http": http,
            "client": client, "store": made[0].store, "settings": settings}


def upload(world, tmp_path, name):
    from grantstamp.fingerprint import fingerprint
    f = tmp_path / name
    f.write_bytes(name.encode() * 4096)
    return world["client"].register(fingerprint(f), title=name, version="1",
                                    policy={"preset": "standard", "contact": "legal@starfall.example"})


def beacons_in_log(world):
    got = world["http"].get("/v1/bitcoin/beacons", params={"limit": 50}).json()["beacons"]
    for b in got:
        assert digest_json(b["payload"]) == b["digest"]          # what is served is what was logged
    return got


def kinds(world):
    return [e["kind"] for e in world["store"].log_entries(0, 5000)]


def test_the_first_beacon_starts_a_day_back_or_at_the_pin(world):
    world["beacons"].run()
    tip = world["blocks"][812]
    [b] = beacons_in_log(world)
    headers = check_beacon(b["payload"])
    assert b["payload"]["tip"] == tip.id and b["payload"]["height"] == 812
    assert headers == [world["blocks"][n] for n in range(800, 813)]
    assert world["store"].db.one("SELECT COUNT(*) AS n FROM btc_headers")["n"] == 13
    assert world["beacons"].report["http://a"] == {"new": 12} and world["beacons"].report["http://b"] == {"new": 0}
    world["beacons"].run()                                       # nothing new: no second beacon
    assert len(beacons_in_log(world)) == 1


def test_a_beacon_goes_right_before_each_upload_and_the_sweep_waits_an_hour(world, tmp_path):
    bc, clock = world["beacons"], world["clock"]
    bc.run()
    for src in world["sources"].values():
        src.blocks.update(branch(world["miner"], world["blocks"][812], 2))
    clock["now"] += 600
    bc.run()                                                     # new headers kept, but the last beacon is recent
    assert len(beacons_in_log(world)) == 1 and bc.chain().height(bc.chain().tip.hash) == 814
    upload(world, tmp_path, "first")
    log = kinds(world)
    assert log[-3:] == ["bitcoin.beacon", "stamp.registered", "stamp.commit"]   # right before the upload, and its
    #                                                               commitment in an entry of its own right after
    second = beacons_in_log(world)[-1]["payload"]
    assert check_beacon(second)[-1].id == bc.chain().tip.id
    assert check_beacon(second)[0].prev == world["blocks"][812].hash   # it starts after the last beacon's block
    assert len(check_beacon(second)) == 2
    upload(world, tmp_path, "second")                             # no new block: no new beacon
    assert kinds(world)[-2:] == ["stamp.registered", "stamp.commit"] and len(beacons_in_log(world)) == 2
    tip = bc.chain().tip
    for src in world["sources"].values():
        src.blocks.update(branch(world["miner"], tip, 1))
    clock["now"] += HOUR
    bc.run()                                                     # an hour on: the sweep logs one
    assert len(beacons_in_log(world)) == 3


HOUR = 3600


def test_after_a_reorganisation_the_next_beacon_starts_where_the_branches_part(world):
    bc, clock, miner = world["beacons"], world["clock"], world["miner"]
    bc.run()                                                     # names block 812
    fork = world["blocks"][810]
    heavier = branch(miner, fork, 4, tag=7)                       # 811 to 814 on another branch
    for src in world["sources"].values():
        src.blocks.update(heavier)
    clock["now"] += HOUR
    bc.run()
    first, second = (check_beacon(b["payload"]) for b in beacons_in_log(world))
    assert [h.hash for h in second] == [heavier[n].hash for n in range(811, 815)]
    assert second[0].prev == fork.hash and fork in first          # the point where they part is in a beacon
    links([*first[:first.index(fork) + 1], *second])


def test_a_source_that_fails_or_breaks_a_rule_is_passed_over(world):
    bc, sources = world["beacons"], world["sources"]
    sources["http://a"].error = httpx.ConnectError("no route")
    bad = dict(sources["http://b"].blocks)
    bad[813] = mine(bad[812], bad[812].time + 10, bad[812].bits, valid=False)   # no proof of work
    sources["http://b"].blocks = bad
    bc.run()
    assert "error" in bc.report["http://a"] and "proof of work" in bc.report["http://b"]["error"]
    assert bc.chain().height(bc.chain().tip.hash) == 812           # what was checked before the bad block stays
    assert bc.describe()["failing"] == ["http://a", "http://b"]
    good = Source({**world["blocks"], **branch(world["miner"], world["blocks"][812], 3)})
    behind = Source({n: h for n, h in world["blocks"].items() if n <= 805})
    sources["http://a"], sources["http://b"] = behind, good       # one source stays behind: the most work wins
    bc.refresh()
    assert bc.chain().height(bc.chain().tip.hash) == 815 and bc.describe()["failing"] == []


def test_a_source_that_puts_a_block_at_the_wrong_height_is_passed_over(world):
    bc, sources = world["beacons"], world["sources"]
    shifted = {n + 1: h for n, h in world["blocks"].items()}
    sources["http://a"] = Source(shifted)
    sources["http://b"].error = httpx.ReadTimeout("slow")
    bc.refresh()
    assert "height" in bc.report["http://a"]["error"]


def test_the_chain_survives_a_restart_and_must_hold_the_release_pin(world):
    bc = world["beacons"]
    bc.run()
    again = Beacons(world["store"], [], pin=(800, PIN.raw.hex()), params=EASY, clock=lambda: world["clock"]["now"])
    assert again.chain().tip == bc.chain().tip and not again.enabled   # read back, with no source
    on_chain = Beacons(world["store"], [], pin=(808, world["blocks"][808].raw.hex()), params=EASY)
    assert on_chain.holds_pin(on_chain.chain())
    other = Chain(PIN, 800, EASY)
    elsewhere = branch(other, PIN, 8, tag=9)[808]                  # a block at 808 on another branch
    off_chain = Beacons(world["store"], [], pin=(808, elsewhere.raw.hex()), params=EASY,
                        clock=lambda: world["clock"]["now"] + 2 * HOUR)
    assert not off_chain.holds_pin(off_chain.chain())
    for src in world["sources"].values():
        src.blocks.update(branch(world["miner"], world["blocks"][812], 1))
    off_chain.sources, off_chain._open_source = ["http://a"], lambda u: world["sources"][u]
    off_chain.tick()
    assert len(beacons_in_log(world)) == 1                         # no beacon from a chain without the pin


def test_an_upload_never_fails_for_a_beacon(world, tmp_path, monkeypatch):
    def broken(**_):
        raise HeaderError("broken")
    monkeypatch.setattr(world["beacons"], "log", broken)
    assert upload(world, tmp_path, "anyway")["stamp"]["id"]
    assert "bitcoin.beacon" not in kinds(world)


def test_the_sweep_logs_the_beacons(world):
    bc = world["beacons"]
    bc.tick = bc.run
    world["http"].app.state.cache.pop("beacons", None)             # the setup's requests ran it already
    world["http"].app.state.sweep()                                # as an API request would, at most once a minute
    for _ in range(100):
        if beacons_in_log(world):
            break
        time.sleep(0.05)
    assert beacons_in_log(world)[0]["payload"]["height"] == 812


def test_with_no_sources_there_are_no_beacons(registry):
    res = registry["http"].get("/v1/bitcoin/beacons").json()
    assert res == {"beacons": [], "bitcoin": None}


def test_the_environment_turns_beacons_on_by_default(monkeypatch):
    if appmod is None:
        pytest.skip("grantstamp-server not installed")
    from grantstamp_server.config import _sources
    assert _sources(None) == "https://mempool.space/api,https://blockstream.info/api"
    assert _sources("off") == "" and _sources(" https://x/api ") == "https://x/api"


def test_the_chain_lock_is_never_held_while_the_database_is_used(world, monkeypatch):
    """An upload logs its beacon inside its own transaction, which holds the database's lock. If the beacons held
    their own lock while they waited for the database, an upload and the sweep could wait for each other forever."""
    db = world["store"].db
    fresh = Beacons(world["store"], ["http://a"], pin=(800, PIN.raw.hex()), params=EASY,
                    open_source=lambda u: world["sources"][u], clock=lambda: world["clock"]["now"])
    held = []
    for name in ("one", "query", "execute", "transaction"):
        real = getattr(db, name)

        def wrapped(*a, _real=real, **k):
            held.append(fresh._lock.locked())
            return _real(*a, **k)
        monkeypatch.setattr(db, name, wrapped)
    fresh.chain()
    fresh.refresh()
    fresh.log()
    fresh.before_upload()
    assert held and not any(held)


class Undo(Exception):
    pass


@pytest.mark.parametrize("engine", ["sqlite", "postgres"])
def test_a_beacon_that_fails_rolls_back_only_itself(engine, tmp_path, monkeypatch):
    """On Postgres a failed statement aborts the whole transaction. The beacon runs under a savepoint, so the
    upload's own entry is still written."""
    if appmod is None:
        pytest.skip("grantstamp-server not installed")
    url = f"sqlite:///{tmp_path}/s.db" if engine == "sqlite" else os.environ.get("GRANTSTAMP_TEST_PG")
    if not url:
        pytest.skip("set GRANTSTAMP_TEST_PG to run this on Postgres")
    from grantstamp_server.db import Database
    from grantstamp_server.store import Store
    store = Store(Database(url))
    bc = Beacons(store, ["http://a"], pin=(800, PIN.raw.hex()), params=EASY)
    monkeypatch.setattr(bc, "log", lambda **_: store.db.execute("INSERT INTO no_such_table (x) VALUES (1)"))
    store.before_upload = bc.before_upload
    with pytest.raises(Undo):                                     # leave the shared database as it was
        with store.db.transaction():
            entry = store.log_append("stamp.files", "stm_beacon_test", {"files": "x"})
            assert store.db.one("SELECT kind FROM log WHERE seq = ?", (entry["seq"],))["kind"] == "stamp.files"
            raise Undo


def test_a_source_that_breaks_in_any_way_does_not_stop_the_others(world):
    bc, sources = world["beacons"], world["sources"]

    def hostile(height):
        raise OverflowError("cannot convert float infinity to integer")
    sources["http://a"].page = hostile
    sources["http://b"].blocks.update(branch(world["miner"], world["blocks"][812], 2))
    bc.run()
    assert "OverflowError" in bc.report["http://a"]["error"] and bc.report["http://b"] == {"new": 14}
    assert bc.chain().height(bc.chain().tip.hash) == 814 and len(beacons_in_log(world)) == 1


def test_a_first_read_inside_an_upload_that_rolls_back_loses_nothing(world):
    store = world["store"]
    fresh = Beacons(store, ["http://a"], pin=(800, PIN.raw.hex()), params=EASY,
                    open_source=lambda u: world["sources"][u], clock=lambda: world["clock"]["now"])
    with pytest.raises(Undo):
        with store.db.transaction():
            fresh.chain()                                         # reads, and writes nothing
            raise Undo
    fresh.refresh()                                               # stores the pin and the headers, in its own transaction
    rows = store.db.query("SELECT height FROM btc_headers ORDER BY height")
    assert [r["height"] for r in rows] == list(range(800, 813))
    again = Beacons(store, [], pin=(800, PIN.raw.hex()), params=EASY, clock=lambda: world["clock"]["now"])
    assert again.chain().tip == world["blocks"][812]


def test_a_process_catches_up_with_a_beacon_another_one_logged(world):
    bc, store, clock = world["beacons"], world["store"], world["clock"]
    bc.run()
    other = Beacons(store, ["http://a"], pin=(800, PIN.raw.hex()), params=EASY,
                    open_source=lambda u: world["sources"][u], clock=lambda: clock["now"])
    other.chain()                                                 # it read the headers up to 812
    tip = world["blocks"][812]
    for src in world["sources"].values():
        src.blocks.update(more := branch(world["miner"], tip, 2))
    clock["now"] += HOUR
    bc.run()                                                      # the first process logs 814
    assert other.log() is None and other.chain().tip == more[814]  # caught up from the database, nothing new to log
    for src in world["sources"].values():
        src.blocks.update(last := branch(world["miner"], more[814], 1))
    clock["now"] += HOUR
    other.run = Beacons.tick.__get__(other)
    other.run()
    headers = check_beacon(beacons_in_log(world)[-1]["payload"])
    assert headers == [last[815]] and headers[0].prev == more[814].hash


def test_an_upload_and_the_sweep_never_wait_for_each_other(world):
    bc, store, clock = world["beacons"], world["store"], world["clock"]
    bc.run()
    for src in world["sources"].values():
        src.blocks.update(branch(world["miner"], world["blocks"][812], 1))
    bc.refresh()
    clock["now"] += HOUR
    inside = threading.Event()

    def upload():
        with store.db.transaction():                              # as a request does
            inside.set()
            time.sleep(0.3)                                       # meanwhile the sweep asks for its beacon
            store.log_append("stamp.files", "stm_beacon_test", {"files": "x"})
    up = threading.Thread(target=upload, daemon=True)
    up.start()
    inside.wait(5)
    sweep = threading.Thread(target=lambda: bc.log(hourly=True), daemon=True)
    sweep.start()
    up.join(10)
    sweep.join(10)
    assert not up.is_alive() and not sweep.is_alive()
    assert kinds(world)[-2:] == ["bitcoin.beacon", "stamp.files"]


def test_a_newest_block_hours_old_is_not_named(world, caplog):
    bc, clock = world["beacons"], world["clock"]
    bc.run()
    for src in world["sources"].values():
        src.blocks.update(branch(world["miner"], world["blocks"][812], 1))
    clock["now"] += 8 * HOUR                                      # the sources stopped at a block hours old
    bc.run()
    assert len(beacons_in_log(world)) == 1 and "no beacon" in caplog.text


def test_anyone_may_feed_headers_and_each_is_checked(world):
    """A host that cannot reach the sources still follows Bitcoin: anyone may hand it headers. Each is checked like a
    source's, so a bad one is left out and counted, and nobody who feeds has to be trusted."""
    bc, http, clock = world["beacons"], world["http"], world["clock"]
    world["sources"]["http://a"].error = world["sources"]["http://b"].error = httpx.ConnectError("unreachable")
    bc.run()                                                      # its own sources fail: it knows only the pin
    assert bc.chain().tip == PIN and [b["payload"]["height"] for b in beacons_in_log(world)] == [800]
    clock["now"] += HOUR                                          # an hour on, the next beacon is due
    blocks = world["blocks"]
    bad = mine(blocks[812], blocks[812].time + 10, blocks[812].bits, valid=False)
    stray = mine(mine(None, 5), 15)                                # follows a block nobody knows
    sent = [blocks[n].raw.hex() for n in range(801, 813)] + [bad.raw.hex(), stray.raw.hex()]
    r = http.post("/v1/bitcoin/headers", json={"headers": sent})
    assert r.status_code == 200 and r.json()["added"] == 12 and r.json()["rejected"] == 2
    assert r.json()["tip"]["height"] == 812 and bc.chain().tip == blocks[812]
    first, b = beacons_in_log(world)                               # a beacon was due: the feed logged it
    assert b["payload"]["height"] == 812 and check_beacon(b["payload"])[0].prev == PIN.hash
    assert world["store"].db.one("SELECT COUNT(*) AS n FROM btc_headers")["n"] == 13
    assert http.post("/v1/bitcoin/headers", json={"headers": sent[:3]}).json()["added"] == 0   # known already
    for body in ({"headers": []}, {"headers": ["zz"]}, {"nothing": 1}, {"headers": ["00" * 80] * 2017},
                 {"headers": [1]}, {"headers": [None]}, {"headers": [[]]}, {"headers": [{}]}, [1], "x"):
        assert http.post("/v1/bitcoin/headers", json=body).status_code == 400
    deep = b"[" * 100_000 + b"]" * 100_000                          # nested too deep to read: refused, never a crash
    assert http.post("/v1/bitcoin/headers", content=deep, headers={"content-type": "application/json"}).status_code == 400
    assert http.post("/v1/bitcoin/headers", content=b" " * 400_001,
                     headers={"content-type": "application/json"}).status_code == 413


def test_a_signed_feed_counts_against_its_signers_limit(world):
    blocks = world["blocks"]
    said = world["client"]._request("POST", "/v1/bitcoin/headers", {"headers": [blocks[801].raw.hex()]}, sign=True)
    assert said["added"] == 1 and said["tip"]["height"] == 801


def test_a_refresh_between_a_feeds_store_and_its_merge_wedges_nothing(world, monkeypatch):
    bc, sources, blocks, miner = world["beacons"], world["sources"], world["blocks"], world["miner"]
    more = branch(miner, blocks[812], 3)                           # the sources reach 815
    for src in sources.values():
        src.blocks.update(more)
    real_store, state = bc._store, {"refreshed": None}

    def store(headers):                                           # the feed stored 801 to 812, and before it puts
        real_store(headers)                                       # them in use, a refresh stores and merges 813 to 815
        if state["refreshed"] is None:
            state["refreshed"] = 0
            state["refreshed"] = bc.refresh()
    monkeypatch.setattr(bc, "_store", store)
    said = bc.feed([blocks[n] for n in range(801, 813)])
    assert state["refreshed"] == 3 and said["added"] == 12 and bc.chain().tip == more[815]
    later = branch(miner, more[815], 1)
    for src in sources.values():
        src.blocks.update(later)
    bc.refresh()
    assert bc.chain().tip == later[816]                           # the next block comes in as usual


def test_after_a_restart_the_newest_block_shows_before_any_refresh(world):
    bc, http = world["beacons"], world["http"]
    bc.run()
    bc._chain, bc.report, bc.checked, bc._stored = None, {}, None, set()   # what a new process starts with
    said = http.get("/v1/bitcoin/beacons", params={"after": 1 << 62, "limit": 1}).json()["bitcoin"]
    assert said["tip"]["height"] == 812 and said["tip"]["id"] == world["blocks"][812].id
    assert said["tip"]["time"] == world["blocks"][812].time and said["pin"] == {"height": 800, "id": PIN.id}


def test_a_feed_that_comes_during_a_refresh_is_kept(world, monkeypatch):
    import grantstamp.bitcoin as bitcoin_mod
    bc, sources, blocks = world["beacons"], world["sources"], world["blocks"]
    behind = {n: h for n, h in blocks.items() if n <= 805}
    sources["http://a"], sources["http://b"] = Source(behind), Source(behind)
    real, fed = bitcoin_mod.follow, []

    def follow(chain, source, **kw):                              # a feed arrives while the refresh works on its copy
        if not fed:
            fed.append(bc.feed([blocks[n] for n in range(801, 813)]))
        return real(chain, source, **kw)
    monkeypatch.setattr(bitcoin_mod, "follow", follow)
    bc.refresh()
    assert fed and bc.chain().tip == blocks[812]                  # the refresh did not drop what the feed added


def test_feeding_a_registry_without_beacons(registry):
    assert registry["http"].post("/v1/bitcoin/headers", json={"headers": ["00" * 80]}).status_code == 404


def test_a_mirror_copies_each_beacons_headers_and_only_exact_copies(world, tmp_path):
    """0.7, Section 3: mirrors serve the whole chain of headers, so an order proof never needs the registry. They
    keep the payloads of a tile of entries in one file, and fetch from the registry only what no copy holds."""
    import json

    from grantstamp import mirror, note

    for name in ("one", "two", "three"):
        upload(world, tmp_path, name)
        world["sources"]["http://a"].blocks.update(branch(world["miner"], world["miner"].tip, 2))
        world["sources"]["http://b"].blocks = dict(world["sources"]["http://a"].blocks)
        world["beacons"].refresh()
    logged = beacons_in_log(world)
    assert len(logged) >= 3
    http = world["http"]
    commits = http.get("/v1/log/commits").json()["commits"]
    assert len(commits) == 3                                        # one for each upload, each in an entry of its own
    want = len(logged) + len(commits)
    policy = note.Policy.parse(http.get("/v1/log/policy").text)
    dest = tmp_path / "mirror"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), dest, policy, registry="http://testserver")
    assert rep["problems"] == [] and rep["payloads_written"] == want and rep["payloads_missing"] == 0
    held = json.loads((dest / "payloads" / "0.json").read_text())
    headers = []
    for b in logged:
        payload = held[str(b["seq"])]
        assert digest_json(payload) == b["digest"]
        headers += check_beacon(payload)
    links(headers)                                                  # the copies link up from the first to the last
    for c in commits:
        assert digest_json(held[str(c["seq"])]) == c["digest"] and held[str(c["seq"])]["upload"] < c["seq"]

    # a second mirror while the registry cannot give them: it takes them from the first one's files
    asked = []

    def relay(r):
        asked.append(r.url.path)
        if r.url.path in ("/v1/bitcoin/beacons", "/v1/log/commits"):
            return httpx.Response(503)
        return httpx.Response(200, content=http.get(r.url.path, params=dict(r.url.params)).content)
    down = httpx.Client(transport=httpx.MockTransport(relay))
    other = tmp_path / "other"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=down), other, policy, also=[str(dest)],
                      registry="http://testserver")
    assert rep["payloads_written"] == want and rep["payloads_missing"] == 0 and rep["problems"] == []
    assert "/v1/bitcoin/beacons" not in asked and "/v1/log/commits" not in asked   # a copy held them all

    # a place that serves a changed copy is passed over, and the run still succeeds, to try again later
    bad = tmp_path / "bad"
    changed = {k: {**v, "height": v["height"] + 1} if "height" in v else {**v, "upload": 1} for k, v in held.items()}
    (bad / "payloads").mkdir(parents=True, exist_ok=True)
    (bad / "payloads" / "0.json").write_text(json.dumps(changed))
    third = tmp_path / "third"
    rep = mirror.pull(mirror.Source("http://testserver/log", http=down), third, policy, also=[str(bad)],
                      registry="http://testserver")
    assert rep["payloads_written"] == 0 and rep["payloads_missing"] == want and rep["problems"] == []
    assert not (third / "payloads").exists()
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), third, policy, registry="http://testserver")
    assert rep["payloads_written"] == want and rep["payloads_missing"] == 0     # the next run catches up
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), third, policy, registry="http://testserver")
    assert rep["payloads_written"] == 0 and rep["payloads_missing"] == 0       # and then holds them
