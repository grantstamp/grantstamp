import json
import os

import pytest

from conftest import confirm_origin, make_client, sqlite_only
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, entry_from_bytes, fingerprint
from grantstamp.tokens import issue_license


def register_game(owner, builds, title="Starfall Courier"):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    return owner["client"].register(b, title=title, version="0.9.4",
                                    policy={"preset": "standard", "contact": "legal@starfall.example"})


def test_owner_domain_verification(registry, owner):
    pub = make_client(registry).owner(owner["id"])
    assert pub["verified"] and pub["verified_domains"] == ["starfall.example"]


def test_check_bands_for_recompiled_builds(registry, owner, builds):
    stamp = register_game(owner, builds)["stamp"]
    anon = make_client(registry)
    exact = anon.check(fingerprint(builds["release"]), use="port")
    assert exact["verdict"]["band"] == "exact" and exact["verdict"]["decision"] == "ask"   # nothing shows origin yet
    assert exact["matches"][0]["decision"]["via"] == "origin" and exact["matches"][0]["decision"]["owner_action"] == "deny"
    assert exact["verdict"]["stamp"] == stamp["id"]
    assert exact["matches"][0]["owner"]["verified"]
    assert "evidence" not in exact["matches"][0]  # anonymous callers get coarse answers
    confirm_origin(registry, stamp["id"])
    assert anon.check(fingerprint(builds["release"]), use="port")["verdict"]["decision"] == "deny"
    for name in ("stripped", "debug_O0", "size_Os") + (("clang_O3",) if "clang_O3" in builds else ()):
        res = anon.check(fingerprint(builds[name]), use="port")
        assert res["verdict"]["band"] in ("high", "exact"), (name, res["verdict"])
        assert res["verdict"]["decision"] == "ask"     # another build is another file: an arbiter confirmed none of it


def test_unrelated_binaries_do_not_match(registry, owner, builds):
    register_game(owner, builds)
    anon = make_client(registry)
    for p in ("/bin/ls", "/usr/bin/env", "/usr/bin/python3"):
        if os.path.exists(p):
            res = anon.check(fingerprint(os.path.realpath(p)), use="analyze")
            assert res["verdict"]["band"] == "none", (p, res["verdict"])


def test_policy_allows_analyze_and_purpose(registry, owner, builds):
    confirm_origin(registry, register_game(owner, builds)["stamp"]["id"])
    anon = make_client(registry)
    q = fingerprint(builds["release"])
    assert anon.check(q, use="analyze")["verdict"]["decision"] == "allow"
    res = anon.check(q, use="decompile", purpose="security-research")
    assert res["verdict"]["decision"] == "allow" and res["matches"][0]["decision"]["via"] == "purpose"
    # a purpose the owner accepts still cannot unlock a use it does not cover, such as porting
    res = anon.check(q, use="port", purpose="interoperability")
    assert res["verdict"]["decision"] == "deny" and res["matches"][0]["decision"]["purpose_covers_use"] is False
    assert "does not cover 'port'" in res["verdict"]["guidance"]
    desc = registry["http"].get("/.well-known/grantstamp").json()
    assert "purpose-scopes" in desc["features"] and desc["purpose_uses"]["interoperability"] == ["analyze", "decompile"]


def test_license_token_unblocks(registry, owner, builds):
    sid = register_game(owner, builds)["stamp"]["id"]
    tok = issue_license(owner["key"], owner_id=owner["id"], subject="PortCo", stamps=[sid], uses=["port"])
    anon = make_client(registry)
    res = anon.check(fingerprint(builds["stripped"]), use="port", license_tokens=[tok])
    assert res["verdict"]["decision"] == "allow"
    assert res["matches"][0]["decision"]["via"] == "license"
    # a token signed by someone else does not count
    forged = issue_license(generate_key(), owner_id=owner["id"], subject="Pirate", stamps=[sid], uses=["port"])
    res = anon.check(fingerprint(builds["stripped"]), use="port", license_tokens=[forged])
    assert res["verdict"]["decision"] == "ask" and res["matches"][0]["decision"]["owner_action"] == "deny"
    # revocation
    jti = __import__("grantstamp.tokens", fromlist=["peek"]).peek(tok)["jti"]
    owner["client"].revoke(jti)
    res = anon.check(fingerprint(builds["stripped"]), use="port", license_tokens=[tok])
    assert res["verdict"]["decision"] == "ask" and res["matches"][0]["decision"]["owner_action"] == "deny"


def test_owner_checking_own_content_is_allowed(registry, owner, builds):
    register_game(owner, builds)
    res = owner["client"].check(fingerprint(builds["release"]), use="port")
    assert res["verdict"]["decision"] == "allow" and res["matches"][0]["decision"]["via"] == "owner"
    assert "evidence" in res["matches"][0]


def test_conflicting_claim_is_rejected_at_the_door(registry, owner, builds):
    register_game(owner, builds)
    squatter = make_client(registry, generate_key())
    squatter.create_owner("Totally Real Studio")
    with pytest.raises(RegistryError) as e:
        squatter.register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="My Game")
    assert e.value.status == 409 and e.value.detail["existing"][0]["owner"]["name"] == "Starfall Studio"
    assert registry["http"].get("/v1/stats").json()["stamps"] == 1          # nothing conflicting was stored
    top = make_client(registry).check(fingerprint(builds["release"]), use="port")["matches"][0]
    assert top["owner"]["name"] == "Starfall Studio"

def test_alerts_and_probing(registry, owner, builds):
    sid = register_game(owner, builds)["stamp"]["id"]
    agent = make_client(registry, generate_key())
    agent.create_agent("Prober")
    full = fingerprint(builds["release"])
    agent.check(full, use="port")
    # near-miss probing: send a heavily reduced string set five times
    e = full["files"][0]
    hs = e["strings"]["h"]
    for i in range(6):
        noise = [os.urandom(8).hex() for _ in range(60)]
        mixed = sorted(set(hs[i:i + 15] + noise))
        weak = {**full, "files": [{**e, "sha256": f"{i:064x}", "chunks": None,
                                   "strings": {"s": 0, "n": len(mixed), "h": mixed}}]}
        res = agent.check(weak, use="port")
        assert res["verdict"]["band"] in ("low", "medium"), res["verdict"]
    kinds = {a["kind"] for a in owner["client"].alerts()["alerts"]}
    assert "match" in kinds and "probing" in kinds, kinds
    assert sid


def test_markers_and_manifest_claims(registry, owner, builds, tmp_path):
    from grantstamp import manifest

    sid = register_game(owner, builds)["stamp"]["id"]
    blob = b"random content " + f"GRANTSTAMP:1:{sid}".encode() + os.urandom(2000)
    res = make_client(registry).check({"files": [entry_from_bytes(blob, "x.bin")]}, use="modify")
    assert res["verdict"]["band"] == "medium" and res["verdict"]["stamp"] == sid
    d = tmp_path / "dist"
    d.mkdir()
    (d / "readme.txt").write_text("hello there, this is a small distribution\n")
    doc = manifest.build(owner["key"], stamp_id=sid, owner_id=owner["id"], owner_name="Starfall Studio",
                         registry="http://testserver", title="Starfall Courier")
    manifest.write(doc, d)
    from grantstamp.fingerprint.bundle import strip_for_query

    res = make_client(registry).check(strip_for_query(fingerprint(d)), use="modify")
    assert res["verdict"]["stamp"] == sid


def test_signature_required_and_tamper_rejected(registry, owner, builds):
    anon = make_client(registry)
    with pytest.raises(RegistryError) as ei:
        anon._request("POST", "/v1/stamps", {"title": "x", "bundle": {"files": []}}, sign=False)
    assert ei.value.status == 401
    from grantstamp.httpsig import sign_request

    body = json.dumps({"title": "x", "bundle": {"files": []}}).encode()
    h = sign_request("POST", "http://testserver/v1/stamps", body, owner["key"])
    tampered = body.replace(b'"x"', b'"y"')
    r = registry["http"].post("/v1/stamps", content=tampered, headers={**h, "content-type": "application/json"})
    assert r.status_code == 401


def test_transparency_log_verifies(registry, owner, builds):
    register_game(owner, builds)
    res = make_client(registry).verify_log()
    assert res["ok"] and res["entries"] >= 3


def test_range_lookup(registry, owner, builds):
    register_game(owner, builds)
    sha = fingerprint(builds["release"])["files"][0]["sha256"]
    anon = make_client(registry)
    assert anon.exact_range(sha)
    assert not anon.exact_range("0" * 64)


def test_the_lookup_by_first_digits_lists_what_is_claimed_and_says_when_it_does_not_list_all(registry, owner):
    """It names no file that carries no claim, and small files too, since a check can find those by their text. Where
    made-up hashes crowd an answer, it says so, and a client then says that it cannot tell. It never sends more of the
    hash (0.7.9)."""
    from grantstamp_server.store import Store

    def entry(sha, size=4096, **more):
        return {"path": sha[:9], "sha256": sha, "size": size, "kind": "text", **more}
    claimed, small, theirs, shipped, late = (f"abcde{c}" + "0" * 58 for c in "12349")
    signed = entry(theirs, kind="pe", signed_by={"key": "9" * 64, "publisher": "Someone Else"})
    owner["client"].register({"files": [entry(claimed), entry(small, 700), signed, entry(late)], "shipped": [shipped]},
                             title="Mine")
    owner["client"].register({"files": [entry(claimed)]}, title="Mine", version="2")
    anon, seen = make_client(registry), []
    real, ask = Store.exact_suffixes, anon._request
    anon._request = lambda method, path, **kw: seen.append(path) or ask(method, path, **kw)
    every = (claimed, small, theirs, shipped, late)
    assert [anon.exact_range(h) for h in every] == [True, True, False, False, True]
    assert anon.claimed_like("abcde") == {"suffixes": [h[5:] for h in (claimed, small, late)], "more": False}
    try:
        Store.exact_suffixes = lambda self, prefix: real(self, prefix, 2)
        assert anon.exact_range(claimed) and anon.exact_range(small)
        for h in (late, theirs):
            with pytest.raises(RegistryError, match="does not list all"):
                anon.exact_range(h)
    finally:
        Store.exact_suffixes = real
    assert set(seen) == {"/v1/range/abcde"}
    for prefix in ("abcd", "abcdef", "ABCDE", "abcdg"):
        assert registry["http"].get(f"/v1/range/{prefix}").status_code == 400


def test_odd_fields_in_a_check_are_ignored_or_refused_never_an_error(registry):
    http = registry["http"]
    base = {"path": "#0", "sha256": "ab" * 32, "size": 4096}
    for odd in ({"dhash": "zz" * 8}, {"markers": 5}, {"markers": "stamp_x"}, {"manifest_hint": 3},
                {"signed_by": "x"}, {"signed_by": {"key": 5}}, {"recipes": {"r": 5}}, {"strings": {"s": 1, "h": 5}}):
        r = http.post("/v1/check", json={"bundle": {"files": [{**base, **odd}]}, "use": "analyze"})
        assert r.status_code in (200, 400), (odd, r.status_code)
    for files in (5, None, "x", {"a": 1}):                       # not a list of files at all
        assert http.post("/v1/check", json={"bundle": {"files": files}, "use": "analyze"}).status_code == 400


def test_rate_limit_and_proof_of_work(registry, owner, builds):
    registry["settings"].limits["anonymous"] = 2
    app = registry["app"]
    # rebuild limiter-sensitive client: exhaust bucket then rely on PoW retry
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from fastapi.testclient import TestClient

    s = Settings(db_url=registry["settings"].db_url, public_url="http://testserver", dev=True, pow_bits=12)
    s.limits["anonymous"] = 2
    http = TestClient(create_app(s))
    from grantstamp.client import Client

    q = {"files": [entry_from_bytes(b"some content for a rate limit test, long enough" * 10, "a.txt")]}
    no_pow = Client("http://testserver", None, http=http, solve_pow=False)
    no_pow.check(q)
    no_pow.check(q)
    with pytest.raises(RegistryError) as ei:
        no_pow.check(q)
    assert ei.value.status == 429
    with_pow = Client("http://testserver", None, http=http, solve_pow=True)
    assert with_pow.check(q)["verdict"]["decision"] == "no-claim"
    assert app


def test_disputes_and_stamp_page(registry, owner, builds):
    sid = register_game(owner, builds)["stamp"]["id"]
    anon = make_client(registry)
    res = anon.dispute(sid, "Someone", "someone@example.com", "I think this is mine", ["https://example.com/proof"])
    assert res["status"] == "open"
    page = registry["http"].get(f"/s/{sid}")
    assert page.status_code == 200 and "Starfall Courier" in page.text and "Domain verified" in page.text
    assert registry["http"].get("/s/notanid").status_code == 404
    assert any(a["kind"] == "dispute" for a in owner["client"].alerts()["alerts"])


def test_webhook_delivery(registry, owner, builds, monkeypatch):
    sent = []
    import grantstamp_server.app as appmod

    monkeypatch.setattr(appmod, "post_webhook", lambda url, payload, headers, dev=False: sent.append(
        (url, payload, headers)) or True)
    owner["client"].set_webhook(owner["id"], "https://hooks.slack.example/T000", "slack")
    register_game(owner, builds)
    make_client(registry).check(fingerprint(builds["release"]), use="port")
    assert registry["app"].state.alerts.idle()
    assert sent and "text" in sent[0][1] and "Grantstamp-Signature" in sent[0][2]


def test_large_upload_is_split(registry, owner):
    files = [entry_from_bytes(os.urandom(64) + f"file number {i} with words".encode(), f"f{i}.bin")
             for i in range(2500)]
    res = owner["client"].register({"files": files}, title="Many files")
    assert res["stored"]["files"] == 2500 and res["stamp"]["files"] == 2500


def test_stats_count_checks(registry, owner, builds):
    register_game(owner, builds)
    anon = make_client(registry)
    anon.check(fingerprint(builds["release"]), use="analyze")
    anon.check({"files": [entry_from_bytes(b"unrelated content for stats test, long enough", "x.txt")]})
    st = anon.stats()
    assert st["checks_7d"] == 2 and st["matched_checks_7d"] == 1 and st["stamps"] == 1


def test_site_pages_served(registry):
    for path in ("/", "/check", "/spec", "/assets/style.css", "/.well-known/grantstamp", "/v1/stats"):
        assert registry["http"].get(path).status_code == 200, path


def test_head_is_answered_wherever_get_is(registry, owner, builds):
    """Uptime monitors send HEAD; it must not return 405."""
    http = registry["http"]
    sid = register_game(owner, builds)["stamp"]["id"]
    for path in ("/healthz", "/v1/stats", f"/v1/stamps/{sid}", f"/s/{sid}", "/robots.txt"):
        get, head = http.get(path), http.head(path)
        assert get.status_code == 200, path
        assert head.status_code == 200, path
        assert head.content == b"", path
        assert head.headers["content-type"] == get.headers["content-type"], path
    assert http.head("/v1/check").status_code == 405  # POST-only routes stay POST-only


def test_a_health_check_does_not_wake_the_database(registry, monkeypatch):
    """A free database is counted by the hour it is awake: the host's health checks and uptime monitors must not
    wake it. API and log requests still run the sweep, so lapses and alerts go out with the next real request."""
    store = registry["app"].state.store
    calls = []
    monkeypatch.setattr(store, "lapse_overdue_notices", lambda: calls.append("sweep") or [])
    monkeypatch.setattr(store.db, "query", lambda *a, **k: calls.append("query") or [])   # any read of the database
    monkeypatch.setattr(store.db, "one", lambda *a, **k: calls.append("query") or None)
    for _ in range(3):
        r = registry["http"].get("/healthz")
        assert r.status_code == 200 and r.json()["ok"]
    assert calls == []


def _age(cache, seconds, *names):
    """Make cached answers, or the time of the last real work, look older."""
    for name in names:
        if name in cache:
            made, value = cache[name]
            cache[name] = (made - seconds, value)


def _reads(store, monkeypatch) -> list:
    """Record every read of the database, and still make it."""
    reads, real = [], store.db.query
    monkeypatch.setattr(store.db, "query", lambda *a, **k: reads.append(a[0]) or real(*a, **k))
    return reads


SNAPSHOTS = ("status", "status:swept", "stats", "stats:swept")


def test_pages_files_status_and_stats_leave_a_sleeping_database_asleep(registry, monkeypatch):
    """Every page of the website asks for the status, and crawlers read the registry's copy of the site. With no
    real work in the last minute, none of that reads the database or runs the sweep."""
    app, http = registry["app"], registry["http"]
    monkeypatch.setattr(app.state, "database_sleeps", True)    # as on a hosted Postgres
    _age(app.state.cache, 120, "work")                         # the last real work was the start, 2 minutes ago
    calls = []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda: calls.append("sweep") or [])
    monkeypatch.setattr(app.state.store.db, "query", lambda *a, **k: calls.append("query") or [])
    for path, code in (("/healthz", 200), ("/", 200), ("/check", 200), ("/spec", 200), ("/assets/style.css", 200),
                       ("/docs/latest/", 200), ("/robots.txt", 200), ("/no-such-page", 404), ("/v1/status", 200),
                       ("/v1/stats", 200), ("/v1/docs", 200), ("/v1/openapi.json", 200)):
        assert http.get(path).status_code == code, path
        assert http.head(path).status_code == code, path
    assert calls == []


def test_an_open_status_page_does_not_keep_the_database_awake(registry, monkeypatch):
    """The status page asks every minute. Within a minute of real work it may read the database. After that it
    answers from the snapshot, until the snapshot is 45 minutes old. Its own reads never count as work."""
    app, http = registry["app"], registry["http"]
    cache = app.state.cache
    monkeypatch.setattr(app.state, "database_sleeps", True)
    http.get("/v1/log/head")                                   # real work, and a sweep with new snapshots
    reads = _reads(app.state.store, monkeypatch)
    _age(cache, 11, "status")
    http.get("/v1/status")                                     # within a minute of work: as fresh as before
    assert reads
    work = cache["work"][0]
    for minute in range(1, 45):                                # then a poll every minute, for 44 minutes
        _age(cache, 60, "work", *SNAPSHOTS)
        reads.clear()
        assert http.get("/v1/status").status_code == http.get("/v1/stats").status_code == 200
        assert reads == [], minute
    assert abs(cache["work"][0] - (work - 44 * 60)) < 1e-6     # the polls never counted as work
    _age(cache, 60, "work", *SNAPSHOTS)                        # 45 minutes: the snapshot is too old
    http.get("/v1/status")
    assert reads
    assert abs(cache["work"][0] - (work - 45 * 60)) < 1e-6     # and even the read that woke it is not work


@sqlite_only
def test_with_sqlite_status_and_stats_are_as_fresh_as_before(registry, monkeypatch):
    """A database file never sleeps: status is kept 10 seconds and stats 30, however long ago the last work was."""
    app, http = registry["app"], registry["http"]
    cache = app.state.cache
    assert app.state.database_sleeps is False
    _age(cache, 3600, "work")
    http.get("/v1/status")
    http.get("/v1/stats")
    reads = _reads(app.state.store, monkeypatch)
    _age(cache, 9, "status")
    _age(cache, 29, "stats")
    http.get("/v1/status")
    http.get("/v1/stats")
    assert reads == []
    _age(cache, 2, "status")
    http.get("/v1/status")
    assert reads
    reads.clear()
    _age(cache, 2, "stats")
    http.get("/v1/stats")
    assert reads


def test_status_and_stats_keep_a_healthy_snapshot_while_the_database_sleeps(registry, monkeypatch):
    app, http = registry["app"], registry["http"]
    cache = app.state.cache
    monkeypatch.setattr(app.state, "database_sleeps", True)
    for name in ("status:swept", "stats:swept"):               # start from the two answers below alone
        cache.pop(name)
    status, stats = http.get("/v1/status").json(), http.get("/v1/stats").json()   # within a minute of the start
    reads = _reads(app.state.store, monkeypatch)
    with app.state.sweep_lock:                                 # keep the sweep out: it takes snapshots too
        _age(cache, 120, "work")
        # snapshots 10 minutes old: the same answers, and no read
        _age(cache, 600, "status", "stats")
        assert http.get("/v1/status").json()["database"] == status["database"]
        assert http.get("/v1/stats").json() == stats
        assert reads == []
        # snapshots 46 minutes old: each one wakes the database, and is made again
        _age(cache, 2160, "status", "stats")
        fresh = http.get("/v1/status").json()
        assert reads and fresh["database"]["ok"] and fresh["now"] - 5 <= fresh["database"]["checked"] <= fresh["now"]
        reads.clear()
        counted = http.get("/v1/stats").json()["counted"]
        assert reads and fresh["now"] - 5 <= counted
        # an unhealthy snapshot is never kept: the next read tries the database again
        reads.clear()
        _age(cache, 120, "work")
        made, value = cache["status"]
        cache["status"] = (made - 11, {**value, "database": {**value["database"], "ok": False}})   # past 10 seconds
        assert http.get("/v1/status").json()["ok"] and reads
        # the newest snapshot wins, here one the sweep took
        reads.clear()
        _age(cache, 120, "work")
        made, value = cache["status"]
        cache["status"] = (made - 600, {**value, "database": {**value["database"], "checked": 1}})
        cache["status:swept"] = (made - 300, {**value, "database": {**value["database"], "checked": 2}})
        assert http.get("/v1/status").json()["database"]["checked"] == 2 and reads == []


def test_a_read_that_wakes_the_database_also_runs_the_sweep(registry, monkeypatch):
    """So alerts and lapses still go out when the only visitor in a long while asks for the status."""
    app, http = registry["app"], registry["http"]
    cache = app.state.cache
    monkeypatch.setattr(app.state, "database_sleeps", True)
    swept = []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda: swept.append(1) or [])
    cache.pop("sweep", None)
    _age(cache, 3000, "work", *SNAPSHOTS)                      # quiet for 50 minutes
    http.get("/v1/status")
    assert swept == [1]


def test_a_fresh_start_takes_the_snapshots(registry):
    """Right after a restart, before any job has called, a page view must not wake the database either."""
    cache = registry["app"].state.cache
    assert {"work", "status:swept", "stats:swept"} <= set(cache)
    assert cache["status:swept"][1]["database"]["ok"] and "counted" in cache["stats:swept"][1]


def test_only_real_work_runs_the_sweep(registry, monkeypatch):
    app, http = registry["app"], registry["http"]
    monkeypatch.setattr(app.state, "database_sleeps", True)    # as on a hosted Postgres
    swept, worked = [], []
    for path in ("/v1/log/head", "/log/checkpoint", "/s/stamp_0000000000000000", "/map/latest.json", "/v1/status",
                 "/v1/stats", "/v1/docs", "/v1/openapi.json", "/map/1/notice.json", "/", "/robots.txt", "/healthz",
                 "/assets/style.css"):
        monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda p=path: swept.append(p) or [])
        app.state.cache.pop("sweep", None)       # the sweep runs at most once a minute
        _age(app.state.cache, 600, "work")
        before = app.state.cache["work"][0]
        http.get(path)
        if app.state.cache["work"][0] != before:
            worked.append(path)
    # the newest map comes from memory since 0.7, as tokens do: neither is work that wakes the database
    assert swept == worked == ["/v1/log/head", "/log/checkpoint", "/s/stamp_0000000000000000"]
    assert "Disallow: /log/" in http.get("/robots.txt").text


def test_one_sweep_at_a_time_and_no_request_waits_for_it(registry, monkeypatch):
    app, http = registry["app"], registry["http"]
    swept = []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda: swept.append(1) or [])
    app.state.cache.pop("sweep", None)
    with app.state.sweep_lock:                                 # a sweep is running already
        assert http.get("/v1/log/head").status_code == 200
    assert swept == []
    http.get("/v1/log/head")
    assert swept == [1]


@sqlite_only
def test_with_sqlite_every_request_but_a_health_check_sweeps(registry, monkeypatch):
    """A database file never sleeps, so a self-hosted registry without jobs still sends alerts with page views."""
    app, http = registry["app"], registry["http"]
    swept = []
    for path in ("/", "/robots.txt", "/v1/status", "/healthz"):
        monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda p=path: swept.append(p) or [])
        app.state.cache.pop("sweep", None)
        http.get(path)
    assert swept == ["/", "/robots.txt", "/v1/status"]


def test_the_sweep_runs_off_the_event_loop(registry, monkeypatch):
    """The sweep reads the database and counts stamps. On the event loop it would hold up every other request. It has
    a thread of its own, so the request that finds it due waits for no other's work (0.7.8)."""
    import threading
    app, http = registry["app"], registry["http"]
    where = []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices",
                        lambda: where.append(threading.current_thread().name) or [])
    app.state.cache.pop("sweep", None)
    http.get("/v1/log/head")
    assert len(where) == 1 and where[0].startswith("grantstamp-sweep")
    http.get("/v1/log/head")
    assert len(where) == 1   # not due again for a minute


def test_a_request_waits_for_the_sweeps_thread_only_where_it_finds_the_sweep_due(registry, monkeypatch):
    """Asked of every request, the sweep's one thread made each wait in its line for no sweep at all (eighteenth
    review). One that finds it done within the minute, or held by another, goes on, however busy that thread is."""
    import threading
    import time as t
    app, http = registry["app"], registry["http"]
    swept = []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda: swept.append(1) or [])
    app.state.cache.pop("sweep", None)
    http.get("/v1/log/head")
    assert swept == [1]                                        # done now
    go = threading.Event()
    app.state.sweep_thread.submit(go.wait, 20)                 # its thread at work for a while
    try:
        t0 = t.monotonic()
        assert http.get("/v1/log/head").status_code == 200 and t.monotonic() - t0 < 5
        app.state.cache.pop("sweep", None)                     # due again, but held where another runs it
        with app.state.sweep_lock:
            t0 = t.monotonic()
            assert http.get("/v1/log/head").status_code == 200 and t.monotonic() - t0 < 5
    finally:
        go.set()
    assert swept == [1]


def test_requests_that_find_the_sweep_due_while_it_runs_go_on_without_it(registry, monkeypatch):
    """Else a burst of requests that found it due at once waited for it, one after another, in its thread's line."""
    import threading
    import time as t
    app, http = registry["app"], registry["http"]
    started, go, calls = threading.Event(), threading.Event(), []

    def slow():
        calls.append(1)
        started.set()
        assert go.wait(20)
        return []
    monkeypatch.setattr(app.state.store, "lapse_overdue_notices", slow)
    app.state.cache.pop("sweep", None)
    first = threading.Thread(target=lambda: http.get("/v1/log/head"))
    first.start()
    try:
        assert started.wait(10)
        t0 = t.monotonic()
        assert http.get("/v1/log/head").status_code == 200 and t.monotonic() - t0 < 5   # without it
    finally:
        go.set()
    first.join(20)
    assert calls == [1]


def test_an_owners_page_reads_no_policy(registry, owner, monkeypatch):
    """The list of an owner's stamps is public, and says of each only what it is called and its status. It read every
    whole policy, of up to 25 KB each, for thousands of stamps (0.7.8)."""
    store = registry["app"].state.store
    c = owner["client"]
    sids = [c.register({"files": []}, title=f"t{i}", version="1", listed=i != 1)["stamp"]["id"] for i in range(3)]
    c.withdraw(sids[2])
    asked, real = [], store.db.query
    monkeypatch.setattr(store.db, "query", lambda sql, *a, **k: asked.append(sql) or real(sql, *a, **k))
    got = registry["http"].get(f"/v1/owners/{owner['id']}").json()
    assert got["stamps"] == [{"id": sids[0], "title": "t0", "version": "1", "status": "active"}]
    assert asked and not any("policy" in sql or "*" in sql.split(" FROM ")[0].replace("COUNT(*)", "")
                             for sql in asked), asked
