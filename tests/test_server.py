import json
import os

import pytest

from conftest import make_client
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
    assert exact["verdict"]["band"] == "exact" and exact["verdict"]["decision"] == "deny"
    assert exact["verdict"]["stamp"] == stamp["id"]
    assert exact["matches"][0]["owner"]["verified"]
    assert "evidence" not in exact["matches"][0]  # anonymous callers get coarse answers
    for name in ("stripped", "debug_O0", "size_Os") + (("clang_O3",) if "clang_O3" in builds else ()):
        res = anon.check(fingerprint(builds[name]), use="port")
        assert res["verdict"]["band"] in ("high", "exact"), (name, res["verdict"])
        assert res["verdict"]["decision"] == "deny"


def test_unrelated_binaries_do_not_match(registry, owner, builds):
    register_game(owner, builds)
    anon = make_client(registry)
    for p in ("/bin/ls", "/usr/bin/env", "/usr/bin/python3"):
        if os.path.exists(p):
            res = anon.check(fingerprint(os.path.realpath(p)), use="analyze")
            assert res["verdict"]["band"] == "none", (p, res["verdict"])


def test_policy_allows_analyze_and_purpose(registry, owner, builds):
    register_game(owner, builds)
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
    assert res["verdict"]["decision"] == "deny"
    # revocation
    jti = __import__("grantstamp.tokens", fromlist=["peek"]).peek(tok)["jti"]
    owner["client"].revoke(jti)
    res = anon.check(fingerprint(builds["stripped"]), use="port", license_tokens=[tok])
    assert res["verdict"]["decision"] == "deny"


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


def test_pages_files_status_and_stats_do_not_wake_a_sleeping_database(registry, monkeypatch):
    """Every page of the website asks for the status, and crawlers read the registry's copy of the site. None of
    that may wake a sleeping database. Only API and log requests run the sweep."""
    store, http = registry["app"].state.store, registry["http"]
    assert http.get("/v1/status").status_code == http.get("/v1/stats").status_code == 200   # taken while awake
    monkeypatch.setattr(store.db, "idle_seconds", lambda: 600.0)                            # then it sleeps
    calls = []
    monkeypatch.setattr(store, "lapse_overdue_notices", lambda: calls.append("sweep") or [])
    monkeypatch.setattr(store.db, "query", lambda *a, **k: calls.append("query") or [])
    for path, code in (("/healthz", 200), ("/", 200), ("/check", 200), ("/spec", 200), ("/assets/style.css", 200),
                       ("/docs/latest/", 200), ("/robots.txt", 200), ("/no-such-page", 404), ("/v1/status", 200),
                       ("/v1/stats", 200), ("/v1/docs", 200)):
        assert http.get(path).status_code == code, path
        assert http.head(path).status_code == code, path
    assert calls == []


def test_a_fresh_start_takes_the_snapshots(registry):
    """Right after a restart, before any job has called, a page view must not wake the database either."""
    cache = registry["app"].state.cache
    assert {"status:swept", "stats:swept"} <= set(cache)
    assert cache["status:swept"][1]["database"]["ok"] and "counted" in cache["stats:swept"][1]


def test_the_sweep_runs_only_for_the_api_and_the_log(registry, monkeypatch):
    app, http = registry["app"], registry["http"]
    swept = []
    for path in ("/v1/log/head", "/log/checkpoint", "/v1/status", "/v1/stats", "/", "/robots.txt", "/healthz"):
        monkeypatch.setattr(app.state.store, "lapse_overdue_notices", lambda p=path: swept.append(p) or [])
        app.state.cache.pop("sweep", None)       # the sweep runs at most once a minute
        http.get(path)
    assert swept == ["/v1/log/head", "/log/checkpoint"]


def test_status_and_stats_keep_a_snapshot_while_the_database_sleeps(registry, monkeypatch):
    """While the database sleeps, status and stats answer from the newest snapshot under 45 minutes old, and only
    an older one wakes it. While it is awake, they are as fresh as before: 10 and 30 seconds."""
    app, http = registry["app"], registry["http"]
    store, cache = app.state.store, app.state.cache
    cache.pop("status:swept")                     # start from these two answers alone: the sweep's come later
    cache.pop("stats:swept")
    status, stats = http.get("/v1/status").json(), http.get("/v1/stats").json()
    assert status["database"]["ok"] and status["database"]["checked"] and stats["counted"]
    asleep = {"now": True}
    monkeypatch.setattr(store.db, "idle_seconds", lambda: 600.0 if asleep["now"] else 1.0)
    reads = []
    real_query = store.db.query
    monkeypatch.setattr(store.db, "query", lambda *a, **k: reads.append(a[0]) or real_query(*a, **k))

    def age(seconds, *names):
        for name in names:
            made, value = cache[name]
            cache[name] = (made - seconds, value)

    # asleep, with snapshots 10 minutes old: the same answers, and the database is not touched
    age(600, "status", "stats")
    assert http.get("/v1/status").json()["database"] == status["database"]
    assert http.get("/v1/stats").json() == stats
    assert reads == []
    # asleep, with snapshots 46 minutes old: now the database is woken, once for each
    age(2160, "status", "stats")
    assert http.get("/v1/status").json()["database"]["checked"] >= status["database"]["checked"]
    assert http.get("/v1/stats").json()["counted"] >= stats["counted"]
    assert reads and http.get("/v1/status").status_code == 200
    # awake: an answer 5 seconds old is kept, one 11 seconds old is made again, as before
    asleep["now"] = False
    reads.clear()
    age(5, "status")
    http.get("/v1/status")
    assert reads == []
    age(6, "status")
    http.get("/v1/status")
    assert reads
    # the sweep takes its own snapshot while the database is awake. A sleeping database is answered from the
    # newer of the two, here the sweep's.
    cache.pop("sweep", None)
    http.get("/v1/log/head")
    assert {"status:swept", "stats:swept"} <= set(cache)
    made, value = cache["status"]
    cache["status"] = (made - 2000, {**value, "database": {**value["database"], "checked": 1}})
    made, value = cache["stats"]
    cache["stats"] = (made - 2000, {**value, "counted": 1})
    asleep["now"] = True
    reads.clear()
    assert http.get("/v1/status").json()["database"]["checked"] == cache["status:swept"][1]["database"]["checked"] > 1
    assert http.get("/v1/stats").json()["counted"] == cache["stats:swept"][1]["counted"] > 1
    assert reads == []
    # once both are older than 45 minutes, the database is woken
    age(2800, "status", "stats", "status:swept", "stats:swept")
    http.get("/v1/status")
    assert reads
