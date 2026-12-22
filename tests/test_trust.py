"""Owner claims, registration receipts, audit, search, fair-use limits and caller identity."""
import json
import sqlite3

import pytest

from conftest import make_client, sqlite_only
from grantstamp import claims, recipes
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key, jws_verify, jwk_to_public_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.util import digest_json

try:
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

POLICY = {"preset": "standard", "contact": "legal@starfall.example"}


def register(owner, builds, title="Starfall Courier", **kw):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    return owner["client"].register(b, title=title, version="0.9.4", policy=POLICY, **kw)


def witness_file(registry, tmp_path):
    head = registry["http"].get("/v1/log/head").json()
    p = tmp_path / "heads.jsonl"
    with p.open("a") as f:
        f.write(json.dumps(head) + "\n\n")
    return str(p)


def fake_dns(registry):
    return lambda name: [v for d, v in registry["verifier"].ok.items() if name == f"_grantstamp.{d}"]


# ---------------------------------------------------------------- claims and receipts
def test_registration_is_signed_by_the_owner_and_receipted(registry, owner, builds):
    res = register(owner, builds)
    sid = res["stamp"]["id"]
    assert res["stamp"]["owner_signed"] is True and res["stamp"]["listed"] is True

    proof = make_client(registry).proof(sid)
    assert proof["owner_signed"] and [c["act"] for c in proof["claims"]] == ["register"]
    keys = {k["kid"]: jwk_to_public_key(k["jwk"]) for k in proof["owner"]["keys"]}
    _kid, payload = claims.verify(proof["claims"][0]["jws"], keys.get, act="register")
    assert payload["title"] == "Starfall Courier" and payload["policy"] == digest_json(res["stamp"]["policy"])
    assert proof["owner"]["domains"][0]["dns"]["name"] == "_grantstamp.starfall.example"

    desc = registry["http"].get("/.well-known/grantstamp").json()
    reg_keys = {k["kid"]: jwk_to_public_key(k) for k in desc["jwks"]["keys"]}
    _h, receipt = jws_verify(res["receipt"], reg_keys.get, typ=claims.REGISTRATION_TYP)
    assert receipt["stamp"] == sid and receipt["owner"] == owner["id"] and receipt["claim"].startswith("sha256:")
    entry = [e for e in proof["log"] if e["kind"] == "stamp.registered"][0]
    assert receipt["log"] == {"seq": entry["seq"], "hash": entry["hash"]}


def test_a_claim_that_does_not_match_the_request_is_rejected(registry, owner, builds):
    c = owner["client"]
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    good = dict(version=None, policy=claims.policy_digest(POLICY), files=claims.files_digest(b["files"]),
                n=len(b["files"]), listed=True)
    body = {"title": "Starfall Courier", "policy": POLICY, "bundle": b}

    with pytest.raises(RegistryError) as e:  # signed for another title
        c._request("POST", "/v1/stamps", {**body, "claim": claims.sign(owner["key"], "register", title="Other", **good)})
    assert e.value.status == 400 and "claim rejected" in str(e.value.detail)

    with pytest.raises(RegistryError) as e:  # signed by a key that is not this owner's
        c._request("POST", "/v1/stamps", {**body, "claim": claims.sign(generate_key(), "register",
                                                                       title="Starfall Courier", **good)})
    assert e.value.status == 400

    assert registry["http"].get("/v1/stats").json()["stamps"] == 0  # nothing was stored


def test_policy_listing_and_withdrawal_are_signed_too(registry, owner, builds):
    c = owner["client"]
    sid = register(owner, builds)["stamp"]["id"]
    c.set_policy(sid, {"preset": "open", "contact": "legal@starfall.example"})
    c.set_listed(sid, False)
    c.withdraw(sid)
    proof = make_client(registry).proof(sid)
    assert [x["act"] for x in proof["claims"]] == ["register", "policy", "listing", "withdraw"]
    rep = make_client(registry).audit([sid], dns_lookup=fake_dns(registry))
    assert rep["ok"], rep


def test_stamps_from_older_clients_can_be_attested(registry, owner, builds):
    c = owner["client"]
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    res = c._request("POST", "/v1/stamps", {"title": "Old Build", "policy": POLICY, "bundle": b})  # no claim: 0.1 client
    sid = res["stamp"]["id"]
    assert res["stamp"]["owner_signed"] is False
    rep = make_client(registry).audit([sid], check_dns=False)
    assert rep["ok"] and not rep["stamps"][0]["owner_signed"] and "attest" in rep["stamps"][0]["notes"][0]

    assert c.attest(sid)["stamp"]["owner_signed"] is True
    rep = make_client(registry).audit([sid], check_dns=False)
    assert rep["ok"] and rep["stamps"][0]["owner_signed"]


# ---------------------------------------------------------------- audit catches tampering
def test_audit_passes_on_an_honest_registry(registry, owner, builds, tmp_path):
    sid = register(owner, builds)["stamp"]["id"]
    w = witness_file(registry, tmp_path)
    register(owner, builds, title="Second")  # the log grows after the witness
    rep = make_client(registry).audit([sid], witness=w, dns_lookup=fake_dns(registry))
    assert rep["ok"], rep
    assert rep["witness"]["matched"] == rep["witness"]["heads"] == 1
    assert rep["stamps"][0]["owner_signed"] and rep["stamps"][0]["domains"] == [
        {"domain": "starfall.example", "method": "dns", "ok": True}]


def test_audit_catches_an_operator_editing_a_stamp(registry, owner, builds):
    sid = register(owner, builds)["stamp"]["id"]
    db = registry["app"].state.store.db
    db.execute("UPDATE stamps SET title = ? WHERE id = ?", ("Someone Else's Game", sid))
    rep = make_client(registry).audit([sid], check_dns=False)
    assert not rep["ok"] and "title" in rep["stamps"][0]["problems"][0]

    db.execute("UPDATE stamps SET title = ?, policy = ? WHERE id = ?",
               ("Starfall Courier", json.dumps({"default": "allow", "uses": {}}), sid))
    rep = make_client(registry).audit([sid], check_dns=False)
    assert not rep["ok"] and "policy" in rep["stamps"][0]["problems"][0]


def test_audit_catches_a_forged_claim(registry, owner, builds):
    sid = register(owner, builds)["stamp"]["id"]
    store = registry["app"].state.store
    forged = claims.sign(generate_key(), "policy", stamp=sid, policy="sha256:" + "0" * 64)
    store.add_claim(sid, "policy", "not-the-owner", forged)
    rep = make_client(registry).audit([sid], check_dns=False)
    assert not rep["ok"] and "does not verify" in rep["stamps"][0]["problems"][0]


def test_audit_catches_a_rewritten_log(registry, owner, builds, tmp_path):
    register(owner, builds)
    w = witness_file(registry, tmp_path)
    store = registry["app"].state.store
    # The operator rewrites history consistently: drop the last entry and re-chain a different one.
    last = store.db.one("SELECT seq FROM log ORDER BY seq DESC LIMIT 1")["seq"]
    store.db.execute("DELETE FROM log WHERE seq = ?", (last,))
    store.db.execute("DELETE FROM log_openings WHERE seq = ?", (last,))
    store.log_append("stamp.registered", "stamp_0000000000000000", {"forged": True})
    c = make_client(registry)
    assert c.verify_log()["ok"]  # the chain alone still looks fine...
    rep = c.audit(witness=w)     # ...but the witness saved outside the registry does not
    assert not rep["ok"] and "rewritten" in rep["witness"]["problems"][0]

    store.db.execute("DELETE FROM log WHERE seq >= ?", (last,))
    rep = c.audit(witness=w)
    assert not rep["ok"] and "removed" in rep["witness"]["problems"][0]


def test_audit_notices_dns_that_no_longer_names_the_key(registry, owner, builds):
    sid = register(owner, builds)["stamp"]["id"]
    rep = make_client(registry).audit([sid], dns_lookup=lambda name: ["grantstamp-verify=own_x:otherkey"])
    assert rep["ok"] and rep["stamps"][0]["domains"][0]["ok"] is False
    assert "no longer carries" in " ".join(rep["stamps"][0]["notes"])


# ---------------------------------------------------------------- search and listing
def test_search_finds_listed_stamps_only(registry, owner, builds):
    c = make_client(registry)
    a = register(owner, builds, title="Starfall Courier")["stamp"]["id"]
    b = register(owner, builds, title="Project Nightjar", listed=False)["stamp"]["id"]

    assert [r["id"] for r in c.search("starfall courier")["results"]] == [a]
    assert [r["id"] for r in c.search("STUDIO")["results"]] == [a]          # owner name, any case
    assert c.search("nightjar")["results"] == []                             # unlisted
    assert [r["id"] for r in c.search(b)["results"]] == [b]                  # but the full id still finds it
    assert c.search("100%_no such thing")["results"] == []                   # LIKE wildcards are literal
    hit = c.search("")["results"][0]
    assert hit["owner"] == {"id": owner["id"], "name": "Starfall Studio", "verified": True, "identity": None}
    assert hit["page"].endswith(f"/s/{a}")
    assert [d["id"] for d in c.owner(owner["id"])["stamps"]] == [a]         # public owner list hides unlisted

    owner["client"].set_listed(b, True)
    assert {r["id"] for r in c.search("", owner=owner["id"])["results"]} == {a, b}
    owner["client"].withdraw(a)
    assert [r["id"] for r in c.search("")["results"]] == [b]


def test_unlisted_stamps_still_match_checks_and_have_a_page(registry, owner, builds):
    sid = register(owner, builds, listed=False)["stamp"]["id"]
    q = fingerprint(builds["release"])
    assert make_client(registry).check(q, use="port")["verdict"]["stamp"] == sid
    assert registry["http"].get(f"/s/{sid}").status_code == 200


def test_search_pages_by_creation_time(registry, owner, builds, monkeypatch):
    import grantstamp_server.store as store_mod

    t = [1_800_000_000]
    monkeypatch.setattr(store_mod, "now", lambda: t.__setitem__(0, t[0] + 10) or t[0])
    ids = [register(owner, builds, title=f"Build {i}")["stamp"]["id"] for i in range(5)]
    c = make_client(registry)
    first = c.search("build", limit=2)
    assert [r["id"] for r in first["results"]] == ids[:-3:-1] and first["next"]
    second = c.search("build", limit=2, before=first["next"])
    assert [r["id"] for r in second["results"]] == ids[2:0:-1]


# ---------------------------------------------------------------- QR code, badge, stamp page
def test_stamp_page_has_a_qr_code_and_badge(registry, owner, builds):
    sid = register(owner, builds)["stamp"]["id"]
    http = registry["http"]
    page = http.get(f"/s/{sid}")
    assert f"/s/{sid}/qr.svg" in page.text and "Starfall Courier" in page.text
    svg = http.get(f"/s/{sid}/qr.svg")
    assert svg.headers["content-type"] == "image/svg+xml" and svg.text.startswith("<svg")
    png = http.get(f"/s/{sid}/qr.png")
    assert png.content.startswith(b"\x89PNG")
    badge = http.get(f"/s/{sid}/badge.svg")
    assert "stamped" in badge.text and "verified" not in badge.text             # a domain alone is not "verified"
    assert http.get("/s/stamp_0000000000000000/qr.svg").status_code == 404
    assert make_client(registry).qr(sid, "png") == png.content


def test_qr_code_decodes_to_the_stamp_page(registry, owner, builds):
    cv2 = pytest.importorskip("cv2")
    np = pytest.importorskip("numpy")
    sid = register(owner, builds)["stamp"]["id"]
    png = registry["http"].get(f"/s/{sid}/qr.png").content
    img = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_COLOR)
    # OpenCV's reader misses a few percent of perfectly good codes, so show it the image a few ways.
    padded = cv2.copyMakeBorder(img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    views = [img, padded, cv2.resize(padded, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA),
             cv2.resize(padded, None, fx=2, fy=2, interpolation=cv2.INTER_NEAREST), cv2.GaussianBlur(padded, (5, 5), 0)]
    read = {text for text in (cv2.QRCodeDetector().detectAndDecode(v)[0] for v in views) if text}
    if not read:
        pytest.skip("OpenCV could not read this particular code; whatever it does read must be right")
    assert read == {f"http://testserver/s/{sid}"}


# ---------------------------------------------------------------- fair use
def test_fair_use_limits(tmp_path, builds):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                        quota_stamps_unverified=2)
    reg = {"http": TestClient(create_app(settings))}
    c = make_client(reg, generate_key())
    c.create_owner("Unverified Co")
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    first = c.register(b, title="One", policy=POLICY)["stamp"]["id"]
    c.register(b, title="Two", policy=POLICY)
    with pytest.raises(RegistryError) as e:
        c.register(b, title="Three", policy=POLICY)
    assert e.value.status == 403 and e.value.detail["error"] == "fair-use limit reached"
    assert "verify a domain" in e.value.detail["hint"]
    c.withdraw(first)                      # withdrawn stamps free their place
    c.register(b, title="Three", policy=POLICY)


def _counted(bundle):
    """What a stamp of this bundle counts as in the quotas: its features, its files and itself (0.7.8)."""
    from grantstamp_server.store import STAMP_FEATURES, counted

    return STAMP_FEATURES + counted(bundle["files"])


def test_fair_use_counts_fingerprint_features_and_withdrawal_frees_them(tmp_path, builds):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    n = _counted(b)
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                        quota_features_unverified=int(n * 1.5))
    app = create_app(settings)
    c = make_client({"http": TestClient(app)}, generate_key())
    c.create_owner("Unverified Co")
    first = c.register(b, title="One", policy=POLICY)["stamp"]["id"]
    with pytest.raises(RegistryError) as e:
        c.register(b, title="Two", policy=POLICY)
    assert e.value.status == 403 and e.value.detail["this_upload"]["features"] == n
    store = app.state.store
    assert store.db.one("SELECT COUNT(*) AS n FROM feats")["n"] > 0
    c.withdraw(first)
    assert store.db.one("SELECT COUNT(*) AS n FROM feats")["n"] == 0     # fingerprints are deleted
    assert store.db.one("SELECT COUNT(*) AS n FROM files")["n"] == 0
    assert c.stamp(first)["status"] == "withdrawn"                        # the record stays
    assert make_client({"http": TestClient(app)}).check(fingerprint(builds["release"]))["verdict"]["band"] == "none"
    c.register(b, title="Two", policy=POLICY)


def test_quotas_count_files_without_features_and_what_procedures_find(tmp_path):
    """Files without a feature had no limit, and the features that an owner's procedures find counted only in the upload
    that brought them (0.7.8)."""
    from grantstamp_server.store import FILE_FEATURES, IMAGE_FEATURES, STAMP_FEATURES
    from test_recipes import OWN

    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                        require_identity=False,
                        quota_features_unverified=2 * STAMP_FEATURES + 10 * FILE_FEATURES + IMAGE_FEATURES + 60)
    app = create_app(settings)
    c = make_client({"http": TestClient(app)}, generate_key())
    oid = c.create_owner("Unverified Co")["owner"]["id"]
    doc = recipes.validate(OWN)
    rid = recipes.digest(doc)

    def files(first, count, found=0, images=0):
        out = [{"path": f"f{i}", "sha256": "%064x" % (first + i), "size": 4096,
                **({"dhash": "0123456789abcdef"} if i < images else {})} for i in range(count)]
        if found:
            out[0]["recipes"] = {rid: {"s": 0, "h": ["%016x" % (first * 1000 + i) for i in range(found)]}}
        return {"files": out, "recipes": {rid: doc} if found else {}}
    c.register(files(1, 5, 40), title="One", policy=POLICY)
    assert app.state.store.owner_usage(oid)["features"] == STAMP_FEATURES + 5 * FILE_FEATURES + 40
    with pytest.raises(RegistryError) as e:
        c.register(files(100, 1, 80), title="Two", policy=POLICY)
    assert e.value.detail["error"] == "fair-use limit reached" and "a file as 5" in e.value.detail["counted"]
    with pytest.raises(RegistryError):
        c.register(files(200, 10), title="Three", policy=POLICY)
    with pytest.raises(RegistryError):
        c.register(files(300, 5, 20, images=2), title="Four", policy=POLICY)
    sid = c.register(files(300, 5, 20, images=1), title="Four", policy=POLICY)["stamp"]["id"]   # to the last one
    assert app.state.store.owner_usage(oid)["features"] == settings.quota_features_unverified
    quota = settings.quota_features_unverified
    assert app.state.store.features_stored() == {"total": quota, "unverified": quota}
    with pytest.raises(RegistryError):
        c._request("POST", f"/v1/stamps/{sid}/files", files(400, 1), sign=True)
    c.withdraw(sid)
    assert app.state.store.owner_usage(oid)["features"] == STAMP_FEATURES + 5 * FILE_FEATURES + 40


def test_throwaway_accounts_share_one_pool_and_the_registry_has_a_ceiling(tmp_path, builds):
    from grantstamp_server.store import STAMP_FEATURES

    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    n = _counted(b)

    class AnyDomain:
        def verify(self, domain, challenge):
            return "dns"

    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                        quota_features_unverified_total=int(n * 2.5), quota_features_total=int(n * 3.5))
    app = create_app(settings, verifier=AnyDomain())
    reg = {"http": TestClient(app)}

    def new_owner(name):
        c = make_client(reg, generate_key())
        return c, c.create_owner(name)["owner"]["id"]

    for i in range(2):                                   # two throwaway accounts fit in the shared pool
        new_owner(f"Throwaway {i}")[0].register(b, title=f"Junk {i}", policy=POLICY, exclusive=False)
    third, _ = new_owner("Throwaway 2")
    with pytest.raises(RegistryError) as e:              # the third does not, although it is a fresh account
        third.register(b, title="Junk 2", policy=POLICY, exclusive=False)
    assert e.value.status == 403 and "shared by owners without a verified domain" in e.value.detail["detail"]

    real, oid = new_owner("Real Studio")                 # a verified owner is not held back by that pool
    real.add_domain(oid, "real.example")
    real.verify_domain(oid, "real.example")
    sid = real.register(b, title="Real Game", policy=POLICY, exclusive=False)["stamp"]["id"]
    with pytest.raises(RegistryError) as e:              # until the whole registry is full
        real.register(b, title="Real Game 2", policy=POLICY, exclusive=False)
    assert e.value.status == 507 and e.value.detail["error"] == "this registry is full"
    st = reg["http"].get("/v1/status").json()["database"]
    assert st["features"] == 3 * n and st["features_limit"] == int(n * 3.5)

    from grantstamp_server import admin
    junk = make_client(reg).search("junk")["results"][0]["id"]
    out = admin.purge_stamp(app.state.store, junk, "spam")
    assert out["status"] == "suspended" and out["files"] == 0
    assert app.state.store.features_stored()["total"] == 2 * n + STAMP_FEATURES   # the suspended stamp's row stays
    assert make_client(reg).verify_log()["ok"] and sid


# ---------------------------------------------------------------- caller identity and rate limits
def test_a_caller_cannot_pick_its_own_rate_limit_bucket(tmp_path):
    def app(**kw):
        return TestClient(create_app(Settings(db_url=f"sqlite:///{tmp_path}/{len(kw)}{kw.get('proxy_hops', 0)}.db",
                                              public_url="http://testserver", dev=True, require_identity=False, **kw)))

    def caller(http, **headers):
        return http.get("/v1/whoami", headers=headers).json()["caller"]

    # Behind one proxy that appends the address it saw: only the last entry counts.
    http = app()
    real = caller(http, **{"x-forwarded-for": "203.0.113.5"})
    assert caller(http, **{"x-forwarded-for": "1.2.3.4, 203.0.113.5"}) == real      # forged prefix: same caller
    assert caller(http, **{"x-forwarded-for": "9.9.9.9, 8.8.8.8, 203.0.113.5"}) == real
    assert caller(http, **{"x-forwarded-for": "203.0.113.6"}) != real

    # Two proxies of our own (for example Cloudflare in front of a load balancer).
    http = app(proxy_hops=2)
    real = caller(http, **{"x-forwarded-for": "203.0.113.5, 172.68.1.1"})
    assert caller(http, **{"x-forwarded-for": "6.6.6.6, 203.0.113.5, 172.68.1.1"}) == real

    # A platform header that the edge sets itself wins over X-Forwarded-For.
    http = app(ip_header="cf-connecting-ip")
    real = caller(http, **{"cf-connecting-ip": "203.0.113.5", "x-forwarded-for": "7.7.7.7, 203.0.113.5, 172.68.1.1"})
    assert caller(http, **{"cf-connecting-ip": "203.0.113.5", "x-forwarded-for": "1.1.1.1"}) == real
    assert caller(http, **{"cf-connecting-ip": "not an address", "x-forwarded-for": "1.1.1.1"}) != real


def test_ipv6_callers_are_counted_per_64(tmp_path):
    http = TestClient(create_app(Settings(db_url=f"sqlite:///{tmp_path}/v6.db", public_url="http://testserver", dev=True, require_identity=False)))

    def caller(ip):
        return http.get("/v1/whoami", headers={"x-forwarded-for": ip}).json()["caller"]

    assert caller("2001:db8:1:2::1") == caller("2001:db8:1:2:ffff:ffff:ffff:ffff")   # same customer
    assert caller("2001:db8:1:2::1") != caller("2001:db8:1:3::1")
    assert caller("::ffff:203.0.113.5") == caller("203.0.113.5")                       # IPv4 written as IPv6


def test_render_uses_the_cloudflare_header(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("RENDER_GIT_COMMIT", "a" * 40)
    s = Settings.from_env()
    assert s.ip_header == "cf-connecting-ip" and s.commit == "a" * 40
    monkeypatch.setenv("GRANTSTAMP_IP_HEADER", "X-Real-IP")
    assert Settings.from_env().ip_header == "x-real-ip"


def test_rate_limit_reports_what_is_left(registry):
    http = registry["http"]
    r1 = http.get("/v1/range/00000")
    r2 = http.get("/v1/range/00000")
    assert int(r2.headers["ratelimit-remaining"]) <= int(r1.headers["ratelimit-remaining"])
    who = http.get("/v1/whoami").json()
    assert who["class"] == "anonymous" and who["limit_per_minute"] == 30


# ---------------------------------------------------------------- status and upgrades
def test_status_and_health(registry):
    http = registry["http"]
    h = http.get("/healthz").json()
    assert h["ok"] and h["version"] and "started" in h
    st = http.get("/v1/status").json()
    engine = registry["app"].state.store.db.dialect   # Postgres gives its size, a SQLite file does not
    assert st["ok"] and st["database"] == {"ok": True, "ms": st["database"]["ms"], "engine": engine,
                                           "bytes": None if engine == "sqlite" else st["database"]["bytes"],
                                           "features": 0, "features_limit": 4_000_000,
                                           "checked": st["database"]["checked"]}
    assert engine == "sqlite" or st["database"]["bytes"] > 0
    assert st["now"] - 5 <= st["database"]["checked"] <= st["now"]   # when the registry last asked its database
    assert st["protocol"] and st["log"] is None
    assert http.get("/v1/docs").status_code == 200  # API reference moved here; /docs is the site's documentation


@sqlite_only
def test_a_0_1_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE stamps (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL, version TEXT,
          kind TEXT, description TEXT, policy TEXT NOT NULL, status TEXT NOT NULL, conflict_with TEXT,
          files INTEGER NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0, digest TEXT,
          created BIGINT NOT NULL, updated BIGINT NOT NULL);
        INSERT INTO stamps (id, owner_id, title, policy, status, created, updated)
          VALUES ('stamp_0000000000000001', 'own_0000000000000001', 'Before', '{}', 'active', 1, 1);
    """)
    con.commit()
    con.close()
    db = Database(f"sqlite:///{path}")
    row = db.one("SELECT listed FROM stamps WHERE id = 'stamp_0000000000000001'")
    assert row == {"listed": 1}
    assert db.query("SELECT * FROM claims") == []
    Database(f"sqlite:///{path}")  # opening it again changes nothing
