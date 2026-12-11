"""A registry with a website (GRANTSTAMP_SITE_URL) shows no pages under its own name.

Stamp pages, the case form and every page of the site are on the website. The registry sends visitors there, to
the same path, and every link it hands out points there. Its API, log, QR codes and badges stay where they are.
Without a website, a self-hosted registry serves the site itself (test_site.py)."""

import pytest

from conftest import FakeVerifier, make_client
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint

SITE = "https://site.example"

try:
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings, _site_url
    from grantstamp_server.pages import notice_page, qr_png, qr_svg, site_chrome
except ImportError:  # the server is not installed
    create_app = None


@pytest.fixture()
def registry(tmp_path):
    if create_app is None:
        pytest.skip("grantstamp-server not installed (pip install -e ./server)")
    verifier = FakeVerifier()
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                        require_identity=False, site_url=SITE)
    app = create_app(settings, verifier=verifier)
    return {"app": app, "http": TestClient(app), "verifier": verifier, "settings": settings}


def _owner(registry, name="Starfall Studio", domain="starfall.example"):
    key = generate_key()
    c = make_client(registry, key)
    oid = c.create_owner(name, f"legal@{domain}", f"https://{domain}")["owner"]["id"]
    ch = c.add_domain(oid, domain)
    registry["verifier"].ok[domain] = ch["challenge"]
    c.verify_domain(oid, domain)
    return c


def _moved(r, to):
    assert r.status_code == 301, (r.status_code, r.text[:200])
    assert r.headers["location"] == to
    assert r.headers["cache-control"] == "public, max-age=86400"
    return True


def test_every_page_of_the_site_is_sent_to_the_website(registry):
    http = registry["http"]
    for path, to in (("/", f"{SITE}/"), ("/check", f"{SITE}/check"), ("/stamps.html", f"{SITE}/stamps.html"),
                     ("/stamps?q=star%20fall", f"{SITE}/stamps?q=star%20fall"), ("/docs/", f"{SITE}/docs/"),
                     ("/docs/latest/owners.html", f"{SITE}/docs/latest/owners.html"), ("/index.html", f"{SITE}/index.html"),
                     ("/no-such-page", f"{SITE}/no-such-page"), ("/a//elsewhere.example", f"{SITE}/a//elsewhere.example")):
        assert _moved(http.get(path, follow_redirects=False), to), path
    assert _moved(http.head("/security", follow_redirects=False), f"{SITE}/security")
    # what the registry keeps
    for path in ("/healthz", "/v1/status", "/v1/stats", "/robots.txt", "/assets/style.css", "/assets/site.js",
                 "/.well-known/grantstamp", "/v1/docs"):
        assert http.get(path, follow_redirects=False).status_code == 200, path
    # its own addresses that do not exist are not pages of the site
    for path in ("/v1/no-such-thing", "/log/no-such-tile", "/s/notanid", "/s/stamp_0000000000000000/nothing",
                 "/assets/no-such.css", "/.well-known/nothing"):
        r = http.get(path, follow_redirects=False)
        assert r.status_code == 404 and "location" not in r.headers, path
    assert http.post("/no-such-page", json={}).status_code == 404     # only a page view is sent on
    # security.txt belongs on every host, the registry's too (RFC 9116)
    sec = http.get("/.well-known/security.txt", follow_redirects=False)
    assert sec.status_code == 200 and "Contact:" in sec.text
    # an id is the whole value: a line break after one is not a stamp's page
    assert http.get("/s/stamp_0k3x9m2q7v4r8t6w%0A", follow_redirects=False).status_code == 404
    assert http.get("/v1/stamps/stamp_0k3x9m2q7v4r8t6w%0A").status_code == 404
    assert http.get("/v1/check").status_code == 405                   # a POST-only route stays POST-only
    assert http.head("/v1/check").status_code == 405


def test_a_stamp_page_is_on_the_website_and_every_link_says_so(registry, builds):
    http = registry["http"]
    c = _owner(registry)
    res = c.register(fingerprint(builds["release"]), title="Starfall Courier", version="0.9.4")
    sid = res["stamp"]["id"]
    page = f"{SITE}/s/{sid}"
    assert res["page"] == page
    assert f"({page})" in res["notice"]                       # what owners embed names the page there too
    assert f"({page})" in http.get(f"/v1/stamps/{sid}/snippet", params={"lang": "c"}).text
    assert _moved(http.get(f"/s/{sid}", follow_redirects=False), page)
    assert _moved(http.head(f"/s/{sid}", follow_redirects=False), page)
    # the QR codes open the page on the website. The images and the badge stay with the registry.
    assert http.get(f"/s/{sid}/qr.svg").content == qr_svg(page)
    assert http.get(f"/s/{sid}/qr.png").content == qr_png(page)
    assert http.get(f"/s/{sid}/badge.svg").status_code == 200
    # the evidence the website's page reads on every view: the same for every caller, so a cache in front keeps it
    proof = http.get(f"/v1/stamps/{sid}/proof")
    assert proof.status_code == 200 and "max-age=" in proof.headers["cdn-cache-control"]
    assert proof.headers["access-control-allow-origin"] == "*"
    # the answers that link to a stamp
    found = make_client(registry).check(fingerprint(builds["release"]), use="port")
    assert found["matches"][0]["stamp"]["page"] == page
    listed = http.get("/v1/stamps", params={"q": "Starfall"}).json()["results"]
    assert [r["page"] for r in listed] == [page]
    # the case form is on the website too, and sends the case to the registry
    assert _moved(http.get(f"/v1/disputes/new?stamp={sid}", follow_redirects=False),
                  f"{SITE}/case.html?stamp={sid}")
    assert make_client(registry).dispute(sid, "Someone", "someone@example.com", "Mine", [])["status"] == "open"
    about = http.get("/.well-known/grantstamp").json()
    assert about["site_url"] == SITE and about["public_url"] == "http://testserver"
    assert about["case_policy_url"] == f"{SITE}/docs/latest/case-policy.html"
    assert about["privacy_url"] == f"{SITE}/docs/latest/privacy.html"
    # a conflicting upload is pointed at the case form on the website
    other = _owner(registry, "Other Studio", "other.example")
    with pytest.raises(Exception) as info:
        other.register(fingerprint(builds["release"]), title="Not mine")
    assert f"{SITE}/case.html?stamp={sid}" in str(info.value)
    assert all(e["page"] == page for e in info.value.detail["existing"])  # type: ignore[attr-defined]


def test_a_stamp_page_is_sent_on_while_the_registry_rests(registry, monkeypatch):
    """The redirect reads nothing, so a QR code scanned while the database rests still opens the page."""
    from grantstamp_server.wake import DAY
    from test_wake import T0

    app = registry["app"]
    day = T0 + 4 * DAY
    monkeypatch.setattr(app.state, "database_sleeps", True)
    monkeypatch.setattr(app.state, "clock", lambda: day + 10 * 3600 + 20 * 60)
    app.state.wake.used(day + 10 * 3600 + 20 * 60)
    app.state.wake.day_seconds = 20 * 3600
    app.state.cache.pop("work", None)
    reads = []
    monkeypatch.setattr(app.state.store.db, "query", lambda *a, **k: reads.append(a[0]) or [])
    http = registry["http"]
    assert http.get("/v1/log/head").status_code == 503                         # resting
    assert _moved(http.get("/s/stamp_0k3x9m2q7v4r8t6w", follow_redirects=False), f"{SITE}/s/stamp_0k3x9m2q7v4r8t6w")
    assert _moved(http.get("/v1/disputes/new?stamp=stamp_0k3x9m2q7v4r8t6w", follow_redirects=False),
                  f"{SITE}/case.html?stamp=stamp_0k3x9m2q7v4r8t6w")
    assert _moved(http.get("/stamps", follow_redirects=False), f"{SITE}/stamps")
    assert http.get("/s/stamp_0k3x9m2q7v4r8t6w/badge.svg").status_code == 503   # the badge still says it rests
    assert reads == []


def test_registry_pages_lead_back_to_the_website():
    head, foot = site_chrome(SITE)
    links = [*__import__("re").findall(r'href="([^"]*)"', head + foot)]
    assert links and all(u.startswith((SITE + "/", "https://", "mailto:", "#")) for u in links), links
    assert not [u for u in links if u.startswith("https://") and not u.startswith(SITE)
                and "registry" not in u and "github.com" not in u and "pypi.org" not in u and "doi.org" not in u]
    assert f'href="{SITE}/stamps.html"' in head and f'href="{SITE}/check.html"' in head
    assert 'src="/assets/site.js' in foot                         # the registry's own copy of the script
    page = notice_page("You are on record", "Done.", SITE)
    assert f'href="{SITE}/' in page and 'href="/docs' not in page and 'href="/stamps' not in page
    # a self-hosted registry links to its own copy of the site
    head, _ = site_chrome("")
    assert 'href="/stamps.html"' in head


def test_a_website_at_the_registrys_own_address_is_refused(tmp_path):
    if create_app is None:
        pytest.skip("grantstamp-server not installed")
    with pytest.raises(ValueError):
        create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="https://registry.example", dev=True,
                            site_url="https://REGISTRY.example"), verifier=FakeVerifier())


def test_the_website_address_is_checked_at_start():
    assert _site_url("https://grantstamp.io/") == "https://grantstamp.io"
    assert _site_url("") == "" and _site_url(None) == ""
    assert _site_url("http://localhost:8080") == "http://localhost:8080"
    for bad in ("https://grantstamp.io/stamps", "https://grantstamp.io?x=1", "javascript:alert(1)", "ftp://x.example",
                "grantstamp.io", "https://user:pw@grantstamp.io", "https://grantstamp.io/#top"):
        with pytest.raises(ValueError):
            _site_url(bad)


def test_the_command_line_prints_the_page_on_the_website(registry, tmp_path):
    from types import SimpleNamespace

    from grantstamp.cli import stamp_page_url

    sid = "stamp_0k3x9m2q7v4r8t6w"
    assert stamp_page_url(make_client(registry), sid) == f"{SITE}/s/{sid}"
    if create_app is not None:   # a registry with no website: its own address
        plain = create_app(Settings(db_url=f"sqlite:///{tmp_path}/plain.db", public_url="http://testserver", dev=True,
                                    require_identity=False), verifier=FakeVerifier())
        assert stamp_page_url(make_client({"http": TestClient(plain)}), sid) == f"http://testserver/s/{sid}"

    def down():
        raise OSError("no answer")

    assert stamp_page_url(SimpleNamespace(base="https://r.example", descriptor=down), sid) == f"https://r.example/s/{sid}"
    odd = SimpleNamespace(base="https://r.example", descriptor=lambda: {"site_url": "javascript:alert(1)"})
    assert stamp_page_url(odd, sid) == f"https://r.example/s/{sid}"
