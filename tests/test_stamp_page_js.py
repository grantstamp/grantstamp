"""The website draws a stamp's page in the browser (assets/stamp-page.js). A registry with no website draws the same
page itself (pages.py). Both must say the same thing about every stamp, in every state: these tests render each
case both ways and compare the words, and check that the website's page links only to the site and the registry."""

import copy
import html
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from conftest import make_client
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import entry_from_bytes

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "src" / "grantstamp" / "site" / "assets" / "stamp-page.js"
API = "https://registry.example"
DAY = 86400

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

RUN = """
const path = require("node:path");
require(path.resolve(process.argv[2]));
const P = globalThis.GrantstampStampPage;
const cases = JSON.parse(require("node:fs").readFileSync(process.argv[3], "utf8"));
const out = cases.map(c => ({html: P.render(c.stamp, c.log, c.opts), about: P.about(c.stamp)}));
process.stdout.write(JSON.stringify(out));
"""


def words(fragment: str) -> str:
    """The text a reader sees: tags dropped, entities read, spaces collapsed."""
    text = re.sub(r"<[^>]+>", " ", fragment)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _base(registry) -> tuple[dict, list]:
    reg = registry
    c = make_client(reg, generate_key())
    oid = c.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    ch = c.add_domain(oid, "starfall.example")
    reg["verifier"].ok["starfall.example"] = ch["challenge"]
    c.verify_domain(oid, "starfall.example")
    sid = c.register({"files": [entry_from_bytes(b"distinctive content for the page fixture " * 4, "a.txt")]},
                     title="Starfall Courier", version="0.9.4")["stamp"]["id"]
    stamp = reg["http"].get(f"/v1/stamps/{sid}").json()
    log = reg["http"].get(f"/v1/stamps/{sid}/proof").json()["log"]
    return stamp, log


def _cases(stamp: dict, log: list, now: int) -> list[tuple[dict, list | None]]:
    out = [(stamp, log)]
    s = copy.deepcopy(stamp)          # a case under review, and everything a stamp can list
    s["case"] = {"id": "dsp_0000000000000001", "status": "under_review", "respond_by": now + 9 * DAY, "answered": False}
    s["files"] = 2345678
    s["third_party"] = {"files": 1234567, "publishers": ["Other Co", "Third & Sons <ltd>"]}
    s["shipped"], s["disclaimed"] = 1200, 1100
    s["report"] = {"digest": "sha256:" + "a" * 64, "questions": 1234, "open": 1, "names": 1,
                   "mine": {"folder": 1000, "names": 7}}
    s["origin_confirmed_files"] = 1
    s["signed_only_files"] = 2048
    s["recipes"] = [{"digest": "a" * 64, "name": "unity-assets", "about": "Unity asset bundles, by asset"}]
    s["owner"]["codesign_keys"] = [
        {"publisher": "Starfall Studio Ltd", "issuer": "DigiCert", "key": "f" * 64, "standing": True},
        {"publisher": "Starfall", "issuer": None, "key": "0123456789abcdef0123", "standing": False}]
    s["owner"]["public_contact"] = "legal@starfall.example"
    s["description"] = "A courier game. Line one\nline two."
    s["policy"] = {**s["policy"], "default": "ask", "uses": {"analyze": "allow", "train": "deny", "port": "deny"},
                   "accept_purposes": ["security-research", "interoperability"], "contact": "deals@starfall.example",
                   "message": "Ask us first.", "license_url": "https://starfall.example/licence?a=1&b=2",
                   "request_url": "http://starfall.example/ask"}
    s["bytes"] = 1280                    # 1.25 KB: a half, which goes to the even digit
    s["files"] = 1
    out.append((s, log))
    s = copy.deepcopy(s)                 # answered, and checked by the operator
    s["case"]["answered"] = True
    s["owner"]["identity"] = {"level": "operator", "label": "Checked by the registry operator", "name": "Jane Q. Owner"}
    s["bytes"] = 5 * 1024 ** 3 + 7
    s["shipped"] = s["disclaimed"] = 1   # on the owner's word (0.7.9, 0.7.10)
    s["report"] = {"digest": "sha256:" + "a" * 64, "questions": 1, "open": 1200, "names": 0, "mine": {}}
    out.append((s, None))                # the log is still loading
    s = copy.deepcopy(stamp)             # suspended after a case, unlisted, shared, by an account not on record
    s["status"] = "suspended"
    s["listed"] = False
    s["exclusive"] = False
    s["case"] = {"id": "dsp_0000000000000002", "status": "upheld", "resolved": now - 3 * DAY}
    s["owner"]["identity"] = {"level": "linkedin", "label": "A LinkedIn sign-in stands behind this account."}
    s["owner"]["verified_domains"] = []
    s["owner"]["domains"] = [{"domain": "new.example", "new": True, "registered_at": now - int(5.5 * DAY)},
                             {"domain": "old.example", "new": False, "registered_at": 1700000000},
                             {"domain": "hidden.example", "registered_at": None}]
    s["owner_signed"] = False
    s["report"] = {"digest": "sha256:" + "a" * 64, "questions": 0, "open": 0, "names": 2000, "mine": {}}
    s["title"] = 'Odd <title> & "quotes" \u00e9\u00e8 \U0001F680'
    s["version"] = None
    s["owner"]["name"] = "\u00c9mile's very long studio name with \U0001F680 rockets in it"
    s["owner"]["identity"]["name"] = "\u00c9mile \u00df\u00df \U0001F680\U0001F680 a name longer than twenty-six"
    s["bytes"] = 0
    s["created"] = None
    out.append((s, [{"seq": 8, "ts": now - 2 * DAY, "kind": "stamp.disclaimed", "hash": "cd" * 32},
                    {"seq": 9, "ts": now - DAY, "kind": "some.new.kind", "hash": "ab" * 32},
                    {"seq": 10, "ts": now, "kind": "dispute.resolved", "hash": None}]))
    s = copy.deepcopy(stamp)             # lapsed: the owner did not answer a notice
    s["status"] = "suspended"
    s["case"] = {"id": "dsp_0000000000000003", "status": "lapsed", "resolved": now - DAY}
    s["report"] = {"digest": "sha256:" + "a" * 64, "questions": 0, "open": 1, "names": 0, "mine": {}}
    s["owner"]["verified_domains"] = []
    s["owner"]["domains"] = [{"domain": "fresh.example", "new": True, "registered_at": now - int(1.5 * DAY)}]
    out.append((s, []))
    s = copy.deepcopy(stamp)             # one that claims nothing: all of its files are signed by others
    s["third_party"] = {"files": s["files"], "publishers": ["Other Co"]}
    out.append((s, []))
    for n in (100, 101, 250):            # a stamp that changed very often: the first entry, and the newest (0.7.8)
        out.append((stamp, [{"seq": 5000 + i, "ts": now - 9000 + i, "kind": "stamp.policy" if i else "stamp.registered",
                             "hash": f"{i:064x}"} for i in range(n)]))
    return out


def test_the_website_and_the_registry_draw_the_same_stamp_page(registry, tmp_path):
    from grantstamp_server.pages import stamp_page

    stamp, log = _base(registry)
    now = int(time.time())
    cases = _cases(stamp, log, now)
    payload = [{"stamp": s, "log": lg, "opts": {"api": API, "page": f"{API}/s/{s['id']}", "site": "/",
                                                 "now": now * 1000}} for s, lg in cases]
    (tmp_path / "cases.json").write_text(json.dumps(payload))
    (tmp_path / "run.js").write_text(RUN)
    res = subprocess.run(["node", str(tmp_path / "run.js"), str(JS), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    drawn = json.loads(res.stdout)
    assert len(drawn) == len(cases)
    for (s, lg), js in zip(cases, drawn):
        page = stamp_page(s, API, lg or [])
        main = re.search(r'<main id="main" class="plain">(.*)</main>', page, re.S).group(1)
        py_words, js_words = words(main), words(js["html"])
        if lg is None:      # the website says the log is loading where the registry lists it
            py_words = py_words.replace(words("".join(re.findall(r'<ol class="timeline">(.*?)</ol>', main, re.S))), "")
            js_words = js_words.replace("Loading the log entries", "")
            py_words, js_words = re.sub(r"\s+", " ", py_words), re.sub(r"\s+", " ", js_words)
        assert js_words == py_words, s["id"]
        if lg and len(lg) >= 100:
            listed = [int(x) for x in re.findall(r"Entry (\d+),", js_words)]
            assert listed == [5000, *range(5000 + len(lg) - 99, 5000 + len(lg))]
            assert (f"{len(lg) - 100} more entries The raw evidence lists them all" in js_words) == (len(lg) > 100)
        title = html.unescape(re.search(r"<title>(.*?)</title>", page).group(1))
        desc = html.unescape(re.search(r'<meta name="description" content="([^"]*)"', page).group(1))
        assert js["about"]["title"] == title and js["about"]["description"] == desc
        assert js["about"]["index"] == ('name="robots"' not in page)
        # every link leads to the website or the registry, never to a path that only the registry would serve
        for attr, url in re.findall(r'\b(href|src)="([^"]*)"', js["html"]):
            url = html.unescape(url)
            assert url == "#ring" or url.startswith(("/docs/latest/", "/case.html?stamp=", f"{API}/",
                                                     "https://starfall.example/")), url
        assert 'href="/case.html?stamp=' + s["id"] + '"' in js["html"]
        assert f'src="{API}/s/{s["id"]}/qr.svg"' in js["html"]
        assert "<script" not in js["html"] and "<title>" not in js["html"]    # the odd title stays text


def test_sizes_and_dates_are_written_as_the_registry_writes_them(tmp_path):
    from grantstamp_server import pages

    values = [0, 1, 1023, 1024, 1280, 1331, 1536, 10 * 1024 + 51, 1048576 * 3 // 2, 5 * 1024 ** 3 + 7, 3 * 1024 ** 4,
              2 ** 50 + 3]
    stamps = [1, 1700000000, 1797023351, 1798761599, 4102444800]
    script = (f'require({json.dumps(str(JS))}); const P = globalThis.GrantstampStampPage;'
              f'process.stdout.write(JSON.stringify({{s: {json.dumps(values)}.map(P.size),'
              f' d: {json.dumps(stamps)}.map(P.day), w: {json.dumps(stamps)}.map(P.when),'
              f' i: ["2026-11-27T10:00:00Z"].map(P.day)}}));')
    (tmp_path / "t.js").write_text(script)
    got = json.loads(subprocess.run(["node", str(tmp_path / "t.js")], capture_output=True, text=True,
                                    check=True).stdout)
    assert got["s"] == [pages._size(v) for v in values]
    assert got["d"] == [pages._day(t) for t in stamps]
    assert got["w"] == [pages._when(t) for t in stamps]
    assert got["i"] == [pages._day("2026-11-27T10:00:00Z")]
