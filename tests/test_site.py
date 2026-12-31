"""The website: every local link resolves, the generated parts are current, the registry serves it."""
import importlib.util
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "src" / "grantstamp" / "site"


def _build_site():
    spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["build_site"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_every_local_link_resolves():
    broken = []
    pages = sorted(SITE.rglob("*.html"))
    assert len(pages) > 25
    for page in pages:
        text = page.read_text()
        ids = set(re.findall(r'\bid="([^"]+)"', text))
        for attr, url in re.findall(r'\b(href|src)="([^"]*)"', text):
            if re.match(r"^(https?:|mailto:|data:)", url) or url.startswith("${") or "<" in url:
                continue
            path, _, frag = url.partition("#")
            path = path.split("?")[0]
            if path.startswith("/"):          # only the not-found page uses site-absolute links
                target = SITE / path.lstrip("/")
            else:
                target = (page.parent / path) if path else page
            if target.is_dir():
                target = target / "index.html"
            if not target.exists():
                broken.append(f"{page.relative_to(SITE)}: {url}")
            elif frag and not path and frag not in ids:
                broken.append(f"{page.relative_to(SITE)}: #{frag} has no target on the page")
            elif frag and path and target.suffix == ".html" and "http-equiv" not in target.read_text()[:600] \
                    and f'id="{frag}"' not in target.read_text():
                broken.append(f"{page.relative_to(SITE)}: {url} has no such section")
    assert not broken, "\n".join(broken)


def test_headers_footers_and_version_menus_are_current(tmp_path, monkeypatch):
    """Running the chrome pass must change nothing: the committed pages are what the script produces."""
    import shutil

    mod = _build_site()
    copy = tmp_path / "site"
    shutil.copytree(SITE, copy)
    monkeypatch.setattr(mod, "SITE", copy)
    assert mod.stamp_chrome() == 0, "run: python scripts/build_site.py"


def test_docs_are_versioned():
    import json

    versions = json.loads((SITE / "docs" / "versions.json").read_text())
    assert [v["version"] for v in versions][:7] == ["0.7", "0.6", "0.5", "0.4", "0.3", "0.2", "0.1"] and versions[0]["latest"] is True
    for v in versions:
        assert (SITE / "docs" / v["version"] / "index.html").exists()
    docs = SITE / "docs"
    newest, prev, new, old, oldest = ((docs / v / "cli.html").read_text() for v in ("0.7", "0.4", "0.3", "0.2", "0.1"))
    assert "grantstamp audit" in old and "grantstamp audit" not in oldest     # each version documents its own CLI
    assert "grantstamp recipe" in new and "grantstamp recipe" not in old
    assert "grantstamp witness" in prev and "grantstamp witness" not in new
    assert "This is the documentation for version 0.2" in old and "This is the documentation for version 0.3" in new
    assert "This is the documentation for version 0.4" in prev and "old-version" not in newest
    assert "grantstamp owner move" in newest or "owner move" in (docs / "0.6" / "owners.html").read_text()
    assert (docs / "0.5" / "how-a-check-works.html").exists() and not (docs / "0.5" / "moves-anchors-arbiters.html").exists()
    assert "--registries" in newest and "--registries" not in (docs / "0.6" / "cli.html").read_text()   # as 0.6.10 released
    assert (docs / "0.7" / "order-proofs.html").exists() and not (docs / "0.6" / "order-proofs.html").exists()
    assert "This is the documentation for version 0.6" in (docs / "0.6" / "index.html").read_text()
    assert "0.7/index.html" in (docs / "index.html").read_text()
    assert (docs / "0.3" / "accountability.html").exists() and (docs / "0.3" / "attestation.html").exists()


def test_current_docs_match_their_sources(tmp_path, monkeypatch):
    """The committed docs for this version are what the script builds from docs/*.md today."""
    pytest.importorskip("markdown")
    import shutil

    from grantstamp import __version__

    version = ".".join(__version__.split(".")[:2])
    mod = _build_site()
    built_with = re.search(r"Markdown ([0-9.]+)", (SITE / "docs" / version / "index.html").read_text())
    if not built_with or built_with.group(1) != mod.markdown_version():
        pytest.skip("a different Markdown release renders slightly different HTML")
    copy = tmp_path / "site"
    shutil.copytree(SITE, copy)
    monkeypatch.setattr(mod, "SITE", copy)
    mod.build_docs(version, ROOT, "main", True)
    mod.stamp_chrome()
    stale = [f.name for f in sorted((SITE / "docs" / version).glob("*.html"))
             if f.name not in ("cli.html", "changelog.html") and f.read_text() != (copy / "docs" / version / f.name).read_text()]
    assert not stale, f"run: python scripts/build_site.py  (stale: {stale})"


def test_registry_serves_the_whole_site(registry):
    http = registry["http"]
    for path in ("/", "/check", "/stamps", "/security", "/status", "/stamps.html", "/spec",
                 "/docs/", "/docs/0.2/index.html", "/docs/0.1/cli.html", "/docs/latest/verification.html",
                 "/docs/versions.json", "/assets/site.js", "/assets/style.css"):
        r = http.get(path)
        assert r.status_code == 200, path
    assert "Search stamps" in http.get("/stamps").text
    assert http.get("/docs", follow_redirects=False).status_code in (301, 307, 308)
    assert http.head("/security").status_code == 200
    assert http.get("/pricing").status_code == 404     # removed: Grantstamp has no prices
    assert http.get("/no-such-page").status_code == 404


BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"        # BIP-173 test vector, not anyone's wallet here
ETH = "0x52908400098527886E0F7030069857D2E4169EE7"        # EIP-55 test vector


def test_no_donation_line_until_addresses_are_set():
    mod = _build_site()
    if any(mod.GIFT.values()):
        pytest.skip("addresses are set in scripts/build_site.py")
    assert mod.gift("") == "" and 'class="gift"' not in (SITE / "index.html").read_text()


def test_donation_line_shows_the_addresses_and_rejects_typos(tmp_path, monkeypatch):
    import shutil

    mod = _build_site()
    copy = tmp_path / "site"
    shutil.copytree(SITE, copy)
    monkeypatch.setattr(mod, "SITE", copy)
    monkeypatch.setattr(mod, "GIFT", {"Bitcoin": BTC, "Ethereum": ETH})
    mod.write_gift_qr()
    assert mod.stamp_chrome() > 25
    page = (copy / "docs" / "0.2" / "owners.html").read_text()
    assert "Your donation helps me keep studying" in page and 'id="support"' in page and "<details class=\"gift\"" not in page
    assert BTC in page and ETH in page and f'data-copy="{BTC}"' in page
    if (copy / "assets" / "gift-bitcoin.svg").exists():      # made when segno is installed
        assert '../../assets/gift-bitcoin.svg' in page

    for coin, bad in (("Bitcoin", BTC[:-1] + "5"), ("Bitcoin", "1BoatSLRHtKNngkdXEeobR76b53LETtpyX"),
                      ("Ethereum", ETH[:-1]), ("Ethereum", "bc1" + "q" * 39)):
        with pytest.raises(SystemExit):
            mod.check_gift_address(coin, bad)
    mod.check_gift_address("Bitcoin", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT")                # legacy address
    mod.check_gift_address("Bitcoin", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")  # taproot


def test_the_readme_asks_for_the_same_addresses_as_the_site():
    mod = _build_site()
    readme = (SITE.parents[2] / "README.md").read_text()
    for coin, addr in mod.GIFT.items():
        if addr.strip():
            assert addr.strip() in readme and f"gift-{coin.lower()}.svg" in readme, coin


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_page_for_ai_tools_gives_the_licences_as_they_are():
    """Such tools read AGENTS.md by themselves. What it says of a licence must not differ from what the packages say."""
    page = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    rows = [row for row in page.splitlines() if row.startswith("| ")]
    rows = {row.split("|")[1].strip().split(",")[0].strip("`"): row for row in rows}
    for part, project in (("server/", "server/pyproject.toml"), ("Everything else", "pyproject.toml")):
        said = re.search(r'^license = "(.+)"$', (ROOT / project).read_text(encoding="utf-8"), re.M)[1]
        assert f"[{said}](" in rows[part], part
    notice = " ".join((ROOT / "NOTICE").read_text(encoding="utf-8").split())
    assert "CC BY 4.0" in rows["spec/"] and "spec/ (the protocol specification text)" in notice
    for link in re.findall(r"\]\((?!https?:)([^)#]+)\)", page):
        assert (ROOT / link).is_file(), link


def test_the_status_page_reads_a_mirrors_size_and_newest_cosignature(tmp_path):
    """The status page says how far behind each mirror is, from the copy's own checkpoint (0.7)."""
    import base64
    import json
    import re
    import subprocess

    src = (ROOT / "src" / "grantstamp" / "site" / "assets" / "status.js").read_text()
    fn = re.search(r"\n  function readCheckpoint\(t\) \{.*?\n  \}\n", src, re.S).group(0)
    lines = ["registry.grantstamp.io/log", "140", base64.b64encode(bytes(32)).decode(), ""]
    lines.append("\u2014 registry.grantstamp.io/log " + base64.b64encode(bytes(68)).decode())   # no time in it
    for t in (1796324682, 1796326000):
        lines.append("\u2014 github.com/w " + base64.b64encode(bytes(4) + t.to_bytes(8, "big") + bytes(64)).decode())
    lines.append("\u2014 broken.example/w not-base64!")
    (tmp_path / "checkpoint").write_text("\n".join(lines) + "\n", encoding="utf-8")
    script = tmp_path / "read.mjs"
    script.write_text(fn + '\nimport { readFileSync } from "node:fs";\n'
                      'console.log(JSON.stringify(readCheckpoint(readFileSync(process.argv[2], "utf8"))));\n')
    out = subprocess.run(["node", str(script), str(tmp_path / "checkpoint")], capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == {"size": 140, "newest": 1796326000}


def test_stamp_pages_live_on_the_site_not_on_the_registry():
    """A stamp's page is drawn on the website, at /s/<id>, by the not-found page. Nothing sends a visitor of the
    site to the registry's own address for a stamp, and the search links to the site's page."""
    missing = (SITE / "404.html").read_text()
    assert "assets/stamp-page.js?v=" in missing
    # only a stamp's images, which the registry makes, are sent there. Never its page.
    assert missing.count("location.replace(") == 1
    assert 'location.replace(window.GRANTSTAMP_API + "/s/" + img[1] + "/" + img[2])' in missing
    assert "<h1>Page not found</h1>" in missing and "/v1/stamps/&lt;stamp id&gt;" in missing
    stamps = (SITE / "assets" / "stamps.js").read_text()
    assert 'G.root + "s/" + r.id' in stamps and '"/s/" + r.id' not in stamps
    case = (SITE / "case.html").read_text()
    assert "assets/case-page.js?v=" in case and 'name="robots" content="noindex"' in case


def test_each_listed_stamp_gets_a_page_with_its_title(tmp_path, monkeypatch):
    import json

    mod = _build_site()
    copy = tmp_path / "site"
    shutil.copytree(SITE, copy, ignore=shutil.ignore_patterns("docs"))
    monkeypatch.setattr(mod, "SITE", copy)
    assert mod.stamp_pages("https://grantstamp.io") == 0          # no mirror copied: nothing to write
    records = copy / "registry" / "records"
    records.mkdir(parents=True)
    rows = [
        {"id": "stamp_0k3x9m2q7v4r8t6w", "title": "Starfall Courier", "version": "0.9.4", "status": "active",
         "created": 1797023351, "owner": {"name": "Starfall Studio"}},
        {"id": "stamp_1k3x9m2q7v4r8t6w", "title": '<script>alert("x")</script> & co', "version": None,
         "status": "suspended", "created": None, "owner": {"name": "O'Brien <b>"}},
        {"id": "../../index", "title": "a path, not an id", "status": "active", "owner": {}},
        {"id": "stamp_2k3x9m2q7v4r8t6w\n", "title": "an id and a line break", "status": "active", "owner": {}},
        {"id": "stamp_3k3x9m2q7v4r8t6w/../../x", "title": "neither", "status": "active", "owner": {}},
    ]
    (records / "index.json").write_text(json.dumps({"stamps": rows, "updated": 1797030000}))
    stamp = {"id": "stamp_0k3x9m2q7v4r8t6w", "title": "Starfall Courier", "version": "0.9.4", "status": "active",
             "kind": "software", "files": 2, "bytes": 2048, "created": 1797023351, "listed": True, "exclusive": True,
             "owner_signed": True, "owner": {"id": "own_0k3x9m2q7v4r8t6w", "name": "Starfall Studio", "domains": [],
                                             "verified_domains": [], "codesign_keys": []},
             "policy": {"default": "deny", "uses": {"analyze": "allow"}}, "recipes": [], "case": None}
    log = [{"seq": 7, "ts": 1797023351, "kind": "stamp.registered", "hash": "ab" * 32}]
    (records / "stamp_0k3x9m2q7v4r8t6w.json").write_text(json.dumps({"stamp": stamp, "proof": {"log": log}}))
    assert mod.stamp_pages("https://grantstamp.io/", "https://registry.example/") == 2
    assert sorted(p.name for p in (copy / "s").iterdir()) == ["stamp_0k3x9m2q7v4r8t6w.html", "stamp_1k3x9m2q7v4r8t6w.html"]
    page = (copy / "s" / "stamp_0k3x9m2q7v4r8t6w.html").read_text()
    assert "<title>Starfall Courier | Grantstamp stamp</title>" in page
    assert '<link rel="canonical" href="https://grantstamp.io/s/stamp_0k3x9m2q7v4r8t6w">' in page
    assert '<meta property="og:url" content="https://grantstamp.io/s/stamp_0k3x9m2q7v4r8t6w">' in page
    assert '<link rel="alternate" type="application/json" href="https://registry.example/v1/stamps/stamp_0k3x9m2q7v4r8t6w">' in page
    assert "Starfall Courier, registered by Starfall Studio on Grantstamp." in page
    assert 'data-stamp="stamp_0k3x9m2q7v4r8t6w"' in page and 'name="robots"' not in page
    assert "Page not found" not in page                              # the not-found words are gone
    assert "assets/stamp-page.js?v=" in page                         # and a browser still draws the live record
    assert "https://registry.example/v1/stamps/stamp_0k3x9m2q7v4r8t6w" in page    # where a tool reads it
    if shutil.which("node"):       # drawn in: the owner's policy, readable with no script
        assert '<table class="schedule">' in page and "Not permitted" in page and "Allowed" in page
        assert "This is the copy kept on this website, made 11 Dec 2026, 23:00 UTC." in page
        assert "Entry 7, abababababababab..." in page
    odd = (copy / "s" / "stamp_1k3x9m2q7v4r8t6w.html").read_text()   # no copy of its record: a summary
    assert "<script>alert" not in odd and "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; co" in odd
    assert "O&#x27;Brien &lt;b&gt;" in odd and '<meta name="robots" content="noindex">' in odd
    assert "The owner&#x27;s policy and the proof load here." in odd or "The owner's policy and the proof load here." in odd
    assert (copy / "index.html").read_text() == (SITE / "index.html").read_text()   # an odd id wrote nowhere else
    # without node, every page carries the summary
    monkeypatch.setattr(mod.shutil, "which", lambda name: None)
    assert mod.stamp_pages("https://grantstamp.io", "https://registry.example") == 2
    page = (copy / "s" / "stamp_0k3x9m2q7v4r8t6w.html").read_text()
    assert '<table class="schedule">' not in page and "Registered by Starfall Studio on 11 Dec 2026." in page


def test_a_page_that_markdown_cut_short_is_refused():
    """Python-Markdown reads a code span that holds an unfinished closing tag as raw HTML and drops the rest of the
    page, as it did to the protocol page in 0.7.5 (reviews). The build refuses such a page, and passes pages that
    lose nothing."""
    pytest.importorskip("markdown")
    mod = _build_site()
    sentinel = "These words must reach the page."
    lossy = ["- elements: `<script`, up to the next `</script` (either case).\n- tags.\n\n",
             "| pre | `</pre` then `>` |\n|---|---|\n| a | b |\n\n",
             "An end tag such as `</a` may have no `>`.\n\n",
             "A page may hold <noscript> as text, and a browser then shows nothing after it.\n\n",
             # the seventh review: a browser hides what follows these, or takes the words between for attributes
             "Write <details> and the rest folds away.\n\n", "A <dialog> hides it all.\n\n",
             "When a <b and the words between, then x > y.\n\n"]
    fine = ["A closing tag `</script>` ends it.\n\n", "See [the changelog][log].\n\n[log]: CHANGELOG.md\n\n",
            "Caf&eacute; &amp; cr&egrave;me.\n\n<!-- a note -->\n\n", "A `</script >` tag.\n\n",
            "Press <kbd>Enter</kbd> and see [![a badge](b.svg)](https://example.com).\n\n", "A `</xsl:template>` tag.\n\n",
            "A heading\n---------\n\nunder dashes.\n\n", "##Close heading\n\nwith no space.\n\n",
            "An <!-- opened comment in a paragraph, which Markdown escapes.\n\n"]
    for tail in lossy + fine:
        md = "# Page\n\n## First\n\nSome text.\n\n## Last\n\n" + tail + sentinel + "\n"
        body, heads = mod.render(md)
        assert bool(mod.lost_content(md, body, heads)) == (tail in lossy), tail
