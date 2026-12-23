#!/usr/bin/env python3
"""Build the parts of the website that are generated.

1. Documentation: renders the Markdown in docs/, the protocol spec, the changelog and a CLI
   reference into src/grantstamp/site/docs/<version>/, one folder per minor version. Building a
   version leaves the other versions' pages alone, so old documentation stays as it was released.
2. Page chrome: writes the same header, footer and version switcher into every HTML page of the
   site, between the ``<!-- chrome:... -->`` markers.

Usage:
    python scripts/build_site.py                 # build the current version's docs, refresh chrome
    python scripts/build_site.py --chrome        # refresh chrome only
    python scripts/build_site.py --version 0.1 --source /path/to/checkout-of-v0.1.2 --ref v0.1.2
    python scripts/build_site.py --build-info    # also write assets/build.json (used by CI)
    python scripts/build_site.py --build-info --staging   # a staging build: a banner on every page,
                                                         # no indexing, checks go to the public registry

Needs: pip install markdown
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "src" / "grantstamp" / "site"
REPO = "https://github.com/grantstamp/grantstamp"

# The Grantstamp seal: two rings and a G, as on the favicon and the LinkedIn page.
LOGO = ('<svg viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="29" fill="none" stroke="currentColor" '
        'stroke-width="4"/><circle cx="32" cy="32" r="21" fill="none" stroke="currentColor" stroke-width="2"/>'
        '<path d="M40.5 23.5A12 12 0 1 0 44 32H33" fill="none" stroke="currentColor" '
        'stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>')
SITE_URL = "https://grantstamp.io"
# What a link to any page looks like when shared, and the icon a phone saves to its home screen.
HEAD_EXTRAS = ('<meta property="og:image" content="https://grantstamp.io/assets/og.png">\n'
               '<meta property="og:image:alt" content="The Grantstamp seal inside a guilloche rosette, with the words Agents ask first">\n'
               '<meta name="twitter:card" content="summary_large_image">\n'
               '<meta name="theme-color" content="#f3f3ef">\n')

# (key, label, href relative to the site root)
NAV = [   # plain links in the header, after the Docs menu
    ("stamps", "Stamps", "stamps.html"),
    ("status", "Status", "status.html"),
    ("security", "Security", "security.html"),
]
# The Docs menu: the documentation's groups in four columns, so the menu reads like its contents page.
DOCS_MENU = [["Start here", "Protect your work"], ["For AI tools", "Help run the network", "Project"],
             ["Check our work"], ["Reference", "Policies"]]
# The phone menu's short list of documentation pages.
DOCS_SHORT = ["index", "how-a-check-works", "owners", "agents", "join", "run-a-registry"]

FOOTER = [
    ("Use it", [("Check a file", "check.html"), ("Search stamps", "stamps.html"),
                ("Stamp your build", "docs/latest/owners.html"), ("Connect an AI tool", "docs/latest/agents.html"),
                ("Status", "status.html")]),
    ("Build with it", [("Documentation", "docs/"), ("Protocol", "docs/latest/protocol.html"),
                       ("API reference", "https://registry.grantstamp.io/v1/docs"), ("Source on GitHub", REPO),
                       ("grantstamp on PyPI", "https://pypi.org/project/grantstamp/"),
                       ("Changelog", "docs/latest/changelog.html")]),
    ("Check it yourself", [("Security", "security.html"), ("How verification works", "docs/latest/verification.html"),
                           ("Public log witness", f"{REPO}/tree/main/witness"),
                           ("Archived release (DOI)", "https://doi.org/10.5281/zenodo.24640292"),
                           ("Report a vulnerability", "security.html#report")]),
    ("The small print", [("Terms", "docs/latest/terms.html"), ("Privacy", "docs/latest/privacy.html"),
                         ("Case policy", "docs/latest/case-policy.html"),
                         ("Legal notes", "docs/latest/legal.html"),
                         ("Trademark policy", f"{REPO}/blob/main/TRADEMARK.md"),
                         ("contact@grantstamp.io", "mailto:contact@grantstamp.io")]),
]

# Gifts to the author: one line in the footer of every page. Leave both addresses empty to show nothing.
# Paste your PUBLIC receiving addresses here (never a recovery phrase or private key), then run
# `python scripts/build_site.py` and commit. The script refuses an address that fails its checks.
GIFT = {
    "Bitcoin": "bc1qnkgc43jrvkkryreg0lwc67cvtmh2hqsjngygdn",
    "Ethereum": "0xdC232BcBE2D353B4FC9520B267f43B51471aD7F8",
}
GIFT_TITLE = "Support my work"
GIFT_LINE = ("I build Grantstamp on my own, alongside my studies. Your donation helps me keep studying and keep "
             "making useful things for everyone online. Grantstamp stays free either way.")

# Documentation pages: (section, slug, title, source). A source is a path in the repository, or
# "cli:" for the generated command reference. Pages whose source is missing in a version are skipped.
DOCS = [  # grouped by what the reader came to do; the pager follows this order
    ("Start here", "index", "Overview", "docs/overview.md"),
    ("Start here", "problem", "The problem", "docs/01-problem.md"),
    ("Start here", "how-a-check-works", "How a check works", "docs/how-a-check-works.md"),
    ("Start here", "how-trust-works", "How trust works", "docs/how-trust-works.md"),
    ("Protect your work", "owners", "Register your first stamp", "docs/owners.md"),
    ("Protect your work", "accountability", "Who can stamp, and conflicts", "docs/accountability.md"),
    ("Protect your work", "origin", "Origin before power", "docs/design/0.7.2-origin.md"),
    ("For AI tools", "agents", "Connect an AI tool", "docs/agents.md"),
    ("For AI tools", "attestation", "Attestation protocol", "spec/attestation.md"),
    ("Check our work", "verification", "Verify a stamp yourself", "docs/verification.md"),
    ("Check our work", "mirrors-and-witnesses", "Mirrors and witnesses", "docs/design/0.4-untrusted-nodes.md"),
    ("Check our work", "moves-anchors-arbiters", "Moves, anchors and arbiters", "docs/design/0.6-place-in-line.md"),
    ("Check our work", "more-than-one-registry", "More than one registry", "docs/design/0.7-more-than-one-registry.md"),
    ("Check our work", "sealed-map", "The sealed map", "docs/design/0.7-sealed-map.md"),
    ("Check our work", "prose", "Fingerprints for prose", "docs/design/0.7.5-prose.md"),
    ("Check our work", "order-proofs", "Order proofs", "docs/design/0.7-order-proofs.md"),
    ("Check our work", "post-quantum", "Planning for quantum computers", "docs/design/post-quantum.md"),
    ("Check our work", "threat-model", "Threat model", "docs/threat-model.md"),
    ("Check our work", "solutions", "Design decisions", "docs/02-solutions.md"),
    ("Help run the network", "join", "Run a mirror or a witness", "docs/join.md"),
    ("Help run the network", "run-a-registry", "Run a registry", "docs/05-integrations.md"),
    ("Reference", "architecture", "Architecture", "docs/03-architecture.md"),
    ("Reference", "implementation", "Implementation and API", "docs/04-implementation.md"),
    ("Reference", "cli", "Command reference", "cli:"),
    ("Reference", "protocol", "Protocol specification", "spec/grantstamp-protocol-v0.2.md"),
    ("Project", "roadmap", "Roadmap", "ROADMAP.md"),
    ("Project", "governance", "How the project is run", "GOVERNANCE.md"),
    ("Project", "changelog", "Changelog", "CHANGELOG.md"),
    ("Policies", "terms", "Terms", "docs/TERMS.md"),
    ("Policies", "privacy", "Privacy", "docs/PRIVACY.md"),
    ("Policies", "case-policy", "Case policy", "docs/DISPUTES.md"),
    ("Policies", "legal", "Legal notes", "docs/LEGAL.md"),
]


def href(root: str, target: str) -> str:
    return target if re.match(r"^(https?:|mailto:)", target) else root + target


THEME_ICON = ('<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.4" fill="none" '
              'stroke="currentColor" stroke-width="1.8"/><path d="M12 3.6a8.4 8.4 0 0 0 0 16.8z" fill="currentColor"/></svg>')
CARET = '<svg class="caret" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'


def newest_docs() -> str:
    return next((v["version"] for v in versions() if v.get("latest")), "")


def docs_pages() -> dict[str, tuple[str, str]]:
    """slug: (group, title) of the newest documentation, in the order of DOCS."""
    return {slug: (sec, title) for sec, slug, title, _src in DOCS}


def header(root: str, active: str) -> str:
    newest = newest_docs()
    pages = docs_pages()
    doc = lambda slug: href(root, f"docs/{newest}/{slug}.html" if newest else "docs/")
    cols = []
    for col in DOCS_MENU:
        part = []
        for sec in col:
            items = "".join(f'<li><a href="{doc(slug)}">{html.escape(title)}</a></li>'
                            for slug, (g, title) in pages.items() if g == sec)
            part.append(f'<p class="grp-h">{html.escape(sec)}</p><ul>{items}</ul>')
        cols.append(f'<div class="col">{"".join(part)}</div>')
    all_pages = (f'<p class="all"><a href="{doc("contents")}">All pages and their sections</a>'
                 f'<a href="{href(root, "docs/")}">Documentation home</a></p>')
    here = ' class="here"' if active == "docs" else ""
    current = ' aria-current="page"'
    plain = "".join(f'<a href="{href(root, t)}"{current if k == active else ""}>{label}</a>'
                    for k, label, t in NAV)
    cta_cur = ' aria-current="page"' if active == "check" else ""
    cta = f'<a class="btn primary" href="{href(root, "check.html")}"{cta_cur}>Check a file</a>'
    desktop = (f'<nav class="primary" aria-label="Main">'
               f'<details class="pop mega" name="hdr"><summary{here}>Docs{CARET}</summary>'
               f'<div class="panel docs-menu"><div class="cols">{"".join(cols)}</div>{all_pages}</div></details>'
               f'{plain}<a href="{REPO}">GitHub</a>{cta}</nav>')
    short = "".join(f'<a href="{doc(slug)}">{html.escape(pages[slug][1])}</a>' for slug in DOCS_SHORT if slug in pages)
    phone = (f'<details class="menu"><summary>Menu</summary><nav aria-label="Main">'
             f'<div class="grp" role="group" aria-label="Docs"><p class="grp-h" aria-hidden="true">Docs</p>{short}'
             f'<a href="{doc("contents")}">All pages</a></div>'
             f'<div class="grp" role="group" aria-label="More"><p class="grp-h" aria-hidden="true">More</p>{plain}'
             f'<a href="{REPO}">GitHub</a></div>{cta}</nav></details>')
    theme = (f'<button class="theme" type="button" data-theme-toggle aria-label="Use the dark theme" '
             f'title="Dark theme">{THEME_ICON}</button>')
    return (f'<a class="skip" href="#main">Skip to content</a>\n<header class="bar">\n'
            f'  <a class="logo" href="{root}./" aria-label="Grantstamp home">{LOGO}<span>Grantstamp</span></a>\n'
            f'  {desktop}\n  {theme}\n  {phone}\n</header>')


_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_ok(addr: str) -> bool:
    """BIP-173 / BIP-350 checksum for bc1... addresses (segwit and taproot)."""
    if addr != addr.lower() or not addr.startswith("bc1") or any(c not in _B32 for c in addr[3:]):
        return False
    values = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"] + [_B32.index(c) for c in addr[3:]]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk in (1, 0x2BC830A3)


def _base58check_ok(addr: str) -> bool:
    """Checksum for legacy 1... and 3... addresses."""
    import hashlib

    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if any(c not in alphabet for c in addr):
        return False
    n = 0
    for c in addr:
        n = n * 58 + alphabet.index(c)
    raw = n.to_bytes(25, "big") if n < 256 ** 25 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def check_gift_address(coin: str, addr: str) -> None:
    ok = (_bech32_ok(addr) or (addr[:1] in "13" and _base58check_ok(addr))) if coin == "Bitcoin" else \
        bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", addr))
    if not ok:
        sys.exit(f"The {coin} address in GIFT does not look right: {addr!r}. Copy it again from your wallet; "
                 "money sent to a mistyped address cannot be recovered.")


def gift(root: str) -> str:
    """The donation line, or nothing when no address is set."""
    rows = []
    for coin, addr in GIFT.items():
        addr = addr.strip()
        if not addr:
            continue
        check_gift_address(coin, addr)
        qr = SITE / "assets" / f"gift-{coin.lower()}.svg"
        img = (f'<a class="qr" href="{root}assets/{qr.name}"><img src="{root}assets/{qr.name}" width="80" height="80" '
               f'alt="QR code for the {coin} address"></a>') if qr.exists() else ""
        rows.append(f'<li>{img}<span><b>{coin}</b><code>{addr}</code>'
                    f'<button type="button" data-copy="{addr}" aria-label="Copy address for {coin}">Copy address</button></span></li>')
    if not rows:
        return ""
    return (f'    <section class="gift" id="support" aria-labelledby="support-title"><div class="gift-text">'
            f'<h2 id="support-title">{html.escape(GIFT_TITLE)}</h2><p>{html.escape(GIFT_LINE)}</p>'
            f'<p class="gift-check">The same addresses are in the <a href="{REPO}#support-my-work">README on GitHub</a>, '
            'so you can check them before you send anything.</p></div>'
            f'<ul>{"".join(rows)}</ul></section>\n')


def write_gift_qr() -> None:
    """QR codes for the addresses in GIFT, as static files. Needs: pip install segno."""
    wanted = {f"gift-{coin.lower()}.svg": (coin, addr.strip()) for coin, addr in GIFT.items() if addr.strip()}
    for old in (SITE / "assets").glob("gift-*.svg"):
        if old.name not in wanted:
            old.unlink()
    if not wanted:
        return
    try:
        import segno
    except ImportError:
        print("segno is not installed, so no QR codes were made (pip install segno)")
        return
    for name, (coin, addr) in wanted.items():
        check_gift_address(coin, addr)
        text = f"bitcoin:{addr}" if coin == "Bitcoin" else addr
        segno.make(text, error="m").save(str(SITE / "assets" / name), scale=4, border=3, dark="#15102e",
                                         light="#ffffff", xmldecl=False, nl=False)


def footer(root: str) -> str:
    cols = []
    for title, links in FOOTER:
        items = "".join(f'<li><a href="{href(root, t)}">{html.escape(label)}</a></li>' for label, t in links)
        cols.append(f"<div><h2>{title}</h2><ul>{items}</ul></div>")
    brand_col = (f'<div class="foot-brand"><a class="logo" href="{root}./" aria-label="Grantstamp home">{LOGO}'
                 '<span>Grantstamp</span></a><p>An open registry that AI tools check before they '
                 'touch a file. Owners say what they allow.</p></div>')
    return (f'<footer>\n  <div class="engrave" aria-hidden="true"></div>\n  <div class="wrap">\n    <div class="foot">{brand_col}<nav class="foot-cols" '
            f'aria-label="Site">{"".join(cols)}</nav></div>\n{gift(root)}'
            '    <div class="legal"><p>\u00a9 2026 The Grantstamp Authors. Grantstamp\u2122 is an open-source '
            'project, not tied to any company. Client under Apache-2.0, registry server under AGPL-3.0, protocol under CC BY 4.0.</p>'
            '<p class="build" data-build>registry and site versions load here</p></div>\n  </div>\n</footer>\n'
            f'<script src="{root}assets/site.js" defer></script>')


def versions() -> list[dict]:
    f = SITE / "docs" / "versions.json"
    return json.loads(f.read_text()) if f.exists() else []


def version_select(current: str, page: str = "index.html") -> str:
    """Links to the same page in every version (or that version's first page). Links, not a menu that
    navigates on change, so moving through the choices with the keyboard never leaves the page."""
    links = []
    for v in versions():
        ver = v["version"]
        target = page if (SITE / "docs" / ver / page).exists() else "index.html"
        label = f'{ver}{" (latest)" if v.get("latest") else ""}'
        cur = ' aria-current="page"' if ver == current else ""
        links.append(f'<li><a href="../{ver}/{target}"{cur}>{label}</a></li>')
    return (f'<div class="versions" role="group" aria-label="Documentation versions"><span>Version</span>'
            f'<ul>{"".join(links)}</ul></div>')


def release() -> str:
    """The client's version, as this checkout would release it."""
    return re.search(r'__version__ = "([^"]+)"', (ROOT / "src" / "grantstamp" / "__init__.py").read_text()).group(1)


# Styles and scripts are linked with a hash of their contents, so a cache or a browser that kept an older copy
# fetches the new one as soon as it changes.
VERSIONED = ("style.css", "config.js", "site.js", "docs.js", "check-page.js", "stamps.js", "status.js", "stamp-page.js",
             "case-page.js")
ASSET_LINK = re.compile(r'((?:href|src)="(?:\.\./)*/?assets/)([a-z0-9-]+\.(?:css|js))(?:\?v=[0-9a-f]+)?"')


def asset_versions() -> dict[str, str]:
    return {name: hashlib.sha256((SITE / "assets" / name).read_bytes()).hexdigest()[:10]
            for name in VERSIONED if (SITE / "assets" / name).exists()}


CHECKER_IMPORT = re.compile(r'(from "\./)(grantstamp-check\.js)(?:\?v=[0-9a-f]+)?(")')


def version_imports() -> int:
    """The check page's script names the checker it imports with a hash of the checker's contents, as pages name
    their scripts, so a browser never runs a new page against an old copy of the feature rules. This runs before
    the pages are stamped, since the importer's own hash changes with it."""
    v = hashlib.sha256((SITE / "assets" / "grantstamp-check.js").read_bytes()).hexdigest()[:10]
    page = SITE / "assets" / "check-page.js"
    old = page.read_text()
    text = CHECKER_IMPORT.sub(lambda g: f"{g.group(1)}{g.group(2)}?v={v}{g.group(3)}", old)
    if text != old:
        page.write_text(text)
    return int(text != old)


def stamp_chrome() -> int:
    """Rewrite the header, footer and version switcher in every page. Returns how many files changed."""
    changed = version_imports()
    versions_of = asset_versions()
    for page in sorted(SITE.rglob("*.html")):
        rel = page.relative_to(SITE)
        root = "/" if rel.name == "404.html" else "../" * (len(rel.parts) - 1)  # 404 is served at any depth
        text = old = page.read_text()
        m = re.search(r'<!-- chrome:header( active="([a-z]*)")? -->', text)
        if not m:
            continue
        active = m.group(2) or ""
        text = re.sub(r'(<!-- chrome:header[^>]*-->).*?(<!-- /chrome:header -->)',
                      lambda g: f"{g.group(1)}\n{header(root, active)}\n{g.group(2)}", text, flags=re.S)
        text = re.sub(r'(<!-- chrome:footer -->).*?(<!-- /chrome:footer -->)',
                      lambda g: f"{g.group(1)}\n{footer(root)}\n{g.group(2)}", text, flags=re.S)
        # one colour for the browser's toolbar: the light theme's paper. site.js follows the theme the reader picks.
        text = re.sub(r'(<meta name="theme-color"[^>]*>\n)+', '<meta name="theme-color" content="#f3f3ef">\n', text)
        if rel.as_posix() == "index.html":   # what the live strip shows until the registry answers
            text = re.sub(r'(data-live="version">)[^<]*<', lambda g: f"{g.group(1)}{release()}<", text)
        if "og:image" not in text and "</head>" in text:
            touch = f'<link rel="apple-touch-icon" href="{root}assets/touch-icon.png">\n'
            text = text.replace("</head>", HEAD_EXTRAS + touch + "</head>", 1)
        v = re.search(r'<!-- chrome:versions current="([0-9.]+)" -->', text)
        if v:
            text = re.sub(r'(<!-- chrome:versions[^>]*-->).*?(<!-- /chrome:versions -->)',
                          lambda g: f"{g.group(1)}{version_select(v.group(1), rel.name)}{g.group(2)}", text, flags=re.S)
        bn = re.search(r'<!-- chrome:banner slug="([a-z0-9-]+)" -->', text)
        if v and bn:
            newest = next((x["version"] for x in versions() if x.get("latest")), v.group(1))
            note = "" if v.group(1) == newest else (
                f'<div class="old-version"><p>This is the documentation for version {v.group(1)}. '
                f'<a href="../{newest}/{bn.group(1)}.html">Read this page for version {newest}</a>, the latest.</p></div>'
                if (SITE / "docs" / newest / f"{bn.group(1)}.html").exists() else
                f'<div class="old-version"><p>This is the documentation for version {v.group(1)}. '
                f'<a href="../{newest}/index.html">Read the documentation for version {newest}</a>, the latest.</p></div>')
            text = re.sub(r'(<!-- chrome:banner[^>]*-->).*?(<!-- /chrome:banner -->)',
                          lambda g: f"{g.group(1)}{note}{g.group(2)}", text, flags=re.S)
        text = ASSET_LINK.sub(lambda g: f'{g.group(1)}{g.group(2)}'
                              + (f'?v={versions_of[g.group(2)]}' if g.group(2) in versions_of else '') + '"', text)
        if text != old:
            page.write_text(text)
            changed += 1
    return changed


STAMP_ID = re.compile(r"[a-z]{3,5}_[0-9a-z]{16}")
DRAW = """
const P = (require(process.argv[2]), globalThis.GrantstampStampPage);
const cases = JSON.parse(require("node:fs").readFileSync(process.argv[3], "utf8"));
process.stdout.write(JSON.stringify(cases.map(c => P.render(c.stamp, c.log, c.opts))));
"""


def _drawn(cases: list[dict]) -> list[str] | None:
    """Each stamp's page content, drawn by the script the browser runs (assets/stamp-page.js), in node. None
    without node: the pages then carry a summary only."""
    node = shutil.which("node")
    if not node or not cases:
        return None
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "draw.js").write_text(DRAW)
        (Path(tmp) / "cases.json").write_text(json.dumps(cases))
        res = subprocess.run([node, str(Path(tmp) / "draw.js"), str(SITE / "assets" / "stamp-page.js"),
                              str(Path(tmp) / "cases.json")], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"stamp pages: node could not draw them, so they carry a summary only: {res.stderr.strip()[:300]}")
        return None
    return json.loads(res.stdout)


def stamp_pages(site_url: str, api: str = "https://registry.grantstamp.io") -> int:
    """A page for each stamp the mirror holds, at /s/<stamp id>, after the mirror is copied into /registry/.

    It is the not-found page, which draws any stamp from its address (assets/stamp-page.js), with the stamp's
    title in its head and the stamp's record drawn in, from the mirror's checked copy. So a shared link answers 200
    and shows what it points to, and a reader or a tool that runs no script still sees the owner's policy. A browser
    then draws the registry's live record over it. A stamp with no page here, unlisted or registered since the last
    copy, is drawn by the not-found page all the same, in a browser. Returns how many pages were written."""
    index = SITE / "registry" / "records" / "index.json"
    if not index.exists():
        return 0
    base = (SITE / "404.html").read_text()
    site_url, api = site_url.rstrip("/"), api.rstrip("/")
    listing = json.loads(index.read_text())
    rows = [r for r in listing.get("stamps", []) if STAMP_ID.fullmatch(str(r.get("id") or ""))]
    records: dict[str, dict] = {}
    for r in rows:
        f = SITE / "registry" / "records" / f"{r['id']}.json"
        try:
            rec = json.loads(f.read_text())
            if rec["stamp"]["id"] == r["id"]:
                records[r["id"]] = rec
        except (OSError, ValueError, KeyError, TypeError):
            pass
    made = int(time.time())
    cases = [{"stamp": rec["stamp"], "log": (rec.get("proof") or {}).get("log") or [],
              "opts": {"api": api, "page": f"{site_url}/s/{sid}", "site": "/", "now": made * 1000}}
             for sid, rec in records.items()]
    drawn = dict(zip(records, _drawn(cases) or []))
    updated = listing.get("updated")
    copied = (f"{time.gmtime(updated).tm_mday} {time.strftime('%b %Y, %H:%M', time.gmtime(updated))} UTC"
              if isinstance(updated, int) else "")
    out = SITE / "s"
    out.mkdir(exist_ok=True)
    written = 0
    for r in rows:
        sid = r["id"]
        e = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
        title, owner = r.get("title"), (r.get("owner") or {}).get("name")
        desc = f"{title}, registered by {owner} on Grantstamp. See what the owner allows."
        url = f"{site_url}/s/{sid}"
        head = (f'<title>{e(title)} | Grantstamp stamp</title>\n<meta name="description" content="{e(desc)}">\n'
                f'<meta property="og:title" content="{e(title)} | Grantstamp stamp">\n'
                f'<meta property="og:description" content="{e(desc)}">\n<meta property="og:url" content="{e(url)}">\n'
                f'<link rel="canonical" href="{e(url)}">\n'
                f'<link rel="alternate" type="application/json" href="{e(api)}/v1/stamps/{sid}">'
                + ('' if r.get("status") == "active" else '\n<meta name="robots" content="noindex">'))
        live = (f'AI agents and tools can read the live record at <code>{e(api)}/v1/stamps/{sid}</code>.')
        if sid in drawn:
            note = (f'<p class="fine">This is the copy kept on this website{", made " + copied if copied else ""}. '
                    f'A browser shows the registry\'s live record. {live}</p>\n')
            body = drawn[sid].replace('<div class="wrap" style="padding-top:2rem;padding-bottom:3rem">\n',
                                      '<div class="wrap" style="padding-top:2rem;padding-bottom:3rem">\n' + note, 1)
            main = f'<main id="main" class="plain" data-stamp="{sid}">{body}</main>'
        else:
            when = time.gmtime(int(r["created"])) if isinstance(r.get("created"), int) else None
            on = f" on {when.tm_mday} {time.strftime('%b %Y', when)}" if when else ""
            main = (f'<main id="main" class="plain" data-stamp="{sid}"><div class="wrap" '
                    'style="padding-top:2rem;padding-bottom:3rem">\n'
                    f'<p class="eyebrow">Stamp ID {sid}</p>\n<h1>{e(title)} <small>{e(r.get("version") or "")}</small></h1>\n'
                    f'<p class="lead" id="msg">Registered by {e(owner)}{on}. The owner\'s policy and the proof load here.</p>\n'
                    f'<p class="fine">{live}</p>\n</div></main>')
        page = re.sub(r'<title>.*?</title>\n<meta name="description" content="[^"]*">', lambda _: head, base,
                      count=1, flags=re.S)
        page = re.sub(r'<main id="main".*?</main>', lambda _: main, page, count=1, flags=re.S)
        if page.count(sid) < 3:
            raise SystemExit("404.html has changed shape: the stamp pages could not be written")
        (out / f"{sid}.html").write_text(page)
        written += 1
    return written


# ---------------------------------------------------------------- documentation
def cli_reference(source: Path) -> str:
    """Markdown for every command's --help, taken from the client in ``source``."""
    code = r'''
import argparse, sys
from grantstamp.cli import build_parser

def walk(parser, name):
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    yield name, parser.format_help()
    for a in subs:
        for sub, p in a.choices.items():
            yield from walk(p, f"{name} {sub}")

for name, text in walk(build_parser(), "grantstamp"):
    print("\x1e" + name + "\x1f" + text)
'''
    env = {**os.environ, "PYTHONPATH": str(source / "src"), "COLUMNS": "96", "GRANTSTAMP_HOME": "/nonexistent"}
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout
    parts = ["# Command reference\n\nEvery command of the `grantstamp` tool, as printed by `--help`. "
             "Install it with `pip install grantstamp`.\n"]
    for block in out.split("\x1e")[1:]:
        name, text = block.split("\x1f", 1)
        text = re.sub(r"\(default: config, \$GRANTSTAMP_REGISTRY or [^)]*\)",
                      "(default: config, $GRANTSTAMP_REGISTRY or the public registry)", text.rstrip())
        depth = name.count(" ")
        parts.append(f"{'#' * min(2 + depth, 4)} `{name}`\n\n```text\n{text}\n```\n")
    return "\n".join(parts)


def markdown_version() -> str:
    import markdown

    return markdown.__version__


def source_headings(md_text: str) -> int:
    """Second- and third-level headings outside fenced code, as Python-Markdown reads them: as many as the page must
    show. "##Heading" is one, and so is a line of a paragraph's first line underlined with dashes."""
    count, fence = 0, ""
    lines = md_text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"(`{3,}|~{3,})", line)
        if m and (not fence or m.group(1).startswith(fence)):
            fence = "" if fence else m.group(1)
            continue
        if fence:
            continue
        if re.match(r"#{2,3}(?!#)", line):
            count += 1
        elif (re.fullmatch(r"-+ *", line) and i and lines[i - 1].strip() and (i == 1 or not lines[i - 2].strip())
              and not re.match(r"#|\s|[-*+] |\d+\. |\||>", lines[i - 1])):
            count += 1
    return count


# what Python-Markdown writes, with the extensions render() uses, and elements that show what they hold. Anything
# else on a page, such as details, dialog or noscript, or an attribute made of words, is text it read as HTML
MARKDOWN_TAGS = frozenset({"a", "abbr", "b", "blockquote", "br", "caption", "cite", "code", "dd", "del", "div", "dl",
                           "dt", "em", "figcaption", "figure", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img",
                           "ins", "kbd", "li", "mark", "ol", "p", "pre", "q", "s", "samp", "small", "span", "strong",
                           "sub", "sup", "table", "tbody", "td", "th", "thead", "tr", "u", "ul", "var"})
MARKDOWN_ATTRS = frozenset({"align", "alt", "class", "height", "href", "id", "src", "style", "title", "width"})
OPEN_END_TAG = re.compile(r"`[^`\n]*</[A-Za-z][\w.:-]*(?![\w.:-])(?!\s*/?>)[^`\n]*`")


def _prose_lines(md_text: str) -> list[str]:
    """The lines outside fenced code."""
    out, fence = [], ""
    for line in md_text.splitlines():
        m = re.match(r"(`{3,}|~{3,})", line)
        if m and (not fence or m.group(1).startswith(fence)):
            fence = "" if fence else m.group(1)
            continue
        if not fence:
            out.append(line)
    return out


def _shown_words(body: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9]+", html.unescape(re.sub(r"<!--.*?-->|<[^>]+>", " ", body, flags=re.S)))


def lost_content(md_text: str, body: str, heads: list) -> str:
    """Why a rendered page cannot be what its Markdown says, or "". Python-Markdown took a code span that held an
    unfinished closing tag, such as one of a script element, for raw HTML and dropped the rest of the page. So no
    code span may hold one, every section must be there, the page may hold no element or attribute that Markdown
    does not write and no comment that never closes, and the last words of the source's last block, rendered
    alone, must be among the page's last words."""
    for line in _prose_lines(md_text):
        if OPEN_END_TAG.search(line):
            return f"a code span holds an unfinished closing tag, which Markdown reads as HTML: {line.strip()[:80]}"
    shown, want = sum(1 + len(kids) for _hid, _name, kids in heads), source_headings(md_text)
    if shown != want:
        return f"{want} sections in the Markdown, {shown} on the page"
    for m in re.finditer(r"</?([A-Za-z][\w-]*)([^>]*)>?", body):
        name = m.group(1).lower()
        attrs = {a.lower() for a in re.findall(r"""([^\s"'=/<>]+)(?=\s*=|\s|/|$)""", re.sub(r'"[^"]*"|\'[^\']*\'', " ",
                                                                                         m.group(2)))}
        if name not in MARKDOWN_TAGS or not attrs <= MARKDOWN_ATTRS:
            return f"an element Markdown does not write, so it read text as HTML: {m.group(0)[:60]}"
    if re.search(r"<!--(?![\s\S]*?-->)", body):
        return "a comment that never closes: a browser shows nothing after it"
    blocks = re.split(r"\n\s*\n", md_text.strip())
    refs = "\n".join(re.findall(r"(?m)^ {0,3}\[[^\]]+\]:.*$", md_text))   # so reference links render as links
    words = _shown_words(body)[-40:]
    for block in reversed(blocks):   # the last block that shows words, as Markdown shows them
        tail = _shown_words(render(block + "\n\n" + refs)[0])[-3:]
        if tail:
            if not any(words[i:i + len(tail)] == tail for i in range(len(words) - len(tail) + 1)):
                return f"the page does not end with the source's last words: {' '.join(tail)}"
            break
    return ""


def render(md_text: str) -> tuple[str, list[tuple[str, str, list[tuple[str, str]]]]]:
    """HTML for a page, and its headings: each second-level heading with the third-level ones under it."""
    import markdown

    md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists", "toc"],
                           extension_configs={"toc": {"permalink": "#", "permalink_class": "anchor",
                                                      "permalink_title": "Link to this section",
                                                      "toc_depth": "2-3"}})
    body = md.convert(md_text)
    # with toc_depth 2-3 the title is left out, so the top of the outline is the page's sections
    heads = [(t["id"], html.unescape(t["name"]), [(c["id"], html.unescape(c["name"])) for c in t["children"]])
             for t in md.toc_tokens]  # type: ignore[attr-defined]
    return body, heads


def inline_diagrams(body: str, source: Path, current_src: str) -> str:
    """Put the SVG diagrams a page shows into the page itself, so they take the site's colours and type.

    In the Markdown a diagram is an ordinary image (docs/img/*.svg), which is how GitHub shows it. Each
    file carries its own colours for that. Here its <style> block is dropped and the site's styles apply.
    """
    def one(m: re.Match) -> str:
        tag = m.group(1)
        src = re.search(r'src="([^"]+\.svg)"', tag)
        alt = re.search(r'alt="([^"]*)"', tag)
        if not src or re.match(r"^https?:", src.group(1)):
            return m.group(0)
        f = source / posixpath.normpath(posixpath.join(posixpath.dirname(current_src), src.group(1)))
        if not f.is_file():
            raise SystemExit(f"{current_src}: diagram {src.group(1)} not found")
        svg = re.sub(r"(?s)<style>.*?</style>\s*", "", f.read_text().strip())
        svg = svg.replace(' xmlns="http://www.w3.org/2000/svg"', "", 1)
        label = (alt.group(1) if alt else "Diagram") + " (scrolls sideways on a small screen)"
        return f'<figure class="diagram scroll-x" tabindex="0" role="region" aria-label="{label}">\n{svg}\n</figure>'

    return re.sub(r"<p>(<img [^>]*>)</p>", one, body)


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def build_docs(version: str, source: Path, ref: str, latest: bool) -> None:
    out = SITE / "docs" / version
    out.mkdir(parents=True, exist_ok=True)
    pages = [(sec, slug, title, src) for sec, slug, title, src in DOCS
             if src == "cli:" or (source / src).exists()]
    if not any(slug == "index" for _s, slug, _t, _x in pages):  # 0.1 had no overview page
        first = next(p for p in pages if p[1] == "problem")
        pages = [("Start here", "index", "The problem", first[3])] + [p for p in pages if p[1] != "problem"]
    by_source = {src: slug for _s, slug, _t, src in pages}
    esc = html.escape
    current_src = ""

    def rewrite(m: re.Match) -> str:
        url, frag = m.group(2), m.group(3) or ""
        if not url or re.match(r"^(https?:|mailto:)", url):
            return m.group(0)
        target = posixpath.normpath(posixpath.join(posixpath.dirname(current_src), url))
        if target in by_source:
            return f'{m.group(1)}{by_source[target]}.html{frag}"'
        return f'{m.group(1)}{REPO}/blob/{ref}/{target}{frag}"'

    # First every page's HTML and headings, since the contents page lists the sections of all of them.
    done = []
    for sec, slug, title, src in pages:
        current_src = "docs/cli.md" if src == "cli:" else src
        text = cli_reference(source) if src == "cli:" else (source / src).read_text()
        text = re.sub(r"\A# \d+\. ", "# ", text)                      # "# 3. Architecture" -> "# Architecture"
        text = re.sub(r"(?m)^(#{2,3}) \d+\.\d+ ", r"\1 ", text)       # "## 5.2 GitHub" -> "## GitHub"
        body, heads = render(text)
        problem = lost_content(text, body, heads)
        if problem:   # Markdown took something for raw HTML and dropped the rest of the page (0.7.5 reviews)
            raise SystemExit(f"{current_src}: {problem}")
        body = inline_diagrams(body, source, current_src)
        body = re.sub(r'(<a [^>]*href=")([^"#]*)(#[^"]*)?"', rewrite, body)
        body = body.replace("<table>", '<table tabindex="0">')
        done.append((sec, slug, title, src, body, heads))
    groups = list(dict.fromkeys(p[0] for p in pages))

    def sidebar(current: str, heads: list) -> str:
        """Every page by group. Under the page being read, its sections: the docs' second level."""
        cur = ' aria-current="page"' if current == "contents" else ""
        parts = [f'<p class="all-pages"><a href="contents.html"{cur}>All pages and their sections</a></p>']
        for sec in groups:
            items = []
            for s2, slug, title, _x in pages:
                if s2 != sec:
                    continue
                here = slug == current
                sub = ""
                if here and len(heads) > 1:
                    sub = ('<ul class="sections">' + "".join(f'<li><a href="#{hid}">{esc(name)}</a></li>'
                                                            for hid, name, _k in heads) + "</ul>")
                mark = ' aria-current="page"' if here else ""
                items.append(f'<li><a href="{slug}.html" data-slug="{slug}"{mark}>{esc(title)}</a>{sub}</li>')
            parts.append(f'<h2>{esc(sec)}</h2><ul>{"".join(items)}</ul>')
        return "".join(parts)

    def toc(heads: list) -> str:
        """On this page: the sections, and the parts of each section."""
        if len(heads) < 2:
            return ""
        items = []
        for hid, name, kids in heads:
            sub = ("<ol>" + "".join(f'<li><a href="#{k}">{esc(n)}</a></li>' for k, n in kids) + "</ol>") if kids else ""
            items.append(f'<li><a href="#{hid}">{esc(name)}</a>{sub}</li>')
        return ('\n  <details class="toc" open><summary>On this page</summary>'
                f'<nav aria-label="On this page"><ol>{"".join(items)}</ol></nav></details>')

    def crumbs(sec: str, title: str) -> str:
        group = f'<li><a href="contents.html#{slugify(sec)}">{esc(sec)}</a></li>' if sec else ""
        return (f'<nav class="crumbs" aria-label="Breadcrumb"><ol><li><a href="index.html">Docs {version}</a></li>'
                f'{group}<li><span aria-current="page">{esc(title)}</span></li></ol></nav>\n')

    def write(slug: str, title: str, nav: str, side: str, top: str, body: str, pager: str, edit: str) -> None:
        banner = f'<!-- chrome:banner slug="{slug}" --><!-- /chrome:banner -->\n'
        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} | Grantstamp {version} docs</title>
<meta name="description" content="{esc(title)}: Grantstamp {version} documentation.">
<meta name="generator" content="scripts/build_site.py, Markdown {markdown_version()}">
<link rel="icon" href="../../assets/favicon.svg">
<link rel="stylesheet" href="../../assets/style.css">
<script src="../../assets/config.js"></script>
</head>
<body class="page">
<!-- chrome:header active="docs" -->
<!-- /chrome:header -->
<div class="docs">
  <nav class="docs-nav" aria-label="Documentation">
    <details open><summary>Documentation menu</summary>
    <!-- chrome:versions current="{version}" --><!-- /chrome:versions -->
    {nav}
    </details>
  </nav>{side}
  <main id="main" class="prose">
{top}{banner}{body}
{pager}
    <p class="docs-foot">{edit}Documentation for Grantstamp {version}, licensed CC BY 4.0.</p>
  </main>
</div>
<!-- chrome:footer -->
<!-- /chrome:footer -->
<script src="../../assets/docs.js" defer></script>
</body>
</html>
"""
        (out / f"{slug}.html").write_text(page)

    for i, (sec, slug, title, src, body, heads) in enumerate(done):
        prev_ = pages[i - 1] if i else None
        next_ = pages[i + 1] if i + 1 < len(pages) else None
        pager = '<nav class="pager" aria-label="Previous and next page">'
        if prev_:
            pager += f'<a class="prev" href="{prev_[1]}.html"><span>Previous</span>{esc(prev_[2])}</a>'
        if next_:
            pager += f'<a class="next" href="{next_[1]}.html"><span>Next</span>{esc(next_[2])}</a>'
        pager += "</nav>"
        edit = "" if src == "cli:" else (f'<a href="{REPO}/blob/{ref}/{src}">Source of this page on GitHub</a>. ')
        write(slug, title, sidebar(slug, heads), toc(heads), crumbs(sec, title), body, pager, edit)

    # All pages: the documentation's index, three levels deep (topic, page, section).
    blocks = []
    for sec in groups:
        rows = []
        for s2, slug, title, _src, _body, heads in done:
            if s2 != sec:
                continue
            parts = "".join(f'<li><a href="{slug}.html#{hid}">{esc(name)}</a></li>' for hid, name, _k in heads)
            rows.append(f'<li><a class="pg" href="{slug}.html">{esc(title)}</a>'
                        + (f'<ol class="secs">{parts}</ol>' if parts else "") + "</li>")
        blocks.append(f'<section class="contents-group" aria-labelledby="{slugify(sec)}">'
                      f'<h2 id="{slugify(sec)}">{esc(sec)}</h2><ol class="pages">{"".join(rows)}</ol></section>')
    body = ('<h1 id="all-pages">All pages</h1>\n'
            f'<p>Every page of the documentation for Grantstamp {version}, by topic, with the sections of each page.</p>\n'
            + "\n".join(blocks))
    write("contents", "All pages", sidebar("contents", []), "", crumbs("", "All pages"), body, "", "")
    # drop pages that no longer exist in this version
    keep = {f"{slug}.html" for _s, slug, _t, _x in pages} | {"contents.html"}
    for f in out.glob("*.html"):
        if f.name not in keep:
            f.unlink()


def write_versions(version: str, latest: bool) -> None:
    vs = [v for v in versions() if v["version"] != version]
    if latest:
        for v in vs:
            v.pop("latest", None)
    entry = {"version": version, "path": f"{version}/"}
    if latest:
        entry["latest"] = True
    vs.append(entry)
    vs.sort(key=lambda v: [int(x) for x in v["version"].split(".")], reverse=True)
    docs = SITE / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "versions.json").write_text(json.dumps(vs, indent=2) + "\n")
    newest = next(v["version"] for v in vs if v.get("latest"))
    # /docs/ and /docs/latest/<page> send the reader to the newest version.
    redirect = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Grantstamp documentation</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="canonical" href="{to}"><meta http-equiv="refresh" content="0; url={to}">
<script>location.replace("{to}" + location.hash)</script></head>
<body><p><a href="{to}">Grantstamp documentation, version {v}</a></p></body></html>
"""
    (docs / "index.html").write_text(redirect.format(to=f"{newest}/index.html", v=newest))
    latest_dir = docs / "latest"
    latest_dir.mkdir(exist_ok=True)
    for f in latest_dir.glob("*.html"):
        f.unlink()
    for f in sorted((docs / newest).glob("*.html")):
        (latest_dir / f.name).write_text(redirect.format(to=f"../{newest}/{f.name}", v=newest))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", help="docs version to build (default: this checkout's minor version)")
    ap.add_argument("--source", default=str(ROOT), help="checkout to read the docs and CLI from")
    ap.add_argument("--ref", help="git ref that links to GitHub point at (default: v<version>.0 ... or main)")
    ap.add_argument("--chrome", action="store_true", help="only refresh headers, footers and version menus")
    ap.add_argument("--build-info", action="store_true",
                    help="write assets/build.json from $GITHUB_SHA (or $RENDER_GIT_COMMIT)")
    ap.add_argument("--staging", action="store_true",
                    help="mark every page as a staging preview and keep search engines out")
    ap.add_argument("--api", default="https://registry.grantstamp.io",
                    help="with --staging: the registry the pages ask (default: the public registry)")
    ap.add_argument("--stamp-pages", metavar="SITE_URL",
                    help="only write a page for each stamp in the copied mirror, under /s/, for the site at this address")
    ap.add_argument("--registry", default="https://registry.grantstamp.io",
                    help="with --stamp-pages: the registry the stamps are at")
    args = ap.parse_args()

    if args.stamp_pages:
        print(f"stamp pages: {stamp_pages(args.stamp_pages, args.registry)}")
        return
    if not args.chrome:
        sys.path.insert(0, str(ROOT / "src"))
        from grantstamp import __version__

        current = ".".join(__version__.split(".")[:2])
        version = args.version or current
        known = [v["version"] for v in versions()] + [version]
        newest = max(known, key=lambda v: [int(x) for x in v.split(".")])
        latest = version == newest
        write_versions(version, latest)
        build_docs(version, Path(args.source), args.ref or "main", latest)
        write_versions(version, latest)  # again, now that the pages exist, for the /docs/latest/ redirects
        print(f"docs {version}: {len(list((SITE / 'docs' / version).glob('*.html')))} pages")
    if args.build_info:
        commit = os.environ.get("GITHUB_SHA") or os.environ.get("RENDER_GIT_COMMIT") or ""
        info = {"commit": commit, "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if args.staging:
            info["channel"] = "staging"
        (SITE / "assets" / "build.json").write_text(json.dumps(info) + "\n")
    write_gift_qr()
    import importlib.util  # the guilloche artwork, drawn by the script next to this one

    spec = importlib.util.spec_from_file_location("build_art", Path(__file__).with_name("build_art.py"))
    art = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(art)  # type: ignore[union-attr]
    art.write_all(SITE)
    print(f"chrome refreshed in {stamp_chrome()} pages")
    if args.staging:
        print(f"staging: marked {mark_staging(args.api)} pages")



STAGING_NOTE = ('<div class="staging-note" role="note" style="background:#9a5800;color:#fff;text-align:center;'
                'padding:.45rem 1rem;font:600 .95rem/1.4 system-ui,sans-serif">'
                'Staging preview of the next version. It is not the live site. '
                '<a href="https://grantstamp.io/" style="color:#fff;text-decoration:underline">Go to grantstamp.io</a>'
                '</div>')


def mark_staging(api: str) -> int:
    """A staging build only: say so on every page, keep search engines out, and send the pages' checks
    to api. Never commit the result. Returns how many pages changed."""
    (SITE / "robots.txt").write_text("User-agent: *\nDisallow: /\n")
    cfg = SITE / "assets" / "config.js"
    line = f"window.GRANTSTAMP_API = {json.dumps(api)};  // staging build\n"
    if not cfg.read_text().startswith(line):
        cfg.write_text(line + cfg.read_text())
    changed = 0
    for page in sorted(SITE.rglob("*.html")):
        text = old = page.read_text()
        if 'name="robots"' not in text and "</head>" in text:
            text = text.replace("</head>", '<meta name="robots" content="noindex, nofollow">\n</head>', 1)
        if "staging-note" not in text:
            text = re.sub(r"(<body[^>]*>)", lambda m: m.group(1) + "\n" + STAGING_NOTE, text, count=1)
        if text != old:
            page.write_text(text)
            changed += 1
    return changed


if __name__ == "__main__":
    main()
