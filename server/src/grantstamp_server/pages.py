# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Server-rendered public pages (stamp pages linked from embedded notices)."""

from __future__ import annotations

import html
import re
from functools import lru_cache
from importlib import resources
from typing import Any

from grantstamp import brand
from grantstamp.policy import USE_HELP, USES
from grantstamp.util import iso

ACTION_LABEL = {"allow": "Allowed", "ask": "Ask the owner first", "deny": "Not permitted"}


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def qr_svg(url: str) -> bytes:
    import io

    import segno

    buf = io.BytesIO()
    segno.make(url, error="m").save(buf, kind="svg", scale=6, border=3, dark="#1c2330", light="#ffffff",
                                    xmldecl=False, nl=False)
    return buf.getvalue()


def qr_png(url: str) -> bytes:
    import io

    import segno

    buf = io.BytesIO()
    segno.make(url, error="m").save(buf, kind="png", scale=10, border=3, dark="#1c2330", light="#ffffff")
    return buf.getvalue()


def badge_svg(stamp: dict[str, Any]) -> str:
    """A small badge for READMEs and store pages: the brand on the left, the stamp's state on the right."""
    owner = stamp.get("owner") or {}
    if stamp.get("status") != "active":
        state, colour = str(stamp.get("status")), "#93640f"
    elif owner.get("verified"):
        state, colour = "stamped, owner verified", "#5a3ea6"
    else:
        state, colour = "stamped", "#4b5466"
    left, right = 92, 14 + int(len(state) * 6.3)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{left + right}" height="22" role="img" '
            f'aria-label="{brand.BRAND}: {_e(state)}"><title>{brand.BRAND}: {_e(state)}</title>'
            f'<rect width="{left + right}" height="22" rx="4" fill="#1c2330"/>'
            f'<rect x="{left}" width="{right}" height="22" rx="4" fill="{colour}"/>'
            f'<rect x="{left}" width="6" height="22" fill="{colour}"/>'
            '<g fill="none" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
            '<circle cx="12" cy="11" r="6.6"/><path d="M14.2 8.8A3 3 0 1 0 15 11h-2.8"/></g>'
            '<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="24" y="15">{brand.BRAND}</text><text x="{left + 7}" y="15">{_e(state)}</text></g></svg>')


@lru_cache(maxsize=1)
def site_chrome() -> tuple[str, str]:
    """The website's header and footer, with links made absolute, so registry pages match the site."""
    try:
        text = resources.files("grantstamp").joinpath("site", "index.html").read_text(encoding="utf-8")
        head = re.search(r"<!-- chrome:header[^>]*-->(.*?)<!-- /chrome:header -->", text, re.S).group(1)  # type: ignore[union-attr]
        foot = re.search(r"<!-- chrome:footer -->(.*?)<!-- /chrome:footer -->", text, re.S).group(1)  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001  (site not packaged)
        return (f'<header class="bar"><a class="logo" href="/">{brand.BRAND}</a>'
                '<nav><a href="/check">Check a file</a></nav></header>', "")

    def absolute(part: str) -> str:
        return re.sub(r'(href|src)="(?!https?:|mailto:|/|#)(\./)?', r'\1="/', part)

    return absolute(head), absolute(foot)


def _size(n: int | None) -> str:
    v = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "bytes" else f"{v:.1f} {unit}"
        v /= 1024
    return ""


def _when(ts: int | None) -> str:
    import datetime as dt

    if not ts:
        return ""
    d = dt.datetime.fromtimestamp(int(ts), dt.timezone.utc)
    return f"{d.day} {d.strftime('%b %Y, %H:%M')} UTC"


LOG_WORDS = {"stamp.registered": "Registered", "stamp.files": "Files added", "stamp.policy": "Policy changed",
             "stamp.status": "Status changed", "stamp.listing": "Listing changed", "stamp.attested": "Signed by the owner"}


def stamp_page(stamp: dict[str, Any], public_url: str, log: list[dict[str, Any]] | None = None) -> str:
    owner = stamp.get("owner") or {}
    sid = _e(stamp.get("id"))
    url = f"{_e(public_url)}/s/{sid}"
    verified = owner.get("verified_domains") or []
    status = stamp.get("status")
    badges = [f'<span class="badge ok">Verified owner: {_e(", ".join(verified))}</span>' if verified
              else '<span class="badge warn">Owner not verified</span>']
    if stamp.get("owner_signed"):
        badges.append('<span class="badge ok">Signed by the owner</span>')
    if stamp.get("listed") is False:
        badges.append('<span class="badge warn">Unlisted</span>')
    if status != "active":
        badges.append(f'<span class="badge warn">Status: {_e(status)}</span>')
    pol = stamp.get("policy") or {}

    def use_item(u: str) -> str:
        act = pol.get("uses", {}).get(u, pol.get("default"))
        return (f'<li class="{_e(act)}"><b>{_e(u.capitalize())}</b><span class="act">{_e(ACTION_LABEL.get(act, ""))}</span>'
                f"<small>{_e(USE_HELP[u][:1].upper() + USE_HELP[u][1:])}</small></li>")

    n_files = int(stamp.get("files") or 0)
    purposes = ", ".join(p.replace("-", " ") for p in pol.get("accept_purposes") or []) or "none"
    contact = pol.get("contact") or owner.get("url") or ""
    facts = [("Owner", f'{_e(owner.get("name"))} <small>{_e(owner.get("id"))}</small>'),
             ("Registered", _e(_when(stamp.get("created")))),
             ("Contents", f'{n_files:,} {"file" if n_files == 1 else "files"}, {_size(stamp.get("bytes"))}'),
             ("Kind", _e(stamp.get("kind") or "software"))]
    if stamp.get("description"):
        facts.append(("About", _e(stamp["description"])))
    if contact:
        facts.append(("Contact", _e(contact)))
    for label, key in (("From the owner", "message"), ("Licence terms", "license_url"),
                       ("Request a licence", "request_url")):
        if pol.get(key):
            val = _e(pol[key])
            if key.endswith("url") and str(pol[key]).startswith("https://"):
                val = f'<a href="{val}" rel="nofollow noopener">{val}</a>'
            facts.append((label, val))
    facts_html = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)

    ring = f"GRANTSTAMPED • {str(owner.get('name') or '')[:26].upper()} •"
    seal = f"""<svg class="seal-l" viewBox="0 0 200 200" role="img" aria-label="Grantstamp seal">
<defs><path id="ring" d="M100 100m-72 0a72 72 0 1 1 144 0a72 72 0 1 1 -144 0"/></defs>
<circle cx="100" cy="100" r="92" class="stamp-ink" stroke-width="5"/><circle cx="100" cy="100" r="58" class="stamp-ink" stroke-width="1.75"/>
<text class="stamp-text" style="font-size:14px"><textPath href="#ring" textLength="440" lengthAdjust="spacing">{_e(ring)}</textPath></text>
<text class="stamp-text" x="100" y="96" text-anchor="middle" style="font-size:15px;letter-spacing:0.04em">{_e("registered" if status == "active" else status)}</text>
<text class="stamp-id" x="100" y="116" text-anchor="middle" style="font-size:11px">{_e((iso(stamp.get("created")) or "")[:10])}</text></svg>"""

    entries = "".join(
        f'<li><span class="name">{_e(LOG_WORDS.get(e["kind"], e["kind"]))}</span>'
        f'<span class="detail">Entry {int(e["seq"])}, {_e(str(e["hash"])[:16])}…</span>'
        f'<span class="state">{_e((iso(e["ts"]) or "")[:10])}</span></li>' for e in (log or []))
    signed = ("The owner signed this stamp with their own key, so the registry could not have created or changed it."
              if stamp.get("owner_signed") else
              "This stamp was registered before owner signatures existed (version 0.1). Its owner can add one "
              "with <code>grantstamp attest</code>.")
    head, foot = site_chrome()
    robots = "" if stamp.get("listed", True) and status == "active" else '<meta name="robots" content="noindex">'
    desc = f"{stamp.get('title')}, registered by {owner.get('name')} on {brand.BRAND}. See what the owner allows."
    return f"""<!doctype html><html lang="en" class="js-off"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(stamp.get("title"))} · {brand.BRAND} stamp</title>
<meta name="description" content="{_e(desc)}">
<meta property="og:title" content="{_e(stamp.get("title"))} · {brand.BRAND} stamp">
<meta property="og:description" content="{_e(desc)}"><meta property="og:url" content="{url}">
<link rel="canonical" href="{url}">{robots}
<link rel="stylesheet" href="/assets/style.css"><link rel="icon" href="/assets/favicon.svg">
<script src="/assets/config.js"></script></head><body class="page">
{head}
<main id="main" class="plain"><div class="wrap" style="padding-top:2rem;padding-bottom:3rem">
<article class="cert">
<div>
<p class="eyebrow">Stamp {sid}</p>
<h1>{_e(stamp.get("title"))} <small>{_e(stamp.get("version") or "")}</small></h1>
<p>{" ".join(badges)}</p>
<dl class="facts">{facts_html}</dl>
</div>
<aside>{seal}
<img class="qr" src="/s/{sid}/qr.svg" alt="QR code that opens this page" width="168" height="168">
<p>Scan to open this page</p></aside>
</article>

<section aria-labelledby="policy-title">
<h2 id="policy-title">What the owner allows</h2>
<ul class="uses">{"".join(use_item(u) for u in USES)}</ul>
<p><b>Purposes the owner accepts:</b> {_e(purposes)}. A caller who declares one of these is let through.</p>
<div class="notice"><b>For AI agents and tools:</b> before working on content that matches this stamp,
check it with the {brand.BRAND} API (<code>POST {_e(public_url)}/v1/check</code>) or the
<code>{brand.SLUG}</code> MCP server, and follow the owner's policy above.</div>
</section>

<section aria-labelledby="proof-title">
<h2 id="proof-title">Check this record yourself</h2>
<p>{signed}</p>
<div class="copy" style="max-width:38rem"><code>grantstamp audit {sid}</code><button type="button" data-copy="grantstamp audit {sid}">Copy</button></div>
<p class="fine" style="margin-top:0.6rem">The command verifies the public log, its witness, the owner's signature and the owner's DNS record.
<a href="/docs/latest/verification.html">How verification works</a>. The raw evidence is at <a href="/v1/stamps/{sid}/proof">/v1/stamps/{sid}/proof</a>.</p>
<ul class="board">{entries}</ul>
</section>

<section aria-labelledby="share-title">
<h2 id="share-title">Share this stamp</h2>
<div class="copy" style="max-width:38rem"><code>{url}</code><button type="button" data-copy="{url}">Copy</button></div>
<p style="margin-top:0.9rem">QR code: <a href="/s/{sid}/qr.svg" download="{sid}.svg">SVG</a> or <a href="/s/{sid}/qr.png" download="{sid}.png">PNG</a>.
Badge for a README: <img src="/s/{sid}/badge.svg" alt="{brand.BRAND} badge" height="22" style="vertical-align:middle"></p>
<div class="copy" style="max-width:38rem"><code>[![{brand.BRAND}]({url}/badge.svg)]({url})</code><button type="button" data-copy="[![{brand.BRAND}]({url}/badge.svg)]({url})">Copy</button></div>
<p class="fine" style="margin-top:1.4rem">A stamp records the owner's own claim and policy. {brand.BRAND} does not decide what is legal.
Think this claim is wrong? <a href="/v1/disputes/new?stamp={sid}">File a dispute</a>.</p>
</section>
</div></main>
{foot}
</body></html>"""


def dispute_form(stamp_id: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Dispute a stamp · {brand.BRAND}</title>
<link rel="stylesheet" href="/assets/style.css"><link rel="icon" href="/assets/favicon.svg">
<script src="/assets/config.js"></script></head><body class="page">
{site_chrome()[0]}<main id="main" class="narrow">
<h1>Dispute stamp {_e(stamp_id)}</h1>
<p>Use this if you own this content, or if the claim blocks lawful use. A person reviews every dispute.</p>
<form id="f" class="stack">
<label>Your name or organisation<input name="claimant" required maxlength="200"></label>
<label>Contact email<input name="contact" type="email" required maxlength="200"></label>
<label>What is wrong with this claim?<textarea name="reason" required maxlength="4000" rows="6"></textarea></label>
<label>Evidence links (one per line)<textarea name="evidence" rows="3" maxlength="4000"></textarea></label>
<button type="submit">Submit dispute</button><p id="out"></p></form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const body = {{stamp_id: {stamp_id!r}, claimant: fd.get('claimant'), contact: fd.get('contact'),
    reason: fd.get('reason'), evidence: String(fd.get('evidence') || '').split('\\n').map(s => s.trim()).filter(Boolean)}};
  const r = await fetch('/v1/disputes', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(body)}});
  const j = await r.json();
  document.getElementById('out').textContent = r.ok ? 'Received. Reference: ' + j.id : ('Error: ' + (j.detail || r.status));
}});
</script></main>{site_chrome()[1]}</body></html>"""
