# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Server-rendered public pages (stamp pages linked from embedded notices)."""

from __future__ import annotations

import html
import re
import time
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
    segno.make(url, error="m").save(buf, kind="svg", scale=6, border=3, dark="#15102e", light="#ffffff",
                                    xmldecl=False, nl=False)
    return buf.getvalue()


def qr_png(url: str) -> bytes:
    import io

    import segno

    buf = io.BytesIO()
    segno.make(url, error="m").save(buf, kind="png", scale=10, border=3, dark="#15102e", light="#ffffff")
    return buf.getvalue()


def badge_svg(stamp: dict[str, Any]) -> str:
    """A small badge for READMEs and store pages: the brand on the left, the stamp's state on the right."""
    owner = stamp.get("owner") or {}
    level = (owner.get("identity") or {}).get("level")
    if stamp.get("status") != "active":
        state, colour = str(stamp.get("status")), "#93640f"
    elif (stamp.get("case") or {}).get("status") == "under_review":
        state, colour = "stamped, under review", "#93640f"
    elif level == "publisher":
        state, colour = "stamped, publisher proven", "#5a3ea6"
    elif level == "operator":
        state, colour = "stamped, owner checked", "#5a3ea6"
    else:
        state, colour = "stamped", "#4b5466"
    left, right = 92, 14 + int(len(state) * 6.3)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{left + right}" height="22" role="img" '
            f'aria-label="{brand.BRAND}: {_e(state)}"><title>{brand.BRAND}: {_e(state)}</title>'
            f'<rect width="{left + right}" height="22" rx="4" fill="#15102e"/>'
            f'<rect x="{left}" width="{right}" height="22" rx="4" fill="{colour}"/>'
            f'<rect x="{left}" width="6" height="22" fill="{colour}"/>'
            '<g fill="none" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
            '<circle cx="12" cy="11" r="6.6"/><path d="M14.2 8.8A3 3 0 1 0 15 11h-2.8"/></g>'
            '<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="24" y="15">{brand.BRAND}</text><text x="{left + 7}" y="15">{_e(state)}</text></g></svg>')


@lru_cache(maxsize=1)
def _asset_versions() -> dict[str, str]:
    """The content hashes the website links its styles and scripts by. Registry pages link the same ones, so a
    cache or a browser never pairs a new page with an old stylesheet."""
    try:
        text = resources.files("grantstamp").joinpath("site", "index.html").read_text(encoding="utf-8")
    except Exception:  # noqa: BLE001  (site not packaged)
        return {}
    return dict(re.findall(r"assets/([a-z0-9-]+\.(?:css|js))\?v=([0-9a-f]+)", text))


def _asset(name: str) -> str:
    v = _asset_versions().get(name)
    return f"/assets/{name}?v={v}" if v else f"/assets/{name}"


@lru_cache(maxsize=4)
def site_chrome(site_url: str = "") -> tuple[str, str]:
    """The website's header and footer, with links made absolute, so registry pages match the site. With the website's
    address, every link leads there: a visitor who leaves a registry page goes back to the site, never to a copy of it
    under the registry's name. Scripts and images still come from the registry, which serves its own assets."""
    try:
        text = resources.files("grantstamp").joinpath("site", "index.html").read_text(encoding="utf-8")
        head = re.search(r"<!-- chrome:header[^>]*-->(.*?)<!-- /chrome:header -->", text, re.S).group(1)  # type: ignore[union-attr]
        foot = re.search(r"<!-- chrome:footer -->(.*?)<!-- /chrome:footer -->", text, re.S).group(1)  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001  (site not packaged)
        return (f'<header class="bar"><a class="logo" href="/">{brand.BRAND}</a>'
                '<nav><a href="/check">Check a file</a></nav></header>', "")

    def absolute(part: str) -> str:
        part = re.sub(r'(href|src)="(?!https?:|mailto:|/|#)(\./)?', r'\1="/', part)
        if site_url:
            part = re.sub(r'href="/(?!/)', lambda m: f'href="{site_url}/', part)
        return part

    # Registry pages are records and consent forms: keep the visible request for support (text, addresses and
    # copy buttons), but not payment QR codes beside a stamp's own QR code or under "Yes, this account is mine".
    foot = re.sub(r'<a class="qr"[^>]*>.*?</a>', "", foot, flags=re.S)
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


def _day(ts: Any) -> str:
    """A date as people read it, "27 Nov 2026"; the seal keeps the compact 2026-11-27 of a stamp impression."""
    import datetime as dt

    if not ts:
        return ""
    if isinstance(ts, str):
        d = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    else:
        d = dt.datetime.fromtimestamp(int(ts), dt.timezone.utc)
    return f"{d.day} {d.strftime('%b %Y')}"


LOG_WORDS = {"bitcoin.beacon": "Bitcoin block noted", "stamp.registered": "Registered", "stamp.files": "Files added", "stamp.policy": "Policy changed",
             "stamp.status": "Status changed", "stamp.listing": "Listing changed",
             "stamp.attested": "Claim signed with the owner's key", "stamp.disclaimed": "Files let go of",
             "dispute.opened": "Case opened",
             "dispute.notice": "Notice to the owner", "dispute.answered": "Owner answered",
             "dispute.lapsed": "Notice lapsed", "dispute.resolved": "Case decided",
             "dispute.reopened": "Case reopened"}


def _domain_line(d: dict[str, Any]) -> str:
    reg = d.get("registered_at")
    if reg is None:
        age = "registration date not published"
    elif d.get("new"):
        days = max(0, (int(time.time()) - reg) // 86400)
        age = f"new domain, registered {days} day{'s' if days != 1 else ''} ago"
    else:
        age = "registered since " + time.strftime("%B %Y", time.gmtime(reg))
    return f"{_e(d['domain'])} <small>{_e(age)}</small>"


SHOWN_ENTRIES = 100   # entries of the log that a stamp's page lists: the first, and the newest (0.7.8)


def stamp_page(stamp: dict[str, Any], public_url: str, log: list[dict[str, Any]] | None = None, left: int = 0) -> str:
    """``left``: how many entries after the first one ``log`` leaves out."""
    owner = stamp.get("owner") or {}
    sid = _e(stamp.get("id"))
    url = f"{_e(public_url)}/s/{sid}"
    verified = owner.get("verified_domains") or []
    status = stamp.get("status")
    fresh = [d for d in owner.get("domains") or [] if d.get("new")]
    badges = [f'<span class="badge ok">Domain verified: {_e(", ".join(verified))}</span>' if verified
              else f'<span class="badge none">New domain: {_e(", ".join(d["domain"] for d in fresh))}</span>' if fresh
              else '<span class="badge none">No verified domain</span>']
    if stamp.get("third_party"):
        badges.append('<span class="badge none">Lists third-party files</span>')
    if stamp.get("owner_signed"):
        badges.append('<span class="badge ok">Claim signed with the owner\'s key</span>')
    if (stamp.get("case") or {}).get("status") == "under_review":
        badges.append('<span class="badge warn">Under review</span>')
    if stamp.get("listed") is False:
        badges.append('<span class="badge none">Unlisted</span>')
    if status != "active":
        badges.append(f'<span class="badge warn">Status: {_e(status)}</span>')
    pol = stamp.get("policy") or {}

    case = stamp.get("case") or {}
    reviewing = case.get("status") == "under_review"

    def use_row(u: str) -> str:
        act = pol.get("uses", {}).get(u, pol.get("default"))
        while_open = ' <small>agents ask first while the case is open</small>' if reviewing and act == "deny" else ""
        return (f'<tr class="{_e(act)}"><th scope="row">{_e(u.capitalize())}</th>'
                f'<td><span class="act">{_e(ACTION_LABEL.get(act, ""))}</span>{while_open}</td>'
                f"<td>{_e(USE_HELP[u][:1].upper() + USE_HELP[u][1:])}</td></tr>")

    n_files = int(stamp.get("files") or 0)
    purposes = ", ".join(p.replace("-", " ") for p in pol.get("accept_purposes") or [])
    purposes_line = (f"<b>Purposes the owner accepts:</b> {_e(purposes)}. A caller who declares one of these is let through for reading and decompiling, and for accessibility changes, never for extracting, porting, redistributing or training."
                     if purposes else "The owner accepts no declared purpose as a reason to let a caller through.")
    contact = pol.get("contact") or owner.get("url") or ""
    ident = owner.get("identity")
    if ident and ident.get("name"):  # a name the registry checked: an operator's check or a certificate
        accountable = f'{_e(ident["name"])} <small>{_e(ident.get("label"))}</small>'
    elif ident:
        accountable = (f'{_e(ident.get("label"))} <small>The person\'s details are held by the registry operator '
                       'and are not published.</small>')
    else:
        accountable = "Not on record. <small>Nobody has checked who stands behind this owner account.</small>"

    def key_line(k: dict[str, Any]) -> str:
        state = ("files signed with it show that they come from this owner" if k.get("standing")
                 else "another account proved it too, so it shows origin for neither")
        return (f'{_e(k.get("publisher"))} <small>certificate from {_e(k.get("issuer") or "an unnamed issuer")}, '
                f'key {_e(str(k.get("key"))[:16])}..., {state}</small>')

    third = stamp.get("third_party") or {}
    third_line = (f'{third.get("files", 0):,} file{"s" if third.get("files") != 1 else ""} signed with a key this owner '
                  f'has not proven{(", by " + _e(", ".join(third["publishers"]))) if third.get("publishers") else ""}, '
                  'as the owner\'s copy of grantstamp read them. <small>Listed only. They carry no claim.</small>')

    def some(n: int, what: str) -> str:
        return f'{n:,} {what}{"s" if n != 1 else ""}'
    shipped = int(stamp.get("shipped") or 0)   # on the owner's word, as is what they were asked (0.7.9)
    let_go = int(stamp.get("disclaimed") or 0)   # and as is this, signed later (0.7.10)
    rep = stamp.get("report") or {}
    answered, unanswered, named = (int(rep.get(k) or 0) for k in ("questions", "open", "names"))
    kept = sum((rep.get("mine") or {}).values())
    about = "about files that may be someone else's"
    told = []
    if answered:
        told.append(f'they answered {some(answered, "question")} {about}, {f"{kept:,}" if kept else "none"} of them '
                    'with "mine"')
    if unanswered:
        told.append((some(unanswered, "more question") if answered else f'{some(unanswered, "question")} {about}')
                    + " stayed without an answer, so those files are not claimed")
    if not told:
        told.append(f"their copy of grantstamp had no question {about}")
    if named:
        told.append(f'{some(named, "name")} in the files {"are" if named != 1 else "is"} theirs')
    before_line = ("The owner says that " + ". They say that ".join(told) + ". <small>The registry cannot check this. "
                   "The owner keeps the report, and the signed claim holds its digest.</small>")
    confirmed = int(stamp.get("origin_confirmed_files") or 0)
    signed_only = int(stamp.get("signed_only_files") or 0)

    when_due = _day(case.get("respond_by"))
    case_row = []
    if case.get("status") == "under_review":
        asked = ("The owner has answered. A person at the registry is reading both sides." if case.get("answered")
                 else f"The registry has asked the owner to answer by {_e(when_due)}.")
        case_row = [("Case", f'Under review. {asked} '
                             '<small>Until it is decided, agents are told to ask before acting instead of refusing.</small>')]
    elif case.get("status") in ("upheld", "lapsed") and status == "suspended":
        why = "the owner did not answer a notice in time" if case["status"] == "lapsed" else "a case was upheld"
        case_row = [("Case", f'Suspended on {_e(_day(case.get("resolved")))} because {why}. '
                             '<small>This stamp no longer matches checks.</small>')]
    in_force = status == "active"
    facts = [("Owner", f'{_e(owner.get("name"))} <small>name chosen by the account, {_e(owner.get("id"))}</small>'),
             ("Who answers for it", accountable),
             *case_row,
             *([("Domain", "<br>".join(_domain_line(d) for d in owner["domains"]))] if owner.get("domains") else []),
             *([("Owner's procedure", "<br>".join(
                 f'<a href="/v1/recipes/{_e(r["digest"])}">{_e(r["name"])}</a> <small>{_e(r["about"])}</small>'
                 for r in stamp["recipes"]))] if stamp.get("recipes") else []),
             *([("Code-signing keys", "<br>".join(key_line(k) for k in owner["codesign_keys"]))]
               if owner.get("codesign_keys") else []),
             *([("Third-party files", third_line)] if third.get("files") else []),
             *([("Shipped, not claimed", f'{some(shipped, "file")} that the owner ships with this work and does not '
                                         'claim. <small>Listed only. They match nothing.</small>')] if shipped else []),
             *([("No longer claimed", f'{some(let_go, "file")}. The owner signed later that '
                                      f'{"they are" if let_go != 1 else "it is"} not theirs. <small>The stamp let go '
                                      f'of {"them" if let_go != 1 else "it"}, for good.</small>')] if let_go else []),
             *([("Before registering", before_line)] if rep else []),
             *([("Origin confirmed", f'{confirmed:,} file{"s" if confirmed != 1 else ""} confirmed by an arbiter to '
                                     'come from this owner. <small>Exact copies only. See '
                                     f'<a href="/v1/stamps/{sid}/origin">the statements</a>.</small>')]
               if confirmed else []),
             *([("Signed copies only", f'{signed_only:,} file{"s" if signed_only != 1 else ""} count only for copies '
                                       'signed with this owner\'s key. <small>An earlier stamp holds them. Copies '
                                       'that key did not sign follow the earlier stamp.</small>')]
               if signed_only else []),
             ("Reach the owner", _e(owner.get("public_contact") or "No public contact given")),
             ("Claim", "No longer in force" if not in_force
              else "None: this stamp claims no file" if n_files <= int(third.get("files") or 0)
              else "Exclusive: no other owner may stamp this content" if stamp.get("exclusive", True)
              else "Shared: other owners may stamp this content under the same policy"),
             ("Registered", _e(_when(stamp.get("created")))),
             ("Contents", f'{n_files:,} {"file" if n_files == 1 else "files"}, {_size(stamp.get("bytes"))}'),
             ("Kind", _e(stamp.get("kind") or "software"))]
    if stamp.get("description"):
        facts.append(("About", _e(stamp["description"])))
    if contact and contact != owner.get("public_contact"):   # the same address twice says nothing new
        facts.append(("Contact", _e(contact)))
    for label, key in (("From the owner", "message"), ("Licence terms", "license_url"),
                       ("Request a licence", "request_url")):
        if pol.get(key):
            val = _e(pol[key])
            if key.endswith("url") and str(pol[key]).startswith("https://"):
                val = f'<a href="{val}" rel="nofollow noopener">{val}</a>'
            facts.append((label, val))
    facts_html = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)

    checked = (ident or {}).get("name") or "registered claim"
    ring = f"GRANTSTAMPED / {str(checked)[:26].upper()} /"
    state = ("suspended" if not in_force else "review" if reviewing
             else "verified" if verified or (ident or {}).get("name") else "account")
    word = {"suspended": str(status), "review": "under review"}.get(state, "registered")
    seal = f"""<svg class="seal-l is-{state}" viewBox="0 0 200 200" role="img" aria-label="Grantstamp seal: {_e(word)}">
<defs><path id="ring" d="M100 100m-72 0a72 72 0 1 1 144 0a72 72 0 1 1 -144 0"/></defs>
<circle cx="100" cy="100" r="58" class="disc"/>
<circle cx="100" cy="100" r="92" class="stamp-ink outer" stroke-width="5"/><circle cx="100" cy="100" r="58" class="stamp-ink" stroke-width="1.75"/>
<text class="stamp-text" style="font-size:14px"><textPath href="#ring" textLength="440" lengthAdjust="spacing">{_e(ring)}</textPath></text>
<path class="stamp-ink" d="M116.15 67.85A22.8 22.8 0 1 0 122.8 84H101.9" stroke-width="6.4" stroke-linecap="round" stroke-linejoin="round"/>
<text class="stamp-text" x="100" y="127" text-anchor="middle" style="font-size:13px;letter-spacing:0.04em">{_e(word)}</text>
<text class="stamp-id" x="100" y="143" text-anchor="middle" style="font-size:10.5px">{_e((iso(stamp.get("created")) or "")[:10])}</text></svg>"""

    log = log or []
    if len(log) > SHOWN_ENTRIES:
        log, left = [log[0], *log[1 - SHOWN_ENTRIES:]], left + len(log) - SHOWN_ENTRIES
    listed = [f'<li><span class="name">{_e(LOG_WORDS.get(e["kind"], e["kind"]))}</span>'
              f'<span class="state">{_e(_day(e["ts"]))}</span>'
              f'<span class="detail">Entry {int(e["seq"])}, {_e(str(e["hash"])[:16])}...</span></li>' for e in log]
    if left:
        listed.insert(1, f'<li><span class="name">{int(left)} more entries</span>'
                         '<span class="detail">The raw evidence lists them all</span></li>')
    entries = "".join(listed)
    signed = ("The owner signed this stamp with their own key, so the registry could not have created or changed it."
              if stamp.get("owner_signed") else
              "This stamp was registered before owner signatures existed (version 0.1). Its owner can add one "
              "with <code>grantstamp attest</code>.")
    head, foot = site_chrome()
    robots = "" if stamp.get("listed", True) and status == "active" else '<meta name="robots" content="noindex">'
    desc = f"{stamp.get('title')}, registered by {owner.get('name')} on {brand.BRAND}. See what the owner allows."
    return f"""<!doctype html><html lang="en" class="js-off"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(stamp.get("title"))} | {brand.BRAND} stamp</title>
<meta name="description" content="{_e(desc)}">
<meta property="og:title" content="{_e(stamp.get("title"))} | {brand.BRAND} stamp">
<meta property="og:description" content="{_e(desc)}"><meta property="og:url" content="{url}">
<meta property="og:image" content="{_e(public_url)}/assets/og.png"><meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#f3f3ef"><link rel="apple-touch-icon" href="/assets/touch-icon.png">
<link rel="canonical" href="{url}">{robots}
<link rel="stylesheet" href="{_asset("style.css")}"><link rel="icon" href="/assets/favicon.svg">
<script src="{_asset("config.js")}"></script></head><body class="page">
{head}
<main id="main" class="plain"><div class="wrap" style="padding-top:2rem;padding-bottom:3rem">
<article class="cert">
<div>
<p class="eyebrow">Stamp ID {sid}</p>
<h1>{_e(stamp.get("title"))} <small>{_e(stamp.get("version") or "")}</small></h1>
<p class="badges">{" ".join(badges)} <a class="what" href="/docs/latest/accountability.html">What these labels mean</a></p>
<dl class="facts">{facts_html}</dl>
</div>
<aside>{seal}
<img class="qr" src="/s/{sid}/qr.svg" alt="QR code that opens this page" width="168" height="168">
<p>Scan to open this page</p></aside>
</article>

<section aria-labelledby="policy-title">
<h2 id="policy-title">What the owner allows</h2>
{"" if in_force else f'<p class="lead"><b>This stamp is {_e(status)}.</b> Its policy is shown for the record and is not in force.</p>'}
{'<p class="callout ask"><b>A case about this stamp is open.</b> Until it is decided, agents are told to ask '
  'their user before acting instead of refusing.</p>' if reviewing and in_force else ""}
<table class="schedule"><thead><tr><th scope="col">Use</th><th scope="col">The owner's answer</th><th scope="col">What it covers</th></tr></thead>
<tbody>{"".join(use_row(u) for u in USES)}</tbody></table>
<p>{purposes_line}</p>
<div class="notice"><b>For AI agents and tools:</b> before working on content that matches this stamp,
check it with the {brand.BRAND} API (<code>POST {_e(public_url)}/v1/check</code>) or the
<code>{brand.SLUG}</code> MCP server, and follow the owner's policy above.</div>
</section>

<section aria-labelledby="proof-title">
<h2 id="proof-title">Check this record yourself</h2>
<p>{signed}</p>
<div class="copy" style="max-width:38rem"><code>grantstamp audit {sid}</code><button type="button" data-copy="grantstamp audit {sid}" aria-label="Copy the audit command">Copy</button></div>
<p class="fine" style="margin-top:0.6rem">The command verifies the public log, its witness, the owner's signature and the owner's DNS record.
<a href="/docs/latest/verification.html">How verification works</a>. The raw evidence is at <a href="/v1/stamps/{sid}/proof">/v1/stamps/{sid}/proof</a>.</p>
<ol class="timeline">{entries}</ol>
</section>

<section aria-labelledby="share-title">
<h2 id="share-title">Share this stamp</h2>
<div class="copy" style="max-width:38rem"><code>{url}</code><button type="button" data-copy="{url}" aria-label="Copy the page address">Copy</button></div>
<p style="margin-top:0.9rem">QR code: <a href="/s/{sid}/qr.svg" download="{sid}.svg">SVG</a> or <a href="/s/{sid}/qr.png" download="{sid}.png">PNG</a>.
Badge for a README: <img src="/s/{sid}/badge.svg" alt="{brand.BRAND} badge" height="22" style="vertical-align:middle"></p>
<div class="copy" style="max-width:38rem"><code>[![{brand.BRAND}]({url}/badge.svg)]({url})</code><button type="button" data-copy="[![{brand.BRAND}]({url}/badge.svg)]({url})" aria-label="Copy the badge Markdown">Copy</button></div>
<p class="fine" style="margin-top:1.4rem">A stamp records the owner's own claim and policy. {brand.BRAND} does not decide what is legal.
Think this claim is wrong? <a href="/v1/disputes/new?stamp={sid}">Open a case</a>.</p>
</section>
</div></main>
{foot}
</body></html>"""


def notice_page(title: str, text: str, site_url: str = "") -> str:
    head, foot = site_chrome(site_url)
    return f"""<!doctype html><html lang="en" class="js-off"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(title)} | {brand.BRAND}</title>
<meta name="robots" content="noindex"><link rel="stylesheet" href="{_asset("style.css")}">
<link rel="icon" href="/assets/favicon.svg"><script src="{_asset("config.js")}"></script></head><body class="page">
{head}<main id="main" class="task"><h1>{_e(title)}</h1><p class="lead">{_e(text)}</p></main>{foot}</body></html>"""


def confirm_identity_page(name: str, owner: dict[str, Any], pending: str, tag: str, terms_version: str = "",
                          terms_url: str = "/docs/latest/terms.html", privacy_url: str = "/docs/latest/privacy.html",
                          label: str = "A LinkedIn sign-in stands behind this account. Identity not checked.",
                          verified_mode: bool = False, site_url: str = "") -> str:
    head, foot = site_chrome(site_url)
    kid = (owner.get("keys") or [{}])[0].get("kid", "")
    terms_part = (f'I accept the <a href="{_e(terms_url)}">Terms</a> (version {_e(terms_version)}), and '
                  if terms_version else "")
    extra = (", your profile link, the checks LinkedIn says you passed (such as identity or workplace)"
             if verified_mode else "")
    return f"""<!doctype html><html lang="en" class="js-off"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Confirm | {brand.BRAND}</title>
<meta name="robots" content="noindex"><link rel="stylesheet" href="{_asset("style.css")}">
<link rel="icon" href="/assets/favicon.svg"><script src="{_asset("config.js")}"></script></head><body class="page">
{head}<main id="main" class="task">
<h1>Is this owner account yours?</h1>
<p class="lead">You signed in to LinkedIn as <strong>{_e(name)}</strong>. Confirm the account below to go on record
for it: you will be the person who answers for the stamps it registers.</p>
<dl class="facts">
<dt>Account</dt><dd>{_e(owner.get("name"))}</dd>
<dt>Account ID</dt><dd><code>{_e(owner.get("id"))}</code></dd>
<dt>Key</dt><dd><code>{_e(kid)}</code></dd>
</dl>
<p>Continue only if you created this account yourself with <code>grantstamp owner create</code>. If someone sent you
this link, close this window: nothing has been recorded.</p>
<h2>What is kept, and what is shown</h2>
<ul class="plain">
<li><b>Your stamps will say:</b> &ldquo;{_e(label)}&rdquo;</li>
<li><b>Kept for the registry operator only:</b> your name as LinkedIn gives it{extra} and an identifier LinkedIn
makes for {brand.BRAND} alone.</li>
<li><b>Not kept:</b> your email address, your photo and your LinkedIn access.</li>
</ul>
<p class="note">You can ask for these details to be deleted at any time; the account then cannot register stamps
until it goes on record again. <a href="{_e(privacy_url)}">Privacy notice</a></p>
<form method="post" action="/v1/identity/linkedin/confirm" class="confirm">
<input type="hidden" name="pending" value="{_e(pending)}"><input type="hidden" name="tag" value="{_e(tag)}">
<label class="check"><input type="checkbox" name="accept" value="yes" required><span>{terms_part}I own or am
authorised to register what this account stamps.</span></label>
<div class="actions"><button class="btn primary" type="submit">Yes, this account is mine</button>
<span class="note">Not yours? Close this window.</span></div>
</form></main>{foot}</body></html>"""


def dispute_form(stamp_id: str, policy_url: str = "/docs/latest/case-policy.html", about: str = "") -> str:
    which = (f'<a href="/s/{_e(stamp_id)}">{_e(about)}</a> (stamp <code>{_e(stamp_id)}</code>)' if about
             else f'stamp <a href="/s/{_e(stamp_id)}"><code>{_e(stamp_id)}</code></a>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Open a case about a stamp | {brand.BRAND}</title>
<meta name="robots" content="noindex"><link rel="stylesheet" href="{_asset("style.css")}"><link rel="icon" href="/assets/favicon.svg">
<script src="{_asset("config.js")}"></script></head><body class="page">
{site_chrome()[0]}<main id="main" class="task">
<h1>Open a case about a stamp</h1>
<p class="lead">Use this if the content of {which} is yours, or if its claim blocks lawful use.</p>
<h2>What happens next</h2>
<ol class="steps">
<li>A person at the registry reads your case. The stamp's owner is not told who you are, and no deadline starts.</li>
<li>If it has merit, the registry asks the owner to answer by a date, and shares your claim, name and contact with them.</li>
<li>No answer by then: the stamp is suspended. An answer: a person reads both sides, and the stamp is suspended only
if you have shown proof and the owner has not.</li>
</ol>
<p class="note">You will be contacted at the address you give. The decision and a short note are published in the
public log; your name and contact are not. <a href="{_e(policy_url)}">Case policy</a></p>
<form id="f" class="stack">
<p class="note">Every field is needed except the links.</p>
<label>Your name or organisation<input name="claimant" type="text" required maxlength="200" autocomplete="name"></label>
<label>Contact email<input name="contact" type="email" required maxlength="200" autocomplete="email"></label>
<label>What is wrong with this claim?<textarea name="reason" required maxlength="4000" rows="6"></textarea></label>
<label>Links to your proof, one per line (optional)<textarea name="evidence" rows="3" maxlength="4000"></textarea></label>
<div class="actions"><button class="btn primary" type="submit">Open the case</button></div><p id="out" role="status" tabindex="-1"></p></form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  const out = document.getElementById('out');
  const fd = new FormData(ev.target);
  const body = {{stamp_id: {stamp_id!r}, claimant: fd.get('claimant'), contact: fd.get('contact'),
    reason: fd.get('reason'), evidence: String(fd.get('evidence') || '').split('\\n').map(s => s.trim()).filter(Boolean)}};
  try {{
    const r = await fetch('/v1/disputes', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(body)}});
    const j = await r.json().catch(() => ({{}}));
    if (r.ok) {{
      out.className = 'sent';
      out.textContent = 'Received. Your reference is ' + j.id + '. Keep it; you can check its status at ' + j.status_url + '.';
      ev.target.querySelector('button').disabled = true;
      return;
    }}
    out.className = 'error';
    const d = j.detail;
    const msg = typeof d === 'string' ? d : (d && (d.detail || d.error)) || ('the registry answered ' + r.status);
    out.textContent = (r.status === 429 ? 'Too many cases from this connection just now. Your text is still here; try again in a minute. ' : 'Not sent: ') + msg;
    out.focus();
  }} catch (e) {{ out.className = 'error'; out.textContent = 'Not sent: the registry could not be reached. Your text is still here; try again.'; out.focus(); }}
}});
</script></main>{site_chrome()[1]}</body></html>"""
