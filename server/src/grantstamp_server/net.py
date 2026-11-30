# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Outbound network helpers with SSRF protection: domain verification lookups,
agent key-directory fetches and webhook delivery."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from grantstamp import brand

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def normalize_domain(value: str) -> str:
    v = value.strip().lower()
    if "://" in v:
        v = urlsplit(v).hostname or ""
    v = v.split("/")[0].split(":")[0].rstrip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid domain") from exc
    if not DOMAIN_RE.match(v):
        raise ValueError("invalid domain")
    return v


def _is_public_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast \
                or ip.is_unspecified:
            return False
    return True


def check_url(url: str, *, dev: bool = False) -> None:
    parts = urlsplit(url)
    if parts.scheme not in (("https", "http") if dev else ("https",)):
        raise ValueError("only https URLs are allowed")
    if not parts.hostname:
        raise ValueError("URL has no host")
    if not dev and not _is_public_host(parts.hostname):
        raise ValueError("URL must resolve to a public address")


_CALLS_OUT = threading.BoundedSemaphore(32)   # calls to servers that callers name, given up on or not


def within(seconds: float, call: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
    """Run a call to a server that a caller named, and give up on it after ``seconds``, however slowly
    that server answers. httpx bounds each read, not the whole call, so a server that sends a byte at a time could
    otherwise hold a request, and the database uses after it, for hours. A call given up on goes on in its own
    thread until its own reads time out. It touches nothing but the network. At most 32 such calls run at once,
    and past that a new one fails at once."""
    if not _CALLS_OUT.acquire(blocking=False):
        raise TimeoutError("too many calls to other servers at once")
    done = threading.Event()
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = call(*args, **kwargs)
        except BaseException as exc:  # noqa: BLE001  (handed to the caller below)
            box["error"] = exc
        finally:
            _CALLS_OUT.release()
            done.set()

    threading.Thread(target=run, daemon=True, name="call-out").start()
    if not done.wait(seconds):
        raise TimeoutError(f"no complete answer within {seconds:g} seconds")
    if "error" in box:
        raise box["error"]
    return box["value"]


def _read(url: str, headers: dict[str, str], *, timeout: float, deadline: float, limit: int,
          cut: bool = False) -> tuple[int, bytes]:
    """GET a URL: its status, and its body up to ``limit`` bytes. A longer body is cut there, or refused."""
    end = time.monotonic() + deadline
    body = bytearray()
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream("GET", url, headers=headers) as r:
            for chunk in r.iter_bytes():
                body += chunk
                if len(body) > limit:
                    if cut:
                        return r.status_code, bytes(body[:limit])
                    raise ValueError(f"{url} sent more than {limit} bytes")
                if time.monotonic() > end:
                    raise TimeoutError(f"{url} took longer than {deadline:g} seconds")
            return r.status_code, bytes(body)


class Verifier:
    """Looks up the DNS TXT record and the HTTPS .well-known file for a domain."""

    def registered(self, domain: str) -> int | None:
        """When the domain was registered, if its registry publishes that."""
        return domain_registered(domain, self.timeout)

    def __init__(self, *, dev: bool = False, timeout: float = 5.0, deadline: float = 10.0):
        self.dev = dev
        self.timeout = timeout
        self.deadline = deadline   # for the whole of a fetch from the domain's own server

    def txt_records(self, name: str) -> list[str]:
        out: list[str] = []
        for endpoint in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
            try:
                r = httpx.get(endpoint, params={"name": name, "type": "TXT"},
                              headers={"accept": "application/dns-json"}, timeout=self.timeout)
                if r.status_code != 200:
                    continue
                for ans in r.json().get("Answer", []) or []:
                    if ans.get("type") == 16:
                        data = str(ans.get("data", ""))
                        out.append("".join(re.findall(r'"([^"]*)"', data)) or data.strip('"'))
                return out
            except (httpx.HTTPError, ValueError):
                continue
        return out

    def fetch_text(self, url: str) -> str | None:
        """The first 4 KB of a file on the domain's own server, which must answer in full within the deadline."""
        try:
            check_url(url, dev=self.dev)
            status, body = within(self.deadline, _read, url, {"user-agent": f"{brand.BRAND}-verifier/1"},
                                  timeout=self.timeout, deadline=self.deadline, limit=4096, cut=True)
            return body.decode("utf-8", "replace") if status == 200 else None
        except (httpx.HTTPError, ValueError, TimeoutError):
            return None

    def verify(self, domain: str, challenge: str) -> str | None:
        """Return the method that proved control ("dns" or "https"), or None."""
        for rec in self.txt_records(f"{brand.DNS_LABEL}.{domain}"):
            if rec.strip() == challenge:
                return "dns"
        scheme = "http" if self.dev and domain.startswith("localhost") else "https"
        body = self.fetch_text(f"{scheme}://{domain}{brand.WELL_KNOWN_VERIFY}")
        if body is not None and challenge in body.split():
            return "https"
        return None


def fetch_key_directory(agent_url: str, *, dev: bool = False, timeout: float = 5.0, deadline: float = 10.0,
                        limit: int = 64 * 1024) -> list[dict[str, Any]]:
    """Fetch a Web Bot Auth key directory (JWKS) from an agent's origin. Each read may take ``timeout``
    seconds, and the body must be in within ``deadline`` seconds and under ``limit`` bytes, so that a slow or
    endless answer cannot hold the request."""
    url = agent_url.rstrip("/") + "/.well-known/http-message-signatures-directory"
    check_url(url, dev=dev)
    try:
        status, body = within(deadline, _read, url, {"accept": "application/http-message-signatures-directory+json"},
                              timeout=timeout, deadline=deadline, limit=limit)
    except ValueError:
        raise ValueError(f"key directory larger than {limit} bytes") from None
    except TimeoutError:
        raise TimeoutError(f"key directory took longer than {deadline:g} seconds") from None
    if status != 200:
        raise ValueError(f"key directory answered {status}")
    keys = json.loads(body).get("keys", [])
    return [k for k in keys if isinstance(k, dict)]


def post_webhook(url: str, payload: dict[str, Any], headers: dict[str, str], *, dev: bool = False,
                 deadline: float = 10.0) -> bool:
    """Deliver an alert to an owner's webhook, which must answer within the deadline."""
    def post() -> int:
        with httpx.Client(timeout=5.0, follow_redirects=False) as client:
            return client.post(url, json=payload, headers=headers).status_code

    try:
        check_url(url, dev=dev)
        return 200 <= within(deadline, post) < 300
    except (httpx.HTTPError, ValueError, TimeoutError):
        return False


class LinkedIn:
    """One-time sign-in with LinkedIn (OAuth 2.0), to tie an owner account to a LinkedIn member.

    Two LinkedIn products are supported:

    - ``signin``: Sign In with LinkedIn using OpenID Connect. Tells us the member's name and that
      LinkedIn confirmed their email address. LinkedIn does not verify identities with this product.
    - ``verified``: Verified on LinkedIn. Tells us which checks (identity, workplace) the member passed.

    What is kept: the member id (LinkedIn makes a different one for each app), the member's name, their
    profile link when LinkedIn gives one, and what was checked. Only the registry operator sees the name and
    link; stamps show the level alone. The access token is used once and thrown away; the email is not kept.
    """

    AUTHORIZE = "https://www.linkedin.com/oauth/v2/authorization"
    TOKEN = "https://www.linkedin.com/oauth/v2/accessToken"
    API = "https://api.linkedin.com/rest"
    USERINFO = "https://api.linkedin.com/v2/userinfo"

    def __init__(self, client_id: str, client_secret: str, version: str, timeout: float = 15.0,
                 product: str = "signin"):
        self.client_id, self.client_secret, self.version, self.timeout = client_id, client_secret, version, timeout
        self.product = product

    @property
    def scopes(self) -> str:
        return "r_verify r_profile_basicinfo" if self.product == "verified" else "openid profile email"

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def authorize_url(self, redirect_uri: str, state: str) -> str:
        from urllib.parse import urlencode

        return self.AUTHORIZE + "?" + urlencode({"response_type": "code", "client_id": self.client_id,
                                                 "redirect_uri": redirect_uri, "state": state, "scope": self.scopes})

    def fetch(self, code: str, redirect_uri: str) -> dict[str, Any]:
        """Exchange the code and return {subject, name, profile_url, categories}."""
        with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
            tok = client.post(self.TOKEN, data={"grant_type": "authorization_code", "code": code,
                                                "redirect_uri": redirect_uri, "client_id": self.client_id,
                                                "client_secret": self.client_secret})
            tok.raise_for_status()
            bearer = {"authorization": f"Bearer {tok.json()['access_token']}"}
            if self.product != "verified":
                info = client.get(self.USERINFO, headers=bearer)
                info.raise_for_status()
                return self.parse_userinfo(info.json())
            headers = {**bearer, "linkedin-version": self.version}
            report = client.get(self.API + "/verificationReport", headers=headers)
            report.raise_for_status()
            me = client.get(self.API + "/identityMe", headers=headers)
            me.raise_for_status()
        return self.parse(report.json(), me.json())

    @staticmethod
    def parse_userinfo(info: dict[str, Any]) -> dict[str, Any]:
        """Sign In with LinkedIn: an account and, usually, a confirmed email. No identity check."""
        name = str(info.get("name") or " ".join(
            x for x in (info.get("given_name"), info.get("family_name")) if x)).strip()
        return {"subject": str(info.get("sub") or ""), "name": name, "profile_url": None,
                "categories": ["ACCOUNT"] + (["EMAIL"] if info.get("email_verified") is True else [])}

    def refusal(self, who: dict[str, Any]) -> tuple[str, str] | None:
        """Why this member cannot stand behind an owner yet: (title, what to do), or None if they can."""
        if not who.get("subject") or not who.get("name"):
            return ("LinkedIn did not say who you are", "Nothing was recorded. Please try again.")
        if self.product == "verified" and "IDENTITY" not in who["categories"]:
            return ("Your LinkedIn identity is not verified yet",
                    "LinkedIn has not confirmed your identity. Complete identity verification on your "
                    "LinkedIn profile, then run: grantstamp owner sign-in")
        if self.product != "verified" and "EMAIL" not in who["categories"]:
            return ("Your LinkedIn account has no confirmed email address",
                    "Confirm the primary email on your LinkedIn account, then run: grantstamp owner sign-in")
        return None

    @staticmethod
    def parse(report: dict[str, Any], me: dict[str, Any]) -> dict[str, Any]:
        info = me.get("basicInfo") or {}

        def text(field: str) -> str:
            values = ((info.get(field) or {}).get("localized") or {}).values()
            return next(iter(values), "")

        return {"subject": str(report.get("id") or me.get("id") or ""),
                "name": " ".join(x for x in (text("firstName"), text("lastName")) if x).strip(),
                "profile_url": info.get("profileUrl"),
                "categories": [str(c) for c in report.get("verifications") or []]}


# ---------------------------------------------------------------- how long a domain has existed
_psl: Any = None


def _suffixes() -> tuple[Any, Any]:
    """Public Suffix List readers (bundled copy, no network): all suffixes, and ICANN suffixes only."""
    global _psl
    if _psl is None:
        import tldextract

        _psl = (tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True),
                tldextract.TLDExtract(suffix_list_urls=()))
    return _psl


def shared_suffix(domain: str) -> str | None:
    """The hosting or free-subdomain service this name belongs to (github.io, eu.org), if any.

    A name under such a suffix is handed out by the service, often for free, so it is not proof of anything.
    """
    everything, registries = _suffixes()
    private = everything(domain).suffix
    return private if private and private != registries(domain).suffix else None


def registrable(domain: str) -> str:
    """example.co.uk for www.shop.example.co.uk; empty when the ending is not a known public suffix."""
    return _suffixes()[1](domain).top_domain_under_public_suffix


def parse_rdap_registration(doc: dict[str, Any]) -> int | None:
    from datetime import datetime

    for ev in doc.get("events") or []:
        if str(ev.get("eventAction", "")).lower() == "registration":
            try:
                return int(datetime.fromisoformat(str(ev["eventDate"]).replace("Z", "+00:00")).timestamp())
            except (KeyError, ValueError):
                return None
    return None


def parse_whois_registration(text: str) -> int | None:
    from datetime import datetime, timezone

    m = re.search(r"(?im)^\s*(?:creation date|created on|created|registered on|registration time|"
                  r"domain registration date|registered)\s*\.*:\s*(\S+)", text)
    if not m:
        return None
    raw = m.group(1).replace("Z", "+00:00")
    for attempt in (raw, raw[:10]):
        try:
            when = datetime.fromisoformat(attempt)
            return int((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp())
        except ValueError:
            continue
    return None


def _whois(server: str, query: str, timeout: float) -> str:
    import socket

    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall(query.encode("ascii", "ignore") + b"\r\n")
        chunks, size = [], 0
        while size < 65536:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
            size += len(part)
    return b"".join(chunks).decode("utf-8", "replace")


def whois_registered(name: str, timeout: float = 8.0) -> int | None:
    """The same date from classic WHOIS, for endings whose registry has no RDAP service (.io, for one)."""
    try:
        refer = re.search(r"(?im)^whois:\s*(\S+)", _whois("whois.iana.org", name.rsplit(".", 1)[-1], timeout))
        if not refer or not re.fullmatch(r"[a-z0-9.-]+", refer.group(1).lower()):
            return None
        return parse_whois_registration(_whois(refer.group(1).lower(), name, timeout))
    except (OSError, ValueError):
        return None


def domain_registered(domain: str, timeout: float = 8.0) -> int | None:
    """When the registrable domain was registered (epoch seconds), from RDAP or else WHOIS; None if the
    registry does not publish it. The date survives a change of owner; it resets only when a domain is
    deleted and registered again."""
    name = registrable(domain)
    if not name:
        return None
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, max_redirects=3) as client:
            r = client.get(f"https://rdap.org/domain/{name}", headers={"accept": "application/rdap+json"})
            if r.status_code == 200:
                found = parse_rdap_registration(r.json())
                if found is not None:
                    return found
    except (httpx.HTTPError, ValueError):
        pass
    return whois_registered(name, timeout)
