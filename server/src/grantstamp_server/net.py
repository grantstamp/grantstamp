# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Outbound network helpers with SSRF protection: domain verification lookups,
agent key-directory fetches and webhook delivery."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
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


class Verifier:
    """Looks up the DNS TXT record and the HTTPS .well-known file for a domain."""

    def __init__(self, *, dev: bool = False, timeout: float = 5.0):
        self.dev = dev
        self.timeout = timeout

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
        try:
            check_url(url, dev=self.dev)
            with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                r = client.get(url, headers={"user-agent": f"{brand.BRAND}-verifier/1"})
                if r.status_code != 200:
                    return None
                return r.text[:4096]
        except (httpx.HTTPError, ValueError):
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


def fetch_key_directory(agent_url: str, *, dev: bool = False, timeout: float = 5.0) -> list[dict[str, Any]]:
    """Fetch a Web Bot Auth key directory (JWKS) from an agent's origin."""
    url = agent_url.rstrip("/") + "/.well-known/http-message-signatures-directory"
    check_url(url, dev=dev)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        r = client.get(url, headers={"accept": "application/http-message-signatures-directory+json"})
        r.raise_for_status()
        keys = r.json().get("keys", [])
    return [k for k in keys if isinstance(k, dict)]


def post_webhook(url: str, payload: dict[str, Any], headers: dict[str, str], *, dev: bool = False) -> bool:
    try:
        check_url(url, dev=dev)
        with httpx.Client(timeout=5.0, follow_redirects=False) as client:
            r = client.post(url, json=payload, headers=headers)
            return 200 <= r.status_code < 300
    except (httpx.HTTPError, ValueError):
        return False
