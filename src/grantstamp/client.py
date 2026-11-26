# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Python client for a Grantstamp registry. Signs requests when a key is given."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__, brand
from . import pow as pow_mod
from .crypto import jwk_to_public_key, jws_verify, public_jwk
from .httpsig import sign_request
from .util import canonical_json, default_registry, sha256_hex

UPLOAD_MAX_FILES = 2000
UPLOAD_MAX_BYTES = 16 * 1024 * 1024


class RegistryError(Exception):
    def __init__(self, status: int, detail: Any):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail


class Client:
    def __init__(self, registry: str | None = None, key: Ed25519PrivateKey | None = None, *,
                 signature_agent: str | None = None, http: httpx.Client | None = None,
                 timeout: float = 60.0, solve_pow: bool = True):
        self.base = (registry or default_registry()).rstrip("/")
        self.key = key
        self.signature_agent = signature_agent
        self.solve_pow = solve_pow
        self.http = http or httpx.Client(timeout=timeout, headers={"user-agent": f"grantstamp-py/{__version__}"})

    # ------------------------------------------------------------ transport
    def _request(self, method: str, path: str, body: Any = None, *, sign: bool | None = None,
                 params: dict[str, Any] | None = None, key: Ed25519PrivateKey | None = None) -> Any:
        url = self.base + path
        if params:
            url += "?" + urlencode({k: v for k, v in params.items() if v is not None})
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
        use_key = key or self.key
        do_sign = (sign if sign is not None else use_key is not None) and use_key is not None
        for attempt in range(2):
            headers = {"content-type": "application/json"} if body is not None else {}
            if do_sign:
                headers.update(sign_request(method, url, raw if body is not None else None, use_key,
                                            signature_agent=self.signature_agent))
            if attempt == 1:
                headers[brand.HEADER_POW] = self._pow_header()
            r = self.http.request(method, url, content=raw if body is not None else None, headers=headers)
            if r.status_code == 429 and attempt == 0 and not do_sign and self.solve_pow:
                continue
            break
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise RegistryError(r.status_code, detail)
        if r.headers.get("content-type", "").startswith("application/json") or \
                r.headers.get("content-type", "").startswith("application/http-message-signatures-directory"):
            return r.json()
        return r.text

    def _pow_header(self) -> str:
        ch = self.http.get(self.base + "/v1/pow").json()
        return f"{ch['challenge']}:{pow_mod.solve(ch['challenge'], int(ch['bits']))}"

    # ------------------------------------------------------------ public
    def descriptor(self) -> dict[str, Any]:
        return self._request("GET", brand.WELL_KNOWN_REGISTRY, sign=False)

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/v1/stats", sign=False)

    def stamp(self, stamp_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/stamps/{stamp_id}", sign=False)

    def owner(self, owner_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/owners/{owner_id}", sign=False)

    def check(self, bundle: dict[str, Any], *, use: str = "analyze", purpose: str | None = None,
              license_tokens: list[str] | None = None, sign: bool | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"bundle": bundle, "use": use}
        if purpose:
            body["purpose"] = purpose
        if license_tokens:
            body["license_tokens"] = license_tokens
        return self._request("POST", "/v1/check", body, sign=sign)

    def exact_range(self, sha256: str) -> bool:
        """k-anonymity lookup: sends only the first 5 hex chars of the hash."""
        res = self._request("GET", f"/v1/range/{sha256[:5]}", sign=False)
        return sha256[5:] in set(res.get("suffixes", []))

    def verify_token(self, token: str, stamp: str | None = None) -> dict[str, Any]:
        return self._request("POST", "/v1/tokens/verify", {"token": token, "stamp": stamp}, sign=False)

    def dispute(self, stamp_id: str, claimant: str, contact: str, reason: str,
                evidence: list[str] | None = None) -> dict[str, Any]:
        return self._request("POST", "/v1/disputes", {"stamp_id": stamp_id, "claimant": claimant, "contact": contact,
                                                      "reason": reason, "evidence": evidence or []}, sign=False)

    def log(self, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/log", params={"after": after, "limit": limit}, sign=False)["entries"]

    def log_head(self) -> dict[str, Any]:
        return self._request("GET", "/v1/log/head", sign=False)

    def verify_log(self) -> dict[str, Any]:
        """Download the whole transparency log, check the hash chain and the signed head."""
        desc = self.descriptor()
        keys = {k["kid"]: jwk_to_public_key(k) for k in desc["jwks"]["keys"]}
        head = self.log_head()
        jws_verify(head["jws"], keys.get, typ="grantstamp-loghead+jws")
        prev, seq, after = "0" * 64, 0, 0
        hash_at = {0: prev}
        while True:
            entries = self.log(after=after, limit=5000)
            if not entries:
                break
            for e in entries:
                body = {k: e[k] for k in ("seq", "ts", "kind", "subject", "digest", "prev")}
                if e["prev"] != prev or e["seq"] != seq + 1 or sha256_hex(canonical_json(body)) != e["hash"]:
                    raise ValueError(f"log chain broken at seq {e['seq']}")
                prev, seq = e["hash"], e["seq"]
                hash_at[seq] = prev
            after = seq
        if hash_at.get(head["seq"]) != head["hash"]:
            raise ValueError("signed log head does not match the downloaded entries")
        return {"entries": seq, "head": head["hash"], "head_seq": head["seq"], "ok": True}

    # ------------------------------------------------------------ owners
    def create_owner(self, name: str, contact: str | None = None, url: str | None = None) -> dict[str, Any]:
        assert self.key is not None, "an owner key is required"
        return self._request("POST", "/v1/owners", {"name": name, "contact": contact, "url": url,
                                                    "jwk": public_jwk(self.key)}, sign=True)

    def add_domain(self, owner_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/owners/{owner_id}/domains", {"domain": domain}, sign=True)

    def verify_domain(self, owner_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/owners/{owner_id}/domains/{domain}/verify", {}, sign=True)

    def set_webhook(self, owner_id: str, url: str | None, fmt: str = "json") -> dict[str, Any]:
        return self._request("PUT", f"/v1/owners/{owner_id}/webhook", {"url": url, "format": fmt}, sign=True)

    def alerts(self, since: int = 0) -> dict[str, Any]:
        return self._request("GET", "/v1/alerts", params={"since": since}, sign=True)

    def register(self, bundle: dict[str, Any], *, title: str, policy: dict[str, Any] | None = None,
                 version: str | None = None, kind: str | None = None,
                 description: str | None = None) -> dict[str, Any]:
        files = bundle["files"]
        parts: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        size = 0
        for e in files:
            esz = len(json.dumps(e))
            if cur and (len(cur) >= UPLOAD_MAX_FILES or size + esz > UPLOAD_MAX_BYTES):
                parts.append(cur)
                cur, size = [], 0
            cur.append(e)
            size += esz
        if cur or not parts:
            parts.append(cur)
        first = {**{k: v for k, v in bundle.items() if k != "files"}, "files": parts[0]}
        res = self._request("POST", "/v1/stamps", {"title": title, "policy": policy, "version": version,
                                                  "kind": kind, "description": description, "bundle": first},
                            sign=True)
        sid = res["stamp"]["id"]
        for part in parts[1:]:
            more = self._request("POST", f"/v1/stamps/{sid}/files", {"files": part}, sign=True)
            res["stored"]["files"] += more["stored"]["files"]
            res["stored"]["features"] += more["stored"]["features"]
            res["conflicts"].extend(more["conflicts"])
        if len(parts) > 1:
            res["stamp"] = self.stamp(sid)
        return res

    def set_policy(self, stamp_id: str, policy: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/v1/stamps/{stamp_id}/policy", {"policy": policy}, sign=True)

    def withdraw(self, stamp_id: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/stamps/{stamp_id}/withdraw", {}, sign=True)

    def revoke(self, jti: str) -> dict[str, Any]:
        return self._request("POST", "/v1/tokens/revoke", {"jti": jti}, sign=True)

    # ------------------------------------------------------------ agents
    def create_agent(self, name: str, url: str | None = None, contact: str | None = None) -> dict[str, Any]:
        assert self.key is not None, "an agent key is required"
        return self._request("POST", "/v1/agents", {"name": name, "url": url, "contact": contact,
                                                    "jwk": public_jwk(self.key)}, sign=True)
