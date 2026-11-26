# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The Grantstamp registry HTTP API (FastAPI).

Run with ``grantstamp serve`` or ``uvicorn --factory grantstamp_server.app:app_factory``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.routing import APIRoute
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from grantstamp import PROTOCOL_VERSION, __version__, brand
from grantstamp import pow as pow_mod
from grantstamp.crypto import SignatureError, jwk_to_public_key, jws_sign, thumbprint
from grantstamp.httpsig import HttpSigError, NonceCache, verify_request
from grantstamp.markers import marker, notice, snippet
from grantstamp.policy import ACTIONS, PURPOSES, USES, PolicyError, evaluate, normalize_policy
from grantstamp.tokens import verify_license
from grantstamp.util import digest_json, now
from .config import Settings
from .db import Database
from .matching import BANDS, RANK, QueryError, match
from .net import Verifier, fetch_key_directory, normalize_domain, post_webhook
from .pages import stamp_page, dispute_form
from .ratelimit import RateLimiter
from .store import RECEIPT_TYP, Store

ID_RE = re.compile(r"^[a-z]{3,5}_[0-9a-z]{16}$")
MAX_FILES_PER_UPLOAD = 5000


@dataclass
class Principal:
    ptype: str          # anonymous | agent | owner
    pid: str | None
    trust: str          # anonymous | registered | trusted | owner
    kid: str | None
    hash: str           # stable, non-reversible id for events and rate limits


def _site_dir() -> Path:
    return Path(str(resources.files("grantstamp").joinpath("site")))


def create_app(settings: Settings | None = None, verifier: Verifier | None = None) -> FastAPI:
    s = settings or Settings.from_env()
    db = Database(s.db_url)
    store = Store(db)
    store.registry_key(s.registry_key_pem)
    store.secret()
    limiter = RateLimiter(s.limits)
    nonces = NonceCache()
    ver = verifier or Verifier(dev=s.dev)

    app = FastAPI(title=f"{brand.BRAND} registry", version=__version__,
                  description="Ownership registry and check API for AI agents. Spec: /spec", docs_url="/docs",
                  redoc_url=None)
    app.state.settings = s
    app.state.store = store
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST", "PUT"],
        allow_headers=["content-type", "signature", "signature-input", "content-digest", "signature-agent",
                       brand.HEADER_POW.lower()],
        expose_headers=["ratelimit-remaining", "retry-after"],
    )

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > s.max_body:
            return JSONResponse({"detail": f"request body larger than {s.max_body} bytes"}, status_code=413)
        return await call_next(request)

    site = _site_dir()
    if (site / "assets").exists():
        app.mount("/assets", StaticFiles(directory=str(site / "assets")), name="assets")

    # ================================================================ helpers
    def client_ip(request: Request) -> str:
        if s.trust_proxy:
            fwd = request.headers.get("x-forwarded-for")
            if fwd:
                return fwd.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def authorities(request: Request) -> list[str]:
        out = []
        for h in (request.headers.get("x-forwarded-host"), request.headers.get("host")):
            if h and h.lower() not in out:
                out.append(h.lower())
        from urllib.parse import urlsplit

        pu = urlsplit(s.public_url)
        pa = (pu.hostname or "") + (f":{pu.port}" if pu.port and pu.port not in (80, 443) else "")
        if pa and pa.lower() not in out:
            out.append(pa.lower())
        return out

    def _verify(request: Request, body: bytes, resolve) -> str:
        last: Exception | None = None
        for auth in authorities(request):
            try:
                return verify_request(method=request.method, authority=auth, path=request.url.path,
                                      query=request.url.query, headers=dict(request.headers), body=body,
                                      resolve_key=resolve, nonce_cache=nonces)
            except HttpSigError as exc:
                last = exc
                if str(exc) != "bad signature":
                    break
        raise HTTPException(401, f"signature rejected: {last}")

    async def principal(request: Request, body: bytes) -> Principal:
        if "signature-input" not in request.headers:
            return Principal("anonymous", None, "anonymous", None, store.principal_hash("ip:" + client_ip(request)))

        def resolve(kid: str):
            return store.public_key(kid)

        try:
            kid = _verify(request, body, resolve)
        except HTTPException as exc:
            agent_hdr = request.headers.get("signature-agent")
            if "unknown key" not in str(exc.detail) or not agent_hdr:
                raise
            agent_url = agent_hdr.strip().strip('"')
            try:
                keys = fetch_key_directory(agent_url, dev=s.dev)
            except Exception as e:  # noqa: BLE001
                raise HTTPException(401, f"could not fetch key directory from {agent_url}: {e}") from e
            agent = store.agent_by_url(agent_url)
            for jwk in keys:
                try:
                    jwk_to_public_key(jwk)
                except ValueError:
                    continue
                kid2 = thumbprint(jwk)
                if store.key_info(kid2):
                    continue
                if agent is None:
                    agent = store.create_agent(agent_url, agent_url, None, jwk)
                else:
                    store.add_key(kid2, "agent", agent["id"], jwk)
            kid = _verify(request, body, resolve)
        info = store.key_info(kid)
        assert info is not None
        if info["ptype"] == "agent":
            agent = store.agent(info["pid"])
            trust = agent["trust"] if agent else "registered"
        else:
            trust = "owner"
        return Principal(info["ptype"], info["pid"], trust, kid, store.principal_hash(f"{info['ptype']}:{info['pid']}"))

    def ratelimit(request: Request, p: Principal, cost: float = 1.0, cls: str | None = None) -> None:
        bucket_cls = cls or p.trust
        key = f"{bucket_cls}:{p.hash}"
        powh = request.headers.get(brand.HEADER_POW.lower())
        if powh and p.ptype == "anonymous":
            ok, cid = pow_mod.verify(store.secret(), powh)
            if ok:
                limiter.credit(key, bucket_cls, s.pow_credit, cid)
        ok, remaining = limiter.allow(key, bucket_cls, cost)
        if not ok:
            raise HTTPException(429, detail={
                "error": "rate limit exceeded",
                "hint": "sign requests with a registered agent key for higher limits, or solve a proof-of-work "
                        "challenge from GET /v1/pow and send it in the Grantstamp-PoW header",
            }, headers={"Retry-After": "30"})

    def parse_json(body: bytes) -> dict[str, Any]:
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(400, "body must be JSON") from exc
        if not isinstance(data, dict):
            raise HTTPException(400, "body must be a JSON object")
        return data

    def require_owner(p: Principal, oid: str | None = None) -> str:
        if p.ptype != "owner" or p.pid is None:
            raise HTTPException(401, "this endpoint needs a request signed with an owner key")
        if oid is not None and p.pid != oid:
            raise HTTPException(403, "signed by a different owner")
        o = store.owner(p.pid)
        if not o or o["status"] != "active":
            raise HTTPException(403, "owner account is not active")
        return p.pid

    def own_stamp(p: Principal, sid: str) -> dict[str, Any]:
        oid = require_owner(p)
        d = store.stamp(sid)
        if not d:
            raise HTTPException(404, "no such stamp")
        if d["owner_id"] != oid:
            raise HTTPException(403, "not your stamp")
        return d

    def check_id(value: str) -> str:
        if not ID_RE.match(value):
            raise HTTPException(404, "not found")
        return value

    def deliver(alerts: list[dict[str, Any]], tasks: BackgroundTasks) -> None:
        for a in alerts:
            o = store.owner(a["owner_id"])
            if not o or not o.get("webhook_url"):
                continue
            fmt = o.get("webhook_format") or "json"
            stamp = store.stamp(a["stamp_id"]) if a.get("stamp_id") else None
            title = stamp["title"] if stamp else a.get("stamp_id")
            text = (f"{brand.BRAND} alert ({a['kind']}): {title} — band {a['detail'].get('band')}, "
                    f"use '{a['detail'].get('use')}', caller {a['detail'].get('ptype')} "
                    f"{a['detail'].get('principal')}. {s.public_url}/s/{a.get('stamp_id')}")
            if fmt == "slack":
                payload: dict[str, Any] = {"text": text}
            elif fmt == "discord":
                payload = {"content": text}
            else:
                payload = {"type": "grantstamp.alert", "alert": a, "text": text}
            sig = jws_sign({"digest": digest_json(payload), "iat": now()}, store.registry_key(),
                           typ="grantstamp-webhook+jws")
            tasks.add_task(post_webhook, o["webhook_url"], payload, {"Grantstamp-Signature": sig}, dev=s.dev)

    # ================================================================ public metadata
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.get(brand.WELL_KNOWN_REGISTRY)
    def descriptor():
        return {
            "registry": brand.BRAND, "software": f"grantstamp-py/{__version__}", "protocol": PROTOCOL_VERSION,
            "public_url": s.public_url, "jwks": store.registry_jwks(),
            "uses": list(USES), "actions": list(ACTIONS), "purposes": list(PURPOSES), "bands": list(BANDS),
            "limits_per_minute": s.limits, "proof_of_work": {"bits": s.pow_bits, "credit": s.pow_credit},
            "endpoints": {
                "check": "/v1/check", "range": "/v1/range/{sha256-prefix-5}", "stamp": "/v1/stamps/{id}",
                "owner": "/v1/owners/{id}", "log": "/v1/log", "log_head": "/v1/log/head", "pow": "/v1/pow",
                "disputes": "/v1/disputes", "agents": "/v1/agents", "docs": "/docs",
            },
            "signatures": "RFC 9421 HTTP Message Signatures, Ed25519, keyid = RFC 7638 JWK thumbprint",
        }

    @app.get("/.well-known/http-message-signatures-directory")
    def key_directory():
        return Response(json.dumps(store.registry_jwks()),
                        media_type="application/http-message-signatures-directory+json")

    @app.get("/v1/stats")
    def stats():
        return store.stats()

    @app.get("/v1/pow")
    def pow_challenge():
        return pow_mod.issue(store.secret(), bits=s.pow_bits)

    @app.get("/v1/log")
    def log(after: int = 0, limit: int = 500):
        return {"entries": store.log_entries(after, limit)}

    @app.get("/v1/log/head")
    def log_head():
        return store.log_head(s.public_url)

    # ================================================================ owners
    @app.post("/v1/owners", status_code=201)
    async def create_owner(request: Request):
        if not s.open_registration:
            raise HTTPException(403, "owner registration is closed on this registry")
        body = await request.body()
        data = parse_json(body)
        jwk = data.get("jwk")
        name = str(data.get("name", "")).strip()
        if not isinstance(jwk, dict) or not name or len(name) > 200:
            raise HTTPException(400, "name (<=200 chars) and jwk (Ed25519 public key) are required")
        try:
            pub = jwk_to_public_key(jwk)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        kid = thumbprint(jwk)
        if store.key_info(kid):
            raise HTTPException(409, "this key is already registered")
        _verify(request, body, lambda k: pub if k == kid else None)
        p = Principal("anonymous", None, "anonymous", None, store.principal_hash("ip:" + client_ip(request)))
        ratelimit(request, p, cost=5)
        owner = store.create_owner(name, data.get("contact"), data.get("url"), jwk)
        return {"owner": store.owner_public(owner["id"]),
                "next": "verify a domain: POST /v1/owners/{id}/domains {\"domain\": \"example.com\"}"}

    @app.get("/v1/owners/{oid}")
    def get_owner(oid: str):
        check_id(oid)
        o = store.owner_public(oid)
        if not o:
            raise HTTPException(404, "no such owner")
        o["stamps"] = [{"id": d["id"], "title": d["title"], "version": d["version"], "status": d["status"]}
                      for d in store.stamps_for_owner(oid) if d["status"] != "withdrawn"]
        return o

    @app.post("/v1/owners/{oid}/domains")
    async def add_domain(oid: str, request: Request):
        body = await request.body()
        p = await principal(request, body)
        require_owner(p, oid)
        ratelimit(request, p)
        try:
            domain = normalize_domain(str(parse_json(body).get("domain", "")))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        row = store.domain_challenge(oid, domain, p.kid or "")
        return {
            "domain": domain, "challenge": row["challenge"], "verified": row["verified_at"] is not None,
            "dns": {"type": "TXT", "name": f"{brand.DNS_LABEL}.{domain}", "value": row["challenge"]},
            "https": {"url": f"https://{domain}{brand.WELL_KNOWN_VERIFY}", "content": row["challenge"]},
            "then": f"POST /v1/owners/{oid}/domains/{domain}/verify",
        }

    @app.post("/v1/owners/{oid}/domains/{domain}/verify")
    async def verify_domain(oid: str, domain: str, request: Request):
        body = await request.body()
        p = await principal(request, body)
        require_owner(p, oid)
        ratelimit(request, p, cost=5)
        try:
            domain = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        row = store.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (oid, domain))
        if not row:
            raise HTTPException(404, "request a challenge first")
        if row["verified_at"]:
            return {"domain": domain, "verified": True, "method": row["method"]}
        method = ver.verify(domain, row["challenge"])
        if not method:
            return JSONResponse({"domain": domain, "verified": False,
                                 "detail": "challenge not found in DNS TXT or the .well-known file yet; "
                                           "DNS changes can take a few minutes"}, status_code=409)
        store.mark_domain_verified(oid, domain, method)
        others = [o for o in store.domain_owners(domain) if o != oid]
        for other in others:
            store.create_alert(other, None, "domain-shared", {"domain": domain, "other_owner": oid})
        return {"domain": domain, "verified": True, "method": method}

    @app.put("/v1/owners/{oid}/webhook")
    async def set_webhook(oid: str, request: Request):
        body = await request.body()
        p = await principal(request, body)
        require_owner(p, oid)
        data = parse_json(body)
        url = data.get("url")
        fmt = data.get("format", "json")
        if fmt not in ("json", "slack", "discord"):
            raise HTTPException(400, "format must be json, slack or discord")
        if url is not None:
            from .net import check_url

            try:
                check_url(str(url), dev=s.dev)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        store.set_webhook(oid, url, fmt)
        return {"webhook": url, "format": fmt}

    @app.get("/v1/alerts")
    async def alerts(request: Request, since: int = 0):
        body = await request.body()
        p = await principal(request, body)
        oid = require_owner(p)
        return {"alerts": store.alerts_for(oid, since), "summary": store.event_summary(oid, since)}

    # ================================================================ agents
    @app.post("/v1/agents", status_code=201)
    async def create_agent(request: Request):
        body = await request.body()
        data = parse_json(body)
        jwk = data.get("jwk")
        name = str(data.get("name", "")).strip()
        if not isinstance(jwk, dict) or not name or len(name) > 200:
            raise HTTPException(400, "name and jwk are required")
        try:
            pub = jwk_to_public_key(jwk)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        kid = thumbprint(jwk)
        if store.key_info(kid):
            raise HTTPException(409, "this key is already registered")
        _verify(request, body, lambda k: pub if k == kid else None)
        p = Principal("anonymous", None, "anonymous", None, store.principal_hash("ip:" + client_ip(request)))
        ratelimit(request, p, cost=5)
        agent = store.create_agent(name, data.get("url"), data.get("contact"), jwk)
        return {"agent": {k: agent[k] for k in ("id", "name", "url", "trust", "created")}, "kid": kid}

    @app.get("/v1/agents/{aid}")
    def get_agent(aid: str):
        check_id(aid)
        a = store.agent(aid)
        if not a:
            raise HTTPException(404, "no such agent")
        return {k: a[k] for k in ("id", "name", "url", "trust", "created")}

    # ================================================================ stamps
    def conflict_check(sid: str, oid: str, bundle: dict[str, Any]) -> list[dict[str, Any]]:
        try:
            found = match(store, bundle, common_owners=s.common_owners, exclude_owner=oid, statuses=("active",))
        except QueryError:
            return []
        hits = [r for r in found if RANK[r["band"]] >= RANK["high"]]
        if hits:
            store.set_stamp_status(sid, "conflict", hits[0]["stamp_id"])
            for r in hits:
                store.create_alert(r["owner_id"], r["stamp_id"], "conflict",
                                   {"new_stamp": sid, "new_owner": oid, "band": r["band"]})
            store.create_alert(oid, sid, "conflict", {"existing_stamp": hits[0]["stamp_id"], "band": hits[0]["band"]})
        return hits

    @app.post("/v1/stamps", status_code=201)
    async def create_stamp(request: Request):
        body = await request.body()
        p = await principal(request, body)
        oid = require_owner(p)
        ratelimit(request, p, cost=10)
        data = parse_json(body)
        title = str(data.get("title", "")).strip()
        if not title or len(title) > 300:
            raise HTTPException(400, "title (<=300 chars) is required")
        try:
            policy = normalize_policy(data.get("policy"))
        except PolicyError as exc:
            raise HTTPException(400, str(exc)) from exc
        bundle = data.get("bundle") or {"files": []}
        files = bundle.get("files") if isinstance(bundle, dict) else None
        if not isinstance(files, list) or len(files) > MAX_FILES_PER_UPLOAD:
            raise HTTPException(400, f"bundle.files must be a list of at most {MAX_FILES_PER_UPLOAD} files; "
                                     "upload more with POST /v1/stamps/{id}/files")
        for e in files:
            if not isinstance(e, dict) or not isinstance(e.get("sha256"), str) or len(e["sha256"]) != 64:
                raise HTTPException(400, "every file needs a 64-hex sha256")
        sid = store.create_stamp(oid, title, data.get("version"), data.get("kind"), data.get("description"), policy)
        counts = store.add_files(sid, oid, files)
        digest = digest_json(bundle)
        store.set_stamp_digest(sid, digest)
        store.log_append("stamp.registered", sid, {"owner": oid, "title": title, "bundle": digest, "policy": policy})
        conflicts = conflict_check(sid, oid, bundle) if files else []
        return {
            "stamp": store.stamp_public(sid), "stored": counts, "conflicts": conflicts,
            "marker": marker(sid), "notice": notice(sid, s.public_url, store.owner(oid)["name"]),  # type: ignore[index]
            "page": f"{s.public_url}/s/{sid}",
        }

    @app.post("/v1/stamps/{sid}/files")
    async def add_files(sid: str, request: Request):
        check_id(sid)
        body = await request.body()
        p = await principal(request, body)
        d = own_stamp(p, sid)
        ratelimit(request, p, cost=10)
        files = parse_json(body).get("files")
        if not isinstance(files, list) or not files or len(files) > MAX_FILES_PER_UPLOAD:
            raise HTTPException(400, f"files must be a non-empty list of at most {MAX_FILES_PER_UPLOAD}")
        for e in files:
            if not isinstance(e, dict) or not isinstance(e.get("sha256"), str) or len(e["sha256"]) != 64:
                raise HTTPException(400, "every file needs a 64-hex sha256")
        counts = store.add_files(sid, d["owner_id"], files)
        store.log_append("stamp.files", sid, {"files": digest_json(files)})
        conflicts = conflict_check(sid, d["owner_id"], {"files": files})
        return {"stored": counts, "conflicts": conflicts}

    @app.put("/v1/stamps/{sid}/policy")
    async def put_policy(sid: str, request: Request):
        check_id(sid)
        body = await request.body()
        p = await principal(request, body)
        own_stamp(p, sid)
        try:
            policy = normalize_policy(parse_json(body).get("policy"))
        except PolicyError as exc:
            raise HTTPException(400, str(exc)) from exc
        store.update_policy(sid, policy)
        return {"stamp": store.stamp_public(sid)}

    @app.post("/v1/stamps/{sid}/withdraw")
    async def withdraw(sid: str, request: Request):
        check_id(sid)
        body = await request.body()
        p = await principal(request, body)
        own_stamp(p, sid)
        store.set_stamp_status(sid, "withdrawn")
        return {"stamp": store.stamp_public(sid)}

    @app.get("/v1/stamps/{sid}")
    def get_stamp(sid: str):
        check_id(sid)
        d = store.stamp_public(sid)
        if not d:
            raise HTTPException(404, "no such stamp")
        return d

    @app.get("/s/{sid}", response_class=HTMLResponse)
    def stamp_html(sid: str):
        check_id(sid)
        d = store.stamp_public(sid)
        if not d:
            raise HTTPException(404, "no such stamp")
        return HTMLResponse(stamp_page(d, s.public_url))

    @app.get("/v1/stamps/{sid}/snippet")
    def stamp_snippet(sid: str, lang: str = "c"):
        check_id(sid)
        d = store.stamp_public(sid)
        if not d:
            raise HTTPException(404, "no such stamp")
        try:
            return Response(snippet(sid, s.public_url, lang, d["owner"]["name"]), media_type="text/plain")
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    # ================================================================ check
    def licensed_uses(tokens: list[str], stamp: dict[str, Any]) -> tuple[set[str], list[dict[str, Any]]]:
        uses: set[str] = set()
        report = []
        for t in tokens[:8]:
            if not isinstance(t, str):
                continue

            def resolve(kid: str):
                info = store.key_info(kid)
                if info and info["ptype"] == "owner" and info["pid"] == stamp["owner_id"]:
                    return jwk_to_public_key(info["jwk"])
                return None

            try:
                payload = verify_license(t, resolve, stamp_id=stamp["id"], owner_id=stamp["owner_id"],
                                         is_revoked=store.is_revoked)
                uses |= set(payload.get("uses", []))
                report.append({"valid": True, "subject": payload.get("sub"), "uses": payload.get("uses"),
                               "exp": payload.get("exp")})
            except SignatureError as exc:
                report.append({"valid": False, "reason": str(exc)})
        return uses, report

    def guidance(top: dict[str, Any] | None, use: str) -> str:
        if not top:
            return ("No ownership claim matches this content in this registry. That does not mean it is "
                    "unowned: respect licences, notices and the user's own rights as usual.")
        owner = top["owner"]
        who = owner["name"] + (f" (verified: {', '.join(owner['verified_domains'])})" if owner["verified"]
                               else " (owner not verified)")
        dec = top["decision"]
        contact = dec.get("contact") or owner.get("url") or f"{s.public_url}/s/{top['stamp']['id']}"
        conf = {"exact": "an exact copy of", "high": "very likely derived from", "medium": "possibly derived from",
                "low": "weakly similar to"}[top["band"]]
        lead = f"This content is {conf} \"{top['stamp']['title']}\", claimed by {who}."
        if top["stamp"]["status"] == "conflict":
            lead += " Note: another owner's registration overlaps this claim; treat it as disputed."
        if top["band"] == "low":
            return lead + " The evidence is weak; no action is required, but mention it if relevant."
        a, via = dec["action"], dec["via"]
        if a == "allow" and via == "license":
            return lead + f" The user presented a valid licence token from the owner covering '{use}'. You may proceed."
        if a == "allow" and via == "purpose":
            return lead + (f" The owner's policy accepts the declared purpose '{dec.get('purpose')}' for '{use}'. "
                           "You may proceed; keep the receipt.")
        if a == "allow":
            return lead + f" The owner's policy allows '{use}'. You may proceed."
        if a == "ask" and via == "evidence":
            return lead + (f" The owner does not permit '{use}' for their content, but this is only a medium-confidence "
                           "match (shared libraries and engines can cause overlap). Ask the user whether the content "
                           f"is theirs or licensed before you proceed. Contact: {contact}.")
        if a == "ask":
            return lead + (f" The owner asks to be contacted before '{use}'. Pause and ask the user whether they own "
                           f"this content or have the owner's permission (a licence token). Contact: {contact}.")
        return lead + (f" The owner does not permit '{use}'. Do not perform it on the user's behalf unless they "
                       f"provide a licence token from the owner or another clear legal basis. Tell the user who to "
                       f"contact: {contact}.")

    @app.post("/v1/check")
    async def check(request: Request, tasks: BackgroundTasks):
        body = await request.body()
        p = await principal(request, body)
        data = parse_json(body)
        bundle = data.get("bundle")
        n_files = len(bundle.get("files", [])) if isinstance(bundle, dict) else 0
        ratelimit(request, p, cost=1 + max(0, n_files - 1) / 50)
        use = str(data.get("use", "analyze"))
        if use not in USES:
            raise HTTPException(400, f"use must be one of {', '.join(USES)}")
        purpose = data.get("purpose")
        if purpose is not None and purpose not in PURPOSES:
            raise HTTPException(400, f"purpose must be one of {', '.join(PURPOSES)}")
        tokens = data.get("license_tokens") or []
        if not isinstance(tokens, list):
            raise HTTPException(400, "license_tokens must be a list")
        try:
            found = match(store, bundle, common_owners=s.common_owners)
        except QueryError as exc:
            raise HTTPException(400, str(exc)) from exc
        store.bump("checks")
        detailed = p.trust in ("trusted",)
        show_low = p.ptype != "anonymous"
        qd = digest_json(bundle)
        owners_cache: dict[str, dict[str, Any]] = {}
        matches = []
        for r in found:
            if r["band"] == "low" and not show_low:
                continue
            stamp = store.stamp(r["stamp_id"])
            if stamp is None:
                continue
            if r["owner_id"] not in owners_cache:
                owners_cache[r["owner_id"]] = store.owner_public(r["owner_id"]) or {}
            owner = owners_cache[r["owner_id"]]
            is_owner_self = p.ptype == "owner" and p.pid == r["owner_id"]
            lic_uses, lic_report = licensed_uses(tokens, stamp) if tokens else (set(), [])
            if RANK[r["band"]] >= RANK["medium"]:
                decision = evaluate(stamp["policy"], use, purpose=purpose, licensed_uses=lic_uses)
                if is_owner_self:
                    decision = {**decision, "action": "allow", "via": "owner"}
                elif r["band"] == "medium" and decision["action"] == "deny":
                    # evidence-proportional: only high/exact matches can produce a hard deny
                    decision = {**decision, "action": "ask", "via": "evidence", "owner_action": "deny"}
            else:
                decision = {"action": "none", "via": "evidence", "use": use}
            item: dict[str, Any] = {
                "band": r["band"],
                "stamp": {"id": stamp["id"], "title": stamp["title"], "version": stamp["version"],
                         "status": stamp["status"], "page": f"{s.public_url}/s/{stamp['id']}"},
                "owner": {"id": owner.get("id"), "name": owner.get("name"), "url": owner.get("url"),
                          "verified": owner.get("verified", False),
                          "verified_domains": owner.get("verified_domains", [])},
                "policy": stamp["policy"],
                "decision": decision,
            }
            if lic_report:
                item["licenses"] = lic_report
            if detailed or is_owner_self:
                item["confidence"] = r["score"]
                item["evidence"] = r["evidence"]
            elif show_low:
                item["evidence"] = {"files_matched": r["evidence"]["files_matched"],
                                    "query_files": r["evidence"]["query_files"]}
            matches.append((r, item))
        matches.sort(key=lambda ri: (-RANK[ri[1]["band"]], not ri[1]["owner"]["verified"], -ri[0]["score"],
                                     ri[0]["created"]))
        top = next((it for _r, it in matches if RANK[it["band"]] >= RANK["medium"]), None)
        if top is None and matches:
            top = matches[0][1]
        # events and alerts (never for an owner checking their own content)
        new_alerts = []
        t = now()
        for r, item in matches:
            if p.ptype == "owner" and p.pid == r["owner_id"]:
                continue
            store.record_event(r["stamp_id"], r["owner_id"], r["band"], r["score"], p.hash, p.ptype, use,
                               item["decision"]["action"], qd)
            detail = {"band": r["band"], "use": use, "ptype": p.ptype, "principal": p.hash,
                      "decision": item["decision"]["action"], "files_matched": r["evidence"]["files_matched"]}
            if RANK[r["band"]] >= RANK["high"]:
                if not store.recent_alert(r["owner_id"], r["stamp_id"], "match", t - 600, p.hash):
                    new_alerts.append(store.create_alert(r["owner_id"], r["stamp_id"], "match", detail))
            if r["band"] in ("medium", "low"):
                n = store.recent_event_count(r["stamp_id"], p.hash, t - 3600, ("medium", "low"))
                if n >= 5 and not store.recent_alert(r["owner_id"], r["stamp_id"], "probing", t - 3600, p.hash):
                    new_alerts.append(store.create_alert(r["owner_id"], r["stamp_id"], "probing",
                                                         {**detail, "near_misses_last_hour": n}))
        deliver(new_alerts, tasks)
        receipt_payload = {
            "iss": s.public_url, "iat": t, "qd": qd, "use": use, "purpose": purpose,
            "band": top["band"] if top else "none", "stamp": top["stamp"]["id"] if top else None,
            "decision": top["decision"]["action"] if top else "no-claim",
            "via": top["decision"].get("via") if top else None, "sub": p.kid or "anonymous",
        }
        return {
            "registry": s.public_url,
            "access": p.trust,
            "verdict": {
                "band": receipt_payload["band"],
                "decision": receipt_payload["decision"],
                "stamp": receipt_payload["stamp"],
                "guidance": guidance(top, use),
            },
            "matches": [it for _r, it in matches[:5]],
            "receipt": jws_sign(receipt_payload, store.registry_key(), typ=RECEIPT_TYP),
        }

    @app.get("/v1/range/{prefix}")
    async def exact_range(prefix: str, request: Request):
        if not re.fullmatch(r"[0-9a-f]{5}", prefix):
            raise HTTPException(400, "prefix must be 5 lowercase hex characters of a sha256")
        p = await principal(request, b"")
        ratelimit(request, p, cost=0.5)
        return {"prefix": prefix, "suffixes": store.exact_suffixes(prefix)}

    # ================================================================ tokens
    @app.post("/v1/tokens/verify")
    async def verify_token(request: Request):
        body = await request.body()
        p = await principal(request, body)
        ratelimit(request, p)
        data = parse_json(body)
        token = data.get("token")
        if not isinstance(token, str):
            raise HTTPException(400, "token is required")

        def resolve(kid: str):
            info = store.key_info(kid)
            return jwk_to_public_key(info["jwk"]) if info and info["ptype"] == "owner" else None

        try:
            payload = verify_license(token, resolve, stamp_id=data.get("stamp"), is_revoked=store.is_revoked)
        except SignatureError as exc:
            return {"valid": False, "reason": str(exc)}
        owner = store.owner_public(payload["iss"])
        return {"valid": True, "payload": payload, "owner": {"id": owner["id"], "name": owner["name"],
                                                             "verified": owner["verified"]} if owner else None}

    @app.post("/v1/tokens/revoke")
    async def revoke_token(request: Request):
        body = await request.body()
        p = await principal(request, body)
        oid = require_owner(p)
        jti = parse_json(body).get("jti")
        if not isinstance(jti, str) or not jti:
            raise HTTPException(400, "jti is required")
        store.revoke(jti, oid)
        return {"revoked": jti}

    # ================================================================ disputes
    @app.get("/v1/disputes/new", response_class=HTMLResponse)
    def dispute_new(stamp: str):
        check_id(stamp)
        return HTMLResponse(dispute_form(stamp))

    @app.post("/v1/disputes", status_code=201)
    async def create_dispute(request: Request, tasks: BackgroundTasks):
        body = await request.body()
        p = await principal(request, body)
        ratelimit(request, p, cls="dispute")
        data = parse_json(body)
        sid = str(data.get("stamp_id", ""))
        check_id(sid)
        stamp = store.stamp(sid)
        if not stamp:
            raise HTTPException(404, "no such stamp")
        claimant, contact, reason = (str(data.get(k, "")).strip() for k in ("claimant", "contact", "reason"))
        evidence = [str(x)[:500] for x in (data.get("evidence") or [])][:20]
        if not claimant or not contact or not reason or len(reason) > 4000:
            raise HTTPException(400, "claimant, contact and reason (<=4000 chars) are required")
        d = store.create_dispute(sid, claimant[:200], contact[:200], reason, evidence)
        alert = store.create_alert(stamp["owner_id"], sid, "dispute", {"dispute": d["id"], "claimant": claimant[:200]})
        deliver([alert], tasks)
        return {"id": d["id"], "status": d["status"]}

    @app.get("/v1/disputes/{dsp}")
    def get_dispute(dsp: str):
        check_id(dsp)
        d = store.dispute(dsp)
        if not d:
            raise HTTPException(404, "no such dispute")
        return {k: d[k] for k in ("id", "stamp_id", "status", "resolution", "created", "resolved")}

    # ================================================================ site
    def page(name: str) -> Response:
        f = site / name
        if not f.exists():
            raise HTTPException(404, "not found")
        return FileResponse(str(f))

    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    def index():
        return page("index.html")

    @app.get("/check", include_in_schema=False)
    @app.get("/check.html", include_in_schema=False)
    def check_page():
        return page("check.html")

    @app.get("/spec", include_in_schema=False)
    @app.get("/spec.html", include_in_schema=False)
    def spec_page():
        return page("spec.html")

    @app.get("/robots.txt", include_in_schema=False)
    def robots():
        return Response("User-agent: *\nAllow: /\nDisallow: /v1/\n", media_type="text/plain")

    # Answer HEAD wherever GET is served, as HTTP requires (RFC 9110 §9.3.2).
    # Uptime monitors and link checkers send HEAD; the server drops the body.
    for route in app.routes:
        if isinstance(route, APIRoute) and "GET" in route.methods:
            route.methods.add("HEAD")

    return app


def app_factory() -> FastAPI:  # for `uvicorn --factory grantstamp_server.app:app_factory`
    return create_app()
