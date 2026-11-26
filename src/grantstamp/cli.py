# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Command-line interface: `grantstamp <command>`.

Owners:  keygen, owner create|domain|verify|show|webhook, register, policy,
         withdraw, alerts, token issue|revoke, marker, manifest
Agents:  check, fingerprint, agent register, token verify
Anyone:  stamp, log verify, dispute
Operate: serve, mcp, admin ...
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__, brand
from .crypto import generate_key, load_private_key, save_private_key, thumbprint
from .util import default_registry, home_dir

EXIT_OK, EXIT_ERROR, EXIT_DENY, EXIT_ASK = 0, 1, 2, 3


# ---------------------------------------------------------------- config helpers
def config_path() -> Path:
    return home_dir() / "config.json"


def load_config() -> dict[str, Any]:
    p = config_path()
    return json.loads(p.read_text()) if p.exists() else {}


def save_config(cfg: dict[str, Any]) -> None:
    config_path().write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n")


def key_path(role: str) -> Path:
    return home_dir() / f"{role}.key"


def load_key(role: str, required: bool = True):
    p = key_path(role)
    if not p.exists():
        if required:
            sys.exit(f"no {role} key at {p}; run `grantstamp keygen --role {role}` first")
        return None
    return load_private_key(p)


def registry_url(args: argparse.Namespace) -> str:
    return (getattr(args, "registry", None) or load_config().get("registry") or default_registry()).rstrip("/")


def client(args: argparse.Namespace, role: str | None = None, required: bool = True):
    from .client import Client

    key = load_key(role, required) if role else None
    agent_url = load_config().get("agent_url") if role == "agent" else None
    return Client(registry_url(args), key, signature_agent=agent_url)


def out(obj: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, sort_keys=True))


def owner_id(args: argparse.Namespace) -> str:
    oid = getattr(args, "owner", None) or load_config().get("owner_id")
    if not oid:
        sys.exit("no owner id; run `grantstamp owner create` first or pass --owner")
    return oid


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


# ---------------------------------------------------------------- commands
def cmd_keygen(args):
    p = key_path(args.role)
    if p.exists() and not args.force:
        sys.exit(f"{p} already exists (use --force to replace it; you will lose access to anything it signed)")
    key = generate_key()
    save_private_key(key, p)
    print(f"wrote {args.role} key {p}")
    print(f"key id (RFC 7638 thumbprint): {thumbprint(key)}")
    print("back this file up somewhere safe; it is your identity on the registry")


def cmd_fingerprint(args):
    from .fingerprint import QUERY_CAP, REF_CAP, Options, fingerprint, summarize

    opts = Options(cap=REF_CAP if args.full else QUERY_CAP)
    t = time.time()
    b = fingerprint(args.path, opts)
    if args.out:
        Path(args.out).write_text(json.dumps(b))
    s = summarize(b)
    if args.json and not args.out:
        print(json.dumps(b))
        return
    print(f"{b['root']}: {s['files']} files, {human_bytes(s['bytes'])} in {time.time() - t:.1f}s")
    print("features: " + ", ".join(f"{k} {v}" for k, v in s["features"].items()))
    if args.out:
        print(f"bundle written to {args.out} (digests only; no content)")


def _print_check(res: dict[str, Any]) -> None:
    v = res["verdict"]
    print(f"band: {v['band']}   decision: {v['decision']}   stamp: {v.get('stamp') or '-'}   access: {res['access']}")
    for m in res["matches"][:3]:
        own = m["owner"]
        ver = ("verified " + ", ".join(own["verified_domains"])) if own["verified"] else "unverified"
        print(f"  - {m['band']:>6}  {m['stamp']['title']} {m['stamp'].get('version') or ''}  "
              f"owner: {own['name']} ({ver})  policy for this use: {m['decision']['action']}")
    print()
    print(v["guidance"])


def cmd_check(args):
    from .fingerprint import fingerprint

    b = fingerprint(args.path)
    tokens = list(args.token or [])
    tdir = home_dir() / "licenses"
    if tdir.exists():
        tokens += [p.read_text().strip() for p in sorted(tdir.glob("*.jws"))]
    role = "agent" if key_path("agent").exists() and not args.anonymous else None
    res = client(args, role, required=False).check(b, use=args.use, purpose=args.purpose, license_tokens=tokens)
    if args.json:
        out(res, True)
    else:
        _print_check(res)
    if args.exit_code:
        d = res["verdict"]["decision"]
        sys.exit(EXIT_DENY if d == "deny" else EXIT_ASK if d == "ask" else EXIT_OK)


def cmd_owner_create(args):
    c = client(args, "owner")
    res = c.create_owner(args.name, args.contact, args.url)
    cfg = load_config()
    cfg.update({"owner_id": res["owner"]["id"], "registry": c.base})
    save_config(cfg)
    print(f"owner created: {res['owner']['id']} on {c.base}")
    print("next: prove you control your domain with `grantstamp owner domain example.com`")


def cmd_owner_domain(args):
    res = client(args, "owner").add_domain(owner_id(args), args.domain)
    if res["verified"]:
        print(f"{res['domain']} is already verified")
        return
    print(f"Prove control of {res['domain']} with ONE of these, then run `grantstamp owner verify {res['domain']}`:\n")
    print(f"  DNS TXT record   name:  {res['dns']['name']}")
    print(f"                   value: {res['dns']['value']}\n")
    print(f"  HTTPS file       url:   {res['https']['url']}")
    print(f"                   body:  {res['https']['content']}")


def cmd_owner_verify(args):
    from .client import RegistryError

    try:
        res = client(args, "owner").verify_domain(owner_id(args), args.domain)
        print(f"{res['domain']} verified via {res['method']}")
    except RegistryError as exc:
        sys.exit(f"not verified yet: {exc.detail}")


def cmd_owner_show(args):
    res = client(args).owner(args.id or owner_id(args))
    if args.json:
        return out(res, True)
    print(f"{res['name']} ({res['id']}) verified domains: {', '.join(res['verified_domains']) or 'none'}")
    for d in res.get("stamps", []):
        print(f"  {d['id']}  {d['title']} {d.get('version') or ''}  [{d['status']}]")


def cmd_owner_webhook(args):
    url = None if args.url == "none" else args.url
    res = client(args, "owner").set_webhook(owner_id(args), url, args.format)
    print(f"webhook set to {res['webhook']} ({res['format']})")


def _load_policy(args) -> dict[str, Any]:
    if getattr(args, "policy", None):
        return json.loads(Path(args.policy).read_text())
    pol: dict[str, Any] = {"preset": getattr(args, "preset", None) or "standard"}
    for field in ("contact", "message", "license_url", "request_url"):
        v = getattr(args, field, None)
        if v:
            pol[field] = v
    return pol


def cmd_register(args):
    from .fingerprint import REF_CAP, Options, fingerprint, summarize
    from .fingerprint.bundle import DEFAULT_EXCLUDES

    excludes = tuple(args.exclude or ()) + (() if args.no_default_excludes else DEFAULT_EXCLUDES)
    opts = Options(cap=REF_CAP, exclude=excludes)
    t = time.time()
    b = fingerprint(args.path, opts)
    s = summarize(b)
    print(f"fingerprinted {s['files']} files ({human_bytes(s['bytes'])}) in {time.time() - t:.1f}s; "
          f"excluded {b['stats']['excluded']} third-party files; content stays on this machine")
    if args.dry_run:
        print(json.dumps(s, indent=2))
        return
    c = client(args, "owner")
    res = c.register(b, title=args.title, policy=_load_policy(args), version=args.version, kind=args.kind,
                     description=args.description, listed=not args.unlisted)
    stamp = res["stamp"]
    if res.get("receipt"):
        rdir = home_dir() / "receipts"
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / f"{stamp['id']}.jws").write_text(res["receipt"] + "\n")
    cfg = load_config()
    cfg.setdefault("stamps", {})[stamp["id"]] = {"title": stamp["title"], "version": stamp.get("version")}
    save_config(cfg)
    print(f"registered stamp {stamp['id']}  ({res['stored']['files']} files, {res['stored']['features']} features)")
    print(f"public page: {res['page']}" + ("  (unlisted: not shown in search)" if args.unlisted else ""))
    if res.get("receipt"):
        print(f"signed receipt saved to {home_dir() / 'receipts' / (stamp['id'] + '.jws')}")
    if res["conflicts"]:
        print("WARNING: this content overlaps another owner's stamp; it is marked as a conflict:")
        for cf in res["conflicts"]:
            print(f"  {cf['stamp_id']} ({cf['band']})")
    print(f"\nembed this marker in future builds:  {res['marker']}")
    print("get a source snippet with:           grantstamp marker " + stamp["id"] + " --lang c")
    if args.manifest and Path(args.path).is_dir():
        _write_manifest(c, stamp["id"], args.title, args.version, Path(args.path))


def _write_manifest(c, sid: str, title: str, version: str | None, directory: Path) -> None:
    from . import manifest

    cfg = load_config()
    owner = c.owner(cfg["owner_id"])
    doc = manifest.build(load_key("owner"), stamp_id=sid, owner_id=owner["id"], owner_name=owner["name"],
                         registry=c.base, title=title, version=version)
    p = manifest.write(doc, directory)
    print(f"signed manifest written to {p}; ship it at the root of the distribution")


def cmd_manifest(args):
    c = client(args, "owner")
    stamp = c.stamp(args.stamp)
    _write_manifest(c, args.stamp, stamp["title"], stamp.get("version"), Path(args.dir))


def cmd_policy(args):
    res = client(args, "owner").set_policy(args.stamp, _load_policy(args))
    print(json.dumps(res["stamp"]["policy"], indent=2))


def cmd_withdraw(args):
    res = client(args, "owner").withdraw(args.stamp)
    print(f"{args.stamp} is now {res['stamp']['status']}")


def cmd_alerts(args):
    since = int(time.time()) - int(args.hours * 3600)
    res = client(args, "owner").alerts(since)
    if args.json:
        return out(res, True)
    if not res["alerts"]:
        print("no alerts in this window")
    for a in res["alerts"]:
        d = a["detail"]
        print(f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(a['ts']))}  {a['kind']:<9} {a.get('stamp_id') or '-'}  "
              f"band={d.get('band')} use={d.get('use')} caller={d.get('ptype')}:{d.get('principal')}")
    if res["summary"]:
        print("\nchecks by stamp and band:")
        for row in res["summary"]:
            print(f"  {row['stamp_id']}  {row['band']:<6} {row['decision']:<5} x{row['n']}")


def cmd_token_issue(args):
    from .tokens import issue_license

    cfg = load_config()
    tok = issue_license(load_key("owner"), owner_id=owner_id(args), subject=args.to, stamps=args.stamp,
                        uses=[u.strip() for u in args.uses.split(",") if u.strip()], days=args.days, note=args.note)
    if args.out:
        Path(args.out).write_text(tok + "\n")
        print(f"token written to {args.out}; the licensee puts it in ~/{brand.HOME_DIRNAME}/licenses/")
    else:
        print(tok)
    _ = cfg


def cmd_token_verify(args):
    from .tokens import peek

    res = client(args).verify_token(args.token, args.stamp)
    if args.json:
        return out(res, True)
    if res["valid"]:
        p = res["payload"]
        print(f"valid: {p['sub']} may {', '.join(p['uses'])} on {', '.join(p['stamps'])} until "
              f"{time.strftime('%Y-%m-%d', time.gmtime(p['exp']))} (owner {res['owner']['name']})")
    else:
        print(f"invalid: {res['reason']}  (payload: {peek(args.token)})")


def cmd_token_revoke(args):
    client(args, "owner").revoke(args.jti)
    print(f"revoked {args.jti}")


def cmd_marker(args):
    from .markers import snippet

    c = client(args)
    stamp = c.stamp(args.stamp)
    print(snippet(args.stamp, c.base, args.lang, stamp["owner"]["name"]), end="")


def cmd_show(args):
    res = client(args).stamp(args.stamp)
    if args.json:
        return out(res, True)
    own = res["owner"]
    print(f"{res['title']} {res.get('version') or ''}  [{res['status']}]  {res['files']} files")
    print(f"owner: {own['name']} ({own['id']}) verified: {', '.join(own['verified_domains']) or 'no'}")
    print("policy: " + ", ".join(f"{u}={a}" for u, a in res["policy"]["uses"].items()))
    if "owner_signed" in res:
        print(f"signed by the owner: {'yes' if res['owner_signed'] else 'no'}; "
              f"listed in search: {'yes' if res.get('listed', True) else 'no'}")
    print(f"page: {registry_url(args)}/s/{res['id']}")


def cmd_search(args):
    res = client(args).search(" ".join(args.query), owner=args.owner, limit=args.limit)
    if args.json:
        return out(res, True)
    if not res["results"]:
        print("no listed stamps match")
        return
    for r in res["results"]:
        own = r["owner"]
        print(f"{r['id']}  {r['title']} {r.get('version') or ''}".rstrip()
              + f"  by {own['name']}{' (verified)' if own['verified'] else ''}, {r['files']} files")


def cmd_listing(args):
    res = client(args, "owner").set_listed(args.stamp, args.cmd == "list")
    print(f"{args.stamp} is now {'listed in search' if res['stamp']['listed'] else 'unlisted'}")


def cmd_attest(args):
    res = client(args, "owner").attest(args.stamp)
    print(f"signed: {res['stamp']['id']} now carries your signature; anyone can check it with "
          f"`grantstamp audit {res['stamp']['id']}`")


def cmd_qr(args):
    c = client(args)
    kind = "png" if (args.out or "").lower().endswith(".png") else "svg"
    data = c.qr(args.stamp, kind)
    dest = Path(args.out or f"{args.stamp}.svg")
    dest.write_bytes(data)
    print(f"QR code for {c.base}/s/{args.stamp} written to {dest}")


def cmd_audit(args):
    from .util import iso

    c = client(args)
    witness = args.witness or (brand.WITNESS_URL if c.base == brand.DEFAULT_REGISTRY else None)
    try:
        rep = c.audit(args.stamp, witness=None if args.no_witness else witness, check_dns=not args.no_dns)
    except ValueError as exc:
        sys.exit(f"FAILED: {exc}")
    if args.json:
        out(rep, True)
        sys.exit(EXIT_OK if rep["ok"] else EXIT_ERROR)
    lg = rep["log"]
    print(f"log: OK, {lg['entries']} entries chain to the signed head {lg['head'][:16]}…")
    w = rep["witness"]
    if w is None:
        print("witness: skipped (pass --witness FILE_OR_URL to compare against saved log heads)")
    else:
        for prob in w["problems"]:
            print(f"witness: PROBLEM: {prob}")
        if w["heads"]:
            print(f"witness: {w['matched']} of {w['heads']} saved heads are still in the log "
                  f"(saved {iso(w['first'])} to {iso(w['last'])})")
    for s in rep["stamps"]:
        verdict = "PROBLEM" if s["problems"] else ("OK, signed by the owner" if s["owner_signed"]
                                                    else "OK, but not signed by the owner")
        print(f"{s['stamp']} \"{s['title']}\" by {s['owner']}: {verdict} ({s['claims']} claims)")
        for d in s["domains"]:
            if d["ok"]:
                print(f"  {d['domain']}: DNS record names the owner's key")
        for prob in s["problems"]:
            print(f"  PROBLEM: {prob}")
        for note in s["notes"]:
            print(f"  note: {note}")
    sys.exit(EXIT_OK if rep["ok"] else EXIT_ERROR)


def cmd_agent_register(args):
    c = client(args, "agent")
    res = c.create_agent(args.name, args.url, args.contact)
    cfg = load_config()
    cfg.update({"agent_id": res["agent"]["id"], "registry": c.base})
    if args.url:
        cfg["agent_url"] = args.url
    save_config(cfg)
    print(f"agent registered: {res['agent']['id']} (trust: {res['agent']['trust']}); requests are now signed")


def cmd_log_verify(args):
    res = client(args).verify_log()
    print(f"transparency log OK: {res['entries']} entries, signed head {res['head'][:16]}... at seq {res['head_seq']}")


def cmd_dispute(args):
    res = client(args).dispute(args.stamp, args.claimant, args.contact, args.reason, args.evidence)
    print(f"dispute filed: {res['id']} ({res['status']})")


def _server_cli():
    """The registry server is a separate, AGPL-3.0 package; load it only when asked to."""
    try:
        from grantstamp_server import cli as server_cli
    except ImportError:
        sys.exit("the registry server is a separate package: pip install grantstamp-server")
    return server_cli


def cmd_serve(args):
    _server_cli().serve(args)


def cmd_mcp(args):
    from .mcp_server import main as mcp_main

    mcp_main()


def cmd_admin(args):
    _server_cli().admin(args)


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    from .policy import PRESETS, PURPOSES, USES

    p = argparse.ArgumentParser(prog="grantstamp", description=f"{brand.BRAND}: ownership registry for AI agents. "
                                                              f"{brand.TAGLINE}")
    p.add_argument("--version", action="version", version=f"grantstamp {__version__}")
    p.add_argument("--registry", help=f"registry URL (default: config, $GRANTSTAMP_REGISTRY or {brand.DEFAULT_REGISTRY})")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="create an Ed25519 key (owner or agent)")
    k.add_argument("--role", choices=["owner", "agent"], default="owner")
    k.add_argument("--force", action="store_true")
    k.set_defaults(func=cmd_keygen)

    f = sub.add_parser("fingerprint", help="fingerprint a file or folder locally (no network)")
    f.add_argument("path")
    f.add_argument("--out", help="write the bundle JSON here")
    f.add_argument("--full", action="store_true", help="registration-size feature caps")
    f.add_argument("--json", action="store_true")
    f.set_defaults(func=cmd_fingerprint)

    c = sub.add_parser("check", help="check a file or folder against the registry")
    c.add_argument("path")
    c.add_argument("--use", choices=USES, default="analyze")
    c.add_argument("--purpose", choices=PURPOSES)
    c.add_argument("--token", action="append", help="licence token (repeatable); ~/.grantstamp/licenses/*.jws is read too")
    c.add_argument("--anonymous", action="store_true", help="do not sign even if an agent key exists")
    c.add_argument("--exit-code", action="store_true", help="exit 2 on deny, 3 on ask")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_check)

    o = sub.add_parser("owner", help="owner account").add_subparsers(dest="owner_cmd", required=True)
    oc = o.add_parser("create")
    oc.add_argument("--name", required=True)
    oc.add_argument("--contact")
    oc.add_argument("--url")
    oc.set_defaults(func=cmd_owner_create)
    od = o.add_parser("domain", help="get a domain verification challenge")
    od.add_argument("domain")
    od.add_argument("--owner")
    od.set_defaults(func=cmd_owner_domain)
    ov = o.add_parser("verify", help="ask the registry to check your DNS/.well-known challenge")
    ov.add_argument("domain")
    ov.add_argument("--owner")
    ov.set_defaults(func=cmd_owner_verify)
    osh = o.add_parser("show")
    osh.add_argument("id", nargs="?")
    osh.add_argument("--owner")
    osh.add_argument("--json", action="store_true")
    osh.set_defaults(func=cmd_owner_show)
    ow = o.add_parser("webhook", help="send alerts to a URL (Slack/Discord incoming webhooks work)")
    ow.add_argument("url", help="https URL, or 'none' to remove")
    ow.add_argument("--format", choices=["json", "slack", "discord"], default="json")
    ow.add_argument("--owner")
    ow.set_defaults(func=cmd_owner_webhook)

    r = sub.add_parser("register", help="fingerprint content and register a stamp")
    r.add_argument("path")
    r.add_argument("--title", required=True)
    r.add_argument("--version")
    r.add_argument("--kind", default="software", help="software, game, firmware, model, dataset, media, ...")
    r.add_argument("--description")
    r.add_argument("--preset", choices=sorted(PRESETS), default="standard")
    r.add_argument("--policy", help="JSON policy file (overrides --preset)")
    r.add_argument("--contact")
    r.add_argument("--message")
    r.add_argument("--license-url", dest="license_url")
    r.add_argument("--request-url", dest="request_url")
    r.add_argument("--exclude", action="append", help="glob of files to skip (repeatable)")
    r.add_argument("--no-default-excludes", action="store_true", help="also register common third-party runtimes")
    r.add_argument("--manifest", action="store_true", help="write a signed grantstamp.json into the folder")
    r.add_argument("--unlisted", action="store_true",
                   help="keep the stamp out of search; it still matches checks and has a page")
    r.add_argument("--dry-run", action="store_true")
    r.set_defaults(func=cmd_register)

    po = sub.add_parser("policy", help="replace a stamp's policy")
    po.add_argument("stamp")
    po.add_argument("--preset", choices=sorted(PRESETS))
    po.add_argument("--policy")
    po.add_argument("--contact")
    po.add_argument("--message")
    po.add_argument("--license-url", dest="license_url")
    po.add_argument("--request-url", dest="request_url")
    po.set_defaults(func=cmd_policy)

    w = sub.add_parser("withdraw", help="withdraw a stamp")
    w.add_argument("stamp")
    w.set_defaults(func=cmd_withdraw)

    a = sub.add_parser("alerts", help="matches and probing alerts for your stamps")
    a.add_argument("--hours", type=float, default=24)
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_alerts)

    t = sub.add_parser("token", help="licence tokens").add_subparsers(dest="token_cmd", required=True)
    ti = t.add_parser("issue")
    ti.add_argument("--stamp", action="append", required=True, help="stamp id (repeatable) or '*'")
    ti.add_argument("--to", required=True, help="licensee name or identifier")
    ti.add_argument("--uses", required=True, help="comma list: " + ",".join(USES) + " or *")
    ti.add_argument("--days", type=int, default=90)
    ti.add_argument("--note")
    ti.add_argument("--out")
    ti.set_defaults(func=cmd_token_issue)
    tv = t.add_parser("verify")
    tv.add_argument("token")
    tv.add_argument("--stamp")
    tv.add_argument("--json", action="store_true")
    tv.set_defaults(func=cmd_token_verify)
    tr = t.add_parser("revoke")
    tr.add_argument("jti")
    tr.set_defaults(func=cmd_token_revoke)

    m = sub.add_parser("marker", help="print a source snippet that embeds the ownership notice")
    m.add_argument("stamp")
    m.add_argument("--lang", default="c", help="c, cpp, csharp, rust, python, js, text")
    m.set_defaults(func=cmd_marker)

    mf = sub.add_parser("manifest", help="write a signed grantstamp.json into a folder")
    mf.add_argument("stamp")
    mf.add_argument("--dir", required=True)
    mf.set_defaults(func=cmd_manifest)

    d = sub.add_parser("show", help="show a stamp")
    d.add_argument("stamp")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_show)

    se = sub.add_parser("search", help="search listed stamps by title, version, kind or owner")
    se.add_argument("query", nargs="*")
    se.add_argument("--owner", help="only this owner's stamps (owner id)")
    se.add_argument("--limit", type=int, default=20)
    se.add_argument("--json", action="store_true")
    se.set_defaults(func=cmd_search)

    for name, text in (("list", "show a stamp in search"), ("unlist", "keep a stamp out of search")):
        ls = sub.add_parser(name, help=text)
        ls.add_argument("stamp")
        ls.set_defaults(func=cmd_listing)

    at = sub.add_parser("attest", help="add your signature to a stamp registered before 0.2")
    at.add_argument("stamp")
    at.set_defaults(func=cmd_attest)

    qr = sub.add_parser("qr", help="save a stamp's QR code (links to its public page)")
    qr.add_argument("stamp")
    qr.add_argument("--out", help="file to write; .svg (default) or .png")
    qr.set_defaults(func=cmd_qr)

    au = sub.add_parser("audit", help="check the registry's log, its public witness and stamps, trusting nothing")
    au.add_argument("stamp", nargs="*", help="stamp ids to check as well")
    au.add_argument("--witness", help="file or URL of saved log heads (default: the public witness)")
    au.add_argument("--no-witness", action="store_true")
    au.add_argument("--no-dns", action="store_true", help="skip the DNS lookups")
    au.add_argument("--json", action="store_true")
    au.set_defaults(func=cmd_audit)

    ag = sub.add_parser("agent", help="agent identity").add_subparsers(dest="agent_cmd", required=True)
    agr = ag.add_parser("register")
    agr.add_argument("--name", required=True)
    agr.add_argument("--url", help="your origin; enables Web Bot Auth key-directory discovery")
    agr.add_argument("--contact")
    agr.set_defaults(func=cmd_agent_register)

    lg = sub.add_parser("log", help="transparency log").add_subparsers(dest="log_cmd", required=True)
    lv = lg.add_parser("verify")
    lv.set_defaults(func=cmd_log_verify)

    ds = sub.add_parser("dispute", help="dispute a stamp")
    ds.add_argument("stamp")
    ds.add_argument("--claimant", required=True)
    ds.add_argument("--contact", required=True)
    ds.add_argument("--reason", required=True)
    ds.add_argument("--evidence", action="append")
    ds.set_defaults(func=cmd_dispute)

    sv = sub.add_parser("serve", help="run a registry server (needs: pip install grantstamp-server)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--db", help="sqlite:///path.db or postgresql://...")
    sv.add_argument("--public-url")
    sv.add_argument("--dev", action="store_true", help="allow http and private addresses (local testing only)")
    sv.set_defaults(func=cmd_serve)

    mc = sub.add_parser("mcp", help="run the MCP server (stdio) for AI agents")
    mc.set_defaults(func=cmd_mcp)

    ad = sub.add_parser("admin", help="registry operator commands (run on the server; needs grantstamp-server)")
    ad.add_argument("--db")
    asub = ad.add_subparsers(dest="admin_cmd", required=True)
    x = asub.add_parser("verify-domain")
    x.add_argument("owner")
    x.add_argument("domain")
    x.add_argument("--note", default="manual review")
    x = asub.add_parser("trust-agent")
    x.add_argument("agent")
    x.add_argument("--level", default="trusted", choices=["registered", "trusted", "blocked"])
    x = asub.add_parser("stamp-status")
    x.add_argument("stamp")
    x.add_argument("status", choices=["active", "conflict", "suspended", "withdrawn"])
    x = asub.add_parser("purge-stamp", help="suspend a stamp and delete its fingerprints")
    x.add_argument("stamp")
    x.add_argument("--note", default="")
    x = asub.add_parser("owner-status")
    x.add_argument("owner")
    x.add_argument("status", choices=["active", "suspended"])
    x = asub.add_parser("disputes")
    x.add_argument("--status", default="open")
    x = asub.add_parser("resolve")
    x.add_argument("dispute")
    x.add_argument("status", choices=["upheld", "rejected", "withdrawn"])
    x.add_argument("--note", required=True)
    asub.add_parser("stats")
    ad.set_defaults(func=cmd_admin)
    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    from .client import RegistryError

    try:
        args.func(args)
    except RegistryError as exc:
        sys.exit(f"registry error {exc.status}: {exc.detail}")
    except FileNotFoundError as exc:
        sys.exit(f"not found: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
