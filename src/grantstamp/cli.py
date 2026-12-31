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
import hashlib
import json
import re
import sys
import time
import os
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from . import __version__, brand
from .crypto import generate_key, load_private_key, save_private_key, thumbprint
from .util import default_registry, home_dir, loads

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
    """The owner account at the registry this command talks to. One key can hold an account at several."""
    oid = getattr(args, "owner", None)
    if not oid:
        cfg = load_config()
        reg = registry_url(args)
        first = (cfg.get("registry") or default_registry()).rstrip("/")
        oid = (cfg.get("owners") or {}).get(reg) or (cfg.get("owner_id") if first == reg else None)
    if not oid:
        sys.exit("no owner account at this registry. Run `grantstamp owner create` there first, or pass --owner")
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


def cmd_registries(args):
    """The project's signed list of registries (0.7): update it from the project's log, show it, and keep your own
    changes on top. keygen and sign are for whoever holds the project's list and root keys, offline."""
    from . import hybrid
    from . import registries as reg

    def read(path: str) -> Any:
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            sys.exit(f"cannot read {path}: {exc}")

    if args.registries_cmd == "keygen":
        import os

        target = Path(os.path.expanduser(args.out))
        try:   # both halves, Ed25519 and ML-DSA-65 (docs/design/post-quantum.md)
            pair = hybrid.generate()
        except hybrid.Unsupported as exc:
            sys.exit(str(exc))
        try:   # a new file only: never over another, and never through a link
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            sys.exit(f"{target} already exists: pick another file")
        with os.fdopen(fd, "wb") as fh:
            fh.write(hybrid.to_pem(pair))
        print(json.dumps(hybrid.public(pair)))
        print(f"wrote {target}. Keep it offline. It holds both halves of the key, Ed25519 and ML-DSA-65, and a "
              f"signature counts only with both. The line above is its public half, for a root.", file=sys.stderr)
        return
    if args.registries_cmd == "sign":
        doc = read(args.file)
        envelope = doc if isinstance(doc, dict) and "signed" in doc else {"signed": doc, "signatures": []}
        try:   # a root or a list that reads, before anyone signs it
            parsed = (reg.Root if (envelope.get("signed") or {}).get("_type") == reg.ROOT_TYPE
                      else reg.RegistryList).parse(envelope)
        except (reg.ListError, AttributeError) as exc:
            sys.exit(f"not signed: {exc}")
        try:
            key = hybrid.load(args.key)
        except (OSError, ValueError, hybrid.Unsupported) as exc:
            sys.exit(f"cannot use the key in {args.key}: {exc}")
        fresh = reg.sign(envelope["signed"], [key])["signatures"][0]
        if isinstance(parsed, reg.Root) and fresh["keyid"] not in {hybrid.key_id(k) for k in parsed.root_keys}:
            print(f"note: {fresh['keyid']} is not one of this root's own keys. Its signature counts only as a key "
                  f"of the root before this one, when this root replaces it.", file=sys.stderr)
        envelope["signatures"] = [x for x in envelope.get("signatures") or [] if x.get("keyid") != fresh["keyid"]] + [fresh]
        Path(args.out or args.file).write_text(json.dumps(envelope, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"signed with {fresh['keyid']}: {len(envelope['signatures'])} signatures. Hash of the signed part: "
              f"{reg.digest(envelope)}")
        return
    local = reg.load_local()
    if args.registries_cmd == "add":
        entry = read(args.file)
        try:
            reg.Registry.parse(entry)
        except reg.ListError as exc:
            sys.exit(str(exc))
        local["add"] = [e for e in local.get("add", []) if str(e.get("url")).rstrip("/") != entry["url"].rstrip("/")] + [entry]
        reg.save_local(local)
        print(f"added {entry['url']} on this machine")
        return
    if args.registries_cmd == "drop":
        url = args.url.rstrip("/")
        local["drop"] = sorted(set(local.get("drop", [])) | {url})
        local["add"] = [e for e in local.get("add", []) if str(e.get("url")).rstrip("/") != url]
        reg.save_local(local)
        print(f"dropped {url} on this machine")
        return
    state = reg.load_state()
    if args.registries_cmd == "update":
        shipped = read(args.root) if args.root else reg.shipped_root()
        if shipped is None:
            sys.exit("this release ships no root for the list of registries yet. Give one with --root")
        try:
            state = reg.update(shipped, state, places=args.places or [])
        except reg.ListError as exc:
            sys.exit(f"the list of registries was not updated: {exc}")
        reg.save_state(state)
    lst = reg.RegistryList.parse(state["list"]) if state.get("list") else None
    try:   # a root's keys are pairs, which this copy of the cryptography library may not read
        root_version = reg.Root.parse(state["root"]).version if state.get("root") else None
    except reg.ListError as exc:
        sys.exit(f"the root this machine accepted does not read: {exc}")
    shown = {"list": lst.version if lst else None, "root": root_version,
             "stale": reg.stale(state), "registries": [r.url for r in reg.effective(lst, local)] if lst else [],
             "closed": [r.url for r in reg.closed(lst, local)] if lst else [], "local": local}
    if args.json:
        out(shown, True)
        return
    if lst is None:
        print("no list of registries yet: run grantstamp registries update")
        return
    print(f"list {lst.version}, under root {shown['root']}:")
    for url in shown["registries"]:
        print(f"  {url}")
    for url in shown["closed"]:
        print(f"  {url} (closed: read, and a match there asks)")
    if shown["stale"]:
        print("the project's log has not been seen cosigned in the last 30 days: this list may be out of date")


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
        level = (own.get("identity") or {}).get("label") or "not on record"
        dom = ("domain " + ", ".join(own["verified_domains"])) if own.get("verified_domains") else "no verified domain"
        print(f"  - {m['band']:>6}  {m['stamp']['title']} {m['stamp'].get('version') or ''}  "
              f"decision: {m['decision']['action']}")
        print(f"            owner: {own['name']} (name chosen by the account); {level}; {dom}; {m['stamp']['page']}")
        origin = (m.get("origin") or {}).get("by")
        if origin == "key":
            n = (m.get("origin") or {}).get("files") or 1
            print(f"            origin: {n} file{'s' if n > 1 else ''} signed with a key this owner proved")
        elif origin == "arbiter":
            print("            origin: an arbiter confirmed that this exact file comes from the owner")
        if m["decision"].get("via") == "contested":
            print("            in dispute: an owner who proved a code-signing key registered these files as signed "
                  "with it, and this copy is not")
        if m.get("outranked"):
            print("            set aside: another stamp's owner proved the key that signs these files")
        if m.get("publisher_mismatch"):
            print(f"            the file is signed by {', '.join(m['publisher_mismatch']['file_signed_by'])}, "
                  "with a key this owner has not proven")
        if (m["stamp"].get("case") or {}).get("status") == "under_review":
            print("            a case about this stamp is under review")
    print()
    print(v["guidance"])


def cmd_check_nodes(args):
    """Experimental: answer the check from the check map on untrusted hosts, verifying everything."""
    try:
        from grantstamp_server.nodecheck import MapError, check_any
    except ImportError:
        sys.exit("checking through hosts runs the registry's matching code: pip install grantstamp-server")
    import httpx

    from . import mirror
    from .fingerprint import Options, fingerprint

    if args.token:
        sys.exit("licence tokens are checked by the registry only: drop --via-hosts to use them")
    import random

    registry = (args.registry or default_registry()).rstrip("/")
    policy = _log_policy(args)
    b = fingerprint(args.path, Options())
    listed = []
    if not args.host:  # the registry's published mirrors, in a random order each time, the registry last
        try:
            prefixes = client(args, None, required=False).descriptor().get("log", {}).get("prefixes", [])
            listed = [x.rstrip("/") for x in prefixes if not x.rstrip("/").endswith("/log")]
        except Exception:  # noqa: BLE001  (no list: the registry alone)
            listed = []
        random.shuffle(listed)
    # each host serves its own copy of the log and the map, checked together. The registry is the last resort.
    candidates = [(mirror.Source(h), mirror.Source(h)) for h in (args.host or listed)]
    candidates.append((mirror.Source(registry + "/log"), mirror.Source(registry)))
    try:
        res = check_any(b, args.use, purpose=args.purpose, registry=registry, candidates=candidates,
                        policy=policy, max_age=args.max_age)
    except (MapError, mirror.LogError) as exc:
        sys.exit(f"FAILED: {exc}")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 429:
            sys.exit("the token service is rate limiting this connection: try again in a minute, or register an agent key")
        sys.exit(f"the token service answered {exc.response.status_code}")
    if args.json:
        out(res, True)
    else:
        v = res["verdict"]
        print(f"decision: {v['decision']}  band: {v['band']}  stamp: {v['stamp'] or '-'}")
        for m in res["matches"]:
            s, o = m["stamp"], m["owner"]
            title = s["title"] or "(unlisted stamp)"
            print(f"  {m['band']:6} {m['decision']['action']:5} {title} {s['version'] or ''} by {o['id']}"
                  + (" (domain verified)" if o["verified"] else ""))
        print(f"answered by {res['host']} from check map {res['generation']}, verified against {res['log_size']} "
              "log entries" + (f" cosigned by {', '.join(res['cosigned_by'])}" if res["cosigned_by"] else ""))
        for why in res.get("skipped", []):
            print(f"  skipped {why}")
        print("not covered this way: " + ", ".join(res["not_covered"]))
    if args.exit_code:
        d = res["verdict"]["decision"]
        sys.exit(EXIT_DENY if d == "deny" else EXIT_ASK if d == "ask" else EXIT_OK)


def _licence_tokens(args) -> list[str]:
    """The licence tokens a check may use: those given, and those saved in ~/.grantstamp/licenses."""
    tokens = list(args.token or [])
    tdir = home_dir() / "licenses"
    if tdir.exists():
        tokens += [p.read_text().strip() for p in sorted(tdir.glob("*.jws"))]
    return tokens


def cmd_check_registries(args):
    """Experimental (0.7): check against every registry on the signed list, each through its map. The user's own
    registry alone is sent what no map holds: image hashes, the features of owners' own procedures, and licences."""
    try:
        from grantstamp_server.nodecheck import check_registries
    except ImportError:
        sys.exit("checking through maps runs the registry's matching code: pip install grantstamp-server")
    from . import registries as reg
    from .client import Client
    from .fingerprint import Options, fingerprint

    state, local = reg.load_state(), reg.load_local()
    if not state.get("list"):
        sys.exit("no list of registries yet: run grantstamp registries update")
    lst = reg.RegistryList.parse(state["list"])
    regs = reg.effective(lst, local) + reg.closed(lst, local)
    on_list = {r.url.rstrip("/") for r in regs}
    own_url, note = None, None
    if args.own and args.maps_only:
        sys.exit("--own and --maps-only do not go together")
    if args.own:
        own_url = args.own.rstrip("/")
        if own_url not in on_list:
            sys.exit(f"{own_url} is not on the list of registries: add it with grantstamp registries add, "
                     "or name one that is")
    elif not args.maps_only:
        mine = registry_url(args)
        if mine in on_list:
            own_url = mine
        else:
            note = (f"your registry {mine} is not on the list, so nothing went to any registry: "
                    "image hashes, owners' own procedures and licences were not checked. --own names one on the list")
    own = None
    if own_url is not None:
        role = "agent" if key_path("agent").exists() and not args.anonymous else None
        key = load_key(role, False) if role else None
        own = Client(own_url, key, signature_agent=load_config().get("agent_url") if role else None)
    if args.token and own is None:
        sys.exit("licence tokens are checked by your own registry only: drop --maps-only, or name it with --own")
    recipes = () if own is None or args.no_recipes else own.recipes()
    bundle = fingerprint(args.path, Options(recipes=recipes))
    res = check_registries(bundle, args.use, regs, own=own,
                           tokens=_licence_tokens(args) if own is not None else [], purpose=args.purpose,
                           allow_partial=args.allow_partial, max_age=args.max_age, skipped=reg.skipped(lst),
                           proofs=bool(args.proofs))
    for o in res.get("order", []):   # each proof's document into its own file, named in the answer
        for pr in o.get("proofs", []):
            if "proof" in pr:
                folder = Path(args.proofs)
                folder.mkdir(parents=True, exist_ok=True)
                # named by the file and both registries, with a hash of both addresses: one host may run two
                # registries, and two earlier registries may each come before one later one
                first = str((pr["proof"].get("a") or {}).get("registry") or "").rstrip("/")
                then = str(pr["registry"]).rstrip("/")
                hosts = "-".join(re.sub(r"[^A-Za-z0-9.]", "_", urlparse(u).netloc) or x   # no ":" or "@" in a name
                                 for u, x in ((first, "a"), (then, "b")))
                tag = hashlib.sha256(f"{first}\n{then}".encode()).hexdigest()[:8]
                name = folder / f"order-{pr['proof']['sha256'][:16]}-{hosts}-{tag}.json"
                name.write_text(json.dumps(pr["proof"], indent=1, sort_keys=True) + "\n")
                pr["proof"] = str(name)
    res["list"], res["stale"] = lst.version, reg.stale(state)
    if note:
        res["note"] = note
    if args.json:
        out(res, True)
    else:
        print(f"decision: {res['decision']}  (list {lst.version}, {len(regs)} registries)")
        for why in res["reasons"]:
            print(f"  because of {why}")
        for o in res["owners"]:
            print(f"  owner {o['owner']} at {o['registry']}")
        for x in res.get("preceded", []):
            first = ", ".join(f"{b['stamp']} at {b['registry']}" for b in x["by"])
            print(f"  set aside: {x['stamp']} at {x['registry']}, which an order proof shows came after {first}")
        for o in res.get("order", []):
            for pr in o.get("proofs", []):
                if isinstance(pr.get("proof"), str):
                    print(f"  proof written to {pr['proof']}")
        named = bundle.get("files") or []
        for o in res.get("order", []):
            if "why" in o:
                f = named[o["file"]] if 0 <= o["file"] < len(named) else {}
                print(f"  no order shown for {f.get('path') or o['file']}: {o['why'][:160]}")
        for p in res["registries"]:
            if "error" in p:
                print(f"  {p['registry']}: no answer ({p['error'][:120]})")
            else:
                v = p["answer"]["verdict"]
                print(f"  {p['registry']}: {v['decision']}" + (f", {v['band']} match with {v['stamp']}" if v["stamp"] else "")
                      + (" (closed)" if p["closed"] else ""))
        own_res = res["own"]
        if own_res is not None:
            sent = own_res["sent"]
            if own_res["answered"]:
                print(f"  your own registry {own_res['registry']} checked {sent['images']} image hashes and "
                      f"{sent['recipe_files']} files by owners' own procedures"
                      + (f", and {own_res['licences']['sent']} licences" if own_res["licences"]["sent"] else ""))
            else:
                print(f"  your own registry {own_res['registry']} did not answer for images and owners' own procedures "
                      f"({(own_res['error'] or '')[:120]})")
        for x in res["not_checked"]:
            print(f"  not checked at {x['registry']}: " + ", ".join(x["layers"]))
        for x in res["licences_unchecked"]:
            print(f"  a licence you hold for {x['stamp']} at {x['registry']} was not checked: {x['why']}")
        for path in res["images_unchecked"][:20]:
            print(f"  image not checked: {path}")
        for url in res["skipped"]:
            print(f"  {url}: not read, it left the list")
        if res["partial"]:
            print("partial: some registries did not answer, and --allow-partial was given")
        if note:
            print(note)
        if res["stale"]:
            print("the project's log has not been seen cosigned in the last 30 days: this list may be out of date")
    if args.exit_code:
        d = res["decision"]
        sys.exit(EXIT_DENY if d == "deny" else EXIT_ASK if d == "ask" else EXIT_OK)


def cmd_check(args):
    from .fingerprint import Options, fingerprint

    if args.registries:
        return cmd_check_registries(args)
    if args.via_hosts:
        return cmd_check_nodes(args)

    # run the procedures owners defined, so the registry can compare like with like
    own = () if args.no_recipes else client(args, None, required=False).recipes()
    b = fingerprint(args.path, Options(recipes=own))
    tokens = _licence_tokens(args)
    role = "agent" if key_path("agent").exists() and not args.anonymous else None
    res = client(args, role, required=False).check_with_tokens(b, use=args.use, purpose=args.purpose, tokens=tokens)
    if args.json:
        out(res, True)
    else:
        _print_check(res)
    if args.exit_code:
        d = res["verdict"]["decision"]
        sys.exit(EXIT_DENY if d == "deny" else EXIT_ASK if d == "ask" else EXIT_OK)


def _terms(c) -> tuple[str | None, str]:
    try:
        st = c.status()
    except Exception:  # noqa: BLE001
        return None, ""
    return st.get("terms_version"), st.get("terms_url") or f"{c.base}/docs/latest/terms.html"


def _terms_version(c) -> str | None:
    return _terms(c)[0]


def _terminal() -> bool:
    """Whether a person can be asked here: input and output are a terminal. Closed or missing input is none. A question
    written to a file or a pipe is one that nobody sees (0.7.9). Neither is a terminal that a build service made for its
    job, where CI is set, as such services do (0.7.9)."""
    if os.environ.get("CI", "").strip().lower() not in ("", "0", "false", "no"):
        return False
    try:
        return all(s is not None and not s.closed and s.isatty() for s in (sys.stdin, sys.stdout))
    except (OSError, ValueError):
        return False


def _ask(question: str) -> bool | None:
    """Whether the answer is yes, asked at a terminal only. None when there is no terminal to ask, so that nothing
    waits on input no one writes. At a terminal, input that ends, or cannot be read, means no (seventeenth to
    twenty-first reviews)."""
    if not _terminal():
        return None
    try:
        return input(question).strip().lower() in ("y", "yes")
    except (EOFError, OSError, ValueError, RuntimeError):   # an answer that ends, or cannot be read, is no
        return False


def _secret(question: str) -> str:
    """A secret typed at the terminal, hidden. Input that ends gives none, and stops the command."""
    import getpass

    try:
        return getpass.getpass(question)
    except (EOFError, OSError, ValueError, AttributeError, RuntimeError):   # input ended, closed or unreadable
        sys.exit("nothing was given")


def _accept_terms_interactively(c, accept: bool) -> str | None:
    version, url = _terms(c)
    if not version:
        return None
    print(f"The registry's Terms: {url} (version {version}).\n"
          "You state that you own, or are authorised to register, what you stamp, and you answer for your claims.")
    if accept or _ask("Do you accept the Terms? [y/N] "):
        return version
    print("Terms not accepted: you can create the account, but not stamp until you run `grantstamp owner terms --accept`.")
    return None


def cmd_owner_terms(args):
    c = client(args, "owner")
    version, url = _terms(c)
    if not version:
        sys.exit("this registry does not ask owners to accept Terms")
    if not args.accept:
        print(f"Terms, version {version}: {url}\nTo accept: grantstamp owner terms --accept")
        return
    c.accept_terms(owner_id(args), version)
    print(f"accepted the Terms, version {version}")


def _open_in_browser(url: str) -> None:
    """Open a link for the user. Under WSL, in the Windows browser: Linux there usually has none."""
    import os
    import platform
    import subprocess

    try:
        if os.environ.get("WSL_DISTRO_NAME") or "microsoft" in platform.release().lower():
            subprocess.Popen(["explorer.exe", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        import webbrowser

        webbrowser.open(url)
    except Exception:  # noqa: BLE001  (no browser: the link is printed above)
        pass


def cmd_owner_recover(args):
    """Recover an owner account whose key was lost: a new key takes over once proven, after a waiting period."""
    from .client import Client

    cfg = load_config()
    if args.cancel:  # run with the current key, which is evidently not lost
        res = client(args, "owner").recovery_cancel(args.cancel)
        print(f"recovery {res['id']} cancelled; your key stays in charge of {res['owner_id']}")
        return
    rid = cfg.get("recovery_id")
    if args.status or args.domain:
        if not rid:
            sys.exit("no recovery started here; run `grantstamp owner recover <owner id>`")
        c = Client(registry_url(args), load_key("owner"))
        res = c.recovery_domain(rid, args.domain) if args.domain else c.recovery(rid)
        when = time.strftime("%Y-%m-%d", time.gmtime(res["effective"])) if res.get("effective") else None
        print(f"recovery {res['id']} for {res['owner_id']}: {res['status']}"
              + (f" ({res['method']}); the new key takes over on {when} (UTC) unless the current key cancels"
                 if res["status"] == "approved" else ""))
        return
    if not args.owner_id:
        sys.exit("give the owner id of the account whose key was lost: grantstamp owner recover own_...")
    if key_path("owner").exists():
        sys.exit(f"{key_path('owner')} exists. If it is that account's key, you need no recovery. Otherwise move it "
                 "somewhere safe and run this again: a new key will be written in its place.")
    key = generate_key()
    save_private_key(key, key_path("owner"))
    res = Client(registry_url(args), key).recovery_request(args.owner_id)
    cfg.update({"owner_id": args.owner_id, "recovery_id": res["recovery"]["id"]})
    save_config(cfg)
    print(f"new key written to {key_path('owner')}; back it up.\n"
          f"recovery {res['recovery']['id']} opened for {args.owner_id}. Prove it one way:\n")
    for d in res["ways"]["domain"]:
        print(f"  - your domain {d['domain']}: add DNS TXT {d['name']} = {d['value']}\n"
              f"    then run: grantstamp owner recover --domain {d['domain']}")
    if res["ways"]["linkedin"]:
        print(f"  - sign in with the LinkedIn account on record, within 15 minutes:\n    {res['ways']['linkedin']}")
    print(f"  - or {res['ways']['operator']}.")
    print(f"\nOnce proven, the new key takes over after {res['waiting_days']} days. The owner's current key is told "
          "and can cancel it in that time.")


def cmd_owner_create(args):
    if not args.public_contact:
        print("note: you will need a public contact before stamping; add --public-contact or run "
              "`grantstamp owner contact <email or https link>`")
    c = client(args, "owner")
    accepted = _accept_terms_interactively(c, args.accept_terms)
    res = c.create_owner(args.name, args.contact, args.url, args.public_contact, accept_terms=accepted)
    cfg = load_config()
    cfg.setdefault("owners", {})[c.base.rstrip("/")] = res["owner"]["id"]
    if not cfg.get("owner_id"):      # the first account stays the default; others are used with --registry
        cfg.update({"owner_id": res["owner"]["id"], "registry": c.base, "names": [args.name]})
    save_config(cfg)
    print(f"owner created: {res['owner']['id']} on {c.base}")
    print("next: go on record with `grantstamp owner sign-in` (a one-time LinkedIn sign-in), then prove you "
          "control your domain with `grantstamp owner domain example.com`")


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
        if res.get("note"):
            print("note: " + res["note"])
    except RegistryError as exc:
        sys.exit(f"not verified yet: {exc.detail}")


def cmd_owner_show(args):
    res = client(args).owner(args.id or owner_id(args))
    if args.json:
        return out(res, True)
    print(f"{res['name']} ({res['id']}) verified domains: {', '.join(res['verified_domains']) or 'none'}")
    who = res.get("identity")
    print(f"  on record: {who['label']}" + (f" ({who['name']})" if who.get("name") else "") if who
          else "  on record: no")
    print(f"  Terms accepted: {res.get('terms') or 'no'}")
    print(f"  public contact: {res.get('public_contact') or 'none'}")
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


def _report_options(args, answers, **more):
    """How the files of a project are read for its owner's report: with what each says of itself, and with the names of
    well-known parts left out and listed. The answers file is no part of the project, wherever it is."""
    from .fingerprint import Options
    from .fingerprint.bundle import DEFAULT_EXCLUDES

    passed = ""
    try:
        if answers.path is not None:
            passed = answers.path.resolve().relative_to(_project(args).resolve()).as_posix()
    except (OSError, ValueError):   # it lies elsewhere
        pass
    return Options(exclude=tuple(args.exclude or ()), passed=passed, known=DEFAULT_EXCLUDES,
                   known_stay=args.no_default_excludes, boilerplate=not args.no_default_excludes, hints=True, **more)


def _by_name(stats: dict[str, int]) -> list[str]:
    """How many files were left out by their names, in words, and how many of them by --exclude."""
    typed = stats["typed"]
    return [f"{n:,} more {'is' if n == 1 else 'are'} left out {why}" for n, why in (
        (stats["excluded"] - typed, "by name, as licence texts and well-known parts are"),
        (typed, "with --exclude")) if n]


def _print_not_read(args, b: dict[str, Any], opts) -> None:
    """What the person should know of how the project was read."""
    from .fingerprint.bundle import FETCHED
    from .hints import short

    for p in opts.idle:
        if p in (args.exclude or ()):
            print(f"note: --exclude {json.dumps(p)} leaves out nothing")
    fetched = [p for p in opts.made if p.rpartition("/")[2] in FETCHED]
    for some, why in ((fetched, "since a package manager fetches what is in {it}"),
                      ([p for p in opts.made if p not in fetched], "since tools make what is in {it}. Add "
                       "--no-default-excludes to read all files")):
        if some:
            more = f" and {len(some) - 8:,} more" if len(some) > 8 else ""
            print(f"note: passed over {', '.join(short(p, 80) + '/' for p in some[:8])}{more}, "
                  + why.format(it="it" if len(some) == 1 else "them"))
    if n := b["stats"]["skipped"]:
        print(f"note: {n:,} more files were not read. A stamp holds at most {opts.max_files:,}, and the files in an "
              f"archive are read up to {human_bytes(opts.max_member_bytes)} each")


def _project(args) -> Path:
    return Path(os.path.expanduser(args.path))


def _report_of(b: dict[str, Any], opts, answers, proven: set[str] | None):
    """The report on a bundle, with no answer yet (0.7.9). ``proven``: the code-signing keys that the owner proved, or
    None where nobody could say, and the registry decides."""
    from . import report as report_mod

    signed: dict[str, list[int]] = {}
    for i, e in enumerate(b["files"]) if proven is not None else ():
        by = e.get("signed_by")
        if isinstance(by, dict) and by.get("key") not in proven:
            signed.setdefault(str(by.get("publisher") or ""), []).append(i)
    return report_mod.make(b["files"], answers.ours, signed, opts.known_paths)


def _was_out(args, rep, b: dict[str, Any], opts, answers):
    """Note in a report the files that --exclude left out at an earlier release and that nothing leaves out now: nobody
    has said whose they are. And keep what it leaves out now. And note those that were registered before from another
    place, which matters where they lie with files that are not the owner's now."""
    from .fingerprint.bundle import _in_project, called

    root = _project(args)

    def fits(pattern: str, paths: list[str]) -> set[int]:   # an archive goes with all that is in it
        boxes = [p.partition("!/")[0] for p in paths]
        return {*called(pattern, paths, root), *(called(pattern, boxes, root) if boxes != paths else ())}
    for p in answers.excluded:
        for i in fits(p, [e["path"] for e in b["files"]]):
            rep.was_out.setdefault(i, p)
    if any(x.answer in ("not mine", "not sure") for x in answers.kept):   # these can cover one that moved
        old = {sha: p.partition("!/")[2] or p if rep.root else p for _, files in reversed(_listings())
               for p, sha in files}
        there = {(e["sha256"], e["path"]) for e in rep.files}
        rep.was_mine = {i: old[sha] for i, e in enumerate(rep.files) if (sha := e["sha256"]) in old
                        and (sha, old[sha]) not in there and rep.asks(i)}   # it moved, and is no copy
    typed = [x for p in args.exclude or () for x in _in_project((p,), root) if x in opts.used]
    answers.excluded = list(dict.fromkeys([*answers.excluded, *typed]))
    for x in answers.kept if typed else ():   # an answer from before does not count for what is left out once more
        paths = list(x.files)
        for p in {paths[k] for pattern in typed for k in fits(pattern, paths)}:
            sha, words = x.files[p]
            x.files[p] = sha, frozenset(w for w in words if not w.startswith("excluded: "))
    return rep


def _listings() -> list[tuple[str, list[tuple[str, str]]]]:
    """The files of this owner's earlier stamps, as they are kept here: each stamp's id, and each file's path and hash.
    The newest first (letgo.kept_lists)."""
    from .letgo import kept_lists

    return [(sid, list(files.values())) for sid, files in kept_lists().items()]


def _load_answers(args, c=None, *, ask: bool, needed: bool):
    """The owner's answers from before. They count for the owner who gave them: a copy of a project can hold another's.
    Then a person is asked, when ``ask`` says so. Where nobody can be, the command stops when they are ``needed``."""
    from . import hints as hints_mod
    from .crypto import public_jwk, thumbprint
    from .report import ANSWERS_SUFFIX, Answers, answers_places

    path, belongs, others = (Path(os.path.expanduser(args.answers)), None, []) if args.answers else \
        answers_places(_project(args))
    if not path.parent.is_dir():
        sys.exit(f"there is no folder {path.parent} for the answers")
    answers = Answers.load(path)
    to = sys.stderr if getattr(args, "json", False) else sys.stdout
    if belongs is not None:
        print(f"note: your answers are read from {path}, where they were kept before. "
              + (f"To keep them with the source, move that file to {belongs}" if belongs.name == ANSWERS_SUFFIX else
                 f"You can move that file to {belongs}, where a new one would be"), file=to)
    for p in others:
        print(f"note: there are answers in {p} too, and they are not read, as those in {path} count. Keep one file for "
              "a project, or name the right one with --answers", file=to)
    key = c.key if c is not None else load_key("owner", required=False)
    kid = thumbprint(public_jwk(key)) if key is not None else ""
    if answers.text and kid and answers.key != kid:   # whoever answered, it may not have been this owner
        said = f"The answers in {path} were given " + (
            f"with another owner's key ({hints_mod.tidy(answers.key[:12])}...)." if answers.key else "without a key.")
        if ask:
            yes = _yes_or_no(said + " Did you give them? [y/n] ")
            if yes is None:
                sys.exit("\nStopped. Nothing was registered.")
            if not yes:
                old = _free_name(path.with_name("other" + ANSWERS_SUFFIX))
                path.rename(old)
                print(f"They do not count here, and are kept as {old}.")
                answers = Answers(path=path)
        elif needed:
            print(f"NOT REGISTERED: {said} They do not count here. Give your own at a terminal, or name your own file "
                  "with --answers. Nothing about the project was sent.")
            sys.exit(EXIT_ASK)
        else:
            print(said + " They do not count here.\n", file=to)
            answers = Answers()   # not written over
    answers.key = kid or answers.key
    if ask:
        answers.ready()
    return answers


def _free_name(path: Path) -> Path:
    """This path, or one like it with a number, where there is no file yet."""
    n = 1
    while (path if n == 1 else path.with_name(f"{n}-{path.name}")).exists():
        n += 1
    return path if n == 1 else path.with_name(f"{n}-{path.name}")


def _person(args) -> bool:
    """Whether a person is there to be asked, and nothing that they typed says to ask nothing."""
    return _terminal() and not any(getattr(args, k, False) for k in ("dry_run", "batch", "leave_out_open"))


def _typed(question: str) -> str | None:
    """What a person types at the terminal, or None when the input has ended or cannot be read."""
    try:
        return input(question)
    except (EOFError, OSError, ValueError, RuntimeError):
        return None


def _yes_or_no(question: str) -> bool | None:
    """An answer that has to be given, y or n. None when the input ends."""
    from .settle import Stopped, yes_or_no

    try:
        return yes_or_no(question, _typed)
    except Stopped:
        return None


NAMES_FIRST = ("The files name these people and companies. Which of them are {who}, or people that {who} act{s} for, "
               "such as a team? That settles the files that name no other copyright holder.")
OPEN_NAMES = """1. Answer about the names first, in {path}
   Under "names", put "mine" beside each name that is the owner or somebody they act for, and "not mine" beside the
   others. Then run the same command again. That settles the files that name nobody else but the owner.
2. Then answer the questions that are left, in the same file: "mine", "not mine" or "not sure", or "open" to get one
   in smaller pieces at the next run. And run the command again.
"""
OPEN_LINES = """They are questions for the owner: is this theirs, or someone else's?
The answers go in {path}
For each question: "mine", "not mine" or "not sure", or "open" to get it in smaller pieces at the next run. Then run
the same command again.
"""
OPEN_REST = """They would be registered as the owner's. Is all of that theirs?
The answer goes in {path}
There, "mine" at that question registers them, and "open" gives them in smaller pieces at the next run. What is someone
else's can be left out there, or with --exclude. Then run the same command again.
"""
OPEN_REST_ONE = """It would be registered as the owner's. Is it theirs?
The answer goes in {path}
There, "mine" at that question registers it, and "not mine" leaves it out. Then run the same command again.
"""
OPEN_ANYWAY = """At a terminal, the command asks the questions itself.
An AI agent has to put them to its user, and not answer them alone."""
LEAVE_OUT = """
To leave out the files of every question without an answer, add --leave-out-open."""
NO_LOOK = """
It is asked once, and again for new folders. To register without it, add --yes."""


def _settled(args, b: dict[str, Any], opts, answers, proven: set[str] | None, *, ask: bool):
    """The report with the owner's answers: asked at a terminal when ``ask`` says so, or else those from the answers
    file. The well-known parts come first, since one that the owner made is read as any other file."""
    from . import settle as settle_mod
    from .fingerprint import Options
    from .fingerprint.bundle import entry_from_file, whose

    ask = ask and _person(args)
    root = _project(args)

    def read(path: str) -> dict[str, Any]:
        e = entry_from_file(root / path, path, Options(layers=frozenset(), hints=True, archives=False))[0]
        by = e.get("signed_by") or {}
        return {"names": (e.get("local") or {}).get("names") or [n for n in (by.get("publisher"),) if n],
                "sha256": e["sha256"]}
    rep = _was_out(args, _report_of(b, opts, answers, proven), b, opts, answers)
    says = settle_mod.part_names(rep, answers, read)
    try:
        if ask:
            try:
                settle_mod.ask_parts(rep, answers, says, print, _typed)
            except settle_mod.Stopped:
                answers.save()
                raise
        back = [p for p in rep.parts if answers.is_part(p)]
        for p in back:
            opts.known_paths.remove(p)
            b["files"].extend(entry_from_file(root / p, p, opts))
            b["stats"]["excluded"] -= 1
        if back:
            b["files"].sort(key=lambda e: e["path"])
            whose(b["files"], opts.notes)
            read_parts = rep.part_files, rep.part_says
            rep = _was_out(args, _report_of(b, opts, answers, proven), b, opts, answers)
            rep.part_files, rep.part_says = read_parts   # with those taken back, so that a next version is noticed
        answers.apply(rep, unsure=not ask)
        if ask:
            return settle_mod.settle(rep, answers, print, _typed)
    except settle_mod.Stopped:
        followed = settle_mod.followed(rep, answers)
        sys.exit("\nStopped. Nothing was registered." + (f" Left out: {followed}." if followed else "")
                 + f" The answers so far are in {answers.path}. {TO_CHANGE} Then run the same command again, and it "
                   "asks what is left")
    while more := answers.more(rep):
        rep.lines = [*more, *rep.lines]
    return rep


def _ask_in_file(args, rep, answers, registers: bool = True) -> None:
    """Where nobody can be asked: write the open questions down, and stop before anything is sent. With
    --leave-out-open, leave their files out and go on. When nothing is open, ask whether anybody has looked through the
    rest, as the last question at a terminal does. ``registers``: not so for `grantstamp report --settle`."""
    from . import settle as settle_mod
    from .report import REST
    from .util import AnswersError

    dry, leaves = getattr(args, "dry_run", False), getattr(args, "leave_out_open", False)
    # then --leave-out-open would leave out nearly all, or sign for what nobody has seen
    first, again = not answers.looked_through, settle_mod.parts_again(rep, answers)
    if not getattr(args, "yes", False) and not (dry and _terminal()):   # there, a registration asks it at its end
        new = answers.unseen(rep) if leaves or not (rep.open or again) else []
        leaves = leaves and not (new and first)
        if leaves or not (rep.open or again):
            rep.lines = [*new, *rep.lines]
    still = rep.open
    if not dry:   # which keeps nothing
        for n in answers.new_names(rep):
            answers.names.setdefault(n, "")
        for p in rep.parts:
            answers.parts.setdefault(p, "")
        answers.keep(rep)
        try:
            if answers.holds_anything:
                answers.save()
        except AnswersError as exc:   # as on a build machine that keeps nothing: only needed for new answers
            if (still or again) and not leaves:
                raise
            print(f"note: {exc}\n")
    if not still and not again:
        return
    n = len(still) + len(again)

    def show() -> None:
        settle_mod.in_words(rep, answers, print, still)
        if still and again:
            print()
        settle_mod.parts_in_words(rep, again, print)
    if leaves:
        some = sum(len(line.at) for line in still) + len(again)
        print(f"left out, since nobody has answered for {'it' if some == 1 else 'them'} yet: "
              f"{settle_mod.count(some)}\n")
        show()
        print()
        settle_mod.leave_out(still)
        return
    never = "NOT REGISTERED: " if registers else ""
    followed = settle_mod.followed(rep, answers)   # until a release is signed
    alone = "\n--leave-out-open counts once somebody has looked through what is registered." \
        if getattr(args, "leave_out_open", False) else ""
    if any(line.kind == REST for line in still):
        shown = {rep.files[i]["path"] for line in still for i in line.at} <= answers.waits.keys()
        what = "looked through these files" if first else "said yes to these files" if shown else \
            "looked through what is new"
        print(f"{never}nobody has {what} yet. Nothing about the project was sent.\n")
        settle_mod.in_words(rep, answers, print, still)
        if came := settle_mod.from_elsewhere(rep, [i for line in still for i in line.at]):
            print("\n".join(["", *came]))
        if followed:
            print(f"\nleft out without asking: {followed}.")
        print("\n" + (f"A dry run asks nothing. To look through them now: {_to_settle(args)}" if dry else
                      (OPEN_REST_ONE if sum(len(line.at) for line in still) == 1 else OPEN_REST).format(
                          path=answers.path) + OPEN_ANYWAY + (NO_LOOK if registers else "")) + alone)
        sys.exit(EXIT_ASK)
    print(f"{never}{settle_mod.count(n, 'question')} about files that may not be the owner's "
          f"{'needs' if n == 1 else 'need'} an answer first. Nothing about the project was sent.\n")
    names = settle_mod.names_left(rep, answers)
    if names:
        print(f"{NAMES_FIRST.format(who='the owner', s='s')}\n    {names}\n")
    show()
    if followed:
        print(f"\nleft out without asking: {followed}.")
    print("\n" + (f"A dry run asks nothing. To answer now: {_to_settle(args)}" if dry else
                  (OPEN_NAMES if names else OPEN_LINES).format(path=answers.path) + OPEN_ANYWAY
                  + (LEAVE_OUT if registers and not alone else "")) + alone)
    sys.exit(EXIT_ASK)


def _to_settle(args) -> str:
    """The command that asks the questions of this project."""
    return f"grantstamp report {json.dumps(str(args.path))} --settle" + (
        f" --answers {json.dumps(str(args.answers))}" if args.answers else "")


def _print_unasked(rep, answers, shown: bool = False) -> None:
    """What carries no claim though nobody was asked about it. ``shown``: the new files among them were shown before."""
    from . import settle as settle_mod

    left = settle_mod.left_out(rep, answers)[1 if shown and settle_mod.followed(rep, answers) else 0:]
    if left:
        print("\nleft out without asking:")
        for text in left:
            print("  " + text)
        if rep.signed:
            print("  If a key is yours, prove it first with `grantstamp owner publisher`.")


def cmd_report(args):
    try:
        _report(args)
    except KeyboardInterrupt:
        sys.exit("\nStopped. Nothing was sent." + " Your answers so far are kept." * bool(args.settle))


def _report(args) -> None:
    """What of a project may not be its owner's. It reads the project and an answers file, and sends nothing."""
    from . import settle as settle_mod
    from .fingerprint import fingerprint
    from .report import as_kept, document, settled

    asks = args.settle and _person(args)
    answers = _load_answers(args, ask=asks, needed=False)
    cfg = load_config()   # the account's names and keys, as the registry last said
    answers.known = [str(n) for n in cfg.get("names") or []]
    opts = _report_options(args, answers, layers=frozenset())
    b = fingerprint(args.path, opts)
    rep = _settled(args, b, opts, answers, set(cfg.get("codesign_keys") or []), ask=asks)
    if args.settle and not asks and not args.json and answers.path is not None:
        # nobody can be asked here, so the questions go into the file
        _ask_in_file(args, rep, answers, registers=False)
    stand = settled(rep)
    yes = False
    if asks and stand.ours:   # and then a registration in a build job asks nothing
        print()
        yes = _last_question(args, None, rep, answers, b["files"], {**b, "files": [
            b["files"][i] for i in stand.ours]}, [b["files"][i] for i in stand.theirs], set(stand.ours), [],
            "Is all of that yours?", set(stand.ours)) is not None
        if not yes:
            print("You did not say that these are yours, so a registration asks about " + (
                "them." if not answers.looked_through else "what is new." if answers.waits else
                "them at a terminal. A build job goes on, as all of them were there when you last looked."))
        print()
        stand = settled(rep)
    if args.json:
        yours = [[rep.files[i]["path"], rep.files[i]["sha256"]] for i in stand.ours]
        sys.stdout.write(as_kept({**document(rep, answers, ""), "yours": yours, "elsewhere": settle_mod.elsewhere(
            rep, stand.ours)}).decode("utf-8"))
        return
    n, names, new = len(rep.open), "", []
    print(f"read {settle_mod.count(len(b['files']))}. " + "".join(
        f"{x[:1].upper()}{x[1:]}. " for x in _by_name(b["stats"])) + "Nothing was sent.")
    _print_not_read(args, b, opts)
    said = settle_mod.outcome(rep, answers)
    if not asks:   # else the owner has just seen it all
        if kept := settle_mod.names_kept(rep, answers):
            print("\n" + kept)
        if names := settle_mod.names_left(rep, answers):
            print(f"\n{NAMES_FIRST.format(who='you', s='')}\n    {names}\n")
        print((f"{settle_mod.count(n, 'question')} {'needs' if n == 1 else 'need'} an answer before a registration"
               + (", or fewer once you have said which names are yours." if names else "."))
              if n else "Nothing needs an answer.")
        if rep.lines:
            print()
            settle_mod.in_words(rep, answers, print, rest="which --json shows as well")
        if not n:
            said += settle_mod.about_to_claim(rep, set(stand.ours), signs=False)
            new = answers.unseen(rep)
    if said:
        print("\n" + "\n".join(said))
    if new:
        print("\nNobody has looked through these yet:\n")
        settle_mod.in_words(rep, answers, print, new)
    _print_unasked(rep, answers)
    if n or new:
        print("\nTo answer now: " + _to_settle(args))
    if answers.path is not None and answers.path.exists():
        print(f"\nThe answers are in {answers.path}. {TO_CHANGE}")
        _print_passed_over(answers.path)
        if asks and yes:
            answers.told(rep)   # of the files above that are left out without asking


def _own_account(c) -> tuple[set[str] | None, list[str]]:
    """The code-signing keys that this owner proved, and the names of its account. None for the keys where the registry
    does not say. Nothing of the project is sent."""
    from .client import RegistryError

    try:
        who = c.whoami()
        o = c.owner(who["id"]) if who.get("kind") == "owner" else {}
    except RegistryError as exc:
        if exc.status != 401:   # one that rests, is busy or failed, or a gateway before it, says nothing of the owner
            raise
        o = {}
    if not o:
        return None, []
    keys = [k for k in o.get("codesign_keys") or [] if isinstance(k, dict) and k.get("key")]
    said = (o.get("name"), (o.get("identity") or {}).get("name"), *(k.get("publisher") for k in keys))
    kept = {"names": [str(n) for n in said if n], "codesign_keys": sorted(str(k["key"]) for k in keys)}
    cfg = load_config()
    if any(cfg.get(k) != v for k, v in kept.items()):   # for `grantstamp report`, which asks no registry
        save_config({**cfg, **kept})
    return set(kept["codesign_keys"]), kept["names"]


MOST_LISTED = 2000   # files that a stamp lists as shipped and not claimed, as many as a registry takes


def _registered_before(args, c, b: dict[str, Any], theirs: list[dict[str, Any]], rep, answers, kw: dict[str, Any],
                       refused=None):
    """Files that another owner registered first. The earlier stamp stands, so they are left out. Where nobody can be
    asked, nothing is: the registry refuses the whole then, and says why. ``refused``: that refusal of a dry run, which
    finds changed copies that carry an earlier stamp's marker too. Returns the files that are left, those that are
    someone else's, what the owner said, and what the registry says of the files that are left, where it did."""
    from . import settle as settle_mod
    from .report import MINE, NOT_MINE, answered

    ask = _person(args)
    found, pre, _listed = c.registered_before(b, title=kw["title"], policy=kw["policy"], exclusive=kw["exclusive"],
                                              whole=refused is not None, refused=refused) \
        if ask or args.leave_out_open else ([], None, {})
    if not found:
        return b, theirs, [], None
    files, out, said, proofs = b["files"], set(), [], set()
    paths = [rep.path_of(e["path"]) for e in files]
    one = len({i for x in found for i in x["places"]}) == 1
    print(("\n" if ask else "") + f"Someone registered {'this file' if one else 'these files'} before you. An earlier "
          f"stamp stands, so {'it is' if one else 'they are'} left out:\n")
    for x in found:
        at = [i for i in x["places"] if i not in out]
        if not at:
            continue
        _print_owners([{**x, "matched_files": None, "copy_files": [f"#{i}" for i in at],
                        "marker_files": [f"#{i}" for i in at if i in x["marked"]]}], paths)
        out.update(at)
        mine: dict[int, bool] = {}
        if ask:
            try:
                mine = settle_mod.ask_yours([paths[i] for i in at], print, _typed)
            except settle_mod.Stopped:
                sys.exit("\nStopped. Nothing was registered.")
        for answer, some in ((MINE, [i for k, i in enumerate(at) if mine.get(k)]),
                             (NOT_MINE, [i for k, i in enumerate(at) if mine.get(k) is False]),
                             ("", [i for k, i in enumerate(at) if k not in mine])):
            if some:
                said.append({"stamp": x["stamp"], "answer": answer,
                             "files": [[paths[i], files[i]["sha256"]] for i in some]})
            token = x.get("refusal")
            if some and answer == MINE and isinstance(token, str) and token not in proofs:   # one names several stamps
                proofs.add(token)
                print(f"signed refusal saved to {_keep_refusal(token)}")
            if some and answer == NOT_MINE:   # kept, so that the next release leaves them out without asking
                theirs = theirs + [files[i] for i in some]
                answered(rep, {paths[i] for i in some}, f"registered before as {x['stamp']}")
                _keep(rep, answers, through=False)
        print()
    return {**b, "files": [e for i, e in enumerate(files) if i not in out]}, theirs, said, pre


def _who_was_first(args, c, b: dict[str, Any], theirs: list[dict[str, Any]], rep, answers, kw: dict[str, Any]):
    """Ask the registry who else has stamped these files. It stores nothing. First with each file's digest, size and
    type, then with all that a registration sends. Returns the files to register, those that are someone else's, what
    the owner said of the earlier stamps, and what the registry says of the files that are left."""
    from .client import RegistryError

    before: list[dict[str, Any]] = []
    try:
        b, theirs, before, _ = _registered_before(args, c, b, theirs, rep, answers, kw)
        if not b["files"]:
            return b, theirs, before, {}
        try:
            return b, theirs, before, c.register(b, dry_run=True, **kw)
        except RegistryError as exc:
            if exc.status != 409 or not isinstance(exc.detail, dict):
                raise
            refused = exc
        b, theirs, more, pre = _registered_before(args, c, b, theirs, rep, answers, kw, refused=refused)
        if not more:
            raise refused
        if pre is None:
            pre = c.register(b, dry_run=True, **kw) if b["files"] else {}
        return b, theirs, [*before, *more], pre
    except RegistryError as exc:
        _explained(exc, b["files"])
        raise


def _room(c) -> dict[str, Any] | None:
    """How much more this owner can register, where the registry says it (0.7.9)."""
    from .client import ROOM, RegistryError

    try:
        return c.room() if c.supports(ROOM) else None
    except RegistryError:   # the registration will say it, then
        return None


def _more_room(room: dict[str, Any]) -> str:
    """How an owner gets more room. The registry counts no withdrawn stamp."""
    return ("The registry's operator can raise the limit." if room.get("verified_domain") else
            "An account with a verified domain has more room: `grantstamp owner domain example.com` begins that.") + (
        " A stamp that you withdraw gives its room back, and claims its files no longer: `grantstamp withdraw <stamp>`."
        if room["stamps"]["used"] else "")


def _does_not_fit(room: dict[str, Any] | None, files: list[dict[str, Any]], shipped: int = 0) -> str:
    """How much too large these files are for what the owner's account has left, in words, or ""."""
    from .client import room_for

    if room is None:
        return ""
    if room["stamps"]["left"] == 0:
        return f"this account holds {room['stamps']['used']:,} stamps, as many as it can. {_more_room(room)}"
    left = room["features"]["left"]
    need = room_for(files, room["counted"], shipped)
    if left is None or need <= left:
        return ""
    much = "do not fit, as this account has no room left" if left * 100 <= need else \
        "take a little more room than this account has left" if need < 1.05 * left else \
        f"take {need / left:,.1f} times the room that this account has left"
    return f"these files {much}. {_more_room(room)}"


LAST_KEYS = """
{yes}Enter  no, and {no}
  s  show the files. "s art" shows those in the folder art, and "s *.png" those that are called so
  b  take back the last thing that you left out here
  Or type what is not yours: a file, a folder, a pattern such as *.png, or the name of an author. Put commas between
  several."""


def _last_question(args, c, rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
                   claimed: set[int], before: list[dict[str, Any]], question: str, checked: set[int],
                   room: dict[str, Any] | None = None):
    """Say what is about to be signed, and ask once more. The owner can look through the files, take out what is not
    theirs after all, and take that back. It is kept as an answer, so that the next release leaves it out too. Returns
    the files that are left, those that are someone else's, and what the stamp lists of them. ``c``: None for a report,
    which registers nothing, and then None when the answer is no. ``checked``: what the registry was asked about."""
    from copy import deepcopy

    from . import settle as settle_mod
    from .client import SHIPPED, room_for
    from .fingerprint.bundle import called
    from .report import said_not_mine, settled, shipped

    asks = _person(args) and not getattr(args, "yes", False)
    root = _project(args)
    undo: list[Any] = []   # what there was before each thing that was left out here
    told = False           # of the keys

    def back() -> None:
        nonlocal b, theirs, claimed
        state, b, theirs, claimed = undo.pop()
        (rep.lines, answers.kept, rep.late, rep.follow, rep.told, rep.since, rep.made, rep.never, rep.older, rep.sure,
         answers.parts, answers.own_parts, answers.asked_parts) = state
        answers.save()
        print("    Taken back.\n")
    while True:
        if not claimed and (_typed("\nNothing is left. [b to take the last one back, Enter to stop] ") or "").strip(
                ).lower() != "b":
            sys.exit("nothing was registered: no file is left to register")
        if not claimed:
            back()
            continue
        late = set(settled(rep).ours) - checked
        if c is None and late:
            claimed |= late
            b = {**b, "files": [read[i] for i in sorted(claimed)]}
        for text in settle_mod.about_to_claim(rep, claimed, signs=c is not None, asks=asks):
            print(text)
        if c is not None and late:
            print(settle_mod.not_yet(rep, late, asks))
        if new := settle_mod.new_files(rep, answers, claimed):
            print("\n".join(["", *new]))
        listed = shipped(b["files"], [read[i] for i in sorted(said_not_mine(rep))]) \
            if c is not None and not args.no_shipped_list and c.supports(SHIPPED) else []
        if len(listed) > MOST_LISTED:
            print(f"The stamp will not list the {len(listed):,} files that you ship and said are not yours, since it "
                  f"can list {MOST_LISTED:,} at most.")
            listed = []
        if listed:
            print(f"The SHA-256 of {settle_mod.count(len(listed))} that you ship and said "
                  f"{'is' if len(listed) == 1 else 'are'} not yours goes with them. To leave that out, add "
                  "--no-shipped-list.")
        full = _does_not_fit(room, b["files"], len(listed))
        if not full and room and room["features"]["left"] is not None and 2 * room_for(
                b["files"], room["counted"], len(listed)) > room["features"]["left"]:
            print("After this, the account has no room left for another release of this size. " + _more_room(room))
        if not asks:
            return b, theirs, listed
        if full:
            print(f"\nThey cannot be registered as they are: {full}\n{_what_takes_room(room, b['files'])} To leave out "
                  "files of your own for now, stop here and run this again with --exclude, as --exclude tests. You are "
                  "asked about them later then. What you type here is kept as not yours.")
        answers.ask_later(rep, claimed)   # until there is a yes, as the terminal can close at any time
        _keep(rep, answers)
        if not told:
            print(LAST_KEYS.format(no="a registration asks again" if c is None else "nothing is registered",
                                   yes="  " if full else f"  {'y  yes':34}"))
            told = True
        some = {i: rep.files[i]["path"].replace("!/", "/").removesuffix("!") for i in sorted(claimed)}
        paths, page = list(some.values()), iter(())   # what is left of a list that was begun

        def which(what: str) -> list[int]:   # the files or the folder called so, or else those of somebody called so
            return called(what.replace("!/", "/"), paths, root) or settle_mod.of_name(rep, list(some), what)
        while True:
            more = "b, " * bool(undo)
            word = _typed(f"\nLeave something out? [Enter to stop, s, {more}or its name] " if full else
                          f"\n{question} [y/N, s, {more}or what is not yours] ")
            word = (word or "").strip()
            low = word.lower()
            if low in ("y", "yes") and not full:
                answers.look(rep, claimed)
                answers.save()
                return b, theirs, listed
            if low in ("", "n", "no", "q", "quit"):
                if c is None:
                    return None
                _print_cases(before)
                sys.exit("nothing was registered" + (
                    f": {full}\nYour answers are kept in {answers.path}, so nothing is asked twice." if full else ""))
            if low == "s" or low[:2] == "s ":
                what = word[1:].strip().strip("/")
                if what:   # a folder, or files that are called so
                    lines = settle_mod.files_to_show(rep, claimed, what)
                    if not lines:
                        places = list(some)
                        lines = settle_mod.files_to_show(rep, claimed, among={places[k] for k in which(what)})
                    page = iter(lines or ["Nothing here is called that."])
                elif (first := next(page, None)) is None:
                    page = iter(settle_mod.files_to_show(rep, claimed))
                else:
                    page = iter([first, *page])
                page = _print_page(list(page))
                continue
            if low in ("y", "yes"):
                print("That does not fit, so it cannot be registered. Leave something out, or press Enter to stop.")
                continue
            if low == "b" and undo:
                break
            # an archive is typed by its name, and so is a folder in it
            words = [word] if which(word) else [w for w in re.split(r"\s*,\s*", word) if w]
            hits = {w: which(w) for w in words}
            if words and all(hits.values()):
                break
            odd = [json.dumps(w, ensure_ascii=False) for w in words if not hits[w]] if len(words) > 1 else []
            print((f"Nothing here is called {' or '.join(odd)}, so nothing was left out." if odd else
                   "Nothing here is called that.") + " Type the name of a file or a folder as the list shows it, or "
                  + ("press Enter to stop." if full else "y or n."))
        if low == "b" and undo:
            back()
            continue
        places, folders = list(some), [d for d in rep.held if d]
        bound = settle_mod.stay(rep, {places[k] for w in words for k in hits[w]})
        for i, main in list(bound.items())[:settle_mod.LISTED]:
            print(f"    {settle_mod.hints.short(rep.files[i]['path'], 100)} stays, as a tool made it from "
                  f"{settle_mod.hints.short(main, 100)} and it goes with that. --exclude leaves it out by itself.")
        words = [w for w in words if any(places[k] not in bound for k in hits[w])]
        if not words:
            print()
            continue
        undo.append((deepcopy((rep.lines, answers.kept, rep.late, rep.follow, rep.told, rep.since, rep.made, rep.never,
                               rep.older, rep.sure, answers.parts, answers.own_parts, answers.asked_parts)), b, theirs,
                     set(claimed)))
        names = [d.replace("!/", "/").removesuffix("!") for d in folders]
        for w in words:
            gone = settle_mod.take_out(rep, answers, [places[k] for k in hits[w] if places[k] not in bound], w,
                                       {folders[k] for k in called(w, names, root)})
            print(f"    Left out as not yours: {gone}.")
        b, theirs, gone = _less(rep, answers, read, b, theirs, claimed)
        if c is not None:   # before anything is signed, as it was only at the next run once
            _print_claimed_before(args, c, rep, answers, gone, {e["sha256"] for e in b["files"]})
        print()


def _less(rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
          claimed: set[int]):
    """What is left to register once the owner left out files at a late question, and answered what follows from that.
    Returns the files that are left, those that are someone else's, and the places of the ones that were added to
    those. ``claimed`` loses what is left out."""
    from . import settle as settle_mod

    _keep(rep, answers, through=False)   # as the terminal can close at the question that follows
    try:
        settle_mod.ask_more(rep, answers, print, _typed, lambda: _keep(rep, answers, through=False), told=True)
    except settle_mod.Stopped:
        _keep(rep, answers, through=False)
        sys.exit(f"\nStopped. Nothing was registered. The answers so far are in {answers.path}")
    _keep(rep, answers)
    return _what_is_left(rep, read, b, theirs, claimed)


def _what_is_left(rep, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]], claimed: set[int]):
    """As _less(), by the answers as they are."""
    from .report import settled

    stand = settled(rep)
    lost = claimed - set(stand.ours)
    claimed -= lost
    gone = sorted(lost.intersection(stand.theirs))
    return {**b, "files": [read[i] for i in sorted(claimed)]}, theirs + [read[i] for i in gone], gone


def _listed_already(rep, read: list[dict[str, Any]], b: dict[str, Any], pre: dict[str, Any]) -> tuple[
        dict[int, int], dict[int, int], dict[int, int], dict[int, int]]:
    """The files to register that other owners ship too and say are not theirs, as the registry's dry run says, by their
    places in what was read, each with how many owners. And those that another stamp of this owner says so of. And those
    that the owner took out of a stamp while a case held it, which are in neither. Then those of the second kind that no
    question is about by themselves: what a tool made from a file, which goes with that, and an archive, which is what
    is in it. Each of the last three with the log's entry of the statement by which the owner let go of it, or 0.

    Not one of which the owner said "mine" when told so before. That others ship a file which names the owner says
    nothing, nor that they ship what a tool made, or an archive. A list from before is no more than an answer from
    before, so a "mine" in the answers file counts over it. But what the owner signed, to let go of a file, counts over
    a "mine" from before that, and only one that was said when told of that statement counts over it (0.7.10)."""
    from .client import by_places, said_before
    from .letgo import said_mine
    from .report import MINE, heard, only_yours

    at, files = {id(e): i for i, e in enumerate(read)}, b["files"]

    def places(key: str) -> set[int]:
        return {at[id(files[k])] for k in said_before(pre, key) if k < len(files)}
    others, signed = ({at[id(files[k])]: n for k, n in by_places(pre, key).items() if k < len(files)}
                      for key in ("listed_by_others", "let_go_before"))
    held, by_name = places("held_by_case"), signed.keys()
    aside, mine = held | rep.tied.keys() | rep.wraps.keys(), said_mine() if others else set()
    told = aside | heard(rep, "others") if others else aside
    before, kept = by_name | places("listed_before"), set(rep.places(MINE))
    main = {e["path"]: i for i, e in enumerate(rep.files)} if rep.tied else {}
    whole = {i for i in before - held if i in rep.tied or i in rep.wraps or rep.files[i]["path"] in rep.packages}
    whole -= {i for i in whole - by_name if i in kept or main.get(rep.tied.get(i, "")) in kept
              or not kept.isdisjoint(_in_it(rep, i))}
    disowned = (by_name - heard(rep, "disowned", signed) | (before - by_name - rep.made - kept)) - aside - whole
    return ({i: n for i, n in others.items() if i not in told and read[i]["sha256"] not in mine
             and not only_yours(rep, i)}, *({i: signed.get(i, 0) for i in some} for some in (disowned, held, whole)))


def _in_it(rep, i: int) -> set[int]:
    """The places of all that is in an archive, or of nothing for another file."""
    box = rep.files[i]["path"]
    everything = bool(rep.root) and box == rep.root + "!"
    return {k for k, e in enumerate(rep.files) if k != i and (everything or e["path"].startswith(box + "!/"))}


def _leave_out_whole(rep, read: list[dict[str, Any]], b: dict[str, Any], claimed: set[int], gone: dict[int, int],
                     others: tuple[dict[int, Any], ...], ask: bool) -> dict[str, Any]:
    """Files of which the owner said in another stamp that they are not theirs, and that no question is about by
    themselves: what a tool made from a file, and archives. They stay out, each archive with all that is in it, as
    those are the bytes that the owner spoke of. Nothing keeps that here, and the registry says it again at the next
    release. ``ask``: a person can say that they are theirs after all. Returns what is left to register. ``claimed``
    loses the others, and so do the lists of ``others`` by their places (0.7.10)."""
    from . import letgo
    from . import settle as settle_mod

    def named(rep, i: int) -> str:
        n = len(_in_it(rep, i))
        return rep.path_of(rep.files[i]["path"]) + f" (with the {settle_mod.count(n)} in it)" * (n > 0)
    for signed, says in ((True, "let go of"), (False, "lists as not yours")):
        if not (some := sorted(i for i, entry in gone.items() if bool(entry) is signed)):
            continue
        it, are = ("it", "it is") if len(some) == 1 else ("them", "they are")
        if not ask:
            print(f"\nleft out without asking: {settle_mod.count(len(some))} that another stamp of yours {says}. If "
                  f"{are} yours after all, register once at a terminal, where you are asked.\n")
            _print_files(rep, some, named)
            continue
        n = settle_mod.count(len(some))
        print("\nAnother stamp of yours " + (f"let go of {n} of these" if signed else f"lists {n} of these as not "
                                             "yours") + ". What you do not call yours now is left out:\n")
        _print_files(rep, some, named)
        try:
            said = settle_mod.ask_yours([named(rep, i) for i in some], print, _typed, all_the_same=False,
                                        keep=lambda k, yes, some=some: letgo.say_mine(read[i]["sha256"]
                                                                                       for i in some[k:k + yes]))
        except settle_mod.Stopped:
            sys.exit("\nStopped. Nothing was registered.")
        mine = {i for k, i in enumerate(some) if said.get(k)}
        letgo.say_mine(read[i]["sha256"] for i in mine)
        for known in (gone, *others):   # that others say so too is no second question
            for i in mine & known.keys():
                del known[i]
    out = set(gone).union(*(_in_it(rep, i) for i in gone))
    claimed -= out
    for known in others:
        for i in out & known.keys():
            del known[i]
    return {**b, "files": [read[i] for i in sorted(claimed)]}


def _print_files(rep, some: Iterable[int], name: Any = None) -> None:
    """The names of some files, by their places in what was read."""
    from .hints import short
    from .letgo import SHOWN

    names = sorted(name(rep, i) if name else rep.path_of(rep.files[i]["path"]) for i in some)
    for p in names[:SHOWN]:
        print("    " + short(p, 160))
    print(f"    and {len(names) - SHOWN:,} more\n" if len(names) > SHOWN else "")


def _leave_out_held(rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
                    claimed: set[int], held: dict[int, int], keep: bool):
    """Files that this owner took out of a stamp while a case held it. The registry takes none of them back while the
    case holds, so there is nothing to ask, and the rest is registered without them. Those that the owner let go of by
    name are not theirs, as they signed. Of the others, which went with a whole stamp, the owner said nothing: they are
    neither claimed nor listed (0.7.10). ``keep``: whether the answers file learns of it. Returns the files that are
    left, and those that are someone else's."""
    from . import settle as settle_mod

    one = len(held) == 1
    it = "it" if one else "them"
    print(f"left out, as a case holds {it}: {settle_mod.count(len(held))} that you took out of a stamp of yours while "
          f"a case about it was open, or after one that went against you. {'It' if one else 'They'} cannot be "
          "registered again while that stands. The registry's operator can say more, and end it.\n")
    _print_files(rep, held)
    if said := {i: entry for i, entry in held.items() if entry}:
        b, theirs = _not_mine(rep, answers, read, b, theirs, claimed, said, keep)
    claimed -= held.keys()
    return {**b, "files": [read[i] for i in sorted(claimed)]}, theirs


def _not_mine(rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
              claimed: set[int], disowned: dict[int, int], keep: bool):
    """Take what the owner said in another stamp as their answer here. What follows from it is asked at the next
    release. What only stands in such a stamp's list is none of their words: up to 0.7.9, it held files that they were
    never asked about. So the answers file does not keep it, and the registry says it again at the next release. Returns
    the files that are left, and those that are someone else's."""
    from .report import NOT_MINE, listed_line
    from .util import AnswersError

    for signed in (True, False):
        for line in listed_line(rep, {}, {i: entry for i, entry in disowned.items() if bool(entry) is signed}):
            line.answer, line.elsewhere, line.passing = NOT_MINE, True, not signed
    rep.never |= {i for i, entry in disowned.items() if not entry}
    answers.keep(rep)
    try:
        if keep:
            answers.save()
    except AnswersError as exc:   # as on a build machine that keeps nothing: the registry says it again next time
        print(f"note: {exc}\n")
    b, theirs, _gone = _what_is_left(rep, read, b, theirs, claimed)
    return b, theirs


def _ask_listed(rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
                claimed: set[int], listed: dict[int, int], disowned: dict[int, int]):
    """Ask about those files as about any other. Returns the files that are left, and those that are someone else's."""
    from . import letgo
    from . import settle as settle_mod
    from .report import MINE, listed_line

    n = len(listed.keys() - disowned.keys())
    it, are = ("it", "it is") if n == 1 else ("them", "they are")
    if n:
        print(f"Other owners ship {settle_mod.count(n)} of these too, and say that {are} not theirs. If you made {it}, "
              f"keep {it}: many projects ship what one made.")
    listed_line(rep, listed, disowned)
    try:
        settle_mod.ask_lines(rep, answers, print, _typed, lambda: _keep(rep, answers, through=False))
    except settle_mod.Stopped:
        _keep(rep, answers, through=False)
        sys.exit(f"\nStopped. Nothing was registered. The answers so far are in {answers.path}")
    letgo.say_mine(read[i]["sha256"] for i in rep.places(MINE) if i in listed or i in disowned)
    b, theirs, _gone = _less(rep, answers, read, b, theirs, claimed)
    print()
    return b, theirs


def _leave_out_listed(rep, answers, read: list[dict[str, Any]], b: dict[str, Any], theirs: list[dict[str, Any]],
                      claimed: set[int], listed: dict[int, int], disowned: dict[int, int], keep: bool):
    """Where nobody is there to ask: what this owner said is not theirs, in another stamp, stays out, as with any answer
    from before. What others say stops nothing, and is told, else a stranger could stop a release (0.7.10). ``keep``:
    whether the answers file learns of it. Returns the files that are left, and those that are someone else's."""
    from . import settle as settle_mod

    for signed, says, how in ((True, "let go of", "write \"mine\" for {it} into the answers file."),
                              (False, "lists as not yours", "register once at a terminal, where you are asked.")):
        if some := [i for i, entry in disowned.items() if bool(entry) is signed]:
            it, are = ("it", "it is") if len(some) == 1 else ("them", "they are")
            print(f"\nleft out without asking: {settle_mod.count(len(some))} that another stamp of yours {says}. If "
                  f"{are} yours after all, {how.format(it=it)}\n")
            _print_files(rep, some)
    if disowned:
        b, theirs = _not_mine(rep, answers, read, b, theirs, claimed, disowned, keep)
    if left := listed.keys() - disowned.keys():
        one = len(left) == 1
        it, are = ("it", "it is") if one else ("them", "they are")
        print(f"note: other owners ship {settle_mod.count(len(left))} of these too, and say that {are} not theirs. If "
              f"you made {it}, there is nothing to do. If not, leave {it} out with --exclude, or let go of {it} later "
              "with `grantstamp disclaim`:\n")
        _print_files(rep, left)
    return b, theirs


TO_CHANGE = "To change one, change it there. Write \"open\" there to answer about its files in smaller pieces."


def _print_passed_over(path: Path) -> None:
    """Tell of an answers file in a checkout that git passes over, so that a build elsewhere would ask it all again."""
    from fnmatch import fnmatchcase

    from .fingerprint.bundle import ANSWERS_SUFFIX

    def read(name: str) -> bytes:
        try:
            return (path.parent / name).read_bytes()
        except OSError:
            return b""
    found = ""
    for rule in read(".gitignore").decode("utf-8", "replace").splitlines() if path.name == ANSWERS_SUFFIX else ():
        rule = rule.strip()
        if fnmatchcase(path.name, rule.removeprefix("!").removeprefix("/")):
            found = "" if rule.startswith("!") else rule   # the last one that fits counts
    if found and ANSWERS_SUFFIX.encode() not in read(".git/index"):   # one that was added by hand stays
        print(f"note: git passes over that file, since .gitignore has {json.dumps(found)}. To keep it with the source, "
              f"add a line there: !{ANSWERS_SUFFIX}")


PAGE = 40   # lines of a list that are shown at once


def _print_page(lines: list[str]) -> Any:
    """Show the first lines of a list, and return the others. Its headings are not counted."""
    for text in lines[:PAGE]:
        print(text)
    if more := sum(x.startswith("    ") for x in lines[PAGE:]):
        print(f"    and {more:,} more. Type s again for the next.")
    return iter(lines[PAGE:])


def _what_takes_room(room: dict[str, Any], files: list[dict[str, Any]]) -> str:
    """Which folders of a project take most of the room, in words."""
    from .client import room_for
    from .hints import short

    held: dict[str, list[dict[str, Any]]] = {}
    for e in files:
        held.setdefault("/".join(e["path"].split("/")[:-1][:2]), []).append(e)
    need = {d: room_for(some, room["counted"]) for d, some in held.items()}
    top = sorted(need.items(), key=lambda x: -x[1])[:3]
    whole = max(1, sum(need.values()))
    return "Most room is taken by " + ", ".join(
        f"{short(d, 80) + '/' if d else 'the top folder'} ({100 * n // whole}%)" for d, n in top) + "."


def _keep(rep, answers, through: bool = True) -> None:
    """Keep what the owner said. ``through``: whether all that follows from it was asked too."""
    answers.keep(rep)
    answers.save() if through else answers.save_so_far(rep)


def _claimed_before(args, c, rep, not_mine: Iterable[int], own: set[str]):
    """What the owner's earlier stamps claim of the files that are left out now as someone else's, by their places: a
    letgo.Mine, and the hashes of three kinds. Those that are the same, byte for byte, in whichever stamp. Those that
    only lay at the same path in an earlier stamp of this project, by its title: an older version, or a file of the
    owner's own that the other replaced. And of the first kind, those of which the owner was never asked, as what they
    said of others covers them: these can be their own, whatever number of releases left them out (said_not_mine). So
    they are never offered to be let go of. Nor is a file that somebody else signed, as the owner's own is once they
    gave their key up, or one that the owner said is theirs, when asked about others' lists, unless they said
    otherwise just now. None where there is none. ``own``: the hashes of what the owner claims now.

    The registry is asked, since the lists that are kept here miss what another computer registered. It hears of the
    files that are left out by their SHA-256, as the privacy notice says: of none of the small ones, and with
    --no-shipped-list only of those that it has from a stamp of this owner already (0.7.10). A registry from before
    that is asked for the owner's stamps alone, and the lists here say what they hold."""
    from . import letgo
    from .client import DISCLAIM
    from .report import COPY, NOT_MINE, said_not_mine

    some = [rep.files[i] for i in not_mine if rep.asks(i) and i not in rep.aside]
    said = {rep.files[i]["sha256"] for i in said_not_mine(rep)}
    now = {rep.files[i]["sha256"] for x in rep.lines if x.answer == NOT_MINE and not x.quiet for i in x.at}
    own = own | letgo.said_mine() - now if some else own
    theirs = {e["path"]: e["sha256"] for e in some}
    never = set(theirs.values()) - said
    lists = letgo.kept_lists() if theirs else {}
    shas = set(theirs.values()) - own
    same = {e["sha256"] for e in some if e["size"] >= COPY} - own \
        if c.supports(DISCLAIM) and not args.no_shipped_list else set()

    def path(p: str) -> str:   # in a project that is one archive, whatever that was called
        return p.partition("!/")[2] or p if rep.root else p
    if not same and not any(path(p) in theirs or h in shas for files in lists.values() for p, h in files.values()):
        return None
    titles = letgo.titles(c, owner_id(args))
    lists = {sid: files for sid, files in lists.items() if sid in titles}   # not those of another registry
    same |= {h for files in lists.values() for _p, h in files.values() if h in shas}
    before = {h for sid, files in lists.items() if letgo.same_title(titles[sid][0], args.title)
              for p, h in files.values()
              if theirs.get(path(p), "") not in {"", *never} and h not in shas and h not in own}
    if not titles or not same and not before:
        return None
    if c.supports(DISCLAIM):
        held = c.claiming(letgo.around(lists, same | before))
    else:
        held = {h: [] for h in same | before}
        for sid, files in lists.items():
            for h in {x for _p, x in files.values() if x in held}:
                held[h].append(sid)
    mine = letgo.Mine({h: some for h, some in held.items() if some}, lists, list(theirs.items()), titles)
    same, before = same & mine.held.keys(), before & mine.held.keys()
    return (mine, same - never, before, same & never) if same or before else None


def _print_claimed_before(args, c, rep, answers, not_mine: Iterable[int], own: set[str]) -> None:
    """Tell of the owner's earlier stamps that claim files which the owner now says are someone else's: another
    registration does not end them. A registry that cannot say it now holds up no release: the next one asks again."""
    import httpx

    from .client import DISCLAIM, RegistryError
    from .settle import count

    try:
        got = _claimed_before(args, c, rep, not_mine, own)
    except (RegistryError, httpx.TransportError) as exc:
        why = _in_words(exc.detail).strip().rstrip(".") if isinstance(exc, RegistryError) else \
            "it could not be reached"
        print("\nnote: the registry could not say whether earlier stamps of yours claim what is not yours now: "
              f"{why}. The next release asks it again.")
        return
    if got is None:
        return
    mine, same, before, never = got
    if never:
        names, one = sorted(mine.name(h) for h in never), len(never) == 1
        print(f"\nAn earlier stamp of yours claims {count(len(names))} that {'is' if one else 'are'} left out now, "
              "though you were not asked, as what you said of others covers "
              f"{'it' if one else 'them'}: {'; '.join(names[:3])}"
              + (f"; and {len(names) - 3:,} more" if len(names) > 3 else "") + ". To say whether "
              f"{'it is' if one else 'they are'} yours, write \"open\" at that answer in {answers.path}, and run this "
              "again.")
    asks = c.supports(DISCLAIM) and _person(args)
    how = "You are asked about them once this is registered" if asks else \
        "`grantstamp disclaim FILE` lets go of single files in all of your stamps" if c.supports(DISCLAIM) else \
        "`grantstamp withdraw <stamp>` takes a whole stamp back, with all of its files"
    away = {h for h in same if not mine.by_its_list(h)}
    for some, so in ((same - away, how), (away, how if not asks else   # as after a release from another computer
                     "This computer has no list of their files, so you are not asked about them. `grantstamp disclaim "
                     "FILE` lets go of one in all of your stamps")):
        if not some:
            continue
        print("\nEarlier stamps of yours claim files that you now say are not yours. A new stamp does not end that. "
              f"{so}:")
        found = list(mine.by_stamp(some).items())
        for sid, shas in found[:8]:
            names = sorted(mine.name(h, sid) for h in shas)
            print(f"  {mine.title(sid)}  {count(len(names))}: {'; '.join(names[:3])}"
                  + (f"; and {len(names) - 3:,} more" if len(names) > 3 else ""))
        if len(found) > 8:
            print(f"  and {len(found) - 8} more")
    if before:   # which can be the owner's own, so nothing says that they are not
        them = "it" if len(before) == 1 else "them"
        print(f"\nEarlier stamps of this project claim {count(len(before))} with other contents, at the same "
              f"path{'s' * (len(before) > 1)} as what is not yours now. "
              + (f"You are asked about {them} once this is registered." if asks else "If that was not yours either, "
                 + (f"`grantstamp disclaim FILE` lets go of {them}." if c.supports(DISCLAIM) else how + ".")))


def _sign_off(c, mine, shas: Iterable[str], only: set[str] | None = None, *, yes: bool = False) -> bool:
    """Have the owner sign that files are not theirs, and let go of them in every live stamp that claims them, or in
    some alone. What is signed is shown stamp by stamp, with each file and its copies. ``yes``: they said it with the
    command itself, `grantstamp disclaim FILE --yes`. The --yes of a registration is about something else. Returns
    whether all of that was done."""
    from . import letgo

    if not (stamps := mine.by_stamp(shas, only)):   # as when another computer was quicker
        print("\nNo stamp of yours claims any of that now, so there is nothing to sign.")
        return True
    groups: dict[tuple[tuple[str, str], ...], list[str]] = {}   # the stamps that let go of the same, called the same
    for sid, some in stamps.items():
        groups.setdefault(tuple(sorted((mine.name(h, sid), h) for h in some)), []).append(sid)
    n = len({h for some in stamps.values() for h in some})
    it = "it" if n == 1 else "them"
    lines: list[str] = []
    shown: dict[str, str] = {}   # by what a file is called, the first one that is called so
    for files, sids in groups.items():
        names = [mine.title(sid) for sid in sids]
        lines += ["", "  " + "; ".join(names[:4]) + (f"; and {len(names) - 4:,} more" if len(names) > 4 else "") + ":"]
        lines += ["    " + name + "   (with other contents than above)" * (shown.setdefault(name, h) != h)
                  for name, h in files]
    print(f"\nYou are about to sign that {'this file is' if n == 1 else f'these {n:,} files are'} not yours. "
          + ("A stamp of yours lets" if len(stamps) == 1 else f"{len(stamps):,} stamps of yours let") + f" go of {it}:")
    whole = not _terminal() or len(lines) <= PAGE
    for text in lines if whole else lines[:PAGE]:
        print(text)
    if not whole:
        print(f"    and {sum(x.startswith('    ') for x in lines[PAGE:]):,} more")
    print(f"\nThat is for good there. {'It is' if n == 1 else 'They are'} then listed as shipped and not claimed. A "
          f"new stamp could claim {it} again, with a later date.")
    if not yes:
        if not _terminal():
            sys.exit("nothing was signed: there is nobody to ask. To sign it, run this again with --yes")
        while True:
            got = _typed("\nSign that? " + ("[y/n] " if whole else "[y n, s to see all] "))
            key = (got or "").strip().lower()
            if key == "s" and not whole:
                print("\n".join(lines))
            elif got is None or key in ("n", "no", "q", "quit"):
                print("Nothing was signed.")
                return True
            elif key in ("y", "yes"):
                break
    print()
    try:
        done, failed = letgo.let_go(c, mine, stamps, print)
    except OSError as exc:
        sys.exit(f"it was not signed: what you sign cannot be kept in {home_dir() / 'disclaimed'}: "
                 f"{exc.strerror or exc}")
    for why in failed:
        print(f"  NOT DONE for {why}")
    if done:
        print(f"What you signed is kept in {home_dir() / 'disclaimed'}. The public log holds its digest, and how many "
              "files it covers.")
    return not failed


def cmd_disclaim(args):
    try:
        done = _disclaim(args)
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
    if not done:
        sys.exit(EXIT_ERROR)


def _which_project(word: str, found: dict[str, dict[str, str]], mine) -> tuple[set[str], set[str]]:
    """The files that a word stands for (letgo.as_now): as the newest stamp has them, and the other contents that older
    ones have at the same paths. A path is one of a project. Where it names different files in several of the owner's
    projects, the owner says which one is meant (0.7.10)."""
    from . import letgo

    by: list[tuple[str, dict[str, dict[str, str]]]] = []   # by the title of a project, its stamps
    for sid, files in found.items():
        title = mine.titles.get(sid, ("", ""))[0]
        some = next((x for t, x in by if letgo.same_title(t, title)), None)
        if some is None:
            by.append((title, some := {}))
        some[sid] = files
    # also a project of which nothing is claimed there any more: the word can mean the file there, as on its disk
    of = [letgo.as_now(some.values()) for _t, some in by]
    if all(now == of[0][0] for now, _older in of):
        return of[0][0], set().union(*(older for _now, older in of))
    said = f"{json.dumps(word, ensure_ascii=False)} names different files in {len(by)} of your projects:\n"
    rows = []
    for k, (_title, some) in enumerate(by, 1):
        names = [mine.title(sid) for sid in some]
        rows.append(f"  {k:3}  {'; '.join(names[:3])}" + (f"; and {len(names) - 3:,} more" if len(names) > 3 else ""))
    if not _terminal():
        sys.exit("nothing was signed: " + said + "\n" + "\n".join(rows) + "\n\nSay which project with --title, or name "
                 "one stamp with --stamp")
    print("\n" + said + "\n" + "\n".join(rows))
    while True:
        got = (_typed("\nWhich one do you mean? Type its number, or press Enter to stop: ") or "").strip()
        if not got or got.lower() in ("q", "quit"):
            sys.exit("Nothing was signed.")
        if got.isdigit() and 1 <= int(got) <= len(by):
            return of[int(got) - 1]


def _ask_older(mine, shas: Iterable[str], only: set[str] | None = None) -> set[str]:
    """Ask about other contents that earlier stamps have at the same paths as what is not the owner's now: an older
    version of it, or a file of their own that it replaced. Only they know. Returns what is not theirs."""
    from . import letgo
    from .settle import Stopped, ask_yours, count

    some = sorted(shas, key=mine.name)
    print(f"\nEarlier stamps claim {count(len(some))} with other contents, at the same path{'s' * (len(some) > 1)} as "
          "what is not yours. That can be an older version of it, or a file of your own that was there before:\n")
    names = []
    for h in some:
        at = [sid for sid in mine.stamps(h) if only is None or sid in only]
        names.append(f"{mine.name(h)}   (in {mine.title(at[0])}" + f" and {len(at) - 1:,} more" * (len(at) > 1) + ")")
    for name in names[:letgo.SHOWN]:
        print("    " + name)
    if len(names) > letgo.SHOWN:
        print(f"    and {len(names) - letgo.SHOWN:,} more")
    try:
        said = ask_yours(names, print, _typed, all_the_same=False, keep=lambda k, yes: letgo.say_mine(some[k:k + yes]))
    except Stopped:
        return set()
    letgo.say_mine(h for k, h in enumerate(some) if said.get(k))
    return {h for k, h in enumerate(some) if said.get(k) is False}


def _disclaim(args) -> bool:
    """Files that the owner claims and that are not theirs after all. Without a name: those that others list so."""
    from . import letgo
    from . import settle as settle_mod
    from .client import DISCLAIM
    from .fingerprint import Options, fingerprint
    from .hints import short
    from .report import joined

    if args.json and args.file:
        sys.exit("--json only lists what others say is not theirs. Leave it out to let go of files")
    c = client(args, "owner")
    if not c.supports(DISCLAIM):
        sys.exit("a stamp at this registry cannot let go of single files. `grantstamp withdraw <stamp>` takes a whole "
                 "stamp back")
    titles = letgo.titles(c, owner_id(args))
    if args.stamp and args.stamp not in titles:
        sys.exit(f"{args.stamp} is no stamp of yours here that claims anything")
    only = {args.stamp} if args.stamp else None
    if args.title is not None:
        called = {sid for sid, (title, _v) in titles.items() if letgo.same_title(title, args.title)}
        if not (only := called & (only or called)):
            name = json.dumps(args.title, ensure_ascii=False)
            sys.exit(f"{args.stamp} is not called {name}" if called else
                     f"no stamp of yours here that claims anything is called {name}")
    kept = letgo.kept_lists()
    lists = {sid: kept[sid] for sid in titles if sid in kept}   # the newest stamp first
    root = Path(os.path.expanduser(args.path)) if args.path else Path(".")
    found = fingerprint(root, Options(layers=frozenset(), boilerplate=False))["files"] if args.path else []
    here = [(e["path"], e["sha256"]) for e in found]
    if args.file:
        got, odd, many = letgo.find(args.file, {sid: files for sid, files in lists.items()
                                                if only is None or sid in only}, here, root)
        for word, some in many.items():
            names = [short(p, 160) for p in some[:letgo.SHOWN]] + [f"{len(some) - letgo.SHOWN:,} more"] * (
                len(some) > letgo.SHOWN)
            sys.exit(f"nothing was signed: {json.dumps(word, ensure_ascii=False)} can mean {joined(names)}, and these "
                     "differ. Name one by its whole path, as it stands here, or all of them with a pattern, as "
                     f"{json.dumps('*' + word, ensure_ascii=False)}")
        if odd:
            sys.exit("nothing was signed: no file is called "
                     f"{', '.join(json.dumps(w, ensure_ascii=False) for w in odd)}. The paths are kept on the computer "
                     "that registered them. On another one, add --path PROJECT, or name a file on this disk")
        named = {h for some in got.values() for files in some.values() for h in files.values()}
        # a path means what the lists here call so. But the file on this disk can be one of a project that another
        # computer registered, of which no list is here
        disk = {word: letgo.on_disk(word) - named for word in got} if only is None and not args.path else {}
        mine = letgo.Mine(c.claiming(letgo.around(lists, named.union(*disk.values()), here)), lists, here, titles)
        for word, some in disk.items():
            if other := next((h for h in sorted(some) if mine.claims("", h) and not mine.by_its_list(h)), None):
                listed = next(sid for sid in got[word])
                sys.exit(f"nothing was signed: {json.dumps(word, ensure_ascii=False)} is another file on this disk, "
                         f"which {mine.title(mine.stamps(other)[0])} claims, than the one of {mine.title(listed)}. Add "
                         "--path with the folder of its project for the one on this disk, or --stamp for the other")
        pairs = [_which_project(word, some, mine) for word, some in got.items()]
        shas = set().union(*(now for now, _older in pairs))
        older = {h for h in set().union(*(older for _now, older in pairs)) - shas if mine.by_stamp([h], only)}
        if args.older:
            shas |= older
        elif older and _terminal() and not args.yes:
            shas |= _ask_older(mine, older, only)
        elif older:
            print(f"note: earlier stamps claim {settle_mod.count(len(older))} with other contents, at the same "
                  f"path{'s' * (len(older) > 1)}, and go on claiming {'it' if len(older) == 1 else 'them'}. If "
                  f"{'that was' if len(older) == 1 else 'those were'} not yours either, add --older")
        if not mine.by_stamp(shas, only):
            who = f"{args.stamp} does not claim" if args.stamp else "no stamp of that project claims" if only else \
                "no stamp of yours claims"
            sys.exit(f"nothing was signed: {who} any of those files")
        return _sign_off(c, mine, shas, only, yes=args.yes)
    asked = c.questions(args.stamp)
    if args.title is not None and asked:
        held = c.claiming(f["sha256"] for f in asked)
        asked = [f for f in asked if not only.isdisjoint(held.get(f["sha256"], ()))]   # type: ignore[union-attr]
    files = {f["sha256"]: f for f in asked}
    mine = letgo.Mine({h: [f["stamp"]] for h, f in files.items()}, lists, here, titles)
    known = letgo.said_mine().intersection(files)
    if args.json:
        out({"files": [{"paths": mine.known(h), **f, "said_mine": h in known} for h, f in files.items()]}, True)
        return True
    new = [h for h in files if args.all or h not in known]
    # nobody can say of a SHA-256 whose file it is. So what no list here names is told, and not asked about
    if dark := [h for h in new if not mine.known(h)]:
        new = [h for h in new if mine.known(h)]
        by = list(dict.fromkeys(files[h]["stamp"] for h in dark))
        it, are = ("it", "it is") if len(dark) == 1 else ("them", "they are")
        print(f"\nOf {settle_mod.count(len(dark))} that you claim, this computer knows no name, as it has no list of "
              f"the files of {mine.title(by[0])}" + (f" and {len(by) - 1:,} more stamps" if len(by) > 2 else
                                                     f" and {mine.title(by[1])}" if by[1:] else "")
              + f". Others who ship {it} say that {are} not theirs, or another stamp of yours says so. To be asked "
              f"about {it}, run this on the computer that registered the stamp, or add --path with the folder of its "
              "project.")
        if not new:
            return True
    if not new:
        print("Nobody lists a file that you claim as not theirs." if not files else
              f"Others ship {settle_mod.count(len(files))} that you said {'is' if len(files) == 1 else 'are'} yours, "
              "and do not claim them. There is nothing to do. `grantstamp disclaim --all` shows them.")
        return True
    gone: list[str] = []
    for some, head in (([h for h in new if files[h]["own"]], "You claim {n}, though another stamp of yours says that "
                        "{it} not yours:"),
                       ([h for h in new if not files[h]["own"]], "Other owners ship {n} that you claim, and say that "
                        "{it} not theirs:")):
        if not some:
            continue
        one = len(some) == 1
        print("\n" + head.format(n=settle_mod.count(len(some)), it="it is" if one else "they are") + "\n")
        some.sort(key=lambda h: (-files[h]["owners"], mine.name(h)))

        def shown(h: str) -> str:
            n = files[h]["owners"]
            return mine.name(h) + (f"   ({n:,} other owner{'s' * (n != 1)})" if n else "")
        for h in some[:letgo.SHOWN]:
            print("    " + shown(h))
        if len(some) > letgo.SHOWN:
            print(f"    and {len(some) - letgo.SHOWN:,} more")
        if not files[some[0]]["own"]:
            print("\nIf you made " + ("it, there is" if one else "them, there is")
                  + " nothing to do: many projects ship what one made.")
        if not _terminal():
            continue
        try:
            said = settle_mod.ask_yours([shown(h) for h in some], print, _typed, all_the_same=False,
                                        keep=lambda k, yes, some=some: letgo.say_mine(some[k:k + yes]))
        except settle_mod.Stopped:
            print("\nStopped. Nothing was signed. What you said is yours is kept, and the rest is asked again.")
            return True
        letgo.say_mine(h for k, h in enumerate(some) if said.get(k))
        gone += [h for k, h in enumerate(some) if said.get(k) is False]
    if not _terminal():
        print("\nTo let go of some, name them: grantstamp disclaim FILE --yes")
        return True
    if not gone:
        return True
    return _sign_off(c, letgo.Mine(c.claiming(letgo.around(lists, gone, here)), lists, here, titles), gone, only,
                     yes=args.yes)


def cmd_register(args):
    sending: list[bool] = []
    try:
        _register(args, sending)
    except KeyboardInterrupt:
        if sending:
            raise
        sys.exit("\nStopped. Nothing was registered.")


def _register(args, sending: list[bool]) -> None:
    """``sending``: holds something once a registration may have reached the registry."""
    import httpx

    from . import recipes as recipes_mod
    from . import settle as settle_mod
    from .claims import files_digest
    from .client import DISCLAIM, UNSENT, RegistryError, _lost
    from .fingerprint import REF_CAP, fingerprint, summarize
    from .report import NOT_MINE, as_kept, document, settled, summary
    from .util import AnswersError

    try:
        own = tuple(recipes_mod.load(r) for r in args.recipe or ())
    except recipes_mod.RecipeError as exc:
        sys.exit(f"recipe: {exc}")
    # a dry run needs no account: then it shows what would be read, and asks no registry
    known = key_path("owner").exists() and load_config().get("owner_id")
    c = client(args, "owner") if known or not args.dry_run else None
    person = _person(args)
    proven, names = _own_account(c) if c is not None else (None, [])
    if c is not None and proven is None and not args.dry_run:   # said before anybody answers a question
        sys.exit(f"nothing was registered: this key has no owner account at {c.base}. Make one first with `grantstamp "
                 "owner create`")
    answers = _load_answers(args, c, ask=person, needed=not args.leave_out_open)
    opts = _report_options(args, answers, cap=REF_CAP, recipes=own, signatures=True)
    t = time.time()
    b = fingerprint(args.path, opts)
    s = summarize(b)
    print(f"fingerprinted {s['files']} files ({human_bytes(s['bytes'])}) in {time.time() - t:.1f}s; "
          + "".join(f"{x}; " for x in _by_name(b["stats"])) + "content stays on this machine")
    _print_not_read(args, b, opts)
    if c is None:
        print(json.dumps(s, indent=2))
        return
    if not b["files"]:
        sys.exit("nothing was registered: there is no file to claim")
    kw = dict(title=args.title, policy=_load_policy(args), version=args.version, kind=args.kind,
              description=args.description, listed=not args.unlisted, exclusive=not args.shared)
    signed = sorted({e["signed_by"]["publisher"] for e in b["files"] if isinstance(e.get("signed_by"), dict)})
    answers.known = names
    room = _room(c)
    if said := _does_not_fit(room, b["files"]):   # before anybody answers a question
        print(f"note: if all of it is yours, {said}\nWhat is not yours takes next to no room, and your answers are "
              "kept.\n")
    rep = _settled(args, b, opts, answers, proven, ask=True)
    if not person:
        _ask_in_file(args, rep, answers)
    elif followed := settle_mod.followed(rep, answers):   # shown before anything can fail
        print(f"\nleft out without asking: {followed}.")
    stand, read = settled(rep), b["files"]
    at = {id(e): i for i, e in enumerate(read)}
    theirs = [read[i] for i in stand.theirs]
    b = {**b, "files": [read[i] for i in stand.ours]}
    before: list[dict[str, Any]] = []
    pre: dict[str, Any] = {}
    if b["files"] and c.supports("dry-run"):   # older registries cannot say who else has stamped this content
        b, theirs, before, pre = _who_was_first(args, c, b, theirs, rep, answers, kw)
    left = {id(e) for e in b["files"]}
    claimed = {i for i in stand.ours if id(read[i]) in left}
    if any(x["answer"] == NOT_MINE for x in before):   # which can point at others, as any such answer
        b, theirs, _gone = _less(rep, answers, read, b, theirs, claimed)
        if len(claimed) < len(left):   # the registry names files by their places among those that it was asked about
            pre = c.register(b, dry_run=True, **kw) if b["files"] else {}
    listed_too, disowned, held, whole = _listed_already(rep, read, b, pre)
    paths = [e["path"] for e in b["files"]]   # what the registry's answer names by their places
    if person and rep.lines:   # after the last answer
        print()
    if held:
        b, theirs = _leave_out_held(rep, answers, read, b, theirs, claimed, held, not args.dry_run)
    if whole and (args.dry_run or not person):
        b = _leave_out_whole(rep, read, b, claimed, whole, (listed_too, disowned), ask=False)
    for text in settle_mod.outcome(rep, answers, claimed - disowned.keys() - set(whole).union(
            *(_in_it(rep, i) for i in whole))):
        print(text)
    _print_unasked(rep, answers, shown=person)
    _print_claimed_before(args, c, rep, answers, [at[id(e)] for e in theirs], {e["sha256"] for e in b["files"]})
    print()
    if not b["files"]:
        _print_cases(before)
        sys.exit("nothing was registered: no file is left to register")
    others = pre.get("co_owners") or []
    overlaps = pre.get("overlaps") or []
    # the registry reads the signatures too, and what it finds is what counts
    unsaid = [who for who in (pre.get("signed_by_others") or [] if pre else signed) if who not in rep.signed]
    if unsaid:
        print(f"note: some files are signed by {', '.join(unsaid)}, "
              + ("with a key you have not proven. They will be listed as third-party files, which carry no claim. If "
                 "the key is yours, prove it first with `grantstamp owner publisher`, then register. If the files are "
                 "someone else's, you can leave them out with --exclude.\n" if pre else
                 "register on a 0.3 registry to have it verify who signed them.\n"))
    prose = [x for x in overlaps if x.get("via") == "prose"]
    similar = [x for x in overlaps if x.get("via") != "prose"]
    if prose:
        print("note: the text of some files matches these stamps of other owners through the prose layer alone. Prose "
              "does not refuse a registration. If you register, their owners are told. If the text is theirs, leave "
              "those files out with --exclude. If it is yours, register and open a case about their stamp.\n")
        _print_owners(prose, paths)
        print()
    if similar:
        beside = " besides those signed with a key you proved," if any(x.get("signed_copies") for x in similar) else ""
        print(f"note: some files match these stamps of other owners, but{beside} none of them is a copy of their "
              "files. Only a copy refuses a registration. Unrelated projects often match like this, as through "
              "settings, generated files, and pictures drawn with the same tool, so it is no reason for a case by "
              "itself. If you register, their owners are told. If the files are theirs, leave them out with --exclude. "
              "If they took theirs from you, register and open a case about their stamp.\n")
        _print_owners(similar, paths)
        print()
    _print_left_out(pre, "overlaps")
    if pre.get("in_dispute"):
        print(f"note: {pre['in_dispute']} files are, byte for byte, files another owner registered as signed with a "
              "key it proved. Copies that key did not sign are in dispute, so agents will ask about them, whatever "
              "your policy says. That owner will be told. If the files are yours, write to the registry operator.\n")
    if (listed_too or disowned) and not person:
        b, theirs = _leave_out_listed(rep, answers, read, b, theirs, claimed, listed_too, disowned, not args.dry_run)
        if not b["files"]:
            sys.exit("nothing was registered: no file is left to register")
    if args.dry_run:
        print("\n".join(settle_mod.about_to_claim(rep, claimed, signs=False)))
        if new := settle_mod.new_files(rep, answers, claimed):
            print("\n".join(["", *new]))
        print()
        size = sum(e["size"] for e in b["files"] if "!/" not in e["path"])   # of what would be claimed
        s = summarize({**b, "stats": {**b["stats"], "bytes": size}})
        print(json.dumps({**s, "co_owners": [x["stamp"] for x in others], "overlaps": [x["stamp"] for x in overlaps]},
                         indent=2))
        if said := _does_not_fit(room, b["files"]):
            print(f"note: {said}")
        print("dry run: nothing was registered")
        return
    if others:
        print("This content is already stamped by other owners, who share it under the same policy:\n")
        _print_owners(others, paths)
        _print_left_out(pre, "co_owners")
        print()
    if others and not args.yes and not person:
        sys.exit("nothing was registered: there is nobody to ask. To register as a co-owner, run again with --yes")
    if person and whole:
        b = _leave_out_whole(rep, read, b, claimed, whole, (listed_too, disowned), ask=True)
    if person and (listed_too or disowned):
        b, theirs = _ask_listed(rep, answers, read, b, theirs, claimed, listed_too, disowned)
    if not b["files"]:
        sys.exit("nothing was registered: no file is left to register")
    b, theirs, listed = _last_question(args, c, rep, answers, read, b, theirs, claimed, before, "Register " + (
        "as a co-owner?" if others else "anyway?" if overlaps else "them?"), set(stand.ours), room)
    if said := _does_not_fit(room, b["files"], len(listed)):
        sys.exit(f"nothing was registered: {said}\nYour answers are kept in {answers.path}, so nothing is asked twice.")
    doc = {**document(rep, answers, files_digest(b["files"])), "registered_before": before}
    b = {**b, "shipped": listed}
    if overlaps and not person and not args.yes:   # an overlap refuses nothing, so with no one to ask it registers
        print("there is nobody to ask, so it registers. Use --dry-run first to see overlaps.")
    print()
    # what the digest in the claim stands for, and which file is which: the registry names one by its place, as "#3", in
    # alerts and cases. Written before anything is sent, since the claim outlives whatever cuts the command off (0.7.9)
    reports = home_dir() / "reports"
    unsent = reports / f"unsent-{summary(doc)['digest'].removeprefix('sha256:')[:16]}.json"
    listing = {f"#{i}": [e["path"], e["sha256"]] for i, e in enumerate(b["files"])}
    try:
        reports.mkdir(parents=True, exist_ok=True)
        unsent.write_bytes(as_kept(doc))
        unsent.with_suffix(".files.json").write_bytes(as_kept({"stamp": None, "files": listing}))
    except OSError as exc:
        sys.exit(f"nothing was registered: the report that the stamp names cannot be kept in {reports}: "
                 f"{exc.strerror or exc}")
    sent: list[str] = []   # the stamp, once the registry has it

    def named(sid: str) -> None:
        """Keep the report under its stamp's name."""
        if not sent:
            sent.append(sid)
            os.replace(unsent, reports / f"{sid}.json")
            (reports / f"{sid}.files.json").write_bytes(as_kept({"stamp": sid, "files": listing}))
            unsent.with_suffix(".files.json").unlink(missing_ok=True)

    def keep(sid: str, i: int, upload: dict) -> None:
        # each upload exactly as sent, kept as soon as the registry accepts it: moving the stamp needs them
        named(sid)
        bdir = home_dir() / "bundles" / sid
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / f"{i}.json").write_text(json.dumps(upload, separators=(",", ":")) + "\n")

    def cut() -> str:
        """What to say of an upload whose answer never came."""
        return ("The registry may have stored the stamp before its answer was lost. `grantstamp owner show` lists your "
                f"stamps. The report that it names is kept in {unsent}.\n")

    sending.append(True)
    try:
        # what others list was shown to the owner here. Of what only a build's output says, an alert tells them too
        res = c.register(b, keep=keep, report=summary(doc), shows_listed=person, **kw)
    except KeyboardInterrupt:
        print(f"\nONLY A PART MAY BE REGISTERED: `grantstamp show {sent[0]}` says how many files the stamp holds. To "
              f"take it back, run `grantstamp withdraw {sent[0]}`.\n" if sent else "\n" + cut(), file=sys.stderr)
        raise
    except (RegistryError, httpx.TransportError) as exc:
        if getattr(exc, "part", None):
            sid, n, of = exc.part   # type: ignore[union-attr]
            maybe = getattr(exc, "maybe", 0)
            if maybe:   # the registry may have stored the upload that was cut, so `grantstamp show` says which
                said = (f"ONLY A PART MAY BE REGISTERED: stamp {sid} holds the first {n:,} of {of:,} files, or the "
                        f"first {n + maybe:,} if the registry stored the upload whose answer was lost. Run `grantstamp "
                        f"show {sid}` to see which.")
            else:
                said = (f"ONLY A PART IS REGISTERED: stamp {sid} holds the first {n:,} of {of:,} files. The registry "
                        + ("refused the rest." if isinstance(exc, RegistryError) else "could not be reached for the "
                           "rest."))
            print(f"{said} To take it back, run `grantstamp withdraw {sid}`.\n", file=sys.stderr)
        elif not isinstance(exc, UNSENT) and _lost(exc):   # a gateway's error too (fourteenth)
            print(cut(), file=sys.stderr)
        elif not sent:   # refused, so nothing names this report
            unsent.unlink(missing_ok=True)
            unsent.with_suffix(".files.json").unlink(missing_ok=True)
        if not isinstance(exc, RegistryError):
            raise
        _explained(exc, b["files"])
        raise
    stamp = res["stamp"]
    if res.get("receipt"):
        rdir = home_dir() / "receipts"
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / f"{stamp['id']}.jws").write_text(res["receipt"] + "\n")
    named(stamp["id"])
    cfg = load_config()
    cfg.setdefault("stamps", {})[stamp["id"]] = {"title": stamp["title"], "version": stamp.get("version")}
    save_config(cfg)
    apart = (res.get("third_party") or 0) + (res.get("shipped") or 0)
    own = res["stored"]["files"] - (res.get("third_party") or 0)
    print(f"registered stamp {stamp['id']}  ({own} file{'' if own == 1 else 's'}"
          + (f", and {apart} more listed as not claimed" if apart else "") + f", {res['stored']['features']} features)")
    if res.get("repeated"):
        print(f"note: the registry had stored {res['repeated']} of the uploads when their answers were lost. Their "
              "files are in the stamp, and their features are not counted above.")
    if res.get("stamp_unread"):
        print(f"note: the stamp could not be read back after its last upload. `grantstamp show {stamp['id']}` gives "
              "its state.")
    print(f"public page: {res['page']}" + ("  (unlisted: not shown in search)" if args.unlisted else ""))
    if res.get("receipt"):
        print(f"signed receipt saved to {home_dir() / 'receipts' / (stamp['id'] + '.jws')}")
    told_prose = [x["stamp"] for x in res.get("overlaps") or [] if x.get("via") == "prose"]
    told_similar = [x["stamp"] for x in res.get("overlaps") or [] if x.get("via") != "prose"]
    signed_too = any(x.get("signed_copies") for x in res.get("overlaps") or [] if x.get("via") != "prose")
    if told_prose:
        print("owners told of it, as their stamps' text matches it through prose alone: " + ", ".join(told_prose))
    if told_similar:
        print("owners told of it, as their stamps match it with no file a copy"
              + (" besides those signed with your proven key" if signed_too else "") + ": " + ", ".join(told_similar))
    if doc["questions"]:
        print(f"the report is kept at {reports / (stamp['id'] + '.json')}. The stamp holds its digest, and how many "
              "questions you answered")
    if answers.path is not None and answers.holds_anything:
        print(f"your answers are kept in {answers.path}. Keep that file with the project: the next release asks only "
              "about what is new")
        _print_passed_over(answers.path)
        try:
            answers.told(rep)
        except AnswersError:   # as on a build machine that keeps nothing: the next run says it again
            pass
    _print_cases(before)
    if res["conflicts"]:
        print("WARNING: this content overlaps another owner's stamp; it is marked as a conflict:")
        for cf in res["conflicts"]:
            print(f"  {cf['stamp_id']} ({cf['band']})")
    print(f"\nembed this marker in future builds:  {res['marker']}")
    print("get a source snippet with:           grantstamp marker " + stamp["id"] + " --lang c")
    if args.manifest and _project(args).is_dir():
        _write_manifest(c, stamp["id"], args.title, args.version, _project(args))
    if person and c.supports(DISCLAIM):
        _and_before(args, c, rep, [at[id(e)] for e in theirs], {e["sha256"] for e in b["files"]})


def _and_before(args, c, rep, not_mine: Iterable[int], own: set[str]) -> None:
    """Once a stamp is registered, at a terminal: the stamps from before can let go too of what the owner now says is
    not theirs. And the owner hears of files that others say are not theirs, since few read their alerts (0.7.10)."""
    import httpx

    from . import letgo
    from .client import RegistryError
    from .report import MINE, only_yours
    from .settle import count

    try:
        found = _claimed_before(args, c, rep, not_mine, own)
        asked = {f["sha256"] for f in c.questions() if f["owners"]}
    except (RegistryError, httpx.TransportError):   # the stamp is registered, and `grantstamp disclaim` asks it all
        return
    held: set[str] = set()
    if found:
        mine, same, before, never = found
        held, gone = same | before | never, set()
        # only what the page can show by its path in the stamp. Else it shows what the file is called in this project,
        # as in a folder of others, and the owner does not see that it is one of their own in the other
        same = {h for h in same if mine.by_its_list(h)}
        one = len(same) == 1
        if same and _yes_or_no(f"\nEarlier stamps of yours still claim {count(len(same))} that you say "
                               f"{'is' if one else 'are'} not yours. Let go of {'it' if one else 'them'} there too? "
                               "[y/n] "):
            gone |= same
        if before:
            gone |= _ask_older(mine, before)
        if gone:
            _sign_off(c, mine, gone)
    yours = {*rep.places(MINE), *(i for i, e in enumerate(rep.files) if e["sha256"] in asked and only_yours(rep, i))}
    letgo.say_mine(asked.intersection(rep.files[i]["sha256"] for i in yours))   # as they answered it here
    if n := len(asked - held - letgo.said_mine()):
        it, are = ("it", "it is") if n == 1 else ("them", "they are")
        print(f"\nOther owners ship {count(n)} that your stamps claim, and say that {are} not theirs. `grantstamp "
              f"disclaim` asks you about {it}")


def _explained(exc, files: list[dict[str, Any]]) -> None:
    """Say in words why the registry refused these files, and stop, where the registry gave a reason that has them."""
    if isinstance(exc.detail, dict):
        if exc.status == 409 and exc.detail.get("existing"):
            _refused(exc.detail, [e["path"] for e in files])
        if exc.status == 403 and exc.detail.get("needs"):
            sys.exit(_needs_text(exc.detail))
        if exc.status in (403, 507) and exc.detail.get("this_upload"):
            sys.exit(f"NOT REGISTERED: {_in_words(exc.detail)}")


def _refused(detail: dict[str, Any], paths: list[str] | None = None) -> None:
    print(f"NOT REGISTERED: {detail.get('error') or 'your claim conflicts with an earlier stamp'}.\n")
    _print_owners(detail["existing"], paths)
    _print_left_out(detail, "existing")
    if detail.get("refusal"):  # the registry's signed refusal: proof of what was refused, when, and why
        print(f"\nsigned refusal saved to {_keep_refusal(detail['refusal'])}")
    sys.exit("\n" + detail.get("next", ""))


def _keep_refusal(token: str) -> Path:
    """Keep what the registry signed about a refusal, once. It proves what was refused, when, and why."""
    folder = home_dir() / "refusals"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"refusal-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.jws"
    if path.exists() and path.read_text() != token + "\n":   # another one of the same second
        path = _free_name(path)
    path.write_text(token + "\n")
    return path


def _print_cases(before: list[dict[str, Any]]) -> None:
    """How to open a case about an earlier stamp of files that the owner says are theirs."""
    for x in before:
        if x["answer"] == "mine":
            print(f"to open a case about {x['stamp']}, which holds files that you say are yours: grantstamp dispute "
                  f"{x['stamp']} --help")


def _in_words(detail: Any) -> str:
    """What a registry says of an error, without the form it came in."""
    if not isinstance(detail, dict):
        return str(detail)
    out = [str(detail[k]).rstrip(".") for k in ("error", "detail", "next") if isinstance(detail.get(k), str)]
    for name, of in ((detail.get("usage"), detail.get("limits")),):
        if isinstance(name, dict) and isinstance(of, dict):
            out.append("the account holds " + " and ".join(f"{name[k]:,} of {of[k]:,} {k}" for k in name if k in of))
    if isinstance(detail.get("this_upload"), dict) and detail["this_upload"].get("features"):
        out.append(f"this upload needs {detail['this_upload']['features']:,} features")
    if isinstance(detail.get("hint"), str):
        out.append("`grantstamp owner domain example.com` begins to verify a domain, which raises the limit"
                   if "verify a domain" in detail["hint"] else detail["hint"])
    return ". ".join(x[:1].upper() + x[1:] for x in out if x) + "." if out else json.dumps(detail)


def _needs_text(detail: dict[str, Any]) -> str:
    return "NOT REGISTERED: before you can stamp, this owner needs\n  - " + "\n  - ".join(detail["needs"])


def _print_left_out(answer: dict[str, Any], name: str) -> None:
    """How many stamps the registry left out of a list, when there are more than it lists (0.7.8). For a stamp of many
    uploads, the most that there can be."""
    left = (answer.get(f"{name}_total") or 0) - len(answer.get(name) or [])
    if left > 0:
        print(f"  The registry counts up to {left:,} more such stamps that it does not list.\n")


def _print_owners(items: list[dict[str, Any]], paths: list[str] | None = None) -> None:
    """Whose stamps these are, and which files they are about. The words are other people's, and the paths come from
    the project, so neither may play tricks on a terminal."""
    from .client import local_path
    from .hints import short, tidy
    from .util import iso

    def names(places: list[str]) -> str:   # the registry knows no paths
        return ", ".join(short(local_path(f, paths), 160) for f in places[:8]) + (" ..." if len(places) > 8 else "")

    for x in items:
        o = x.get("owner") or {}
        label = (o.get("identity") or {}).get("label") or "not on record"
        if "owner" not in x:   # the owner's own, which a case suspended
            print(f"  {x['stamp']}  {x.get('page', '')}")
        else:
            print(f"  {x['stamp']}  \"{tidy(str(x.get('title', '')), 200)}\" ({x.get('band', 'exact')} match), stamped "
              f"{(iso(x.get('registered')) or '')[:10]}, {'exclusive' if x.get('exclusive', True) else 'shared'}")
        if o:
            print(f"    owner: {tidy(str(o.get('name')), 200)} (name chosen by the account); {tidy(str(label), 200)}; "
                  f"contact: {tidy(str(o.get('public_contact') or 'none given'), 200)}; {x['page']}")
        refuse = [str(f) for f in x.get("copy_files") or []]   # the files that refuse, from 0.7.7
        marked = [str(f) for f in x.get("marker_files") or []]   # of those, the ones that carry its marker only
        apart = set(marked)
        copies = [f for f in refuse if f not in apart]
        if copies:
            print(f"    your files that are copies of its files: {names(copies)}")
        if marked:   # each list is capped apart, so a marker file can be named here and not among the copies
            print(f"    your files that carry its marker: {names(marked)}")
        refused = set(refuse) | apart
        rest = [str(f) for f in x.get("matched_files") or [] if str(f) not in refused]
        if rest:
            print(f"    {'your other files that match it' if refused else 'your files that match it'}: {names(rest)}")
        for why in x.get("conflict", []):
            print(f"    conflict: {why}")


def cmd_owner_contact(args):
    client(args, "owner").set_contact(owner_id(args), args.contact)
    print(f"public contact set to {args.contact}; it is shown on every stamp you register")


def cmd_owner_export(args):
    from . import portable

    c = client(args, "owner")
    doc = portable.build_export(c, owner_id(args), anchors=args.anchors, bundles=home_dir() / "bundles",
                                stamps=args.stamp or None)
    path = Path(args.out or f"grantstamp-export-{owner_id(args)}-{time.strftime('%Y%m%d')}.json")
    path.write_text(json.dumps(doc, indent=1) + "\n")
    missing = sum(1 for s in doc["stamps"] for u in s["uploads"] if u["bundle"] is None)
    print(f"exported {len(doc['stamps'])} stamps to {path}")
    if missing:
        print(f"note: {missing} uploads were not kept on this computer. Those stamps can be shown, but cannot move "
              "with their place in line.")
    if new := [s["stamp"] for s in doc["stamps"] if portable.not_yet_witnessed(s)]:
        print(f"note: the witnesses of the log have not signed for {', '.join(new[:3])}"
              + (f" and {len(new) - 3:,} more" if len(new) > 3 else "") + " yet, which can take half an hour. Export "
              "again then, to have the proof of the place in line too.")


def cmd_owner_move(args):
    from . import letgo, portable
    from .client import DISCLAIM, Client, RegistryError

    from .crypto import jws_decode_unverified

    origin = client(args, "owner")
    oid = owner_id(args)
    dest = Client(args.to, load_key("owner"))
    # first ask the destination, so that nothing is asked of, or logged at, the origin for a move that cannot happen
    listed = [str(p.get("url", "")).rstrip("/") for p in dest.descriptor().get("peers") or []]
    if origin.base.rstrip("/") not in listed:
        sys.exit(f"{args.to} does not list {origin.base} as a peer registry, so it cannot check stamps from there. "
                 "Nothing was moved and nothing was asked of either registry.")
    doc = portable.build_export(origin, oid, anchors=args.anchors, bundles=home_dir() / "bundles",
                                stamps=args.stamp or None)
    movable = [s for s in doc["stamps"] if s["status"] == "active"]
    if any(s.get("disclaimers") for s in movable) and not dest.supports(DISCLAIM):
        for s in movable:   # a registry without the feature would take those files as claimed again
            if s.get("disclaimers"):
                print(f"{s['stamp']} cannot move: you let go of files of it, and a stamp at {args.to} cannot do that")
        movable = [s for s in movable if not s.get("disclaimers")]
    for s in [s for s in movable if portable.not_yet_witnessed(s)]:
        print(f"{s['stamp']} cannot move yet: the witnesses of the log have not signed for it, which can take half an "
              "hour. Try again then")
        movable.remove(s)
    if not movable:
        sys.exit("no active stamp to move")
    try:
        got = origin.move_ticket(oid, args.to, [s["stamp"] for s in movable])
    except RegistryError as exc:
        d = exc.detail if isinstance(exc.detail, dict) else {"error": exc.detail}
        for sid, why in (d.get("refused") or {}).items():
            print(f"{sid} cannot move: {why}")
        sys.exit(f"the registry would not let these stamps move: {d.get('error')}")
    for sid, why in (got.get("refused") or {}).items():
        print(f"{sid} cannot move: {why}")
    ticket = got["ticket"]
    payload = jws_decode_unverified(ticket)[1]
    allowed = set(payload.get("stamps") or {}) | set(payload.get("reduced") or {})
    todo = [s for s in movable if s["stamp"] in allowed]
    for n, s in enumerate(todo):
        if time.time() > int(payload.get("exp", 0)) - 300:   # a ticket lasts an hour: ask again for the rest
            ticket = origin.move_ticket(oid, args.to, [x["stamp"] for x in todo[n:]])["ticket"]
            payload = jws_decode_unverified(ticket)[1]
            if s["stamp"] not in {**(payload.get("stamps") or {}), **(payload.get("reduced") or {})}:
                print(f"{s['stamp']} cannot move now: ask again later")
                continue
        try:
            res = dest.import_stamp(origin.base, ticket, s)
            print(f"{s['stamp']} moved: it is {res['stamp']['id']} at {args.to}, first logged at {origin.base}")
            letgo.list_goes_with(s["stamp"], res["stamp"]["id"])
            prose = [x["stamp"] for x in res.get("overlaps") or [] if x.get("via") == "prose"]
            similar = [x["stamp"] for x in res.get("overlaps") or [] if x.get("via") != "prose"]
            if prose:   # stamps there that it overlaps without a copy: their owners were told
                print("  its text matches these stamps there through the prose layer alone, and their owners were "
                      "told: " + ", ".join(prose))
            if similar:
                print("  it matches these stamps there with no file a copy, and their owners were told: "
                      + ", ".join(similar))
        except RegistryError as exc:
            d = exc.detail if isinstance(exc.detail, dict) else {"error": exc.detail}
            if exc.status == 409 and "moved here before" in str(d.get("error")):
                print(f"{s['stamp']} moved already: {d.get('error')}")
                continue
            print(f"{s['stamp']} NOT moved: {d.get('error')}" + (f" Cases: {', '.join(d['cases'])}" if d.get("cases") else ""))


def cmd_owner_attestation(args):
    c = client(args, "owner")
    oid = owner_id(args)
    if args.present:
        res = c.present_attestation(oid, Path(args.present).read_text().strip())
        print(f"identity on record here: {res['identity']['label']}")
        return
    res = c.identity_attestation(oid)
    host = c.base.split("://", 1)[-1].replace("/", "_")
    path = Path(args.out) if args.out else home_dir() / "attestations" / f"{host}.jws"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(res["attestation"] + "\n")
    print(f"identity attestation saved to {path}. It is valid until {time.strftime('%Y-%m-%d', time.gmtime(res['expires']))}. "
          "Show it to another registry with: grantstamp --registry URL owner attestation --present FILE")


def cmd_owner_identity(args):
    from .client import RegistryError

    c = client(args, "owner")
    oid = owner_id(args)
    who = c.owner(oid).get("identity")
    if who:
        print(f"already on record: {who.get('label')}")
        return
    try:
        url = c.identity_start(oid)["url"]
    except RegistryError as exc:
        sys.exit(f"{exc.detail.get('error') if isinstance(exc.detail, dict) else exc.detail}\n"
                 "No LinkedIn? Write to the registry operator with who you are and how to reach you.")
    print("Open this link in a browser within 15 minutes and sign in to LinkedIn. LinkedIn does not verify who you "
          "are; it lets the registry know which account stands behind yours.\n\n  " + url + "\n")
    _open_in_browser(url)
    print("You sign in once; after that your key is all you need. Afterwards, check with: grantstamp owner show")


def cmd_recipe(args):
    from . import recipes as recipes_mod

    if args.recipe_cmd == "list":
        for name, doc in recipes_mod.STANDARD.items():
            print(f"{name:14} {doc['about']}")
        print("\nwrite your own: grantstamp recipe show lines > mine.json, edit it, then `grantstamp recipe test mine.json FILE`")
        return
    try:
        doc = recipes_mod.load(args.recipe)
    except recipes_mod.RecipeError as exc:
        sys.exit(f"recipe: {exc}")
    if args.recipe_cmd == "show":
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        return
    from .fingerprint.filetypes import detect

    data = Path(args.file).read_bytes()
    kind = detect(data[:65536], Path(args.file).name)
    got = recipes_mod.items(doc, data)
    uniq = list(dict.fromkeys(got))
    print(f"recipe {doc['name']} ({recipes_mod.digest(doc)[:12]}) on {args.file} [{kind}]: "
          f"{len(got)} items, {len(uniq)} distinct")
    if not recipes_mod.applies(doc, kind, args.file):
        print("warning: this recipe's `applies` does not cover this file, so it would not run on it")
    for it in uniq[: args.show]:
        print("  " + it.decode("utf-8", "replace")[:110])
    if len(uniq) < 12:
        print("warning: a match needs at least 12 items in common; this file yields too few to ever match strongly")


def cmd_owner_publisher(args):
    from .client import RegistryError

    c = client(args, "owner")
    oid = owner_id(args)
    if not args.signed:
        res = c.publisher_challenge(oid)
        out_file = Path(args.out)
        out_file.write_text(res["challenge"] + "\n")
        print(f"challenge written to {out_file} (valid for 24 hours).\n"
              "Sign it with your code-signing certificate so that the text is inside the signature.\n\n"
              "Windows (PowerShell, nothing to install; works with certificates on a hardware token):\n\n"
              "  Add-Type -AssemblyName System.Security\n"
              "  $cert = Get-ChildItem Cert:\\CurrentUser\\My -CodeSigningCert | Out-GridView -PassThru\n"
              f"  $content = New-Object Security.Cryptography.Pkcs.ContentInfo (,[IO.File]::ReadAllBytes(\"{out_file}\"))\n"
              "  $cms = New-Object Security.Cryptography.Pkcs.SignedCms $content, $false\n"
              "  $signer = New-Object Security.Cryptography.Pkcs.CmsSigner $cert\n"
              "  $signer.IncludeOption = 'WholeChain'\n"
              "  $signer.DigestAlgorithm = New-Object Security.Cryptography.Oid '2.16.840.1.101.3.4.2.1'   # SHA-256\n"
              "  $cms.ComputeSignature($signer, $false)\n"
              f"  [IO.File]::WriteAllBytes(\"{out_file}.p7\", $cms.Encode())\n\n"
              "OpenSSL (certificate and key in files):\n\n"
              f"  openssl cms -sign -binary -nodetach -md sha256 -outform DER -in {out_file} \\\n"
              f"    -signer cert.pem -inkey key.pem -certfile chain.pem -out {out_file}.p7\n\n"
              f"then run:   grantstamp owner publisher --signed {out_file}.p7")
        return
    try:
        res = c.publisher_verify(oid, Path(args.signed).read_bytes())
    except RegistryError as exc:
        detail = exc.detail.get("detail") if isinstance(exc.detail, dict) else exc.detail
        sys.exit(f"publisher not proven: {detail}")
    who = res["owner"]["identity"]
    print(f"publisher proven: {who['name']} (certificate issued by {who.get('issuer')}). Your stamps now say: "
          f"{who.get('label')}")
    print({"good": "revocation list checked: the certificate is not revoked",
           "unknown": "note: the issuer's revocation list could not be checked"}.get(res.get("revocation"), ""))
    if res.get("key"):
        print(f"key {res['key']}: files signed with it now show that they come from you, for your stamps.")
        if res.get("standing") is False:
            print("note: another owner account proved this key too, so it shows origin for neither account until the "
                  "registry operator decides. Write to the operator.")


def cmd_owner_keys(args):
    """The code-signing keys this owner proved, and whether each shows origin (0.7.2)."""
    c = client(args, "owner")
    oid = owner_id(args)
    if args.withdraw:
        c.withdraw_codesign_key(oid, args.withdraw)
        print(f"key {args.withdraw} withdrawn: files signed with it no longer show origin for your stamps")
        return
    keys = (c.owner(oid) or {}).get("codesign_keys") or []
    if args.json:
        return out(keys, True)
    if not keys:
        print("no code-signing keys proven. Prove one with `grantstamp owner publisher`.")
    for k in keys:
        state = "shows origin" if k.get("standing") else "shows no origin: another account proved it too"
        print(f"{k['key']}  {k.get('publisher')} ({k.get('issuer') or 'issuer not named'}), {state}")


def cmd_case(args):
    res = client(args, "owner" if key_path("owner").exists() else None, required=False).case(args.case)
    if args.json:
        return out(res, True)
    due = (time.strftime('%Y-%m-%d', time.gmtime(res["respond_by"]))
           if res.get("respond_by") and res["status"] == "noticed" else None)
    print(f"case {res['id']} about stamp {res['stamp_id']}: {res['status']}" + (f", answer by {due} (UTC)" if due else ""))
    claim = res.get("claim")
    if claim:
        print(f"claimant: {claim['claimant']} <{claim['contact']}>\nreason: {claim['reason']}")
        for link in claim.get("evidence") or []:
            print(f"  evidence: {link}")
    elif res["status"] == "open":
        print("A person at the registry has not reviewed it yet. You need to do nothing unless you receive a notice.")
    if res.get("resolution"):
        print(f"decision: {res['resolution']}")


def cmd_appeal(args):
    res = client(args, "owner").appeal(args.case, args.statement, args.evidence)
    print(f"appeal recorded for {res['id']}. The decision stays in effect until an arbiter decides the appeal.")


def cmd_arbiter(args):
    from .crypto import public_jwk
    from .util import sha256_hex

    if args.arbiter_cmd == "key":
        key = load_key("arbiter")
        print(json.dumps({**public_jwk(key), "kid": thumbprint(key)}))
        print("add this key to the registry's GRANTSTAMP_ARBITER_KEYS list", file=sys.stderr)
        return
    c = client(args, "arbiter")
    if args.arbiter_cmd == "notice":
        import secrets

        salt = secrets.token_hex(16)    # keep it to show later where the notice went; without it the digest says nothing
        res = c.arbiter_statement(args.case, "notice", days=args.days,
                                  sent_to="sha256:" + sha256_hex(f"{salt}:{args.sent_to.strip()}".encode()))
        print(res["email"])
        print(f"notice address commitment: salt {salt}, address {args.sent_to.strip()}", file=sys.stderr)
        print(f"\nnotice recorded. Send the text above to {args.sent_to} now.", file=sys.stderr)
        return
    if args.arbiter_cmd == "origin":
        res = c.arbiter_origin(args.stamp, "withdraw-origin" if args.withdraw else "confirm-origin", args.file,
                               args.reason)
        print(f"{'withdrawn' if args.withdraw else 'confirmed'}: {res['files']} files of {res['stamp']}. "
              f"{res['origin_confirmed_files']} of its files now show origin.")
        return
    if args.arbiter_cmd == "decide":
        res = c.arbiter_statement(args.case, "decide", status=args.status, reason=args.reason,
                                  **({"without_notice": True} if args.without_notice else {}))
    elif args.arbiter_cmd == "appeal":
        res = c.arbiter_statement(args.case, "appeal", statement=args.statement, evidence=args.evidence or [])
    else:
        res = c.arbiter_statement(args.case, "decide-appeal", status=args.status, reason=args.reason)
    out(res["case"], True)


def cmd_respond(args):
    res = client(args, "owner").respond(args.case, args.statement, args.evidence)
    print(f"answer recorded for {res['id']}; the registry operator will decide and tell you")


def _write_manifest(c, sid: str, title: str, version: str | None, directory: Path) -> None:
    from . import manifest

    cfg = load_config()
    owner = c.owner(cfg["owner_id"])
    doc = manifest.build(load_key("owner"), stamp_id=sid, owner_id=owner["id"], owner_name=owner["name"],
                         registry=c.base, title=title, version=version, site=page_base(c))
    p = manifest.write(doc, directory)
    print(f"signed manifest written to {p}; ship it at the root of the distribution")


def cmd_manifest(args):
    c = client(args, "owner")
    stamp = c.stamp(args.stamp)
    _write_manifest(c, args.stamp, stamp["title"], stamp.get("version"), Path(args.dir))


def cmd_policy(args):
    res = client(args, "owner").set_policy(args.stamp, _load_policy(args))
    if res.get("pending"):
        print("Other owners share this content, so the policy changes for all of them together. It takes effect "
              "when each of them asks for the same policy. Waiting for:")
        for w in res["waiting_for"]:
            print(f"  {w['stamp']}  {w['owner'].get('name')}  {w['owner'].get('public_contact') or ''}")
        _print_left_out(res, "waiting_for")
        return
    if res.get("changed_together"):
        print(f"policy changed together with {', '.join(res['changed_together'])}")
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
        when = time.strftime('%Y-%m-%d %H:%M', time.gmtime(a['ts']))
        head = f"{when}  {a['kind']:<9} {a.get('stamp_id') or '-'}  "
        if a["kind"] == "notice":
            due = time.strftime('%Y-%m-%d', time.gmtime(d["respond_by"])) if d.get("respond_by") else "?"
            print(head + f"case {d.get('case')}: answer by {due} (UTC) or the stamp is suspended")
            print(f"            read it:   grantstamp case {d.get('case')}")
            print(f"            answer:    grantstamp respond {d.get('case')} --statement \"...\" --evidence <link>")
        elif a["kind"] == "dispute":
            print(head + f"a case was opened ({d.get('dispute')}); nothing to do unless you receive a notice")
        elif a["kind"] == "lapsed":
            print(head + f"case {d.get('case')}: no answer by the date; the stamp is suspended")
        elif a["kind"] == "policy-proposed":
            print(head + f"a co-owner ({d.get('from_stamp')}) asks to change the shared policy; it changes when "
                         "every co-owner asks for the same one")
        elif a["kind"] in ("recovery-requested", "recovery-approved", "key-replaced"):
            if a["kind"] == "recovery-requested":
                print(head + f"someone asked for a new key ({d.get('kid', '')[:12]}) to take over this account "
                             f"(recovery {d.get('recovery')}). If it was not you: grantstamp owner recover --cancel "
                             f"{d.get('recovery')}")
            elif a["kind"] == "recovery-approved":
                due = time.strftime('%Y-%m-%d', time.gmtime(d["effective"])) if d.get("effective") else "?"
                print(head + f"recovery {d.get('recovery')} was proven ({d.get('method')}); the new key takes over on "
                             f"{due} (UTC). If it was not you: {d.get('cancel')}")
            else:
                print(head + f"a recovered key ({d.get('new_kid', '')[:12]}) replaced this account's keys")
        elif a["kind"] == "decided":
            print(head + f"case {d.get('case')} was decided: {d.get('status')}"
                  + (f" ({d.get('note')})" if d.get("note") else "")
                  + (". The stamp is suspended." if d.get("status") == "upheld" else "."))
        elif a["kind"] == "appealed":
            print(head + f"case {d.get('case')}: the claimant appealed the decision. It stays in effect until an "
                         "arbiter decides the appeal")
        elif a["kind"] == "appeal_decided":
            print(head + f"the appeal in case {d.get('case')} was decided: {d.get('status')}"
                  + (f" ({d.get('note')})" if d.get("note") else "")
                  + (". The stamp is suspended." if d.get("status") == "upheld" else "."))
        elif a["kind"] == "outranked":
            print(head + f"an owner who proved they are {', '.join(d.get('signed_by') or [])} registered these files "
                         f"({d.get('new_stamp')}); agents now follow that stamp. If they are yours, write to the operator")
        elif a["kind"] == "signed-only":
            print(head + f"an owner who proved a code-signing key registered {d.get('files')} file(s) matching this "
                         f"stamp as signed with that key ({d.get('new_stamp')}). Copies signed with it follow that "
                         "stamp, other copies follow this one. If the files are yours, write to the operator")
        elif a["kind"] == "disputed":
            print(head + f"{d.get('files')} file(s) of this stamp are files another owner registered as signed with "
                         "a key it proved. Copies that key did not sign are in dispute: agents ask about them. If the "
                         "files are yours, write to the operator")
        elif a["kind"] == "in-dispute":
            print(head + f"another owner registered {d.get('files')} file(s) that you registered as signed with your "
                         f"key ({d.get('new_stamp')}). Copies your key did not sign are in dispute: agents ask about "
                         "them. If the files are yours, write to the operator")
        elif a["kind"] == "key-contested":
            print(head + f"another owner account proved code-signing key {str(d.get('key', ''))[:16]}..., which this "
                         "account proved too. It shows origin for neither account until the registry operator "
                         "decides. If the key is yours, write to the operator")
        elif a["kind"] == "co-owner":
            print(head + f"another owner registered this content as a co-owner ({d.get('new_stamp')})")
        elif a["kind"] == "asked":
            print(head + f"{d.get('owners')} other owner(s) ship {d.get('files')} file(s) that you claim, and say that "
                         "they are not theirs. If you made them, there is nothing to do. If not, let go of them")
            print("            see which: grantstamp disclaim")
        elif a["kind"] == "prose-overlap":
            print(head + f"another owner registered files whose text matches this stamp {d.get('band')} through the "
                         f"prose layer alone ({d.get('new_stamp')}). Prose does not refuse a registration. If the "
                         "text is a copy of yours, open a case")
        elif a["kind"] == "overlap":
            besides = (f"Besides {d['signed_copies']} file(s) signed with a key that owner proved, none of them is a "
                       "copy of its files" if d.get("signed_copies") else "None of them is a copy of its files")
            print(head + f"another owner registered files that match this stamp {d.get('band')} "
                         f"({d.get('new_stamp')}). {besides}. Only a copy refuses a registration. If the files come "
                         "from yours, open a case")
        elif "band" in d:
            print(head + f"band={d.get('band')} use={d.get('use')} caller={d.get('ptype')}:{d.get('principal')}")
        else:   # of a newer registry: three times "None" said nothing (0.7.10)
            print(head + "this version of grantstamp does not know such an alert. `grantstamp alerts --json` shows it, "
                         "and a newer version may say more")
    for kind, n in (res.get("more") or {}).items():
        print(f"{n:,} earlier {kind} alerts in this window are not listed. Those above are the newest")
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
        if res.get("unknown_stamps"):
            print(f"  not held at this registry: {', '.join(res['unknown_stamps'])}")
    else:
        print(f"invalid: {res['reason']}  (payload: {peek(args.token)})")


def cmd_token_revoke(args):
    client(args, "owner").revoke(args.jti)
    print(f"revoked {args.jti}")


def cmd_marker(args):
    from .markers import snippet

    c = client(args)
    stamp = c.stamp(args.stamp)
    print(snippet(args.stamp, page_base(c), args.lang, stamp["owner"]["name"]), end="")


def page_base(c) -> str:
    """Where a stamp's page is: on the website the registry names (0.7.3), or at the registry itself."""
    try:
        site = str(c.descriptor().get("site_url") or "").rstrip("/")
    except Exception:  # noqa: BLE001  (an older registry, or none answered: its own address still works)
        site = ""
    return site if site.startswith(("https://", "http://")) else c.base


def stamp_page_url(c, sid: str) -> str:
    return f"{page_base(c)}/s/{sid}"


def cmd_show(args):
    c = client(args)
    res = c.stamp(args.stamp)
    if args.json:
        return out(res, True)
    own = res["owner"]
    who = own.get("identity") or {}
    print(f"{res['title']} {res.get('version') or ''}  [{res['status']}]  {res['files']} files"
          + (f", {res['disclaimed']} of them no longer claimed" if res.get("disclaimed") else ""))
    print(f"owner: {own['name']} (name chosen by the account, {own['id']})")
    print(f"on record: {who.get('label') or 'not on record'}" + (f" ({who['name']})" if who.get("name") else ""))
    print(f"domain verified: {', '.join(own['verified_domains']) or 'none'}")
    print("policy: " + ", ".join(f"{u}={a}" for u, a in res["policy"]["uses"].items()))
    if "owner_signed" in res:
        print(f"signed by the owner: {'yes' if res['owner_signed'] else 'no'}; "
              f"listed in search: {'yes' if res.get('listed', True) else 'no'}")
    print(f"page: {stamp_page_url(c, res['id'])}")


def cmd_search(args):
    res = client(args).search(" ".join(args.query), owner=args.owner, limit=args.limit)
    if args.json:
        return out(res, True)
    if not res["results"]:
        print("no listed stamps match")
        return
    for r in res["results"]:
        own = r["owner"]
        label = (own.get("identity") or {}).get("label") or "not on record"
        print(f"{r['id']}  {r['title']} {r.get('version') or ''}".rstrip()
              + f"  by {own['name']}; {'domain verified' if own['verified'] else 'no verified domain'}; "
              + f"{label}; {r['files']} files")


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
    print(f"QR code for {stamp_page_url(c, args.stamp)} written to {dest}")


def _order_http():
    """The HTTP client an audit of an order proof reads with."""
    import httpx
    return httpx.Client(timeout=30, follow_redirects=True, headers={"accept-encoding": "gzip, identity"})


def cmd_audit_order(args):
    """grantstamp audit --order FILE: check an order proof again, reading both logs now under the policies the
    signed list pins, at every place the list names: the largest is read, and every place must hold the same
    history (0.7, docs/design/0.7-order-proofs.md)."""
    from . import orderproof
    from . import registries as reg

    import importlib.util
    if importlib.util.find_spec("grantstamp_server") is None:   # a proof is checked with the grading code checks run
        sys.exit("checking an order proof runs the registry's grading code: pip install grantstamp-server")
    try:
        with open(args.order, "rb") as f:   # read no further than a proof can be: a pipe or a device has no size
            raw = f.read(orderproof.PROOF_LIMIT + 1)
        if len(raw) > orderproof.PROOF_LIMIT:
            sys.exit("too large to be a proof of order")
        doc = loads(raw)
    except (OSError, ValueError) as exc:
        sys.exit(f"cannot read the proof: {type(exc).__name__}: {str(exc)[:200]}")
    if not isinstance(doc, dict) or not all(isinstance(doc.get(part), dict) for part in ("a", "b")):
        sys.exit("not a proof of order: grantstamp check --registries --proofs writes them")
    state, local = reg.load_state(), reg.load_local()
    if not state.get("list"):
        sys.exit("no list of registries yet: run grantstamp registries update")
    lst = reg.RegistryList.parse(state["list"])
    by_url = {r.url.rstrip("/"): r for r in reg.effective(lst, local) + reg.closed(lst, local)}
    http = _order_http()
    sides, read = [], []
    for part in ("a", "b"):
        url = str((doc.get(part) or {}).get("registry") or "").rstrip("/")
        r = by_url.get(url)
        if r is None:
            sys.exit(f"{url or 'a registry the proof names'} is not on the list of registries")
        shown = orderproof.logs_at(r, http)   # every place: the largest is read, and each must show one history
        if not shown:
            sys.exit(f"{url}: no place served its log")
        read.append((r, shown, str(doc[part].get("checkpoint") or "")))
    try:
        for r, shown, text in read:
            sides.append(orderproof.side_for(r, orderproof.one_history(shown, text, r.url, r.policy()), http))
        res = orderproof.check_proof(doc, *sides)
    except orderproof.TwoHistories as exc:
        res = {"ok": False, "why": str(exc), "two_histories": exc.registry}
    except (orderproof.LogError, orderproof.ProofError) as exc:
        res = {"ok": False, "why": str(exc)[:300]}
    if args.json:
        out(res, True)
    elif res["ok"]:
        print(f"order: OK, {res['why']}")
        for subject, b in res["b"].items():
            print(f"  {subject} at {sides[1].registry}: from entry {b['upload']}, after the beacon at entry {b['beacon']}")
        print(f"  as the logs stood at the proof's checkpoints: {res['checkpoints']['a']} entries at "
              f"{sides[0].registry} and {res['checkpoints']['b']} at {sides[1].registry}. What happened to either "
              "stamp since is not part of it")
    else:
        print(f"order: NOT SHOWN, {res['why']}")
        if res.get("two_histories"):
            print(f"  {res['two_histories']} showed two histories: report it to the list's maintainers")
    sys.exit(EXIT_OK if res["ok"] else EXIT_ERROR)


def _claims_of(s: dict[str, Any]) -> str:
    """What an audited stamp holds of its owner's signed words."""
    n = s.get("let_go") or 0   # since 0.7.10
    return f"{s['claims']} claims" + (f", and {n:,} file{'s' * (n != 1)} let go of since" if n else "")


def cmd_audit(args):
    from .util import iso

    if getattr(args, "order", None):
        return cmd_audit_order(args)
    if args.source:
        return cmd_audit_mirror(args)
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
    print(f"log: OK, {lg['entries']} entries chain to the signed head {lg['head'][:16]}\u2026")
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
        print(f"{s['stamp']} \"{s['title']}\" by {s['owner']}: {verdict} ({_claims_of(s)})")
        for d in s["domains"]:
            if d["ok"]:
                print(f"  {d['domain']}: DNS record names the owner's key")
        for prob in s["problems"]:
            print(f"  PROBLEM: {prob}")
        for note in s["notes"]:
            print(f"  note: {note}")
    ok = rep["ok"] and _audit_anchors(args, c.base.rstrip("/") + "/log", c.base)
    sys.exit(EXIT_OK if ok else EXIT_ERROR)


def _audit_anchors(args, log_source: str, registry: str | None) -> bool:
    """With --anchors: check the log's hourly Bitcoin anchors against the current log. True when fine."""
    from . import anchor, mirror
    from .util import iso

    if not getattr(args, "anchors", None):
        return True
    where = args.anchors
    if where == "default":
        if args.source:
            where = args.source.rstrip("/") + "/anchors"
        elif registry and registry.rstrip("/") == brand.DEFAULT_REGISTRY:
            where = brand.ANCHORS_URL
        else:
            sys.exit("say where this registry's anchors are: --anchors URL_OR_FOLDER")
    policy = _log_policy(args)
    try:
        opened = mirror.open_log(mirror.Source(log_source), policy)
        rep = anchor.check(mirror.Source(where).get, policy, opened.tree)
    except (mirror.LogError, anchor.AnchorError, OSError) as exc:
        print(f"anchors: PROBLEM: {exc}")
        return False
    for prob in rep["problems"]:
        print(f"anchors: PROBLEM: {prob}")
    if rep["anchors"]:
        n, when = rep["anchors"], iso(rep["first"]) + (f" to {iso(rep['last'])}" if rep["last"] != rep["first"] else "")
        print(f"anchors: {n} {'checkpoint' if n == 1 else 'checkpoints'}, anchored {when}, "
              f"{'is' if n == 1 else 'are'} still in the log. {rep['bitcoin']} confirmed in Bitcoin, "
              f"{rep['pending']} pending. Check a block with: ots verify FILE.ots")
    elif not rep["problems"]:
        print("anchors: none yet")
    return not rep["problems"]


def cmd_anchor(args):
    from . import anchor

    folder = Path(args.dir)
    if args.check_due:   # 0: due, 3: not due, anything else: something is wrong and must be seen
        sys.exit(EXIT_OK if anchor.due(anchor.load_index(folder), int(time.time()), args.every) else EXIT_ASK)
    args.registry = args.registry_url
    try:
        done = anchor.run(args.registry_url, folder, _log_policy(args), every=args.every, ots=args.ots,
                          force=args.force)
    except anchor.AnchorError as exc:
        sys.exit(f"FAILED: {exc}")
    out(done, True)


def _log_policy(args, origin_hint: str | None = None):
    """The policy to check a log against: --policy FILE, else the pinned one, else pin it from the registry."""
    from . import mirror, note

    if getattr(args, "policy", None):
        return note.Policy.parse(Path(args.policy).read_text())
    registry = (getattr(args, "registry", None) or default_registry()).rstrip("/")
    origin = origin_hint or (registry.split("://", 1)[-1] + "/log")
    pinned = mirror.pinned_policy(origin)
    if pinned:
        return pinned
    print(f"pinning the log key of {registry} on first use (check it against a copy you trust: "
          f"grantstamp log pin --show)", file=sys.stderr)
    return mirror.pin(registry)


def cmd_log_pin(args):
    from . import mirror

    registry = (args.registry or default_registry()).rstrip("/")
    policy = mirror.pin(registry)
    print(policy.text(), end="")
    print(f"pinned for {policy.logs[0].name}", file=sys.stderr)


def cmd_log_show(args):
    from . import mirror

    policy = _log_policy(args)
    where = args.source or ((args.registry or default_registry()).rstrip("/") + "/log")
    opened = mirror.open_log(mirror.Source(where), policy, max_age=args.max_age,
                             last=mirror.last_seen(policy.logs[0].name, policy))
    mirror.remember(opened)
    cp, v = opened.checkpoint, opened.verified
    if args.json:
        out({"origin": cp.origin, "size": cp.size, "root": cp.root.hex(), "cosigned_by": v.cosigned,
             "fresh_at": v.fresh_at, "source": where}, True)
        return
    from .util import iso

    print(f"{cp.origin}: {cp.size} entries, root {cp.root.hex()[:16]}..., checked from {where}")
    if v.cosigned:
        print("cosigned by " + ", ".join(f"{n} ({iso(t)})" for n, t in sorted(v.cosigned.items())))
    else:
        print("no witness cosignatures (the pinned policy asks for none)")


def cmd_mirror(args):
    from . import mirror

    policy = _log_policy(args)
    src = args.source.rstrip("/")
    registry = args.registry_records or (None if args.no_records else (src[:-4] if src.endswith("/log") else None))
    if args.every or args.serve:
        return _mirror_keep(args, policy, src, registry)
    try:
        rep = mirror.pull(mirror.Source(src), args.dest, policy, also=args.also or [], registry=registry,
                          max_age=args.max_age, audit_record=mirror.record_problems)
    except mirror.LogError as exc:
        sys.exit(f"FAILED: {exc}")
    if args.json:
        out(rep, True)
    else:
        print(f"log: {rep['size']} entries (was {rep['before']}), {rep['tiles_written']} new files, checked "
              f"against {policy.logs[0].name}")
        print(f"records: {rep['records']} listed stamps ({rep['records_updated']} updated, "
              f"{rep['records_removed']} removed"
              + (f", {rep['waiting']} newer than the log, for the next run" if rep["waiting"] else "") + ")")
        if rep.get("payloads_written") or rep.get("payloads_missing"):
            print(f"beacons and commitments: {rep['payloads_written']} copied"
                  + (f", {rep['payloads_missing']} to copy on the next run" if rep["payloads_missing"] else ""))
        for prob in rep["problems"]:
            print(f"  PROBLEM, not copied: {prob}")
    sys.exit(EXIT_ERROR if rep["problems"] else EXIT_OK)


def _mirror_keep(args, policy, src, registry):
    """A mirror that stays up to date on this computer, and serves its folder when asked to."""
    from . import keep, mirror

    def one_round() -> str:
        rep = mirror.pull(mirror.Source(src), args.dest, policy, also=args.also or [], registry=registry,
                          max_age=args.max_age, audit_record=mirror.record_problems)
        if rep["problems"]:
            raise mirror.LogError("; ".join(rep["problems"]))
        return (f"mirror: {rep['size']} entries (was {rep['before']}), {rep['records']} listed stamps"
                + (f", {rep['waiting']} newer than the log" if rep["waiting"] else ""))

    try:
        if args.serve:
            host, port = keep.parse_listen(args.serve)
            srv = keep.serve_folder(args.dest, host, port)
            print(f"serving {args.dest} on {host}:{srv.server_address[1]}. A mirror must be reachable from "
                  "the internet: see the page 'Run a mirror or a witness'.", file=sys.stderr)
        keep.every(args.every or 600, one_round)
    except ValueError as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)


def cmd_audit_mirror(args):
    from . import mirror
    from .util import iso

    policy = _log_policy(args)
    try:
        rep = mirror.audit(mirror.Source(args.source), policy, args.stamp, max_age=args.max_age,
                           check_dns=not args.no_dns)
    except mirror.LogError as exc:
        sys.exit(f"FAILED: {exc}")
    if args.json:
        out(rep, True)
        sys.exit(EXIT_OK if rep["ok"] else EXIT_ERROR)
    lg = rep["log"]
    print(f"log: OK, {lg['entries']} entries add up to the checkpoint signed by {rep['origin']}")
    if lg["cosigned_by"]:
        print(f"witnesses: {', '.join(lg['cosigned_by'])}" + (f", fresh as of {iso(lg['fresh_at'])}" if lg["fresh_at"] else ""))
    if lg["extends_last_seen"] is not None:
        print(f"history: extends the {lg['extends_last_seen']} entries this computer saw before")
    for s in rep["stamps"]:
        verdict = "PROBLEM" if s["problems"] else ("OK, signed by the owner" if s["owner_signed"]
                                                    else "OK, but not signed by the owner")
        print(f"{s['stamp']} \"{s['title']}\": {verdict} ({_claims_of(s)})")
        for prob in s["problems"]:
            print(f"  PROBLEM: {prob}")
        for n in s["notes"]:
            print(f"  note: {n}")
    ok = rep["ok"] and _audit_anchors(args, args.source, None)
    sys.exit(EXIT_OK if ok else EXIT_ERROR)


def cmd_witness_keygen(args):
    from . import witness

    private, vkey = witness.new_key(args.name)
    path = Path(args.out)
    if path.exists():
        sys.exit(f"{path} exists; not overwriting a key")
    path.write_text(private + "\n")
    path.chmod(0o600)
    print(vkey)
    print(f"private key written to {path}. Give the line above to the log operator.", file=sys.stderr)


def _witness_parts(args):
    from . import note, witness

    text = os.environ.get("GRANTSTAMP_WITNESS_KEY") or Path(args.key).read_text()
    return witness.load_signer(text), [note.Verifier.from_vkey(v) for v in args.log], witness.State(args.state)


def cmd_witness_serve(args):
    from . import witness

    signer, logs, state = _witness_parts(args)
    print(f"witness {signer.verifier.vkey} for {', '.join(v.name for v in logs)} on {args.host}:{args.port}",
          file=sys.stderr)
    witness.serve(args.host, args.port, logs, state, signer)


def cmd_witness_cosign(args):
    from . import witness

    signer, logs, state = _witness_parts(args)
    try:
        res = witness.cosign_once(args.registry_url, logs, state, signer, submit=not args.no_submit)
    except ValueError as exc:
        sys.exit(f"NOT COSIGNED: {exc}")
    if args.save:
        Path(args.save).write_text(res["cosigned"])
    print(f"cosigned {res['origin']} at {res['size']} entries (from {res['from']})"
          + (", handed to the registry" if res["submitted"] else ""))


def cmd_witness_run(args):
    """A witness that stays on this computer: one pass every so often, until stopped."""
    from . import keep, witness

    signer, logs, state = _witness_parts(args)

    def one_round() -> str:
        res = witness.cosign_once(args.registry_url, logs, state, signer)
        return (f"cosigned {res['origin']} at {res['size']} entries (from {res['from']})"
                + (", handed to the registry" if res["submitted"] else ", not kept by the registry (is this witness in its policy?)"))

    print(f"witness {signer.verifier.vkey} for {', '.join(v.name for v in logs)}, every {args.every} seconds",
          file=sys.stderr)
    try:
        keep.every(args.every, one_round)
    except ValueError as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)


def cmd_trigger(args):
    """Start a mirror or witness workflow on GitHub: once, in a loop, or from this computer's cron."""
    from . import keep

    try:
        if args.set_token:
            path = keep.save_token(_secret("GitHub token (hidden): "), args.token_file)
            print(f"token saved to {path}, readable by you only")
            if not args.repo:
                return
        if not args.repo:
            sys.exit("name the repository: grantstamp trigger OWNER/NAME")
        if args.uninstall:
            keep.crontab(keep.edit_crontab(keep.crontab(), args.repo, None))
            print(f"removed the cron line for {args.repo}")
            return
        token = keep.read_token(args.token_file)
        if not token:
            if not _terminal():
                sys.exit("no GitHub token. Run once by hand: grantstamp trigger --set-token")
            token = _secret("GitHub token (hidden): ").strip()
            path = keep.save_token(token, args.token_file)
            print(f"token saved to {path}, readable by you only", file=sys.stderr)
        workflows = args.workflow or keep.find_workflows(args.repo, token)
        if not workflows:
            sys.exit(f"{args.repo} has no mirror.yml or witness.yml. Name the workflow file with --workflow.")

        def one_round() -> str:
            for w in workflows:
                keep.dispatch(args.repo, w, token, ref=args.ref)
            return f"started {', '.join(workflows)} in {args.repo}"

        if args.install:
            seconds = args.every or 300
            entry = keep.cron_entry(args.repo, workflows, seconds // 60, ref=args.ref, token_file=args.token_file)
            print(one_round())                       # prove the token works before promising a schedule
            keep.crontab(keep.edit_crontab(keep.crontab(), args.repo, entry))
            print(f"cron will start it every {seconds // 60} minutes. Remove with: grantstamp trigger {args.repo} --uninstall")
            if keep.cron_runs() is False:
                print("NOTE: no cron service is running on this computer, so nothing will happen yet. "
                      "On WSL, start it with: sudo service cron start", file=sys.stderr)
        elif args.every:
            keep.every(args.every, one_round)
        else:
            print(one_round())
    except (keep.TriggerError, ValueError) as exc:
        sys.exit(f"FAILED: {exc}")
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)


def cmd_bitcoin_feed(args):
    """Hand a registry the Bitcoin headers it lacks, read here from public sources. It checks each one itself."""
    import httpx

    from . import bitcoin
    from .client import resting_until

    with httpx.Client(timeout=httpx.Timeout(30, connect=10), follow_redirects=True,
                      headers={"User-Agent": "grantstamp-feed"}) as http:
        try:
            said = bitcoin.feed(args.registry_url, http)
        except bitcoin.NoBeacons as exc:
            sys.exit(str(exc))
        except httpx.HTTPStatusError as exc:
            until = resting_until(exc.response)
            if until is not None:
                _resting(until)
            sys.exit(f"the registry refused the headers: {exc.response.status_code} {exc.response.text[:200]}")
    for url, why in said["failed"].items():
        print(f"source {url}: {why}", file=sys.stderr)
    tip = said.get("tip") or {}
    print(f"sent {said['sent']} headers: {said['added']} new, {said['rejected']} left out. "
          f"The registry's newest block is {tip.get('height')}.")
    if len(said["failed"]) == len(bitcoin.SOURCES):
        sys.exit("no source answered")
    # A run that works but leaves the registry hours behind Bitcoin must show, not pass quietly.
    if isinstance(tip.get("time"), int) and time.time() - tip["time"] > bitcoin.STALE:
        sys.exit(f"the registry is behind: its newest block is from "
                 f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(tip['time']))}")


def cmd_witness_submit(args):
    from . import witness

    kept = witness.submit_cosigned(args.registry_url, Path(args.file).read_text())
    print("the registry kept the cosignature" if kept else "the registry did not keep it (is this witness in its policy?)")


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
    print(f"case opened: {res['id']} ({res['status']}). A person at the registry reads every case; you will be "
          "contacted at the address you gave.")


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
    k.add_argument("--role", choices=["owner", "agent", "arbiter"], default="owner")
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
    c.add_argument("--no-recipes", dest="no_recipes", action="store_true",
                   help="skip the fingerprint procedures that owners defined")
    c.add_argument("--exit-code", action="store_true", help="exit 2 on deny, 3 on ask")
    c.add_argument("--json", action="store_true")
    c.add_argument("--via-hosts", action="store_true",
                   help="experimental: answer from the check map on mirrors, verifying everything (needs grantstamp-server)")
    c.add_argument("--host", action="append", help="a mirror to read the check map from (repeatable; the registry is the fallback)")
    c.add_argument("--policy", help="log policy file (default: the pinned one)")
    c.add_argument("--max-age", type=int, default=7200, help="with --via-hosts: oldest witnessed checkpoint accepted, in seconds")
    c.add_argument("--registries", action="store_true",
                   help="experimental (0.7): check against every registry on the signed list, each through its map. "
                        "Run grantstamp registries update first")
    c.add_argument("--allow-partial", dest="allow_partial", action="store_true",
                   help="with --registries: a registry that does not answer does not keep the check from allowing")
    c.add_argument("--own", metavar="URL",
                   help="with --registries: your own registry, which must be on the list. It alone is sent what no "
                        "map holds: image hashes, the features of owners' own procedures, and licences. "
                        "Default: the registry you use, when the list names it")
    c.add_argument("--maps-only", dest="maps_only", action="store_true",
                   help="with --registries: send nothing to any registry. Images then ask unless matched byte for byte")
    c.add_argument("--proofs", metavar="FOLDER",
                   help="with --registries: write each order proof that holds into this folder, as a document that "
                        "grantstamp audit --order checks again")
    c.set_defaults(func=cmd_check)

    o = sub.add_parser("owner", help="owner account").add_subparsers(dest="owner_cmd", required=True)
    oc = o.add_parser("create")
    oc.add_argument("--name", required=True)
    oc.add_argument("--contact", help="private contact, seen by the registry operator only")
    oc.add_argument("--public-contact", dest="public_contact",
                    help="email or https link shown on your stamps, so anyone can reach you")
    oc.add_argument("--accept-terms", dest="accept_terms", action="store_true",
                    help="accept the registry's Terms without being asked")
    orc = o.add_parser("recover", help="lost your owner key? let a new key take over the account, once proven")
    orc.add_argument("owner_id", nargs="?")
    orc.add_argument("--domain", help="prove it with this verified domain (after adding the DNS record shown)")
    orc.add_argument("--status", action="store_true")
    orc.add_argument("--cancel", metavar="RECOVERY", help="cancel a recovery (with your current key)")
    orc.set_defaults(func=cmd_owner_recover)
    ot = o.add_parser("terms", help="read or accept the registry's Terms; needed before stamping")
    ot.add_argument("--accept", action="store_true")
    ot.add_argument("--owner")
    ot.set_defaults(func=cmd_owner_terms)
    oc.add_argument("--url", help="your website, shown publicly with your stamps")
    oc.set_defaults(func=cmd_owner_create)
    octc = o.add_parser("contact", help="set the public contact shown on your stamps")
    octc.add_argument("contact")
    octc.add_argument("--owner")
    octc.set_defaults(func=cmd_owner_contact)
    oex = o.add_parser("export", help="write your stamps and their proofs to one file")
    oex.add_argument("--out", help="the file to write (default: grantstamp-export-<owner>-<date>.json)")
    oex.add_argument("--stamp", action="append", help="only this stamp (repeatable)")
    oex.add_argument("--anchors", help="where the registry's anchors are (default: what its descriptor names)")
    oex.add_argument("--owner")
    oex.set_defaults(func=cmd_owner_export)
    omv = o.add_parser("move", help="move your stamps to another registry, with proof of when they were logged here")
    omv.add_argument("--to", required=True, help="the destination registry, where you hold an account with the same key")
    omv.add_argument("--stamp", action="append", help="only this stamp (repeatable)")
    omv.add_argument("--anchors", help="where this registry's anchors are (default: what its descriptor names)")
    omv.add_argument("--owner")
    omv.set_defaults(func=cmd_owner_move)
    oat = o.add_parser("attestation", help="get this registry's signed statement of who stands behind you, or show one to it")
    oat.add_argument("--out", help="where to save it (default: ~/.grantstamp/attestations/<registry>.jws)")
    oat.add_argument("--present", metavar="FILE", help="show this registry an attestation that another registry signed")
    oat.add_argument("--owner")
    oat.set_defaults(func=cmd_owner_attestation)
    oid_ = o.add_parser("sign-in", aliases=["verify-identity"],
                        help="go on record with a one-time LinkedIn sign-in; needed before stamping")
    oid_.add_argument("--owner")
    oid_.set_defaults(func=cmd_owner_identity)
    opb = o.add_parser("publisher", help="prove you are a software publisher by signing a challenge with "
                                         "your code-signing certificate")
    opb.add_argument("--signed", help="the signed challenge file (.p7); without it, a new challenge is written")
    opb.add_argument("--out", default="grantstamp-challenge.txt")
    opb.add_argument("--owner")
    opb.set_defaults(func=cmd_owner_publisher)
    okk = o.add_parser("keys", help="list the code-signing keys you proved, or withdraw one")
    okk.add_argument("--withdraw", metavar="KEY", help="the key (SHA-256 of its public key) to forget")
    okk.add_argument("--owner")
    okk.add_argument("--json", action="store_true")
    okk.set_defaults(func=cmd_owner_keys)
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

    rp = sub.add_parser("report", help="list the files of a project that may not be its owner's, and why. It sends "
                        "nothing")
    rp.add_argument("path")
    rp.add_argument("--settle", action="store_true", help="ask the questions now. The answers are kept for register")
    rp.add_argument("--answers", metavar="FILE", help="as for register")
    rp.add_argument("--exclude", action="append", help="glob of files to skip (repeatable)")
    rp.add_argument("--no-default-excludes", action="store_true", help="as for register")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_report, leave_out_open=False, dry_run=False)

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
    r.add_argument("--no-default-excludes", action="store_true",
                   help="also register common third-party runtimes, and licence texts and other files many projects carry")
    r.add_argument("--manifest", action="store_true", help="write a signed grantstamp.json into the folder")
    r.add_argument("--unlisted", action="store_true",
                   help="keep the stamp out of search; it still matches checks and has a page")
    r.add_argument("--recipe", action="append",
                   help="also fingerprint with this procedure: a standard name (see `grantstamp recipe list`) "
                        "or your own JSON file (repeatable)")
    r.add_argument("--shared", action="store_true",
                   help="share the content with other owners who use the same policy (default: exclusive)")
    r.add_argument("--answers", metavar="FILE", help="where your answers about files that may not be yours are kept. "
                   "Default: beside the folder, as <folder>.grantstamp-answers.json, or in it when it is a checkout")
    r.add_argument("--leave-out-open", action="store_true", dest="leave_out_open",
                   help="ask nothing, and leave out and list the files of every question that has no answer yet. "
                   "Without it, and without a terminal to ask, such a question stops the registration")
    r.add_argument("--batch", action="store_true", help="ask nothing, though there is a terminal, as in a build job")
    r.add_argument("--no-shipped-list", action="store_true", dest="no_shipped_list",
                   help="do not list in the stamp the files that you ship and said are not yours")
    r.add_argument("--yes", action="store_true",
                   help="do not ask the last question, which shows what will be registered, and what of it other "
                        "stamps hold. Without a terminal, it registers what nobody has looked through, and as a "
                        "co-owner")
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

    lg = sub.add_parser("disclaim", help="let go of files that your stamps claim and that are not yours after all, "
                        "where the registry has that turned on")
    lg.add_argument("file", nargs="*", help="a path, a folder or a pattern as you registered it, a file on this disk, "
                    "or a SHA-256. Without one: the files that others ship too and say are not theirs")
    lg.add_argument("--stamp", metavar="STAMP", help="in this stamp alone, not in all of yours")
    lg.add_argument("--title", metavar="TITLE", help="in the stamps with this title alone, those of one project")
    lg.add_argument("--path", metavar="PROJECT", help="a folder with the files, to find their paths by, on a computer "
                    "that did not register them")
    lg.add_argument("--older", action="store_true", help="also the other contents that earlier stamps have at a path")
    lg.add_argument("--all", action="store_true", help="show also those that you said are yours")
    lg.add_argument("--yes", action="store_true", help="sign without asking once more")
    lg.add_argument("--json", action="store_true", help="only list those that others say are not theirs")
    lg.set_defaults(func=cmd_disclaim)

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

    au.add_argument("--from", dest="source", help="audit from a mirror (URL prefix or folder) instead of the registry")
    au.add_argument("--policy", help="log policy file to check against (default: the pinned one)")
    au.add_argument("--max-age", type=int, help="refuse a checkpoint the witnesses have not cosigned in this many seconds")
    au.add_argument("--anchors", nargs="?", const="default", metavar="URL_OR_FOLDER",
                    help="also check the log's hourly Bitcoin anchors (default: the public log's, or the mirror's)")
    au.add_argument("--order", metavar="FILE",
                    help="check an order proof again (0.7), against the signed list of registries")

    an = sub.add_parser("anchor", help="anchor a log's cosigned checkpoints to Bitcoin, once an hour (for a scheduled job)")
    an.add_argument("registry_url")
    an.add_argument("--dir", required=True, help="the folder that holds the anchors and index.json")
    an.add_argument("--policy", help="log policy file to check the checkpoint against (default: the pinned one)")
    an.add_argument("--every", type=int, default=3600, metavar="SECONDS", help="time between passes (default: 3600)")
    an.add_argument("--ots", default="ots", help="the OpenTimestamps client (pip install opentimestamps-client)")
    an.add_argument("--force", action="store_true", help="run a pass now, even if one ran within the hour")
    an.add_argument("--check-due", action="store_true",
                    help="only say whether a pass is due: exit code 0 if due, 3 if not, 1 on an error")
    an.set_defaults(func=cmd_anchor)

    lg = sub.add_parser("log", help="the registry's transparency log").add_subparsers(dest="log_cmd", required=True)
    lv = lg.add_parser("verify", help="download the whole log from the registry and check its hash chain")
    lv.set_defaults(func=cmd_log_verify)
    lp = lg.add_parser("pin", help="pin the registry's log key and witness policy (trust on first use)")
    lp.set_defaults(func=cmd_log_pin)
    ls_ = lg.add_parser("show", help="check the newest checkpoint and print it")
    ls_.add_argument("--from", dest="source", help="URL prefix or folder that serves the log (default: the registry)")
    ls_.add_argument("--policy")
    ls_.add_argument("--max-age", type=int)
    ls_.add_argument("--json", action="store_true")
    ls_.set_defaults(func=cmd_log_show)

    rg = sub.add_parser("registries", help="the project's signed list of registries that checks go to (0.7)")
    rsub = rg.add_subparsers(dest="registries_cmd", required=True)
    x = rsub.add_parser("update", help="take the newest list from the project's log, through mirrors")
    x.add_argument("--root", help="a root to start from, if this release ships none")
    x.add_argument("--from", dest="places", action="append", metavar="URL",
                   help="a copy of the project's log to read first (a mirror, or a folder)")
    x.add_argument("--json", action="store_true")
    x = rsub.add_parser("show", help="the registries a check goes to, with your own changes")
    x.add_argument("--json", action="store_true")
    x = rsub.add_parser("add", help="add a registry on this machine only")
    x.add_argument("file", help="the registry's entry, as JSON, in the list's form")
    x = rsub.add_parser("drop", help="drop a registry on this machine only")
    x.add_argument("url")
    x = rsub.add_parser("keygen", help="make a key pair, Ed25519 and ML-DSA-65, for a root or a list (keep it offline)")
    x.add_argument("out", help="file for the private key")
    x = rsub.add_parser("sign", help="add your signature to a root or a list")
    x.add_argument("file", help="the document, or a document already signed by others")
    x.add_argument("--key", required=True, help="your key pair file, from keygen")
    x.add_argument("--out", help="write here instead of over the file")
    rg.set_defaults(func=cmd_registries)
    mi = sub.add_parser("mirror", help="copy the log and the listed stamps into a folder any web host can serve")
    mi.add_argument("source", help="where to copy from: the registry's log (https://registry.grantstamp.io/log) or a mirror")
    mi.add_argument("dest", help="folder to create or update")
    mi.add_argument("--also", action="append",
                    help="the mirror's published copy (or another mirror): files that never change are taken from it first")
    mi.add_argument("--registry-records", help="registry URL to fetch changed stamp records from")
    mi.add_argument("--no-records", action="store_true", help="copy only the log")
    mi.add_argument("--policy")
    mi.add_argument("--max-age", type=int)
    mi.add_argument("--json", action="store_true")
    mi.add_argument("--every", type=int, metavar="SECONDS", help="keep running: update again every so many seconds")
    mi.add_argument("--serve", metavar="[HOST:]PORT", help="also serve the folder over HTTP (implies --every 600)")
    mi.set_defaults(func=cmd_mirror)

    tg = sub.add_parser("trigger", help="start a mirror or witness workflow on GitHub: once, in a loop, or from cron")
    tg.add_argument("repo", nargs="?", help="the repository that holds the workflow, as OWNER/NAME")
    tg.add_argument("--workflow", action="append", metavar="FILE",
                    help="workflow file to start (repeatable; default: the repository's mirror.yml or witness.yml)")
    tg.add_argument("--ref", default="main", help="branch to run on (default: main)")
    tg.add_argument("--every", type=int, metavar="SECONDS", help="keep running: start it again every so many seconds")
    tg.add_argument("--install", action="store_true",
                    help="put the schedule in this computer's cron instead (default: every 300 seconds)")
    tg.add_argument("--uninstall", action="store_true", help="take this repository's line out of cron")
    tg.add_argument("--set-token", dest="set_token", action="store_true", help="save a new GitHub token (hidden prompt)")
    tg.add_argument("--token-file", dest="token_file", help="where the token is kept ($GRANTSTAMP_GITHUB_TOKEN wins)")
    tg.set_defaults(func=cmd_trigger)

    bt = sub.add_parser("bitcoin", help="Bitcoin headers for a registry's beacons").add_subparsers(dest="bitcoin_cmd", required=True)
    bf = bt.add_parser("feed", help="hand a registry the Bitcoin headers it lacks (it checks each one itself)")
    bf.add_argument("registry_url")
    bf.set_defaults(func=cmd_bitcoin_feed)

    wi = sub.add_parser("witness", help="run a witness that cosigns the log").add_subparsers(dest="witness_cmd", required=True)
    ws_ = wi.add_parser("submit", help="hand a saved cosigned checkpoint to the registry")
    ws_.add_argument("registry_url")
    ws_.add_argument("file")
    ws_.set_defaults(func=cmd_witness_submit)
    wk = wi.add_parser("keygen", help="make a cosigning key")
    wk.add_argument("name", help="the witness's name, for example example.org/witness")
    wk.add_argument("--out", default="witness.key")
    wk.set_defaults(func=cmd_witness_keygen)
    for name, helptext, func in (("serve", "answer add-checkpoint requests over HTTP (c2sp.org/tlog-witness)", cmd_witness_serve),
                                 ("cosign", "one pass for a scheduled job: fetch, check, cosign, hand in", cmd_witness_cosign),
                                 ("run", "stay on this computer: one pass every so often, until stopped", cmd_witness_run)):
        w = wi.add_parser(name, help=helptext)
        if name == "run":
            w.add_argument("registry_url")
            w.add_argument("--every", type=int, default=300, metavar="SECONDS", help="time between passes (default: 300)")
        elif name == "cosign":
            w.add_argument("registry_url")
            w.add_argument("--no-submit", action="store_true",
                           help="do not hand the cosignature in (save the state elsewhere first, then: witness submit)")
            w.add_argument("--save", help="also write the cosigned checkpoint to this file")
        else:
            w.add_argument("--host", default="127.0.0.1")
            w.add_argument("--port", type=int, default=8087)
        w.add_argument("--key", default="witness.key", help="private key file ($GRANTSTAMP_WITNESS_KEY wins)")
        w.add_argument("--state", default="witness-state.json")
        w.add_argument("--log", action="append", required=True, help="verifier key of a log to witness")
        w.set_defaults(func=func)

    ag = sub.add_parser("agent", help="agent identity").add_subparsers(dest="agent_cmd", required=True)
    agr = ag.add_parser("register")
    agr.add_argument("--name", required=True)
    agr.add_argument("--url", help="your origin; enables Web Bot Auth key-directory discovery")
    agr.add_argument("--contact")
    agr.set_defaults(func=cmd_agent_register)


    ds = sub.add_parser("dispute", help="dispute a stamp")
    ds.add_argument("stamp")
    ds.add_argument("--claimant", required=True)
    ds.add_argument("--contact", required=True)
    ds.add_argument("--reason", required=True)
    ds.add_argument("--evidence", action="append")
    ds.set_defaults(func=cmd_dispute)

    rc = sub.add_parser("recipe", help="fingerprint procedures you define: list, show, test")
    rsub = rc.add_subparsers(dest="recipe_cmd", required=True)
    rsub.add_parser("list", help="the standard procedures")
    x = rsub.add_parser("show", help="print a procedure as JSON")
    x.add_argument("recipe")
    x = rsub.add_parser("test", help="run a procedure on a file and show the items it would fingerprint")
    x.add_argument("recipe")
    x.add_argument("file")
    x.add_argument("--show", type=int, default=15)
    rc.set_defaults(func=cmd_recipe)

    cs = sub.add_parser("case", help="a case's status; for the stamp's owner after a notice, the claim to answer")
    cs.add_argument("case")
    cs.add_argument("--json", action="store_true")
    cs.set_defaults(func=cmd_case)

    ap = sub.add_parser("appeal", help="appeal a decision on one of your stamps, once, within the appeal window")
    ap.add_argument("case")
    ap.add_argument("--statement", required=True)
    ap.add_argument("--evidence", action="append", help="link to supporting material (repeatable)")
    ap.set_defaults(func=cmd_appeal)

    ar = sub.add_parser("arbiter", help="decide cases with an arbiter key (keygen --role arbiter)").add_subparsers(
        dest="arbiter_cmd", required=True)
    ar.add_parser("key", help="print the public key to list in GRANTSTAMP_ARBITER_KEYS").set_defaults(func=cmd_arbiter)
    an_ = ar.add_parser("notice", help="ask a stamp's owner to answer a case by a date")
    an_.add_argument("case")
    an_.add_argument("--sent-to", required=True, help="the address you send the notice to")
    an_.add_argument("--days", type=int, default=14)
    an_.set_defaults(func=cmd_arbiter)
    ad = ar.add_parser("decide", help="decide a case")
    ad.add_argument("case")
    ad.add_argument("status", choices=["upheld", "rejected", "withdrawn"])
    ad.add_argument("--reason", required=True)
    ad.add_argument("--without-notice", action="store_true", help="uphold without a notice, when the owner agrees")
    ad.set_defaults(func=cmd_arbiter)
    aa = ar.add_parser("appeal", help="record an appeal that a claimant sent you")
    aa.add_argument("case")
    aa.add_argument("--statement", required=True)
    aa.add_argument("--evidence", action="append")
    aa.set_defaults(func=cmd_arbiter)
    da = ar.add_parser("decide-appeal", help="decide an appeal. The result is final")
    da.add_argument("case")
    da.add_argument("status", choices=["upheld", "rejected"])
    da.add_argument("--reason", required=True)
    da.set_defaults(func=cmd_arbiter)
    ao = ar.add_parser("origin", help="confirm that exact files of a stamp come from its owner, or withdraw that")
    ao.add_argument("stamp")
    ao.add_argument("--file", action="append", required=True, metavar="SHA256",
                    help="the SHA-256 of a file the stamp claims (repeatable)")
    ao.add_argument("--reason", required=True, help="what you saw that shows where the files come from")
    ao.add_argument("--withdraw", action="store_true", help="take back an earlier confirmation")
    ao.set_defaults(func=cmd_arbiter)

    rs = sub.add_parser("respond", help="answer a notice the registry operator issued on one of your stamps")
    rs.add_argument("case")
    rs.add_argument("--statement", required=True)
    rs.add_argument("--evidence", action="append", help="link to supporting material (repeatable)")
    rs.set_defaults(func=cmd_respond)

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
    asub.add_parser("log-key", help="print the log's verifier key from the stored registry key (compare before pinning)")
    x = asub.add_parser("log-registries", help="put a signed root or list of registries into the log (0.7)")
    x.add_argument("file", help="the signed root or list, as JSON")
    x = asub.add_parser("build-map", help="write and log a new generation of the check map now")
    x.add_argument("--out", help="folder for the map files (default: GRANTSTAMP_MAP_DIR)")
    x = asub.add_parser("rotate-map-key", help="change the token key: copies of older maps stop matching")
    x.add_argument("--out", help="folder for the map files (default: GRANTSTAMP_MAP_DIR)")
    x = asub.add_parser("trust-agent")
    x.add_argument("agent")
    x.add_argument("--level", default="trusted", choices=["registered", "trusted", "blocked"])
    x = asub.add_parser("stamp-status")
    x.add_argument("stamp")
    x.add_argument("status", choices=["active", "conflict", "suspended", "withdrawn"])
    x = asub.add_parser("verify-identity", help="record an identity you checked by hand")
    x.add_argument("owner")
    x.add_argument("--name", required=True, help="the person or organisation, as it will be published")
    x.add_argument("--profile", help="public https profile or website")
    x.add_argument("--note", default="reviewed by the operator")
    x = asub.add_parser("notice", help="after judging a case has merit: ask the stamp's owner to answer")
    x.add_argument("dispute")
    x.add_argument("--days", type=int, help="days to answer (default: GRANTSTAMP_NOTICE_DAYS where you run this, or 14)")
    x.add_argument("--sent-to", dest="sent_to", required=True, help="the address you send the notice to")
    x = asub.add_parser("queue", help="what is waiting for you: new cases, notices due, answers, lapses")
    x = asub.add_parser("export-owner", help="everything held about one owner, for an access request")
    x.add_argument("owner")
    x = asub.add_parser("erase-identity", help="delete an owner's identity records (deletion request)")
    x.add_argument("owner")
    x.add_argument("--provider", choices=["linkedin", "operator", "publisher"])
    x = asub.add_parser("withdraw-key", help="forget a code-signing key an owner proved, to settle one that two "
                                             "accounts proved")
    x.add_argument("owner")
    x.add_argument("key", help="the SHA-256 of the key's public key")
    x.add_argument("--note", required=True, help="why: what you checked")
    x = asub.add_parser("purge-stamp", help="suspend a stamp and delete its fingerprints")
    x.add_argument("stamp")
    x.add_argument("--note", default="")
    x = asub.add_parser("owner-status", help="suspend an owner: no more changes, out of search (stamps still match)")
    x.add_argument("owner")
    x.add_argument("status", choices=["active", "suspended"])
    x = asub.add_parser("approve-recovery", help="after checking who asks: let a new key take over an owner account")
    x.add_argument("recovery")
    x.add_argument("--note", required=True, help="what you checked")
    x.add_argument("--days", type=int, help="waiting period (default GRANTSTAMP_RECOVERY_DAYS or 7)")
    x = asub.add_parser("agent-limit", help="give one agent its own rate limit (requests a minute; 0 = its class's)")
    x.add_argument("agent")
    x.add_argument("per_minute", type=int)
    x = asub.add_parser("owner-edit", help="correct an owner's chosen name, website or private contact")
    x.add_argument("owner")
    x.add_argument("--name")
    x.add_argument("--url")
    x.add_argument("--contact", help="the private contact")
    x = asub.add_parser("disputes")
    x.add_argument("--status", default="open")
    x = asub.add_parser("resolve")
    x.add_argument("dispute")
    x.add_argument("status", choices=["upheld", "rejected", "withdrawn"])
    x.add_argument("--note", required=True)
    x.add_argument("--without-notice", dest="without_notice", action="store_true",
                   help="uphold without an answered or lapsed notice, for example when the owner agrees")
    x.add_argument("--reopen", action="store_true", help="change a case that was already decided")
    x = asub.add_parser("drop-stored-key", help="delete the copy of the registry key that the database holds, once "
                                                "GRANTSTAMP_REGISTRY_KEY gives it, so a copy of the database cannot "
                                                "open what is sealed")
    x.add_argument("--different", action="store_true",
                   help="also when the stored key is not the one GRANTSTAMP_REGISTRY_KEY gives. Keep a copy first")
    asub.add_parser("stats")
    ad.set_defaults(func=cmd_admin)
    return p


RESTING = 75   # EX_TEMPFAIL: the registry rests to stay within its free plan. Try again when it opens.


def _resting(until: int, part: bool = False) -> None:
    """``part``: a registration stopped halfway, as said above, so something was done, and a job that ran it again
    would register a second stamp (sixteenth review of 0.7.8)."""
    at = time.strftime("%H:%M", time.gmtime(until))
    print(f"The registry is resting to stay within its database's free plan. It opens again at {at} UTC." + (
        "" if part else " Nothing was done. A job can leave this to its next run."), file=sys.stderr)
    sys.exit(1 if part else RESTING)


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    import httpx

    from .client import RegistryError, resting_until
    from .util import AnswersError

    for stream in (sys.stdout, sys.stderr):   # a name that the terminal's letters cannot show stops no command
        try:
            stream.reconfigure(errors="replace")   # type: ignore[union-attr]
        except (AttributeError, ValueError):   # a stream that a program put in its place
            pass
    try:
        args.func(args)
    except AnswersError as exc:
        sys.exit(str(exc))
    except RegistryError as exc:
        if exc.resting:
            _resting(exc.resting, bool(exc.part))
        sys.exit(f"registry error {exc.status}: {_in_words(exc.detail)}")
    except BrokenPipeError:   # whoever read the output has gone, as `head` does. Nothing more can be said there
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
    except httpx.HTTPStatusError as exc:
        until = resting_until(exc.response)
        if until:
            _resting(until)
        raise
    except httpx.TransportError as exc:   # with no traceback, which says nothing more (0.7.8)
        sys.exit(f"the registry could not be reached, or its answer was lost: {exc or type(exc).__name__}")
    except FileNotFoundError as exc:
        sys.exit(f"not found: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
