# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Server-side commands, called by ``grantstamp serve`` and ``grantstamp admin``.

The argument parsing lives in the client CLI (``grantstamp.cli``) so there is a
single command; the work happens here.
"""

from __future__ import annotations

import json
from typing import Any


def serve(args) -> None:
    import uvicorn

    from .app import server_app
    from .config import Settings

    s = Settings.from_env()
    if args.db:
        s.db_url = args.db
    if args.public_url:
        s.public_url = args.public_url.rstrip("/")
    elif s.public_url.startswith("http://localhost"):
        s.public_url = f"http://{'localhost' if args.host in ('0.0.0.0', '127.0.0.1') else args.host}:{args.port}"
    if args.dev:
        s.dev = True
    # no access log: it would write every caller's address and path to the host's logs. The app is made once uvicorn has
    # set up its log, which shows what the app says at its start (0.7.8)
    uvicorn.run(lambda: server_app(s), factory=True, host=args.host, port=args.port, log_level="info",
                proxy_headers=True, forwarded_allow_ips="*", access_log=False)


def admin(args) -> None:
    from . import admin as ops
    from .atrest import SealError
    from .config import Settings
    from .store import NoRegistryKey

    env = Settings.from_env()
    store = ops.open_store(args.db or env.db_url, env.registry_key_pem)
    try:
        store.at_rest()   # the registry's own key, or stop here, before anything is sealed with another
    except (SealError, NoRegistryKey) as exc:
        raise SystemExit(f"grantstamp admin: {exc}") from exc
    if args.admin_cmd == "verify-domain":
        res: Any = ops.verify_domain(store, args.owner, args.domain, args.note)
    elif args.admin_cmd == "trust-agent":
        res = ops.trust_agent(store, args.agent, args.level)
    elif args.admin_cmd == "stamp-status":
        res = ops.set_stamp_status(store, args.stamp, args.status)
    elif args.admin_cmd == "verify-identity":
        res = ops.verify_identity(store, args.owner, args.name, args.profile, args.note)
    elif args.admin_cmd == "notice":
        env = Settings.from_env()
        res = ops.issue_notice(store, args.dispute, args.days or env.notice_days, args.sent_to or "",
                               require_signed=bool(env.arbiter_keys.strip() or store.arbiters_required()))
    elif args.admin_cmd == "purge-stamp":
        res = ops.purge_stamp(store, args.stamp, args.note)
    elif args.admin_cmd == "owner-status":
        res = ops.set_owner_status(store, args.owner, args.status)
    elif args.admin_cmd == "disputes":
        res = ops.list_disputes(store, args.status)
    elif args.admin_cmd == "resolve":
        res = ops.resolve_dispute(store, args.dispute, args.status, args.note,
                                  without_notice=args.without_notice, reopen=args.reopen,
                                  require_signed=bool(Settings.from_env().arbiter_keys.strip() or store.arbiters_required()),
                                  appeal_days=Settings.from_env().appeal_days)
    elif args.admin_cmd == "queue":
        res = ops.queue(store)
    elif args.admin_cmd in ("build-map", "rotate-map-key"):
        res = ops.map_command(store, Settings.from_env(), args.admin_cmd, getattr(args, "out", None))
    elif args.admin_cmd == "log-key":
        res = ops.log_key(store, Settings.from_env())
    elif args.admin_cmd == "export-owner":
        res = ops.export_owner(store, args.owner)
    elif args.admin_cmd == "erase-identity":
        res = ops.erase_identity(store, args.owner, args.provider)
    elif args.admin_cmd == "withdraw-key":
        res = ops.withdraw_key(store, args.owner, args.key, args.note)
    elif args.admin_cmd == "approve-recovery":
        res = ops.approve_recovery(store, args.recovery, args.note, days=args.days)
    elif args.admin_cmd == "agent-limit":
        res = ops.set_agent_limit(store, args.agent, args.per_minute)
    elif args.admin_cmd == "drop-stored-key":
        res = ops.drop_stored_key(store, env, different=args.different)
    elif args.admin_cmd == "log-registries":
        from pathlib import Path as Path_   # under its own name: an import here would hide the module's own

        try:
            envelope = json.loads(Path_(args.file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"grantstamp admin log-registries: cannot read {args.file}: {exc}") from exc
        res = ops.log_registries(store, envelope)
    elif args.admin_cmd == "owner-edit":
        res = ops.edit_owner(store, args.owner, name=args.name, url=args.url, contact=args.contact)
    else:
        res = store.stats()
    print(json.dumps(res, indent=2, sort_keys=True, default=str))
