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

    from .app import create_app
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
    uvicorn.run(create_app(s), host=args.host, port=args.port, log_level="info", proxy_headers=True,
                forwarded_allow_ips="*")


def admin(args) -> None:
    from . import admin as ops
    from .config import Settings

    store = ops.open_store(args.db or Settings.from_env().db_url)
    if args.admin_cmd == "verify-domain":
        res: Any = ops.verify_domain(store, args.owner, args.domain, args.note)
    elif args.admin_cmd == "trust-agent":
        res = ops.trust_agent(store, args.agent, args.level)
    elif args.admin_cmd == "stamp-status":
        res = ops.set_stamp_status(store, args.stamp, args.status)
    elif args.admin_cmd == "purge-stamp":
        res = ops.purge_stamp(store, args.stamp, args.note)
    elif args.admin_cmd == "owner-status":
        res = ops.set_owner_status(store, args.owner, args.status)
    elif args.admin_cmd == "disputes":
        res = ops.list_disputes(store, args.status)
    elif args.admin_cmd == "resolve":
        res = ops.resolve_dispute(store, args.dispute, args.status, args.note)
    else:
        res = store.stats()
    print(json.dumps(res, indent=2, sort_keys=True, default=str))
