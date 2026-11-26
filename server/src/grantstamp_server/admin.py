# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Operator actions that run directly against the registry database.

These are deliberately not HTTP endpoints: the operator runs them on the
server (``grantstamp admin ...``). Every change is written to the transparency log.
"""

from __future__ import annotations

from typing import Any

from .db import Database
from .store import Store


def open_store(db_url: str) -> Store:
    return Store(Database(db_url))


def verify_domain(store: Store, owner_id: str, domain: str, note: str = "manual") -> dict[str, Any]:
    if not store.owner(owner_id):
        raise SystemExit(f"no such owner {owner_id}")
    row = store.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (owner_id, domain))
    if not row:
        store.domain_challenge(owner_id, domain, "manual")
    store.mark_domain_verified(owner_id, domain, f"operator:{note}")
    return store.owner_public(owner_id) or {}


def trust_agent(store: Store, agent_id: str, trust: str = "trusted") -> dict[str, Any]:
    if trust not in ("registered", "trusted", "blocked"):
        raise SystemExit("trust must be registered, trusted or blocked")
    if not store.agent(agent_id):
        raise SystemExit(f"no such agent {agent_id}")
    store.set_agent_trust(agent_id, trust)
    return store.agent(agent_id) or {}


def set_stamp_status(store: Store, stamp_id: str, status: str) -> dict[str, Any]:
    if status not in ("active", "conflict", "suspended", "withdrawn"):
        raise SystemExit("status must be active, conflict, suspended or withdrawn")
    if not store.stamp(stamp_id):
        raise SystemExit(f"no such stamp {stamp_id}")
    store.set_stamp_status(stamp_id, status)
    return store.stamp_public(stamp_id) or {}


def purge_stamp(store: Store, stamp_id: str, note: str = "") -> dict[str, Any]:
    """Suspend a stamp and delete its fingerprints, to free the space a junk registration took."""
    if not store.stamp(stamp_id):
        raise SystemExit(f"no such stamp {stamp_id}")
    with store.db.transaction():
        store.set_stamp_status(stamp_id, "suspended")
        store.purge_files(stamp_id)
        store.db.execute("UPDATE stamps SET files = 0, bytes = 0 WHERE id = ?", (stamp_id,))
        store.log_append("stamp.purged", stamp_id, {"note": note})
    return store.stamp_public(stamp_id) or {}


def set_owner_status(store: Store, owner_id: str, status: str) -> dict[str, Any]:
    if status not in ("active", "suspended"):
        raise SystemExit("status must be active or suspended")
    store.db.execute("UPDATE owners SET status = ? WHERE id = ?", (status, owner_id))
    store.log_append("owner.status", owner_id, {"status": status})
    return store.owner_public(owner_id) or {}


def resolve_dispute(store: Store, dispute_id: str, status: str, resolution: str) -> dict[str, Any]:
    if status not in ("upheld", "rejected", "withdrawn"):
        raise SystemExit("status must be upheld, rejected or withdrawn")
    if not store.dispute(dispute_id):
        raise SystemExit(f"no such dispute {dispute_id}")
    store.resolve_dispute(dispute_id, status, resolution)
    return store.dispute(dispute_id) or {}


def list_disputes(store: Store, status: str = "open") -> list[dict[str, Any]]:
    return store.db.query("SELECT * FROM disputes WHERE status = ? ORDER BY created", (status,))
