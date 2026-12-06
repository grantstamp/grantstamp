# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The rules that turn one match into a decision (0.3), shared by the registry's own check and by a check through
maps (0.7), so that both answer alike.

A match below medium decides nothing. Otherwise the owner's policy decides, unlocked by a licence or an accepted
purpose, and then softened:
  - files signed by a publisher that the stamp's owner has not proven to be, when the stamp's own files were not
    signed by the owner either: the owner may not be entitled to allow or forbid anything, so it asks
  - a stamp under review after a notice: a deny asks
  - a medium match: only a high or exact match can deny, so a deny asks
A stamp held by the proven publisher outranks one softened only for that publisher's signatures.
"""

from __future__ import annotations

from typing import Any, Iterable

from grantstamp.policy import evaluate

from .matching import RANK


def decide(band: str, policy: dict[str, Any], use: str, *, purpose: str | None = None,
           licensed_uses: Iterable[str] = (), owner_self: bool = False, unproven: Iterable[str] = (),
           signed_by_owner: bool = False, under_review: bool = False) -> dict[str, Any]:
    """The decision for one match. unproven: publishers that sign the caller's matched files and that the stamp's
    owner has not proven to be, empty when the owner proved any of them. signed_by_owner: the stamp's own files
    were signed by a publisher its owner proved to be."""
    if RANK[band] < RANK["medium"]:
        return {"action": "none", "via": "evidence", "use": use}
    decision = evaluate(policy, use, purpose=purpose, licensed_uses=set(licensed_uses))
    if owner_self:
        decision = {k: v for k, v in decision.items() if k != "purpose_covers_use"}
        return {**decision, "action": "allow", "via": "owner"}
    if list(unproven) and not signed_by_owner and decision["action"] != "none":
        # someone else's signed file: the stamp's owner may not be entitled to allow or forbid anything
        return {**decision, "action": "ask", "via": "publisher", "owner_action": decision["action"]}
    if under_review and decision["action"] == "deny":
        return {**decision, "action": "ask", "via": "case", "owner_action": "deny"}
    if band == "medium" and decision["action"] == "deny":
        # evidence-proportional: only high/exact matches can produce a hard deny
        return {**decision, "action": "ask", "via": "evidence", "owner_action": "deny"}
    return decision


def outranked(item: dict[str, Any], proven_signers: set[str]) -> bool:
    """A match softened only because a publisher signs the files, when another matching stamp's owner has proven
    to be every one of those publishers: the proven publisher's stamp outranks it. A softened match about some
    other publisher's files still counts."""
    signed_by = (item.get("publisher_mismatch") or {}).get("file_signed_by") or ["?"]
    return item["decision"].get("via") == "publisher" and set(signed_by) <= proven_signers
