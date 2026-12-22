# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The rules that turn one match into a decision (0.3), shared by the registry's own check and by a check through
maps (0.7), so that both answer alike.

A match below medium decides nothing. Otherwise the owner's policy decides, unlocked by a licence or an accepted
purpose, and then softened (docs/design/0.7.2-origin.md):
  - files signed by a key that the stamp's owner has not proven, when no matched file shows origin: the file names
    someone else as its publisher, so the owner's word is not enough to allow or forbid anything, and it asks
  - a stamp under review after a notice: a deny asks
  - a medium match: only a high or exact match can deny, so a deny asks
  - no origin shown: a deny asks. Origin is shown by a matched file signed with a key the owner proved, or by an
    exact copy of a file whose origin an arbiter confirmed
  - no origin shown, on files that another owner registered as signed with a key it proved (signed-only files),
    while the copy checked is not signed with it: an allow asks. Who the content belongs to is in dispute
A stamp whose owner proved the keys that sign the files outranks one softened only for those signatures.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from grantstamp.policy import evaluate

from .matching import RANK


def origin_of(evidence: dict[str, Any], signers: dict[int, str], keys: Iterable[str]) -> tuple[str | None, list[str]]:
    """How a match shows origin, and the keys that sign its files without giving it.

    evidence: the match's evidence (strong_idx, confirmed_idx). signers: the key that signs each of the caller's
    files, as the caller reported it, by the file's place in the bundle. keys: the keys the stamp's owner proved,
    that no other owner proved. Returns ("key" | "arbiter" | None, foreign keys). Only files that match at medium or
    above count, so a third-party file elsewhere in a folder speaks for nothing."""
    owned = set(keys)
    strong = [i for i in evidence.get("strong_idx", []) if i in signers] if signers else []
    foreign = sorted({signers[i] for i in strong if signers[i] not in owned})
    if any(signers[i] in owned for i in strong):
        return "key", foreign
    if evidence.get("confirmed_idx"):
        return "arbiter", foreign
    return None, foreign


def decide(band: str, policy: dict[str, Any], use: str, *, purpose: str | None = None,
           licensed_uses: Iterable[str] = (), owner_self: bool = False, origin: str | None = None,
           foreign: Iterable[str] = (), under_review: bool = False, contested: bool = False) -> dict[str, Any]:
    """The decision for one match. origin: how the match shows that its content comes from the stamp's owner, as
    origin_of() found it. foreign: keys that sign the caller's matched files and that the owner has not proven.
    contested: another owner's signed-only files match the same files, and the copy is not signed with their key."""
    if RANK[band] < RANK["medium"]:
        return {"action": "none", "via": "evidence", "use": use, "origin": origin}
    decision = {**evaluate(policy, use, purpose=purpose, licensed_uses=set(licensed_uses)), "origin": origin}
    if owner_self:
        decision = {k: v for k, v in decision.items() if k != "purpose_covers_use"}
        return {**decision, "action": "allow", "via": "owner"}
    if list(foreign) and not origin and decision["action"] != "none":
        # someone else's signed file: the stamp's owner may not be entitled to allow or forbid anything
        return {**decision, "action": "ask", "via": "publisher", "owner_action": decision["action"]}
    if under_review and decision["action"] == "deny":
        return {**decision, "action": "ask", "via": "case", "owner_action": "deny"}
    if band == "medium" and decision["action"] == "deny":
        # evidence-proportional: only high/exact matches can produce a hard deny
        return {**decision, "action": "ask", "via": "evidence", "owner_action": "deny"}
    if decision["action"] == "deny" and not origin:
        # a claim alone cannot forbid: nothing ties the files checked to the owner (0.7.2)
        return {**decision, "action": "ask", "via": "origin", "owner_action": "deny"}
    if decision["action"] == "allow" and not origin and contested:
        # nor permit, when someone who proved a key says these files are theirs: the content is in dispute (0.7.2)
        return {**decision, "action": "ask", "via": "contested", "owner_action": "allow", "owner_via": decision["via"]}
    return decision


def in_dispute(result: Mapping[str, Any], keys_of: Any) -> bool:
    """Whether a match's files are in dispute: another owner registered their very bytes as signed-only, and still
    holds that key alone (keys_of(owner) gives the keys an owner holds alone). A copy the key signed, or the exact
    bytes read by a client that found no such signature, were already left out by matching. A dispute a check map
    names has no owner: the registry checked the key's standing when it made the map."""
    return any(o is None or k in keys_of(o) for pairs in result.get("disputes", {}).values() for o, k in pairs)


def outranked(item: dict[str, Any], proven_keys: set[str]) -> bool:
    """A match softened only because keys its owner has not proven sign the files, when another matching stamp's
    owner proved every one of those keys: the proven owner's stamp outranks it. A softened match about some other
    key still counts."""
    keys = (item.get("publisher_mismatch") or {}).get("keys") or ["?"]
    return item["decision"].get("via") == "publisher" and set(keys) <= proven_keys

