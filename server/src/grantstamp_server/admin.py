# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Operator actions that run directly against the registry database.

These are deliberately not HTTP endpoints: the operator runs them on the
server (``grantstamp admin ...``). Every change is written to the transparency log.
"""

from __future__ import annotations

import json
from functools import wraps
from typing import Any, Callable

from .db import Database
from .store import LOG_LOCK, Store


def open_store(db_url: str, registry_key_pem: str | None = None) -> Store:
    """The registry's database, with the registry key the registry runs with, so that what the registry sealed
    opens here too. It never makes a key of its own."""
    return Store(Database(db_url), registry_key_pem, make_key=False)


def _in_one_step(change: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """A change that reads and writes in one transaction, so all of it happens or none. A change of a case holds the
    case. Otherwise an owner's answer could be overwritten by a decision made without it, or the other way round
    (0.7.8)."""
    @wraps(change)
    def run(store: Store, *args: Any, **kw: Any) -> dict[str, Any]:
        with store.db.transaction():
            return change(store, *args, **kw)
    return run


@_in_one_step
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
    return store.agent(agent_id, private=True) or {}


def approve_recovery(store: Store, recovery_id: str, note: str, *, days: int | None = None) -> dict[str, Any]:
    """After checking by hand that the person asking is the owner: let the new key take over the account.
    It takes effect after the waiting period (GRANTSTAMP_RECOVERY_DAYS, or ``days``; 0 = at the next sweep)."""
    import os

    rec = store.recovery(recovery_id)
    if not rec:
        raise SystemExit(f"no such recovery {recovery_id}")
    if rec["status"] != "pending":
        raise SystemExit(f"recovery {recovery_id} is {rec['status']}")
    if not note.strip():
        raise SystemExit("say what you checked: --note \"...\"")
    wait = days if days is not None else int(os.environ.get("GRANTSTAMP_RECOVERY_DAYS") or 7)
    out = store.approve_recovery(recovery_id, "operator", max(0, wait), note.strip())
    if out is None:
        raise SystemExit(f"recovery {recovery_id} was cancelled, or its new key was registered for another account")
    return {k: v for k, v in out.items() if k != "jwk"}


def set_agent_limit(store: Store, agent_id: str, per_minute: int) -> dict[str, Any]:
    """Give one agent (an AI provider, say) its own rate limit, in requests a minute. 0 returns it to its class's.
    Running servers pick the change up within a minute."""
    if not store.agent(agent_id):
        raise SystemExit(f"no such agent {agent_id}")
    if per_minute < 0 or per_minute > 1_000_000:
        raise SystemExit("the limit must be between 0 and 1,000,000 requests a minute")
    store.set_agent_limit(agent_id, per_minute)
    return store.agent(agent_id, private=True) or {}


@_in_one_step
def set_stamp_status(store: Store, stamp_id: str, status: str) -> dict[str, Any]:
    if status not in ("active", "conflict", "suspended", "withdrawn"):
        raise SystemExit("status must be active, conflict, suspended or withdrawn")
    if not store.stamp(stamp_id):
        raise SystemExit(f"no such stamp {stamp_id}")
    store.set_stamp_status(stamp_id, status, cause={"by": "operator"})
    if status != "suspended":   # the operator decided anew: what its owner took out of it is free again (0.7.10)
        store.unbar(stamp_id)
    return store.stamp_public(stamp_id) or {}


def purge_stamp(store: Store, stamp_id: str, note: str = "") -> dict[str, Any]:
    """Suspend a stamp and delete its fingerprints, to free the space a junk registration took. One that its owner
    withdrew stays so. Which files a stamp let go of stays too, and counts no more, so that what its owner signed
    holds for their later releases (0.7.10, the short look)."""
    if not store.stamp(stamp_id):
        raise SystemExit(f"no such stamp {stamp_id}")
    with store.db.transaction():
        store.hold_lists()
        if store.stamp(stamp_id)["status"] != "withdrawn":   # type: ignore[index]
            store.set_stamp_status(stamp_id, "suspended", cause={"by": "operator", "purged": True})
        store.purge_files(stamp_id)
        store.db.execute("UPDATE stamps SET files = 0, bytes = 0 WHERE id = ?", (stamp_id,))
        store.log_append("stamp.purged", stamp_id, {"note": note})
    return store.stamp_public(stamp_id) or {}


def verify_identity(store: Store, owner_id: str, name: str, profile_url: str | None = None,
                    note: str = "reviewed by the operator") -> dict[str, Any]:
    """Record an identity the operator checked by hand, for owners who cannot verify through a provider."""
    if not store.owner(owner_id):
        raise SystemExit(f"no such owner {owner_id}")
    store.set_identity(owner_id, "operator", owner_id, name, profile_url, ["IDENTITY"], note)
    return store.owner_public(owner_id) or {}


def case_policy_url() -> str:
    """The registry's case policy: GRANTSTAMP_CASE_POLICY_URL, or the page its own site serves."""
    import os

    own = os.environ.get("GRANTSTAMP_CASE_POLICY_URL")
    base = (os.environ.get("GRANTSTAMP_PUBLIC_URL") or "https://registry.grantstamp.io").rstrip("/")
    return own or f"{base}/docs/latest/case-policy.html"


def _cause(case_id: str, signed: tuple[str, str] | None) -> dict[str, Any]:
    """What a stamp's status change cites in the log: the case, and the arbiter's statement when signed."""
    from grantstamp.util import sha256_hex

    return {"case": case_id, **({"statement": "sha256:" + sha256_hex(signed[1].encode())} if signed else {})}


UNSIGNED = ("this registry lists arbiters, so notices and decisions must be signed by one of them: "
            "use grantstamp arbiter notice or grantstamp arbiter decide")


@_in_one_step
def issue_notice(store: Store, dispute_id: str, days: int = 14, sent_to: str = "", *,
                 signed: tuple[str, str] | None = None, require_signed: bool = False) -> dict[str, Any]:
    """After judging that a case has merit: formally ask the stamp's owner to answer within ``days``.

    ``sent_to`` is where you sent (or will now send) the notice. It is required: a notice the owner was
    never sent must not be able to suspend their stamp. The result includes an email ready to send."""
    from grantstamp.util import iso

    d = store.dispute(dispute_id, hold=True)
    if not d:
        raise SystemExit(f"no such case {dispute_id}")
    if d["status"] not in ("open", "answered"):
        raise SystemExit(f"case is {d['status']}. Only open or answered cases can be noticed")
    if require_signed and not signed:
        raise SystemExit(UNSIGNED)
    if not sent_to.strip():
        raise SystemExit("say where you send the notice: --sent-to <the owner's address>")
    stamp = store.stamp(d["stamp_id"]) or {}
    d = store.issue_notice(dispute_id, days, sent_to.strip(), signed)
    store.create_alert(stamp["owner_id"], d["stamp_id"], "notice",
                       {"case": dispute_id, "respond_by": d["respond_by"],
                        "read": f"grantstamp case {dispute_id}",
                        "answer": f"grantstamp respond {dispute_id} --statement \"...\" --evidence <link>"})
    owner = store.owner(stamp["owner_id"]) or {}
    due = (iso(d["respond_by"]) or "")[:10]
    email = (f"Subject: Notice about your Grantstamp stamp {d['stamp_id']} (case {dispute_id})\n\n"
             f"The registry has received a case about your stamp \"{stamp.get('title')}\" ({d['stamp_id']}) and judged "
             f"that it needs your answer.\n\nRead the claim with:   grantstamp case {dispute_id}\n"
             f"Answer it with:       grantstamp respond {dispute_id} --statement \"...\" --evidence <link>\n\n"
             f"Please answer by {due} (UTC). If there is no answer by then, the stamp is suspended. If you answer, "
             "a person reads both sides: the stamp is suspended only if the claimant has shown proof and you have "
             f"not. Until then your stamp shows \"Under review\".\n\nCase policy: {case_policy_url()}\n")
    return {"case": dispute_id, "stamp": d["stamp_id"], "respond_by": d["respond_by"], "sent_to": sent_to.strip(),
            "owner_contacts": {"public_contact": owner.get("public_contact"), "contact": owner.get("contact")},
            "email": email}



@_in_one_step
def record_appeal(store: Store, dispute_id: str, by: str, statement: str, evidence: list[str], *,
                  appeal_days: int = 30, signed: tuple[str, str] | None = None) -> dict[str, Any]:
    """The side that lost may appeal a decision once, within ``appeal_days``: the owner an upheld or lapsed
    case, the claimant a rejected one. The decision stays in effect until the appeal is decided. The stamp's
    owner appeals with their key, a claimant through an arbiter."""
    from grantstamp.util import now

    if by not in ("owner", "claimant"):
        raise SystemExit("an appeal is made by the owner or the claimant")
    d = store.dispute(dispute_id, hold=True)
    if not d:
        raise SystemExit(f"no such case {dispute_id}")
    if d.get("appeal"):
        raise SystemExit(f"case {dispute_id} was appealed already. A case can be appealed once")
    if d["status"] not in ("upheld", "rejected", "lapsed"):
        raise SystemExit(f"case {dispute_id} is {d['status']}: only a decided case can be appealed")
    if (by == "owner") != (d["status"] in ("upheld", "lapsed")):
        raise SystemExit(f"case {dispute_id} was decided for the {by}: only the side that lost can appeal")
    if now() > int(d["resolved"] or 0) + appeal_days * 86400:
        raise SystemExit(f"the {appeal_days} days to appeal case {dispute_id} have passed")
    statement = statement.strip()
    if not 1 <= len(statement) <= 8000:
        raise SystemExit("an appeal needs a statement of up to 8000 characters")
    appeal = {"by": by, "from": d["status"], "statement": statement,
              "evidence": [str(x)[:500] for x in evidence][:20], "at": now()}
    if signed:
        appeal["recorded_by"] = signed[0]
    stamp = store.stamp(d["stamp_id"]) or {}
    with store.db.transaction():
        store.record_appeal(dispute_id, appeal, signed)
        if stamp and by == "claimant":
            store.create_alert(stamp["owner_id"], d["stamp_id"], "appealed",
                               {"case": dispute_id, "detail": "The claimant appealed the decision. It stays in "
                                                              "effect until an arbiter decides the appeal."})
    return store.dispute(dispute_id) or {}


@_in_one_step
def decide_appeal(store: Store, dispute_id: str, status: str, resolution: str, *,
                  signed: tuple[str, str] | None = None, arbiters: int = 0) -> dict[str, Any]:
    """Decide an appeal. The result is final. Where more than one arbiter is listed, the one who decided
    the case cannot decide its appeal."""
    from grantstamp.crypto import jws_decode_unverified

    if status not in ("upheld", "rejected"):
        raise SystemExit("an appeal ends upheld or rejected")
    d = store.dispute(dispute_id, hold=True)
    if not d:
        raise SystemExit(f"no such case {dispute_id}")
    if d["status"] != "appealed":
        raise SystemExit(f"case {dispute_id} is {d['status']}: there is no appeal to decide")
    if arbiters > 1 and signed and d.get("decision_jws") and \
            jws_decode_unverified(d["decision_jws"])[0].get("kid") == signed[0]:
        raise SystemExit("the arbiter who decided this case cannot decide its appeal: another arbiter must")
    before = json.loads(d["appeal"])["from"]
    stamp = store.stamp(d["stamp_id"]) or {}
    with store.db.transaction():
        store.decide_appeal(dispute_id, status, resolution, signed)
        if status == "upheld" and stamp.get("status") in ("active", "conflict"):
            store.set_stamp_status(d["stamp_id"], "suspended", cause=_cause(dispute_id, signed))
        note = None
        if status == "rejected" and before in ("upheld", "lapsed"):
            if store.suspended_by_a_case(d["stamp_id"]) and not store.other_suspending_cases(d["stamp_id"], dispute_id):
                store.set_stamp_status(d["stamp_id"], "active", cause=_cause(dispute_id, signed))
            elif (store.stamp(d["stamp_id"]) or {}).get("status") == "suspended":
                note = ("The stamp stays suspended: another case, or the registry operator, keeps it so. The operator "
                        "checks why before restoring it.")
        if stamp:
            store.create_alert(stamp["owner_id"], d["stamp_id"], "appeal_decided",
                               {"case": dispute_id, "status": status, "note": resolution})
    out = store.dispute(dispute_id) or {}
    return {**out, "note": note} if note else out


@_in_one_step
def set_owner_status(store: Store, owner_id: str, status: str) -> dict[str, Any]:
    """A suspended owner cannot register or change stamps, and their stamps leave search. Their stamps keep
    matching until each is suspended with `stamp-status`."""
    if status not in ("active", "suspended"):
        raise SystemExit("status must be active or suspended")
    if not store.owner(owner_id):
        raise SystemExit(f"no such owner {owner_id}")
    store.db.execute("UPDATE owners SET status = ? WHERE id = ?", (status, owner_id))
    store.log_append("owner.status", owner_id, {"status": status})
    return store.owner_public(owner_id) or {}


@_in_one_step
def resolve_dispute(store: Store, dispute_id: str, status: str, resolution: str, *,
                    without_notice: bool = False, reopen: bool = False,
                    signed: tuple[str, str] | None = None, require_signed: bool = False,
                    appeal_days: int = 30) -> dict[str, Any]:
    """Decide a case. Upholding suspends the stamp; it needs an answered or lapsed notice first, unless
    ``without_notice`` (for example when the owner agrees). A decided case changes only with ``reopen``."""
    if status not in ("upheld", "rejected", "withdrawn"):
        raise SystemExit("status must be upheld, rejected or withdrawn")
    if require_signed and not signed:
        raise SystemExit(UNSIGNED)
    d = store.dispute(dispute_id, hold=True) or {}
    if not d:
        raise SystemExit(f"no such case {dispute_id}")
    if d["status"] == "appealed":
        raise SystemExit(f"case {dispute_id} is under appeal: decide the appeal instead")
    if d.get("appeal_decided"):
        raise SystemExit(f"case {dispute_id} was decided on appeal. That decision is final")
    if d["status"] in ("upheld", "rejected", "withdrawn") and not reopen:
        raise SystemExit(f"case {dispute_id} was already decided ({d['status']}). Add --reopen to change it")
    if status == "upheld" and d["status"] not in ("answered", "lapsed") and not without_notice:
        raise SystemExit(f"case {dispute_id} is {d['status']}: issue a notice and wait for the answer or the date "
                         "before upholding it, or add --without-notice")
    restore, note = False, None
    if status in ("rejected", "withdrawn") and d["status"] in ("upheld", "lapsed"):
        # This case had suspended the stamp, and now it no longer stands against it: the owner answered late
        # and won, the claimant withdrew, or the case was reopened. While the case still held the stamp nobody
        # else could take its content, so it stands again. From 0.7.5 prose refuses no registration, and from
        # 0.7.7 only a copy does, so a newcomer's stamp that matches this one without a copy may have been
        # registered meanwhile. This stamp's owner was told of it, by a prose-overlap or overlap alert. Only a
        # stamp a case suspended is restored: not one its owner withdrew or the operator suspended. Later, others
        # may have registered the content: then a person checks first.
        others = store.other_suspending_cases(d["stamp_id"], dispute_id)
        if store.holding_case(d["stamp_id"], appeal_days) is not None and store.suspended_by_a_case(d["stamp_id"]) \
                and not others:
            restore = True
        elif (store.stamp(d["stamp_id"]) or {}).get("status") == "suspended" and not others:
            note = (f"The stamp stays suspended. The registry operator restores it with `grantstamp admin stamp-status "
                    f"{d['stamp_id']} active` after checking why it is suspended, and that nobody else has "
                    "registered the content since.")
            print(f"note: {note}")
    reopened = d["status"] in ("upheld", "rejected", "withdrawn")
    stamp = store.stamp(d["stamp_id"]) or {}
    with store.db.transaction():
        store.resolve_dispute(dispute_id, status, resolution, reopened=reopened,
                              without_notice=status == "upheld" and not d.get("notice_at"), signed=signed)
        if status == "upheld" and stamp.get("status") in ("active", "conflict"):
            # the claimant showed proof and the stamp's owner did not: the stamp stops matching
            store.set_stamp_status(d["stamp_id"], "suspended", cause=_cause(dispute_id, signed))
        if restore:
            store.set_stamp_status(d["stamp_id"], "active", cause=_cause(dispute_id, signed))
        if stamp:
            store.create_alert(stamp["owner_id"], d["stamp_id"], "decided",
                               {"case": dispute_id, "status": status, "note": resolution})
    out = store.dispute(dispute_id) or {}
    return {**out, "note": note} if note else out


def list_disputes(store: Store, status: str = "open") -> list[dict[str, Any]]:
    return [store.open_case(r) for r in store.db.query("SELECT * FROM disputes WHERE status = ? ORDER BY created",
                                                       (status,))]


def queue(store: Store) -> dict[str, Any]:
    """What is waiting for the operator: new cases, notices and their dates, answers to read, recent lapses,
    and stamps that 0.2 marked as conflicting."""
    from grantstamp.util import now

    def cases(sql: str, *params: Any) -> list[dict[str, Any]]:
        return [{k: r[k] for k in ("id", "stamp_id", "status", "created", "respond_by", "responded_at", "resolved")}
                for r in store.db.query(sql, params)]

    return {
        "new_cases": cases("SELECT * FROM disputes WHERE status = 'open' ORDER BY created"),
        "notices_due": cases("SELECT * FROM disputes WHERE status = 'noticed' ORDER BY respond_by"),
        "answers_to_decide": cases("SELECT * FROM disputes WHERE status = 'answered' ORDER BY responded_at"),
        "appeals_to_decide": cases("SELECT * FROM disputes WHERE status = 'appealed' ORDER BY created"),
        "lapsed_last_30_days": cases("SELECT * FROM disputes WHERE status = 'lapsed' AND resolved >= ? ORDER BY resolved",
                                     now() - 30 * 86400),
        "key_recoveries": store.open_recoveries(),
        "conflict_stamps_from_0_2": [{"id": r["id"], "owner_id": r["owner_id"], "conflict_with": r["conflict_with"]}
                                     for r in store.db.query("SELECT id, owner_id, conflict_with FROM stamps "
                                                             "WHERE status = 'conflict' ORDER BY created")],
    }


def _case_for_owner(d: dict[str, Any] | None) -> dict[str, Any] | None:
    if d and not d.get("notice_at"):  # the claim is the claimant's, until a notice asks the owner to answer it
        return {**{k: v for k, v in d.items() if k not in ("claimant", "contact", "reason", "evidence")},
                "claim": "withheld: shown to the owner only once a notice is issued"}
    return d


ADMIN_BUILD_LIMIT = 20_000_000   # features: run on a machine with a few GB of memory


def map_command(store: Store, settings: Any, cmd: str, out: str | None = None) -> dict[str, Any]:
    """build-map: write and log a new generation of the check map (for maps too large to build on the
    web server, run this where the files can then be uploaded). rotate-map-key: a new token key, so
    every copy of an older map stops matching new checks; a new generation is built and logged."""
    import tempfile
    from pathlib import Path

    from .nodemap import MapService

    if cmd == "rotate-map-key":   # from 0.7 the token key comes from the settings, so they change it
        generation = getattr(settings, "token_key_generation", 1)
        raise SystemExit(f"the map's token key comes from the registry key and GRANTSTAMP_TOKEN_KEY_GENERATION "
                         f"(now {generation}). Set it to {generation + 1} on the web service and restart it: "
                         "the registry then builds and logs a new generation of the map under the new key.")
    maps = MapService(store, Path(out or settings.map_dir or Path(tempfile.gettempdir()) / "grantstamp-map-admin"),
                      limit=ADMIN_BUILD_LIMIT, key_generation=getattr(settings, "token_key_generation", 1),
                      common_owners=getattr(settings, "common_owners", 3), quotas=settings.feature_quotas())
    from grantstamp import maptokens
    logged = store.db.one("SELECT subject FROM log WHERE kind = ? ORDER BY seq DESC LIMIT 1", (maptokens.LOG_KIND,))
    if logged and logged["subject"] != maps.key.key_id():   # a map no token answer of the web service would match
        raise SystemExit(f"the registry's newest token key is {logged['subject']}, but this command's settings give "
                         f"{maps.key.key_id()}. Run it with the web service's GRANTSTAMP_TOKEN_KEY_GENERATION.")
    notice = maps.refresh(force=True)
    return {"generation": notice["generation"] if notice else None, "dir": str(maps.out_dir), "notice": notice}


def drop_stored_key(store: Store, settings: Any, *, different: bool = False) -> dict[str, Any]:
    """Delete the copy of the registry key that the database holds, once the settings give the key. A registry
    keeps one when it first started without GRANTSTAMP_REGISTRY_KEY. While it does, a copy of the database could
    open what the registry seals in it."""
    from grantstamp.crypto import private_key_from_pem, public_jwk

    if not getattr(settings, "registry_key_pem", None):
        raise SystemExit("set GRANTSTAMP_REGISTRY_KEY to the registry's key first. Without it, the registry would "
                         "make a new key at its next start, and stop, since that key opens nothing it sealed")
    stored = store.meta_get("registry_key_pem")
    if stored is None:
        return {"dropped": False, "note": "the database holds no registry key"}
    same = public_jwk(private_key_from_pem(stored)) == public_jwk(store.registry_key())
    if not same and not different:
        raise SystemExit("the database holds another registry key than GRANTSTAMP_REGISTRY_KEY gives. Receipts it "
                         "signed check against its public key, without it. Keep a copy of it if you want one, then "
                         "run this again with --different")
    store.db.execute("DELETE FROM meta WHERE k = 'registry_key_pem'")
    return {"dropped": True, "same_as_settings": same}


def log_key(store: Store, settings: Any) -> dict[str, Any]:
    """The log's verifier key, read from the stored registry key: compare it with /v1/log/policy before pinning."""
    from grantstamp import note

    from .logtree import origin_for

    origin = settings.log_origin or origin_for(settings.public_url)
    signer = note.Signer(origin, note.SIG_ED25519, store.registry_key(settings.registry_key_pem))
    return {"origin": origin, "vkey": signer.verifier.vkey}


def log_registries(store: Store, envelope: Any) -> dict[str, Any]:
    """Put a root or a list of registries into this registry's log, which is the project's log for now (0.7).

    A root must follow the last root logged, signed by enough keys of both. A list must be signed by enough list
    keys of the newest root logged, and follow the last list logged. So the log holds every root and every list,
    in order. Mirrors copy them, and clients take the newest list from the log, through the mirrors."""
    from grantstamp import registries as reg

    signed = envelope.get("signed") if isinstance(envelope, dict) else None
    what = signed.get("_type") if isinstance(signed, dict) else None

    def logged(_digest: str) -> bool:   # what came before is in the log, and this one is about to be
        return True

    # the checks and the entry in one transaction, with other writers to the log held off: two runs at once
    # could otherwise both follow the same last list, and log two lists with one number
    with store.db.transaction():
        if store.db.dialect == "postgres":   # as every other entry is added (Store.log_append_all): two kinds of lock
            store.db.query("SELECT pg_advisory_xact_lock(?)", (LOG_LOCK,))   # could wait for each other (0.7.8)
        roots = store.registries_logged("registries.root")
        try:
            if what == reg.ROOT_TYPE:
                if roots:
                    current = reg.walk_roots(reg.first_root(roots[0]), roots[1:], logged=logged)
                    new_root = reg.walk_roots(current, [envelope], logged=logged)
                    keys = current.root_keys + new_root.root_keys
                else:
                    new_root = reg.first_root(envelope)
                    keys = new_root.root_keys
                kind, version = "registries.root", new_root.version
            elif what == reg.LIST_TYPE:
                if not roots:
                    raise reg.ListError("log a root before any list")
                root = reg.walk_roots(reg.first_root(roots[0]), roots[1:], logged=logged)
                lists = store.registries_logged("registries.list")
                seen = reg.RegistryList.parse(lists[-1]) if lists else None
                new_list = reg.accept(envelope, root, seen, logged=logged)
                if seen is not None and new_list.version == seen.version:
                    raise reg.ListError(f"list {new_list.version} is in the log already")
                kind, version, keys = "registries.list", new_list.version, root.list_keys
            else:
                raise reg.ListError("this is neither a root nor a list of registries")
        except reg.ListError as exc:
            raise SystemExit(str(exc)) from None
        # what the log keeps, and everyone serves for good: the signed part, and only the signatures that count
        clean = {"signed": envelope["signed"], "signatures": reg.good_signatures(envelope, keys)}
        entry = store.log_append(kind, reg.digest(clean), clean)
    return {"seq": entry["seq"], "kind": kind, "version": version, "digest": reg.digest(clean)}


def export_owner(store: Store, owner_id: str) -> dict[str, Any]:
    """Everything the registry holds about one owner, for an access request."""
    o = store.owner(owner_id)
    if not o:
        raise SystemExit(f"no such owner {owner_id}")
    sids = [d["id"] for d in store.stamps_for_owner(owner_id)]
    return {
        "owner": {k: v for k, v in o.items() if k != "webhook_secret"},
        "identities": store.identities(owner_id, include_expired=True),   # expired ones still hold a name
        "domains": store.db.query("SELECT domain, method, verified_at, registered_at FROM domains WHERE owner_id = ?",
                                  (owner_id,)),
        "stamps": [store.stamp_public(sid) for sid in sids],
        # the claimant's name and address are someone else's data: the owner sees them only once a notice is issued
        "cases_about_their_stamps": [_case_for_owner(store.dispute(r["id"])) for sid in sids
                                     for r in store.db.query("SELECT id FROM disputes WHERE stamp_id = ?", (sid,))],
        "keys": store.db.query("SELECT kid, created, revoked FROM keys WHERE pid = ?", (owner_id,)),
        "claims": {sid: store.claims_for(sid) for sid in sids},
        # the files that they ship and do not claim, and what they signed about those that a stamp let go of, whole:
        # with the salt and the files that it covers (0.7.10)
        "shipped": {sid: some for sid in sids if (some := store.shipped_of(sid))},
        "let_go_of": {sid: some for sid in sids if (some := _let_go_of(store, sid))},
        "barred": store.db.query("SELECT stamp_id, sha256 FROM barred WHERE owner_id = ? ORDER BY stamp_id, sha256",
                                 (owner_id,)),
        "asked_about": store.db.query("SELECT sha256, asked FROM questions WHERE owner_id = ? ORDER BY sha256",
                                      (owner_id,)),
        "alerts": store.alerts_for(owner_id, most=1000)[0],
    }


def _let_go_of(store: Store, sid: str) -> list[dict[str, Any]]:
    """What an owner signed about files of a stamp that are not theirs, each statement with the files that it covers."""
    out: list[dict[str, Any]] = []
    after: int | None = 0
    while after is not None:
        some, after = store.disclaimers_whole(sid, after)
        out += some
    return out


@_in_one_step
def edit_owner(store: Store, owner_id: str, *, name: str | None = None, url: str | None = None,
               contact: str | None = None) -> dict[str, Any]:
    """Correct an owner's chosen name, website or private contact, for example on a correction request.
    The public contact is the owner's own to change (`grantstamp owner contact`)."""
    from .app import looks_like_a_check

    if not store.owner(owner_id):
        raise SystemExit(f"no such owner {owner_id}")
    changes: dict[str, str] = {}
    for field, value, most in (("name", name, 100), ("url", url, 500), ("contact", contact, 300)):
        if value is None:
            continue
        v = " ".join(str(value).split())
        if not v or len(v) > most:
            raise SystemExit(f"{field} must be 1 to {most} characters")
        changes[field] = v
    if "name" in changes and looks_like_a_check(changes["name"]):
        raise SystemExit("an owner name cannot claim to be verified or read like the registry's own labels")
    if "url" in changes and not changes["url"].startswith("https://"):
        raise SystemExit("url must be an https link")
    if not changes:
        raise SystemExit("nothing to change: give --name, --url or --contact")
    for field, v in changes.items():
        if field == "contact":   # kept sealed, and never logged
            store.set_private_contact(owner_id, v)
            continue
        store.db.execute(f"UPDATE owners SET {field} = ? WHERE id = ?", (v, owner_id))
        store.log_append("owner.updated", owner_id, {field: v})   # one entry per field, checked one by one
    return store.owner_public(owner_id) or {}


@_in_one_step
def withdraw_key(store: Store, oid: str, key: str, note: str) -> dict[str, Any]:
    """Forget that an owner proved a code-signing key (0.7.2): how the operator settles a key that two accounts
    proved, so that it shows origin for the account that holds it. The log records the operator's note."""
    from grantstamp.publisher import is_key

    if not is_key(key):
        raise SystemExit("a key is the SHA-256 of its public key, in lowercase hex")
    if not store.withdraw_codesign_key(oid, key, f"operator: {note}"[:300]):
        raise SystemExit("this owner has not proven that key")
    # When one account still holds the key, that is the operator's decision: no new account can prove it and
    # contest it again, until that account gives it up or the operator withdraws it there too.
    holders = sorted({r["owner_id"] for r in store.db.query("SELECT owner_id FROM codesign_keys WHERE key = ?", (key,))})
    if len(holders) == 1:
        store.pin_key(key, holders[0])
    return {"owner": oid, "withdrawn": key, "settled_on": holders[0] if len(holders) == 1 else None,
            "codesign_keys": store.codesign_keys(oid)}


def erase_identity(store: Store, owner_id: str, provider: str | None = None) -> dict[str, Any]:
    """Delete the identity records of an owner (or one provider's), for example on a deletion request. Until the
    owner goes on record again, they cannot register stamps."""
    if not store.owner(owner_id):
        raise SystemExit(f"no such owner {owner_id}")
    return {"erased": store.erase_identity(owner_id, provider), "owner": store.owner_public(owner_id)}
