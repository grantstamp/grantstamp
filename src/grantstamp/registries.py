# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The list of registries a client checks against, signed by the project, after The Update Framework (TUF).

There are two kinds of signed document.

- A root names the keys that sign lists, and how many of them must sign: k of n. It also names its own keys
  and their threshold. A new root must be signed by enough keys of the old root and of the new one. So one key
  lost or stolen never hands over the list. Each release ships a root, and clients walk forward from it.
- A list names the registries, and what a client pins for each. It has a number, and names the hash of the
  list before it. A client never accepts a list with a lower number than one it has accepted, or one that does
  not follow from it.

Every root and every list must also be in the project's log, under a checkpoint its witnesses cosigned. So the
project cannot show one list to some users and another to the rest without leaving both in its log. The caller
says how it checked that, with ``logged``.

A user's own additions and drops stay on the user's machine, on top of the signed list.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from . import hybrid, note
from .crypto import jwk_to_public_key, thumbprint
from .util import canonical_json, digest_json, home_dir

ROOT_TYPE = "grantstamp-root"
LIST_TYPE = "grantstamp-registries"
NEWEST_LIST = 0               # the newest list this release knows: a client never accepts an older one
STALE_AFTER = 30 * 86400      # with no cosigned checkpoint of the project's log this new, the list may be out of date
KINDS = ("registries.root", "registries.list")   # how the project's log holds them (0.7)
LABEL = b"grantstamp registries v1"   # what root and list signatures are for: both halves of a pair sign under it


class ListError(ValueError):
    pass


def sign(doc: dict[str, Any], keys: list[hybrid.Pair]) -> dict[str, Any]:
    """Sign a root or a list with each of the given private key pairs (docs/design/post-quantum.md)."""
    data = canonical_json(doc)
    return {"signed": doc, "signatures": [hybrid.sign(k, data, LABEL) for k in keys]}


def _good(envelope: Any, keys: list[dict[str, Any]], what: str) -> list[dict[str, Any]] | None:
    """The signatures on an envelope that these public pairs made, each pair once, in the order given, or None when
    it is not a signed document. Both halves of each must verify. Where this copy of the library cannot check
    ML-DSA, ListError: never a bad signature."""
    try:
        data = canonical_json(envelope["signed"])
        sigs = list(envelope.get("signatures") or [])
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    by_id = {hybrid.key_id(k): k for k in keys}
    out, seen = [], set()
    for s in sigs:
        kid = s.get("keyid") if isinstance(s, dict) else None
        if not isinstance(kid, str) or kid not in by_id or kid in seen:
            continue
        try:
            good = hybrid.verify(by_id[kid], s, data, LABEL)
        except hybrid.Unsupported as exc:
            raise ListError(f"{what}: {exc}") from None
        if good:
            out.append({"keyid": kid, hybrid.ED: s[hybrid.ED], hybrid.PQ: s[hybrid.PQ]})
            seen.add(kid)
    return out


def good_signatures(envelope: dict[str, Any], keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The signatures on an envelope that these public pairs made, each pair once, in the order given."""
    return _good(envelope, keys, "signatures") or []


def digest(envelope: dict[str, Any]) -> str:
    """The hash a later list names: of the signed part, without the signatures."""
    return "sha256:" + digest_json(envelope["signed"])


def _signed_by(envelope: dict[str, Any], keys: list[dict[str, Any]], threshold: int, what: str) -> None:
    """At least threshold different keys among these signed it."""
    good = _good(envelope, keys, what)
    if good is None:
        raise ListError(f"{what}: not a signed document")
    if len(good) < threshold:
        raise ListError(f"{what}: signed by {len(good)} of the keys it needs, not {threshold}")


def _keys(value: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ListError(f"{what}: a list of keys is needed")
    out = []
    for k in value:
        if not (isinstance(k, dict) and k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and k.get("x")):
            raise ListError(f"{what}: only Ed25519 keys")
        try:
            jwk_to_public_key(k)
        except Exception:  # noqa: BLE001
            raise ListError(f"{what}: a key that does not load") from None
        out.append({"kty": "OKP", "crv": "Ed25519", "x": k["x"]})
    if len({thumbprint(k) for k in out}) != len(out):
        raise ListError(f"{what}: the same key twice")
    return out


def _pairs(value: Any, what: str) -> list[dict[str, Any]]:
    """Root and list keys: pairs of an Ed25519 key and an ML-DSA-65 key, none twice, and no half in two pairs."""
    if not isinstance(value, list) or not value:
        raise ListError(f"{what}: a list of keys is needed")
    out = []
    for k in value:
        try:
            out.append(hybrid.normal(k))
        except hybrid.Unsupported as exc:
            raise ListError(f"{what}: {exc}") from None
        except ValueError as exc:
            raise ListError(f"{what}: {exc}") from None
    for half, field in ((hybrid.ED, "x"), (hybrid.PQ, "pub")):
        if len({k[half][field] for k in out}) != len(out):
            raise ListError(f"{what}: the same key twice")
    return out


def _threshold(value: Any, keys: list, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= len(keys):
        raise ListError(f"{what}: the threshold must be between 1 and the number of keys")
    return value


def _version(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ListError(f"{what}: the version must be a whole number from 1")
    return value


@dataclass(frozen=True)
class Root:
    version: int
    root_keys: list[dict[str, Any]]
    root_threshold: int
    list_keys: list[dict[str, Any]]
    list_threshold: int
    log_policy: str | None = None    # the project's log, which holds every root and list: its witness policy
    log_urls: tuple[str, ...] = ()   # and where to read it: the registry's log and mirrors
    min_list: int = 0                # the lowest list it accepts: after list keys are stolen, lists from before

    @classmethod
    def parse(cls, envelope: dict[str, Any]) -> "Root":
        d = envelope.get("signed") if isinstance(envelope, dict) else None
        if not isinstance(d, dict) or d.get("_type") != ROOT_TYPE:
            raise ListError("not a root")
        root_keys, list_keys = _pairs(d.get("root_keys"), "root"), _pairs(d.get("list_keys"), "root")
        policy, urls = None, ()
        log = d.get("log")
        if log is not None:
            if not isinstance(log, dict) or not isinstance(log.get("policy"), str):
                raise ListError("root: the project's log needs its witness policy")
            try:
                note.Policy.parse(log["policy"])
            except ValueError as exc:
                raise ListError(f"root: the project's log policy does not read: {exc}") from None
            got = log.get("urls")
            if not isinstance(got, list) or not got or any(urlparse(str(u)).scheme != "https" for u in got):
                raise ListError("root: the project's log needs one or more https addresses")
            policy, urls = log["policy"], tuple(str(u).rstrip("/") for u in got)
        min_list = d.get("min_list", 0)
        if not isinstance(min_list, int) or isinstance(min_list, bool) or min_list < 0:
            raise ListError("root: min_list must be a whole number")
        return cls(_version(d.get("version"), "root"), root_keys, _threshold(d.get("root_threshold"), root_keys, "root"),
                   list_keys, _threshold(d.get("list_threshold"), list_keys, "root"), policy, urls, min_list)


def first_root(envelope: dict[str, Any]) -> Root:
    """The root a release ships. It must be signed by enough of its own keys."""
    root = Root.parse(envelope)
    _signed_by(envelope, root.root_keys, root.root_threshold, f"root {root.version}")
    return root


def walk_roots(trusted: Root, newer: list[dict[str, Any]], *, logged: Callable[[str], bool]) -> Root:
    """Move from a trusted root through newer ones, one version at a time. Each must be signed by enough keys of
    the root before it, and by enough of its own, and be in the project's witnessed log."""
    current = trusted
    for envelope in newer:
        new = Root.parse(envelope)
        if new.version != current.version + 1:
            raise ListError(f"root {new.version} does not follow root {current.version}")
        _signed_by(envelope, current.root_keys, current.root_threshold, f"root {new.version}, by root {current.version}")
        _signed_by(envelope, new.root_keys, new.root_threshold, f"root {new.version}, by itself")
        if not logged(digest(envelope)):
            raise ListError(f"root {new.version} is not in the project's witnessed log")
        current = new
    return current


RETIRED = ("closed", "misbehaviour")   # why a registry left the list


@dataclass(frozen=True)
class Registry:
    """What a client pins for one registry. A registry is known by its log: two entries may not share one. Its
    token key is not here. The registry signs that with one of its keys, and logs it.

    ``operator`` says who runs it: how common a feature is counts operators, not registries. ``outside`` names the
    witnesses its operator does not run: only their cosignatures let its uploads be shown first. ``retired`` says
    why it left the list, if it did: "closed" in good standing, or "misbehaviour"."""
    url: str
    operator: str
    log: dict[str, Any]          # what the registry's descriptor says under "log": origin, vkey, witnesses, quorum
    outside: tuple[str, ...]     # names of witnesses in log["witnesses"] that its operator does not run
    keys: list[dict[str, Any]]   # the keys it signs with
    next_keys: list[dict[str, Any]]
    anchors: str                 # where its anchors are published
    retired: str | None
    mirrors: tuple[str, ...] = ()   # hosts that serve copies of its log and map, read before the registry itself
    until: int | None = None        # for one that closed: its last day of service, after which it is skipped
    vetted: bool = True             # on the signed list. A user's own addition is not: its uploads are never ordered

    def policy(self) -> note.Policy:
        """Its log's witness policy, as a check opens its log with: its key, its witnesses, and a quorum of so many
        of them."""
        names = sorted(self.log["witnesses"])
        group = "listed-quorum" if "listed-quorum" not in names else "listed-quorum-2"
        lines = [f"log {self.log['vkey']}", *(f"witness {n} {self.log['witnesses'][n]}" for n in names),
                 f"group {group} {self.log['quorum']} {' '.join(names)}", f"quorum {group}"]
        try:
            return note.Policy.parse("\n".join(lines) + "\n")
        except ValueError as exc:
            raise ListError(f"{self.url}: its log's keys do not read: {exc}") from None

    @classmethod
    def parse(cls, d: Any) -> "Registry":
        if not isinstance(d, dict):
            raise ListError("a registry entry must be an object")
        url = str(d.get("url") or "").rstrip("/")
        p = urlparse(url)
        if p.scheme != "https" or not p.netloc or p.query or p.fragment:
            raise ListError(f"{url or 'a registry'}: the address must be https")
        operator = d.get("operator")
        if not isinstance(operator, str) or not operator.strip():
            raise ListError(f"{url}: the list must say who runs it")
        log = d.get("log")
        if not isinstance(log, dict) or not log.get("origin") or not log.get("vkey"):
            raise ListError(f"{url}: the log's origin and key are needed")
        witnesses, quorum = log.get("witnesses"), log.get("quorum")
        if not isinstance(witnesses, dict) or not witnesses or not all(isinstance(v, str) for v in witnesses.values()):
            raise ListError(f"{url}: the log's witnesses are needed, by name and key")
        if not isinstance(quorum, int) or isinstance(quorum, bool) or not 1 <= quorum <= len(witnesses):
            raise ListError(f"{url}: the log's quorum must be between 1 and the number of witnesses")
        outside = d.get("outside", [])
        if not isinstance(outside, list) or any(n not in witnesses for n in outside) or len(set(outside)) != len(outside):
            raise ListError(f"{url}: outside must name some of the log's witnesses, each once")
        if outside and quorum <= len(witnesses) - len(outside):
            # so that every checkpoint a check accepts is one an outside witness cosigned: order proofs count only those
            raise ListError(f"{url}: with outside witnesses, the quorum must be more than the witnesses its operator runs")
        retired = d.get("retired")
        if retired is not None and retired not in RETIRED:
            raise ListError(f"{url}: retired must be one of {', '.join(RETIRED)}")
        anchors = str(d.get("anchors") or "").rstrip("/")
        if anchors and urlparse(anchors).scheme != "https":
            raise ListError(f"{url}: the anchors address must be https")
        nxt = d.get("next_keys") or []
        mirrors = d.get("mirrors") or []
        if not isinstance(mirrors, list) or any(urlparse(str(m)).scheme != "https" for m in mirrors):
            raise ListError(f"{url}: mirrors must be https addresses")
        until = d.get("until")
        if until is not None and (retired != "closed" or not isinstance(until, int) or isinstance(until, bool)):
            raise ListError(f"{url}: only a registry that closed has a last day, as a time in seconds")
        return cls(url, operator.strip(), log, tuple(outside), _keys(d.get("keys"), url), _keys(nxt, url) if nxt else [],
                   anchors, retired, tuple(str(m).rstrip("/") for m in mirrors), until)


@dataclass(frozen=True)
class RegistryList:
    version: int
    previous: str | None
    issued: int
    registries: tuple[Registry, ...]
    digest: str
    envelope: dict[str, Any]

    @classmethod
    def parse(cls, envelope: dict[str, Any]) -> "RegistryList":
        d = envelope.get("signed") if isinstance(envelope, dict) else None
        if not isinstance(d, dict) or d.get("_type") != LIST_TYPE:
            raise ListError("not a list of registries")
        regs = d.get("registries")
        if not isinstance(regs, list):
            raise ListError("the list holds no registries")
        parsed = tuple(Registry.parse(r) for r in regs)
        if len({r.url for r in parsed}) != len(parsed) or len({r.log["origin"] for r in parsed}) != len(parsed):
            raise ListError("the same registry twice, by its address or by its log")
        prev = d.get("previous")
        if prev is not None and not (isinstance(prev, str) and prev.startswith("sha256:")):
            raise ListError("previous must be the hash of the list before")
        issued = d.get("issued")
        if not isinstance(issued, int) or isinstance(issued, bool):
            raise ListError("issued must be a time in seconds")
        return cls(_version(d.get("version"), "list"), prev, issued, parsed, digest(envelope), envelope)


def accept(envelope: dict[str, Any], root: Root, seen: RegistryList | None = None,
           between: list[dict[str, Any]] = (), newest_known: int = 0, *,
           logged: Callable[[str], bool]) -> RegistryList:
    """Check a new list against the current root and the last list accepted.

    It must be signed by enough list keys, be in the project's witnessed log, not be older than the newest list
    this release knows, and follow from the list already accepted, through every list between the two. The lists
    between need no signatures: the new list's signature covers the hash of the one before it, and so on back."""
    new = RegistryList.parse(envelope)
    _signed_by(envelope, root.list_keys, root.list_threshold, f"list {new.version}")
    if not logged(new.digest):
        raise ListError(f"list {new.version} is not in the project's witnessed log")
    if new.version < newest_known:
        raise ListError(f"list {new.version} is older than list {newest_known}, which this release knows")
    if seen is None:
        return new
    if new.version < seen.version:
        raise ListError(f"list {new.version} is older than list {seen.version}, already accepted")
    if new.version == seen.version:
        if new.digest != seen.digest:
            raise ListError(f"two different lists numbered {new.version}")
        return seen
    chain = [RegistryList.parse(e) for e in between] + [new]
    before = seen
    for lst in chain:
        if lst.version != before.version + 1 or lst.previous != before.digest:
            raise ListError(f"list {lst.version} does not follow list {before.version}")
        if not logged(lst.digest):
            raise ListError(f"list {lst.version} is not in the project's witnessed log")
        before = lst
    return new


def closed(lst: RegistryList, local: dict[str, Any] | None = None, now: float | None = None) -> list[Registry]:
    """Registries that closed in good standing, before their last day of service. A check still reads their last
    map, and a match there leads to "ask". One retired for misbehaviour is not here: it is skipped."""
    drops = {str(u).rstrip("/") for u in (local or {}).get("drop", [])}
    at = time.time() if now is None else now
    return [r for r in lst.registries if r.retired == "closed" and r.url not in drops
            and (r.until is None or at <= r.until)]


def skipped(lst: RegistryList, now: float | None = None) -> list[str]:
    """Registries a check never reads, and names in every answer: those retired for misbehaviour, and those that
    closed and are past their last day of service."""
    at = time.time() if now is None else now
    return [r.url for r in lst.registries
            if r.retired == "misbehaviour" or (r.retired == "closed" and r.until is not None and at > r.until)]


def effective(lst: RegistryList, local: dict[str, Any] | None = None) -> list[Registry]:
    """The registries a check goes to: the signed list without registries that left it and the user's drops,
    with the user's own additions. Registries that closed in good standing are read as well (``closed``)."""
    local = local or {}
    drops = {str(u).rstrip("/") for u in local.get("drop", [])}
    out = [r for r in lst.registries if not r.retired and r.url not in drops]
    def names(r: Registry) -> set[str]:   # a registry is known by its address, its log, and its log's key
        return {r.url, r.log["origin"], str(r.log["vkey"])}

    have = set().union(*(names(r) for r in out)) if out else set()
    left = set().union(*(names(r) for r in lst.registries if r.retired)) if any(r.retired for r in lst.registries) else set()
    for d in local.get("add", []):
        r = Registry.parse(d)
        if r.retired or names(r) & left:
            continue   # a user's own addition cannot bring back a registry the list retired, under any name
        if not names(r) & have and r.url not in drops:
            out.append(replace(r, vetted=False))   # its operator and outside witnesses are only the user's word
            have |= names(r)
    return out


# ---------------------------------------------------------------- a client's copy of the list (0.7)
def _file(name: str) -> Path:
    return home_dir() / name


def shipped_root() -> dict[str, Any] | None:
    """The root this release ships, if any. Clients walk forward from it."""
    from importlib import resources

    try:
        return json.loads(resources.files("grantstamp").joinpath("registries_root.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError):
        return None


def load_state() -> dict[str, Any]:
    """The root and list this machine accepted last, and when the project's log was last seen cosigned."""
    try:
        return json.loads(_file("registries.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}


def load_local() -> dict[str, Any]:
    """The user's own changes: registries added ("add", full entries) and dropped ("drop", addresses)."""
    try:
        d = json.loads(_file("registries.local.json").read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def save_local(local: dict[str, Any]) -> None:
    _write("registries.local.json", json.dumps(local, indent=1, sort_keys=True) + "\n")


def _open_newest(policy: note.Policy, everywhere: list[str], floor: list[Any], http: Any) -> Any:
    """The project's log at the newest checkpoint any place shows, opened with tiles and entries from any one
    place that has them right. A dishonest or broken place cannot hold the client on an older checkpoint: if
    the newest one seen cannot be opened anywhere, nothing is. floor: checkpoints seen before, which the newest
    must extend."""
    from . import mirror, tlog
    from .client import RegistryError

    errors = (mirror.LogError, FileNotFoundError, RegistryError, OSError, ValueError)
    notes: list[tuple[note.Checkpoint, str]] = []
    for place in everywhere:
        try:
            text = mirror.Source(place, http=http).get("checkpoint", first_only=True,
                                                       limit=mirror.CHECKPOINT_LIMIT).decode("utf-8")
            notes.append((note.verify_checkpoint(text, policy).checkpoint, text))
        except errors:
            continue
    if not notes:
        raise ListError("the project's log could not be read from any place")
    newest, text = max(notes, key=lambda n: n[0].size)
    opened, why = None, []
    for place in [*everywhere, None]:   # one place at a time, then all of them together
        source = mirror.Source(*(everywhere if place is None else [place]), http=http)
        try:
            candidate = mirror.open_log(source, policy, checkpoint_text=text)
            found = [e for e in candidate.entries() if e["kind"] in KINDS]
            opened = (candidate, found)
            break
        except errors as exc:
            why.append(f"{place or 'all places'}: {exc}")
    if opened is None:
        raise ListError(f"the newest checkpoint of the project's log, at {newest.size} entries, could not be opened "
                        "from any place: " + " | ".join(why)[:400])
    for cp in [c for c, _ in notes] + [f for f in floor if f.origin == newest.origin]:   # the same log only
        if cp.size > newest.size:
            raise ListError(f"the project's log was seen at {cp.size} entries before, and shows only {newest.size} now")
        if cp.size == newest.size and cp.root != newest.root:
            raise ListError("the project's log shows two different histories")
        if cp.size < newest.size and not tlog.verify_consistency(cp.size, newest.size, cp.root, newest.root,
                                                                 opened[0].tree.consistency_proof(cp.size)):
            raise ListError("the project's log shows two different histories")
    return opened


def update(shipped: dict[str, Any], state: dict[str, Any] | None = None, *, places: list[str] | tuple[str, ...] = (),
           http: Any = None) -> dict[str, Any]:
    """Bring the accepted root and list up to date from the project's log, read through mirrors.

    The walk starts from the root this release ships. Every newer root in the log must follow it, signed by enough
    keys of the one before and of its own. The log is read with the newest root's witness policy and addresses:
    the one this machine accepted before, re-checked, and again with a newer one when the log holds one. The
    newest list in the log must be signed by the list keys of the root in force when it was logged, follow the
    list this machine accepted before through every list between, and not be older than the newest list the
    release knows. Each root and list is read by its hash from the first place whose copy is exactly what the log
    holds. The places named here come first, then those the newest root names."""
    from . import mirror

    state = state or {}
    trusted = first_root(shipped)
    known = [e for e in state.get("roots") or [] if Root.parse(e).version > trusted.version]
    try:
        current = walk_roots(trusted, known, logged=lambda _d: True) if known else trusted   # logged when accepted
    except ListError:
        current, known = trusted, []
    floor = []
    if state.get("checkpoint"):
        try:   # checked when it was saved: what this machine saw stays the floor, under whatever policy
            floor.append(note.Checkpoint.parse(str(state["checkpoint"]).split("\n\n", 1)[0] + "\n"))
        except ValueError:
            pass
    for _ in range(4):   # a newer root may name another policy: read the log again with it
        if not current.log_policy:
            raise ListError("this root names no log for the lists")
        policy = note.Policy.parse(current.log_policy)
        everywhere = list(dict.fromkeys([*[str(p).rstrip("/") for p in places], *current.log_urls]))
        opened, found = _open_newest(policy, everywhere, floor, http)
        held = {e["subject"] for e in found}

        def logged(d: str) -> bool:
            return d in held

        bases = [w[:-4] if w.endswith("/log") else w for w in everywhere]

        def fetch(e: dict[str, Any]) -> dict[str, Any]:
            if not mirror.REGISTRIES_SUBJECT.fullmatch(str(e["subject"])):
                raise ListError(f"entry {e['seq']} names no root or list by its hash")
            name = "registries/" + str(e["subject"]).replace(":", "-") + ".json"
            env = mirror.registries_copy(bases, name, e["digest"], http)
            if env is None:
                raise ListError(f"no copy of {name} matches the project's log")
            return env

        # roots in log order: the one in force at each position, walked from the shipped root
        in_force: dict[int, tuple[Root, list[dict[str, Any]]]] = {}
        root, chain = trusted, []
        for e in found:
            if e["kind"] == "registries.root":
                env = fetch(e)
                if Root.parse(env).version > root.version:
                    root, chain = walk_roots(root, [env], logged=logged), chain + [env]
            in_force[e["seq"]] = (root, list(chain))
        newest_root, newest_chain = root, chain
        if newest_root.log_policy == current.log_policy and tuple(newest_root.log_urls) == tuple(current.log_urls):
            break
        current, floor = newest_root, floor + [opened.checkpoint]
    else:
        raise ListError("the project's log keeps naming another policy")
    lists = [e for e in found if e["kind"] == "registries.list"]
    saved = state.get("list")
    seen = RegistryList.parse(saved) if saved else None
    accepted = seen
    if lists:
        between: list[dict[str, Any]] = []
        if seen is not None:
            at = next((i for i, e in enumerate(lists) if e["subject"] == seen.digest), None)
            if at is None:
                raise ListError(f"list {seen.version}, accepted before, is not in the project's log")
            between = [fetch(e) for e in lists[at + 1:-1]]
        signer = in_force[lists[-1]["seq"]][0]   # the root in force when the newest list was logged
        accepted = accept(fetch(lists[-1]), signer, seen, between, newest_known=NEWEST_LIST, logged=logged)
    if newest_root.min_list and (accepted is None or accepted.version < newest_root.min_list):
        raise ListError(f"root {newest_root.version} accepts lists from {newest_root.min_list} on, and the log holds none yet")
    return {"root": newest_chain[-1] if newest_chain else shipped, "roots": newest_chain, "list": accepted.envelope if accepted else None,
            "checkpoint": opened.note, "fresh_at": opened.verified.fresh_at, "log_size": opened.checkpoint.size,
            "checked": int(time.time())}


def _write(name: str, data: str) -> None:
    """Write a whole file or nothing: a crash leaves the file before, never half of one."""
    import os
    import tempfile

    target = _file(name)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix="." + target.name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_state(state: dict[str, Any]) -> None:
    _write("registries.json", json.dumps(state, sort_keys=True) + "\n")


def stale(state: dict[str, Any], now: float | None = None) -> bool:
    """True when the project's log was last seen cosigned more than STALE_AFTER ago, or never: the list may then
    be out of date, and every answer says so."""
    fresh = state.get("fresh_at") if state else None
    return not isinstance(fresh, int) or (now if now is not None else time.time()) - fresh > STALE_AFTER
