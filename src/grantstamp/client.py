# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Python client for a Grantstamp registry. Signs requests when a key is given."""

from __future__ import annotations

import json
import secrets
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__, brand
from . import claims
from . import pow as pow_mod
from .crypto import SignatureError, jwk_to_public_key, jws_decode_unverified, jws_verify, public_jwk, thumbprint
from .httpsig import sign_request
from .util import canonical_json, default_registry, digest_json, sha256_hex

UPLOAD_MAX_FILES = 2000
UPLOAD_MAX_BYTES = 16 * 1024 * 1024
RATE_WAIT = 6.0     # seconds: an owner's rate refills 120 a minute, and each upload costs 10
RATE_TRIES = 12     # so a registration of many uploads, or its dry run, waits up to a minute and more for each. One
                    # under way is sent as often to a registry that is busy, which is better than half of it (0.7.8)
# A registration in several uploads sends one again only where it never reached the registry, as while that restarts.
# Up to a minute in all for each. After a connection that was lost on the way, the registry may have stored it: it
# would store it twice, so the command stops and names the stamp (thirteenth review, 0.7.8)
UNSENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
GONE_WAIT, GONE_TRIES = 5.0, 12
# A cache in front of a registry can hold an older copy of a stamp's record or of its proof, and a stamp can change
# between the two reads. So before an audit says that something is wrong, it reads both again, under an address that no
# cache has a copy for, after each of these pauses in seconds (0.7.10)
READ_AGAIN = (0.0, GONE_WAIT, 60.0)
# When that one is right, what everybody reads has to be right too, once a cache can have no copy from before. Else a
# registry could tell an audit by such an address, and hide something from all others
HIDDEN = "others are shown this, and only who asks past caches gets another record. A cache should keep one for a " \
         "minute at most"
UNSHOWN = "the log records that the stamp let go of files, and the owner's statement is missing"
# A registry that says so stores a later upload sent again once. Then one is sent again after a connection lost on the
# way too, and after a gateway's answer for a registry that went away (0.7.8)
UPLOADS_ONCE = "uploads-once"
SHIPPED = "shipped-files"   # lists files that the owner ships and does not claim, from 0.7.9
ROOM = "room"               # says how much more an owner can register, from 0.7.9
DISCLAIM = "disclaim"       # lets an owner let go of files of a stamp, and asks about them. From 0.7.10, once turned on
SALTED = "salted-uploads"   # reads the salt of an upload, which the digests in its claim cover, from 0.7.10


class RegistryError(Exception):
    def __init__(self, status: int, detail: Any, resting: int | None = None, busy: bool = False,
                 after: int | None = None):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail
        self.resting = resting   # when a registry that rests to stay within a free plan opens again
        self.busy = busy         # it was at work on other requests, and stored nothing of this one (0.7.8)
        self.after = after       # the seconds after which it says to come back, if it says so
        # a registration that was refused halfway: its stamp, how many files that holds, and how many were to come in
        # all (0.7.8)
        self.part: tuple[str, int, int] | None = None
        self.maybe = 0   # the files of the upload that was cut, if the registry may have stored them all the same


_BANDS = {"none": 0, "low": 1, "medium": 2, "high": 3, "exact": 4}
LEAF_FIELDS = ("seq", "ts", "kind", "subject", "digest", "prev", "hash")   # of an entry of the log, as its tree has it


def _places(*lists: Any) -> list[Any]:
    """Files named by their places, as "#3", each once and in order."""
    names = dict.fromkeys(f for one in lists for f in (one or []))
    return sorted(names, key=lambda f: (0, int(f[1:])) if isinstance(f, str) and f[1:].isdigit() else (1, str(f)))


def _merge_answers(res: dict[str, Any], more: dict[str, Any], start: int = 0) -> None:
    """Add to a registration's answer what the registry said of another upload of it. That upload's first file is
    file ``start`` of the registration. Each stamp it shares, and each stamp only prose finds (0.7.5), is listed
    once, with the files of every upload that match it. The counts of files add up. A stamp that shares the
    content is a co-owner, whichever upload found it, as when one upload holds the files (seventeenth review)."""
    # a registry that lists only the first ones says how many there are (0.7.8). One that an upload's answer left out
    # can be among those that another's lists, so the sum is the most that are left out of both
    left = {key: sum(max(0, (x.get(f"{key}_total") or 0) - len(x.get(key) or [])) for x in (res, more))
            for key in ("co_owners", "overlaps")}
    for key in ("co_owners", "overlaps"):
        have = {x.get("stamp"): x for x in res.get(key) or []}
        for x in more.get(key) or []:
            x = dict(x)
            for f in ("matched_idx", "copy_idx", "marker_idx"):   # the copies too, which a co-owner's entry names (0.7.7)
                if isinstance(x.get(f), list):
                    x[f] = [i + start for i in x[f] if isinstance(i, int)]
            old = have.get(x.get("stamp"))
            if old is None:
                res[key] = [*(res.get(key) or []), x]
                have[x.get("stamp")] = x
                continue
            old["matched_files"] = _places(old.get("matched_files"), x.get("matched_files"))
            for f in ("copy_files", "marker_files"):
                if old.get(f) or x.get(f):
                    old[f] = _places(old.get(f), x.get(f))
            if old.get("signed_copies") or x.get("signed_copies"):   # each upload's own, added up (0.7.7)
                old["signed_copies"] = int(old.get("signed_copies") or 0) + int(x.get("signed_copies") or 0)
            for f in ("matched_idx", "copy_idx", "marker_idx"):
                if isinstance(x.get(f), list):
                    old[f] = sorted({*(old.get(f) or []), *x[f]})
            if _BANDS.get(x.get("band"), 0) > _BANDS.get(old.get("band"), 0):
                old["band"] = x["band"]
            if x.get("via") == "similar":   # found by the older layers in one upload, by prose alone in another
                old["via"] = "similar"
    shared = {x.get("stamp"): x for x in res.get("co_owners") or []}
    if res.get("overlaps"):
        kept = []
        for x in res["overlaps"]:
            c = shared.get(x.get("stamp"))
            if c is None:
                kept.append(x)
            else:   # its files are among those that match a co-owner's stamp
                c["matched_files"] = _places(c.get("matched_files"), x.get("matched_files"))
                if isinstance(x.get("matched_idx"), list):
                    c["matched_idx"] = sorted({*(c.get("matched_idx") or []), *x["matched_idx"]})
        res["overlaps"] = kept
    for key, n in left.items():
        res.pop(f"{key}_total", None)
        if n:
            res[f"{key}_total"] = len(res.get(key) or []) + n
    for key in ("third_party", "signed_only", "in_dispute"):
        if isinstance(more.get(key), int):
            res[key] = (res.get(key) or 0) + more[key]
    if more.get("signed_by_others"):
        res["signed_by_others"] = sorted(set(res.get("signed_by_others") or []) | set(more["signed_by_others"]))
    for key in ("listed_by_others", "let_go_before"):   # by their places in the whole registration (0.7.10)
        if some := by_places(more, key):
            res[key] = {**by_places(res, key), **{i + start: n for i, n in some.items()}}
    for key in ("listed_before", "held_by_case"):
        if before := said_before(more, key):
            res[key] = [*said_before(res, key), *(i + start for i in before)]


def by_places(answer: dict[str, Any] | None, key: str) -> dict[int, int]:
    """Files by their places in what was asked about, each with a number: those that other owners list as shipped and
    not theirs, with how many owners (``listed_by_others``), or that a stamp of this owner let go of and none claimed
    since, with the log's entry of the statement (``let_go_before``). Empty where the registry does not say it, as
    before 0.7.10."""
    said = (answer or {}).get(key)
    return {int(i): n for i, n in said.items() if str(i).isdigit() and type(n) is int and n > 0} \
        if isinstance(said, dict) else {}


def said_before(answer: dict[str, Any] | None, key: str) -> list[int]:
    """The files, by their places, that this owner said are not theirs in the list of another stamp, and claims in no
    stamp now (``listed_before``), or that they took out of a stamp while a case held it (``held_by_case``)."""
    said = (answer or {}).get(key)
    return [i for i in said if type(i) is int and i >= 0] if isinstance(said, list) else []


BUSY_TRIES = 3   # times a call is sent again when the registry says it is busy, and when to come back (0.7.8)


def _lost(exc: Exception) -> bool:
    """A failure after which an upload may be stored or not: a connection that was lost, or a gateway's answer for a
    registry that went away. A refusal and a registry that is busy, full or resting store nothing."""
    if isinstance(exc, httpx.TransportError):
        return True
    return isinstance(exc, RegistryError) and exc.status >= 500 and not exc.busy and exc.resting is None and \
        exc.status not in (501, 505, 507)


def _after(r: httpx.Response) -> int | None:
    after = r.headers.get("retry-after", "")
    return int(after) if after.isdigit() else None


def past_caches() -> dict[str, str]:
    """A parameter that a registry passes over. No cache on the way has a copy for an address with it."""
    return {"fresh": secrets.token_hex(8)}


def busy_for(r: httpx.Response) -> int | None:
    """The seconds to wait before sending a call again, when the registry answered that it is busy (503 with a
    Retry-After of at most a minute). None for any other answer, a resting registry's included."""
    if r.status_code != 503 or resting_until(r) is not None:
        return None
    after = _after(r)
    return after if after is not None and after <= 60 else None


def resting_until(r: httpx.Response) -> int | None:
    """When a registry that answered "resting" (503, since 0.6.3) opens again, or None for any other answer."""
    if r.status_code != 503:
        return None
    try:
        until = (r.json().get("resting") or {}).get("until")
    except (ValueError, AttributeError, httpx.StreamError):   # a body never read says nothing
        return None
    return int(until) if isinstance(until, (int, float)) and not isinstance(until, bool) else None


def registration_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """What a registration sends: everything but the folder's name and the files' names and paths, which a
    registry does not need and which are often the most revealing part. Each file is named by its place instead,
    as "#3", and a file that came out of an archive says so, since a stamp's size counts the archive and not what
    is in it."""
    files = []
    for i, e in enumerate(bundle.get("files", [])):
        # what a file says of itself stays here
        e2 = {k: v for k, v in e.items() if k not in ("path", "local", "signature_not_counted")}
        e2["path"] = f"#{i}"
        if "!/" in str(e.get("path", "")):
            e2["member"] = True
        files.append(e2)
    return {**{k: v for k, v in bundle.items() if k in ("format", "generator", "kind", "recipes")}, "files": files}


def local_path(name: str, paths: list[str] | None) -> str:
    """A file the registry named by its place ("#3"), named again by its path on this machine."""
    if paths and name.startswith("#") and name[1:].isdigit() and int(name[1:]) < len(paths):
        return paths[int(name[1:])]
    return name


def room_for(files: list[dict[str, Any]], counted: dict[str, int], shipped: int = 0) -> int:
    """What one stamp with these files counts as, in the features that a registry's quotas count (0.7.9). ``counted``:
    what a file, an image's hash and a stamp count as, as the registry says."""
    return counted["stamp"] + counted["file"] * (len(files) + shipped) + sum(
        (counted["image"] if e.get("dhash") else 0)
        + sum(len(e[k]["h"]) for k in ("chunks", "strings", "winnow", "prose", "symbols") if e.get(k))
        + sum(len(x["h"]) for x in (e.get("recipes") or {}).values()) for e in files)


def private_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """What a check sends: hashes, sizes, file types, embedded markers, and the key and publisher of a signature
    that this copy of grantstamp verified. Not the folder's name and not file names or paths, which are often the
    most revealing part."""
    out = {k: v for k, v in bundle.items() if k in ("format", "generator", "kind", "signers")}
    files = []
    for i, e in enumerate(bundle.get("files", [])):
        e2 = {k: v for k, v in e.items() if k not in ("path", "manifest", "manifest_hint", "signature", "signed_by",
                                                      "signature_not_counted", "local")}
        e2["path"] = f"#{i}"
        sb = e.get("signed_by")
        if isinstance(sb, dict) and sb.get("key"):   # the key decides (0.7.2), the name is shown
            e2["signed_by"] = {"key": sb["key"], **({"publisher": sb["publisher"]} if sb.get("publisher") else {})}
        elif e.get("signature_not_counted"):   # no key: nobody can say from here who signed it, or that nobody did
            e2["signed_by"] = {}
        hint = e.get("manifest_hint") or ({"stamp": e["manifest"].get("stamp"), "owner": e["manifest"].get("owner")}
                                          if isinstance(e.get("manifest"), dict) else None)
        if hint:
            e2["manifest_hint"] = hint
        files.append(e2)
    out["files"] = files
    return out


class NotAllListed(RegistryError):
    """The registry holds more claimed files whose hashes start so than it lists, so it cannot say of one that is not
    in its answer that nobody claims it (0.7.9)."""

    def __init__(self) -> None:
        super().__init__(200, "the registry does not list all claimed files whose hashes start like this one's")


def is_among(sha256: str, listed: dict[str, Any]) -> bool:
    """Whether an answer of Client.claimed_like holds this hash. Where it does not list all (0.7.9), a hash that is not
    in it may still be claimed. To send more of the hash would tell the registry which file it is, so that is an
    error, as when it does not answer."""
    if sha256[5:] in listed["suffixes"]:
        return True
    if listed["more"]:
        raise NotAllListed
    return False


def token_covers(token: str, stamp_id: str, owner_id: str) -> bool:
    """Whether a saved licence token was issued by this stamp's owner for this stamp (or all of theirs)."""
    from .tokens import peek

    try:
        p = peek(token)
    except Exception:  # noqa: BLE001  (not a token)
        return False
    stamps = p.get("stamps") or []
    return p.get("iss") == owner_id and (stamp_id in stamps or "*" in stamps)


class Client:
    def __init__(self, registry: str | None = None, key: Ed25519PrivateKey | None = None, *,
                 signature_agent: str | None = None, http: httpx.Client | None = None,
                 timeout: float = 60.0, solve_pow: bool = True, busy_tries: int = BUSY_TRIES):
        self.base = (registry or default_registry()).rstrip("/")
        self.key = key
        self.signature_agent = signature_agent
        self.solve_pow = solve_pow
        self.http = http or httpx.Client(timeout=timeout, headers={"user-agent": f"grantstamp-py/{__version__}"})
        self.sleep: Callable[[float], None] = time.sleep   # tests set it
        self.busy_tries = busy_tries   # 0 for a caller that must answer at once, such as the hook

    # ------------------------------------------------------------ transport
    def _request(self, method: str, path: str, body: Any = None, *, sign: bool | None = None,
                 params: dict[str, Any] | None = None, key: Ed25519PrivateKey | None = None,
                 busy_tries: int | None = None) -> Any:
        url = self.base + path
        if params:
            url += "?" + urlencode({k: v for k, v in params.items() if v is not None})
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
        use_key = key or self.key
        do_sign = (sign if sign is not None else use_key is not None) and use_key is not None
        pow_needed, busy, busy_tries = False, 0, self.busy_tries if busy_tries is None else busy_tries
        while True:
            headers = {"content-type": "application/json"} if body is not None else {}
            if do_sign:
                headers.update(sign_request(method, url, raw if body is not None else None, use_key,
                                            signature_agent=self.signature_agent))
            if pow_needed:
                proof = self._pow_header()
                if proof is None:
                    break   # with the answer that asked for less
                headers[brand.HEADER_POW] = proof
            r = self.http.request(method, url, content=raw if body is not None else None, headers=headers)
            if r.status_code == 429 and not pow_needed and not do_sign and self.solve_pow:
                pow_needed = True
                continue
            wait = busy_for(r)
            if wait is not None and busy < busy_tries:   # busy with another request: come back when it says
                busy += 1
                self.sleep(wait)
                continue
            break
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except (ValueError, AttributeError):
                detail = r.text
            raise RegistryError(r.status_code, detail, resting_until(r), busy_for(r) is not None, _after(r))
        if r.headers.get("content-type", "").startswith("application/json") or \
                r.headers.get("content-type", "").startswith("application/http-message-signatures-directory"):
            return r.json()
        return r.text

    def _pow_header(self) -> str | None:
        """A challenge of the registry's, solved. None when it gives none now, as while it rests."""
        r = self.http.get(self.base + "/v1/pow")
        if r.status_code != 200:
            return None
        ch = r.json()
        return f"{ch['challenge']}:{pow_mod.solve(ch['challenge'], int(ch['bits']))}"

    # ------------------------------------------------------------ public
    def descriptor(self) -> dict[str, Any]:
        return self._request("GET", brand.WELL_KNOWN_REGISTRY, sign=False)

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/v1/stats", sign=False)

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/v1/status", sign=False)

    def whoami(self) -> dict[str, Any]:
        return self._request("GET", "/v1/whoami")

    def room(self) -> dict[str, Any]:
        """How much more this owner can register, from release 0.7.9."""
        return self._request("GET", "/v1/room", sign=True)

    def stamp(self, stamp_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """``fresh``: from the registry itself, and no copy of it in a cache on the way."""
        return self._request("GET", f"/v1/stamps/{stamp_id}", sign=False, params=past_caches() if fresh else None)

    def proof(self, stamp_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """The owner's signed claims, keys and DNS records, and the log entries, for one stamp. ``fresh``: as for
        stamp()."""
        return self._request("GET", f"/v1/stamps/{stamp_id}/proof", sign=False,
                             params=past_caches() if fresh else None)

    def search(self, query: str = "", *, owner: str | None = None, before: int | None = None,
               limit: int = 20) -> dict[str, Any]:
        """Search listed stamps by title, version, kind or owner name."""
        return self._request("GET", "/v1/stamps", params={"q": query, "owner": owner, "before": before,
                                                          "limit": limit}, sign=False)

    def qr(self, stamp_id: str, kind: str = "svg") -> bytes:
        r = self.http.get(f"{self.base}/s/{stamp_id}/qr.{kind}")
        if r.status_code >= 400:
            raise RegistryError(r.status_code, r.text)
        return r.content

    def owner(self, owner_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/owners/{owner_id}", sign=False)

    def features(self) -> set[str]:
        """What the registry implements beyond protocol 0.1 (empty for registries older than 0.3)."""
        if getattr(self, "_features", None) is None:
            try:
                self._features = set(self.status().get("features") or [])
            except Exception:  # noqa: BLE001
                self._features = set()
        return self._features

    def supports(self, feature: str) -> bool:
        return feature in self.features()

    def check(self, bundle: dict[str, Any], *, use: str = "analyze", purpose: str | None = None,
              license_tokens: list[str] | None = None, sign: bool | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"bundle": private_bundle(bundle), "use": use}
        if purpose:
            body["purpose"] = purpose
        if license_tokens:
            body["license_tokens"] = license_tokens
        try:
            return self._request("POST", "/v1/check", body, sign=sign)
        except RegistryError as exc:
            if exc.status != 413:
                raise
            size = len(json.dumps(body, separators=(",", ":"))) / 2**20
            raise RegistryError(413, f"this check is {size:.1f} MiB, more than the registry takes at once. Check part "
                                     f"of it at a time, such as one folder ({exc.detail})") from None

    def recipes(self, max_age: int = 3600) -> tuple[dict[str, Any], ...]:
        """The fingerprint procedures owners of live stamps defined, to pass as ``Options(recipes=...)``
        before a check. Cached on disk for an hour; an unreachable registry gives the last copy, or none."""
        import hashlib
        import time

        from . import recipes as recipes_mod
        from .util import home_dir

        cache = home_dir() / "recipes" / (hashlib.sha256(self.base.encode()).hexdigest()[:16] + ".json")
        docs: list[Any] | None = None
        try:
            if time.time() - cache.stat().st_mtime < max_age:
                docs = json.loads(cache.read_text())
        except (OSError, ValueError):
            pass
        if docs is None:
            try:
                docs = self._request("GET", "/v1/recipes", sign=False).get("recipes", [])
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(json.dumps(docs))
            except Exception:  # noqa: BLE001  (a check must still work without them)
                try:
                    docs = json.loads(cache.read_text())
                except (OSError, ValueError):
                    docs = []
        out = []
        for d in docs[:16]:
            try:  # never run a procedure this client has not validated itself
                out.append(recipes_mod.validate({k: v for k, v in d.items() if k != "digest"}))
            except (recipes_mod.RecipeError, AttributeError):
                continue
        return tuple(out)

    def check_with_tokens(self, bundle: dict[str, Any], *, use: str = "analyze", purpose: str | None = None,
                          tokens: list[str] | None = None, sign: bool | None = None) -> dict[str, Any]:
        """Check, then send saved licence tokens only to stamps they were issued for. Tokens name their
        licensee, so they are not sent with every check."""
        res = self.check(bundle, use=use, purpose=purpose, sign=sign)
        hits = [(m["stamp"]["id"], m["owner"]["id"]) for m in res.get("matches", [])]
        relevant = [t for t in tokens or [] if any(token_covers(t, sid, oid) for sid, oid in hits)]
        if relevant:
            res = self.check(bundle, use=use, purpose=purpose, license_tokens=relevant[:8], sign=sign)
        res["license_tokens"] = {"sent": len(relevant[:8]), "kept_back": len(tokens or []) - len(relevant[:8])}
        return res

    def exact_range(self, sha256: str) -> bool:
        """Whether a stamp claims this exact file. Only the first 5 hex digits of its hash are sent, and never more, so
        the registry does not learn which file it is. A RegistryError where it cannot tell."""
        return is_among(sha256, self.claimed_like(sha256[:5]))

    def claimed_like(self, prefix: str) -> dict[str, Any]:
        """The hashes of claimed files that start with these 5 hex digits: ``suffixes``, each without them, and ``more``
        where the registry does not list all."""
        res = self._request("GET", f"/v1/range/{prefix}", sign=False)
        found = res.get("suffixes")
        return {"suffixes": [x for x in found if isinstance(x, str)] if isinstance(found, list) else [],
                "more": res.get("more") is True}

    def verify_token(self, token: str, stamp: str | None = None) -> dict[str, Any]:
        return self._request("POST", "/v1/tokens/verify", {"token": token, "stamp": stamp}, sign=False)

    def dispute(self, stamp_id: str, claimant: str, contact: str, reason: str,
                evidence: list[str] | None = None) -> dict[str, Any]:
        """Open a case. It is sent without a signature, as anyone can open one. When so many about the stamp wait that
        the registry takes only those of owners it can find, it is sent again, signed with this client's key (0.7.8)."""
        case = {"stamp_id": stamp_id, "claimant": claimant, "contact": contact, "reason": reason,
                "evidence": evidence or []}
        try:
            return self._request("POST", "/v1/disputes", case, sign=False)
        except RegistryError as exc:
            if self.key is None or not isinstance(exc.detail, dict) or not exc.detail.get("sign"):
                raise
        return self._request("POST", "/v1/disputes", case, sign=True)

    def log(self, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/log", params={"after": after, "limit": limit}, sign=False)["entries"]

    def log_head(self) -> dict[str, Any]:
        return self._request("GET", "/v1/log/head", sign=False)

    def _verified_log(self, about: dict[str, set[int]] | None = None
                      ) -> tuple[dict[str, Any], dict[str, Any], dict[int, str]]:
        """Download the whole log and check it. Returns (registry keys, signed head, hash at each seq). ``about``: by
        their subjects, the entries to note there."""
        desc = self.descriptor()
        keys = {k["kid"]: jwk_to_public_key(k) for k in desc["jwks"]["keys"]}
        head = self.log_head()
        jws_verify(head["jws"], keys.get, typ="grantstamp-loghead+jws")
        prev, seq, after = "0" * 64, 0, 0
        hash_at = {0: prev}
        while True:
            entries = self.log(after=after, limit=5000)
            if not entries:
                break
            for e in entries:
                body = {k: e[k] for k in ("seq", "ts", "kind", "subject", "digest", "prev")}
                if e["prev"] != prev or e["seq"] != seq + 1 or sha256_hex(canonical_json(body)) != e["hash"]:
                    raise ValueError(f"log chain broken at seq {e['seq']}")
                prev, seq = e["hash"], e["seq"]
                hash_at[seq] = prev
                if about and e["subject"] in about:
                    about[e["subject"]].add(seq)
            after = seq
        if hash_at.get(head["seq"]) != head["hash"]:
            raise ValueError("signed log head does not match the downloaded entries")
        return keys, head, hash_at

    def verify_log(self) -> dict[str, Any]:
        """Download the whole transparency log, check the hash chain and the signed head."""
        _keys, head, hash_at = self._verified_log()
        return {"entries": max(hash_at), "head": head["hash"], "head_seq": head["seq"], "ok": True}

    def audit(self, stamps: list[str] | tuple[str, ...] = (), *, witness: str | None = None,
              dns_lookup: Callable[[str], list[str]] | None = None, check_dns: bool = True) -> dict[str, Any]:
        """Check the registry's records without trusting the registry.

        1. The log: every entry chains to the one before it, and the head is signed.
        2. The witness (a file or URL of log heads saved outside the registry): each saved head
           must still be in the log, so history was not rewritten after it was witnessed.
        3. Each stamp: the owner's signed claims match what the registry publishes, the owner's
           key was logged, and the owner's DNS record names that key.

        Raises ``ValueError`` if the log itself is broken. Problems with a witness or a stamp are
        returned in the report under ``problems``.
        """
        from .portable import private_subject

        about: dict[str, set[int]] = {name: set() for sid in stamps for name in (sid, private_subject(sid))}
        keys, head, hash_at = self._verified_log(about)
        report: dict[str, Any] = {"registry": self.base, "ok": True,
                                  "log": {"entries": max(hash_at), "head": head["hash"], "head_seq": head["seq"]},
                                  "witness": None, "stamps": []}
        if witness:
            report["witness"] = self._audit_witness(witness, keys, hash_at)

        def look(sid: str, **how: bool) -> dict[str, Any]:
            nonlocal hash_at
            proof, pub = self.proof(sid, **how), self.stamp(sid, **how)
            end = max(hash_at)
            if any(type(e["seq"]) is int and e["seq"] > end for e in (*proof["log"], *proof.get("owner_log", ()))):
                # it changed since the log was read. So the log is read again, and has to go on from there (0.7.10)
                last = hash_at[end]
                _keys, _head, hash_at = self._verified_log(about)
                if hash_at.get(end) != last:
                    raise ValueError(f"the log changed what it held at entry {end} a moment ago")
            res = self._audit_stamp(sid, hash_at, dns_lookup if check_dns else None, check_dns, proof, pub)
            entries = about[sid] | about[private_subject(sid)]
            if hidden := sorted(entries.difference(e["seq"] for e in proof["log"])):
                res["problems"].append(f"the registry leaves out what its log records of this stamp: entr"
                                       f"{'y' if len(hidden) == 1 else 'ies'} {', '.join(map(str, hidden[:5]))}"
                                       + (f" and {len(hidden) - 5:,} more" if len(hidden) > 5 else ""))
            return res
        pauses = READ_AGAIN
        for sid in stamps:
            res = shown = look(sid)
            left = list(pauses)
            while res["problems"] and left:
                if pause := left.pop(0):
                    self.sleep(pause)
                res = look(sid, fresh=True)
            if shown["problems"] and not res["problems"]:
                # a cache keeps a copy for a minute, also of what changed since the audit began (0.7.10, the last look)
                left = left or [READ_AGAIN[-1]]
                while (shown := look(sid))["problems"] and left:
                    self.sleep(left.pop(0))
                if shown["problems"]:
                    res = {**shown, "problems": [*shown["problems"], HIDDEN]}
            if not left:
                pauses = pauses[:1]   # no copy from before is left by now, for the other stamps either
            if UNSHOWN in res["problems"] and not self.supports(SALTED):
                res["problems"][res["problems"].index(UNSHOWN)] += \
                    ". The registry runs a version from before 0.7.10 now, which shows none"
            report["stamps"].append(res)
        report["ok"] = not (report["witness"] or {}).get("problems") and \
            not any(s["problems"] for s in report["stamps"])
        return report

    def _audit_witness(self, source: str, keys: dict[str, Any], hash_at: dict[int, str]) -> dict[str, Any]:
        if source.startswith(("http://", "https://")):
            r = httpx.get(source, timeout=30, follow_redirects=True)
            r.raise_for_status()
            text = r.text
        else:
            text = Path(source).read_text()
        out: dict[str, Any] = {"source": source, "heads": 0, "matched": 0, "retired_keys": 0, "first": None,
                               "last": None, "problems": []}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                w = json.loads(line)
                seq, digest, at = int(w["seq"]), str(w["hash"]), int(w["at"])
            except (ValueError, KeyError, TypeError):
                out["problems"].append("unreadable line in the witness file")
                continue
            if w.get("registry", self.base).rstrip("/") != self.base:
                continue
            out["heads"] += 1
            out["first"] = at if out["first"] is None else min(out["first"], at)
            out["last"] = at if out["last"] is None else max(out["last"], at)
            try:
                _h, payload = jws_verify(w.get("jws", ""), keys.get, typ="grantstamp-loghead+jws")
                if payload.get("seq") != seq or payload.get("hash") != digest:
                    out["problems"].append(f"witnessed head at seq {seq} does not match its own signature")
                    continue
            except SignatureError as exc:
                if "unknown signing key" in str(exc):
                    out["retired_keys"] += 1  # signed before the registry rotated its key; the hash still counts
                else:
                    out["problems"].append(f"witnessed head at seq {seq}: {exc}")
                    continue
            if seq not in hash_at:
                out["problems"].append(f"the log is shorter than the head witnessed at seq {seq}: entries were removed")
            elif hash_at[seq] != digest:
                out["problems"].append(f"the log was rewritten: entry {seq} no longer matches the witnessed head")
            else:
                out["matched"] += 1
        if not out["heads"]:
            out["problems"].append("the witness file has no heads for this registry")
        return out

    def _audit_stamp(self, sid: str, hash_at: dict[int, str], dns_lookup: Callable[[str], list[str]] | None,
                     check_dns: bool, proof: dict[str, Any] | None = None,
                     pub: dict[str, Any] | None = None) -> dict[str, Any]:
        """Check one stamp. proof and pub come from the registry unless given (for example from a mirror)."""
        proof = proof if proof is not None else self.proof(sid)
        pub = pub if pub is not None else self.stamp(sid)
        res: dict[str, Any] = {"stamp": sid, "title": pub["title"], "status": pub["status"],
                               "owner": pub["owner"]["name"], "owner_signed": False, "claims": 0,
                               "domains": [], "problems": [], "notes": []}
        owner_keys = {}
        for k in proof["owner"].get("keys", []) + proof.get("former_keys", []):   # former: replaced by a recovery
            if thumbprint(k["jwk"]) != k["kid"]:
                res["problems"].append("an owner key id does not match its key")
                continue
            owner_keys[k["kid"]] = jwk_to_public_key(k["jwk"])
        signing_kids: set[str] = set()
        state: dict[str, Any] = {}
        withdrawn = False
        names = {sid}       # a stamp moved here from another registry keeps the claims made there, under its old id
        for e in proof["log"]:
            opening = (proof.get("openings") or {}).get(str(e["seq"]))
            if e["kind"] == "stamp.registered" and isinstance(opening, dict) and digest_json(opening) == e["digest"]:
                origin = opening.get("origin") if isinstance(opening.get("origin"), dict) else {}
                names.add(str(origin.get("stamp") or sid))
        for c in proof["claims"]:
            try:
                kid, payload = claims.verify(c["jws"], owner_keys.get, stored=True)
            except SignatureError as exc:
                res["problems"].append(f"a stored claim does not verify: {exc}")
                continue
            if payload.get("stamp", sid) not in names:
                res["problems"].append("a stored claim belongs to a different stamp")
                continue
            res["claims"] += 1
            signing_kids.add(kid)
            if payload["act"] in ("register", "attest"):
                res["owner_signed"] = True
                state.update({k: payload[k] for k in ("title", "version", "policy") if k in payload})
            if payload["act"] == "register":   # what it says of files not claimed, and of the owner's report (0.7.9)
                state.update(shipped=claims.shipped_in(payload), report=claims.report_of(payload))
            if payload["act"] in ("register", "listing") and "listed" in payload:
                state["listed"] = payload["listed"]
            if payload["act"] == "policy":
                state["policy"] = payload["policy"]
            if payload["act"] == "withdraw":
                withdrawn = True
        # What the owner signed about files that the stamp let go of stands apart. Each statement has an entry in the
        # log, which holds its digest and how many files, and each such entry has a statement (0.7.10)
        let_go = 0
        logged = Counter(e["digest"] for e in proof["log"] if e["kind"] == "stamp.disclaimed")
        if len({c.get("jws") for c in proof.get("disclaimers") or []}) < len(proof.get("disclaimers") or []):
            res["problems"].append("a statement about files that are not the owner's counts more than once")
        for c in proof.get("disclaimers") or []:
            try:
                kid, payload = claims.verify(c["jws"], owner_keys.get, act="disclaim", stored=True)
            except SignatureError as exc:
                res["problems"].append(f"a statement about files that are not the owner's does not verify: {exc}")
                continue
            n = payload.get("n")
            if payload.get("stamp") not in names or type(n) is not int or n < 1:
                res["problems"].append("a statement about files that are not the owner's belongs to a different stamp")
                continue
            entry = digest_json({"claim": "sha256:" + sha256_hex(c["jws"].encode()), "files": n})
            if not logged[entry]:
                res["problems"].append("the log does not hold a statement about files that are not the owner's")
            logged[entry] -= 1
            signing_kids.add(kid)
            let_go += n
        if any(n > 0 for n in logged.values()):
            res["problems"].append(UNSHOWN)
        said = pub.get("disclaimed") or 0
        if type(said) is not int or said != let_go:
            res["problems"].append("the number of files that the stamp let go of differs from what the owner signed")
        res["let_go"] = let_go
        if not res["owner_signed"]:
            res["notes"].append("registered before owner claims existed; the owner can add one with "
                                "`grantstamp attest`")
        else:
            if state.get("title") != pub["title"] or state.get("version") != pub.get("version"):
                res["problems"].append("the published title or version differs from what the owner signed")
            if state.get("policy") != digest_json(pub["policy"]):
                res["problems"].append("the published policy differs from the one the owner signed")
            if "listed" in state and state["listed"] != pub.get("listed", True):
                res["problems"].append("the listing differs from what the owner signed")
            # a registry says nothing of these two for a stamp that it stored before 0.7.9
            if pub.get("report") is not None and pub["report"] != state.get("report"):
                res["problems"].append("what the stamp says of the owner's report differs from what the owner signed")
            listed = pub.get("shipped")
            if "shipped" in state and listed is not None and (type(listed) is not int or listed != state["shipped"]):
                res["problems"].append("the number of files shipped and not claimed differs from what the owner signed")
            if pub["status"] == "withdrawn" and not withdrawn:
                res["problems"].append("the stamp is withdrawn but the owner signed no withdrawal")
        if withdrawn and pub["status"] != "withdrawn":
            res["problems"].append("the owner withdrew this stamp but the registry still shows it")
        for e in proof["log"] + proof.get("owner_log", []):
            if hash_at.get(e["seq"]) != e["hash"]:
                res["problems"].append(f"log entry {e['seq']} for this stamp is not in the verified log")
            elif sha256_hex(canonical_json({k: e.get(k) for k in LEAF_FIELDS if k != "hash"})) != e["hash"]:
                res["problems"].append(f"log entry {e['seq']} for this stamp is not as the verified log holds it")
        if not any(e["kind"] == "stamp.registered" for e in proof["log"]):
            res["problems"].append("the log has no registration entry for this stamp")

        def salted(payload: Any, e: dict[str, Any]) -> str:
            return digest_json(payload if not e.get("salt") else {"payload": payload, "salt": e["salt"]})

        owner_log = proof.get("owner_log", [])
        for k in proof["owner"].get("keys", []):
            if k["kid"] not in (signing_kids or owner_keys):
                continue
            created = any(e["kind"] == "owner.created"
                          and e["digest"] == salted({"name": proof["owner"]["name"], "jwk": k["jwk"]}, e) for e in owner_log)
            replaced = any(e["kind"] == "owner.key_replaced" and e["digest"] == salted({"jwk": k["jwk"]}, e)
                           for e in owner_log)
            if not (created or replaced):
                res["notes"].append(f"key {k['kid'][:12]} is not the key logged when the owner was created")
        if check_dns:
            lookup = dns_lookup or _doh_txt
            kids = signing_kids or set(owner_keys)
            for d in proof["owner"].get("domains", []):
                entry: dict[str, Any] = {"domain": d["domain"], "method": d["method"], "ok": None}
                if d["method"] == "dns":
                    try:
                        records = lookup(d["dns"]["name"])
                        entry["ok"] = any(r == d["dns"]["value"] and r.rsplit(":", 1)[-1] in kids for r in records)
                        if not entry["ok"]:
                            res["notes"].append(f"{d['dns']['name']} no longer carries a record for this owner's key")
                    except Exception as exc:  # noqa: BLE001  (offline, resolver down)
                        res["notes"].append(f"could not look up {d['dns']['name']}: {exc}")
                else:
                    res["notes"].append(f"{d['domain']} was verified by {d['method']}, which cannot be re-checked "
                                        "from DNS")
                res["domains"].append(entry)
        return res

    # ------------------------------------------------------------ owners
    def create_owner(self, name: str, contact: str | None = None, url: str | None = None,
                     public_contact: str | None = None, accept_terms: str | None = None) -> dict[str, Any]:
        assert self.key is not None, "an owner key is required"
        body = {"name": name, "contact": contact, "url": url, "public_contact": public_contact,
                "jwk": public_jwk(self.key)}
        if accept_terms:
            body["accept_terms"] = accept_terms
        return self._request("POST", "/v1/owners", body, sign=True)

    # lost-key recovery: this client's key is the NEW key, except for cancel(), which the current key signs
    def recovery_request(self, owner_id: str) -> dict[str, Any]:
        assert self.key is not None, "the new owner key is required"
        return self._request("POST", f"/v1/owners/{owner_id}/recovery", {"jwk": public_jwk(self.key)}, sign=True)

    def recovery(self, recovery_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/recovery/{recovery_id}", sign=False)

    def recovery_domain(self, recovery_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/recovery/{recovery_id}/domain", {"domain": domain}, sign=True)

    def recovery_cancel(self, recovery_id: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/recovery/{recovery_id}/cancel", {}, sign=True)

    def accept_terms(self, owner_id: str, version: str) -> dict[str, Any]:
        """Accept the registry's Terms (the version from status()["terms_version"])."""
        return self._request("PUT", f"/v1/owners/{owner_id}/terms", {"accept": version}, sign=True)

    def case(self, case_id: str) -> dict[str, Any]:
        """A case's status; signed by the stamp's owner after a notice, also the claim to answer."""
        return self._request("GET", f"/v1/disputes/{case_id}", sign=self.key is not None)

    def set_contact(self, owner_id: str, public_contact: str) -> dict[str, Any]:
        """The contact shown on every stamp: an email address or an https link."""
        return self._request("PUT", f"/v1/owners/{owner_id}/contact", {"public_contact": public_contact}, sign=True)

    def identity_start(self, owner_id: str) -> dict[str, Any]:
        """A link to open in a browser to verify the owner's identity with LinkedIn."""
        return self._request("POST", f"/v1/owners/{owner_id}/identity/linkedin", {}, sign=True)

    def owner_stamps(self, owner_id: str) -> dict[str, Any]:
        """All of the owner's stamps here, unlisted ones included."""
        return self._request("GET", f"/v1/owners/{owner_id}/stamps", sign=True)

    def move_ticket(self, owner_id: str, to: str, stamps: list[str]) -> dict[str, Any]:
        """This registry's signed permission to move these stamps to the registry at ``to``. ``disclaimers``: this
        client sends along what the owner signed about files that a stamp let go of (0.7.10)."""
        return self._request("POST", f"/v1/owners/{owner_id}/move", {"to": to, "stamps": stamps, "disclaimers": True},
                             sign=True)

    def import_stamp(self, origin: str, ticket: str, stamp: dict[str, Any]) -> dict[str, Any]:
        """Move one exported stamp here from the registry at ``origin``, with that registry's ticket."""
        return self._request("POST", "/v1/stamps/import", {"registry": origin, "ticket": ticket, "stamp": stamp},
                             sign=True)

    def identity_attestation(self, owner_id: str) -> dict[str, Any]:
        """What this registry checked about who stands behind the owner, signed for another registry."""
        return self._request("GET", f"/v1/owners/{owner_id}/identity/attestation", sign=True)

    def present_attestation(self, owner_id: str, attestation: str) -> dict[str, Any]:
        """Show this registry an identity attestation that a peer registry signed for this owner's key."""
        return self._request("POST", f"/v1/owners/{owner_id}/identity/attestation",
                             {"attestation": attestation}, sign=True)

    def publisher_challenge(self, owner_id: str) -> dict[str, Any]:
        """Text to sign with a code-signing certificate, to prove the owner is that publisher."""
        return self._request("POST", f"/v1/owners/{owner_id}/identity/publisher", {}, sign=True)

    def publisher_verify(self, owner_id: str, signature: bytes) -> dict[str, Any]:
        """Send the signed challenge (a CMS / PKCS #7 file that includes the text)."""
        import base64

        return self._request("POST", f"/v1/owners/{owner_id}/identity/publisher/verify",
                             {"signature": base64.b64encode(signature).decode()}, sign=True)

    def appeal(self, case_id: str, statement: str, evidence: list[str] | None = None) -> dict[str, Any]:
        """The stamp's owner appeals a decision on their stamp, once, within the appeal window."""
        return self._request("POST", f"/v1/disputes/{case_id}/appeal",
                             {"statement": statement, "evidence": evidence or []}, sign=True)

    def arbiter_statement(self, case_id: str, act: str, **fields: Any) -> dict[str, Any]:
        """Sign an arbiter's statement about a case with this client's key, and hand it in."""
        if self.key is None:
            raise ValueError("an arbiter statement needs the arbiter's key")
        case = self._request("GET", f"/v1/disputes/{case_id}", sign=False)   # the key is not an owner's
        token = claims.sign_statement(self.key, self.base, case_id, case["stamp_id"], act, stage=case["status"], **fields)
        return self._request("POST", f"/v1/disputes/{case_id}/arbiter", {"statement": token}, sign=False)

    def arbiter_origin(self, stamp_id: str, act: str, files: list[str], reason: str) -> dict[str, Any]:
        """Sign an arbiter's statement about the origin of exact files of a stamp with this client's key, and hand
        it in (0.7.2). act: "confirm-origin" or "withdraw-origin"."""
        if self.key is None:
            raise ValueError("an arbiter statement needs the arbiter's key")
        token = claims.sign_origin(self.key, self.base, stamp_id, act, files, reason)
        return self._request("POST", f"/v1/stamps/{stamp_id}/origin", {"statement": token}, sign=False)

    def withdraw_codesign_key(self, owner_id: str, key: str) -> dict[str, Any]:
        """Forget a code-signing key this owner proved: files signed with it no longer show origin (0.7.2)."""
        return self._request("DELETE", f"/v1/owners/{owner_id}/codesign-keys/{key}", {}, sign=True)

    def respond(self, case_id: str, statement: str, evidence: list[str] | None = None) -> dict[str, Any]:
        """Answer a notice the registry operator issued on one of your stamps."""
        return self._request("POST", f"/v1/disputes/{case_id}/response",
                             {"statement": statement, "evidence": evidence or []}, sign=True)

    def add_domain(self, owner_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/owners/{owner_id}/domains", {"domain": domain}, sign=True)

    def verify_domain(self, owner_id: str, domain: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/owners/{owner_id}/domains/{domain}/verify", {}, sign=True)

    def set_webhook(self, owner_id: str, url: str | None, fmt: str = "json") -> dict[str, Any]:
        return self._request("PUT", f"/v1/owners/{owner_id}/webhook", {"url": url, "format": fmt}, sign=True)

    def alerts(self, since: int = 0) -> dict[str, Any]:
        return self._request("GET", "/v1/alerts", params={"since": since}, sign=True)

    def _claim(self, act: str, **fields: Any) -> str:
        assert self.key is not None, "an owner key is required"
        return claims.sign(self.key, act, **fields)

    def register(self, bundle: dict[str, Any], *, title: str, policy: dict[str, Any] | None = None,
                 version: str | None = None, kind: str | None = None,
                 description: str | None = None, listed: bool = True, exclusive: bool = True,
                 dry_run: bool = False, report: dict[str, Any] | None = None,
                 keep: Callable[[str, int, dict[str, Any]], None] | None = None,
                 shows_listed: bool = False) -> dict[str, Any]:
        """Register a stamp. ``exclusive=False`` shares the content with other owners who use the same
        policy. ``dry_run=True`` stores nothing and returns who else already stamps this content; a
        conflicting earlier stamp raises RegistryError 409 either way. ``keep(stamp_id, i, upload)`` is
        called as each upload is accepted, so an upload that went in is kept even if a later one fails.
        Files go without their names or paths: the registry names a file by its place, as "#3".

        ``bundle["shipped"]``: the SHA-256 of files that the owner ships and does not claim, apart from its files. The
        first upload carries them, to a registry that lists them, and the claim says how many they are. ``report``: what
        the claim says of the report that the owner answered (report.summary) (0.7.9). ``shows_listed``: the caller
        shows the owner which of the files others list as not theirs (by_places), so no alert has to (0.7.10)."""
        if dry_run and not self.supports("dry-run"):
            # an older registry would ignore the flag and register for real
            raise RegistryError(501, "this registry does not support dry runs (it runs an older version)")
        shows = {"listed_shown": True} if shows_listed else {}
        shipped = list(bundle.get("shipped") or ())
        shipped = shipped if shipped and not dry_run and self.supports(SHIPPED) else []
        # one for all of the uploads, so that one which is sent again stays the same
        salt = {"salt": secrets.token_hex(16)} if not dry_run and self.supports(SALTED) else {}
        bundle = registration_bundle(bundle)   # no file names or paths leave this machine
        files = bundle["files"]
        parts: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        size = 0
        for e in files:
            esz = len(json.dumps(e))
            if cur and (len(cur) >= UPLOAD_MAX_FILES or size + esz > UPLOAD_MAX_BYTES):
                parts.append(cur)
                cur, size = [], 0
            cur.append(e)
            size += esz
        if cur or not parts:
            parts.append(cur)

        def first_upload(part: list[dict[str, Any]]) -> dict[str, Any]:
            return {**{k: v for k, v in bundle.items() if k != "files"}, **({"shipped": shipped} if shipped else {}),
                    **salt, "files": part}

        def later_upload(part: list[dict[str, Any]]) -> dict[str, Any]:
            return {"files": part, "recipes": bundle.get("recipes"), **salt}

        def patient(call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
            """A call that waits for the owner's rate to refill, rather than leave a registration half sent. The
            registry checks it before it stores anything, so a refused call stored nothing. Each try signs afresh. A
            limit that refills only in an hour or a day is not waited for (0.7.8)."""
            for attempt in range(RATE_TRIES):
                try:
                    return call()
                except RegistryError as exc:
                    if exc.status != 429 or attempt == RATE_TRIES - 1 or (exc.after or 0) > 60:
                        raise
                    time.sleep(RATE_WAIT)
            raise AssertionError("unreachable")

        def ask(part: list[dict[str, Any]], dry: bool) -> dict[str, Any]:
            body = first_upload(part)

            def send() -> dict[str, Any]:
                # none for a dry run: whoever got one could store the stamp with it (0.7.9)
                claim = None if dry else self._claim(
                    "register", title=title, version=version, policy=claims.policy_digest(policy),
                    files=claims.files_digest(part, **salt), n=len(part), listed=listed, exclusive=exclusive,
                    sent=digest_json(body), **({"shipped": len(shipped)} if shipped else {}),
                    **({"report": report} if report else {}))
                return self._request("POST", "/v1/stamps", {
                    "title": title, "policy": policy, "version": version, "kind": kind, "description": description,
                    "bundle": body, "listed": listed, "exclusive": exclusive, "claim": claim, "dry_run": dry, **shows},
                    sign=True)
            return patient(send)

        def add(part: list[dict[str, Any]], sid: str) -> dict[str, Any]:
            body = later_upload(part)

            def send() -> dict[str, Any]:
                claim = self._claim("files", stamp=sid, files=claims.files_digest(part, **salt), n=len(part),
                                    sent=digest_json(body))
                return self._request("POST", f"/v1/stamps/{sid}/files", {**body, "claim": claim, **shows}, sign=True,
                                     busy_tries=max(self.busy_tries, RATE_TRIES))
            return patient(send)

        res: dict[str, Any] = {}
        sent_parts: list[dict[str, Any]] = []   # each upload exactly as sent: keep them to move the stamp later
        sid, start, waiting = None, 0, deque(parts)   # start: the place of the next upload's first file
        gone, reached = 0, False   # the tries in a row that failed, and whether one may have reached the registry
        while waiting:
            part = waiting.popleft()
            try:
                more = ask(part, dry_run) if sid is None else add(part, sid)
            except (RegistryError, httpx.TransportError) as exc:
                if isinstance(exc, RegistryError) and exc.status == 413 and len(part) > 1:
                    # more than this registry takes at once, of which it stored nothing: in two uploads (0.7.8)
                    waiting.extendleft((part[len(part) // 2:], part[:len(part) // 2]))
                    continue
                unsent = isinstance(exc, UNSENT)
                if _lost(exc) and gone < GONE_TRIES and (unsent or sid is not None and self.supports(UPLOADS_ONCE)):
                    gone, reached = gone + 1, reached or not unsent
                    self.sleep(GONE_WAIT)
                    waiting.appendleft(part)
                    continue
                exc.start = start   # type: ignore[union-attr]   # the place of the first file of what failed
                if sid is not None:
                    exc.part = (sid, start, len(files))   # type: ignore[union-attr]
                    exc.maybe = len(part) if reached or _lost(exc) and not unsent else 0   # type: ignore[union-attr]
                raise
            gone, reached = 0, False
            if not res:
                res = more
            else:
                _merge_answers(res, more, start)
            if more.get("repeated"):   # stored before, and only its answer was lost
                res["repeated"] = res.get("repeated", 0) + 1
            start += len(part)
            if dry_run:   # the registry checks each upload on its own, so it asks about every one (sixteenth review)
                continue
            if sid is None:
                sid = res["stamp"]["id"]
                sent_parts.append(first_upload(part))
            else:
                sent_parts.append(later_upload(part))
                res["stored"]["files"] += more["stored"]["files"]
                res["stored"]["features"] += more["stored"]["features"]
                res["conflicts"].extend(more["conflicts"])
            if keep:
                keep(sid, len(sent_parts) - 1, sent_parts[-1])
        if dry_run:
            return res
        for tries in range(GONE_TRIES + 1) if len(sent_parts) > 1 else ():
            try:   # the stamp with all its files. Where that cannot be read, its uploads are in all the same
                got = self.stamp(sid)   # type: ignore[arg-type]
                if isinstance(got, dict) and got.get("id") == sid:
                    res["stamp"] = got
                else:   # a page that a gateway or a portal answered with, as if it were the registry's
                    res["stamp_unread"] = True
                break
            except (RegistryError, httpx.TransportError) as exc:
                if not _lost(exc) or tries == GONE_TRIES:
                    res["stamp_unread"] = True   # as the first upload's answer had it (fourteenth review)
                    break
                self.sleep(GONE_WAIT)
        res["sent"] = sent_parts
        return res

    def registered_before(self, bundle: dict[str, Any], *, title: str, policy: dict[str, Any] | None = None,
                          exclusive: bool = True, whole: bool = False, refused: RegistryError | None = None
                          ) -> tuple[list[dict[str, Any]], dict[str, Any] | None, dict[int, int]]:
        """The stamps of other owners that would refuse these files: they hold one of them byte for byte, or one of
        them carries their marker. Each is as the registry's refusal names it, with ``places``: the places of the files
        in the bundle, ``marked``: of those that only carry its marker, and ``refusal``: what the registry signed. It
        stores nothing.

        It sends each file's digest, size, kind, marker and signer, and no features, so it costs little for a large
        project. A marker alone refuses nothing, so a changed copy that carries one is found only with ``whole``, which
        sends all that a registration would. ``refused``: the refusal of such a dry run of all these files, so that they
        are not sent again. With ``whole``, the second value is what the registry says of the files that are left, or
        None when they went in more than one question (0.7.9). The third: which of the files that are left others list
        as shipped and not theirs, by their places in the bundle, each with how many owners (0.7.10)."""
        light = bundle["files"] if whole else [{k: e[k] for k in ("path", "size", "kind", "sha256", "markers",
                                                                  "signed_by") if k in e} for e in bundle["files"]]
        out: dict[str, dict[str, Any]] = {}
        alone, answer = whole and len(light) <= UPLOAD_MAX_FILES, None
        elsewhere: dict[int, int] = {}
        for start in range(0, len(light), UPLOAD_MAX_FILES):
            left = list(range(start, min(start + UPLOAD_MAX_FILES, len(light))))
            while left:   # an answer lists so many stamps and files, so it is asked again without those
                try:
                    if alone and refused is not None:
                        known, refused = refused, None
                        raise known
                    answer = self.register(
                        {**{k: v for k, v in bundle.items() if k in ("format", "generator", "kind")},
                         **({"recipes": bundle["recipes"]} if whole and bundle.get("recipes") else {}),
                         "files": [light[i] for i in left]}, title=title, policy=policy, exclusive=exclusive,
                        dry_run=True)
                    elsewhere.update((left[i], n) for i, n in by_places(answer, "listed_by_others").items()
                                     if i < len(left))
                    break
                except RegistryError as exc:
                    found = exc.detail.get("existing") if isinstance(exc.detail, dict) else None
                    found = [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []
                    here = [f"#{i}" for i in left]
                    for x in found:   # named by their places in this question: here, by those in the bundle
                        for k in ("matched_files", "copy_files", "marker_files"):
                            x[k] = [local_path(n, here) for n in x.get(k) or [] if isinstance(n, str)]
                    # an owner's own stamp that a case suspended refuses too, and names no other owner
                    if exc.status != 409 or not found or not all("owner" in x for x in found):
                        raise
                    asked = left[getattr(exc, "start", 0):]   # the files of the upload that was refused, and after it
                    gone: set[int] = set()
                    for x in found:
                        if not x.get("conflict", True):
                            continue   # it shares the content under the same policy
                        at, marked = ({asked[i] for i in x.get(k) or [] if isinstance(i, int) and 0 <= i < len(asked)}
                                      for k in ("copy_idx", "marker_idx"))
                        old = out.setdefault(str(x.get("stamp")), {**x, "places": [], "marked": [],
                                                                  "refusal": exc.detail.get("refusal")})
                        old["places"] = sorted({*old["places"], *at})
                        old["marked"] = sorted({*old["marked"], *marked})
                        gone |= at
                    if not gone:
                        raise
                    left = [i for i in left if i not in gone]
        return list(out.values()), answer if alone else None, elsewhere

    def set_policy(self, stamp_id: str, policy: dict[str, Any]) -> dict[str, Any]:
        claim = self._claim("policy", stamp=stamp_id, policy=claims.policy_digest(policy))
        return self._request("PUT", f"/v1/stamps/{stamp_id}/policy", {"policy": policy, "claim": claim}, sign=True)

    def set_listed(self, stamp_id: str, listed: bool) -> dict[str, Any]:
        """Listed stamps appear in search. Unlisted stamps are still reachable by link and still match checks."""
        claim = self._claim("listing", stamp=stamp_id, listed=listed)
        return self._request("PUT", f"/v1/stamps/{stamp_id}/listing", {"listed": listed, "claim": claim}, sign=True)

    def withdraw(self, stamp_id: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/stamps/{stamp_id}/withdraw",
                             {"claim": self._claim("withdraw", stamp=stamp_id)}, sign=True)

    def disclaim(self, stamp_id: str, shas: Iterable[str],
                 keep: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        """Let go of files of a stamp that are not the owner's after all, by their SHA-256, for good. The registry takes
        at most claims.MAX_DISCLAIMED at once, and all but the stamp's last file. ``keep`` gets what was signed, with
        the files and the salt, before it is sent (0.7.10)."""
        shas = sorted(set(shas))
        said = {"salt": secrets.token_hex(16), "files": shas}
        said["claim"] = self._claim("disclaim", stamp=stamp_id, n=len(shas),
                                    files=claims.disclaimed_digest(shas, str(said["salt"])))
        if keep:
            keep({"stamp": stamp_id, **said})
        lost = waited = 0
        while True:
            try:
                return self._request("POST", f"/v1/stamps/{stamp_id}/disclaim", said, sign=True)
            except (RegistryError, httpx.TransportError) as exc:
                if _lost(exc) and lost < 2:   # sent again after a lost answer, it is answered as done
                    lost += 1
                    self.sleep(GONE_WAIT)
                elif isinstance(exc, RegistryError) and exc.status == 429 and (exc.after or 0) <= 60 \
                        and waited < RATE_TRIES:   # as an owner with hundreds of stamps, whose rate refills soon
                    waited += 1
                    self.sleep(RATE_WAIT)
                else:
                    raise

    def disclaimers(self, stamp_id: str) -> list[dict[str, Any]]:
        """What the owner signed about files that a stamp of theirs let go of, with those files (0.7.10)."""
        out: list[dict[str, Any]] = []
        after: int | None = 0
        while after is not None:   # an answer holds some thousand files
            some = self._request("GET", f"/v1/stamps/{stamp_id}/disclaimers", params={"after": after}, sign=True)
            out += some["disclaimers"]
            after = some["next"] if some["next"] and some["next"] > after else None
        return out

    def questions(self, stamp: str | None = None) -> list[dict[str, Any]]:
        """The files that this owner's live stamps claim, or one stamp alone, and that others list as shipped and not
        theirs, or this owner in another stamp: the ones first that most owners list (0.7.10)."""
        out: list[dict[str, Any]] = []
        after = ""
        while True:   # an answer looks at some thousand files
            got = self._request("GET", "/v1/questions", params={"after": after, **({"stamp": stamp} if stamp else {})},
                                sign=True)
            out += got["files"]
            if str(got.get("next") or "") <= after:
                return sorted(out, key=lambda f: (-f["owners"], f["sha256"]))
            after = str(got["next"])

    def claiming(self, shas: Iterable[str]) -> dict[str, list[str]]:
        """Which live stamps of this owner claim these files, by their SHA-256 (0.7.10)."""
        shas = sorted(set(shas))
        out: dict[str, list[str]] = {}
        for i in range(0, len(shas), claims.MAX_DISCLAIMED):
            ask, after = {"files": shas[i:i + claims.MAX_DISCLAIMED]}, ["", ""]
            while True:   # an answer names some thousand stamps
                got = self._request("POST", "/v1/claiming", {**ask, "after": after}, sign=True)
                for sha, stamps in got["files"].items():
                    out.setdefault(sha, []).extend(stamps)
                if (got.get("next") or ["", ""]) <= after:
                    break
                after = got["next"]
        return out

    def attest(self, stamp_id: str) -> dict[str, Any]:
        """Sign a stamp that was registered before owner claims existed, as the registry shows it now."""
        d = self.stamp(stamp_id)
        claim = self._claim("attest", stamp=stamp_id, title=d["title"], version=d.get("version"),
                            policy=digest_json(d["policy"]), n=d["files"])
        return self._request("POST", f"/v1/stamps/{stamp_id}/attest", {"claim": claim}, sign=True)

    @staticmethod
    def read_receipt(token: str) -> dict[str, Any]:
        """The contents of a registration receipt (not verified; use the registry's keys to verify)."""
        return jws_decode_unverified(token)[1]

    def revoke(self, jti: str) -> dict[str, Any]:
        return self._request("POST", "/v1/tokens/revoke", {"jti": jti}, sign=True)

    # ------------------------------------------------------------ agents
    def create_agent(self, name: str, url: str | None = None, contact: str | None = None) -> dict[str, Any]:
        assert self.key is not None, "an agent key is required"
        return self._request("POST", "/v1/agents", {"name": name, "url": url, "contact": contact,
                                                    "jwk": public_jwk(self.key)}, sign=True)


def _doh_txt(name: str) -> list[str]:
    """TXT records for ``name`` from two public DNS-over-HTTPS resolvers."""
    last: Exception | None = None
    for endpoint in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        try:
            r = httpx.get(endpoint, params={"name": name, "type": "TXT"}, headers={"accept": "application/dns-json"},
                          timeout=8)
            r.raise_for_status()
            return [str(a.get("data", "")).replace('" "', "").strip('"') for a in r.json().get("Answer", [])
                    if a.get("type") == 16]
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise RuntimeError(str(last))
