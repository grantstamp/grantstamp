# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Data access for the registry: owners, keys, domains, agents, stamps, files,
features, events, alerts, the transparency log, revocations and disputes."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from grantstamp import brand
from grantstamp.crypto import generate_key, jwk_to_public_key, jws_sign, private_key_from_pem, private_key_to_pem, public_jwk, thumbprint
from grantstamp.fingerprint.image import bands as dhash_bands
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import canonical_json, digest_json, hex_to_u64, i64_to_u64, new_id, now, sha256_hex, u64_to_i64
from grantstamp.fingerprint.background import is_background
from .db import Database

LAYER_IDS = {"chunks": 1, "strings": 2, "winnow": 3, "dhash": 4, "symbols": 5}
SIM_LAYER_NAMES = ("chunks", "strings", "winnow", "symbols")
LOG_GENESIS = "0" * 64
LOGHEAD_TYP = "grantstamp-loghead+jws"
RECEIPT_TYP = "grantstamp-receipt+jws"


class Store:
    def __init__(self, db: Database):
        self.db = db
        self._registry_key: Ed25519PrivateKey | None = None
        self._secret: bytes | None = None

    # ------------------------------------------------------------ meta / keys
    def meta_get(self, k: str) -> str | None:
        row = self.db.one("SELECT v FROM meta WHERE k = ?", (k,))
        return row["v"] if row else None

    def meta_set(self, k: str, v: str) -> None:
        self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (k, v))

    def registry_key(self, pem_override: str | None = None) -> Ed25519PrivateKey:
        if self._registry_key is None:
            if pem_override:
                self._registry_key = private_key_from_pem(pem_override)
            else:
                pem = self.meta_get("registry_key_pem")
                if pem is None:
                    key = generate_key()
                    self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING",
                                    ("registry_key_pem", private_key_to_pem(key).decode()))
                    pem = self.meta_get("registry_key_pem")
                self._registry_key = private_key_from_pem(pem)  # type: ignore[arg-type]
        return self._registry_key

    def secret(self) -> bytes:
        if self._secret is None:
            v = self.meta_get("server_secret")
            if v is None:
                self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING",
                                ("server_secret", secrets.token_hex(32)))
                v = self.meta_get("server_secret")
            self._secret = bytes.fromhex(v)  # type: ignore[arg-type]
        return self._secret

    def principal_hash(self, text: str) -> str:
        return hmac.new(self.secret(), text.encode(), hashlib.sha256).hexdigest()[:20]

    def add_key(self, kid: str, ptype: str, pid: str, jwk: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT INTO keys (kid, ptype, pid, jwk, created) VALUES (?, ?, ?, ?, ?)",
            (kid, ptype, pid, json.dumps(jwk), now()),
        )

    def key_info(self, kid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM keys WHERE kid = ? AND revoked IS NULL", (kid,))
        if not row:
            return None
        row["jwk"] = json.loads(row["jwk"])
        return row

    def public_key(self, kid: str) -> Ed25519PublicKey | None:
        info = self.key_info(kid)
        return jwk_to_public_key(info["jwk"]) if info else None

    def keys_for(self, pid: str) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT kid, jwk, created FROM keys WHERE pid = ? AND revoked IS NULL", (pid,))
        return [{"kid": r["kid"], "jwk": json.loads(r["jwk"]), "created": r["created"]} for r in rows]

    # ------------------------------------------------------------ transparency log
    def log_append(self, kind: str, subject: str, payload: Any) -> dict[str, Any]:
        with self.db.transaction():
            last = self.db.one("SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1")
            seq = (last["seq"] + 1) if last else 1
            prev = last["hash"] if last else LOG_GENESIS
            entry = {"seq": seq, "ts": now(), "kind": kind, "subject": subject,
                     "digest": digest_json(payload), "prev": prev}
            entry["hash"] = sha256_hex(canonical_json(entry))
            self.db.execute(
                "INSERT INTO log (seq, ts, kind, subject, digest, prev, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (entry["seq"], entry["ts"], kind, subject, entry["digest"], prev, entry["hash"]),
            )
        return entry

    def log_entries(self, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM log WHERE seq > ? ORDER BY seq LIMIT ?", (after, min(limit, 5000)))

    def log_head(self, public_url: str) -> dict[str, Any]:
        last = self.db.one("SELECT seq, hash, ts FROM log ORDER BY seq DESC LIMIT 1")
        head = {"registry": public_url, "seq": last["seq"] if last else 0,
                "hash": last["hash"] if last else LOG_GENESIS, "at": now()}
        return {**head, "jws": jws_sign(head, self.registry_key(), typ=LOGHEAD_TYP)}

    # ------------------------------------------------------------ owners and domains
    def create_owner(self, name: str, contact: str | None, url: str | None, jwk: dict[str, Any]) -> dict[str, Any]:
        oid = new_id(brand.ID_OWNER)
        with self.db.transaction():
            self.db.execute("INSERT INTO owners (id, name, contact, url, created) VALUES (?, ?, ?, ?, ?)",
                            (oid, name, contact, url, now()))
            self.add_key(thumbprint(jwk), "owner", oid, jwk)
        self.log_append("owner.created", oid, {"name": name, "jwk": jwk})
        return self.owner(oid)  # type: ignore[return-value]

    def owner(self, oid: str) -> dict[str, Any] | None:
        return self.db.one("SELECT * FROM owners WHERE id = ?", (oid,))

    def owner_public(self, oid: str) -> dict[str, Any] | None:
        o = self.owner(oid)
        if not o:
            return None
        domains = self.db.query(
            "SELECT domain, method, verified_at FROM domains WHERE owner_id = ? AND verified_at IS NOT NULL", (oid,))
        return {
            "id": o["id"], "name": o["name"], "url": o["url"], "status": o["status"], "created": o["created"],
            "verified_domains": [d["domain"] for d in domains],
            "verified": bool(domains),
            "keys": [{"kid": k["kid"], "jwk": k["jwk"]} for k in self.keys_for(oid)],
        }

    def set_webhook(self, oid: str, url: str | None, fmt: str) -> None:
        self.db.execute("UPDATE owners SET webhook_url = ?, webhook_format = ? WHERE id = ?", (url, fmt, oid))

    def domain_challenge(self, oid: str, domain: str, kid: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (oid, domain))
        if row:
            return row
        challenge = f"grantstamp-verify={oid}:{kid}"
        self.db.execute("INSERT INTO domains (owner_id, domain, challenge, created) VALUES (?, ?, ?, ?)",
                        (oid, domain, challenge, now()))
        return self.db.one("SELECT * FROM domains WHERE owner_id = ? AND domain = ?", (oid, domain))  # type: ignore

    def mark_domain_verified(self, oid: str, domain: str, method: str) -> None:
        self.db.execute("UPDATE domains SET verified_at = ?, method = ? WHERE owner_id = ? AND domain = ?",
                        (now(), method, oid, domain))
        self.log_append("domain.verified", oid, {"domain": domain, "method": method})

    def domain_owners(self, domain: str) -> list[str]:
        rows = self.db.query("SELECT owner_id FROM domains WHERE domain = ? AND verified_at IS NOT NULL", (domain,))
        return [r["owner_id"] for r in rows]

    # ------------------------------------------------------------ agents
    def create_agent(self, name: str, url: str | None, contact: str | None, jwk: dict[str, Any],
                     trust: str = "registered") -> dict[str, Any]:
        aid = new_id(brand.ID_AGENT)
        with self.db.transaction():
            self.db.execute("INSERT INTO agents (id, name, url, contact, trust, created) VALUES (?, ?, ?, ?, ?, ?)",
                            (aid, name, url, contact, trust, now()))
            self.add_key(thumbprint(jwk), "agent", aid, jwk)
        return self.agent(aid)  # type: ignore[return-value]

    def agent(self, aid: str) -> dict[str, Any] | None:
        return self.db.one("SELECT * FROM agents WHERE id = ?", (aid,))

    def agent_by_url(self, url: str) -> dict[str, Any] | None:
        return self.db.one("SELECT * FROM agents WHERE url = ?", (url,))

    def set_agent_trust(self, aid: str, trust: str) -> None:
        self.db.execute("UPDATE agents SET trust = ? WHERE id = ?", (trust, aid))
        self.log_append("agent.trust", aid, {"trust": trust})

    # ------------------------------------------------------------ stamps and files
    def create_stamp(self, owner_id: str, title: str, version: str | None, kind: str | None,
                    description: str | None, policy: dict[str, Any], listed: bool = True) -> str:
        sid = new_id(brand.ID_STAMP)
        t = now()
        self.db.execute(
            "INSERT INTO stamps (id, owner_id, title, version, kind, description, policy, status, listed, "
            "created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)",
            (sid, owner_id, title, version, kind, description, json.dumps(policy), 1 if listed else 0, t, t),
        )
        return sid

    def stamp(self, sid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM stamps WHERE id = ?", (sid,))
        if row:
            row["policy"] = json.loads(row["policy"])
        return row

    def stamps_for_owner(self, oid: str) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM stamps WHERE owner_id = ? ORDER BY created", (oid,))
        for r in rows:
            r["policy"] = json.loads(r["policy"])
        return rows

    def stamp_public(self, sid: str) -> dict[str, Any] | None:
        d = self.stamp(sid)
        if not d:
            return None
        return {
            "id": d["id"], "title": d["title"], "version": d["version"], "kind": d["kind"],
            "description": d["description"], "status": d["status"], "conflict_with": d["conflict_with"],
            "files": d["files"], "bytes": d["bytes"], "created": d["created"], "updated": d["updated"],
            "listed": bool(d["listed"]), "owner_signed": self.owner_signed(sid),
            "policy": d["policy"], "owner": self.owner_public(d["owner_id"]),
        }

    def set_listed(self, sid: str, listed: bool) -> None:
        self.db.execute("UPDATE stamps SET listed = ?, updated = ? WHERE id = ?", (1 if listed else 0, now(), sid))
        self.log_append("stamp.listing", sid, {"listed": listed})

    def search_stamps(self, q: str = "", owner_id: str | None = None, before: int | None = None,
                      limit: int = 20) -> list[dict[str, Any]]:
        """Listed, active stamps, newest first. ``q`` matches the title, version, kind or owner name."""
        where = ["s.listed = 1", "s.status = 'active'", "o.status = 'active'"]
        params: list[Any] = []
        for word in q.lower().split()[:6]:
            like = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(LOWER(s.title) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(s.version, '')) LIKE ? ESCAPE '\\' "
                         "OR LOWER(COALESCE(s.kind, '')) LIKE ? ESCAPE '\\' OR LOWER(o.name) LIKE ? ESCAPE '\\')")
            params += [like, like, like, like]
        if owner_id:
            where.append("s.owner_id = ?")
            params.append(owner_id)
        if before:
            where.append("s.created < ?")
            params.append(before)
        rows = self.db.query(
            "SELECT s.id, s.title, s.version, s.kind, s.files, s.created, s.owner_id, o.name AS owner_name "
            "FROM stamps s JOIN owners o ON o.id = s.owner_id WHERE " + " AND ".join(where) +
            " ORDER BY s.created DESC, s.id LIMIT ?", (*params, max(1, min(limit, 50))))
        verified = {r["owner_id"] for r in self.db.in_batches(
            "SELECT DISTINCT owner_id FROM domains WHERE verified_at IS NOT NULL AND owner_id IN ({IN})",
            sorted({r["owner_id"] for r in rows}))} if rows else set()
        return [{"id": r["id"], "title": r["title"], "version": r["version"], "kind": r["kind"],
                 "files": r["files"], "created": r["created"],
                 "owner": {"id": r["owner_id"], "name": r["owner_name"], "verified": r["owner_id"] in verified}}
                for r in rows]

    # ------------------------------------------------------------ owner claims and proofs
    def add_claim(self, sid: str, act: str, kid: str, jws: str) -> None:
        self.db.execute("INSERT INTO claims (stamp_id, act, kid, jws, ts) VALUES (?, ?, ?, ?, ?)",
                        (sid, act, kid, jws, now()))

    def claims_for(self, sid: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT act, kid, jws, ts FROM claims WHERE stamp_id = ? ORDER BY id", (sid,))

    def owner_signed(self, sid: str) -> bool:
        return self.db.one("SELECT 1 AS x FROM claims WHERE stamp_id = ? AND act IN ('register', 'attest') LIMIT 1",
                           (sid,)) is not None

    def log_for(self, subject: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM log WHERE subject = ? ORDER BY seq", (subject,))

    def owner_domains(self, oid: str) -> list[dict[str, Any]]:
        return self.db.query("SELECT domain, method, challenge, verified_at FROM domains "
                             "WHERE owner_id = ? AND verified_at IS NOT NULL ORDER BY domain", (oid,))

    def owner_usage(self, oid: str) -> dict[str, int]:
        """What an owner's live stamps hold. Features are what takes room in the database."""
        row = self.db.one("SELECT COUNT(*) AS stamps, COALESCE(SUM(files), 0) AS files FROM stamps "
                          "WHERE owner_id = ? AND status != 'withdrawn'", (oid,))
        feats = self.db.one(
            "SELECT COALESCE(SUM(COALESCE(chunks_k, 0) + COALESCE(strings_k, 0) + COALESCE(winnow_k, 0) + "
            "COALESCE(symbols_k, 0)), 0) AS n FROM files WHERE owner_id = ?", (oid,))
        return {"stamps": int(row["stamps"]), "files": int(row["files"]),  # type: ignore[index]
                "features": int(feats["n"])}  # type: ignore[index]

    def features_stored(self) -> dict[str, int]:
        """Fingerprint features held by the whole registry, and by owners with no verified domain."""
        total = "COALESCE(SUM(COALESCE(chunks_k, 0) + COALESCE(strings_k, 0) + COALESCE(winnow_k, 0) + " \
                "COALESCE(symbols_k, 0)), 0) AS n"
        every = self.db.one(f"SELECT {total} FROM files")
        unverified = self.db.one(
            f"SELECT {total} FROM files WHERE owner_id NOT IN "
            "(SELECT owner_id FROM domains WHERE verified_at IS NOT NULL)")
        return {"total": int(every["n"]), "unverified": int(unverified["n"])}  # type: ignore[index]

    def purge_files(self, sid: str) -> None:
        """Delete a stamp's fingerprints (after the owner withdraws it). The stamp record and log stay."""
        with self.db.transaction():
            self.db.execute("DELETE FROM feats WHERE file_id IN (SELECT id FROM files WHERE stamp_id = ?)", (sid,))
            self.db.execute("DELETE FROM stamp_markers WHERE stamp_id = ?", (sid,))
            self.db.execute("DELETE FROM files WHERE stamp_id = ?", (sid,))

    def database_bytes(self) -> int | None:
        if self.db.dialect != "postgres":
            return None
        row = self.db.one("SELECT pg_database_size(current_database()) AS n")
        return int(row["n"]) if row else None

    def owner_verified(self, oid: str) -> bool:
        return self.db.one("SELECT 1 AS x FROM domains WHERE owner_id = ? AND verified_at IS NOT NULL LIMIT 1",
                           (oid,)) is not None

    def update_policy(self, sid: str, policy: dict[str, Any]) -> None:
        self.db.execute("UPDATE stamps SET policy = ?, updated = ? WHERE id = ?", (json.dumps(policy), now(), sid))
        self.log_append("stamp.policy", sid, policy)

    def set_stamp_status(self, sid: str, status: str, conflict_with: str | None = None) -> None:
        self.db.execute("UPDATE stamps SET status = ?, conflict_with = COALESCE(?, conflict_with), updated = ? "
                        "WHERE id = ?", (status, conflict_with, now(), sid))
        self.log_append("stamp.status", sid, {"status": status, "conflict_with": conflict_with})

    def add_files(self, sid: str, owner_id: str, files: list[dict[str, Any]]) -> dict[str, int]:
        """Store file records and their features. Background features are dropped."""
        n_feats = 0
        added_bytes = 0
        with self.db.transaction():
            for e in files:
                lay = {k: e.get(k) for k in SIM_LAYER_NAMES}
                fid = self.db.insert_returning_id(
                    "INSERT INTO files (stamp_id, owner_id, path, size, kind, sha256, chunks_s, chunks_k, "
                    "strings_s, strings_k, winnow_s, winnow_k, symbols_s, symbols_k, dhash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (sid, owner_id, str(e.get("path", ""))[:1024], int(e.get("size", 0)), e.get("kind"),
                     str(e["sha256"]).lower(),
                     *(x for k in SIM_LAYER_NAMES
                       for x in ((lay[k]["s"], len(lay[k]["h"])) if lay[k] else (None, None))),
                     e.get("dhash")),
                )
                rows = []
                for name in SIM_LAYER_NAMES:
                    if not lay[name]:
                        continue
                    lid = LAYER_IDS[name]
                    for hx in lay[name]["h"]:
                        h = hex_to_u64(hx)
                        if is_background(name, h):
                            continue
                        rows.append((lid, u64_to_i64(h), fid))
                if e.get("dhash"):
                    for b in dhash_bands(e["dhash"]):
                        rows.append((LAYER_IDS["dhash"], b, fid))
                self.db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, ?)", rows)
                n_feats += len(rows)
                for m in e.get("markers", []) or []:
                    if m == sid:
                        self.db.execute("INSERT INTO stamp_markers (stamp_id, file_id) VALUES (?, ?)", (sid, fid))
                if "!/" not in str(e.get("path", "")):
                    added_bytes += int(e.get("size", 0))
            self.db.execute("UPDATE stamps SET files = files + ?, bytes = bytes + ?, updated = ? WHERE id = ?",
                            (len(files), added_bytes, now(), sid))
        return {"files": len(files), "features": n_feats}

    def set_stamp_digest(self, sid: str, digest: str) -> None:
        self.db.execute("UPDATE stamps SET digest = ? WHERE id = ?", (digest, sid))

    def exact_suffixes(self, prefix: str, limit: int = 5000) -> list[str]:
        rows = self.db.query(
            "SELECT DISTINCT f.sha256 FROM files f JOIN stamps d ON d.id = f.stamp_id "
            "WHERE f.sha256 >= ? AND f.sha256 < ? AND d.status = 'active' LIMIT ?",
            (prefix, prefix + "g", limit))
        return sorted(r["sha256"][len(prefix):] for r in rows)

    # ------------------------------------------------------------ events and alerts
    def record_event(self, stamp_id: str, owner_id: str, band: str, score: float | None, principal: str,
                     ptype: str, use: str, decision: str, qd: str) -> None:
        self.db.execute(
            "INSERT INTO events (ts, stamp_id, owner_id, band, score, principal, ptype, use_, decision, qd) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now(), stamp_id, owner_id, band, score, principal, ptype, use, decision, qd))

    def recent_event_count(self, stamp_id: str, principal: str, since: int, bands: tuple[str, ...]) -> int:
        marks = ",".join("?" for _ in bands)
        row = self.db.one(
            f"SELECT COUNT(*) AS n FROM events WHERE stamp_id = ? AND principal = ? AND ts >= ? AND band IN ({marks})",
            (stamp_id, principal, since, *bands))
        return int(row["n"]) if row else 0

    def recent_alert(self, owner_id: str, stamp_id: str, kind: str, since: int, principal: str) -> bool:
        rows = self.db.query("SELECT detail FROM alerts WHERE owner_id = ? AND stamp_id = ? AND kind = ? AND ts >= ?",
                             (owner_id, stamp_id, kind, since))
        return any(json.loads(r["detail"]).get("principal") == principal for r in rows)

    def create_alert(self, owner_id: str, stamp_id: str | None, kind: str, detail: dict[str, Any]) -> dict[str, Any]:
        aid = new_id(brand.ID_ALERT)
        t = now()
        self.db.execute("INSERT INTO alerts (id, ts, owner_id, stamp_id, kind, detail) VALUES (?, ?, ?, ?, ?, ?)",
                        (aid, t, owner_id, stamp_id, kind, json.dumps(detail)))
        return {"id": aid, "ts": t, "owner_id": owner_id, "stamp_id": stamp_id, "kind": kind, "detail": detail}

    def alerts_for(self, owner_id: str, since: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM alerts WHERE owner_id = ? AND ts >= ? ORDER BY ts DESC LIMIT ?",
                             (owner_id, since, min(limit, 1000)))
        for r in rows:
            r["detail"] = json.loads(r["detail"])
        return rows

    def event_summary(self, owner_id: str, since: int) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT stamp_id, band, decision, COUNT(*) AS n, MAX(ts) AS last FROM events WHERE owner_id = ? "
            "AND ts >= ? GROUP BY stamp_id, band, decision ORDER BY last DESC", (owner_id, since))

    # ------------------------------------------------------------ tokens and disputes
    def revoke(self, jti: str, owner_id: str) -> None:
        self.db.execute("INSERT INTO revocations (jti, owner_id, ts) VALUES (?, ?, ?) ON CONFLICT (jti) DO NOTHING",
                        (jti, owner_id, now()))
        self.log_append("token.revoked", owner_id, {"jti": jti})

    def is_revoked(self, jti: str) -> bool:
        return self.db.one("SELECT jti FROM revocations WHERE jti = ?", (jti,)) is not None

    def create_dispute(self, stamp_id: str, claimant: str, contact: str, reason: str,
                       evidence: list[str]) -> dict[str, Any]:
        did = new_id(brand.ID_DISPUTE)
        self.db.execute(
            "INSERT INTO disputes (id, stamp_id, claimant, contact, reason, evidence, status, created) "
            "VALUES (?, ?, ?, ?, ?, ?, 'open', ?)",
            (did, stamp_id, claimant, contact, reason, json.dumps(evidence), now()))
        self.log_append("dispute.opened", did, {"stamp": stamp_id, "claimant": claimant})
        return self.dispute(did)  # type: ignore[return-value]

    def dispute(self, did: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM disputes WHERE id = ?", (did,))
        if row:
            row["evidence"] = json.loads(row["evidence"] or "[]")
        return row

    def resolve_dispute(self, did: str, status: str, resolution: str) -> None:
        self.db.execute("UPDATE disputes SET status = ?, resolution = ?, resolved = ? WHERE id = ?",
                        (status, resolution, now(), did))
        self.log_append("dispute.resolved", did, {"status": status, "resolution": resolution})

    # ------------------------------------------------------------ stats
    def stats(self) -> dict[str, int]:
        def count(sql: str) -> int:
            row = self.db.one(sql)
            return int(row["n"]) if row else 0

        return {
            "owners": count("SELECT COUNT(*) AS n FROM owners"),
            "verified_owners": count("SELECT COUNT(DISTINCT owner_id) AS n FROM domains WHERE verified_at IS NOT NULL"),
            "stamps": count("SELECT COUNT(*) AS n FROM stamps WHERE status = 'active'"),
            "files": count("SELECT COUNT(*) AS n FROM files"),
            "agents": count("SELECT COUNT(*) AS n FROM agents"),
            "log_entries": count("SELECT COUNT(*) AS n FROM log"),
            "checks_7d": self.counter_sum("checks", 7),
            "matched_checks_7d": int((self.db.one("SELECT COUNT(*) AS n FROM events WHERE ts >= ?",
                                                  (now() - 7 * 86400,)) or {"n": 0})["n"]),
        }

    def bump(self, name: str) -> None:
        import time as _t

        day = _t.strftime("%Y-%m-%d", _t.gmtime())
        self.db.execute("INSERT INTO counters (day, name, n) VALUES (?, ?, 1) "
                        "ON CONFLICT (day, name) DO UPDATE SET n = counters.n + 1", (day, name))

    def counter_sum(self, name: str, days: int) -> int:
        import time as _t

        since = _t.strftime("%Y-%m-%d", _t.gmtime(now() - (days - 1) * 86400))
        row = self.db.one("SELECT COALESCE(SUM(n), 0) AS n FROM counters WHERE name = ? AND day >= ?", (name, since))
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------ registry identity
    def registry_jwks(self) -> dict[str, Any]:
        jwk = public_jwk(self.registry_key())
        return {"keys": [{**jwk, "kid": thumbprint(jwk), "use": "sig", "alg": "EdDSA"}]}


def rate_filter(hashes: list[int], s: int) -> list[int]:
    return [h for h in hashes if keep(h, s)]


def u64(v: int) -> int:
    return i64_to_u64(v)
