# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Registry settings, read from GRANTSTAMP_* environment variables."""

from __future__ import annotations

import logging
import math
import os
from dataclasses import dataclass, field

from grantstamp.util import env

logger = logging.getLogger("grantstamp.server")


def _sources(value: str | None) -> str:
    """The Bitcoin sources: the public ones when unset, none when "off"."""
    from grantstamp.bitcoin import SOURCES

    if value is None or not value.strip():
        return ",".join(SOURCES)
    return "" if value.strip().lower() in ("off", "0", "none") else value.strip()


def _int(name: str, default: int) -> int:
    v = env(name)
    return int(v) if v not in (None, "") else default


def _number(name: str, default: float, low: float, high: float = math.inf) -> float:
    """A setting the registry must not fail to start over. A value that is not a number, not finite or below
    zero is reported, and the default is used. Otherwise it is kept between ``low`` and ``high``."""
    v = env(name)
    if v in (None, ""):
        return default
    try:
        n = float(v)
    except ValueError:
        n = math.nan
    if not math.isfinite(n) or n < 0:
        logger.warning("GRANTSTAMP_%s=%r is not a number the registry can use. Using %s.", name, v, default)
        return default
    kept = min(high, max(low, n))
    if kept != n:
        logger.warning("GRANTSTAMP_%s=%r is out of range. Using %s.", name, v, kept)
    return kept


def _tick_minutes() -> int:
    """The project's jobs run at every tick, counted from midnight UTC, so a tick must divide the day."""
    n = int(_number("TICK_MINUTES", 30, 2, 1440))
    if 1440 % n:
        logger.warning("GRANTSTAMP_TICK_MINUTES=%s does not divide a day. Using 30.", n)
        return 30
    return n


def _site_url(value: str | None) -> str:
    """The website's address, with no path, query or trailing slash. Anything else is refused at start, so the
    registry never sends visitors to an address it was not meant to."""
    v = (value or "").strip().rstrip("/")
    if not v:
        return ""
    from urllib.parse import urlsplit

    u = urlsplit(v)
    if u.scheme not in ("https", "http") or not u.hostname or u.path or u.query or u.fragment or u.username \
            or u.password:
        raise ValueError("GRANTSTAMP_SITE_URL must be a site's address, such as https://grantstamp.io")
    return v


LIMITS = {
    "anonymous": 30, "registered": 600, "trusted": 6000, "owner": 120, "dispute": 5,
    "change": 600,   # an owner's changes of its stamps, tokens and account: more than one client sends (0.7.8)
    "log": 6000,     # public reads of the database, by address: one for each, and by size for a long one (0.7.8)
}


@dataclass
class Settings:
    db_url: str = "sqlite:///./grantstamp.db"
    public_url: str = "http://localhost:8000"
    dev: bool = False
    trust_proxy: bool = True
    registry_key_pem: str | None = None
    limits: dict[str, int] = field(default_factory=dict)   # a minute, for each kind of caller or request (LIMITS)
    pow_bits: int = 20
    pow_credit: int = 60
    max_body: int = 64 * 1024 * 1024
    # The most one check or upload may cost, and the most memory, in bytes, that its JSON and what it finds may take
    # (0.7.8, matching.MAX_COST and MAX_HELD). Past either, it is refused with a clear error.
    max_cost: int = 300_000_000
    max_memory: int = 128 << 20
    # The most memory, in bytes, that the server's whole process may have. 0: what its container allows, where it says.
    # Near it, checks and uploads get 503, rather than the system stop the process (0.7.8, memory.py).
    process_memory: int = 0
    # One request matches at a time, in a worker thread. Another waits for its turn. One that comes while another of
    # its caller's waits or works waits at most match_wait seconds, then is told to come back with 503 (0.7.8). The
    # bodies of requests at work at once hold at most body_budget bytes, or
    # max_body and 8 MiB more when it is 0, so many large bodies are never read at once.
    match_wait: int = 20
    body_budget: int = 0
    common_owners: int = 3
    open_registration: bool = True
    accounts_a_day: int = 100   # new accounts, and keys to recover one with, from one address. 0: no limit (0.7.8)
    # Which request header carries the caller's address. Empty: use X-Forwarded-For,
    # counting ``proxy_hops`` entries from the right (the ones your own proxies added).
    ip_header: str = ""
    proxy_hops: int = 1
    # Fair-use ceilings per owner; 0 means no ceiling.
    # Features are what fills the database: about 90 bytes each, about 175,000 per GB of content.
    quota_stamps_unverified: int = 25
    quota_features_unverified: int = 250_000
    quota_stamps_verified: int = 5_000
    quota_features_verified: int = 2_000_000
    # Registry-wide ceilings, sized to stay well inside a 1 GB database (Neon's free plan). All unverified owners share the first,
    # so throwaway accounts cannot fill the registry between them; the second covers everyone.
    quota_features_unverified_total: int = 1_000_000
    quota_features_total: int = 4_000_000
    # The bytes that the database may take before the registry takes nothing new. The quotas count what fills it by
    # sizes measured in the lab, and this looks at the database itself. A hosted one that is full refuses every write,
    # and then no check is answered either. None: 225 for each feature that the registry may store, and 100 MB at least.
    # 0: no limit (0.7.8)
    db_room: int | None = None
    commit: str = ""
    # Accountability: an owner needs a verified identity and a public contact before stamping.
    require_identity: bool = True
    linkedin_client_id: str = ""
    linkedin_client_secret: str = ""
    linkedin_version: str = "202510"
    linkedin_product: str = "signin"  # "signin" (OpenID Connect) or "verified" (Verified on LinkedIn)
    domain_min_age_days: int = 90
    terms_version: str = "2026-11-27"  # owners must accept this version of the Terms before stamping; "" = none
    # The website that shows this registry's stamps, such as https://grantstamp.io. When set, the registry serves no
    # pages of the site. Stamp pages, the case form and every page of the site are found there, and the registry
    # sends visitors to it. Empty: the registry serves the site and stamp pages itself, as a self-hosted one does.
    site_url: str = ""
    terms_url: str = ""  # where the Terms are. Empty: <site or public URL>/docs/latest/terms.html
    privacy_url: str = ""  # where the privacy notice is. Empty: <site or public URL>/docs/latest/privacy.html
    case_policy_url: str = ""  # where the case policy is. Empty: <site or public URL>/docs/latest/case-policy.html
    retention_days: int = 365  # events and alerts older than this are deleted
    max_signatures: int = 500  # signatures from clients before 0.7.2 read for their key per upload; the rest are third-party
    codesign_roots: str = ""  # PEM file of trusted code-signing roots; empty = the roots Microsoft trusts
    # Days an owner has to answer a notice the operator issued on a stamp, before it is suspended.
    notice_days: int = 14
    # Days between proving a lost-key recovery and the new key replacing the old one; the old key can cancel.
    recovery_days: int = 7
    # The tiled log (c2sp.org/tlog-tiles). Origin: empty = <public URL host and path>/log.
    log_origin: str = ""
    # Witnesses and quorum, in c2sp.org/tlog-policy lines ("witness NAME VKEY [URL]", "group ...", "quorum ...");
    # lines may be separated by ';'. Empty = no witnesses ("quorum none").
    witness_policy: str = ""
    # Other URL prefixes that serve the same log, comma-separated (for example a GitHub Pages mirror).
    log_mirrors: str = ""
    # Where this log's hourly Bitcoin anchors are published (index.json and the anchored checkpoints).
    anchors_url: str = ""
    # Other registries whose identity attestations and exported stamps this one accepts (JSON, see peers.py).
    peers: str = ""
    attestation_days: int = 90    # how long an identity attestation this registry signs stays valid
    # Public keys of the arbiters who decide cases (JSON list of Ed25519 JWKs, see arbiter.py). When set,
    # notices and decisions must be signed by one of them.
    arbiter_keys: str = ""
    appeal_days: int = 30          # how long the side that lost has to appeal a decision
    # Checks answered by untrusted hosts (experimental): publish the blinded check map and run the token service.
    map_enabled: bool = False
    map_dir: str = ""   # where generations are written; empty = a folder in the system's temp directory
    map_limit: int = 0   # the most features of a map that the server builds itself. 0 = nodemap.BUILD_LIMIT (0.7.8)
    # Beacons (0.7): where the registry reads Bitcoin's blocks, comma-separated Esplora servers. It checks every
    # header itself. Empty or "off" = no beacons. From the environment, the default is two public servers.
    bitcoin_sources: str = ""
    token_key_generation: int = 1   # 0.7: a new number gives the map a new token key, derived from the registry key
    # The wake budget (wake.py), for a Postgres that sleeps when idle and is counted by the hour, as on Neon's free
    # plan. The registry spends this many CU-hours a month evenly by day, and when today's share is spent, it
    # rests between the project's jobs. 0 = no budget, for a database that is not counted this way.
    db_budget_cu_hours: float = 75.0
    db_cu: float = 0.25          # the database's compute size. On Neon, set its autoscaling maximum to this.
    tick_minutes: int = 30       # the project's jobs run every tick, counted from midnight UTC
    open_minutes: int = 3        # while resting, how long after each tick requests are let in
    # A Cloudflare zone in front of the registry, and an API token that may only purge its cache (edge.py). With
    # both, stamp pages are kept there for an hour and dropped when they change. Without, they are kept a minute.
    cloudflare_zone: str = ""
    cloudflare_purge_token: str = ""
    cloudflare_hosts: str = ""   # the names the cache serves the registry under. Empty = the public URL's host
    # Whether an owner can let go of single files of a stamp, and is asked about those that other owners list as not
    # theirs. Built in 0.7.10, and off until it is checked in full. What a stamp let go of while it was on stays so.
    letting_go: bool = False

    def __post_init__(self) -> None:
        for name, most in LIMITS.items():
            self.limits.setdefault(name, most)

    def room(self) -> int:
        """The bytes that the database may take, or 0 for any number."""
        if self.db_room is None:
            return max(100_000_000, 225 * self.quota_features_total) if self.quota_features_total else 0
        return max(0, self.db_room)

    def check_rows(self) -> tuple[int, int]:
        """The most events that the registry keeps, and alerts about checks: a fifth and a tenth of the database's room,
        at 300 and 600 bytes a row. 0: any number (0.7.8)."""
        return self.room() // 1500, self.room() // 6000

    def feature_quotas(self) -> tuple[int, int, int, int]:
        """The features that an owner without a verified domain may store, one with, all of those without, and all."""
        return (self.quota_features_unverified, self.quota_features_verified, self.quota_features_unverified_total,
                self.quota_features_total)

    @classmethod
    def from_env(cls) -> "Settings":
        db = env("DB") or os.environ.get("DATABASE_URL") or "sqlite:///./grantstamp.db"
        port = os.environ.get("PORT", "8000")
        s = cls(
            db_url=db,
            public_url=(env("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL") or f"http://localhost:{port}").rstrip("/"),
            dev=env("DEV") == "1",
            trust_proxy=env("TRUST_PROXY", "1") == "1",
            registry_key_pem=env("REGISTRY_KEY"),
            pow_bits=_int("POW_BITS", 20),
            pow_credit=_int("POW_CREDIT", 60),
            max_body=_int("MAX_BODY", 64 * 1024 * 1024),
            max_cost=max(1, _int("MAX_COST", 300_000_000)),
            max_memory=max(1, _int("MAX_MEMORY", 128 << 20)),
            process_memory=max(0, _int("PROCESS_MEMORY", 0)),
            match_wait=max(0, _int("MATCH_WAIT", 20)),
            body_budget=max(0, _int("BODY_BUDGET", 0)),
            common_owners=_int("COMMON_OWNERS", 3),
            open_registration=env("OPEN_REGISTRATION", "1") == "1",
            accounts_a_day=max(0, _int("ACCOUNTS_A_DAY", 100)),
            # Render puts every service behind Cloudflare, which sets CF-Connecting-IP itself;
            # Render only appends to X-Forwarded-For, so a caller can forge its first entry.
            ip_header=(env("IP_HEADER") or ("cf-connecting-ip" if os.environ.get("RENDER") else "")).lower(),
            proxy_hops=max(1, _int("PROXY_HOPS", 1)),
            quota_stamps_unverified=_int("QUOTA_STAMPS_UNVERIFIED", 25),
            quota_features_unverified=_int("QUOTA_FEATURES_UNVERIFIED", 250_000),
            quota_stamps_verified=_int("QUOTA_STAMPS_VERIFIED", 5_000),
            quota_features_verified=_int("QUOTA_FEATURES_VERIFIED", 2_000_000),
            quota_features_unverified_total=_int("QUOTA_FEATURES_UNVERIFIED_TOTAL", 1_000_000),
            quota_features_total=_int("QUOTA_FEATURES_TOTAL", 4_000_000),
            db_room=_int("DB_ROOM", -1) if env("DB_ROOM") else None,
            commit=(env("COMMIT") or os.environ.get("RENDER_GIT_COMMIT") or "")[:40],
            require_identity=env("REQUIRE_IDENTITY", "1") == "1",
            linkedin_client_id=env("LINKEDIN_CLIENT_ID") or "",
            linkedin_client_secret=env("LINKEDIN_CLIENT_SECRET") or "",
            linkedin_version=env("LINKEDIN_VERSION") or "202510",
            linkedin_product="verified" if env("LINKEDIN_PRODUCT") == "verified" else "signin",
            codesign_roots=env("CODESIGN_ROOTS") or "",
            terms_version=("" if (env("TERMS_VERSION") or "").lower() in ("none", "off", "0")
                           else env("TERMS_VERSION") or "2026-11-27"),
            site_url=_site_url(env("SITE_URL")),
            terms_url=env("TERMS_URL") or "",
            privacy_url=env("PRIVACY_URL") or "",
            case_policy_url=env("CASE_POLICY_URL") or "",
            retention_days=max(1, _int("RETENTION_DAYS", 365)),
            max_signatures=max(0, _int("MAX_SIGNATURES", 500)),
            log_origin=env("LOG_ORIGIN") or "",
            witness_policy=env("WITNESS_POLICY") or "",
            log_mirrors=env("LOG_MIRRORS") or "",
            anchors_url=(env("ANCHORS_URL") or "").rstrip("/"),
            peers=env("PEERS") or "",
            arbiter_keys=env("ARBITER_KEYS") or "",
            appeal_days=max(1, _int("APPEAL_DAYS", 30)),
            map_enabled=env("MAP", "0") == "1",
            map_dir=env("MAP_DIR") or "",
            map_limit=max(0, _int("MAP_LIMIT", 0)),
            bitcoin_sources=_sources(env("BITCOIN_SOURCES")),
            token_key_generation=_int("TOKEN_KEY_GENERATION", 1),
            db_budget_cu_hours=_number("DB_BUDGET_CU_HOURS", 75.0, 0.0),
            db_cu=_number("DB_CU", 0.25, 0.0625),
            tick_minutes=_tick_minutes(),
            open_minutes=int(_number("OPEN_MINUTES", 3, 1, 1440)),
            domain_min_age_days=max(0, _int("DOMAIN_MIN_AGE_DAYS", 90)),
            notice_days=max(1, _int("NOTICE_DAYS", 14)),
            recovery_days=max(1, _int("RECOVERY_DAYS", 7)),
            cloudflare_zone=env("CLOUDFLARE_ZONE") or "",
            cloudflare_purge_token=env("CLOUDFLARE_PURGE_TOKEN") or "",
            cloudflare_hosts=env("CLOUDFLARE_HOSTS") or "",
            letting_go=env("LETTING_GO", "0") == "1",
        )
        for k in list(s.limits):
            s.limits[k] = _int(f"LIMIT_{k.upper()}", s.limits[k])
        return s
