# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Registry settings, read from GRANTSTAMP_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from grantstamp.util import env


def _int(name: str, default: int) -> int:
    v = env(name)
    return int(v) if v not in (None, "") else default


@dataclass
class Settings:
    db_url: str = "sqlite:///./grantstamp.db"
    public_url: str = "http://localhost:8000"
    dev: bool = False
    trust_proxy: bool = True
    registry_key_pem: str | None = None
    limits: dict[str, int] = field(default_factory=lambda: {
        "anonymous": 30, "registered": 600, "trusted": 6000, "owner": 120, "dispute": 5,
    })
    pow_bits: int = 20
    pow_credit: int = 60
    max_body: int = 64 * 1024 * 1024
    common_owners: int = 3
    open_registration: bool = True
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
    # Registry-wide ceilings, sized for a 0.5 GB database. All unverified owners share the first,
    # so throwaway accounts cannot fill the registry between them; the second covers everyone.
    quota_features_unverified_total: int = 1_000_000
    quota_features_total: int = 4_000_000
    commit: str = ""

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
            common_owners=_int("COMMON_OWNERS", 3),
            open_registration=env("OPEN_REGISTRATION", "1") == "1",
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
            commit=(env("COMMIT") or os.environ.get("RENDER_GIT_COMMIT") or "")[:40],
        )
        for k in list(s.limits):
            s.limits[k] = _int(f"LIMIT_{k.upper()}", s.limits[k])
        return s
