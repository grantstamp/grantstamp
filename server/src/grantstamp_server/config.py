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
        )
        for k in list(s.limits):
            s.limits[k] = _int(f"LIMIT_{k.upper()}", s.limits[k])
        return s
