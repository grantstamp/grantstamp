# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Brand constants in one place, so a rename touches as little code as possible.

`scripts/rebrand.py` rewrites these and every other reference in the repository.
Feature-hash domains (see fingerprint/sampling.py) are protocol constants and
must NOT change after the first public registration, or old fingerprints stop
matching.
"""

BRAND = "Grantstamp"
SLUG = "grantstamp"
TAGLINE = "Agents ask first."

SITE_URL = "https://grantstamp.io"
DEFAULT_REGISTRY = "https://registry.grantstamp.io"
# Daily public copies of the default registry's signed log head, kept in the source repository
WITNESS_URL = "https://raw.githubusercontent.com/grantstamp/grantstamp/main/witness/heads.jsonl"
ANCHORS_URL = "https://grantstamp.io/registry/anchors"   # the public log's hourly Bitcoin anchors

# Environment variable prefix (GRANTSTAMP_REGISTRY, GRANTSTAMP_DB, ...)
ENV_PREFIX = "GRANTSTAMP_"

# Per-user config directory (~/.grantstamp)
HOME_DIRNAME = ".grantstamp"

# Identifier prefixes
ID_STAMP = "stamp"
ID_OWNER = "own"
ID_AGENT = "agt"
ID_DISPUTE = "dsp"
ID_ALERT = "alr"

# Embedded marker compiled into binaries / placed in files by owners
MARKER_TAG = "GRANTSTAMP"

# Sidecar manifest filename placed at a distribution's root
MANIFEST_FILENAME = "grantstamp.json"

# DNS / well-known names used for owner domain verification
DNS_LABEL = "_grantstamp"
WELL_KNOWN_VERIFY = "/.well-known/grantstamp-verify.txt"
WELL_KNOWN_REGISTRY = "/.well-known/grantstamp"

# Signature tag used in HTTP Message Signatures (RFC 9421) issued by clients
SIG_TAG = "grantstamp"

# HTTP headers
HEADER_POW = "Grantstamp-PoW"
