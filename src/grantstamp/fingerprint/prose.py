# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Prose fingerprints (0.7.5): the words of a plain-text file, whatever its case, spacing or line breaks.

The code layer (winnow.py) turns every name into one token, so code survives renaming. To it, prose is mostly
names, so it says little there (0.7.4). This layer follows the winnowing paper's own recipe for text (Schleimer,
Wilkerson and Aiken, 2003): keep only the letters and digits, lowercased, hash every run of K bytes of them, and
keep the smallest hash of every W runs in a row. A copy that was reflowed, lowercased, given other quotes or
dashes, or cut to an excerpt keeps its fingerprints. Any run of at least K + W - 1 bytes of letters and digits
that two texts share gives them a fingerprint in common.

The steps are protocol rules, so the browser checker (site/assets/grantstamp-check.js) gives the same features:

1. Decode the bytes as UTF-8 when they are valid UTF-8, and otherwise as Latin-1, one character for each byte.
2. Markup: a file whose name ends like markup (MARKUP_EXTENSIONS), or whose first character, after spaces, tabs,
   line breaks and a byte order mark, is "<", loses its comments, its CDATA markers, its script and style
   elements and its tags, in that order. Then character references are decoded: numeric ones, and the named
   ones of HTML 4 (html.entities.name2codepoint). A reference that names no character stays as it is.
3. Normalise: NFKC, then lowercase, then final sigma as sigma. Keep only the characters whose Unicode general
   category is a letter or a number (L or N).
4. Encode as UTF-8. Every run of K bytes is a k-gram. Its selection hash is the rolling hash of the chunking layer
   (cdc.py) over those K bytes: sum of T[b] * P^j, mod 2^32. In every window of W k-grams in a row, the leftmost
   smallest is selected. With fewer than W k-grams, they are all one window. Fewer than K bytes give none.
5. A selected k-gram's feature is the first 8 bytes of SHA-256("dm/prose/v1" || 0x00 || its K bytes), as for
   every layer (sampling.py).

Runtimes agree on Unicode for every character assigned up to Unicode 15.1, which Python 3.13 knows. A text in a
script added later may fingerprint differently in another runtime.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from html.entities import name2codepoint
from pathlib import PurePath

import numpy as np

from . import cdc
from .sampling import DOMAIN_PROSE

K = 32                       # bytes of letters and digits in a k-gram
W = 32                       # k-grams in a window: about 2 / (W + 1) of them are kept, some 46 for each KiB of text
MAX_BYTES = 8 * 1024 * 1024  # longer files get no prose layer, as for winnow

MARKUP_EXTENSIONS = frozenset({".html", ".htm", ".xhtml", ".xht", ".xml", ".svg", ".rss", ".atom", ".opf", ".ncx",
                               ".xsl", ".xslt"})
_LEAD = re.compile(r"[\t\n\f\r \ufeff]*<")
_COMMENT = re.compile(r"<!--[\s\S]*?-->")
_CDATA = re.compile(r"<!\[CDATA\[|\]\]>")
_SCRIPT = re.compile(r"<[Ss][Cc][Rr][Ii][Pp][Tt](?=[\t\n\f\r />])[\s\S]*?</[Ss][Cc][Rr][Ii][Pp][Tt][\t\n\f\r ]*>")
_STYLE = re.compile(r"<[Ss][Tt][Yy][Ll][Ee](?=[\t\n\f\r />])[\s\S]*?</[Ss][Tt][Yy][Ll][Ee][\t\n\f\r ]*>")
_TAG = re.compile(r"<[^<>]*>")
_REF = re.compile(r"&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));")
_NOT_KEPT = re.compile(r"[\W_]+")   # in a str pattern, \w is str.isalnum() and "_": exactly categories L and N


def decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def is_markup(text: str, name: str = "") -> bool:
    return PurePath(name).suffix.lower() in MARKUP_EXTENSIONS or _LEAD.match(text) is not None


def _reference(m: re.Match[str]) -> str:
    dec, hexa, named = m.groups()
    if named is not None:
        cp = name2codepoint.get(named)
    else:
        cp = int(dec) if dec is not None else int(hexa, 16)
        if not 0 < cp <= 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            cp = None
    return chr(cp) if cp is not None else m.group(0)


def strip_markup(text: str) -> str:
    for pattern in (_COMMENT, _CDATA, _SCRIPT, _STYLE, _TAG):
        text = pattern.sub("", text)
    return _REF.sub(_reference, text)


def normalize(text: str) -> str:
    """Letters and digits only, after NFKC and lowercasing, with final sigma as sigma."""
    return _NOT_KEPT.sub("", unicodedata.normalize("NFKC", text).lower().replace("\u03c2", "\u03c3"))


def normalized(data: bytes, name: str = "") -> bytes:
    """What the k-grams run over: a file's letters and digits, as UTF-8."""
    text = decode(data)
    if is_markup(text, name):
        text = strip_markup(text)
    return normalize(text).encode("utf-8")


def _powers(n: int) -> tuple[np.ndarray, np.ndarray]:
    with np.errstate(over="ignore"):
        p = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, cdc._P, dtype=np.uint32)]), dtype=np.uint32)
        q = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, cdc._Q, dtype=np.uint32)]), dtype=np.uint32)
    return p, q


def rolling(stream: bytes, k: int = K) -> np.ndarray:
    """The selection hash of every k-gram, by where it starts: the chunking layer's polynomial over its k bytes.
    With a_m = T[b_m] * P^-m and S its running sum, the k-gram that ends at e hashes to (S_e - S_(e-k)) * P^e."""
    buf = np.frombuffer(stream, dtype=np.uint8)
    n = buf.shape[0]
    if n < k:
        return np.empty(0, dtype=np.uint32)
    p, q = _powers(n)
    with np.errstate(over="ignore"):
        s = np.cumsum(cdc._TABLE[buf] * q, dtype=np.uint32)
        win = s[k - 1:].copy()
        win[1:] -= s[: n - k]
        return win * p[k - 1:]


def select(stream: bytes, k: int = K, w: int = W) -> list[int]:
    """Where the selected k-grams start: in every window of w k-grams in a row, the leftmost smallest."""
    h = rolling(stream, k)
    n = h.shape[0]
    if n == 0:
        return []
    if n <= w:
        return [int(np.argmin(h))]
    starts = np.lib.stride_tricks.sliding_window_view(h, w).argmin(axis=1) + np.arange(n - w + 1)
    return np.unique(starts).tolist()


def features(stream: bytes, k: int = K, w: int = W) -> list[int]:
    """The features of the selected k-grams, each once, sorted."""
    base = hashlib.sha256(DOMAIN_PROSE + b"\x00")
    out = set()
    for i in select(stream, k, w):
        h = base.copy()
        h.update(stream[i:i + k])
        out.add(int.from_bytes(h.digest()[:8], "big"))
    return sorted(out)


def fingerprints(data: bytes, name: str = "", *, k: int = K, w: int = W) -> list[int]:
    """The prose features of a plain-text file's bytes. name decides only whether it reads as markup."""
    return features(normalized(data, name), k, w)
