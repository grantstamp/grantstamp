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

1. Decode the bytes as UTF-8, each maximal invalid sequence replaced by U+FFFD, as Python and the WHATWG decoder
   both do. Count the replacements the decoder made: every U+FFFD less those the file holds as the bytes EF BF BD.
   If they outnumber the other characters from U+0080 up, a U+FFFD in the file included, the file is mostly not
   UTF-8: decode it as Latin-1 instead, one character for each byte. So neither a stray byte nor U+FFFD written
   into a text switches it to Latin-1.
2. Markup: a file whose name ends like markup (MARKUP_EXTENSIONS), or whose first character, after spaces, tabs,
   line breaks and a byte order mark, is "<", loses its comments, its CDATA markers, its script and style
   elements and its tags, in that order. Then character references are decoded: numeric ones, and the named
   ones of HTML 4 and XML (html.entities.name2codepoint, and apos). A reference that names no character is
   removed.
3. Normalise. A character whose NFKD form begins with a combining mark (general category M) counts as a mark,
   and a run of more than MARK_RUN of them keeps its first MARK_RUN, much as in Unicode's stream-safe text format
   (UAX #15). Then NFKC, then lowercase, then final sigma as sigma. Keep only the characters whose Unicode general
   category is a letter or a number (L or N), except the Hangul fillers, letters that show nothing. Marks are
   never kept, so the cap changes at most which letter a base and more than MARK_RUN marks compose into, and,
   in a run of more than MARK_RUN of U+0E33 or U+0EB3, which carry a letter, how many of those letters stay. No
   normaliser can be made slow by a long run of marks, nor by characters that NFKC turns into marks, such as
   the halfwidth sound marks U+FF9E and U+FF9F.
4. Encode as UTF-8, and keep the first MAX_STREAM bytes. Every run of K bytes is a k-gram. Its selection hash is
   the rolling hash of the chunking layer (cdc.py) over those K bytes: sum of T[b] * P^j, mod 2^32. In every
   window of W k-grams in a row, the leftmost smallest is selected. With fewer than W k-grams, they are all one
   window. Fewer than K bytes give none.
5. A selected k-gram's feature is the first 8 bytes of SHA-256("dm/prose/v1" || 0x00 || its K bytes), as for
   every layer (sampling.py). Each distinct k-gram is hashed once.

Time and memory are bounded: windows are taken in slices, a run of equal k-grams, such as a long row of one
letter, is hashed once, and the stream stops at MAX_STREAM. An ordinary 8 MiB text takes about a second and
300 MB here. A text made to have as many k-grams selected as possible takes some 5 seconds and 700 MB.

Unicode: Python 3.10 to 3.13 know Unicode 13.0 to 15.1, and browsers know newer versions. They agree on every
character assigned up to the oldest of those. A text that uses characters assigned later may fingerprint
differently in another runtime.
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
MAX_STREAM = 8 * 1024 * 1024  # bytes of letters and digits that count: NFKC can make a text longer
SLICE = 1 << 20              # windows taken at a time, so memory stays small
MARK_RUN = 30                # combining marks in a row that NFKC sees (UAX #15 allows 30)

MARKUP_EXTENSIONS = frozenset({".html", ".htm", ".xhtml", ".xht", ".xml", ".svg", ".rss", ".atom", ".opf", ".ncx",
                               ".xsl", ".xslt"})
_LEAD = re.compile(r"[\t\n\f\r \ufeff]*<")
_CDATA = re.compile(r"<!\[CDATA\[|\]\]>")
_TAG = re.compile(r"<[^<>]*>")
_SPACE = "\t\n\f\r "
_ENTITIES = {**name2codepoint, "apos": 39}   # HTML 4, and XML's apos
_FILLERS = dict.fromkeys(map(ord, "\u115f\u1160\u3164\uffa0"))   # Hangul fillers: letters that show nothing
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}   # keeps every index where it was
_REF = re.compile(r"&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));")
_NOT_KEPT = re.compile(r"[\W_]+")   # in a str pattern, \w is str.isalnum() and "_": exactly categories L and N
_LONG_RUN = re.compile(r"[^\x00-\x7f]{%d,}" % (MARK_RUN + 1))   # every long run of marks is inside one of these
_MARKS: tuple[frozenset[str], re.Pattern[str]] | None = None


def decode(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    made = text.count("\ufffd") - data.count(b"\xef\xbf\xbd")   # each EF BF BD decodes to a U+FFFD of the file
    if made > 0 and made > len(text) - len(text.encode("ascii", "ignore")) - made:
        return data.decode("latin-1")
    return text


def is_markup(text: str, name: str = "") -> bool:
    return PurePath(name).suffix.lower() in MARKUP_EXTENSIONS or _LEAD.match(text) is not None


def _reference(m: re.Match[str]) -> str:
    dec, hexa, named = m.groups()
    if named is not None:
        cp = _ENTITIES.get(named)
    else:
        cp = int(dec) if dec is not None else int(hexa, 16)
        if not 0 < cp <= 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            cp = None
    return chr(cp) if cp is not None else ""


def _remove(text: str, opening: str, ends: str, closing: str, after: str) -> str:
    """Remove each span from an opening to the first closing after it, left to right, in one pass. The opening
    counts only when one of the characters in ends follows it, if ends is given. The closing is followed by any
    characters of after, then ">" if after is given. Letters match in either ASCII case. With no closing after an
    opening there is none after a later one either, so the rest stays. As a regular expression with a lazy
    middle, but in linear time: a file of openings with no closing cannot make it slow."""
    low = text.translate(_ASCII_LOWER)
    out, at = [], 0
    while True:
        s = low.find(opening, at)
        while s >= 0 and ends and (s + len(opening) >= len(low) or low[s + len(opening)] not in ends):
            s = low.find(opening, s + 1)
        if s < 0:
            break
        c = low.find(closing, s + len(opening))
        end = -1
        while c >= 0:
            e = c + len(closing)
            if not after:
                end = e
                break
            while e < len(low) and low[e] in after:
                e += 1
            if e < len(low) and low[e] == ">":
                end = e + 1
                break
            c = low.find(closing, c + 1)
        if end < 0:
            break
        out.append(text[at:s])
        at = end
    out.append(text[at:])
    return "".join(out)


def strip_markup(text: str) -> str:
    text = _remove(text, "<!--", "", "-->", "")
    text = _CDATA.sub("", text)
    text = _remove(text, "<script", _SPACE + "/>", "</script", _SPACE)
    text = _remove(text, "<style", _SPACE + "/>", "</style", _SPACE)
    text = _TAG.sub("", text)
    return _REF.sub(_reference, text)


def _marks() -> tuple[frozenset[str], re.Pattern[str]]:
    """The characters that count as marks (step 3), by this Python's Unicode data, and a run of more than MARK_RUN
    of them. Built once, when first needed, in about 0.2 seconds. None is below U+0300."""
    global _MARKS
    if _MARKS is None:
        found: list[int] = []
        for c in range(0x300, 0x110000):
            ch = chr(c)
            if (unicodedata.category(ch)[0] == "M" or unicodedata.decomposition(ch)) \
                    and unicodedata.category(unicodedata.normalize("NFKD", ch)[0])[0] == "M":
                found.append(c)
        ranges: list[list[int]] = []
        for c in found:
            if ranges and ranges[-1][1] == c - 1:
                ranges[-1][1] = c
            else:
                ranges.append([c, c])
        cls = "".join(f"\\U{a:08x}" + (f"-\\U{b:08x}" if b > a else "") for a, b in ranges)
        _MARKS = (frozenset(map(chr, found)), re.compile(f"([{cls}]{{{MARK_RUN}}})[{cls}]+"))
    return _MARKS


def cap_marks(text: str) -> str:
    """A run of more than MARK_RUN marks keeps its first MARK_RUN (step 3). Marks are not ASCII, so only a long run
    of characters above ASCII needs a look, and only one that holds a mark needs more."""
    if _LONG_RUN.search(text) is None:
        return text
    marks, runs = _marks()
    return _LONG_RUN.sub(lambda m: m.group() if marks.isdisjoint(m.group()) else runs.sub(r"\1", m.group()), text)


def normalize(text: str) -> str:
    """Letters and digits only, after NFKC and lowercasing, with final sigma as sigma, and no Hangul fillers."""
    return _NOT_KEPT.sub("", unicodedata.normalize("NFKC", cap_marks(text)).lower().replace("\u03c2", "\u03c3")
                         .translate(_FILLERS))


def normalized(data: bytes, name: str = "") -> bytes:
    """What the k-grams run over: a file's letters and digits, as UTF-8, at most MAX_STREAM bytes. After NFKC every
    step works on one character at a time (final sigma becomes sigma either way), so the text is taken in pieces,
    and no more of it than fills the stream."""
    text = decode(data)
    if is_markup(text, name):
        text = strip_markup(text)
    text = unicodedata.normalize("NFKC", cap_marks(text))
    out, size = [], 0
    for s in range(0, len(text), SLICE):
        piece = _NOT_KEPT.sub("", text[s:s + SLICE].lower().replace("\u03c2", "\u03c3").translate(_FILLERS))
        out.append(piece.encode("utf-8"))
        size += len(out[-1])
        if size >= MAX_STREAM:
            break
    return b"".join(out)[:MAX_STREAM]


_POWERS: dict[int, tuple[np.ndarray, np.ndarray]] = {}


def _powers(n: int) -> tuple[np.ndarray, np.ndarray]:
    """P^i and P^-i, mod 2^32, for i < n. Another thread may clear the cache at any time, so the pair returned is
    the one found or made here."""
    got = _POWERS.get(n)
    if got is None:
        with np.errstate(over="ignore"):
            p = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, cdc._P, dtype=np.uint32)]), dtype=np.uint32)
            q = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, cdc._Q, dtype=np.uint32)]), dtype=np.uint32)
        got = (p, q)
        if len(_POWERS) > 4:
            _POWERS.clear()
        _POWERS[n] = got
    return got


def rolling(stream: bytes, k: int = K) -> np.ndarray:
    """The selection hash of every k-gram, by where it starts: the chunking layer's polynomial over its k bytes.
    With a_m = T[b_m] * P^-m and S its running sum, the k-gram that ends at e hashes to (S_e - S_(e-k)) * P^e. The
    value does not depend on where the k-gram is, so slices give the same hashes."""
    buf = np.frombuffer(stream, dtype=np.uint8)
    n = buf.shape[0] - k + 1
    if n <= 0:
        return np.empty(0, dtype=np.uint32)
    out = np.empty(n, dtype=np.uint32)
    for s in range(0, n, SLICE):
        piece = buf[s:min(n, s + SLICE) + k - 1]
        m = piece.shape[0]
        p, q = _powers(min(SLICE, n) + k - 1)
        with np.errstate(over="ignore"):
            acc = np.cumsum(cdc._TABLE[piece] * q[:m], dtype=np.uint32)
            win = acc[k - 1:].copy()
            win[1:] -= acc[: m - k]
            out[s:s + win.shape[0]] = win * p[k - 1:m]
    return out


def select(stream: bytes, k: int = K, w: int = W) -> list[int]:
    """Where the selected k-grams start: in every window of w k-grams in a row, the leftmost smallest."""
    return _select(stream, k, w).tolist()


def _select(stream: bytes, k: int, w: int) -> np.ndarray:
    """select(), as an array. Windows are taken a slice at a time, with the minimum of each found from running
    minima within blocks of w (van Herk and Gil-Werman), on keys that put the hash first and the place second, so
    ties go to the leftmost."""
    h = rolling(stream, k)
    n = h.shape[0]
    if n == 0:
        return np.empty(0, dtype=np.int64)
    keys = (h.astype(np.uint64) << np.uint64(32)) | np.arange(n, dtype=np.uint64)
    del h
    if n <= w:
        return np.array([int(keys.min() & np.uint64(0xFFFFFFFF))], dtype=np.int64)
    starts = []
    windows = n - w + 1
    for s in range(0, windows, SLICE):
        count = min(SLICE, windows - s)
        a = keys[s:s + count + w - 1]
        pad = (-a.shape[0]) % w
        blocks = np.concatenate([a, np.full(pad, np.iinfo(np.uint64).max, dtype=np.uint64)]).reshape(-1, w)
        prefix = np.minimum.accumulate(blocks, axis=1).ravel()
        suffix = np.minimum.accumulate(blocks[:, ::-1], axis=1)[:, ::-1].ravel()
        best = np.minimum(suffix[:count], prefix[w - 1:w - 1 + count])
        starts.append((best & np.uint64(0xFFFFFFFF)).astype(np.int64))
    pos = np.concatenate(starts)
    return pos[np.concatenate([[True], pos[1:] != pos[:-1]])]   # a window keeps its neighbour's pick: listed once


def features(stream: bytes, k: int = K, w: int = W) -> list[int]:
    """The features of the selected k-grams, each once, sorted. A selected k-gram equal to the one selected just
    before it is not hashed again, so a run of one letter costs one hash."""
    pos = _select(stream, k, w)
    if pos.shape[0] == 0:
        return []
    grams = np.lib.stride_tricks.sliding_window_view(np.frombuffer(stream, dtype=np.uint8), k)
    new = np.ones(pos.shape[0], dtype=bool)
    step = max(1, SLICE // 4)
    for s in range(1, pos.shape[0], step):
        e = min(pos.shape[0], s + step)
        new[s:e] = (grams[pos[s:e]] != grams[pos[s - 1:e - 1]]).any(axis=1)
    base = hashlib.sha256(DOMAIN_PROSE + b"\x00")
    out = set()
    for i in pos[new].tolist():
        h = base.copy()
        h.update(stream[i:i + k])
        out.add(int.from_bytes(h.digest()[:8], "big"))
    return sorted(out)


def fingerprints(data: bytes, name: str = "", *, k: int = K, w: int = W) -> list[int]:
    """The prose features of a plain-text file's bytes. name decides only whether it reads as markup."""
    return features(normalized(data, name), k, w)
