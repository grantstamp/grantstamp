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

1. Markup: a file whose name ends like markup (MARKUP_EXTENSIONS) loses, in its bytes read as Latin-1, its
   comments, its CDATA markers, its script and style elements and its tags, in that order, much as HTML reads
   them. A comment runs from "<!--" to the first "-->" or "--!>" after it, and "<!-->" and "<!--->" are comments
   of their own. A script or style element runs from "<script" or "<style", followed by white space, "/" or ">",
   to the first "</script" or "</style" followed by one of those, and on to the next ">". A tag runs from "<" and
   an ASCII letter, "/", "!" or "?" to the next ">", with no "<" between. Letters match in either ASCII case. With
   no end after an opening, the rest stays. A text that merely starts with "<" is not markup: a reader of a plain
   text file sees what it holds (seventh review).
2. Decode what is left as UTF-8, each maximal invalid sequence replaced by U+FFFD, as Python and the WHATWG
   decoder both do. Count the replacements the decoder made: every U+FFFD less those the bytes hold as EF BF BD.
   If they outnumber the other characters from U+0080 up, a U+FFFD written in the text included, the text is
   mostly not UTF-8: decode it as Latin-1 instead, one character for each byte. So neither a stray byte nor
   U+FFFD written into a text switches it to Latin-1, and bytes hidden in markup decide nothing.
3. In markup, decode character references as HTML does in text, and as Python's html.unescape does: "&#" and
   decimal digits, or "&#x" and hex digits, each with an optional ";", give the character of that number. 0, a
   surrogate and a number above 0x10FFFF give U+FFFD, and 0x80 to 0x9F the character Windows-1252 has there. A
   name gives what HTML's table (html.entities.html5) holds for it, or else for the longest name it starts with,
   then the rest of it. Anything else stays as it is.
4. Remove the control characters (U+0000 to U+001F and U+007F to U+009F) and the default-ignorable code points
   (IGNORABLE, Unicode's Default_Ignorable_Code_Point), characters that show nothing, such as zero-width spaces,
   the combining grapheme joiner and variation selectors. Between a letter and its marks they would keep them
   from composing (seventh review).
5. Normalise. A character whose NFKD form begins with a combining mark (general category M) counts as a mark,
   and a run of more than MARK_RUN of them keeps its first MARK_RUN, much as in Unicode's stream-safe text format
   (UAX #15). Then NFKC, then lowercase, then final sigma as sigma. Keep only the characters whose Unicode general
   category is a letter or a number (L or N), except the Hangul fillers, letters that show nothing. Marks are
   never kept, so the cap changes at most which letter a base and more than MARK_RUN marks compose into, and,
   in a run of more than MARK_RUN of U+0E33 or U+0EB3, which carry a letter, how many of those letters stay. No
   normaliser can be made slow by a long run of marks, nor by characters that NFKC turns into marks, such as
   the halfwidth sound marks U+FF9E and U+FF9F.
6. Encode as UTF-8, and keep the first MAX_STREAM bytes. Every run of K bytes is a k-gram. Its selection hash is
   the rolling hash of the chunking layer (cdc.py) over those K bytes: sum of T[b] * P^j, mod 2^32. In every
   window of W k-grams in a row, the leftmost smallest is selected. With fewer than W k-grams, they are all one
   window. Fewer than K bytes give none.
7. A selected k-gram's feature is the first 8 bytes of SHA-256("dm/prose/v1" || 0x00 || its K bytes), as for
   every layer (sampling.py). Each distinct k-gram is hashed once.

Time and memory are bounded: windows are taken in slices, a run of equal k-grams, such as a long row of one
letter, is hashed once, and the stream stops at MAX_STREAM. An ordinary 8 MiB text takes about a second and
300 MB here. A text made to have as many k-grams selected as possible takes some 7 seconds and 750 MB, and
up to about 17 seconds and 0.9 GB for its whole entry, the other layers included (seventh review).

Unicode: Python 3.10 to 3.13 know Unicode 13.0 to 15.1, and browsers know newer versions. They agree on every
character assigned up to the oldest of those. A text that uses characters assigned later may fingerprint
differently in another runtime.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from html.entities import html5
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
_CDATA = re.compile(r"<!\[CDATA\[|\]\]>")
_TAG = re.compile(r"<[A-Za-z/!?][^<>]*>")
_SPACE = "\t\n\f\r "
_FILLERS = dict.fromkeys(map(ord, "\u115f\u1160\u3164\uffa0"))   # Hangul fillers: letters that show nothing
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}   # keeps every index where it was
_REF = re.compile(r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)")   # as html.unescape finds them
# numeric references to 0x80 to 0x9F, as HTML reads them: the characters of Windows-1252 (html._invalid_charrefs)
_WINDOWS_1252 = {0x80: 0x20AC, 0x82: 0x201A, 0x83: 0x0192, 0x84: 0x201E, 0x85: 0x2026, 0x86: 0x2020, 0x87: 0x2021,
                 0x88: 0x02C6, 0x89: 0x2030, 0x8A: 0x0160, 0x8B: 0x2039, 0x8C: 0x0152, 0x8E: 0x017D, 0x91: 0x2018,
                 0x92: 0x2019, 0x93: 0x201C, 0x94: 0x201D, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014, 0x98: 0x02DC,
                 0x99: 0x2122, 0x9A: 0x0161, 0x9B: 0x203A, 0x9C: 0x0153, 0x9E: 0x017E, 0x9F: 0x0178}
# Unicode's Default_Ignorable_Code_Point, as Unicode 17.0 lists it, code points it keeps for later included. A
# fixed list, so every runtime removes the same, whichever Unicode it knows
IGNORABLE = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
             (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
             (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
             (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
_IGNORED = re.compile("[\x00-\x1f\x7f-\x9f" + "".join(f"\\U{a:08x}-\\U{b:08x}" for a, b in IGNORABLE) + "]+")
_NOT_KEPT = re.compile(r"[\W_]+")   # in a str pattern, \w is str.isalnum() and "_": exactly categories L and N
_LONG_RUN = re.compile(r"[^\x00-\x7f]{%d,}" % (MARK_RUN + 1))   # every long run of marks is inside one of these
_MARKS: tuple[frozenset[str], re.Pattern[str]] | None = None


def decode(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    made = text.count("\ufffd") - data.count(b"\xef\xbf\xbd")   # each EF BF BD decodes to a U+FFFD of the file
    if made > 0 and made > len(text) - len(text.encode("ascii", "ignore")) - made:
        return data.decode("latin-1")
    return text


def is_markup(name: str = "") -> bool:
    """Markup by its name only (step 1)."""
    return PurePath(name).suffix.lower() in MARKUP_EXTENSIONS


def _numeric(digits: str, base: int) -> str:
    digits = digits.lstrip("0")
    if len(digits) > (7 if base == 10 else 6):   # above 0x10FFFF, and never a long number to convert
        return "\ufffd"
    n = int(digits, base) if digits else 0
    if n == 0 or n > 0x10FFFF or 0xD800 <= n <= 0xDFFF:
        return "\ufffd"
    return chr(_WINDOWS_1252.get(n, n))


def _reference(m: re.Match[str]) -> str:
    s = m.group(1)
    if s[0] == "#":
        if s[1] in "xX":
            return _numeric(s[2:].rstrip(";"), 16)
        return _numeric(s[1:].rstrip(";"), 10)
    got = html5.get(s)
    if got is not None:
        return got
    for x in range(len(s) - 1, 1, -1):   # the longest name the reference starts with, as HTML has it
        got = html5.get(s[:x])
        if got is not None:
            return got + s[x:]
    return "&" + s


def references(text: str) -> str:
    """Character references decoded (step 3)."""
    return _REF.sub(_reference, text) if "&" in text else text


def _strip_comments(text: str) -> str:
    """Each comment removed, left to right, in one pass (step 1). Each closing is looked for at most once from
    where the last search stopped, so a file of openings cannot make it slow."""
    out, at = [], 0
    found = {"-->": -2, "--!>": -2}   # where each closing was last found, -1 when there is none further on

    def closing(pat: str, frm: int) -> int:
        c = found[pat]
        if c == -1 or c >= frm:
            return c
        found[pat] = c = text.find(pat, frm)
        return c

    while True:
        s = text.find("<!--", at)
        if s < 0:
            break
        b = s + 4
        if text.startswith(">", b):
            end = b + 1
        elif text.startswith("->", b):
            end = b + 2
        else:
            ends = [c + len(pat) for pat in ("-->", "--!>") if (c := closing(pat, b)) >= 0]
            if not ends:
                break
            end = min(ends)
        out.append(text[at:s])
        at = end
    out.append(text[at:])
    return "".join(out)


def _strip_raw(text: str, low: str, tag: str) -> tuple[str, str]:
    """Each script or style element removed, left to right, in one pass (step 1). low is text in ASCII lower case,
    index for index, and comes back the same way. Linear in the text."""
    opening, closing, after = "<" + tag, "</" + tag, _SPACE + "/>"
    texts, lows, at = [], [], 0
    while True:
        s = low.find(opening, at)
        while s >= 0 and (s + len(opening) >= len(low) or low[s + len(opening)] not in after):
            s = low.find(opening, s + 1)
        if s < 0:
            break
        c = low.find(closing, s + len(opening))
        while c >= 0 and (c + len(closing) >= len(low) or low[c + len(closing)] not in after):
            c = low.find(closing, c + 1)
        e = low.find(">", c + len(closing)) if c >= 0 else -1
        if e < 0:
            break
        texts.append(text[at:s])
        lows.append(low[at:s])
        at = e + 1
    texts.append(text[at:])
    lows.append(low[at:])
    return "".join(texts), "".join(lows)


def strip_markup(text: str) -> str:
    """Comments, CDATA markers, script and style elements, and tags removed, in that order (step 1). text is the
    file's bytes as Latin-1, so what is left encodes back to them."""
    text = _CDATA.sub("", _strip_comments(text))
    low = text.translate(_ASCII_LOWER)
    for tag in ("script", "style"):
        text, low = _strip_raw(text, low, tag)
    return _TAG.sub("", text)


def drop_ignored(text: str) -> str:
    """Control characters and default-ignorable code points removed (step 4)."""
    return _IGNORED.sub("", text)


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
    """Letters and digits only (steps 4 and 5): no controls or default-ignorables, then NFKC and lowercasing, with
    final sigma as sigma, and no Hangul fillers."""
    return _NOT_KEPT.sub("", unicodedata.normalize("NFKC", cap_marks(drop_ignored(text))).lower()
                         .replace("\u03c2", "\u03c3").translate(_FILLERS))


def read(data: bytes, name: str = "") -> str:
    """A file's text (steps 1 to 3): markup stripped from its bytes, by its name, then decoded, then its
    character references."""
    if not is_markup(name):
        return decode(data)
    return references(decode(strip_markup(data.decode("latin-1")).encode("latin-1")))


def normalized(data: bytes, name: str = "") -> bytes:
    """What the k-grams run over: a file's letters and digits, as UTF-8, at most MAX_STREAM bytes. After NFKC every
    step works on one character at a time (final sigma becomes sigma either way), so the text is taken in pieces,
    and no more of it than fills the stream."""
    text = unicodedata.normalize("NFKC", cap_marks(drop_ignored(read(data, name))))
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
