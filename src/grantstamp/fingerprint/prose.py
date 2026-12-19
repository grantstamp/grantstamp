# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Prose fingerprints (0.7.5): the words of a plain-text file, lowercased, whatever its spacing or line breaks.

The code layer (winnow.py) turns every name into one token, so code survives renaming. To it, prose is mostly
names, so it says little there (0.7.4). This layer follows the winnowing paper's own recipe for text (Schleimer,
Wilkerson and Aiken, 2003): keep only the letters and digits, lowercased, hash every run of K bytes of them, and
keep the smallest hash of every W runs in a row. A copy that was reflowed, lowercased, given other quotes or
dashes, or cut to an excerpt keeps its fingerprints. Any run of at least K + W - 1 bytes of letters and digits
that two texts share gives them a fingerprint in common.

The steps are protocol rules, so the browser checker (site/assets/grantstamp-check.js) gives the same features:

1. A file that starts with FF FE or FE FF, the byte order marks of UTF-16, is decoded as UTF-16 after the mark,
   little- or big-endian, as the Encoding Standard decodes it: a code unit that is no part of a surrogate pair
   gives U+FFFD, and so does an odd last byte, once with a lead surrogate before it (utf16_units). So is markup
   (step 3) that starts with "<?x" in UTF-16, from its first byte, as browsers detect it in HTML and XML alike
   (tenth and eleventh reviews). Any other file loses every NUL byte, but markup, which keeps them as a browser
   does, as characters that start nothing, until step 5.
   So a NUL hides no text, and in markup it neither hides nor starts anything (seventh to ninth reviews).
2. Decode as UTF-8, and read each byte that is no part of a valid UTF-8 sequence as the Latin-1 character of that
   byte. Each byte is read where it stands, so no bytes put into a text, or into its markup, change how the rest
   of it reads (eighth review). A text in Latin-1 reads as Latin-1, but for pairs of bytes that happen to be
   valid UTF-8, which real Latin-1 text almost never holds. A plain text in UTF-16 without a byte order mark
   loses its NULs, so it reads as its UTF-8 would only if all its characters are in Latin-1.
   Then a Python package's metadata, a file named METADATA, PKG-INFO or <name>.egg-info, keeps only what follows its
   first empty line, "\n" and an optional "\r" and "\n", or nothing without one, whichever of steps 1 and 2
   decoded it: its description from metadata version 2.1, without the fields of its header, such as classifiers,
   that unrelated packages share (fourteenth and fifteenth reviews). It is not markup.
3. Markup: a file whose name has a markup extension (filetypes.MARKUP_EXTENSIONS), or whose name is not that of
   plain text (TEXT_EXTENSIONS) and that starts as markup begins in XML and HTML (starts_as_markup), is
   read left to right, much as the HTML tokenizer reads its data (strip_markup), and loses its comments,
   declarations, tags, and script and style elements. A "<" counts only where a tag can begin, so one inside an
   attribute, a script or a style starts nothing (eighth review). So an XML file named, say, .conf loses its tags
   (eleventh review), but Markdown that starts with a tag is read as it is: a reader of a plain-text file sees
   what it holds (seventh review).
4. In markup, decode character references as HTML does in text: "&#" and decimal digits, or "&#x" and hex
   digits, each with an optional ";", give the character of that number. 0, a surrogate and a number above
   0x10FFFF give U+FFFD, and 0x80 to 0x9F the character Windows-1252 has there. A name gives what HTML's table
   (html.entities.html5) holds for it, or else for the longest name it starts with, then the rest of it. Anything
   else stays as it is. Python's html.unescape reads them so too, except that it drops references to control
   characters and noncharacters, which step 5 drops in any case.
5. Remove the control characters (U+0000 to U+001F and U+007F to U+009F), the default-ignorable code points
   (IGNORABLE, Unicode's Default_Ignorable_Code_Point) and the noncharacters (U+FDD0 to U+FDEF, and the last
   two code points of every plane), characters that show nothing, such as zero-width spaces, the combining
   grapheme joiner and variation selectors. Between a letter and its marks they would keep them from composing
   (seventh and eighth reviews).
6. Normalise. A character whose NFKD form begins with a combining mark (general category M) counts as a mark,
   and a run of more than MARK_RUN of them keeps its first MARK_RUN, much as in Unicode's stream-safe text format
   (UAX #15). Then NFKC, then lowercase, then final sigma as sigma. Keep only the characters whose Unicode general
   category is a letter or a number (L or N), except the Hangul fillers, letters that show nothing. Marks are
   never kept, so the cap changes at most which letter a base and more than MARK_RUN marks compose into, and,
   in a run of more than MARK_RUN of U+0E33 or U+0EB3, which carry a letter, how many of those letters stay. No
   normaliser can be made slow by a long run of marks, nor by characters that NFKC turns into marks, such as
   the halfwidth sound marks U+FF9E and U+FF9F.
7. Encode as UTF-8, and keep the first MAX_STREAM bytes. Every run of K bytes is a k-gram. Its selection hash is
   the rolling hash of the chunking layer (cdc.py) over those K bytes: sum of T[b] * P^j, mod 2^32. In every
   window of W k-grams in a row, the leftmost smallest is selected. With fewer than W k-grams, they are all one
   window. Fewer than K bytes give none.
8. A selected k-gram's feature is the first 8 bytes of SHA-256("dm/prose/v1" || 0x00 || its K bytes), as for
   every layer (sampling.py). Each distinct k-gram is hashed once.

Time and memory are bounded: windows are taken in slices, a run of equal k-grams, such as a long row of one
letter, is hashed once, and the stream stops at MAX_STREAM. NFKC takes time in step with the text, and gives what
unicodedata.normalize gives (normalization.py). An ordinary 8 MiB text takes about a second and 300 MB here. A text
made to have as many k-grams selected as possible takes some 7 seconds and 750 MB, and up to about 17 seconds and
0.9 GB for its whole entry, the other layers included (seventh review).

Unicode: steps 5 and 6 use this Python's Unicode data. Version 1 is fixed for a text whose characters after step 4
were all assigned in Unicode 13.0, which Python 3.10 knows. Python 3.10 to 3.15 know Unicode 13.0 to 17.0, and they
and the browser checker in Node.js agree on every such text. tests/data/prose_v1_vectors.json pins that, and
tests/test_prose_vectors.py checks it. A character assigned later can change the stream in a runtime that knows it,
as a letter kept or as a mark that changes how a letter composes. Any change to what these steps give is a new layer
version (protocol Section 22).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from html.entities import html5

import numpy as np

from ..normalization import nfkc
from . import cdc
from .filetypes import SNIFF, UTF16_XML, is_markup, is_metadata, utf16_units
from .sampling import DOMAIN_PROSE

K = 32                       # bytes of letters and digits in a k-gram
W = 32                       # k-grams in a window: about 2 / (W + 1) of them are kept, some 46 for each KiB of text
MAX_BYTES = 8 * 1024 * 1024  # longer files get no prose layer, as for winnow
MAX_STREAM = 8 * 1024 * 1024  # bytes of letters and digits that count: NFKC can make a text longer
SLICE = 1 << 20              # windows taken at a time, so memory stays small
MARK_RUN = 30                # combining marks in a row that NFKC sees (UAX #15 allows 30)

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
# noncharacters: U+FDD0 to U+FDEF, and the last two code points of every plane
NONCHARACTERS = ((0xFDD0, 0xFDEF),) + tuple((p << 16 | 0xFFFE, p << 16 | 0xFFFF) for p in range(17))
_IGNORED = re.compile("[\x00-\x1f\x7f-\x9f" + "".join(f"\\U{a:08x}-\\U{b:08x}"
                                                     for a, b in IGNORABLE + NONCHARACTERS) + "]+")
_ESCAPED = re.compile("[\udc80-\udcff]")   # bytes surrogateescape kept: no part of a valid UTF-8 sequence
_LATIN1 = {0xDC00 + b: b for b in range(0x80, 0x100)}
_LETTER = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_NAME_END = frozenset("\t\n\f\r />")      # what ends a tag's name
_BETWEEN = frozenset("\t\n\f\r /")        # what may stand between a tag's attributes
_ATTR_END = frozenset("\t\n\f\r />=")     # what ends an attribute's name, after its first character
_VALUE_END = frozenset("\t\n\f\r >")      # what ends a value without quotes
_WHITE = frozenset("\t\n\f\r ")
_DROPPED = frozenset({"script", "style"})   # their text is never shown
# their text is read as it is, without markup in it: a browser shows it as text, or in a title, or not at all
_KEPT = frozenset({"title", "textarea", "xmp", "iframe", "noembed", "noframes", "noscript"})
_NOT_KEPT = re.compile(r"[\W_]+")   # in a str pattern, \w is str.isalnum() and "_": exactly categories L and N
_LONG_RUN = re.compile(r"[^\x00-\x7f]{%d,}" % (MARK_RUN + 1))   # every long run of marks is inside one of these
_MARKS: tuple[frozenset[str], re.Pattern[str]] | None = None
_EMPTY_LINE = re.compile("\n\r?\n")   # the end of a header of fields, as in Python packages' metadata


def decode(data: bytes) -> str:
    """UTF-8, and each byte that is no part of a valid UTF-8 sequence as the Latin-1 character of that byte (step 2)."""
    text = data.decode("utf-8", errors="surrogateescape")
    return text.translate(_LATIN1) if _ESCAPED.search(text) else text


def decode_file(data: bytes, markup: bool = False) -> str:
    """A file's bytes as text (steps 1 and 2): UTF-16 after its byte order mark, if it has one, or from its first
    byte if it is markup that starts with "<?x" in UTF-16, or else UTF-8 as decode() reads it, without NUL bytes
    unless it is markup."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return utf16_units(data[2:], data[0] == 0xFE)
    if markup and data[:6] in UTF16_XML:
        return utf16_units(data, data[0] == 0)
    return decode(data if markup or b"\x00" not in data else data.replace(b"\x00", b""))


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
    """Character references decoded (step 4)."""
    return _REF.sub(_reference, text) if "&" in text else text


class _Ahead:
    """The next place of a string at or after a position, each search remembered: a later search from further on
    reuses it while it still holds, so the searches of one reading take time in step with the text."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.last: dict[str, tuple[int, int]] = {}

    def __call__(self, pat: str, frm: int) -> int:
        got = self.last.get(pat)
        if got is not None and got[0] <= frm and (got[1] < 0 or got[1] >= frm):
            return got[1]
        at = self.text.find(pat, frm)
        self.last[pat] = (frm, at)
        return at


def _tag_end(text: str, p: int, ahead: _Ahead) -> int:
    """From p, the first character of a tag's name: the place of the ">" that ends the tag, or -1 if none does. The
    name runs to white space, "/" or ">". Then each attribute: a name that runs to white space, "/", ">" or "="
    after its first character, then, after optional white space, "=" and white space, a value to the matching
    quote, or, without quotes, to white space or ">"."""
    n = len(text)
    while p < n and text[p] not in _NAME_END:
        p += 1
    while True:
        while p < n and text[p] in _BETWEEN:
            p += 1
        if p >= n:
            return -1
        if text[p] == ">":
            return p
        p += 1
        while p < n and text[p] not in _ATTR_END:
            p += 1
        e = p
        while e < n and text[e] in _WHITE:
            e += 1
        if e < n and text[e] == "=":
            p = e + 1
            while p < n and text[p] in _WHITE:
                p += 1
            if p < n and text[p] in "\"'":
                close = ahead(text[p], p + 1)
                if close < 0:
                    return -1
                p = close + 1
            else:
                while p < n and text[p] not in _VALUE_END:
                    p += 1


def _end_tag(low: str, name: str, frm: int) -> int:
    """Where the end tag of an element of raw text begins: "</" and its name, followed by white space, "/" or ">"."""
    pat = "</" + name
    at = low.find(pat, frm)
    while at >= 0 and (at + len(pat) >= len(low) or low[at + len(pat)] not in _NAME_END):
        at = low.find(pat, at + 1)
    return at


def strip_markup(text: str) -> str:
    """Markup read left to right, much as the HTML tokenizer reads its data (step 3). A "<" begins:
    - "<!--": a comment, to the first "-->" or "--!>" after it. "<!-->" and "<!--->" are comments of their own.
    - "<![CDATA[": only the marker goes, and what follows is read on.
    - "<!" or "<?" otherwise, or "</" with neither a letter nor ">" after it: a declaration, to the next ">".
    - "</>": nothing, and it goes.
    - "<" or "</" and an ASCII letter: a tag, to the ">" that ends it (_tag_end).
    - anything else: nothing, and it stays.
    After a start tag of script or style, everything up to its end tag goes with it. After one of the elements of
    _KEPT, the text up to its end tag stays as it is, unread, and both tags go. After plaintext, the rest stays as
    it is. Letters of names match in either ASCII case. What has no end, a comment, a tag or an element, stays as
    it is, with everything after it. Each part of the text is read once."""
    low = text.translate(_ASCII_LOWER)
    ahead = _Ahead(text)
    n, out, at, i = len(text), [], 0, 0
    while True:
        j = text.find("<", i)
        if j < 0 or j + 1 >= n:
            break
        c = text[j + 1]
        keep_from = -1   # an element whose text stays: from here
        if text.startswith("!--", j + 1):
            if text.startswith(">", j + 4):
                end = j + 5
            elif text.startswith("->", j + 4):
                end = j + 6
            else:
                ends = [x + len(pat) for pat in ("-->", "--!>") if (x := ahead(pat, j + 4)) >= 0]
                if not ends:
                    break
                end = min(ends)
        elif text.startswith("![CDATA[", j + 1):
            end = j + 9
        elif c in "!?" or (c == "/" and j + 2 < n and text[j + 2] != ">" and text[j + 2] not in _LETTER):
            x = ahead(">", j + 2)
            if x < 0:
                break
            end = x + 1
        elif c == "/" and j + 2 < n and text[j + 2] == ">":
            end = j + 3
        elif c in _LETTER or c == "/":
            first = j + 1 if c in _LETTER else j + 2
            x = _tag_end(text, first, ahead)
            if x < 0:
                break
            end = x + 1
            if c in _LETTER:
                stop = first
                while stop < n and text[stop] not in _NAME_END:
                    stop += 1
                name = low[first:stop]
                if name == "plaintext":
                    out.append(text[at:j])
                    at = end
                    break
                if name in _DROPPED or name in _KEPT:
                    b = _end_tag(low, name, end)
                    y = _tag_end(text, b + 2, ahead) if b >= 0 else -1
                    if y < 0:
                        break
                    if name in _KEPT:
                        keep_from = end
                    keep_to, end = b, y + 1
        else:
            i = j + 1
            continue
        out.append(text[at:j])
        if keep_from >= 0:
            out.append(text[keep_from:keep_to])
        at = i = end
    out.append(text[at:])
    return "".join(out)


def drop_ignored(text: str) -> str:
    """Control characters, default-ignorable code points and noncharacters removed (step 5)."""
    return _IGNORED.sub("", text)


def _marks() -> tuple[frozenset[str], re.Pattern[str]]:
    """The characters that count as marks (step 6), by this Python's Unicode data, and a run of more than MARK_RUN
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
    """A run of more than MARK_RUN marks keeps its first MARK_RUN (step 6). Marks are not ASCII, so only a long run
    of characters above ASCII needs a look, and only one that holds a mark needs more."""
    if _LONG_RUN.search(text) is None:
        return text
    marks, runs = _marks()
    return _LONG_RUN.sub(lambda m: m.group() if marks.isdisjoint(m.group()) else runs.sub(r"\1", m.group()), text)


def normalize(text: str) -> str:
    """Letters and digits only (steps 5 and 6): no controls, default-ignorables or noncharacters, then NFKC and
    lowercasing, with final sigma as sigma, and no Hangul fillers."""
    return _NOT_KEPT.sub("", nfkc(cap_marks(drop_ignored(text))).lower()
                         .replace("\u03c2", "\u03c3").translate(_FILLERS))


def read(data: bytes, name: str = "") -> str:
    """A file's text (steps 1 to 4): its bytes decoded (decode_file) and, if it is markup by its name or its start
    (is_markup), without its markup and with its character references decoded. A Python package's metadata
    (filetypes.is_metadata) is not markup and keeps what follows its first empty line, its description from metadata
    version 2.1: the fields before it, such as classifiers, are what unrelated packages share (fourteenth review)."""
    if is_metadata(name):
        text = decode_file(data)
        found = _EMPTY_LINE.search(text)
        return text[found.end():] if found else ""
    if is_markup(name, data[:SNIFF + 3]):
        return references(strip_markup(decode_file(data, True)))
    return decode_file(data)


def normalized(data: bytes, name: str = "") -> bytes:
    """What the k-grams run over: a file's letters and digits, as UTF-8, at most MAX_STREAM bytes. After NFKC every
    step works on one character at a time (final sigma becomes sigma either way), so the text is taken in pieces,
    and no more of it than fills the stream."""
    text = nfkc(cap_marks(drop_ignored(read(data, name))))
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


_HEXISH = np.zeros(256, dtype=bool)
_HEXISH[np.frombuffer(b"0123456789abcdefx", dtype=np.uint8)] = True


def features(stream: bytes, k: int = K, w: int = W) -> list[int]:
    """The features of the selected k-grams, each once, sorted. A selected k-gram equal to the one selected just
    before it is not hashed again, so a run of one letter costs one hash. A selected k-gram made only of 0 to 9,
    a to f and x gives no feature: numbers, hexadecimal data and hashes, which unrelated files share by their form,
    such as tables of numbers and images written as text (eleventh review)."""
    pos = _select(stream, k, w)
    if pos.shape[0] == 0:
        return []
    grams = np.lib.stride_tricks.sliding_window_view(np.frombuffer(stream, dtype=np.uint8), k)
    new = np.ones(pos.shape[0], dtype=bool)
    step = max(1, SLICE // 4)
    for s in range(1, pos.shape[0], step):
        e = min(pos.shape[0], s + step)
        new[s:e] = (grams[pos[s:e]] != grams[pos[s - 1:e - 1]]).any(axis=1)
    keep = pos[new]
    keep = keep[~_HEXISH[grams[keep]].all(axis=1)]
    base = hashlib.sha256(DOMAIN_PROSE + b"\x00")
    out = set()
    for i in keep.tolist():
        h = base.copy()
        h.update(stream[i:i + k])
        out.add(int.from_bytes(h.digest()[:8], "big"))
    return sorted(out)


def fingerprints(data: bytes, name: str = "", *, k: int = K, w: int = W) -> list[int]:
    """The prose features of a plain-text file's bytes. name decides only whether it reads as markup."""
    return features(normalized(data, name), k, w)
