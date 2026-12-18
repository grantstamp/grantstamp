# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""NFKC and NFKD exactly as Python's unicodedata.normalize gives them, in time that grows in step with the text.

CPython's normalize (Modules/unicodedata.c, nfd_nfkd) grows its output by 10 characters at a time while
decomposition makes a text longer. Where realloc copies the block to grow it, the time that takes can grow with the
square of the text. So a text that normalize would decompose first has each character that NFKD makes longer
replaced by its NFKD, here, in linear time. Normalize then has nothing left to grow.

The result is the same, character for character. NFKD replaces each character by its full decomposition, then sorts
each run of characters that have a combining class by that class, and characters of one class keep their order. A
character's own NFKD is its full decomposition, already sorted so. Sorting parts of a run so first leaves the result
of sorting the whole run the same. So a text has the same NFKD, and so the same NFKC, as the text with any of its
characters replaced by their NFKD. tests/test_normalization.py checks this for every code point.

The quick check of normalize passes a text, and normalize then returns it at once, unless the text holds a character
that has a combining class or that is not NFKC_Quick_Check=Yes. Such a text is left as it is here too. So is a text
of at most SHORT characters, as its growth costs little even where realloc copies.
"""

from __future__ import annotations

import re
import unicodedata

SHORT = 1000            # characters: NFKD makes these at most some 18,000, in at most some 1,700 steps of 10
_SLICE = 1 << 20        # characters decomposed at a time, so the pieces in memory stay few
_HANGUL = range(0xAC00, 0xD7A4)   # syllables, two or three jamo each in NFKD: decomposition() gives "" before 3.13
_ABOVE_BMP = "\\U00010000-\\U0010ffff"
_TABLES: tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]] | None = None


class _Forms(dict):  # type: ignore[type-arg]
    """Each character's NFKD, worked out when first asked for. Only NUL and characters that NFKD makes longer are
    ever asked for, so it holds at most some 13,500."""

    def __missing__(self, ch: str) -> str:
        self[ch] = form = unicodedata.normalize("NFKD", ch)
        return form


_FORMS = _Forms()


def _ranges(points: set[int]) -> str:
    """The inside of a regular expression's character class that holds these code points, as ranges."""
    ranges: list[list[int]] = []
    for c in sorted(points):
        if ranges and ranges[-1][1] == c - 1:
            ranges[-1][1] = c
        else:
            ranges.append([c, c])
    return "".join(f"\\U{a:08x}" + (f"-\\U{b:08x}" if b > a else "") for a, b in ranges)


def _one(points: set[int], above: bool) -> re.Pattern[str]:
    """One character of these, of those below U+10000 or of those above. Below, the class is a bitmap, so a search
    finds it fast. Above, a class is a list of ranges tried one by one, so it is looked back at only from a
    character above U+10000, which a search finds fast. No character matches an empty class."""
    inside = _ranges({c for c in points if (c >= 0x10000) == above})
    if not inside:
        return re.compile("(?!)")
    return re.compile(f"[{_ABOVE_BMP}](?<=[{inside}])" if above else f"[{inside}]")


def _tables() -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    """By this Python's Unicode data: a run of characters below U+10000 that NFKD makes longer, one such character
    above U+10000, and a character that the quick check of NFKC stops at, below U+10000 and above it. Built once,
    when first needed, in about 0.2 seconds."""
    global _TABLES
    if _TABLES is None:
        grows, stops = set(_HANGUL), set()
        for c in range(0x80, 0x110000):
            ch = chr(c)
            pair = "x" + ch   # after a starter, only this character's own quick check value counts
            # normalize returns its argument itself when its quick check passes, and a new text when it works. Were
            # it ever to return a copy, every character would count here, which changes nothing but the time.
            if unicodedata.combining(ch) or unicodedata.normalize("NFKC", pair) is not pair:
                stops.add(c)
            if unicodedata.decomposition(ch) and len(unicodedata.normalize("NFKD", ch)) > 1:
                grows.add(c)
        low = _one(grows, False).pattern
        _TABLES = (re.compile(f"({low}{low}*)"), _one(grows, True), _one(stops, False), _one(stops, True))
    return _TABLES


def _decompose(text: str) -> str:
    """The text with each character that NFKD makes longer replaced by its NFKD. The runs of such characters in a
    slice are replaced all at once, joined by NUL, which is in no run and in no character's NFKD. str.join sizes its
    result once. str.translate would not do here: it too grows its result a few characters at a time."""
    runs, above = _tables()[:2]
    out = []
    for s in range(0, len(text), _SLICE):
        piece = text[s:s + _SLICE]
        parts = runs.split(piece)
        if len(parts) > 1:
            parts[1::2] = "".join(map(_FORMS.__getitem__, "\x00".join(parts[1::2]))).split("\x00")
            piece = "".join(parts)
        out.append(piece)
    text = "".join(out)
    if above.search(text) is not None:
        text = above.sub(lambda m: _FORMS[m.group()], text)
    return text


def nfkc(text: str) -> str:
    """unicodedata.normalize("NFKC", text), in time linear in the text."""
    if len(text) > SHORT and not text.isascii():
        stop, stop_above = _tables()[2:]
        if stop.search(text) is not None or stop_above.search(text) is not None:
            text = _decompose(text)
    return unicodedata.normalize("NFKC", text)


def nfkd(text: str) -> str:
    """unicodedata.normalize("NFKD", text), in time linear in the text."""
    if len(text) > SHORT and not text.isascii():
        text = _decompose(text)
    return unicodedata.normalize("NFKD", text)
