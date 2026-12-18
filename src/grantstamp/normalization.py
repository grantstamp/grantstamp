# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""NFKC and NFKD exactly as Python's unicodedata.normalize gives them, in time that grows in step with the text.

CPython's normalize (Modules/unicodedata.c, nfd_nfkd) grows its output by 10 characters at a time while
decomposition makes a text longer. Where realloc copies the block to grow it, the time that takes can grow with the
square of the text. Python 3.10 also sorts a run of combining marks by insertion, in time that grows with the square
of the run. So a text that normalize would decompose is decomposed here first, in linear time. Each character that
NFKD makes longer is replaced by its own NFKD, and each long run of marks is sorted by combining class, with marks of
one class kept in order. Normalize then has nothing left to grow, and nothing left to move.

The result is the same, character for character. NFKD replaces each character by its full decomposition, then sorts
each run of characters that have a combining class by that class, and characters of one class keep their order. A
character's own NFKD is its full decomposition, already sorted so. Sorting parts of a run so first leaves the result
of sorting the whole run the same. So a text has the same NFKD, and so the same NFKC, as the text after these steps.
Where normalize returns a text at once because it passes the quick check, the full algorithm would return it too.
tests/test_normalization.py checks this for every code point.

The quick check of normalize passes a text, and normalize then returns it at once, unless the text holds a character
that has a combining class or that is not NFKC_Quick_Check=Yes. Such a text is left as it is here too. So is a text
of at most SHORT characters, as its growth costs little even where realloc copies.
"""

from __future__ import annotations

import itertools
import re
import unicodedata
from dataclasses import dataclass

SHORT = 64              # characters: NFKD makes these at most some 1,200, in at most some 110 steps of 10
MARK_SORT = 32          # a run of more marks than this, once decomposed, is sorted here
_SLICE = 1 << 16        # characters decomposed at a time, so the pieces in memory stay few
_HANGUL = range(0xAC00, 0xD7A4)   # syllables, two or three jamo each in NFKD: decomposition() gives "" before 3.13
_ABOVE_BMP = "\\U00010000-\\U0010ffff"
_ASTRAL = re.compile(f"[{_ABOVE_BMP}]")
_NOT_ASTRAL = re.compile(f"[^{_ABOVE_BMP}]+")


@dataclass(frozen=True)
class _Tables:
    runs: re.Pattern[str]          # a run of characters below U+10000 that NFKD makes longer
    grows_above: frozenset[str]    # the characters above U+FFFF that NFKD makes longer
    grow_above: re.Pattern[str]    # one of them
    stop: re.Pattern[str]          # a character below U+10000 that the quick check of NFKC stops at
    stops_above: frozenset[str]    # those above U+FFFF
    mark_runs: re.Pattern[str]     # more than MARK_SORT marks in a row, or characters of their pages above U+FFFF


_TABLES: _Tables | None = None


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


def _tables() -> _Tables:
    """By this Python's Unicode data, built once, when first needed, in about 0.2 seconds. A class of characters
    below U+10000 is a bitmap, so a search finds one fast. Above it, a class is a list of ranges tried one by one,
    so those characters are looked up in sets, and a class of them is looked back at only from a character above
    U+FFFF, which a search finds fast."""
    global _TABLES
    if _TABLES is None:
        grows, stops, marks = set(_HANGUL), set(), set()
        for c in range(0x80, 0x110000):
            ch = chr(c)
            pair = "x" + ch   # after a starter, only this character's own quick check value counts
            # normalize returns its argument itself when its quick check passes, and a new text when it works. Were
            # it ever to return a copy, every character would count here, which changes nothing but the time.
            if unicodedata.combining(ch):
                marks.add(c)
                stops.add(c)
            elif unicodedata.normalize("NFKC", pair) is not pair:
                stops.add(c)
            if unicodedata.decomposition(ch) and len(unicodedata.normalize("NFKD", ch)) > 1:
                grows.add(c)
        low = f"[{_ranges({c for c in grows if c < 0x10000})}]"
        above = _ranges({c for c in grows if c >= 0x10000})
        # marks below U+10000, and every character of a page of 4,096 code points that holds a mark above it. No page
        # of emoji or ideographs holds one, so their runs are not read character by character
        pages = {c >> 12 for c in marks if c >= 0x10000}
        near = _ranges({c for c in marks if c < 0x10000} | {c for p in pages for c in range(p << 12, (p + 1) << 12)})
        _TABLES = _Tables(
            runs=re.compile(f"({low}{low}*)"),
            grows_above=frozenset(chr(c) for c in grows if c >= 0x10000),
            grow_above=re.compile(f"[{_ABOVE_BMP}](?<=[{above}])" if above else "(?!)"),
            stop=re.compile(f"[{_ranges({c for c in stops if c < 0x10000})}]"),
            stops_above=frozenset(chr(c) for c in stops if c >= 0x10000),
            mark_runs=re.compile(f"[{near}][{near}]{{{MARK_SORT},}}"))
    return _TABLES


def _holds(text: str, chars: frozenset[str]) -> bool:
    """Whether the text holds any of these characters above U+FFFF."""
    return _ASTRAL.search(text) is not None and not chars.isdisjoint(_NOT_ASTRAL.sub("", text))


def _sorted_marks(m: re.Match[str]) -> str:
    """A long run of marks sorted by combining class, as NFKD sorts it, with marks of one class kept in order, as
    sorted keeps them. A run that holds characters above U+FFFF is sorted only between the ones that are not marks."""
    run = m.group()
    if _ASTRAL.search(run) is None:   # marks only
        return "".join(sorted(run, key=unicodedata.combining))
    return "".join("".join(sorted(part, key=unicodedata.combining)) if mark else "".join(part)
                   for mark, part in itertools.groupby(run, key=lambda ch: unicodedata.combining(ch) > 0))


def _decompose(text: str) -> str:
    """The text with each character that NFKD makes longer replaced by its NFKD, and each long run of marks sorted.
    The runs of such characters in a slice are replaced all at once, joined by NUL, which is in no run and in no
    character's NFKD. str.join sizes its result once. str.translate would not do here: it too grows its result a few
    characters at a time."""
    t = _tables()
    out = []
    for s in range(0, len(text), _SLICE):
        piece = text[s:s + _SLICE]
        parts = t.runs.split(piece)
        if len(parts) > 1:
            parts[1::2] = "".join(map(_FORMS.__getitem__, "\x00".join(parts[1::2]))).split("\x00")
            piece = "".join(parts)
        out.append(piece)
    text = "".join(out)
    if _holds(text, t.grows_above):
        text = t.grow_above.sub(lambda m: _FORMS[m.group()], text)
    return t.mark_runs.sub(_sorted_marks, text)


def nfkc(text: str) -> str:
    """unicodedata.normalize("NFKC", text), in time linear in the text."""
    if len(text) > SHORT and not text.isascii():
        t = _tables()
        if t.stop.search(text) is not None or _holds(text, t.stops_above):
            text = _decompose(text)
    return unicodedata.normalize("NFKC", text)


def nfkd(text: str) -> str:
    """unicodedata.normalize("NFKD", text), in time linear in the text."""
    if len(text) > SHORT and not text.isascii():
        text = _decompose(text)
    return unicodedata.normalize("NFKD", text)
