# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""NFKC and NFKD exactly as Python's unicodedata.normalize gives them, in time that grows in step with the text.

CPython's normalize (Modules/unicodedata.c, nfd_nfkd) grows its output by 10 characters at a time while
decomposition makes a text longer. Where realloc copies the block to grow it, the time that takes can grow with the
square of the text. CPython releases without the fix for CVE-2026-3276, of June 2026, also sort a run of combining
marks by insertion. That takes time that grows with the square of the run, and 3.10.20 is such a release. So a text
that normalize would decompose is decomposed here first, in linear time. Each character that NFKD makes longer, or
turns into a character of another combining class, is replaced by its own NFKD. A character of the second kind,
such as the halfwidth sound mark U+FF9E, would join two runs of marks into one. Then each run of more than MARK_SORT
marks is sorted by combining class, with marks of one class kept in order. Normalize then has nothing left to grow.
What it has left to move is in runs of at most MARK_SORT marks, which it sorts at little cost.

The result is the same, character for character. NFKD replaces each character by its full decomposition, then sorts
each run of characters that have a combining class by that class, and characters of one class keep their order. A
character's own NFKD is its full decomposition, already sorted so. Sorting a run, or a stretch of one, so first
leaves the result of sorting the whole run the same. So a text has the same NFKD, and so the same NFKC, as the text
after these steps. Where normalize returns a text at once because it passes the quick check, the full algorithm
would return it too. tests/test_normalization.py checks this for every code point.

Normalize's quick check passes a text, and normalize then returns it at once, unless the text holds a character that
is not NFKC_Quick_Check=Yes, or a mark after one of a higher class. Such a text goes straight to normalize here too.
The tables hold every character that is not Yes, and without one unicodedata.is_normalized answers by the quick
check alone. A text that is its own NFKD goes straight to normalize as well, which is_normalized tells by NFKD's quick
check alone, since no character is NFKD_Quick_Check=Maybe. Normalize has nothing to grow or move in such a text. So
too a text of at most SHORT characters, as its growth costs little even where realloc copies. Anything that is not a
str goes to normalize, which raises TypeError. A str of a subclass goes to normalize as it is where normalize's quick
check passes, so it gets normalize's own answer, the text itself or a copy. Otherwise normalize would build a new
str, and so is a str of the same characters normalized here. Its characters are read by str.join, which takes what
normalize takes and calls none of the subclass's own methods.

Memory stays in step with the text too. A text is decomposed a slice at a time, a long run of marks is sorted a chunk
at a time, and characters above U+FFFF are replaced a chunk at a time. So the characters held one by one, each as an
object of its own, stay few, and so does the stack of the regular expression that finds runs above U+FFFF.
"""

from __future__ import annotations

import array
import itertools
import re
import sys
import unicodedata
from dataclasses import dataclass

SHORT = 64              # characters: NFKD makes these at most some 1,200, in at most some 110 steps of 10
MARK_SORT = 32          # a run of more marks than this, once decomposed, is sorted here
_SLICE = 1 << 16        # characters decomposed at a time, so the pieces in memory stay few
_CHUNK = 1 << 12        # marks sorted at a time in a longer run, so the marks held one by one stay few
_HANGUL = range(0xAC00, 0xD7A4)   # syllables, two or three jamo each in NFKD: decomposition() gives "" before 3.13
_ABOVE_BMP = "\\U00010000-\\U0010ffff"
_ASTRAL = re.compile(f"[{_ABOVE_BMP}]")
_NOT_ASTRAL = re.compile(f"[^{_ABOVE_BMP}]+")


@dataclass(frozen=True)
class _Tables:
    runs: re.Pattern[str]          # a run of characters below U+10000 that are replaced here (_replaced)
    grows_above: frozenset[str]    # the characters above U+FFFF that are replaced here
    runs_above: re.Pattern[str]    # a run of them
    not_yes: re.Pattern[str]       # a character below U+10000 that is NFKC_Quick_Check=No or Maybe
    not_yes_above: frozenset[str]  # those above U+FFFF
    mark_runs: re.Pattern[str]     # more than MARK_SORT marks in a row, or characters of their pages above U+FFFF
    kinds: dict[int, int]          # for str.translate: 1 for each mark, 0 for each other character of those pages
    long_marks: re.Pattern[str]    # more than MARK_SORT marks in a row, in a run translated so


_TABLES: _Tables | None = None


class _Forms(dict):  # type: ignore[type-arg]
    """Each character's NFKD, worked out when first asked for. Only NUL and the characters replaced here are ever
    asked for, so it holds at most some 13,500."""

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


def _replaced(ch: str) -> bool:
    """Whether a character is replaced by its NFKD here: NFKD makes it longer, or turns it into a character of
    another combining class, which would join or part the runs of marks that NFKD sorts."""
    if not unicodedata.decomposition(ch) and ord(ch) not in _HANGUL:
        return False
    form = unicodedata.normalize("NFKD", ch)
    return len(form) > 1 or unicodedata.combining(form) != unicodedata.combining(ch)


def _seconds(mapped: set[int]) -> set[int]:
    """The characters that may come second in a canonical composition: those second in a canonical decomposition of
    two characters, and Hangul vowels and final consonants. With the marks and the characters that have a
    decomposition, they are the candidates for NFKC_Quick_Check other than Yes. A character that is Maybe because
    its decomposition starts with one that may come second, as some do from Unicode 16.0, has a decomposition.
    tests/test_normalization.py checks every code point."""
    seconds = set()
    for c in mapped:
        parts = unicodedata.decomposition(chr(c)).split()
        if len(parts) == 2 and not parts[0].startswith("<"):
            seconds.add(int(parts[1], 16))
    return seconds | set(range(0x1161, 0x1176)) | set(range(0x11A8, 0x11C3))


def _tables() -> _Tables:
    """By this Python's Unicode data, built once, when first needed, in about a quarter of a second. Each code
    point's combining class and decomposition are read by map, in C, from one text that holds every code point. Only
    the some 17,000 characters these name are then looked at one by one. A class of characters below U+10000 is a
    bitmap, so a search finds one fast. Above it, a class is a list of ranges tried one by one, so those characters
    are looked up in sets, and a class of them is looked back at only from a character above U+FFFF, which a search
    finds fast."""
    global _TABLES
    if _TABLES is None:
        points = range(0x80, 0x110000)
        unit = next(code for code in "IL" if array.array(code).itemsize == 4)   # 4 bytes: one code point each
        every = str(array.array(unit, points), f"utf-32-{sys.byteorder[0]}e", "surrogatepass")
        marks = set(itertools.compress(points, map(unicodedata.combining, every)))
        mapped = set(itertools.compress(points, map(unicodedata.decomposition, every))) | set(_HANGUL)
        del every
        replaced = {c for c in mapped if _replaced(chr(c))}
        not_yes = set()
        for c in mapped | _seconds(mapped) | marks:
            pair = "x" + chr(c)   # after a starter, only this character's own quick check value counts
            # normalize returns its argument itself when its quick check passes, and a new text when it works. Were
            # it ever to return a copy, every candidate would count here, which changes nothing but the time.
            if unicodedata.normalize("NFKC", pair) is not pair:
                not_yes.add(c)
        low = f"[{_ranges({c for c in replaced if c < 0x10000})}]"
        above = _ranges({c for c in replaced if c >= 0x10000})
        # marks below U+10000, and every character of a page of 4,096 code points that holds a mark above it. No page
        # of emoji or ideographs holds one, so their runs are not read character by character
        pages = {c >> 12 for c in marks if c >= 0x10000}
        paged = {c for p in pages for c in range(p << 12, (p + 1) << 12)}
        near = _ranges({c for c in marks if c < 0x10000} | paged)
        _TABLES = _Tables(
            runs=re.compile(f"({low}{low}*)"),
            grows_above=frozenset(chr(c) for c in replaced if c >= 0x10000),
            runs_above=re.compile(f"((?:[{_ABOVE_BMP}](?<=[{above}]))+)" if above else "(?!)"),
            not_yes=re.compile(f"[{_ranges({c for c in not_yes if c < 0x10000})}]"),
            not_yes_above=frozenset(chr(c) for c in not_yes if c >= 0x10000),
            mark_runs=re.compile(f"[{near}][{near}]{{{MARK_SORT},}}"),
            kinds={c: int(c in marks) for c in marks | paged},
            long_marks=re.compile(f"\x01{{{MARK_SORT + 1},}}"))
    return _TABLES


def _holds(text: str, chars: frozenset[str]) -> bool:
    """Whether the text holds any of these characters above U+FFFF. A slice that holds characters above U+FFFF is cut
    down to those, a slice at a time, so the characters held one by one stay few."""
    if _ASTRAL.search(text) is None:
        return False
    for s in range(0, len(text), _SLICE):
        piece = text[s:s + _SLICE]
        if _ASTRAL.search(piece) is not None and not chars.isdisjoint(_NOT_ASTRAL.sub("", piece)):
            return True
    return False


def _replace(piece: str, runs: re.Pattern[str]) -> str:
    """The piece with each run of characters that the pattern finds replaced by their NFKD. The runs are replaced all
    at once, joined by NUL, which is in no run and in no character's NFKD. str.join sizes its result once.
    str.translate would not do here: it grows its result a few characters at a time."""
    parts = runs.split(piece)
    if len(parts) == 1:
        return piece
    parts[1::2] = "".join(map(_FORMS.__getitem__, "\x00".join(parts[1::2]))).split("\x00")
    return "".join(parts)


def _replace_all(text: str, t: _Tables) -> str:
    """The text with each character that _replaced names replaced by its NFKD, a slice at a time. Characters above
    U+FFFF are replaced a chunk at a time: the regular expression for their runs holds a group, so its stack grows
    with each character of a run it matches. The pieces are freed when this returns."""
    out: list[str] = []
    for s in range(0, len(text), _SLICE):
        piece = _replace(text[s:s + _SLICE], t.runs)
        if _holds(piece, t.grows_above):
            piece = "".join([_replace(piece[c:c + _CHUNK], t.runs_above) for c in range(0, len(piece), _CHUNK)])
        out.append(piece)
    return "".join(out)


def _sorted_run(marks: str) -> str:
    """A run of marks sorted by combining class, as NFKD sorts it, with marks of one class kept in order, as sorted
    keeps them. A longer run is sorted _CHUNK marks at a time. Each sorted chunk is cut by class, and each class's
    pieces are kept in order, so the marks held one by one stay few."""
    if len(marks) <= _CHUNK:
        return "".join(sorted(marks, key=unicodedata.combining))
    classes: dict[int, list[str]] = {}
    for s in range(0, len(marks), _CHUNK):
        chunk = "".join(sorted(marks[s:s + _CHUNK], key=unicodedata.combining))
        at = 0
        for c, same in itertools.groupby(map(unicodedata.combining, chunk)):
            n = len(list(same))
            classes.setdefault(c, []).append(chunk[at:at + n])
            at += n
    return "".join(itertools.chain.from_iterable(classes[c] for c in sorted(classes)))


def _sorted_marks(m: re.Match[str]) -> str | None:
    """A run of characters that may be marks, with each run of more than MARK_SORT marks in it sorted, or None if
    there is no such run in it. Below U+10000 such a run holds marks only. Above U+FFFF it holds all the characters
    of the marks' pages. Those that are not marks part the runs of marks, which are found in the run translated to
    its kinds."""
    run = m.group()
    if _ASTRAL.search(run) is None:
        return _sorted_run(run)
    t = _tables()
    out: list[str] = []
    at = 0
    for r in t.long_marks.finditer(run.translate(t.kinds)):
        out += (run[at:r.start()], _sorted_run(run[r.start():r.end()]))
        at = r.end()
    if not out:
        return None
    out.append(run[at:])
    return "".join(out)


def _decompose(text: str) -> str:
    """The text with each character that _replaced names replaced by its NFKD, and each run of more than MARK_SORT
    marks sorted. Only the runs it sorts are written out again: a run of the marks' pages above U+FFFF with no long
    run of marks in it is left in place."""
    t = _tables()
    text = _replace_all(text, t)
    out: list[str] = []
    at = 0
    for m in t.mark_runs.finditer(text):
        run = _sorted_marks(m)
        if run is not None:
            out += (text[at:m.start()], run)
            at = m.end()
    if not out:
        return text
    out.append(text[at:])
    return "".join(out)


def _quick_check_passes(text: str) -> bool:
    """Whether normalize's quick check of NFKC passes a str, so that normalize returns it at once. A text that holds a
    character that is NFKC_Quick_Check=No or Maybe fails it. Without one, unicodedata.is_normalized answers by the
    quick check alone, in linear time, and passes the text unless its marks are out of order."""
    t = _tables()
    if t.not_yes.search(text) is not None or _holds(text, t.not_yes_above):
        return False
    return unicodedata.is_normalized("NFKC", text)


def _characters(text: object) -> str | None:
    """The characters of a str of any type, as a str, or None for anything that is not a str. str.join takes exactly
    what normalize takes, and copies the characters without calling any method of a subclass."""
    try:
        return "".join((text,))  # type: ignore[arg-type]
    except TypeError:
        return None


def nfkc(text: str) -> str:
    """unicodedata.normalize("NFKC", text), in time linear in the text."""
    if type(text) is not str:
        plain = _characters(text)
        if plain is None or len(plain) <= SHORT or _quick_check_passes(plain):
            return unicodedata.normalize("NFKC", text)   # its own answer: an error, the text itself or a copy
        text = plain   # normalize would build a new str, as this does
    elif len(text) <= SHORT or _quick_check_passes(text):
        return unicodedata.normalize("NFKC", text)
    if not unicodedata.is_normalized("NFKD", text):
        text = _decompose(text)
    return unicodedata.normalize("NFKC", text)


def nfkd(text: str) -> str:
    """unicodedata.normalize("NFKD", text), in time linear in the text."""
    if type(text) is not str:
        plain = _characters(text)
        if plain is None or len(plain) <= SHORT or unicodedata.is_normalized("NFKD", plain):
            return unicodedata.normalize("NFKD", text)   # its own answer: an error, the text itself or a copy
        text = plain   # normalize would build a new str, as this does
    elif len(text) <= SHORT or unicodedata.is_normalized("NFKD", text):
        return unicodedata.normalize("NFKD", text)
    return unicodedata.normalize("NFKD", _decompose(text))
