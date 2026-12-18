"""NFKC and NFKD in linear time (normalization.py): the same text as unicodedata.normalize, for every code point.

CPython's normalize grows its output 10 characters at a time while decomposition makes a text longer. Where realloc
copies, that can take time that grows with the square of the text. Python 3.10 also sorts a long run of marks in
time that grows with the square of the run. The helpers replace each character that NFKD makes longer by its NFKD
first, and sort each long run of marks, so normalize has nothing to grow or move. These tests hold them to
normalize's own result, and to the properties that keep them fast: no character that NFKD makes longer is left after
that, no long run of marks is left out of order, and a text they leave as it is passes normalize's quick check.
"""

import random
import unicodedata
from itertools import groupby, pairwise

import pytest

from grantstamp import normalization
from grantstamp.normalization import nfkc, nfkd

EVERY = "".join(map(chr, range(0x110000)))   # surrogates included: a str may hold them, and normalize takes them
GROWS = {c for c in range(0x110000) if len(unicodedata.normalize("NFKD", chr(c))) > 1}
MARKS = [chr(c) for c in range(0x110000) if unicodedata.combining(chr(c))]
LONGEST = chr(max(GROWS, key=lambda c: len(unicodedata.normalize("NFKD", chr(c)))))   # the one NFKD makes longest


def _left_to_grow(text: str) -> bool:
    t = normalization._tables()
    return t.runs.search(text) is not None or normalization._holds(text, t.grows_above)


def _out_of_order(text: str) -> int:
    """How many places in a run of more than MARK_SORT marks hold a mark after one of a higher class, which
    normalize would move. Shorter runs normalize sorts at little cost, and the helpers leave them as they are."""
    out = 0
    for mark, run in groupby(map(unicodedata.combining, text), key=bool):
        run = list(run)
        if mark and len(run) > normalization.MARK_SORT:
            out += sum(1 for a, b in pairwise(run) if a > b)
    return out


def _stops(c: int) -> bool:
    t = normalization._tables()
    return t.stop.search(chr(c)) is not None or chr(c) in t.stops_above


# each code point alone, after a starter, before marks out of order, between marks, between Hangul jamo, and after
# a letter and a mark it may compose with
CONTEXTS = {
    "alone": lambda: EVERY,
    "after a starter": lambda: "x" + "x".join(EVERY),
    "before marks": lambda: "\u0301\u0323".join(EVERY) + "\u0301\u0323",
    "between marks": lambda: "\u0323" + "\u0301\u0323".join(EVERY) + "\u0301",
    "between jamo": lambda: "\u1100" + "\u1161\u1100".join(EVERY) + "\u1161",
    "after a letter and a mark": lambda: "a\u0308" + "a\u0308".join(EVERY),
}


@pytest.mark.parametrize("context", sorted(CONTEXTS))
def test_every_code_point(context):
    text = CONTEXTS[context]()
    decomposed = normalization._decompose(text)
    assert not _left_to_grow(decomposed)                       # normalize has nothing left to grow
    assert len(unicodedata.normalize("NFKD", decomposed)) == len(decomposed)
    assert unicodedata.normalize("NFKC", decomposed) == unicodedata.normalize("NFKC", text)
    assert nfkc(text) == unicodedata.normalize("NFKC", text)
    assert nfkd(text) == unicodedata.normalize("NFKD", text)


@pytest.mark.parametrize("order", ["as listed", "reversed", "shuffled"])
def test_every_mark_in_one_run(order):
    """Every mark in one long run, after a letter and between letters, which the helpers sort as NFKD does."""
    marks = MARKS if order == "as listed" else MARKS[::-1] if order == "reversed" else \
        random.Random(3).sample(MARKS, len(MARKS))
    for text in ("a" + "".join(marks), "a" + "".join(marks) + "b" + "\u1100".join(marks) + "\u0300" * 40,
                 "\u0344" * 50 + "\u0316" * 50 + "".join(marks[:40]) + "\U0001d165" * 40):
        decomposed = normalization._decompose(text)
        assert _out_of_order(decomposed) == 0                  # normalize has nothing left to move
        assert nfkc(text) == unicodedata.normalize("NFKC", text)
        assert nfkd(text) == unicodedata.normalize("NFKD", text)


def test_long_runs_of_marks_out_of_order():
    """Runs of marks of two classes in turn, of every length near the sorting threshold, some above U+FFFF."""
    for n in (1, normalization.MARK_SORT - 1, normalization.MARK_SORT, normalization.MARK_SORT + 1, 500, 2_000):
        for unit in ("\u0301\u0316", "\u0344\u0316", "\U0001d167\U0001d165\u0316", "\u0f73\u0f71\u0f80"):
            text = "x" * 70 + "a" + unit * n + "\U0001d400" * 3 + unit * n + "b"
            decomposed = normalization._decompose(text)
            assert _out_of_order(decomposed) == 0
            assert nfkc(text) == unicodedata.normalize("NFKC", text), (n, unit)
            assert nfkd(text) == unicodedata.normalize("NFKD", text), (n, unit)


def test_tables_hold_what_grows_and_what_stops_the_quick_check():
    found = {c for c in range(0x80, 0x110000) if _left_to_grow(chr(c))}
    assert found == {c for c in GROWS if c >= 0x80}
    assert not {c for c in GROWS if c < 0x80}
    stops = {c for c in range(0x80, 0x110000) if _stops(c)}
    assert {c for c in range(0x80, 0x110000) if unicodedata.combining(chr(c))
            or unicodedata.normalize("NFKC", "x" + chr(c)) != "x" + chr(c)} <= stops
    assert len(stops) < 20_000   # had normalize ever returned a copy, every character would count
    # every mark, and every run of more than MARK_SORT of them, is found
    runs = normalization._tables().mark_runs
    assert all(runs.fullmatch(m * (normalization.MARK_SORT + 1)) for m in MARKS)
    assert not any(runs.fullmatch(m * normalization.MARK_SORT) for m in MARKS)
    # a text with none of the stops passes the quick check, and normalize returns it as it is
    rnd = random.Random(5)
    rest = [chr(c) for c in range(0x80, 0x110000) if c not in stops and not 0xD800 <= c <= 0xDFFF]
    kept = [chr(c) for c in sorted(GROWS) if c not in stops]   # such as precomposed letters and Hangul syllables
    assert len(kept) > 11_000
    for _ in range(300):
        text = "".join(rnd.choice(rest if rnd.random() < 0.5 else kept) for _ in range(rnd.randint(1, 400)))
        assert unicodedata.normalize("NFKC", text) is text


def _pool(rnd: random.Random) -> list[str]:
    """Characters of every kind that matters here, in proportions that make them meet."""
    stops = [chr(c) for c in range(0x80, 0x110000) if _stops(c)]
    grows = [chr(c) for c in sorted(GROWS)]
    jamo = [chr(c) for c in list(range(0x1100, 0x1113)) + list(range(0x1161, 0x1176)) + list(range(0x11A8, 0x11C3))]
    plain = list("abcxyz AEIOU0123") + ["\u00a0", LONGEST, "\u0344", "\u0f73", "\u0b3e", "\u0cd5", "\u1b35",
                                         "\U0001d165", "\U0001f600", "\U00020000"]
    return (rnd.sample(stops, min(800, len(stops))) + rnd.sample(grows, 1200) + rnd.sample(MARKS, 400)
            + jamo * 8 + plain * 20)


def test_random_texts():
    rnd = random.Random(2026)
    pool = _pool(rnd)
    for i in range(300):
        text = "".join(rnd.choice(pool) for _ in range(rnd.randint(1, 3000)))
        assert nfkc(text) == unicodedata.normalize("NFKC", text), i
        assert nfkd(text) == unicodedata.normalize("NFKD", text), i


def test_slices_split_runs(monkeypatch):
    """A run of characters that NFKD makes longer may cross from one slice to the next."""
    monkeypatch.setattr(normalization, "_SLICE", 7)
    rnd = random.Random(7)
    pool = _pool(rnd)
    for i in range(200):
        text = "".join(rnd.choice(pool) for _ in range(rnd.randint(65, 1400)))
        assert nfkc(text) == unicodedata.normalize("NFKC", text), i
        assert nfkd(text) == unicodedata.normalize("NFKD", text), i


def test_short_ascii_and_empty():
    for text in ("", "plain ASCII " * 200, LONGEST * normalization.SHORT, LONGEST * (normalization.SHORT + 1),
                 "\u00e9\u00a0" * 10):
        assert nfkc(text) == unicodedata.normalize("NFKC", text)
        assert nfkd(text) == unicodedata.normalize("NFKD", text)


def test_a_long_text_that_grows():
    """A million of the character that NFKD makes longest."""
    text = LONGEST * 1_000_000
    decomposed = normalization._decompose(text)
    grown = len(unicodedata.normalize("NFKD", LONGEST))
    assert grown >= 18 and len(decomposed) == grown * 1_000_000 and not _left_to_grow(decomposed)
    assert nfkc(text) == unicodedata.normalize("NFKC", text)
