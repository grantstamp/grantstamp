"""NFKC and NFKD in linear time (normalization.py): the same text as unicodedata.normalize, for every code point.

CPython's normalize grows its output 10 characters at a time while decomposition makes a text longer. Where realloc
copies, that can take time that grows with the square of the text. The helpers replace each character that NFKD
makes longer by its NFKD first, so normalize has nothing to grow. These tests hold them to normalize's own result,
and to the two properties that keep them fast: no character that NFKD makes longer is left after that, and a text
they leave as it is passes normalize's quick check.
"""

import random
import unicodedata

import pytest

from grantstamp import normalization
from grantstamp.normalization import nfkc, nfkd

EVERY = "".join(map(chr, range(0x110000)))   # surrogates included: a str may hold them, and normalize takes them


def _grows() -> set[int]:
    return {c for c in range(0x110000) if len(unicodedata.normalize("NFKD", chr(c))) > 1}


GROWS = _grows()
LONGEST = chr(max(GROWS, key=lambda c: len(unicodedata.normalize("NFKD", chr(c)))))   # the one NFKD makes longest


def _left_to_grow(text: str) -> bool:
    runs, above = normalization._tables()[:2]
    return runs.search(text) is not None or above.search(text) is not None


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


def test_tables_hold_what_grows_and_what_stops_the_quick_check():
    runs, above, stop, stop_above = normalization._tables()
    found = {c for c in range(0x80, 0x110000) if _left_to_grow(chr(c))}
    assert found == {c for c in GROWS if c >= 0x80}
    assert not {c for c in GROWS if c < 0x80}
    stops = {c for c in range(0x80, 0x110000) if stop.search(chr(c)) or stop_above.search(chr(c))}
    assert {c for c in range(0x80, 0x110000) if unicodedata.combining(chr(c))
            or unicodedata.normalize("NFKC", "x" + chr(c)) != "x" + chr(c)} <= stops
    assert len(stops) < 20_000   # had normalize ever returned a copy, every character would count
    # a text with none of them passes the quick check, and normalize returns it as it is
    rnd = random.Random(5)
    rest = [chr(c) for c in range(0x80, 0x110000) if c not in stops and not 0xD800 <= c <= 0xDFFF]
    kept = [chr(c) for c in sorted(GROWS) if c not in stops]   # such as precomposed letters and Hangul syllables
    assert len(kept) > 11_000
    for _ in range(300):
        text = "".join(rnd.choice(rest if rnd.random() < 0.5 else kept) for _ in range(rnd.randint(1, 400)))
        assert unicodedata.normalize("NFKC", text) is text


def _pool(rnd: random.Random) -> list[str]:
    """Characters of every kind that matters here, in proportions that make them meet."""
    _, _, stop, stop_above = normalization._tables()
    stops = [chr(c) for c in range(0x80, 0x110000) if stop.search(chr(c)) or stop_above.search(chr(c))]
    grows = [chr(c) for c in sorted(GROWS)]
    marks = [chr(c) for c in range(0x300, 0x110000) if unicodedata.combining(chr(c))]
    jamo = [chr(c) for c in list(range(0x1100, 0x1113)) + list(range(0x1161, 0x1176)) + list(range(0x11A8, 0x11C3))]
    plain = list("abcxyz AEIOU0123") + ["\u00a0", LONGEST, "\u0344", "\u0f73", "\u0b3e", "\u0cd5", "\u1b35"]
    return (rnd.sample(stops, min(800, len(stops))) + rnd.sample(grows, 1200) + rnd.sample(marks, 400)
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
        text = "".join(rnd.choice(pool) for _ in range(rnd.randint(1001, 1400)))
        assert nfkc(text) == unicodedata.normalize("NFKC", text), i
        assert nfkd(text) == unicodedata.normalize("NFKD", text), i


def test_short_ascii_and_empty():
    for text in ("", "plain ASCII " * 200, LONGEST * normalization.SHORT, "\u00e9\u00a0" * 10):
        assert nfkc(text) == unicodedata.normalize("NFKC", text)
        assert nfkd(text) == unicodedata.normalize("NFKD", text)


def test_a_long_text_that_grows():
    """A million of the character that NFKD makes longest."""
    text = LONGEST * 1_000_000
    decomposed = normalization._decompose(text)
    grown = len(unicodedata.normalize("NFKD", LONGEST))
    assert grown >= 18 and len(decomposed) == grown * 1_000_000 and not _left_to_grow(decomposed)
    assert nfkc(text) == unicodedata.normalize("NFKC", text)
