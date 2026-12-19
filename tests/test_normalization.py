"""NFKC and NFKD in linear time (normalization.py): the same text as unicodedata.normalize, for every code point.

CPython's normalize grows its output 10 characters at a time while decomposition makes a text longer. Where realloc
copies, that can take time that grows with the square of the text. CPython releases made before the fix for
CVE-2026-3276 also sort a long run of marks in time that grows with the square of the run. The helpers replace each
character that NFKD makes longer, or gives another combining class, by its NFKD first, and sort each long run of
marks, so normalize has nothing to grow and little to move. These tests hold them to normalize's own result, and to
the properties that keep them fast: no such character is left after that, no long run of marks is left out of order,
a text they leave as it is passes normalize's quick check, and the memory they take stays in step with the text.
"""

import random
import tracemalloc
import unicodedata
from itertools import groupby, pairwise

import pytest

from grantstamp import normalization
from grantstamp.normalization import nfkc, nfkd

EVERY = "".join(map(chr, range(0x110000)))   # surrogates included: a str may hold them, and normalize takes them
GROWS = {c for c in range(0x110000) if len(unicodedata.normalize("NFKD", chr(c))) > 1}
# and those NFKD turns into a character of another combining class, which joins or parts runs of marks
SHIFTS = {c for c in range(0x110000) if len(unicodedata.normalize("NFKD", chr(c))) == 1
          and unicodedata.combining(unicodedata.normalize("NFKD", chr(c))) != unicodedata.combining(chr(c))}
MARKS = [chr(c) for c in range(0x110000) if unicodedata.combining(chr(c))]
LONGEST = chr(max(GROWS, key=lambda c: len(unicodedata.normalize("NFKD", chr(c)))))   # the one NFKD makes longest
BOUND = 40   # bytes of memory a character at most, at the peak: one object a character would take some 80


def _left_to_grow(text: str) -> bool:
    t = normalization._tables()
    return t.runs.search(text) is not None or normalization._holds(text, t.grows_above)


def _out_of_order(text: str) -> int:
    """How many places in a run of more than MARK_SORT marks, once each character is decomposed, hold a mark after
    one of a higher class, which normalize would move. Shorter runs normalize sorts at little cost, and the helpers
    leave them as they are."""
    out = 0
    decomposed = "".join(unicodedata.normalize("NFKD", ch) for ch in text)
    for mark, run in groupby(map(unicodedata.combining, decomposed), key=bool):
        run = list(run)
        if mark and len(run) > normalization.MARK_SORT:
            out += sum(1 for a, b in pairwise(run) if a > b)
    return out


def _quick_check_stops(c: int) -> bool:
    """Whether normalize's quick check of NFKC stops at this character after a starter: then it does its work and
    returns a new text, else it returns its argument itself."""
    pair = "x" + chr(c)
    return unicodedata.normalize("NFKC", pair) is not pair


def _not_yes(c: int) -> bool:
    """Whether the tables hold a character as not NFKC_Quick_Check=Yes."""
    t = normalization._tables()
    return t.not_yes.search(chr(c)) is not None or chr(c) in t.not_yes_above


def _stops(c: int) -> bool:
    """Whether a character can make normalize's quick check of NFKC stop: a mark, or a character that is not Yes."""
    return bool(unicodedata.combining(chr(c))) or _not_yes(c)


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


def test_runs_of_marks_joined_by_halfwidth_sound_marks():
    """U+FF9E and U+FF9F have no combining class, and NFKD turns them into marks, which join the runs on either side
    into one. Runs of MARK_SORT - 1 marks joined so make one long run once decomposed."""
    short = normalization.MARK_SORT - 1
    for joiner in ("\uff9e", "\uff9f"):
        for mark in ("\u0301", "\u0316", "\U0001d165"):
            for k in (1, 2, 40):
                text = "x" * 70 + "a" + (mark * short + joiner) * k + "\U0001d400" + (joiner + mark * short) * k
                assert _out_of_order(text) > 0 or k == 1
                decomposed = normalization._decompose(text)
                assert _out_of_order(decomposed) == 0
                assert nfkc(text) == unicodedata.normalize("NFKC", text), (joiner, mark, k)
                assert nfkd(text) == unicodedata.normalize("NFKD", text), (joiner, mark, k)


def test_long_runs_sorted_a_chunk_at_a_time(monkeypatch):
    """A run of marks longer than a chunk is sorted a chunk at a time, and marks of one class keep their order from
    chunk to chunk. Some runs are parted by characters above U+FFFF of the marks' pages that are not marks."""
    monkeypatch.setattr(normalization, "_CHUNK", 5)
    rnd = random.Random(11)
    own = [m for m in MARKS if unicodedata.normalize("NFKD", m) == m]   # marks that are their own NFKD
    marks = [*rnd.sample(own, 60), "\u0301", "\u0316", "\u0300", "\u0323", "\U0001d165", "\U0001d16d"]
    for i in range(200):
        run = "".join(rnd.choice(marks) for _ in range(rnd.randint(30, 400)))
        assert normalization._sorted_run(run) == unicodedata.normalize("NFKD", "x" + run)[1:], i
        text = "x" * 70 + run + rnd.choice(["", "\U0001d400", "b", "\U0001d400" * 40]) + run[::-1]
        assert nfkc(text) == unicodedata.normalize("NFKC", text), i
        assert nfkd(text) == unicodedata.normalize("NFKD", text), i
        assert _out_of_order(normalization._decompose(text)) == 0, i


def test_tables_hold_what_grows_and_what_stops_the_quick_check():
    found = {c for c in range(0x80, 0x110000) if _left_to_grow(chr(c))}
    assert found == {c for c in GROWS | SHIFTS if c >= 0x80}
    assert not {c for c in GROWS | SHIFTS if c < 0x80}
    assert {0xFF9E, 0xFF9F} <= SHIFTS   # the halfwidth sound marks, which NFKD makes marks
    stops = {c for c in range(0x80, 0x110000) if _stops(c)}
    assert {c for c in range(0x80, 0x110000) if unicodedata.combining(chr(c))
            or unicodedata.normalize("NFKC", "x" + chr(c)) != "x" + chr(c)} <= stops
    # every character the quick check stops at, which the tables find among candidates only: those it stops at for
    # themselves, after a starter, are exactly the tables' characters that are not NFKC_Quick_Check=Yes
    quick = {c for c in range(0x80, 0x110000) if _quick_check_stops(c)}
    assert quick <= stops
    assert {c for c in range(0x80, 0x110000) if _not_yes(c)} == quick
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


@pytest.mark.parametrize("name", ["marks", "marks above U+FFFF", "math letters", "emoji between letters",
                                  "marks between math letters", "grows above U+FFFF", "halfwidth sound marks",
                                  "one slice that grows above U+FFFF", "runs of 33 math letters"])
def test_memory_in_step_with_the_text(name):
    """The helpers hold a few objects for each slice or chunk, not one for each character, and the stack of a
    regular expression stays small. A million characters of each kind, or one slice, take less than BOUND bytes each
    at the peak, the text that comes out included."""
    n = 1 << 20
    text = {"marks": "a" + "\u0301\u0316" * (n // 2),
            "marks above U+FFFF": "a" + "\U0001d165\U0001d167\u0316" * (n // 3),
            "math letters": "\U0001d400" * n,
            "emoji between letters": "a\U0001f600" * (n // 2),
            "marks between math letters": "a" + "\u0301\U0001d400" * (n // 2),
            "grows above U+FFFF": "a\U0001d15f" * (n // 2),
            "halfwidth sound marks": "a" + ("\u0301" * 31 + "\uff9e") * (n // 32),
            "one slice that grows above U+FFFF": "\U0001d15e" * normalization._SLICE,
            "runs of 33 math letters": ("\U0001d400" * 33 + "a") * (n // 34)}[name]
    tracemalloc.start()
    try:
        decomposed = normalization._decompose(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert not _left_to_grow(decomposed)   # the same NFKD as the text's: the other tests hold the helpers to that
    assert peak < BOUND * len(text), (name, peak / len(text))


def test_texts_that_are_their_own_nfkd_go_straight_to_normalize(monkeypatch):
    """A text that is its own NFKD gives normalize nothing to grow or move, so the helpers leave it to normalize,
    marks and all."""
    def refuse(text: str) -> str:
        raise AssertionError("a text that is its own NFKD was decomposed")

    monkeypatch.setattr(normalization, "_decompose", refuse)
    for text in ("e\u0301 " * 100, "\U00011003\U00011046\U00011013 " * 40, "\u1100\u1161\u11a8" * 40,
                 "a" + "\u0316" * 100 + "\u0301" * 100 + "\U00011013" * 40):
        assert unicodedata.is_normalized("NFKD", text)
        assert nfkc(text) == unicodedata.normalize("NFKC", text)
        assert nfkd(text) == unicodedata.normalize("NFKD", text)


def test_texts_that_pass_the_quick_check_come_back_as_they_are(monkeypatch):
    """Where normalize's quick check passes a text, normalize returns the text itself, and so do the helpers, marks
    in order and characters NFKD would change included."""
    def refuse(text: str) -> str:
        raise AssertionError("a text that passes the quick check was decomposed")

    rnd = random.Random(17)
    yes = [chr(c) for c in range(0x80, 0x110000) if not _stops(c) and not 0xD800 <= c <= 0xDFFF]
    texts = ["\u00e9" * 64 + "\u0591", "\uac00" * 100 + "\u0316", "\u0628\u064e" * 40 + "\u00e9",
             "a" + "\u0316" * 40 + "\u0301" * 3]
    for _ in range(200):
        texts.append("".join(rnd.choice(yes) for _ in range(rnd.randint(65, 500))))
    monkeypatch.setattr(normalization, "_decompose", refuse)
    for text in texts:
        for helper, form in ((nfkc, "NFKC"), (nfkd, "NFKD")):
            if unicodedata.normalize(form, text) is text:
                assert helper(text) is text, (form, text[:5])


def test_subclasses_and_other_types(monkeypatch):
    """A str of a subclass gets what normalize gives it, the same characters of the same type, and the text itself
    where normalize returns it. Where normalize would work, the helpers work on a str of its characters, in linear
    time, and never through the subclass's own methods. Anything else raises TypeError, as normalize does."""
    class Plain(str):
        pass

    class Odd(str):
        def __getitem__(self, key):  # type: ignore[no-untyped-def]
            return str.__getitem__(self, key).upper()

        def __str__(self) -> str:
            return "something else"

    class Short(str):
        def __len__(self) -> int:
            return 0

    class Endless(str):
        def __len__(self) -> int:
            raise ValueError("no length")

    class Hidden:
        @property
        def __class__(self):  # type: ignore[no-untyped-def]
            raise RuntimeError("no class")

    texts = {"ASCII": "plain " * 20,                                   # the quick check passes
             "passes NFKC only": "\u00e9" + "a\u0316" * 40,           # NFKC's quick check passes, NFKD's does not
             "a mark that composes": "\u00e9\u0301" * 40,             # NFKC_Quick_Check=Maybe
             "marks out of order": "x\u0305\u0316" * 30,              # the quick check stops at the order
             "a ligature": "\ufb01" * 70,                              # NFKC_Quick_Check=No
             "its own NFKD": "e\u0301 " * 40,
             "grows": LONGEST * 70,
             "a long run out of order": "a" + "\u0301\u0316" * 100}
    worked = []
    real = normalization._decompose
    monkeypatch.setattr(normalization, "_decompose", lambda text: worked.append(type(text)) or real(text))
    linear = {}
    for cls in (Plain, Odd, Short, Endless):
        before = len(worked)
        for name, raw in texts.items():
            text = cls(raw)
            for helper, form in ((nfkc, "NFKC"), (nfkd, "NFKD")):
                mine, theirs = helper(text), unicodedata.normalize(form, text)
                assert mine == theirs and type(mine) is type(theirs), (cls, name, form)
                assert (mine is text) == (theirs is text), (cls, name, form)
        linear[cls] = len(worked) - before
    assert set(worked) == {str}   # the linear way takes a str of the characters
    assert linear[Plain] > 0 and len(set(linear.values())) == 1, linear   # whatever a subclass's own length says
    for other in (["\u00e9"] * 70, b"x" * 70, None, Hidden()):
        with pytest.raises(TypeError):
            nfkc(other)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            nfkd(other)  # type: ignore[arg-type]


def test_a_subclass_that_hides_str_from_its_mro():
    """A subclass whose MRO leaves str out still holds a str's characters, and normalize takes it by its type's flags.
    The helpers take it the same way, so it gets the linear path where normalize would work."""
    hide = [False]

    class Meta(type):
        def mro(cls):  # type: ignore[no-untyped-def]
            return [cls, object] if hide[0] else type.mro(cls)

    class Hidden(str, metaclass=Meta):
        pass

    text = Hidden("\uac01" * 100 + "\u2460" + "\u0301\u0316" * 50)
    try:
        hide[0] = True
        Hidden.__bases__ = (str,)   # the MRO is worked out again, through Meta.mro
    except TypeError:
        pytest.skip("this Python will not leave str out of the MRO")
    assert not isinstance(text, str)
    worked = []
    real = normalization._decompose
    normalization._decompose = lambda t: worked.append(1) or real(t)
    try:
        for helper, form in ((nfkc, "NFKC"), (nfkd, "NFKD")):
            mine, theirs = helper(text), unicodedata.normalize(form, text)
            assert mine == theirs and type(mine) is type(theirs)
    finally:
        normalization._decompose = real
    assert len(worked) == 2


def test_a_long_text_that_grows():
    """A million of the character that NFKD makes longest."""
    text = LONGEST * 1_000_000
    decomposed = normalization._decompose(text)
    grown = len(unicodedata.normalize("NFKD", LONGEST))
    assert grown >= 18 and len(decomposed) == grown * 1_000_000 and not _left_to_grow(decomposed)
    assert nfkc(text) == unicodedata.normalize("NFKC", text)
