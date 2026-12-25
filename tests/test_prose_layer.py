"""The prose layer (0.7.5): the letters and digits of plain text, whatever their case, spacing or line breaks.

It follows the winnowing paper's own recipe for text. A copy that was reflowed, lowercased, given other quotes,
wrapped in a web page or cut to an excerpt keeps its fingerprints, and unrelated texts share none. Code keeps
winnow, and stamps and clients from before 0.7.5 still match through it.
"""

import hashlib
import json
import random
import re
import secrets
import textwrap
import time
import unicodedata
import zipfile

import numpy as np
import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import checkmap, mirror, note, sealmap
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, entry_from_bytes, fingerprint, prose
from grantstamp.fingerprint.background import filter_layer, prose_array
from grantstamp.fingerprint.cdc import _TABLE
from grantstamp.fingerprint.sampling import keep

try:
    from grantstamp_server import nodemap
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.matching import SIM_LAYERS, THRESHOLDS
    from grantstamp_server.nodecheck import check as node_check
    from grantstamp_server.store import LAYER_COLUMNS, LAYER_IDS, SIM_LAYER_NAMES
except ImportError:  # pragma: no cover
    create_app = None

RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "exact": 4}
SYLLABLES = ["ba", "do", "ke", "li", "mo", "nu", "ra", "si", "te", "vo", "wy", "zan", "ph", "qua", "rex", "tu"]
GLUE = ["in", "for", "if", "and", "or", "not", "as", "with", "is", "from", "the", "of", "a", "to"]
needs_server = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


def _text(seed: int, words: int, width: int = 72) -> str:
    """Made-up English-shaped prose: sentences of made-up words and common short words, in paragraphs, wrapped."""
    rng = random.Random(seed)
    paras, para, sentence = [], [], []
    for _ in range(words):
        sentence.append(rng.choice(GLUE) if rng.random() < 0.3 else
                        "".join(rng.choice(SYLLABLES) for _ in range(rng.randint(1, 4))))
        if len(sentence) > rng.randint(6, 20):
            para.append(" ".join(sentence).capitalize() + rng.choice([".", ".", "?", ";", ","]))
            sentence = []
            if rng.random() < 0.15:
                paras.append(" ".join(para))
                para = []
    paras.append(" ".join(para + [" ".join(sentence)]).strip())
    return "\n\n".join(textwrap.fill(p, width) for p in paras if p)


def _fp(text: str, name: str = "a.txt") -> set[int]:
    return set(prose.fingerprints(text.encode("utf-8"), name))


def _contained(a: set[int], b: set[int]) -> float:
    return len(a & b) / len(a) if a else 0.0


# ---------------------------------------------------------------- the rules
def test_case_spacing_punctuation_and_line_breaks_do_not_matter():
    a = prose.normalized(b"The Old House,\nstood -- at the end.")
    b = prose.normalized("the old house \u201cstood\u201d \u2014 at\tthe   end".encode())
    assert a == b == b"theoldhousestoodattheend"


def test_a_long_run_of_marks_keeps_its_first_thirty():
    """NFKC sees at most MARK_RUN marks in a row, as in Unicode's stream-safe format. A browser's normaliser took
    time that grows with the square of such a run (second review). Marks are never kept, so text reads the same."""
    run = "\u0301\u0316" * 40
    assert prose.cap_marks("a" + run + "b" + run) == "a" + run[:30] + "b" + run[:30]
    assert prose.cap_marks("a\u0301" * 50) == "a\u0301" * 50                  # marks between letters: no run
    astral = "\U0001d167\U0001d168" * 20 + "\U000e0100" * 10                      # marks outside the BMP
    assert prose.cap_marks("x" + astral) == "x" + astral[:30]
    # characters that NFKD turns into marks count too: interleaved with marks they once kept a run going
    assert prose.cap_marks("a" + "\u0301\uff9e" * 40) == "a" + "\u0301\uff9e" * 15
    assert prose.cap_marks("b" + "\u0e33\uff9f" * 20) == "b" + "\u0e33\uff9f" * 15
    zalgo = "".join(c + "\u0300\u0301\u0302\u0303\u0304" * 3 for c in _text(43, 400))
    uncapped = prose._NOT_KEPT.sub("", unicodedata.normalize("NFKC", zalgo).lower())
    assert prose.normalized(zalgo.encode()) == uncapped.encode()   # runs of 15 marks: the cap changes nothing
    start = time.monotonic()
    assert prose.normalized(("a" + "\u0316\u0301" * (2 << 20)).encode()) == "\u00e1".encode()
    assert time.monotonic() - start < 5


def test_letters_that_show_nothing_are_dropped():
    text = _text(30, 400)
    for filler in ("\u115f", "\u1160", "\u3164", "\uffa0"):
        padded = "".join(c + (filler if i % 24 == 23 else "") for i, c in enumerate(text))
        assert prose.normalized(padded.encode()) == prose.normalized(text.encode()), hex(ord(filler))


def test_characters_that_show_nothing_do_not_part_letters_from_their_marks():
    """The seventh review: a combining grapheme joiner before each accent of a French text kept the accents from
    composing, so it shared no fingerprint with the original. Controls and default-ignorable code points go."""
    french = ("L'\u00e9t\u00e9 \u00e0 la for\u00eat, o\u00f9 le c\u0153ur bat, \u00e9l\u00e8ve et ma\u00eetre "
              "parl\u00e8rent longtemps de la m\u00e9moire. ") * 30
    plain = prose.normalized(french.encode())
    decomposed = unicodedata.normalize("NFD", french)
    for hidden in ("\u034f", "\ufe00", "\u200b", "\u00ad", "\u2060", "\x01", "\U000e0101", "\u180e", "\ufdd0",
                   "\U0010fffe", "\ufffe"):
        laced = "".join(hidden + c if unicodedata.combining(c) else c for c in decomposed)
        assert prose.normalized(laced.encode()) == plain, hex(ord(hidden))
    assert prose.drop_ignored("a\u200bb\u202ec\U000e0041d\x7fe\u00a0f") == "abcde\u00a0f"   # a no-break space shows
    for a, b in prose.IGNORABLE + prose.NONCHARACTERS:
        assert prose.drop_ignored(chr(a) + chr(b)) == ""
    assert len(prose.NONCHARACTERS) == 18 and prose.drop_ignored("\ufdcf\ufdf0\ufffd") == "\ufdcf\ufdf0\ufffd"


def test_compatibility_forms_fold_and_final_sigma_is_sigma():
    assert prose.normalize("\ufb01ne \uff21\uff22\uff23 \u00bd \u216b") == "fineabc12xii"
    assert prose.normalize("\u03a3\u039f\u03a6\u039f\u03a3") == prose.normalize("\u03c3\u03bf\u03c6\u03bf\u03c2") \
        == "\u03c3\u03bf\u03c6\u03bf\u03c3"
    assert prose.normalize("cafe\u0301 caf\u00e9") == "caf\u00e9caf\u00e9"           # combined either way
    assert prose.normalize("snake_case and x\u00b2 + y_2") == "snakecaseandx2y2"      # underscores are not letters


def test_bytes_that_are_not_utf8_read_as_latin1_where_they_stand():
    """Each byte that is no part of a valid UTF-8 sequence reads as its Latin-1 character, and every valid sequence
    as UTF-8. So a Latin-1 text reads as Latin-1, and no bytes put into a text change how the rest of it reads: a
    whole page once switched to Latin-1 for bytes in a part a browser never shows (eighth review)."""
    assert prose.normalized(b"caf\xe9 cr\xe8me") == "caf\u00e9cr\u00e8me".encode()
    assert prose.normalized("caf\u00e9 cr\u00e8me".encode()) == "caf\u00e9cr\u00e8me".encode()
    han = "".join(chr(0x4E00 + (i * 7919) % 20000) for i in range(3000))
    rus = "\u041c\u043e\u0441\u043a\u0432\u0430 \u0441\u0442\u043e\u0438\u0442 \u043d\u0430 \u0440\u0435\u043a\u0435. " * 200
    for text in (han, rus):
        clean = prose.normalized(text.encode())
        assert prose.normalized(text.encode() + b"\n\xa0\n") == clean            # a byte that is no letter
        assert prose.normalized(b"\xff" + text.encode() + b"\xfe\x80") == "\u00ff".encode() + clean + "\u00fe".encode()
        assert prose.normalized(bytes(range(0x80, 0x100)) * 400 + text.encode()).endswith(clean)
    assert prose.decode(b"\xe2\x82A \xe0\xa0\xe0\xa0\x80 \xed\xa0\x80 \xc0\x80 \xf0\x9f\x98") == \
        "\u00e2\x82A \u00e0\xa0\u0800 \u00ed\xa0\x80 \u00c0\x80 \u00f0\x9f\x98"


def test_a_replacement_character_written_in_the_file_is_not_a_bad_byte():
    """U+FFFD written into a UTF-8 text, as scraped or once-damaged text has it, is a character of the file. It
    once flipped the file to Latin-1, so a copy laced with it matched nothing (second review). It shows no letter,
    so it changes nothing."""
    damaged = "I don\ufffdt know what you mean, caf\u00e9 cr\u00e8me, \ufffdquoted\ufffd words. " * 40
    assert prose.decode(damaged.encode()) == damaged
    assert prose.normalized(damaged.encode()) == prose.normalized(damaged.replace("\ufffd", "").encode())
    text = _text(41, 3000)
    laced = "".join(c + ("\ufffd" if i % 20 == 19 else "") for i, c in enumerate(text))
    assert prose.normalized(laced.encode()) == prose.normalized(text.encode())
    han = "".join(chr(0x4E00 + (i * 7919) % 20000) for i in range(2000))
    assert prose.normalized("\ufffd".join(han).encode()) == prose.normalized(han.encode())
    # a U+FFFD in the file is one, and a byte that is not UTF-8 beside it reads as Latin-1
    assert prose.decode(b"caf\xe9 \xef\xbf\xbd") == "caf\u00e9 \ufffd"
    assert prose.decode(b"\xe0\xef\xbf\xbd") == "\u00e0\ufffd"


def test_markup_loses_its_tags_scripts_comments_and_references():
    page = (b"<!DOCTYPE html><html><head><style>p { color: red }</style><script>var a = '<b>';</script></head>"
            b"<body><!-- a note --><p class='lead'>Caf&eacute; &amp; cr&#232;me &#x41;&bogus; it&apos;s</p>"
            b"<![CDATA[ kept ]]><SCRIPT type=x>gone()</script ></body></html>")
    want = "caf\u00e9cr\u00e8meabogusits".encode() + b"kept"   # a reference that names nothing stays as it is
    assert prose.normalized(page, "page.html") == want
    assert prose.normalized(b"if a < b and c > d then stop", "note.html") == b"ifabandcdthenstop"   # no tag
    assert prose.normalized(b"&#0; &#xD800; &#1114112; ok", "a.xml") == b"ok"   # naming no character: U+FFFD


def test_a_text_that_starts_with_a_bracket_is_read_as_it_is():
    """The seventh review: a "<" first and a ">" last made a plain-text copy one tag, so it lost every letter. Only
    a markup name makes a file markup now."""
    text = _text(91, 600)
    copy = "<" + text + ">"
    assert prose.normalized(copy.encode(), "copy.txt") == prose.normalized(text.encode(), "orig.txt")
    assert prose.normalized(b"\xef\xbb\xbf \n<p>Hi there</p>", "x.txt") == b"phitherep"
    page = b"<!DOCTYPE html><p>Hi there</p>"
    assert prose.normalized(page, "x.txt") == b"doctypehtmlphitherep" and prose.normalized(page, "x.htm") == b"hithere"


def test_markup_reads_references_and_comments_as_html_does():
    """The seventh review: a browser shows each of these, and the layer once lost them. Leading zeros, a missing
    semicolon, HTML5's names, the comments "<!-->" and "<!--->", a comment closed by "--!>", and script and style
    end tags followed by "/" or by attributes."""
    words = "the quick brown fox jumps over the lazy dog"
    want = prose.normalized(words.encode(), "a.txt")
    spelled = [
        "".join(f"&#{'0' * 8}{ord(c)};" if c != " " else " " for c in words),
        "".join(f"&#{ord(c)}" + (" " if c == " " else "") for c in words if c != " "),
        "".join(f"&#x{'0' * 7}{ord(c):X};" if c != " " else " " for c in words),
        "<!-->" + words, "<!--->" + words + "<!-- x -->", "<!-- note --!>" + words + "<!-- -->",
        "<script>a()</script/>" + words + "<script>b()</script>", "<script>a()</script x>" + words + "<script></script>",
        "<style>p{}</style/>" + words + "<style></style>", "<b>" + words.replace(" ", "</b> <b>") + "</b>",
    ] + [f"<{tag}>{words}</{tag.upper()} >" for tag in ("title", "textarea", "xmp", "iframe", "noembed", "noframes",
                                                         "noscript")]
    for page in spelled:
        assert prose.normalized(page.encode(), "page.html") == want, page[:60]
    for tag in ("title", "textarea", "xmp", "iframe", "noembed", "noframes", "noscript"):   # kept as written
        assert prose.strip_markup(f"a<{tag} x='1'><i>b</i><!-- c --></{tag.upper()}>d") == "a<i>b</i><!-- c -->d", tag
    assert prose.references("&Acy;&acy; &notit; &amp &AMP; caf&eacute &#128; &#x8A; &nosuch;") == \
        "\u0410\u0430 \u00acit; & & caf\u00e9 \u20ac \u0160 &nosuch;"
    assert prose.references("&#" + "9" * 100_000 + ";&#x" + "f" * 100_000) == "\ufffd\ufffd"   # no long number made
    russian = ("\u041c\u043e\u0441\u043a\u0432\u0430 \u0441\u0442\u043e\u0438\u0442 \u043d\u0430 "
               "\u0440\u0435\u043a\u0435. ") * 40
    named = "".join({"\u041c": "&Mcy;", "\u043e": "&ocy;", "\u0441": "&scy;"}.get(c, c) for c in russian)
    assert prose.normalized(named.encode(), "a.html") == prose.normalized(russian.encode(), "a.txt")


def test_bytes_hidden_in_markup_do_not_decide_how_a_page_reads():
    """The seventh and eighth reviews: invalid bytes in a comment, a title or a template switched a Russian page to
    Latin-1. Each byte now reads where it stands, and what markup hides goes with it."""
    russian = ("<p>\u041c\u043e\u0441\u043a\u0432\u0430 \u0441\u0442\u043e\u0438\u0442 \u043d\u0430 "
               "\u0440\u0435\u043a\u0435.</p>\n") * 40
    page = russian.encode()
    clean = prose.normalized(page, "a.html")
    assert clean.decode("utf-8").startswith("\u043c\u043e\u0441\u043a\u0432\u0430")
    junk = bytes(range(0x80, 0xc0)) * 600
    assert prose.normalized(b"<!-- " + junk + b" -->" + page, "a.html") == clean
    for wrap in (b"<title>%s</title>", b"<template>%s</template>", b"<div hidden>%s</div>"):
        assert prose.normalized(wrap % junk + page, "a.html").endswith(clean), wrap


def test_two_magic_bytes_or_a_nul_hide_no_text(tmp_path):
    """The eighth review: "BM" first made a text an image, and "PK" and three bytes a zip that did not open, so
    the copy had no prose layer. Any file but code whose start reads as text gets it, and a file that does not
    open as an archive is read as the file it is. UTF-16 in the Latin alphabets reads as its UTF-8 would."""
    from grantstamp.fingerprint.bundle import entry_from_file

    text = _text(93, 900)
    want = set(prose.fingerprints(text.encode(), "a.txt"))
    for head, kind in ((b"BM\n", "image"), (b"PK\x03\x04", "zip"), (b"MZ", "pe"), (b"GIF89a\n", "image"),
                       (b"\x00", "binary"), (b"DDS is a format. ", "image"), (b"dex\n", "dex"),
                       (b"RIFF\x10\x00\x00\x00WEBPVP9 ", "image"), (b"GIF89a format, ok?", "image"),
                       (b"\x7fELF\x02\x01\x02", "elf"), (b"XEX is a word, ", "text")):
        data = head + text.encode()
        entry = entry_from_bytes(data, "copy.txt")
        assert entry["kind"] == kind and len({int(h, 16) for h in entry["prose"]["h"]} & want) > 0.9 * len(want)
        f = tmp_path / f"copy-{kind}.txt"
        f.write_bytes(data)
        got = entry_from_file(f, f.name, Options())
        assert len(got) == 1 and "prose" in got[0], kind
    assert prose.normalized(b"\xff\xfe" + text.encode("utf-16-le")) == prose.normalized(text.encode())
    assert prose.normalized(text.encode("utf-16-be")) == prose.normalized(text.encode())
    assert "prose" not in entry_from_bytes(("def f(x):\n    return x  # " + text).encode(), "tool.py")
    assert "prose" not in entry_from_bytes(secrets.token_bytes(8192), "blob.bin")


def test_images_fonts_and_other_binary_files_get_no_prose_layer(tmp_path):
    """The ninth review: every byte from 0x80 counted as text, so small images, fonts and other binary files read
    as text once their NULs were gone. Their palettes, pixels and tables read as Latin-1 letters, and unrelated
    files of one format shared features: two icons matched high, and one owner's font blocked another author's
    registration. A program or an image whose header checks out gets no layer, nor does a file whose many NUL bytes
    are not those of UTF-16, nor one that reads as Latin-1 letters once its NULs are gone."""
    from grantstamp.fingerprint.filetypes import binary_format
    import prosecases

    rng = random.Random(5)
    made = prosecases.images()
    for name, data in made:
        assert "prose" not in entry_from_bytes(data, name), name
        assert binary_format(data[:65536]) or name.endswith(".tga"), name
    # by hand too, without Pillow: a GIF of the web palette, a light BMP, a font and a compiled terminal entry
    web = bytes(v for r in range(6) for g in range(6) for b in range(6) for v in (r * 51, g * 51, b * 51))
    gif = prosecases.gif(7, b"\x2c") [:13] + (web + bytes(768 - len(web))) + b"\x2c" + bytes(9) + b"\x02\x02\x4c\x01\x00;"
    bmp = b"BM" + (54 + 3 * 64).to_bytes(4, "little") + bytes(4) + (54).to_bytes(4, "little") + (40).to_bytes(4, "little") \
        + (8).to_bytes(4, "little") * 2 + b"\x01\x00\x18\x00" + bytes(24) + bytes(rng.randrange(240, 256) for _ in range(192))
    encoding = "".join(f"dup {i} /glyph{i} put\n" for i in range(256)).encode()
    clear = b"%!PS-AdobeFont-1.0: Test 001.001\n/Encoding 256 array\n" + encoding + b"readonly def\ncurrentfile eexec\n"
    secret = bytes(rng.randrange(256) for _ in range(6000))
    font = b"\x80\x01" + len(clear).to_bytes(4, "little") + clear + b"\x80\x02" + len(secret).to_bytes(4, "little") + secret
    term = b"\x1a\x01" + bytes([30, 0, 40, 0, 15, 0, 200, 0, 0, 1, 0]) + b"adm3a|lsi adm3a\x00" + b"\x01\x00" * 20 \
        + b"\xff\xff" * 300 + b"\x1b[%i%p1%d;%p2%dH\x00" * 40
    fits = (b"SIMPLE  =                    T / conforms to FITS standard" + b" " * 24
            + b"BITPIX  =                   16 / array data type" + b" " * 32) * 18
    fits = fits[:2880] + b"".join(rng.randrange(0, 300).to_bytes(2, "big") for _ in range(4000))
    for name, data in (("web.gif", gif), ("light.bmp", bmp), ("font.pfb", font), ("adm3a", term), ("sky.fits", fits)):
        assert "prose" not in entry_from_bytes(data, name), name
    assert binary_format(gif) and binary_format(bmp)
    # a text with a few NULs, or in UTF-16 without its mark, keeps the layer
    text = _text(41, 600)
    want = set(prose.fingerprints(text.encode(), "a.txt"))
    for data in (text.encode()[:500] + b"\x00" + text.encode()[500:], text.encode("utf-16-le"), text.encode("utf-16-be"),
                 b"\x00\x00" + text.encode() + b"\x00"):
        e = entry_from_bytes(data, "copy.txt")
        assert {int(h, 16) for h in e["prose"]["h"]} == want


def test_netpbm_images_and_utf16_xml_read_as_a_browser_shows_them():
    """The tenth review: a light Netpbm image holds no NUL, so its pixels read as Latin-1 letters, and two unrelated
    PGM files matched high. And XML in UTF-16 without a byte order mark, which a browser detects by "<?", kept its
    NULs, so its tags read as words and two catalogues of one schema matched."""
    from grantstamp.fingerprint.filetypes import binary_format, reads_as_text

    rng = random.Random(6)
    for head in (b"P5\n64 64\n255\n", b"P6 32 32 255\n", b"P5 # by hand\n64 64\n255\n",
                 b"P7\nWIDTH 64\nHEIGHT 64\nDEPTH 1\nMAXVAL 255\nTUPLTYPE GRAYSCALE\nENDHDR\n"):
        steps = b"".join(bytes([0xEE + (i // 700) % 8]) * rng.randint(60, 90) for i in range(4000))
        assert binary_format(head + steps) and "prose" not in entry_from_bytes(head + steps, "a.pgm"), head
    assert not binary_format(b"P1 is the first point of the plan. " * 30)
    assert reads_as_text("text", b"P1 is the first point of the plan. " * 30)
    table = b"P2\t2019\t2020\t2021\n" + b"".join(b"%d\t%s\n" % (i, _text(i, 8).encode()) for i in range(200))
    assert reads_as_text("text", table) and "prose" in entry_from_bytes(table, "visits.tsv")   # the eleventh review
    plain = [b"P2\n64 64\n255\n" + b" ".join(b"%d" % rng.randrange(200, 256) for _ in range(4096)) for _ in range(2)]
    assert not set(prose.fingerprints(plain[0], "a.pgm")) & set(prose.fingerprints(plain[1], "b.pgm"))
    page = '<?xml version="1.0" encoding="utf-16"?><catalogue><item>' + _text(47, 300) + "</item></catalogue>"
    for enc in ("utf-16-le", "utf-16-be"):
        for name in ("a.xml", "a.svg", "a.html", "a.htm"):   # browsers detect "<?x" in HTML too (eleventh review)
            assert prose.normalized(page.encode(enc), name) == prose.normalized(page.encode(), name), (enc, name)
        other = page.replace("<?xml", "<?foo")   # a browser reads it as UTF-8, so the layer does
        assert b"fooversion" in prose.normalized(other.encode(enc), "a.xml")
    chinese = '<?xml version="1.0"?><doc>' + "\u4e2d\u6587\u7684\u6587\u672c\u3002" * 300 + "</doc>"
    assert reads_as_text("binary", chinese.encode("utf-16-le")[:65536], "a.xml")   # tested by its characters
    assert not reads_as_text("binary", chinese.encode("utf-16-le")[:65536], "a.txt")


def test_xml_named_otherwise_loses_its_tags_and_build_files_get_no_prose_layer():
    """XML whose name says nothing of its format, such as a fontconfig file, read its tags and attribute values as
    words, a DTD its licence comment, and build files and source maps of unrelated owners matched (eleventh
    review). Markup is now known by its start, as browsers know it, but in a file named as plain text. Build files and
    generated data are known by their names, as code is."""
    from grantstamp.fingerprint.bundle import entry_from_bytes

    conf = (b'<?xml version="1.0"?>\n<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n<fontconfig>\n'
            + b'<match target="font"><edit name="hintstyle" mode="assign"><const>hintnone</const></edit></match>\n' * 40
            + b"</fontconfig>\n")
    assert "hintstyle" not in prose.read(conf, "25-wqy-zenhei.conf") and "hintstyle" in prose.read(conf, "a.txt")
    dtd = (b"<!--\n  Licensed to the Apache Software Foundation (ASF) under one or more contributor license\n"
           b"  agreements.\n-->\n<!ELEMENT office:document (office:meta?)>\n"
           b"<!ATTLIST office:document office:version CDATA #IMPLIED>\n")
    assert prose.read(dtd, "office.dtd").strip() == "" and prose.fingerprints(dtd * 20, "office.dtd") == []
    readme = b'<p align="center"><img src="logo.png"></p>\n\n# A title\n\nWords of the project, <b>bold</b> or not.\n'
    assert prose.read(readme, "README.md") == readme.decode()   # Markdown is read as it is (seventh review)
    assert "img" not in prose.read(readme, "README") and "Words of the project" in prose.read(readme, "README")
    page = "<!DOCTYPE html><html><body><p>Words of a page.</p></body></html>"
    assert prose.read(b"\xff\xfe" + page.encode("utf-16-le"), "page.tmpl").strip() == "Words of a page."
    assert prose.normalize(prose.read(b"\xef\xbb\xbf\n<?xml version='1.0'?><a b='c'>d</a>", "x.ui")) == "d"
    assert prose.read(b"<rule>words</rule>", "notes") == "<rule>words</rule>"   # another start tag alone is not enough
    assert prose.normalize(prose.read(b"<rule>\n  <code>words</code></rule>", "notes")) == "words"   # another tag after
    assert prose.normalize(prose.read(b'<rule class="x">words</rule>', "notes")) == "words"   # or an attribute
    for frag in (b"<section>words</section>", b"<ARTICLE>words", b"<template/>words", b"<pre>words</pre>"):
        assert prose.normalize(prose.read(frag, "frag.tmpl")) == "words", frag   # an element of HTML (fourteenth review)
    log = b"<nick> words of a chat\n<other> more words\n" * 40   # a chat log reads the same under any name
    assert prose.read(log, "chat.log") == prose.read(log, "chat.txt") == log.decode()
    assert prose.normalize(prose.read(b'<Project Sdk="Microsoft.NET.Sdk"><A>words</A></Project>', "x.csproj")) == "words"
    assert "abc" in prose.read(b"<abc@example.org> wrote words", "notes")   # no tag: "@" ends no name
    words = " ".join(f"word{i} and more words of a plain text" for i in range(400)).encode()
    for name in ("Makefile", "src/CMakeLists.txt", "FindFoo.cmake", "app.js.map", "make.bat", "libfoo.la",
                 "lm-rmsc.enc", "ls-R", "configure.ac", "Makefile.am", "Makefile.in", "aclocal.m4", "rules.mk",
                 "GNUmakefile", "configure", "build.CMD", "ls-R-TEXLIVEDIST", "rules.mak", "libfoo.lai",
                 "config.h.in", "FooConfig.cmake.in", "setup.py.in", "cmr10.mf", "cacert.pem", "ca-bundle.crt",
                 "zlib.pc", "Makefile.win", "CMakeCache.txt", "config.status", "libtool", "META-INF/MANIFEST.MF",
                 "server.key", "id_ed25519.pub", "id_rsa", "authorized_keys", "chain.p7b", "revoked.crl", "latin1.ps",
                 "fig.eps", "texc.pro", "ptmr8a.afm", "font.pfa", "postscript.lang", "tsconfig.json", "jsconfig.json",
                 "TSCONFIG.JSON.in", "tsconfig.tsbuildinfo", "tsconfig.app.tsbuildinfo"):
        assert "prose" not in entry_from_bytes(words, name), name
    for name in ("tsconfig.app.json", "tsconfig.md", "jsconfig.notes"):   # only the default names, as tsc --init writes
        assert "prose" in entry_from_bytes(words, name), name
    # a Python package's metadata gives the description after its header, and nothing of the header (fourteenth review)
    meta = b"Metadata-Version: 2.1\nName: x\nClassifier: Programming Language :: Python :: 3\n\n" + words
    for name in ("METADATA", "x-1.0.dist-info/METADATA", "PKG-INFO", "pkg-info", "PyGObject-3.48.2.egg-info"):
        assert entry_from_bytes(meta, name)["prose"]["h"] == entry_from_bytes(words, "notes.txt")["prose"]["h"], name
    assert prose.read(b"Name: x\nClassifier: Topic :: Text\n" + words, "METADATA") == ""   # no empty line: no description
    for name in ("..in", "..IN", "a..in.in", "x" + ".in" * 1500, "pkg/..IN"):   # no name makes it fail (thirteenth review)
        assert "prose" in entry_from_bytes(words, name), name[:20]
    assert "prose" in entry_from_bytes(words, "notes.txt") and "prose" in entry_from_bytes(b"# " + words, "notes")
    assert "prose" in entry_from_bytes(words, "README.in") and "prose" in entry_from_bytes(words, "notes.in")
    assert "prose" in entry_from_bytes(b"#!/bin/sh\n" + words, "notes")   # two letters hide no copy (eighth review)


def test_numbers_hex_data_and_hashes_give_no_prose_feature():
    """The eleventh review: tables of numbers and images written as text, such as CSV files of grey values and XBM
    bitmaps, matched unrelated ones high through prose alone, by runs of digits and hex bytes that files share by
    their form. A k-gram made only of 0 to 9, a to f and x gives no feature."""
    rng = random.Random(7)
    grey = [b"\n".join(b",".join(b"%d" % rng.randrange(180, 256) for _ in range(64)) for _ in range(64)) for _ in range(2)]
    assert prose.fingerprints(grey[0], "a.csv") == [] and prose.fingerprints(grey[1], "b.csv") == []
    xbm = [b"#define image_width 64\n#define image_height 64\nstatic char image_bits[] = {\n"
           + b", ".join(b"0x%02x" % rng.choice([0, 0, 255, rng.randrange(256)]) for _ in range(512)) + b"};\n"
           for _ in range(2)]
    a, b = (set(prose.fingerprints(x, "i.xbm")) for x in xbm)
    assert len(a & b) < 6   # the header lines alone
    sha = hashlib.sha256(b"x").hexdigest()
    words = _text(48, 400)
    mixed = (words[:1500] + " " + " ".join([sha] * 20) + " " + words[1500:]).encode()
    plain = set(prose.fingerprints(words.encode(), "a.txt"))
    assert len(plain & set(prose.fingerprints(mixed, "a.txt"))) > 0.9 * len(plain)   # the words still match
    stream = prose.normalized(mixed, "a.txt")
    picked = {stream[i:i + 32] for i in prose.select(stream)}
    hexish = {g for g in picked if set(g) <= set(b"0123456789abcdefx")}
    assert hexish and len(prose.features(stream)) == len(picked - hexish)


def test_utf16_with_a_byte_order_mark_reads_as_its_utf8_would():
    """The ninth review: UTF-16 lost its NULs and was read as UTF-8, so a character such as U+733C, whose bytes
    are "<s", made a page's style start where a browser shows text, and a text in Chinese or Polish read as
    other letters. A byte order mark now means UTF-16, decoded as a browser decodes it."""
    from grantstamp.fingerprint.filetypes import reads_as_text, utf16_units

    texts = ["\u4e2d\u6587\u7684\u6587\u672c\uff0c\u5c71\u9ad8\u6c34\u957f\u3002" * 120,
             "Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144, " * 120,
             "\u041c\u043e\u0441\u043a\u0432\u0430 \U0001d509 " * 200]
    for t in texts:
        for bom, enc in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
            data = bom + t.encode(enc)
            assert prose.normalized(data, "a.txt") == prose.normalized(t.encode(), "a.txt")
            assert reads_as_text("binary", data[:65536])
            assert entry_from_bytes(data, "a.txt")["prose"]["h"] == entry_from_bytes(t.encode(), "a.txt")["prose"]["h"]
    assert utf16_units(b"\x00\xd8A\x00", False) == "\ufffdA"            # a lead surrogate alone
    assert utf16_units(b"\x00\xdcA\x00\x00\xd8\x00\xdc", False) == "\ufffdA\U00010000"
    assert utf16_units(b"A\x00\x00\xd8B", False) == "A\ufffd"             # one U+FFFD for both at the end
    assert utf16_units(b"A\x00B", False) == "A\ufffd" and utf16_units(b"\xd8\x00\xdc\x00", True) == "\U00010000"
    noise = random.Random(8)                     # random bytes after a mark read as private use characters, not text
    assert not any(reads_as_text("binary", b"\xff\xfe" + bytes(noise.randrange(256) for _ in range(9000)))
                   for _ in range(50))
    page = "<p>Intro.</p>\u733ctyle>" + _text(42, 300) + "<p>Outro.</p>"
    assert prose.normalized(b"\xff\xfe" + page.encode("utf-16-le"), "a.html").endswith(
        prose.normalized(_text(42, 300).encode() + b" Outro.", "a.txt"))


def test_a_nul_in_markup_neither_hides_nor_starts_anything():
    """The ninth review: NULs left out before the markup was read made "<sty" NUL "le>" a style, "<!-" NUL "-" and
    "<" NUL "!--" comments, and so hid a copy a browser shows. Markup keeps its NULs as a browser does, as
    characters that start nothing, and step 5 removes them. A NUL in an end tag no longer ends an element."""
    copy = _text(43, 300)
    want = prose.normalized(copy.encode(), "a.txt")
    for page in (b"<p>Intro.</p><sty\x00le>%s</style>", b"<p>Intro.</p><scr\x00ipt>%s</script>",
                 b"<p>Intro.</p><!-\x00- x>%s -->", b"<p>Intro.</p><\x00!-- x>%s -->",
                 b"<p>Intro.</p><title>a</titl\x00e>%s</title>"):
        got = prose.normalized(page % copy.encode(), "a.html")
        assert want in got, page
    for page in (b"<p>Intro.</p><script>x</scr\x00ipt>%s</script><p>Outro.</p>",
                 b"<p>Intro.</p><!-- x --\x00>%s --><p>Outro.</p>"):
        assert prose.normalized(page % copy.encode(), "a.html") == prose.normalized(b"Intro. Outro.", "a.txt"), page
    # in plain text a NUL hides nothing, even inside a character
    accented = ("L'\u00e9t\u00e9 \u00e0 la for\u00eat, o\u00f9 le c\u0153ur bat, ma\u00eetre et \u00e9l\u00e8ve. " * 30).encode()
    split = re.sub(rb"([\xc3\xc5])([\x80-\xbf])", lambda m: m.group(1) + b"\x00" + m.group(2), accented)
    assert split != accented and prose.normalized(split, "a.txt") == prose.normalized(accented, "a.txt")


def test_an_archive_that_holds_a_text_but_no_member_is_read_as_the_file(tmp_path):
    """The ninth review: a text after which an empty zip's directory was put, or after a tar header for an empty
    member, opened as an archive with nothing in it, and lost every layer. And a corrupt member stopped the
    whole fingerprint with an error. Now an archive none of whose members with bytes can be read is read as the
    file it is, a corrupt member is skipped and counted, and an archive read as a file has no strings layer, as in
    the browser checker."""
    import io as io_
    import tarfile

    from grantstamp.fingerprint.bundle import entry_from_file

    text = _text(44, 900).encode()
    want = set(prose.fingerprints(text, "a.txt"))
    head = tarfile.TarInfo("empty.txt")
    tar_head = io_.BytesIO()
    with tarfile.open(fileobj=tar_head, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        tf.addfile(head, io_.BytesIO(b""))
    long = _text(46, 12000).encode()   # a tar header holds some 450 NULs: under 1% of the first 64 KiB
    for name, data, body in (("eocd.txt", b"PK\x03\x04" + text + b"PK\x05\x06" + bytes(18), text),
                             ("tarhead.txt", tar_head.getvalue()[:512] + long, long)):
        f = tmp_path / name
        f.write_bytes(data)
        got = entry_from_file(f, name, Options())
        assert len(got) == 1 and "strings" not in got[0] and "chunks" in got[0], name
        found = set(prose.fingerprints(body, "a.txt"))
        assert len({int(h, 16) for h in got[0]["prose"]["h"]} & found) > 0.9 * len(found), name
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("broken.txt", _text(45, 900))
        zf.writestr("good.txt", text)
    raw = bytearray(bad.read_bytes())
    at = raw.index(b"broken.txt") + len(b"broken.txt") + 40   # into the compressed data of the first member
    raw[at:at + 40] = bytes(40)
    bad.write_bytes(bytes(raw))
    opts = Options()
    got = entry_from_file(bad, "bad.zip", opts)                      # zlib.error was not caught (0.7.4)
    assert [e["path"] for e in got] == ["bad.zip", "bad.zip!/good.txt"] and opts.skipped == 1   # read on after it
    for name, opts in (("big.txt", Options(max_member_bytes=100)), ("LICENSE", Options())):   # left out on purpose
        kept = tmp_path / f"{name}.zip"
        with zipfile.ZipFile(kept, "w") as zf:
            zf.writestr(name, text)
        got = entry_from_file(kept, kept.name, opts)
        assert len(got) == 1 and set(got[0]) == {"path", "size", "kind", "sha256"}, name   # counted as read
    alone = tmp_path / "alone.zip"
    with zipfile.ZipFile(alone, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("only.txt", text)
    raw = bytearray(alone.read_bytes())
    raw[raw.index(text) + 100] ^= 1                                    # a bad CRC, the only member
    alone.write_bytes(bytes(raw))
    got = entry_from_file(alone, "alone.zip", Options())
    assert len(got) == 1 and len({int(h, 16) for h in got[0]["prose"]["h"]} & want) > 0.9 * len(want)
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "bad.zip").write_bytes(bad.read_bytes())
    (folder / "notes.txt").write_bytes(text)
    assert len(fingerprint(folder)["files"]) == 3


# The markup rules read word for word from the protocol, Section 4.7, as slowly as they are written. The client
# remembers its searches, so that a file of openings with no closing cannot make it slow.
_WS = "\t\n\f\r "
_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _spec_tag_end(s: str, p: int) -> int:
    n = len(s)
    while p < n and s[p] not in _WS + "/>":
        p += 1
    while True:
        while p < n and s[p] in _WS + "/":
            p += 1
        if p >= n:
            return -1
        if s[p] == ">":
            return p
        p += 1
        while p < n and s[p] not in _WS + "/>=":
            p += 1
        e = p
        while e < n and s[e] in _WS:
            e += 1
        if e < n and s[e] == "=":
            p = e + 1
            while p < n and s[p] in _WS:
                p += 1
            if p < n and s[p] in "\"'":
                p = s.find(s[p], p + 1)
                if p < 0:
                    return -1
                p += 1
            else:
                while p < n and s[p] not in _WS + ">":
                    p += 1


def spec_strip(s: str) -> str:
    low = s.translate(prose._ASCII_LOWER)
    out, i, n = [], 0, len(s)
    while i < n:
        if s[i] != "<" or i + 1 >= n:
            out.append(s[i])
            i += 1
            continue
        nxt, end, keep = s[i + 1], -1, ""
        if s.startswith("<!--", i):
            if s.startswith("<!-->", i):
                end = i + 5
            elif s.startswith("<!--->", i):
                end = i + 6
            else:
                ends = [x + len(c) for c in ("-->", "--!>") if (x := s.find(c, i + 4)) >= 0]
                end = min(ends) if ends else -1
        elif s.startswith("<![CDATA[", i):
            end = i + 9
        elif s.startswith("</>", i):
            end = i + 3
        elif nxt in _LETTERS or (nxt == "/" and i + 2 < n and s[i + 2] in _LETTERS):
            first = i + 1 if nxt in _LETTERS else i + 2
            x = _spec_tag_end(s, first)
            end = x + 1 if x >= 0 else -1
            if end >= 0 and nxt in _LETTERS:
                stop = first
                while stop < n and s[stop] not in _WS + "/>":
                    stop += 1
                name = low[first:stop]
                if name == "plaintext":
                    return "".join(out) + s[end:]
                if name in ("script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes", "noscript"):
                    b = low.find("</" + name, end)
                    while b >= 0 and (b + 2 + len(name) >= n or low[b + 2 + len(name)] not in _WS + "/>"):
                        b = low.find("</" + name, b + 1)
                    y = _spec_tag_end(s, b + 2) if b >= 0 else -1
                    if y < 0:
                        end = -1
                    else:
                        keep = s[end:b] if name not in ("script", "style") else ""
                        end = y + 1
        elif nxt in "!?/":
            x = s.find(">", i + 2)
            end = x + 1 if x >= 0 else -1
        else:
            out.append("<")
            i += 1
            continue
        if end < 0:   # no end: it and the rest stay
            return "".join(out) + s[i:]
        out.append(keep)
        i = end
    return "".join(out)


# Which files get the layer, read word for word from the protocol, Section 4.7.
_SPEC_SIGNATURES = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                    b"\x00asm", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00")
_SPEC_SPACE = b" \t\r\n"


def _spec_netpbm(b: bytes) -> bool:
    """Binary Netpbm, from the protocol's words: P4 to P6 with their numbers, or P7 with ENDHDR."""
    b = b[:65536]
    if b[:2] == b"P7":
        return len(b) > 2 and b[2] in _SPEC_SPACE and b"\nENDHDR\n" in b
    i, n = 2, len(b)
    for _ in range(2 if b[1:2] == b"4" else 3):
        j = i
        while j < n and (b[j] in _SPEC_SPACE or b[j] == ord("#")):
            if b[j] == ord("#"):
                ends = [k for k in (b.find(b"\r", j), b.find(b"\n", j)) if k >= 0]
                j = min(ends) if ends else n
            else:
                j += 1
        k = j
        while k < n and b[k] in b"0123456789":
            k += 1
        if j == i or k == j:
            return False
        i = k
    return i < n and b[i] in _SPEC_SPACE


def _spec_table(b: bytes, at: int) -> int:
    """The size of a colour table its packed byte at gives: 3 * 2^(n+1) if bit 7 is set, n its low 3 bits."""
    return 3 * 2 ** ((b[at] & 7) + 1) if b[at] & 0x80 else 0


def spec_known_format(b: bytes) -> bool:
    u32 = int.from_bytes
    if any(b[:len(sig)] == sig for sig in _SPEC_SIGNATURES):
        return True
    if b[:2] == b"MZ":
        return len(b) >= 0x40 and b[:65536][u32(b[0x3C:0x40], "little"):][:4] == b"PE\x00\x00"
    if b[:4] == b"\x7fELF":
        return len(b) >= 7 and b[4] in (1, 2) and b[5] in (1, 2) and b[6] == 1
    if b[:4] == b"XEX2":
        return b[12:16] == bytes(4)
    if b[:4] == b"dex\n":
        return len(b) >= 8 and all(0x30 <= x <= 0x39 for x in b[4:7]) and b[7] == 0
    if b[:6] in (b"GIF87a", b"GIF89a") and len(b) >= 13:
        at = 13 + _spec_table(b, 10)
        if len(b) > at + 1 and b[at] == 0x21:
            return b[at + 1] in (0x01, 0xF9, 0xFE, 0xFF)
        if len(b) > at + 9 and b[at] == 0x2C:
            at += 10 + _spec_table(b, at + 9)
            return len(b) > at and 2 <= b[at] <= 8
        return False
    if b[:2] == b"BM":
        return len(b) >= 18 and u32(b[14:18], "little") in (12, 40, 52, 56, 64, 108, 124)
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return b[12:16] in (b"VP8 ", b"VP8L", b"VP8X")
    if b[:4] == b"DDS ":
        return b[4:8] == b"\x7c\x00\x00\x00"
    if b[:1] == b"P" and b[1:2] in (b"4", b"5", b"6", b"7"):
        return _spec_netpbm(b)
    return any(b[:len(line)] == line for line in (b"/* XPM */", b"! XPM2", b"# ImageMagick pixel enumeration:"))


def spec_utf16(b: bytes, big: bool) -> str:
    units = [int.from_bytes(b[i:i + 2], "big" if big else "little") for i in range(0, len(b) - 1, 2)]
    out, i = [], 0
    while i < len(units):
        u = units[i]
        if 0xD800 <= u <= 0xDBFF and i + 1 < len(units) and 0xDC00 <= units[i + 1] <= 0xDFFF:
            out.append(chr(0x10000 + ((u - 0xD800) << 10) + units[i + 1] - 0xDC00))
            i += 2
        else:
            out.append("\ufffd" if 0xD800 <= u <= 0xDFFF else chr(u))
            i += 1
    if len(b) % 2 and not (units and 0xD800 <= units[-1] <= 0xDBFF):
        out.append("\ufffd")
    return "".join(out)


def _spec_utf8_size(b: bytes, i: int) -> int:
    """The size of the well-formed UTF-8 sequence at i, by the Unicode Standard's Table 3-7, or 0."""
    first, rest = b[i], b[i + 1:i + 4]
    seconds = {0xE0: (0xA0, 0xBF), 0xED: (0x80, 0x9F), 0xF0: (0x90, 0xBF), 0xF4: (0x80, 0x8F)}
    size = 1 if first < 0x80 else 2 if 0xC2 <= first <= 0xDF else 3 if 0xE0 <= first <= 0xEF else \
        4 if 0xF0 <= first <= 0xF4 else 0
    if size <= 1:
        return size
    lo, hi = seconds.get(first, (0x80, 0xBF))
    ok = len(rest) >= size - 1 and lo <= rest[0] <= hi and all(0x80 <= x <= 0xBF for x in rest[1:size - 1])
    return size if ok else 0


def spec_reads_as_text(b: bytes, markup: bool = False) -> bool:
    head = b[:65536]
    utf16 = {b"\xff\xfe": (2, False), b"\xfe\xff": (2, True)}.get(head[:2])
    if markup and not utf16:
        utf16 = {b"<\x00?\x00x\x00": (0, False), b"\x00<\x00?\x00x": (0, True)}.get(head[:6])
    if utf16:
        chars = [c for c in spec_utf16(head[utf16[0]:utf16[0] + 8192], utf16[1]) if c != "\x00"]
        private = ((0xE000, 0xF8FF), (0xF0000, 0x10FFFF), (0xFDD0, 0xFDEF))
        text = [c for c in chars if not ("\x01" <= c <= "\x1f" and c not in "\t\n\r" or "\x7f" <= c <= "\x9f"
                                         or c == "\ufffd" or any(a <= ord(c) <= z for a, z in private)
                                         or ord(c) % 0x10000 in (0xFFFE, 0xFFFF))]
        return bool(chars) and 20 * len(text) >= 19 * len(chars)
    if 0 not in head:
        sample = head[:8192]
        text = [x for x in sample if x in (9, 10, 13) or 0x20 <= x <= 0x7E or x >= 0x80]
        return bool(sample) and 20 * len(text) >= 19 * len(sample)
    even = any(head[i] == 0 for i in range(0, len(head), 2))
    odd = any(head[i] == 0 for i in range(1, len(head), 2))
    if 100 * head.count(0) > len(head) and even and odd:
        return False
    sample, text, i = bytes(x for x in head if x)[:8192], 0, 0
    while i < len(sample):
        size = _spec_utf8_size(sample, i)
        if size > 1 or (size == 1 and (sample[i] in (9, 10, 13) or 0x20 <= sample[i] <= 0x7E)):
            text += size
        i += max(size, 1)
    return bool(sample) and 20 * text >= 19 * len(sample)


SPEC_ELEMENTS = """html head title base link meta style body article section nav aside h1 h2 h3 h4 h5 h6 hgroup
    header footer address p hr pre blockquote ol ul menu li dl dt dd figure figcaption main search div a em strong
    small s cite q dfn abbr ruby rt rp data time code var samp kbd sub sup i b u mark bdi bdo span br wbr ins del
    picture source img iframe embed object video audio track map area table caption colgroup col tbody thead tfoot
    tr td th form label input button select datalist optgroup option textarea output progress meter fieldset legend
    selectedcontent details summary dialog script noscript template slot canvas svg math"""   # as Section 4.7 lists them


def spec_starts_as_markup(b: bytes) -> bool:
    """Section 4.7, step 3, from its words: the first 1445 bytes after a byte order mark of UTF-8 or UTF-16, or as
    UTF-16 from the first byte if they start with "<?x" in UTF-16, or else a byte to a character without NULs. White
    space left out, they start with "<?xml", "<!--", "<!DOCTYPE" (case aside) and white space, a tag browsers know
    HTML by (case aside) and a space or ">", the start tag of an element of HTML (case aside), white space or none and
    "/>" or ">", or another start tag with an attribute or with another tag after it."""
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        t = spec_utf16(b[2:1447], b[0] == 0xFE)
    elif b[:6] in ("<?x".encode("utf-16-le"), "<?x".encode("utf-16-be")):
        t = spec_utf16(b[:1445], b[0] == 0)
    else:
        t = "".join(chr(x) for x in (b[3:1448] if b[:3] == b"\xef\xbb\xbf" else b[:1445]) if x)
    t = t.lstrip(" \t\n\r\f")
    white = (" ", "\t", "\n", "\r", "\f")

    def up(x: str) -> str:
        return "".join(c.upper() if "a" <= c <= "z" else c for c in x)

    def at(i: int) -> str:
        return t[i:i + 1]

    def name_char(c: str) -> bool:
        return c != "" and c.isascii() and (c.isalnum() or c in "._:-")

    if t[:5] == "<?xml" or t[:4] == "<!--":
        return True
    if up(t[:9]) == "<!DOCTYPE" and at(9) in white and at(9) != "":
        return True
    for tag in ("HTML", "HEAD", "SCRIPT", "IFRAME", "H1", "DIV", "FONT", "TABLE", "A", "STYLE", "TITLE", "B", "BODY",
                "BR", "P"):
        if at(0) == "<" and up(t[1:1 + len(tag)]) == tag and at(1 + len(tag)) in (" ", ">") and at(1 + len(tag)):
            return True
    for name in SPEC_ELEMENTS.upper().split():   # the start tag of an element of HTML, white space, "/>" or ">"
        k = 1 + len(name)
        if at(0) == "<" and up(t[1:k]) == name:
            while at(k) != "" and at(k) in white:
                k += 1
            if at(k) == ">" or t[k:k + 2] == "/>":
                return True
    if at(0) != "<" or not (at(1).isascii() and at(1).isalpha()):
        return False
    i = 2
    while name_char(at(i)):
        i += 1
    j = i
    while at(j) != "" and at(j) in white:
        j += 1
    if j > i and at(j).isascii() and (at(j).isalpha() or at(j) in ("_", ":")):   # an attribute
        k = j + 1
        while name_char(at(k)):
            k += 1
        while at(k) != "" and at(k) in white:
            k += 1
        if at(k) == "=":
            return True
    k = j + (at(j) == "/")   # another tag after it
    if at(k) != ">":
        return False
    k += 1
    while at(k) != "" and at(k) in white:
        k += 1
    return at(k) == "<"


def test_which_files_get_the_layer_follows_the_protocol():
    """The rules of Section 4.7 on which files get the layer, written from its words alone, against the client,
    on images of every format, the first bytes of every format with and without a header that checks out, NUL
    bytes at every density and place, and UTF-16 (ninth review)."""
    from grantstamp.fingerprint.filetypes import binary_format, detect, reads_as_text, starts_as_markup, utf16_units
    import prosecases

    cases = prosecases.heads() + [data for _, data in prosecases.images()]
    for c in cases:
        assert binary_format(c[:65536]) == spec_known_format(c), c[:40]
        assert starts_as_markup(c[:65536]) == spec_starts_as_markup(c), c[:40]   # twelfth review
        for name, markup in (("x.txt", False), ("x.svg", True), ("x.htm", True), ("x.conf", spec_starts_as_markup(c)),
                             ("notes", spec_starts_as_markup(c)), ("x.md", False), ("METADATA", False),
                             ("x-1.0.egg-info", False)):   # a package's metadata is never markup (fifteenth review)
            want = not spec_known_format(c) and spec_reads_as_text(c, markup)
            assert reads_as_text(detect(c[:65536], name), c[:65536], name) == want, (name, c[:40])
        if c[:2] in (b"\xff\xfe", b"\xfe\xff"):
            assert utf16_units(c[2:], c[0] == 0xFE) == spec_utf16(c[2:], c[0] == 0xFE), c[:40]
    assert not reads_as_text("code", b"plain words")
    for name in ("tool.py", "deploy.PS1", "main.c"):   # code saved as UTF-16 keeps its older layers (tenth review)
        assert not reads_as_text("binary", b"\xff\xfe" + "def f(x):\n    return x\n".encode("utf-16-le") * 40, name)
    assert reads_as_text("binary", b"\xff\xfe" + "words of a note\n".encode("utf-16-le") * 40, "notes.txt")


PIECES = ["<!--", "-->", "--!>", "<!-->", "<!--->", "--", "-", "!", "<", ">", "<script", "<SCRIPT", "<Script",
          "</script", "</SCRIPT", " ", "\t", "/", "<style", "</style", "</Style ", "</script/", "</style x", "x", "ab",
          "<![CDATA[", "]]>", "&amp;", "\u0130", "\u017f", "<scripts", "\n", "<3", "< b", "<?", "<!x>", "</>", "'",
          '"', "=", "<a ", "<A b=", " c='", '"x>y"', "<xmp>", "</xmp>", "<title>", "</TITLE >", "<plaintext>",
          "<textarea>", "</textarea>", "<p", "</p", "<!DOCTYPE", "\U0001d509", "\x00", "<\x00", "<sty\x00le>",
          "</scr\x00ipt>", "<iframe>", "</iframe>", "<noembed>", "</NOEMBED>", "<noframes x>", "</noframes>",
          "<noscript>", "</noscript >"]


def test_markup_is_stripped_as_the_rules_say_and_in_linear_time():
    rng = random.Random(3)
    for _ in range(5000):
        text = "".join(rng.choice(PIECES) for _ in range(rng.randint(0, 40)))
        assert prose.strip_markup(text) == spec_strip(text), text
    start = time.monotonic()
    for hostile in ("<!--" * 400_000, "<script " * 250_000, "</script " * 250_000 + "<script>", "<style/" * 250_000,
                    "<!--a-->" * 250_000, "<!-- --!>" * 200_000, "<script>" + "</script" * 250_000,
                    "<script>" + "</script " * 250_000, "&#" + "1" * 1_000_000, "&a" * 500_000,
                    "<a b='" + "<a b=" * 300_000, '<a title="x>' * 200_000, "<a " + "b=c " * 400_000, "<xmp>" * 300_000,
                    "<!x" * 400_000, "</ " * 400_000, "<title>" + "</title" * 300_000):
        prose.references(prose.strip_markup(hostile))
    assert time.monotonic() - start < 10


def _rolling_reference(stream: bytes, k: int) -> list[int]:
    out = []
    for j in range(len(stream) - k + 1):
        h = 0
        for b in stream[j:j + k]:
            h = (h * 0x9E3779B1 + int(_TABLE[b])) & 0xFFFFFFFF
        out.append(h)
    return out


def _select_reference(h: list[int], w: int) -> list[int]:
    if not h:
        return []
    if len(h) <= w:
        return [min(range(len(h)), key=lambda i: (h[i], i))]
    return sorted({min(range(j, j + w), key=lambda i: (h[i], i)) for j in range(len(h) - w + 1)})


def test_k_grams_and_their_selection_follow_the_rule(monkeypatch):
    rng = random.Random(5)
    for piece in (5, 7, 64, prose.SLICE):                                # windows are taken in slices of any size
        monkeypatch.setattr(prose, "SLICE", piece)
        for _ in range(40):
            alphabet = rng.choice([b"gh", b"ab", b"a1gh", bytes(range(256))])    # "ab" and digits are hex
            stream = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 260)))
            k, w = rng.choice([1, 3, 32]), rng.choice([1, 2, 32])
            h = _rolling_reference(stream, k)
            assert prose.rolling(stream, k).tolist() == h
            assert prose.select(stream, k, w) == _select_reference(h, w)    # ties go to the leftmost
            want = sorted({int.from_bytes(hashlib.sha256(b"dm/prose/v1\x00" + stream[i:i + k]).digest()[:8], "big")
                           for i in _select_reference(h, w)
                           if not set(stream[i:i + k]) <= set(b"0123456789abcdefx")})    # hex k-grams give none
            assert prose.features(stream, k, w) == want
    assert prose.fingerprints(b"a" * (prose.K - 1)) == []
    assert len(prose.fingerprints(b"abcdefghij" * 4)) == 1              # fewer than W k-grams: one window


def test_hostile_texts_cost_time_and_memory_in_step_with_their_size():
    """A run of one letter, and a character that NFKC makes 18 characters long, once took minutes and gigabytes
    (found in review). Now each takes about a second, and the stream stops at 8 MiB."""
    for data in (b"a" * (8 << 20), ("\ufdfa" * ((8 << 20) // 3)).encode(), ("ab" * (4 << 20)).encode()):
        start = time.monotonic()
        got = prose.fingerprints(data, "x.txt")
        assert time.monotonic() - start < 30 and len(got) <= 4
    assert len(prose.normalized(("\ufdfa" * ((8 << 20) // 3)).encode())) == prose.MAX_STREAM


def test_about_46_features_for_each_kib_of_text():
    text = _text(1, 20000)
    per_kib = len(_fp(text)) / (len(text.encode()) / 1024)
    assert 36 <= per_kib <= 56


def test_unrelated_texts_share_no_fingerprint():
    fps = [_fp(_text(seed, 3000)) for seed in range(10, 16)]
    for i in range(len(fps)):
        for j in range(i + 1, len(fps)):
            assert not fps[i] & fps[j]


def test_reflowed_lowercased_requoted_wrapped_and_excerpted_copies_keep_their_fingerprints():
    ref = _text(2, 4000)
    fa = _fp(ref)
    paras = ref.split("\n\n")
    copies = {
        "reflowed": textwrap.fill(" ".join(ref.split()), 45),
        "lowercased": ref.lower(),
        "requoted": ref.replace(",", " \u2014").replace(";", "\u2019;").replace("?", "\u201d?"),
        "web page": "<html><body>" + "".join(f"<p>{p}</p>\n" for p in paras) + "</body></html>",
    }
    for how, copy in copies.items():
        name = "copy.html" if how == "web page" else "copy.txt"
        assert _contained(fa, _fp(copy, name)) >= 0.97, how
    words = ref.split()
    excerpt = _fp(" ".join(words[1500:1800]))
    assert _contained(excerpt, fa) >= 0.9 and len(excerpt) >= 40


def test_a_text_without_spaces_matches_too():
    rng = random.Random(9)
    han = "".join(chr(rng.randrange(0x4E00, 0x9FA5)) for _ in range(6000))
    other = "".join(chr(random.Random(10).randrange(0x4E00, 0x9FA5)) for _ in range(6000))
    fa = _fp(han)
    assert _contained(_fp(han[2000:2600]), fa) >= 0.9
    assert not fa & _fp(other)


MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""


def _builder():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts" / "build_background_prose.py"
    spec = importlib.util.spec_from_file_location("build_background_prose", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_background_builder_reads_spdx_templates_and_counts_short_texts_whole():
    """The builder reads each SPDX template with and without its optional parts, and with its list markers as
    written, left out, or written as numbers, letters or roman numerals, a var inside a var included. It gives
    every k-gram of a short text but the selected ones of a long one (twelfth review: no test pinned it, and a copy
    of the CC0 legal code with its own list markers kept prose features)."""
    b = _builder()
    t = ('A <<var;name="bullet";original="1.";match=".{0,20}">> first<<beginOptional>> maybe<<endOptional>>. Copyright '
         '<<var;name="copyright";original="(C) <<var;name="year";original="[yyyy]";match=".+">> owner";match=".+">> end.')
    want = set()
    for mark in ("1.", "", "(a)", "(i)"):
        want |= {f"A {mark} first maybe. Copyright (C) [yyyy] owner end.", f"A {mark} first. Copyright (C) [yyyy] owner end."}
    assert b.forms(t) == want
    assert [b.marker(m, s) for m in ("2.", "b.", "(ii)", "iv.", "1.2.", "a)") for s in ("number", "letter", "roman")] == [
        "2.", "(b)", "(ii)", "2.", "(b)", "(ii)", "2.", "(b)", "(ii)", "4.", "(d)", "(iv)", "1.2.", "1.2.", "1.2.",
        "1.", "(a)", "(i)"]
    # a single i is roman 1, or the letter of 9 in a list from a to k, and what is no marker of 1 to 16 stays
    assert [b.marker("i.", "number"), b.marker("i.", "number", True), b.marker("(x)", "letter", True)] == ["1.", "9.", "(x)"]
    assert [b.marker(m, "roman") for m in ("xx.", "(xvii)", "vv)", "17.", "(q)")] == ["xx.", "(xvii)", "vv)", "17.", "(q)"]
    assert b.forms("plain words") == {"plain words"}
    assert b.MARKER.sub("", "1. One\n  2.1. Two\n(c) Three\n  iv) Four\nno. 5. Five") == "One\nTwo\nThree\nFour\nno. 5. Five"
    assert len({digest for _, digest in b.EXTERNAL}) == len(b.EXTERNAL) and all(
        url.startswith("https://raw.githubusercontent.com/") and len(digest) == 64 for url, digest in b.EXTERNAL)
    for bad in ("a <<beginOptional>> b", "a <<endOptional>> b", 'a <<var;name="x"> b'):
        with pytest.raises(ValueError):
            b.forms(bad)
    rng = random.Random(3)
    letters = "ghijklmnopqrstuvwyz"
    for size, whole in ((b.SHORT, True), (b.SHORT + 1, False)):
        text = "".join(rng.choice(letters) for _ in range(size))
        stream = prose.normalized(text.encode(), "t.txt")
        assert len(stream) == size
        want = prose.features(stream, prose.K, 1 if whole else prose.W)
        assert b.text_features(text) == set(want) and (len(want) > 1500) == whole
    assert b.text_features("words " * 600, every=True) == set(prose.features(prose.normalized(b"words " * 600), prose.K, 1))


def test_a_check_with_a_malformed_hash_is_refused_not_failed(registry):
    """A prose hash such as "-000000000000001" passed the length check, and the background's search then failed
    with an error 500 (twelfth review). Every feature hash must be 16 hex digits."""
    from grantstamp.client import RegistryError

    agent = make_client(registry)
    good = {"path": "a.txt", "sha256": "ab" * 32, "size": 10, "kind": "text"}
    for bad in ("-000000000000001", "+000000000000001", "0x00000000000000", " 000000000000001", "0000_00000000000",
                "00000000000000000"):
        for layer in ("prose", "strings"):
            with pytest.raises(RegistryError) as err:
                agent.check({"files": [{**good, layer: {"s": 0, "h": [bad]}}]})
            assert err.value.status == 400, (bad, layer)
    assert agent.check({"files": [{**good, "prose": {"s": 0, "h": ["00000000000000ff"]}}]})["matches"] == []


def test_a_licence_inside_a_text_is_background():
    common = set(prose_array().tolist())
    assert len(common) > 300_000 and np.all(np.diff(prose_array()) > 0)
    lic = _fp(MIT)
    assert lic <= common                                              # a short licence gives all its k-grams
    readme = "# Tidepool\n\n" + _text(3, 600) + "\n\n## Licence\n\nCopyright (c) 2026 Tide Pool\n\n" + MIT
    entry = entry_from_bytes(readme.encode(), "README.md")
    kept = {int(h, 16) for h in entry["prose"]["h"]}
    assert not kept & common and not kept & lic
    assert filter_layer("prose", sorted(lic | {1, 2**64 - 1})) == [1, 2**64 - 1]


BSD3_BODY = """Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:

(a) Redistributions of source code must retain the above copyright notice, this list of conditions and the following
disclaimer.

(b) Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
disclaimer in the documentation and/or other materials provided with the distribution.

(c) Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""


def test_the_notices_the_twelfth_review_found_are_background():
    """Two honest exclusive registrations were refused through prose alone: two Debian copyright files held the CC0
    notice for software, which the list lacked. Licences with list markers of their own, the GNU tools' version
    notice and Debian's pointers in other words kept features too. Each now gives every k-gram to the list."""
    common = set(prose_array().tolist())

    def every(text: str) -> set[int]:
        return set(prose.features(prose.normalized(text.encode(), "a.txt"), prose.K, 1))

    for a, b, c in (("(a)", "(b)", "(c)"), ("(i)", "(ii)", "(iii)"), ("1.", "2.", "3."), ("a.", "b.", "c.")):
        assert every(BSD3_BODY.replace("(a)", a).replace("(b)", b).replace("(c)", c)) <= common
    for scheme in ("http", "https"):
        assert every("To the extent possible under law, the author(s) have dedicated all copyright and related and "
                     "neighboring rights to this software to the public domain worldwide. This software is distributed "
                     "without any warranty.\n\nYou should have received a copy of the CC0 Public Domain Dedication along "
                     f"with this software. If not, see <{scheme}://creativecommons.org/publicdomain/zero/1.0/>.") <= common
    assert every("License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free "
                 "software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted "
                 "by law.") <= common
    for pointer in ("On Debian systems, a copy of the GNU Lesser General Public License version 2.1 can be found in "
                    "/usr/share/common-licenses/LGPL-2.1.",
                    "On Debian GNU/Linux systems, the complete text of this license is in "
                    "`/usr/share/common-licenses/GFDL-1.2'.",
                    "On Debian systems the full text of the Apache Software License 2.0 can be found in the "
                    "`/usr/share/common-licenses/Apache-2.0' file."):
        assert every(pointer) <= common
    own = "Copyright (c) 2026 Tide Pool\n\n" + BSD3_BODY.replace("(a)", "(i)").replace("(b)", "(ii)").replace("(c)", "(iii)")
    readme = _text(5, 600) + "\n\n" + own                              # its own copyright line keeps a few, and no more
    kept = {int(h, 16) for h in entry_from_bytes(readme.encode(), "README.md")["prose"]["h"]}
    assert not kept & every(BSD3_BODY) and len(kept - _fp(_text(5, 600))) <= 6


def test_plain_text_gets_a_prose_layer_and_code_and_binaries_none(tmp_path):
    text = _text(4, 800).encode()
    e = entry_from_bytes(text, "notes.txt")
    assert e["kind"] == "text" and "prose" in e and "winnow" in e    # winnow stays, for stamps from before 0.7.5
    code = entry_from_bytes(b"int main(void) { return 0; }\n" * 80, "main.c")
    assert code["kind"] == "code" and "prose" not in code and "winnow" in code
    assert "prose" not in entry_from_bytes(secrets.token_bytes(4096), "blob.bin")
    site = tmp_path / "site.zip"
    with zipfile.ZipFile(site, "w") as zf:                             # an archive's page reads by its own name
        zf.writestr("site/index.html", b"<html><body><p>" + text + b"</p></body></html>")
    page = [f for f in fingerprint(site)["files"] if f["path"].endswith("index.html")][0]
    assert set(page["prose"]["h"]) == set(e["prose"]["h"])            # the page's words are the text's


# ---------------------------------------------------------------- the registry
def _entry(data: bytes, name: str, *, register: bool = False, old: bool = False) -> dict:
    e = entry_from_bytes(data, name, Options(cap=REF_CAP) if register else Options())
    if old:   # what a client from before 0.7.5 sends: no prose layer
        e.pop("prose", None)
    return e


def _register(owner, name: str, data: bytes, old: bool = False) -> str:
    bundle = {"kind": "file", "files": [_entry(data, name, register=True, old=old)]}
    return owner["client"].register(bundle, title=name, version="1",
                                    policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]


def _match(client, name: str, data: bytes, sid: str, old: bool = False) -> dict | None:
    bundle = {"kind": "file", "files": [_entry(data, name, old=old)]}
    got = [m for m in client.check(bundle)["matches"] if m["stamp"]["id"] == sid]
    return max(got, key=lambda m: RANK[m["band"]]) if got else None


def _band(client, name, data, sid, old=False) -> str:
    m = _match(client, name, data, sid, old)
    return m["band"] if m else "none"


@needs_server
def test_the_layer_lists_agree_everywhere():
    from grantstamp import commit

    assert SIM_LAYERS == SIM_LAYER_NAMES == sealmap.SIM_LAYERS == checkmap.SIM_LAYERS == commit.SIM_LAYERS
    assert LAYER_IDS["prose"] == 7 and "prose_s, prose_k" in LAYER_COLUMNS and set(THRESHOLDS["prose"]) == \
        {"high", "medium", "low"}
    assert sealmap.FORMAT == "sealed3" and sealmap.LAYERS["sealed2"] == SIM_LAYERS[:4]


@needs_server
def test_a_lowercased_or_reflowed_copy_matches_high_again(registry, owner):
    ref = _text(7, 3000)
    sid = _register(owner, "book.txt", ref.encode())
    agent = make_client(registry)
    for copy in (ref.lower(), textwrap.fill(" ".join(ref.split()), 61)):
        assert _band(agent, "copy.txt", copy.encode(), sid) == "high"
    # what 0.7.4 gave the reflowed copy, whose every line changed: low at most, through winnow alone
    reflowed = textwrap.fill(" ".join(ref.split()), 61).encode()
    assert RANK[_band(owner["client"], "copy.txt", reflowed, sid, old=True)] <= RANK["low"]
    seen = _match(owner["client"], "copy.txt", ref.lower().encode(), sid)
    assert seen["evidence"]["layers"]["prose"] >= 0.95


@needs_server
def test_an_unrelated_text_does_not_match_and_an_excerpt_does(registry, owner):
    ref = _text(8, 3000)
    sid = _register(owner, "book.txt", ref.encode())
    assert _band(owner["client"], "other.txt", _text(9, 1500).encode(), sid) == "none"   # winnow left out (0.7.5)
    assert _band(owner["client"], "other.txt", _text(9, 1500).encode(), sid, old=True) == "low"   # 0.7.4: low
    words = ref.split()
    assert _band(make_client(registry), "quote.txt", " ".join(words[900:1200]).lower().encode(), sid) == "high"


@needs_server
def test_prose_alone_finds_a_copy_but_refuses_no_registration(registry, owner):
    """Fourteen reviews found data written as words, and stock text the background list lacks, that matched across
    owners through prose and refused honest exclusive registrations. So the search for conflicts leaves the
    newcomer's prose layer out, as a client before 0.7.5 sends it, and checks still find the copy high. The owner
    of a stamp a case suspended still cannot register a reflowed copy of it."""
    from grantstamp.client import RegistryError
    from grantstamp_server import admin

    ref = _text(71, 3000)
    sid = _register(owner, "book.txt", ref.encode())
    reflowed = textwrap.fill(" ".join(ref.split()), 61).encode()
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    policy = {"preset": "standard", "contact": "me@copier.example"}
    bundle = {"kind": "file", "files": [_entry(reflowed, "copy.txt", register=True)]}
    dry = copier.register(bundle, title="Copy", version="1", policy=policy, dry_run=True)
    assert dry["co_owners"] == [] and [(x["stamp"], x["via"]) for x in dry["overlaps"]] == [(sid, "prose")]
    res = copier.register(bundle, title="Copy", version="1", policy=policy)   # exclusive
    copy_sid = res["stamp"]["id"]
    assert [x["stamp"] for x in res["overlaps"]] == [sid]   # reported, and the earlier owner is told (fifteenth review)
    told = [al for al in owner["client"].alerts()["alerts"] if al["kind"] == "prose-overlap"]
    assert [(al["stamp_id"], al["detail"]["new_stamp"]) for al in told] == [(sid, copy_sid)]
    got = {m["stamp"]["id"]: m["band"] for m in
           make_client(registry).check({"kind": "file", "files": [_entry(reflowed, "copy.txt")]})["matches"]}
    assert got == {copy_sid: "exact", sid: "high"}
    admin.set_stamp_status(registry["app"].state.store, copy_sid, "suspended")
    rewrapped = textwrap.fill(" ".join(ref.split()), 67).encode()
    again = {"kind": "file", "files": [_entry(rewrapped, "again.txt", register=True)]}
    with pytest.raises(RegistryError) as err:
        copier.register(again, title="Again", version="1", policy=policy)
    assert err.value.status == 409 and "suspended after a case" in str(err.value)
    late = make_client(registry, generate_key())
    late.create_owner("Late", "me@late.example", None)
    late.register(again, title="Again", version="1", policy={"preset": "standard", "contact": "me@late.example"})


@needs_server
def test_overlaps_show_before_registering_and_each_owner_hears_once(registry, owner, monkeypatch):
    """The registry checks each upload of a registration on its own. A dry run asks about every upload, so an
    overlap in a later one shows before registering, and the earlier owner hears once for each pair of stamps,
    however many uploads find it (sixteenth review)."""
    import grantstamp.client as client_mod

    one, two = _text(74, 3000), _text(75, 3000)
    sid1, sid2 = _register(owner, "one.txt", one.encode()), _register(owner, "two.txt", two.encode())

    def reflow(t: str, width: int) -> bytes:
        return textwrap.fill(" ".join(t.split()), width).encode()

    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    policy = {"preset": "standard", "contact": "me@copier.example"}
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)   # one upload for each file
    bundle = {"kind": "file", "files": [_entry(reflow(one, 61), "a.txt", register=True),
                                        _entry(reflow(one, 67), "b.txt", register=True),
                                        _entry(reflow(two, 61), "c.txt", register=True)]}
    dry = copier.register(bundle, title="Copies", version="1", policy=policy, dry_run=True)
    assert sorted(x["stamp"] for x in dry["overlaps"]) == sorted([sid1, sid2])
    res = copier.register(bundle, title="Copies", version="1", policy=policy)
    assert sorted(x["stamp"] for x in res["overlaps"]) == sorted([sid1, sid2])
    told = [(al["stamp_id"], al["detail"]["new_stamp"]) for al in owner["client"].alerts()["alerts"]
            if al["kind"] == "prose-overlap"]
    assert sorted(told) == sorted([(sid1, res["stamp"]["id"]), (sid2, res["stamp"]["id"])])


@needs_server
def test_prose_and_a_marker_together_are_high_in_the_second_search_too(registry, owner):
    """A marker lifts any other evidence to high. A file with a stamp's notice and a quarter of its text, without
    punctuation, so that whole lines and winnow find nothing, is high in a check through prose and the marker. The
    second search reads markers too: the stamp is listed and its owner told, and its own owner cannot register the
    file over it once a case suspended it (seventeenth review)."""
    from grantstamp.client import RegistryError
    from grantstamp.markers import notice
    from grantstamp_server import admin

    t = _text(81, 3000)
    sid = _register(owner, "x.txt", t.encode())
    words = t.split()
    n = len(words) // 4

    def bare(x: str) -> str:
        return textwrap.fill(re.sub(r"[^A-Za-z0-9 ]", "", x).lower(), 61)

    body = (notice(sid, "http://testserver") + "\n\n" + bare(" ".join(words[1000:1000 + n])) + "\n\n"
            + bare(_text(82, n * 2))).encode()
    assert _band(owner["client"], "f.txt", body, sid) == "high"
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    policy = {"preset": "standard", "contact": "me@copier.example"}
    bundle = {"kind": "file", "files": [_entry(body, "f.txt", register=True)]}
    assert bundle["files"][0].get("markers")
    dry = copier.register(bundle, title="F", version="1", policy=policy, dry_run=True)
    assert [x["stamp"] for x in dry["overlaps"]] == [sid]
    # beside a file that shares some of the text and has no marker, the one that has it is named first
    plain = _entry((bare(" ".join(words[:n])) + "\n\n" + bare(_text(83, n * 2))).encode(), "a.txt", register=True)
    both = copier.register({"kind": "folder", "files": [plain, *bundle["files"]]}, title="F", version="1",
                           policy=policy, dry_run=True)
    (overlap,) = both["overlaps"]
    assert overlap["matched_idx"] == [0, 1] and [int(x[1:]) for x in overlap["matched_files"]] == [1, 0]
    res = copier.register(bundle, title="F", version="1", policy=policy)
    assert [x["stamp"] for x in res["overlaps"]] == [sid]
    told = [(al["stamp_id"], al["detail"]["new_stamp"]) for al in owner["client"].alerts()["alerts"]
            if al["kind"] == "prose-overlap"]
    assert told == [(sid, res["stamp"]["id"])]
    admin.set_stamp_status(registry["app"].state.store, sid, "suspended")
    with pytest.raises(RegistryError) as err:
        owner["client"].register(bundle, title="Again", version="1",
                                 policy={"preset": "standard", "contact": "legal@starfall.example"})
    assert err.value.status == 409 and "suspended" in str(err.value.detail)


def _same_winnow(t: str, seed: int) -> str:
    """Another text with the very winnow features of t: every word that is not a keyword of code replaced by another
    made-up word, and the punctuation kept. Its letters and lines share nothing with t."""
    from grantstamp.fingerprint.winnow import KEYWORDS

    rng = random.Random(seed)
    return re.sub(r"[A-Za-z]+", lambda m: m.group(0) if m.group(0) in KEYWORDS else
                  "".join(rng.choice(["gu", "fo", "hy", "jat", "kel", "mup", "nor", "pi"]) for _ in range(2)), t)


@needs_server
def test_conflicts_are_searched_as_a_check_searches_without_prose(registry, owner):
    """The search for conflicts leaves the newcomer's prose evidence out, but its files still count as carrying
    prose, so winnow is left out of their plain-text pairs as in a check. A stamp's notice beside an unrelated text
    whose winnow features happen to match the stamp's is medium in a check, and is not refused. It was, by the
    marker and winnow at low. A client that sends no prose gets the rule of 0.7.4, as a check of its files does
    (eighteenth review)."""
    from grantstamp.client import RegistryError
    from grantstamp.markers import notice

    t = _text(85, 3000)
    sid = _register(owner, "x.txt", t.encode())
    other = _same_winnow(t, 86)
    assert _fp(other) and not _fp(other) & _fp(t)
    files = [(notice(sid, "http://testserver").encode(), "NOTICE"), (other.encode(), "other.txt")]
    newcomer = make_client(registry, generate_key())
    newcomer.create_owner("Newcomer", "me@newcomer.example", None)
    policy = {"preset": "standard", "contact": "me@newcomer.example"}

    def band(old: bool) -> str:
        got = [m["band"] for m in newcomer.check({"kind": "folder", "files": [_entry(d, n, old=old) for d, n in files]})
               ["matches"] if m["stamp"]["id"] == sid]
        return got[0] if got else "none"

    assert band(False) == "medium" and band(True) == "high"
    with pytest.raises(RegistryError) as err:   # files without prose: as in 0.7.4, and as a check of them says
        newcomer.register({"kind": "folder", "files": [_entry(d, n, register=True, old=True) for d, n in files]},
                          title="Old", version="1", policy=policy)
    assert err.value.status == 409   # the refusal names the notice, whose marker lifted the rest (nineteenth review)
    assert err.value.detail["existing"][0]["matched_files"] == ["#0", "#1"]
    odd = [{"path": "odd", "sha256": f"{k:02x}" * 32, "size": 900, "kind": "text", **field}
           for k, field in enumerate(({"manifest_hint": "x"}, {"manifest_hint": [1]}, {"markers": [sid + "x", "x" + sid]}), 1)]
    with pytest.raises(RegistryError) as err:   # hints of the wrong shape, read as matching reads them: not named
        newcomer.register({"kind": "folder", "files": [_entry(d, n, register=True, old=True) for d, n in files] + odd},
                          title="Odd", version="1", policy=policy)
    assert err.value.status == 409 and err.value.detail["existing"][0]["matched_files"] == ["#0", "#1"]
    res = newcomer.register({"kind": "folder", "files": [_entry(d, n, register=True) for d, n in files]},
                            title="New", version="1", policy=policy)
    assert res["stamp"]["id"] and res["overlaps"] == []


@needs_server
def test_a_folders_signed_manifest_counts_at_registration_as_in_a_check(registry, owner):
    """A check sends a folder's signed manifest as a hint, which lifts any other evidence to high. A registration
    sent the manifest whole, and the registry read no hint from it. Now it does: a copied folder with a stamp's
    manifest and a reflowed quarter of its text, among other text, is listed and its owner told, as a check grades
    it high. Prose alone grades it medium (eighteenth review)."""
    from grantstamp import manifest as manifest_mod

    t = _text(87, 3000)
    sid = _register(owner, "x.txt", t.encode())
    doc = manifest_mod.build(owner["key"], stamp_id=sid, owner_id=owner["id"], owner_name="Starfall Studio",
                             registry="http://testserver", title="x.txt")
    words = t.split()
    part = textwrap.fill(" ".join(words[:len(words) // 4]) + " " + _text(88, len(words) // 2), 61)
    files = [(json.dumps(doc).encode(), "grantstamp.json"), (part.encode(), "part.txt")]
    assert _band(owner["client"], "part.txt", part.encode(), sid) == "medium"
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    bundle = {"kind": "folder", "files": [_entry(d, n, register=True) for d, n in files]}
    assert bundle["files"][0].get("manifest") and not bundle["files"][0].get("markers")
    assert [m["band"] for m in copier.check(bundle)["matches"] if m["stamp"]["id"] == sid] == ["high"]
    res = copier.register(bundle, title="Copy", version="1", policy={"preset": "standard", "contact": "me@c.example"})
    assert [(x["stamp"], x["matched_files"]) for x in res["overlaps"]] == [(sid, ["#0", "#1"])]
    assert [al["detail"]["new_stamp"] for al in owner["client"].alerts()["alerts"]
            if al["kind"] == "prose-overlap"] == [res["stamp"]["id"]]


@needs_server
def test_a_refusal_names_only_the_files_of_the_search_that_decided_it(registry, owner):
    """A refusal lists, for each earlier stamp, the newcomer's files that match it in the search for conflicts.
    A lowercased passage that only prose finds refused nothing, so it is not named (twentieth review). Fields of
    the wrong type are refused with 400, where a registration stored them and failed with 500 (twenty-first
    review)."""
    from grantstamp.client import RegistryError

    t = _text(95, 3000)
    sid = _register(owner, "x.txt", t.encode())
    newcomer = make_client(registry, generate_key())
    newcomer.create_owner("Newcomer", "me@newcomer.example", None)
    policy = {"preset": "standard", "contact": "me@newcomer.example"}
    passage = textwrap.fill(" ".join(t.lower().split()[600:900]), 61)
    assert _band(owner["client"], "p.txt", passage.encode(), sid) == "high"   # through prose alone
    with pytest.raises(RegistryError) as err:
        newcomer.register({"kind": "folder", "files": [_entry(t.encode(), "copy.txt", register=True),
                                                       _entry(passage.encode(), "p.txt", register=True)]},
                          title="Copy", version="1", policy=policy)
    assert err.value.status == 409 and err.value.detail["existing"][0]["matched_files"] == ["#0"]
    own = _entry(_text(96, 600).encode(), "own.txt", register=True)
    for odd in ({"markers": 5}, {"markers": "stamp"}, {"markers": [1]}, {"kind": {"a": 1}}, {"kind": ["text"]}):
        with pytest.raises(RegistryError) as err:
            newcomer.register({"kind": "folder", "files": [{**own, **odd}]}, title="Odd", version="1", policy=policy)
        assert err.value.status == 400
    with pytest.raises(RegistryError) as err:   # a fraction has no single form in JSON, so no digest
        newcomer._request("POST", "/v1/stamps", {"title": "Fraction", "policy": policy,
                                                 "bundle": {"kind": "folder", "files": [own], "format": 1.5}},
                          sign=True)
    assert err.value.status == 400


def _client_encodes_deep_json(monkeypatch) -> None:
    """Let the client encode nesting deeper than Python's recursion limit, so the registry gets to refuse it. Python
    3.10 and 3.11 encode JSON within that limit, 3.12 and later within a limit of their own. The limit is raised
    only while the client encodes, and set back before the request goes out, so the registry reads with its own."""
    import json as real_json
    import sys

    from grantstamp import client as client_mod

    class DeepJSON:
        def __getattr__(self, name):
            return getattr(real_json, name)

        @staticmethod
        def dumps(*args, **kwargs):
            limit = sys.getrecursionlimit()
            sys.setrecursionlimit(max(limit, 10_000))
            try:
                return real_json.dumps(*args, **kwargs)
            finally:
                sys.setrecursionlimit(limit)

    monkeypatch.setattr(client_mod, "json", DeepJSON())


@needs_server
def test_malformed_uploads_are_refused_with_400_never_500(registry, owner, monkeypatch):
    """Every path that takes an upload refuses what it cannot store or digest with 400: at registration, at uploads
    of more files and at checks, for fields of the wrong type, a NUL, which PostgreSQL cannot store, a fraction and
    nesting too deep (twenty-first and twenty-second reviews)."""
    from grantstamp.client import RegistryError

    monkeypatch.setitem(registry["settings"].limits, "owner", 100_000)   # many uploads in a row

    c = make_client(registry, generate_key())
    c.create_owner("Newcomer", "me@newcomer.example", None)
    policy = {"preset": "standard", "contact": "me@newcomer.example"}
    own = _entry(_text(99, 600).encode(), "own.txt", register=True)
    sid = c.register({"kind": "folder", "files": [own]}, title="Own", version="1", policy=policy)["stamp"]["id"]
    deep: list = []
    for _ in range(1500):
        deep = [deep]
    _client_encodes_deep_json(monkeypatch)
    odd_files = ({**own, "markers": [sid, 5]}, {**own, "markers": ["st\u0000amp"]}, {**own, "kind": "te\u0000xt"},
                 {**own, "kind": "x" * 41}, {**own, "extra": 1.5}, {**own, "extra": deep})
    for odd in odd_files:
        for path, body in (("/v1/stamps", {"title": "Odd", "policy": policy, "bundle": {"kind": "folder",
                                                                                       "files": [odd]}}),
                           (f"/v1/stamps/{sid}/files", {"files": [odd]})):
            with pytest.raises(RegistryError) as err:
                c._request("POST", path, body, sign=True)
            assert err.value.status == 400, (path, sorted(odd), err.value.detail)
    for field in ({"version": {"a": 1}}, {"kind": ["x"]}, {"description": [1]}, {"policy": "standard"},
                  {"policy": {"preset": ["standard"]}}):
        with pytest.raises(RegistryError) as err:
            c._request("POST", "/v1/stamps", {"title": "Odd", "policy": policy, "bundle": {"kind": "folder",
                                                                                         "files": [own]}, **field},
                       sign=True)
        assert err.value.status == 400, (field, err.value.detail)
    for odd in ({**own, "extra": 1.5}, {**own, "markers": ["\ud800"]}):   # a check, anonymous: digested first
        with pytest.raises(RegistryError) as err:
            make_client(registry).check({"kind": "folder", "files": [odd]})
        assert err.value.status == 400
    with pytest.raises(RegistryError) as err:   # text that is not Unicode, as a title
        c._request("POST", "/v1/stamps", {"title": "a\ud800b", "policy": policy,
                                          "bundle": {"kind": "folder", "files": [own]}}, sign=True)
    assert err.value.status == 400


def test_only_names_a_database_can_take_name_a_stamp():
    """A marker or manifest hint holding a NUL, another control character or a lone surrogate names no stamp, so
    no database query sees it: PostgreSQL refuses a NUL in text (twenty-third review)."""
    from grantstamp_server.matching import manifest_stamp_of, markers_of

    sid = "stamp_" + "a1" * 8
    assert markers_of({"markers": [sid, "st\u0000amp", "\ud800", "x\ny", 5, "s" * 201, sid]}) == [sid, sid]
    assert manifest_stamp_of({"manifest_hint": {"stamp": sid}}) == sid
    for bad in ("st\u0000amp", "\ud800", "a\tb", 5, None):
        assert manifest_stamp_of({"manifest_hint": {"stamp": bad}}) is None


def test_a_manifest_that_canonical_json_cannot_take_is_no_manifest():
    """A folder's grantstamp.json with a fraction, NaN or nesting too deep reads as no manifest, so registering the
    folder digests it and goes on (twenty-second review)."""
    from grantstamp import manifest as manifest_mod

    good = {"format": manifest_mod.FORMAT, "jws": "x.y.z", "stamp": "stamp_" + "0" * 16}
    assert manifest_mod.parse(json.dumps(good).encode()) == good
    for bad in ('{"format": "%s", "jws": "x", "n": 1.5}', '{"format": "%s", "jws": "x", "n": NaN}',
                '{"format": "%s", "jws": "x", "n": ' + "[" * 3000 + "]" * 3000 + "}"):
        assert manifest_mod.parse((bad % manifest_mod.FORMAT).encode()) is None


@needs_server
def test_the_command_line_registers_over_overlaps_as_the_answer_says(registry, owner, monkeypatch, tmp_path, capsys):
    """`grantstamp register` itself. At a terminal, n stops a registration over overlaps and y goes on. With no
    terminal it registers over overlaps and says so, and stops before registering as a co-owner unless --yes is
    given (twenty-first review)."""
    import io
    import sys

    import grantstamp.client as client_mod
    from grantstamp import cli

    t0, s1 = _text(97, 3000), _text(98, 3000)
    pol = {"preset": "standard", "contact": "legal@starfall.example"}
    _register(owner, "t0.txt", t0.encode())
    owner["client"].register({"kind": "file", "files": [_entry(s1.encode(), "s1.txt", register=True)]}, title="S",
                             version="1", policy=pol, exclusive=False)
    real = client_mod.Client
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, **kw: real(base, key, http=registry["http"], solve_pow=True))
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "gs"))
    cli.main(["keygen"])
    cli.main(["--registry", "http://testserver", "owner", "create", "--name", "Beta", "--contact", "b@beta.example",
              "--accept-terms"])
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(pol))
    db = registry["app"].state.store.db

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    def register(name: str, files: dict, stdin, *extra: str):
        folder = tmp_path / name
        folder.mkdir(exist_ok=True)
        for n, text in files.items():
            (folder / n).write_text(text)
        monkeypatch.setattr(sys, "stdin", stdin)
        monkeypatch.setattr(sys.stdout, "isatty", stdin.isatty, raising=False)   # a terminal is both (0.7.9)
        before = db.one("SELECT COUNT(*) AS n FROM stamps")["n"]
        try:
            cli.main(["--registry", "http://testserver", "register", str(folder), "--title", name, "--policy",
                      str(policy_file), *extra])
            code = None
        except SystemExit as exc:
            code = exc.code
        return code, db.one("SELECT COUNT(*) AS n FROM stamps")["n"] - before, capsys.readouterr().out

    def looked(name: str) -> None:
        """The owner looked through the files, and says so in the answers file (0.7.9)."""
        path = tmp_path / f"{name}.grantstamp-answers.json"
        doc = json.loads(path.read_text())
        doc["questions"][0]["answer"] = "mine"
        path.write_text(json.dumps(doc))

    copy = {"a.txt": textwrap.fill(" ".join(t0.split()), 61)}   # only prose finds it: an overlap
    code, stored, out = register("o1", copy, Terminal("n\n"))
    assert (code, stored) == ("nothing was registered", 0) and "prose layer" in out
    assert register("o2", copy, io.StringIO(""))[:2] == (3, 0)
    looked("o2")
    code, stored, out = register("o2", copy, io.StringIO(""))
    assert (code, stored) == (None, 1) and "there is nobody to ask" in out
    shared = {"s1.txt": s1}
    assert register("c1", shared, io.StringIO(""), "--shared")[:2] == (3, 0)
    looked("c1")
    code, stored, _ = register("c1", shared, io.StringIO(""), "--shared")
    assert stored == 0 and "--yes" in str(code)
    assert register("c2", shared, Terminal("y\n"), "--shared")[:2] == (None, 1)


def test_the_trigger_asks_for_a_token_at_a_terminal_only(monkeypatch, capsys):
    """`grantstamp trigger` with no token saved: with no terminal, or with input that ends at one, it stops with a
    message, where it failed with a traceback (twenty-first review). Nothing reaches GitHub."""
    import io
    import sys

    from grantstamp import cli, keep

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(keep, "read_token", lambda *a, **kw: None)
    monkeypatch.setattr(keep, "find_workflows", lambda *a, **kw: pytest.fail("no call may reach GitHub"))
    monkeypatch.setattr("getpass.getpass", lambda *a, **kw: (_ for _ in ()).throw(EOFError()))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)   # a terminal is both (0.7.9)
    for stdin, said in ((None, "no GitHub token"), (io.StringIO(""), "no GitHub token"), (Terminal(""), "nothing")):
        monkeypatch.setattr(sys, "stdin", stdin)
        with pytest.raises(SystemExit) as stop:
            cli.main(["trigger", "someone/somewhere"])
        assert said in str(stop.value.code)
    for failure in (EOFError(), OSError(9, "Bad file descriptor"), AttributeError("readline")):
        monkeypatch.setattr("getpass.getpass", lambda *a, failure=failure, **kw: (_ for _ in ()).throw(failure))
        with pytest.raises(SystemExit) as stop:   # saving a token, with input that ends or cannot be read
            cli.main(["trigger", "--set-token"])
        assert "nothing" in str(stop.value.code)
    capsys.readouterr()


@needs_server
def test_a_components_manifest_beside_weak_evidence_refuses_nothing(registry, owner):
    """A component someone ships carries its owner's manifest, though its files may be left out or signed by their
    publisher. A manifest lifts any other evidence to high in a check. At registration it counts only with prose,
    to list a stamp and tell its owner, so a program that shares a few lines with the component is not refused,
    listed or reported because the component's manifest lies beside it. Nor is it refused when a client sends the
    manifest as the hint a check sends (nineteenth and twentieth reviews)."""
    from grantstamp import manifest as manifest_mod

    rng = random.Random(89)

    def feats(n: int) -> list[str]:
        return [f"{rng.getrandbits(64):016x}" for _ in range(n)]

    shared = feats(400)
    sdk = {"path": "sdk.dll", "sha256": "d1" * 32, "size": 400000, "kind": "pe", "strings": {"s": 0, "h": shared}}
    policy = {"preset": "standard", "contact": "legal@starfall.example"}
    sid = owner["client"].register({"kind": "folder", "files": [sdk]}, title="SDK", version="1",
                                   policy=policy)["stamp"]["id"]
    doc = manifest_mod.build(owner["key"], stamp_id=sid, owner_id=owner["id"], owner_name="Starfall Studio",
                             registry="http://testserver", title="SDK")
    own = {"path": "game.exe", "sha256": "e1" * 32, "size": 900000, "kind": "pe",
           "strings": {"s": 0, "h": shared[:45] + feats(355)}}
    newcomer = make_client(registry, generate_key())
    newcomer.create_owner("Newcomer", "me@newcomer.example", None)
    bundle = {"kind": "folder", "files": [_entry(json.dumps(doc).encode(), "grantstamp.json"), own]}

    def band(files: list) -> str:
        got = [m["band"] for m in newcomer.check({"kind": "folder", "files": files})["matches"] if m["stamp"]["id"] == sid]
        return got[0] if got else "none"

    assert band([own]) == "low" and band(bundle["files"]) == "high"
    policy2 = {"preset": "standard", "contact": "me@n.example"}
    res = newcomer.register(bundle, title="Game", version="1", policy=policy2)
    assert res["stamp"]["id"] and res["overlaps"] == []
    hinted = {"kind": "folder", "files": [{"path": "grantstamp.json", "sha256": "f1" * 32, "size": 900,
                                           "kind": "text", "manifest_hint": {"stamp": sid, "owner": owner["id"]}},
                                          {**own, "sha256": "e2" * 32}]}
    assert newcomer.register(hinted, title="Game 2", version="1", policy=policy2)["stamp"]["id"]
    told = {al["kind"] for al in owner["client"].alerts()["alerts"] if al["stamp_id"] == sid}
    assert told <= {"match"}   # the checks above, and nothing about the registrations


@needs_server
def test_each_part_of_a_large_search_leaves_prose_out_too(registry, owner, monkeypatch):
    """A registration of more files than one check holds is searched in parts. Each part leaves prose out of the
    search for conflicts, as one search does: a reflowed copy is listed, never refused (nineteenth review)."""
    from grantstamp_server import app as app_mod

    t = _text(90, 3000)
    sid = _register(owner, "x.txt", t.encode())
    monkeypatch.setattr(app_mod, "MAX_QUERY_FILES", 1)   # a part for each file
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    bundle = {"kind": "folder", "files": [_entry(_text(91, 800).encode(), "own.txt", register=True),
                                          _entry(textwrap.fill(" ".join(t.split()), 61).encode(), "copy.txt",
                                                 register=True)]}
    res = copier.register(bundle, title="Copy", version="1", policy={"preset": "standard", "contact": "me@c.example"})
    assert [(x["stamp"], x["matched_files"]) for x in res["overlaps"]] == [(sid, ["#1"])]


def test_a_search_that_leaves_prose_out_reads_only_whether_files_carry_it():
    """The search for conflicts needs only whether the background list keeps any prose feature of a file, so it
    reads a slice at a time and stops at the first one kept (nineteenth review)."""
    from grantstamp.fingerprint.background import prose_array
    from grantstamp_server.matching import parse_query

    common = [f"{int(h):016x}" for h in prose_array()[:600]]
    own = [f"{h:016x}" for h in sorted(_fp(_text(92, 800)))]
    for hs, carries in ((common, False), (common + own, True)):
        e = {"path": "#0", "sha256": "a" * 64, "size": 9000, "kind": "text", "prose": {"s": 0, "h": hs}}
        q = parse_query({"files": [e]}, presence=("prose",))[0]
        full = parse_query({"files": [e]})[0]
        assert ("prose" in q.layers) is carries is ("prose" in full.layers)
        assert not carries or len(q.layers["prose"][1]) == 1


@needs_server
def test_a_stamp_shared_in_one_upload_is_a_co_owner_in_every_upload(registry, owner, monkeypatch):
    """An owner shares a stamp of two texts. A newcomer registers, shared under the same policy, an exact copy of
    one and a reflowed copy of the other, in two uploads. The stamp is a co-owner, as when one upload holds both
    files: it is not listed as an overlap as well, its owner is told once, and both files are named. Every count
    of a registration adds up over its uploads, as a dry run's does (seventeenth review)."""
    import grantstamp.client as client_mod

    t1, t2 = _text(83, 3000), _text(84, 3000)
    policy = {"preset": "standard", "contact": "legal@starfall.example"}
    two = {"kind": "file", "files": [_entry(t1.encode(), "t1.txt", register=True),
                                     _entry(t2.encode(), "t2.txt", register=True)]}
    sid = owner["client"].register(two, title="S", version="1", policy=policy, exclusive=False)["stamp"]["id"]
    newcomer = make_client(registry, generate_key())
    newcomer.create_owner("Newcomer", "me@newcomer.example", None)

    def pe(n: int) -> dict:   # signed with a key the newcomer has not proven: a third-party file
        return {"path": "pe", "sha256": f"{n:02x}" * 32, "size": 5000, "kind": "pe",
                "signed_by": {"key": "cd" * 32, "publisher": f"Publisher {n}"}}

    files = [_entry(t1.encode(), "t1.txt", register=True), pe(1),   # the copy of t2 is one only prose finds
             _entry(textwrap.fill(" ".join(t2.lower().split()), 61).encode(), "t2.txt", register=True), pe(2)]
    # one upload or two: a co-owner either way, never an overlap too. Each upload names its own files: the
    # search for conflicts names the files it finds, and a later upload those that prose finds high
    for size, dry, named in ((4, True, [0]), (2, True, [0, 2]), (2, False, [0, 2])):
        monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", size)
        res = newcomer.register({"kind": "file", "files": files}, title="N", version="1", policy=policy,
                                exclusive=False, dry_run=dry)
        assert [(x["stamp"], x["matched_files"], x["matched_idx"]) for x in res["co_owners"]] == \
            [(sid, [f"#{i}" for i in named], named)]
        assert res["co_owners"][0]["policy"] and res["overlaps"] == []
        assert res["third_party"] == 2 and res["signed_by_others"] == ["Publisher 1", "Publisher 2"]
    kinds = [al["kind"] for al in owner["client"].alerts()["alerts"] if al["stamp_id"] == sid]
    assert kinds.count("co-owner") == 1 and "prose-overlap" not in kinds


def test_the_command_line_asks_at_a_terminal_only_and_never_waits_or_fails(monkeypatch, tmp_path, capsys):
    """The command line asks only at a terminal, where input that ends or cannot be read means no. With no terminal,
    as in a script, over a pipe held open or input opened for writing only, it asks nothing, reads nothing and fails
    on nothing: it registers over overlaps, since prose refuses nothing, and needs --yes to register as a co-owner.
    The Terms are accepted at a terminal or with --accept (seventeenth to twenty-first reviews)."""
    import builtins
    import io
    import os
    import sys

    from grantstamp import cli

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    assert cli._ask("Register anyway? [y/N] ") is None   # what it prints goes elsewhere, so nobody sees it (0.7.9)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    for stdin, answer in ((Terminal("y\n"), True), (Terminal("\n"), False), (Terminal(""), False),
                          (io.StringIO("y\n"), None), (io.StringIO("n\n"), None), (None, None)):
        monkeypatch.setattr(sys, "stdin", stdin)
        assert cli._ask("Register anyway? [y/N] ") is answer
    with open(os.devnull, "w") as write_only:
        monkeypatch.setattr(sys, "stdin", write_only)
        assert cli._ask("Register anyway? [y/N] ") is None
    r, w = os.pipe()
    with os.fdopen(r) as held:
        monkeypatch.setattr(sys, "stdin", held)
        t0 = time.time()
        assert cli._ask("Register anyway? [y/N] ") is None and time.time() - t0 < 1
    os.close(w)
    answers = tmp_path / "answers"
    answers.write_text("y\n")
    with answers.open() as f:
        monkeypatch.setattr(sys, "stdin", f)
        assert cli._ask("Do you accept the Terms? [y/N] ") is None
    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))

    for failure in (RuntimeError("lost sys.stdout"), UnicodeDecodeError("utf-8", b"n\xc3", 1, 2, "invalid")):
        def gone(_question: str, failure: Exception = failure) -> str:
            raise failure

        monkeypatch.setattr(builtins, "input", gone)   # an answer typed at a terminal that cannot be read is no
        assert cli._ask("Register anyway? [y/N] ") is False
    capsys.readouterr()


@needs_server
def test_a_registration_of_many_uploads_waits_for_the_rate_to_refill(registry, owner, monkeypatch):
    """A dry run now asks about every upload, so a registration of many uploads makes twice as many calls. A call
    the owner's rate refuses waits for it to refill and goes again, signed afresh, rather than leave a registration
    half sent (sixteenth review)."""
    import httpx

    import grantstamp.client as client_mod
    from grantstamp.client import RegistryError

    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)
    monkeypatch.setattr(client_mod, "RATE_WAIT", 0.0)
    http = owner["client"].http
    real, refused, signed = http.request, {"left": 3, "path": "/v1/stamps"}, []

    def busy(method, url, **kw):
        if method == "POST" and refused["path"] in str(url) and refused["left"]:
            refused["left"] -= 1
            signed.append(kw["headers"]["Signature-Input"])
            return httpx.Response(429, json={"detail": {"error": "rate limit exceeded"}},
                                  headers={"Retry-After": "30"}, request=httpx.Request(method, url))
        return real(method, url, **kw)

    monkeypatch.setattr(http, "request", busy)
    bundle = {"kind": "file", "files": [_entry(_text(76 + k, 400).encode(), f"t{k}.txt", register=True)
                                        for k in range(3)]}
    policy = {"preset": "standard", "contact": "legal@starfall.example"}
    pre = owner["client"].register(bundle, title="Three", version="1", policy=policy, dry_run=True)
    assert pre["dry_run"] and refused["left"] == 0
    refused.update(left=2, path="/files")     # this time a later upload is refused twice
    res = owner["client"].register(bundle, title="Three", version="1", policy=policy)
    assert res["stored"]["files"] == 3 and refused["left"] == 0
    assert len(set(signed)) == len(signed)    # each try is signed afresh
    refused.update(left=client_mod.RATE_TRIES, path="/v1/stamps")   # a rate that never refills still fails
    with pytest.raises(RegistryError) as err:
        owner["client"].register(bundle, title="Again", version="1", policy=policy, dry_run=True)
    assert err.value.status == 429 and refused["left"] == 0


@needs_server
def test_files_corroborate_only_once_each_and_not_through_prose_alone(registry, owner):
    """Three files at medium make a stamp high, as several independent files corroborate. Copies of one file are
    one piece of evidence, and a file at medium through prose alone corroborates nothing (fourteenth review). A
    project whose files all carry a notice the background list lacks, or data written as words, reached high
    against an unrelated project that way. A copy that keeps its lines still corroborates through them."""
    ref = _text(72, 4000)
    sid = _register(owner, "book.txt", ref.encode())
    words, lines = ref.split(), ref.splitlines()

    def reflowed(k: int) -> bytes:   # a third of the file is the registered text, reflowed: medium through prose
        return (" ".join(words[600 * k:600 * k + 300]) + "\n\n" + _text(80 + k, 600)).encode()

    def kept(k: int) -> bytes:       # the same with its lines kept
        return ("\n".join(lines[90 * k:90 * k + 45]) + "\n\n" + _text(90 + k, 600)).encode()

    agent = make_client(registry)

    def band(datas: list[bytes]) -> str:
        bundle = {"kind": "file", "files": [_entry(d, f"dir{i}/part.txt") for i, d in enumerate(datas)]}
        got = [m["band"] for m in agent.check(bundle)["matches"] if m["stamp"]["id"] == sid]
        return max(got, key=RANK.get) if got else "none"

    assert band([reflowed(0)]) == band([kept(0)]) == "medium"
    assert band([reflowed(0), reflowed(1), reflowed(2)]) == "medium"
    assert band([kept(0)] * 3) == "medium"
    assert band([kept(0), kept(1), kept(2)]) == "high"


@needs_server
def test_the_search_for_conflicts_in_parts_counts_files_as_one_check_does(registry, owner, monkeypatch):
    """A registration of more files than one check holds is searched in parts (match_all). Files at medium in
    different parts add up as in one check, and copies of one file still count once (fourteenth review)."""
    from grantstamp_server import app as app_mod

    ref = _text(73, 4000)
    _register(owner, "book.txt", ref.encode())
    lines = ref.splitlines()

    def kept(k: int) -> dict:   # a third of the file is the registered text with its lines: medium on its own
        return _entry(("\n".join(lines[90 * k:90 * k + 45]) + "\n\n" + _text(90 + k, 600)).encode(), f"p{k}.txt",
                      register=True)

    def filler(k: int) -> dict:
        return {"path": f"f{k}.bin", "sha256": "%064x" % (k + 11), "size": 4096}

    monkeypatch.setattr(app_mod, "MAX_QUERY_FILES", 4)   # parts of four files
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    policy = {"preset": "standard", "contact": "me@copier.example"}
    three = [kept(0)] + [filler(k) for k in range(4)] + [kept(1)] + [filler(k) for k in range(4, 8)] + [kept(2)]
    # three files at medium in three parts make the stamp high, as in one check. From 0.7.7 only a copy refuses,
    # so the stamp is listed, at high
    seen = copier.register({"kind": "file", "files": three}, title="Parts", version="1", policy=policy, dry_run=True)
    assert [(x["band"], x["via"]) for x in seen["overlaps"]] == [("high", "similar")]
    one = kept(0)
    copies = [one] + [filler(k) for k in range(4)] + [dict(one, path="q.txt")] + [filler(k) for k in range(4, 8)] + \
        [dict(one, path="r.txt")]
    res = copier.register({"kind": "file", "files": copies}, title="Copies", version="1", policy=policy)
    assert res["overlaps"] == []   # copies of one file are one file at medium


@needs_server
def test_stamps_and_clients_from_before_075_still_match_as_before(registry, owner):
    ref = _text(11, 3000)
    old_sid = _register(owner, "old.txt", ref.encode(), old=True)       # registered by a client from before 0.7.5
    agent = make_client(registry)
    lines = ref.splitlines()
    excerpt = "\n".join(lines[100:180]).encode()
    assert RANK[_band(agent, "part.txt", excerpt, old_sid)] >= RANK["medium"]       # strings and winnow, as in 0.7.4
    assert _band(agent, "same.txt", ref.encode(), old_sid) == "exact"
    new_sid = _register(owner, "new.txt", _text(12, 3000).encode())
    lines = _text(12, 3000).splitlines()
    excerpt = "\n".join(lines[100:180]).encode()
    assert RANK[_band(agent, "part.txt", excerpt, new_sid, old=True)] >= RANK["medium"]   # an old client, a new stamp


@needs_server
def test_code_with_renamed_identifiers_still_matches_through_winnow(registry, owner):
    code = "\n".join(f"static int step_{i}(int total, const int *prices, int qty) {{\n"
                     f"    for (int k = 0; k < qty; k++) {{ total += prices[k] * {i + 3}; }}\n"
                     f"    return total - qty * {i % 7};\n}}\n" for i in range(40))
    sid = _register(owner, "pricing.c", code.encode())
    renamed = code.replace("total", "acc").replace("prices", "p").replace("qty", "n").replace("step_", "f")
    assert RANK[_band(make_client(registry), "pricing.c", renamed.encode(), sid)] >= RANK["medium"]


@needs_server
def test_prose_features_are_stored_and_count_toward_an_owners_use(registry, owner):
    store = registry["app"].state.store
    before = store.owner_usage(owner["id"])["features"]
    data = _text(13, 2000).encode()
    entry = _entry(data, "book.txt", register=True)
    sid = _register(owner, "book.txt", data)
    rows = store.db.query("SELECT prose_s, prose_k, winnow_k FROM files WHERE stamp_id = ?", (sid,))
    assert rows[0]["prose_k"] == len(entry["prose"]["h"]) and rows[0]["prose_s"] == entry["prose"]["s"] == 0
    stored = store.db.one("SELECT COUNT(*) AS n FROM feats WHERE layer = 7")["n"]
    assert stored == len(entry["prose"]["h"])
    grown = store.owner_usage(owner["id"])["features"] - before
    assert grown >= len(entry["prose"]["h"]) + len(entry["winnow"]["h"])


# ---------------------------------------------------------------- the check map
@pytest.fixture()
def reg(tmp_path):
    if create_app is None:
        pytest.skip("grantstamp-server not installed")
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                        require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps"))
    settings.limits["anonymous"] = 1_000_000   # a few checks of whole books through the token service
    app = create_app(settings, verifier=FakeVerifier())
    r = {"app": app, "http": TestClient(app), "maps": app.state.maps}
    c = make_client(r, generate_key())
    oid = c.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    r["owner"] = {"client": c, "id": oid}
    return r


def via_hosts(reg, bundle, use="port"):
    http = reg["http"]
    return node_check(bundle, use, registry="http://testserver", log=mirror.Source("http://testserver/log", http=http),
                      hosts=mirror.Source("http://testserver", http=http),
                      policy=note.Policy.parse(http.get("/v1/log/policy").text), http=http, use_last_seen=False)


def test_a_check_through_the_map_grades_prose_as_the_registry_does(reg):
    ref = _text(14, 3000)
    sid = _register(reg["owner"], "book.txt", ref.encode())
    notice = reg["maps"].refresh(force=True)
    assert notice["format"] == "sealed3" and notice["shares"]["prose"] == 6 and "prose" in notice["layers"]
    copy = {"kind": "file", "files": [_entry(textwrap.fill(ref.lower(), 50).encode(), "copy.txt")]}
    got = via_hosts(reg, copy)
    want = make_client(reg).check(copy, use="port")
    assert (got["verdict"]["band"], got["verdict"]["decision"]) == (want["verdict"]["band"], want["verdict"]["decision"])
    assert got["verdict"]["band"] == "high" and [m["stamp"]["id"] for m in want["matches"]] == [sid]


def test_a_map_from_before_075_still_reads_and_is_never_asked_for_prose(reg, monkeypatch):
    """A registry from before 0.7.5 builds sealed2 maps, and its token service knows no prose layer. A check reads
    such a map by the layers it holds, and asks for those only."""
    old = sealmap.LAYERS["sealed2"]
    monkeypatch.setattr(sealmap, "FORMAT", "sealed2")
    monkeypatch.setattr(sealmap, "SIM_LAYERS", old)
    monkeypatch.setattr(nodemap, "MAP_LAYERS", ("exact", *old))
    monkeypatch.setattr(nodemap, "SIM_LAYER_NAMES", old)
    ref = _text(15, 3000)
    _register(reg["owner"], "book.txt", ref.encode())
    notice = reg["maps"].refresh(force=True)
    assert notice["format"] == "sealed2" and sorted(notice["shares"]) == sorted(old)
    lines = ref.splitlines()
    part = {"kind": "file", "files": [_entry("\n".join(lines[50:150]).encode(), "part.txt")]}
    assert "prose" in part["files"][0]
    asked = []
    real = checkmap.ask_tokens

    def spy(registry, epoch, feats, http, **kw):
        asked.append(sorted(feats))
        return real(registry, epoch, feats, http, **kw)

    monkeypatch.setattr("grantstamp_server.nodecheck.ask_tokens", spy)
    got = via_hosts(reg, part)
    assert asked and all("prose" not in a for a in asked)
    assert RANK[got["verdict"]["band"]] >= RANK["medium"]                # strings and winnow, as before


NOTICE = ("All rights reserved. No part of this publication may be reproduced, stored in a retrieval system, or "
          "transmitted, in any form or by any means, electronic, mechanical, photocopying, recording, or otherwise, "
          "without the prior written permission of the publisher.")


@needs_server
def test_a_short_registered_text_claims_nothing_it_is_quoted_in(registry, owner):
    """Found in review: a 40-word notice registered first graded high on every book that carries it, and blocked
    their owners from registering them."""
    sid = _register(owner, "notice.txt", NOTICE.encode())
    book = ("A Novel\n\nCopyright 2026 The Novelist\n\n" + NOTICE + "\n\n" + _text(78, 20000)).encode()
    assert RANK[_band(owner["client"], "novel.txt", book, sid)] <= RANK["low"]
    assert _band(make_client(registry), "novel.txt", book, sid) == "none"          # anonymous callers see no low
    author = make_client(registry, generate_key())
    author.create_owner("Novelist", "me@novelist.example", None)
    entry = _entry(book, "novel.txt", register=True)
    got = author.register({"kind": "file", "files": [entry]}, title="Novel", version="1",
                          policy={"preset": "standard", "contact": "me@novelist.example"})
    assert got["stamp"]["id"] != sid                                             # not refused as a conflict
    # a copy of the notice itself still matches it
    assert RANK[_band(owner["client"], "copy.txt", NOTICE.lower().encode(), sid)] >= RANK["medium"]


SPEECH = (   # public domain (1863): the kind of famous text anyone could register first
    "Four score and seven years ago our fathers brought forth on this continent, a new nation, conceived in Liberty, "
    "and dedicated to the proposition that all men are created equal. Now we are engaged in a great civil war, testing "
    "whether that nation, or any nation so conceived and so dedicated, can long endure. We are met on a great "
    "battle-field of that war. We have come to dedicate a portion of that field, as a final resting place for those who "
    "here gave their lives that that nation might live. It is altogether fitting and proper that we should do this. "
    "But, in a larger sense, we can not dedicate, we can not consecrate, we can not hallow this ground. The brave "
    "men, living and dead, who struggled here, have consecrated it, far above our poor power to add or detract. The "
    "world will little note, nor long remember what we say here, but it can never forget what they did here. It is for "
    "us the living, rather, to be dedicated here to the unfinished work which they who fought here have thus far so "
    "nobly advanced. It is rather for us to be here dedicated to the great task remaining before us, that from these "
    "honored dead we take increased devotion to that cause for which they gave the last full measure of devotion, "
    "that we here highly resolve that these dead shall not have died in vain, that this nation, under God, shall "
    "have a new birth of freedom, and that government of the people, by the people, for the people, shall not "
    "perish from the earth.")


@needs_server
@pytest.mark.parametrize("padded", [False, True])
def test_padding_a_short_registration_claims_no_more(registry, owner, padded):
    """Found in the second review: the cap was keyed on the registered file's size, so letters of filler that lifted
    it to 100 features made the speech claim every essay that quotes it, and refuse their registration. The cap
    now looks at what is found in common."""
    count = lambda b: len(filter_layer("prose", prose.fingerprints(b, "x.txt")))   # noqa: E731
    data = SPEECH.encode()
    assert count(data) < prose_min_ref()
    if padded:
        rng = random.Random(4)
        filler = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(4000))
        data = next(d for d in ((SPEECH + "\n\n" + filler[:n]).encode() for n in range(0, 4000, 20))
                    if count(d) >= 2 * prose_min_ref())
    sid = _register(owner, "speech.txt", data)
    essay = (_text(5, 4000) + "\n\nAs Lincoln said:\n\n" + SPEECH + "\n\n" + _text(6, 12000)).encode()
    assert RANK[_band(owner["client"], "essay.txt", essay, sid)] <= RANK["low"]
    assert _band(make_client(registry), "essay.txt", essay, sid) == "none"
    author = make_client(registry, generate_key())
    author.create_owner("Essayist", "me@essayist.example", None)
    got = author.register({"kind": "file", "files": [_entry(essay, "essay.txt", register=True)]}, title="Essay",
                          version="1", policy={"preset": "standard", "contact": "me@essayist.example"})
    assert got["stamp"]["id"] != sid
    assert RANK[_band(owner["client"], "copy.txt", SPEECH.upper().encode(), sid)] >= RANK["medium"]   # a copy still matches


@needs_server
@pytest.mark.parametrize("found,band", [(99, "low"), (100, "high")])
def test_a_passage_needs_a_hundred_features_found_to_count_in_full(tmp_path, found, band):
    """The line is on what is found (PROSE_MIN_REF). A long text holds all of a registered passage. Found with 99
    features, the passage counts at most 0.2 of itself, which is low. Found with 100, it counts in full."""
    from grantstamp.crypto import public_jwk
    from grantstamp_server.db import Database
    from grantstamp_server.matching import match
    from grantstamp_server.store import Store

    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(oid, "passage", "1", None, None, {"default": "ask"})
    passage = _kept(0, found, 41)
    store.add_files(sid, oid, [{"sha256": "1" * 64, "size": 3000, "kind": "text", "prose": {"s": 0, "h": _hex(passage)}}])
    text = {"sha256": "2" * 64, "size": 90000, "kind": "text", "prose": {"s": 0, "h": _hex(passage + _kept(0, 2000, 42))}}
    assert [r["band"] for r in match(store, {"files": [text]})] == [band]


def _kept(rate: int, n: int, seed: int) -> list[int]:
    """n made-up features that a sampling rate of 2^-rate keeps."""
    rng = random.Random(seed)
    return sorted({rng.getrandbits(64 - rate) for _ in range(n + 64)})[:n]


def _dropped(rate: int, n: int, seed: int) -> list[int]:
    """n made-up features that a sampling rate of 2^-rate drops."""
    rng = random.Random(seed)
    return sorted({rng.getrandbits(64 - rate) | (1 << 63) for _ in range(n + 64)})[:n]


def _hex(hs) -> list[str]:
    return [f"{h:016x}" for h in sorted(set(hs))]


@needs_server
def test_a_passage_chosen_for_the_features_a_rate_keeps_claims_nothing_in_a_sampled_check(registry, owner):
    """The seventh review: which features a rate keeps is public. Out of a long text, a registrant picked a passage
    of 97 features of which a rate of 2^-1 keeps 70, where 48 are expected, and padded it past 100. A check of a
    text over 1.4 MiB that quotes it is sampled at that rate, and the count scaled up, 140, cleared the line with
    its margin: high. Counted as found, 70 is short of 100."""
    passage = _kept(1, 70, 11) + _dropped(1, 31, 12)
    entry = _entry(_text(71, 400).encode(), "passage.txt", register=True)
    entry["prose"] = {"s": 0, "n": len(passage), "h": _hex(passage)}
    sid = owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                   policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]
    check = _entry(_text(72, 400).encode(), "big.txt")
    check["prose"] = {"s": 1, "n": 70000, "h": _hex(_kept(1, 33000, 13) + passage)}
    for client, worst in ((owner["client"], "low"), (make_client(registry), "none")):
        got = [m for m in client.check({"kind": "file", "files": [check]})["matches"] if m["stamp"]["id"] == sid]
        assert RANK[max((m["band"] for m in got), key=RANK.get, default="none")] <= RANK[worst]


@needs_server
def test_an_excerpt_of_a_sampled_stamp_keeps_its_share_and_prose_alone_refuses_no_registration(registry, owner):
    """The seventh review: when the registered side set the rate, the sixth review's margin took the whole checked
    share low. An excerpt that is all the passage then fell from high to medium. Only the part found is taken low
    now, so checks of the excerpt find the stamp high. Prose does not by itself refuse a registration (fourteenth
    review): the copier's stamp is stored, as in 0.7.4, and checks of the excerpt still find the earlier stamp."""
    found = _kept(2, 22, 21)                    # what a rate of 2^-2 keeps of an excerpt of 88 features
    excerpt = found + _dropped(2, 66, 22)
    entry = _entry(_text(81, 400).encode(), "book.txt", register=True)
    entry["prose"] = {"s": 2, "n": 140000, "h": _hex(_kept(2, 33000, 23) + found)}
    sid = owner["client"].register({"kind": "file", "files": [entry]}, title="Book", version="1",
                                   policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]
    check = _entry(_text(82, 400).encode(), "excerpt.txt")
    check["prose"] = {"s": 0, "n": len(excerpt), "h": _hex(excerpt)}
    got = [m for m in owner["client"].check({"kind": "file", "files": [check]})["matches"]
           if m["stamp"]["id"] == sid]
    assert got and max(RANK[m["band"]] for m in got) == RANK["high"]
    copier = make_client(registry, generate_key())
    copier.create_owner("Copier", "me@copier.example", None)
    claim = _entry(_text(82, 400).encode(), "excerpt.txt", register=True)
    claim["prose"] = check["prose"]
    copier.register({"kind": "file", "files": [claim]}, title="Excerpt", version="1",
                    policy={"preset": "standard", "contact": "me@copier.example"})
    got = [m for m in owner["client"].check({"kind": "file", "files": [check]})["matches"] if m["stamp"]["id"] == sid]
    assert got and max(RANK[m["band"]] for m in got) == RANK["high"]


@needs_server
def test_a_dry_run_refuses_what_the_registration_would(owner):
    """The seventh review: the dry run answered before the rate check, so it accepted a bundle the registration
    then refused. Every upload checks its files first."""
    from grantstamp.client import RegistryError

    entry = _entry(LUCKY.encode(), "passage.txt", register=True)
    entry["prose"] = {"s": 2, "n": 120, "h": _hex(_kept(2, 30, 31))}
    with pytest.raises(RegistryError) as err:
        owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                 policy={"preset": "standard", "contact": "legal@starfall.example"}, dry_run=True)
    assert err.value.status == 400 and "sampling rate" in str(err.value)


LUCKY = " ".join(_text(5002, 320).split()[:300])   # 85 features, of which 29 survive sampling at 2^-2 (expected 21)


@needs_server
def test_a_lucky_sample_does_not_lift_a_padded_passage(registry, owner):
    count = lambda b: len(filter_layer("prose", prose.fingerprints(b, "x.txt")))   # noqa: E731
    feats = filter_layer("prose", prose.fingerprints(LUCKY.encode(), "x.txt"))
    assert len(feats) == 85 and sum(keep(h, 2) for h in feats) == 29
    rng = random.Random(9)
    filler = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(2000))
    data = next(d for d in ((LUCKY + "\n\n" + filler[:n]).encode() for n in range(0, 2000, 10)) if count(d) >= 104)
    sid = _register(owner, "passage.txt", data)
    essay = (_text(61, 12000) + "\n\n" + LUCKY + "\n\n" + _text(62, 12000)).encode()
    entry = entry_from_bytes(essay, "essay.txt", Options(cap=2048))   # a check this long would be sampled
    assert entry["prose"]["s"] == 2
    for client, worst in ((owner["client"], "low"), (make_client(registry), "none")):
        got = [m for m in client.check({"kind": "file", "files": [entry]})["matches"] if m["stamp"]["id"] == sid]
        assert RANK[max((m["band"] for m in got), key=RANK.get, default="none")] <= RANK[worst]


@needs_server
def test_a_registration_states_only_a_sampling_rate_it_needed(owner):
    """A short text registered at a stated rate of 2^-2 would have every check of a text that quotes it compared at
    that rate, and its 29 kept features counted as 116 (third review). The registry refuses such a layer."""
    from grantstamp.client import RegistryError

    feats = filter_layer("prose", prose.fingerprints(LUCKY.encode(), "x.txt"))
    entry = _entry(LUCKY.encode(), "passage.txt", register=True)
    entry["prose"] = {"s": 2, "n": len(feats), "h": [f"{h:016x}" for h in feats if keep(h, 2)]}
    with pytest.raises(RegistryError) as err:
        owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                 policy={"preset": "standard", "contact": "legal@starfall.example"})
    assert err.value.status == 400 and "sampling rate" in str(err.value)


POEM = "\n".join(f"{w} the {x} of morning light upon the {y} hills" for w, x, y in zip(
    ["Behold", "Beneath", "Before", "Beyond", "Between", "Behind", "Below", "Beside", "Besides", "Betwixt",
     "Across", "Along", "Among", "Around", "Against", "Amid", "Atop", "Within", "Without", "Upon", "Under", "Over"],
    ["slow", "pale", "cold", "bright", "soft", "long", "thin", "deep", "wide", "late", "high", "low", "first",
     "last", "warm", "grey", "gold", "faint", "clear", "still", "keen", "dim"],
    ["far", "near", "green", "brown", "steep", "bare", "lone", "old", "wild", "blue", "dark", "pale", "round",
     "tall", "red", "flat", "white", "black", "high", "cold", "soft", "dim"]))


@needs_server
def test_the_prose_layer_lifts_no_short_passage_whatever_else_matches(registry, owner):
    """A short speech registered with the word-shingles procedure, and a short poem quoted with its line breaks: the
    prose layer counts their own side at most 0.2 in essays that quote them. Whole lines, winnow and owners'
    procedures follow their own rules, as in 0.7.4: a short passage can still claim through them (fourth and fifth
    reviews), which the docs say."""
    from grantstamp import recipes as recipes_mod

    shingles = recipes_mod.STANDARD["word-shingles"]
    bundle = {"kind": "file", "files": [entry_from_bytes(SPEECH.encode(), "speech.txt",
                                                         Options(cap=REF_CAP, recipes=(shingles,)))],
              "recipes": {recipes_mod.digest(shingles): shingles}}
    speech = owner["client"].register(bundle, title="Speech", version="1",
                                      policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]
    poem = _register(owner, "poem.txt", POEM.encode())
    for sid, quoted in ((speech, SPEECH), (poem, POEM)):
        essay = (_text(5, 4000) + "\n\nIt reads:\n\n" + quoted + "\n\n" + _text(6, 12000)).encode()
        entry = entry_from_bytes(essay, "essay.txt", Options(recipes=tuple(owner["client"].recipes())))
        got = [m for m in owner["client"].check({"kind": "file", "files": [entry]})["matches"] if m["stamp"]["id"] == sid]
        assert got and all(m["evidence"]["layers"].get("prose", 0) <= 0.2 for m in got), sid


@needs_server
def test_a_stated_rate_needs_as_many_different_features_as_a_client_keeps(owner):
    """65,536 copies of one feature passed a count of the list (fourth review), and the check covered prose only
    (fifth review). Different features count, in every layer and procedure."""
    from grantstamp.client import RegistryError

    for layer in ("prose", "strings"):
        entry = _entry(LUCKY.encode(), "passage.txt", register=True)
        entry[layer] = {"s": 2, "n": 300000, "h": ["0000000000000001"] * (REF_CAP // 2)}
        with pytest.raises(RegistryError) as err:
            owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                     policy={"preset": "standard", "contact": "legal@starfall.example"})
        assert err.value.status == 400 and "different features" in str(err.value), layer


def test_a_client_that_samples_just_over_the_cap_passes_the_rate_check():
    """A text just over the cap keeps about half its features at the first rate, by chance a few less: 130,930 of
    262,145 in the fifth review's case. Six standard deviations of room let every such client through. The
    registry's floor is the check cap's, since bundles made with it were always taken (sixth review)."""
    from grantstamp.fingerprint.bundle import QUERY_CAP
    from grantstamp.fingerprint.sampling import sampled_floor, sampled_like_a_client

    rng = random.Random(1)
    kept = set()
    while len(kept) < 130930:
        kept.add(rng.getrandbits(63))   # the top bit is zero: kept at rate 1
    assert sampled_floor(REF_CAP) == 129536 and sampled_floor(QUERY_CAP) == 32000
    assert sampled_like_a_client(kept, 1, REF_CAP)
    assert not sampled_like_a_client(list(kept)[:129535], 1, REF_CAP)
    assert sampled_like_a_client(list(kept)[:32000], 1, QUERY_CAP)
    assert not sampled_like_a_client(list(kept)[:31999], 1, QUERY_CAP)
    assert not sampled_like_a_client(list(kept)[:-1] + [1 << 63], 1, REF_CAP)   # one not kept at that rate
    assert sampled_like_a_client([5, 7], 0, REF_CAP)


def _padded_at(rate: int, real: list[int], n: int, seed: int) -> list[str]:
    """real's features kept at rate, and n made-up ones kept there too, as hex."""
    rng = random.Random(seed)
    fake = {rng.getrandbits(64 - rate) for _ in range(n + 64)}
    return [f"{h:016x}" for h in sorted({h for h in real if keep(h, rate)} | set(list(fake)[:n]))]


@needs_server
def test_a_bundle_made_at_the_check_cap_still_registers(owner):
    """Bundles made with the library's default options sample at the check cap, and were always taken; a stamp
    registered that way must also move. The floor is the check cap's (sixth review)."""
    entry = _entry(LUCKY.encode(), "passage.txt", register=True)
    entry["prose"] = {"s": 1, "n": 70000, "h": _padded_at(1, [], 33000, 3)}
    got = owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                   policy={"preset": "standard", "contact": "legal@starfall.example"})
    assert got["stamp"]["id"]


@needs_server
def test_made_up_features_and_a_lucky_rate_do_not_raise_the_checked_share(registry, owner):
    """The sixth review: a short passage registered at a stated rate of 2^-2, padded with 32,000 made-up features
    to meet the floor, kept 29 of its 85 features there, where 21 are expected. An essay that is a third the
    passage then showed a share of about 0.5, high, where 0.35 is true. With little found at the registrant's
    rate, the checked side's share is taken three standard deviations low."""
    feats = filter_layer("prose", prose.fingerprints(LUCKY.encode(), "x.txt"))
    entry = _entry(LUCKY.encode(), "passage.txt", register=True)
    entry["prose"] = {"s": 2, "n": 40000, "h": _padded_at(2, feats, 32000, 4)}
    sid = owner["client"].register({"kind": "file", "files": [entry]}, title="Passage", version="1",
                                   policy={"preset": "standard",
                                           "contact": "legal@starfall.example"})["stamp"]["id"]
    for seed in range(8):
        essay = (_text(300 + seed, 260) + "\n\n" + LUCKY + "\n\n" + _text(400 + seed, 260)).encode()
        for client in (owner["client"], make_client(registry)):
            assert RANK[_band(client, "essay.txt", essay, sid)] <= RANK["medium"], seed


def prose_min_ref() -> int:
    from grantstamp_server import matching

    return matching.PROSE_MIN_REF


@needs_server
@pytest.mark.parametrize("ext", [".cu", ".usf"])
def test_renamed_code_in_a_file_the_client_calls_text_keeps_winnow(registry, owner, ext):
    """Found in review: code with an extension outside CODE_EXTENSIONS is plain text to the client. Winnow still
    counts in full there when strings agree, as in 0.7.4, though both files carry prose."""
    src = "".join(f"__global__ void integrate_{i}(float *positions, const float *velocities, float delta, int count) {{\n"
                  f"    int index = blockIdx.x * blockDim.x + threadIdx.x;\n"
                  f"    if (index < count) {{ positions[index] += velocities[index] * delta * {i + 2}.0f; }}\n"
                  f"    printf(\"integrate step {i} finished for the particle solver\\n\");\n}}\n\n" for i in range(40))
    sid = _register(owner, "solver" + ext, src.encode())
    renamed = src.replace("positions", "p").replace("velocities", "v").replace("delta", "dt").replace("index", "j")
    e = _entry(renamed.encode(), "solver" + ext)
    assert e["kind"] == "text" and "prose" in e
    assert _band(make_client(registry), "solver" + ext, renamed.encode(), sid) == "high"


def test_a_token_answer_never_serves_a_map_of_other_layers(reg, monkeypatch, tmp_path):
    """Found in review: a host serving an older sealed2 map was asked for tokens without prose, failed later, and
    the next host's sealed3 map was read with that answer, so prose dropped out."""
    import time as clock

    from grantstamp_server.nodecheck import check_any

    http = reg["http"]
    policy = note.Policy.parse(http.get("/v1/log/policy").text)
    old = sealmap.LAYERS["sealed2"]
    monkeypatch.setattr(sealmap, "FORMAT", "sealed2")
    monkeypatch.setattr(sealmap, "SIM_LAYERS", old)
    monkeypatch.setattr(nodemap, "MAP_LAYERS", ("exact", *old))
    monkeypatch.setattr(nodemap, "SIM_LAYER_NAMES", old)
    ref = _text(21, 3000)
    _register(reg["owner"], "book.txt", ref.encode())
    first = reg["maps"].refresh(force=True)
    copy_dir = tmp_path / "mirror"
    got = mirror.pull(mirror.Source("http://testserver/log", http=http), copy_dir, policy, registry="http://testserver")
    assert first["format"] == "sealed2" and got.get("map_generation") == first["generation"]
    monkeypatch.undo()                                                          # the registry moves to 0.7.5
    assert reg["maps"].refresh(force=True)["format"] == "sealed3"
    copy = {"kind": "file", "files": [_entry(textwrap.fill(ref.lower(), 50).encode(), "copy.txt")]}
    here = (mirror.Source("http://testserver/log", http=http), mirror.Source("http://testserver", http=http))
    alone = node_check(copy, "port", registry="http://testserver", log=here[0], hosts=here[1], policy=policy,
                       http=http, use_last_seen=False)
    stale = (mirror.Source(str(copy_dir), http=http), mirror.Source(str(copy_dir), http=http))
    both = check_any(copy, "port", registry="http://testserver", candidates=[stale, here], policy=policy, http=http,
                     use_last_seen=False, max_age=1, now=int(clock.time()) + 5)
    assert alone["verdict"]["band"] == "high" and both["verdict"]["band"] == "high"
