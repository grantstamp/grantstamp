"""0.7.9: what a file says about whose it is, for the owner's report (grantstamp.hints). A hint only asks a question, so
these tests are about two things: a holder that is named is found, and a file that names nobody gives nothing."""

import struct
import time
import zipfile
import zlib

import pytest

import pubtools as P
from grantstamp import hints as H
from grantstamp.fingerprint import Options, fingerprint
from grantstamp.fingerprint.bundle import DEFAULT_EXCLUDES, entry_from_bytes


# ---------------------------------------------------------------- copyright lines
@pytest.mark.parametrize(
    "line, names",
    [
        ("// Copyright (c) 2019 Lior Halphon", ["Lior Halphon"]),
        ("# Copyright 2005-2014 Simon Howard", ["Simon Howard"]),
        ("/* Copyright (C) 1999 - 2005, Id Software, Inc. */", ["Id Software Inc"]),
        (
            "Copyright (C) 1993-2012 id Software LLC, a ZeniMax Media company.",
            ["id Software LLC", "ZeniMax Media company"],
        ),
        ("Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.", ["Daniel Stenberg"]),  # no year
        ("Copyright (c) ppy Pty Ltd <contact@ppy.sh>. Licensed under the MIT Licence.", ["ppy Pty Ltd"]),
        ("Copyright The Mbed TLS Contributors", ["Mbed TLS Contributors"]),
        ("// Copyright 2015 The Prometheus Authors. All rights reserved.", ["Prometheus Authors"]),
        ("Copyright(C) 1998 John E. Bossom", ["John E. Bossom"]),  # an initial ends no sentence
        ("Copyright (C) 2003-2008 T. Zachary Laine <what@gmail.com>", ["T. Zachary Laine"]),
        ("SPDX-FileCopyrightText: 2024 Christina S\u00f8rensen", ["Christina S\u00f8rensen"]),
        ("Font data copyright Google 2012", ["Google"]),
        ("(c) 2005 Chris Danford, Glenn Maynard", ["Chris Danford", "Glenn Maynard"]),
        ("copyright &copy; 2000-2014 Xiph.Org</p></td>", ["Xiph.Org"]),
        ("  <Copyright>Copyright \u00a9 2009-2016 MonoGame Team</Copyright>", ["MonoGame Team"]),
        ("copyright = u'2012, Ivan Sagalaev'", ["Ivan Sagalaev"]),
        ("Copyright (C) 2005  Roland BROCHARD                    *", ["Roland BROCHARD"]),
        ("Copyright (c) 2002-2024 D2X Project", ["D2X Project"]),
        ("Copyright (c) 2012-2016 Ann Bolt, Tom Rey under GNU GPL v3.0+", ["Ann Bolt", "Tom Rey"]),
        ("Copyright (C) [dates of first publication] Silicon Graphics, Inc.", ["Silicon Graphics Inc"]),
        ("Copyright 2012 [Ann Bolt](https://example.org/ann), [CC-BY 3.0: By](https://example.org)", ["Ann Bolt"]),
        ("Font Awesome (c) 2012 Dave Gandy \u2014 CC BY 3.0", ["Dave Gandy"]),
        ("copyright \u00a9 AJ Kelly, Midiman, shakesoda (referred to as", ["AJ Kelly", "Midiman", "shakesoda"]),
        # no year, and the word or the sign alone before a name
        (" * (c) Ann Bolt <ann@example.org>", ["Ann Bolt"]),
        ("/* Vertical centering, (c) Bo Chen, 2 lines */", ["Bo Chen"]),
        ("/*! Copyright jQuery Foundation and other contributors */", ["jQuery Foundation and other contributors"]),
        ("(c) The Chromium Authors", ["Chromium Authors"]),
        ("# Copyright (c) fd developers", ["fd developers"]),  # small letters, and still a name
        ("// Copyright (c) 2018 Tom \"Butch\" Wesley", ["Tom Butch Wesley"]),
        ("// Copyright 2019 Foo Games, LLC and Bar Works, Inc.", ["Foo Games LLC and Bar Works Inc"]),
        ("\x1b[32m// Copyright 2020 Ann Bolt\x1b[0m", ["Ann Bolt"]),
    ],
)
def test_a_copyright_line_names_its_holder(line, names):
    assert H.names_in_text(line.encode()) == names


@pytest.mark.parametrize(
    "line",
    [
        "The above copyright notice and this permission notice shall be included in all copies",
        "Copyright & License Information",
        "copyright notice in zlib.h",
        "COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\"",
        "static int max(int a, int b, int (c)) { return (c); }",
        "Copyright (C) YEAR THE PACKAGE'S COPYRIGHT HOLDER",
        "Copyright [yyyy] [name of copyright owner]",
        "Copyright 2015 the original author or authors.",
        "Copyright (c) 2019 Your Name",
        "Copyright (c) 2021",
        "(c) 2001-2004",
        "a plain sentence with no such line",
        "Subject to the Copyright Grant above",
        "copyright: true",
        "copyright = 'S', summary = 'S', description = 'S', release = 'S', license = 'S',",
        "const copyright = readFileSync('./LICENSE')",
        "Vollst\u00e4ndige Copyright- und Lizenzdetails finden Sie hier",
        "call(a, b, (c) => c.name)",
        "for (const c of (c)) Foo.Bar(c)",
        "// see (c) Bolt and others for what this means",
        "Copyright holders may ask for years or later",
        "Copyright (c) 2020 com.example",
        'LTEXT "Copyright (C) 1997",IDC_STATIC,1,2',
        "",
    ],
)
def test_a_line_that_names_nobody_gives_nothing(line):
    assert H.names_in_text(line.encode()) == []


def test_a_year_or_a_mark_between_two_names_parts_them():
    """A fork names whoever made the file first beside itself. The two were read as one name (0.7.9)."""
    for line, names in (
        ("// Copyright (c) 2010 Jane Maker, 2024 Ada Novak", ["Jane Maker", "Ada Novak"]),
        ("// Copyright (c) 2010 Jane Maker 2024 Ada Novak", ["Jane Maker", "Ada Novak"]),
        ("Original Work Copyright (c) 2016 Matthias Kay, Modified Work Copyright (c) 2018 Dale Hu",
         ["Matthias Kay", "Dale Hu"]),
        ("(c) 2020 Ann Bolt and Bo Chen from 2020 onwards", ["Ann Bolt and Bo Chen from onwards"]),
        ("Copyright 1994, 2010 Blue Corp. and others", ["Blue Corp"]),
        ("Copyright (C) 2001, 2002, 2003 by Foo Bar, Inc. 2005", ["Foo Bar Inc"]),
    ):
        assert H.names_in_text(line.encode()) == names, line


def test_the_author_in_the_comment_that_grants_a_licence_is_its_holder():
    """A small library often has no copyright line. An author line alone names people of the project itself. In the
    lab's 151 projects, 194 more files name their maker so, all of them rightly (0.7.9)."""
    for text, names in (
        ("/**\n * termynal.js\n *\n * @author Ines Bo <ines@b.eu>\n * @license MIT\n */\ncode()", ["Ines Bo"]),
        ("#!/bin/sh\n# Author: Bo Chen\n# License: MIT\n", ["Bo Chen"]),
        ("<!--\n  Written by: Ann Bolt, Cy Diaz\n  released under the GPL\n-->\n<b>", ["Ann Bolt", "Cy Diaz"]),
        ('"""A tool.\n\nAuthor: Bo Chen\nMIT License\n"""\nimport os', ["Bo Chen"]),
        ("/* Copyright 2020 Ann Bolt\n * @author Bo Chen\n * @license MIT */", ["Ann Bolt"]),
        ("# Author: Bo Chen\nimport os\n# License: MIT\n", []),
        ("/* @author Bo Chen */\ncode()\n/* licensed under MIT */", []),
        ("/* @author Bo Chen */\n", []),
        ("Author: Bo Chen\nLicense: MIT\n", []),
        ("/* @author\n * @license MIT */", []),
    ):
        assert H.names_in_text(text.encode()) == names, text
    assert H.read(b"// @author Bo Chen\n// @license MIT\n", "code")["line"] == "@author Bo Chen"


def test_a_holder_on_the_next_line_is_found():
    box = (
        b"/*  Copyright 1996-2018 by                                       */\n"
        b"/*  David Turner, Robert Wilhelm, and Werner Lemberg.            */\n"
    )
    assert H.names_in_text(box) == ["David Turner", "Robert Wilhelm", "Werner Lemberg"]
    assert H.names_in_text(b"# Copyright 2020\n# notice of nothing in particular\n") == []


def test_a_text_is_read_in_its_encoding_and_no_further_than_its_start():
    line = "Copyright \u00a9 2010 \u00c9mile Dubois"
    for raw in (line.encode(), line.encode("cp1252"), line.encode("utf-16"), b"\xef\xbb\xbf" + line.encode()):
        assert H.names_in_text(raw) == ["\u00c9mile Dubois"]
    cut = (line + "\n" + "x" * 5000).encode() + "\u00e9".encode()[:1]  # the head ends inside a character
    assert H.names_in_text(cut) == ["\u00c9mile Dubois"]
    far = b"\n" * (H.HEAD + 10) + line.encode()
    assert H.read(far, "text") == {}
    assert H.read(line.encode(), "text") == {"names": ["\u00c9mile Dubois"], "line": line}


def test_a_text_is_shown_to_its_owner_by_the_line_that_names_someone_or_by_its_first_words():
    for text, line in (
        ("#!/bin/sh\n# build it\n#\n# Copyright 2020 Ann Bolt <a@b.eu>\n", "Copyright 2020 Ann Bolt <a@b.eu>"),
        ("#!/bin/sh\n\n# Copied from https://help.example/\nset -e\n", "Copied from https://help.example/"),
        ("/**\n * (c) 2019 Tom Wesley\n */", "(c) 2019 Tom Wesley"),
        ("/*! normalize.css v8.0.1 | MIT License */", "normalize.css v8.0.1 | MIT License"),
        ("Copyright 1996-2018 by\n  Ann Bolt\n", "Copyright 1996-2018 by"),
        ("<!-- Copyright 2020 Ann Bolt -->", "Copyright 2020 Ann Bolt"),
        ("a\x07 word\x1b[31m and " + "x" * 300, "a word and " + "x" * 106 + "..."),
        ("1,2,3\n4,5,6\n", ""),
    ):
        assert H.read(text.encode(), "text").get("line", "") == line, text[:40]


def test_names_from_a_file_are_cut_and_carry_no_control_characters():
    """The names are shown at a terminal and to agents, and they are whatever a file says."""
    raw = b"\x1b[31m# Copyright 2020 Ann\x07 Bolt\x1b[0m\n# Copyright 2021 " + b"Very Long " * 30 + b"\n"
    got = H.names_in_text(raw)
    assert got[0] == "Ann Bolt" and all(len(n) <= H.MAX_NAME and n.isprintable() for n in got)
    many = "\n".join(f"Copyright 2020 Person{chr(65 + i)} Smith" for i in range(20))
    assert len(H.names_in_text(many.encode())) == H.MAX_NAMES
    assert H.tidy("a\u202eb\u200bc\nd") == "a b c d" and len(H.tidy("x" * 500)) == H.MAX_NAME


def test_one_name_in_several_spellings_is_one():
    for a, b in (
        ("Valve Corporation", "VALVE"),
        ("The Foo Authors", "foo contributors"),
        ("Id Software, Inc.", "id Software LLC"),
        ("Free Software Foundation, Inc.", "the Free Software Foundation"),
        ("D2X Project", "d2x"),
        ("Valve L.L.C", "Valve LLC"),
        ("Foo S.A.", "Foo SA"),
        ("Foo, L.L.C.", "foo"),
    ):
        assert H.name_key(a) == H.name_key(b) != ""
    assert H.name_key("Google") != H.name_key("Google DeepMind")
    for nobody in (
        "the original author or authors",
        "various contributors",
        "The Project Team",
        "Inc.",
        "",
        "2020",
        "-",
    ):
        assert H.name_key(nobody) == ""


def test_the_first_comment_of_a_script_or_a_style_can_name_its_library():
    for text, name in (
        ("/*! normalize.css v8.0.1 | MIT License | github.com/necolas/normalize.css */\nhtml{}", "normalize.css"),
        ("/**!\n * Sortable 1.15.6\n * @license MIT\n */\nvar a;", "Sortable"),
        ("/*!\n * clipboard.js v2.0.4\n * https://zenorocha.github.io\n * Licensed MIT */", "clipboard.js"),
    ):
        assert H.names_in_text(text.encode()) == [name], text
    for text in (
        "/* level 1.2 of the game */\nvar a;",  # no licence, so it says no more than what the file is about
        "body { margin: 0 }\n/*! normalize.css v8.0.1 | MIT */",  # not at the start
        "/*! Tool v2 */",
    ):
        assert H.names_in_text(text.encode()) == [], text
    # a copyright line says more than the comment
    both = "/*! autosize 4.0.2\n license: MIT\n Copyright 2018 Jack Moore */"
    assert H.names_in_text(both.encode()) == ["Jack Moore"]


def test_no_text_makes_the_search_for_names_slow():
    """One odd line hung the command before 0.7.9's review: a pattern that repeats can try every way to cut a line."""
    words = "and |(c) |Copyright |Foo |of the |a, |(|[|\"|- |2020 |@|. |/*!".split("|")
    words += ["Author: ", "* @license MIT\n", "# ", "(c) a\n"]
    start = time.monotonic()
    for w in words:
        for head in ("Copyright 2020 ", "(c) ", "/*! ", "# License: MIT\n# Author: ", ""):
            H.names_in_text((head + w * (H.HEAD // len(w))).encode())
            H.names_in_licence((head + w * (H.LONG // len(w))).encode())
    for path in ("a/" * 4000 + "x.c", "x" * 9000 + ".pak", "jquery" + "-min" * 2000 + ".jsx", "." * 5000):
        H.engine_of(path), H.place_of(path), H.is_package("a.zip", [path]), H.everyday(path), H.java_maker(path)
    H.is_package("a" * 1000 + "-1.1" * 100_000 + ".tar.gz"), H.in_licences("licence/" * 20_000)
    assert time.monotonic() - start < 10


# ---------------------------------------------------------------- Windows programs
def _field(name: str, value: str) -> bytes:
    """One text of a version block, as Windows keeps it."""
    key, text = name.encode("utf-16-le") + b"\0\0", value.encode("utf-16-le") + b"\0\0"
    pad = b"\0" * (-(6 + len(key)) % 4)
    whole = 6 + len(key) + len(pad) + len(text)
    return struct.pack("<3H", whole, len(value) + 1, 1) + key + pad + text + b"\0" * (-whole % 4)


def program(**fields: str) -> bytes:
    """A 64-bit Windows program with one section, which holds its version block as the resources."""
    block = b"\0" * 16 + b"".join(_field(k, v) for k, v in fields.items())
    pe = bytearray(P.minimal_pe())
    at, optional = 0x80, 240
    struct.pack_into("<H", pe, at + 6, 1)  # one section
    struct.pack_into("<H", pe, at + 20, optional)
    struct.pack_into("<II", pe, at + 24 + 112 + 16, 0x1000, len(block))  # the resources: address and size
    start = at + 24 + optional + 40
    section = b".rsrc\0\0\0" + struct.pack("<4I", len(block), 0x1000, len(block), start) + b"\0" * 16
    return bytes(pe[: at + 24 + optional]) + section + block


def test_a_windows_program_names_its_company_and_holder():
    dll = program(
        CompanyName="Autodesk, Inc.",
        LegalCopyright="Copyright (C) 2019 Autodesk, Inc. and others",
        FileDescription="FBX",
    )
    assert H.read(dll, "pe") == {"names": ["Autodesk Inc"]}
    qt = program(CompanyName="The Qt Company Ltd.", LegalCopyright="\u00a9 2021 Digia Plc")
    assert H.read(qt, "pe") == {"names": ["Qt Company Ltd", "Digia Plc"]}
    assert H.read(program(FileDescription="a tool"), "pe") == {}
    assert H.read(P.minimal_pe(b"no resources " * 90), "pe") == {}
    for cut in range(0, len(dll), 37):  # a file that breaks off says nothing
        H.read(dll[:cut], "pe")


# ---------------------------------------------------------------- fonts
def font(names: dict[int, str], kind: str = "ttf") -> bytes:
    """A font that holds its table of names and nothing else."""
    text = b"".join(v.encode("utf-16-be") for v in names.values())
    table, at = struct.pack(">3H", 0, len(names), 6 + 12 * len(names)), 0
    for k, v in names.items():
        table += struct.pack(">6H", 3, 1, 0x409, k, 2 * len(v), at)
        at += 2 * len(v)
    table += text
    if kind == "woff":
        packed = min(zlib.compress(table), table, key=len)  # as WOFF 1.0 says, section 5
        head = b"wOFF\0\1\0\0" + struct.pack(">IHHIHHIIIII", 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        return head + struct.pack(">4s4I", b"name", len(head) + 20, len(packed), len(table), 0) + packed
    start = 16 if kind == "ttc" else 0
    head = (
        (b"ttcf" + struct.pack(">3I", 0x10000, 1, start) if start else b"")
        + b"\0\1\0\0"
        + struct.pack(">4H", 1, 0, 0, 0)
    )
    return head + struct.pack(">4s3I", b"name", 0, len(head) + 16, len(table)) + table


@pytest.mark.parametrize("kind", ["ttf", "ttc", "woff"])
def test_a_font_names_its_holder_or_its_maker(kind):
    said = {0: "Copyright 2011 Google Inc. All Rights Reserved.", 8: "Christian Robertson"}
    assert H.read(font(said, kind), "binary") == {"names": ["Google Inc"]}
    maker = {1: "Roboto", 8: "Monotype Imaging, Inc."}
    assert H.read(font(maker, kind), "binary") == {"names": ["Monotype Imaging Inc"]}
    assert H.read(font({9: "Vernon Adams"}, kind), "binary") == {"names": ["Vernon Adams"]}
    assert H.read(font({1: "Roboto"}, kind), "binary") == {"font": True}  # few projects draw their own
    whole = font({0: "Copyright 2011 Google Inc."}, kind)
    for cut in range(len(whole)):  # a file that breaks off says nothing
        H.read(whole[:cut], "binary")


def eot(inner: bytes, flags: int = 0) -> bytes:
    """An old web font (EOT), with a TrueType font in it as it is, or with each byte turned as its format says."""
    if flags & 0x10000000:
        inner = bytes(b ^ 0x50 for b in inner)
    head = struct.pack("<4I", 36 + 10 + len(inner), len(inner), 0x20001, flags) + b"\0" * 18 + b"LP"
    return head + b"\0" * 10 + inner


def test_web_fonts_are_read_where_they_can_be_and_asked_about_where_not():
    inner = font({0: "Copyright 2012 Dave Gandy"})
    for flags in (0, 0x10000000):
        assert H.read(eot(inner, flags), "binary") == {"names": ["Dave Gandy"]}
    assert H.read(eot(inner, 0x4), "binary") == {"font": True}  # compressed
    assert H.read(b"wOF2" + b"\0" * 100, "binary") == {"font": True}  # Brotli, which Python does not come with
    assert H.read(b"\0" * 200, "binary") == {} and H.read(b"wOF", "binary") == {}
    for cut in range(0, len(eot(inner)), 7):
        H.read(eot(inner)[:cut], "binary")


# ---------------------------------------------------------------- names of files, and their folders
def test_the_parts_of_an_engine_are_known_by_name():
    for path in (
        "locales/en-US.pak",
        "bin/locales/pt-BR.pak",
        "chrome_100_percent.pak",
        "app/v8_context_snapshot.bin",
        "snapshot_blob.bin",
        "resources.pak",
        "libEGL.dll",
        "x/qtwebengine_locales/de.pak",
    ):
        assert H.engine_of(path) == "Chromium", path
    for path in ("translations/qtbase_de.qm", "qt_fr.qm", "app/translations/qt_help_zh_TW.qm"):
        assert H.engine_of(path) == "Qt", path
    for path, name in (
        ("gradlew.bat", "Gradle"),
        ("android/gradle/wrapper/gradle-wrapper.jar", "Gradle"),
        (".mvn/wrapper/maven-wrapper.properties", "Maven"),
        ("build-aux/config.guess", "the GNU build tools"),
        ("app/src/main/java/org/libsdl/app/SDLActivity.java", "SDL"),
        ("Assets/TextMesh Pro/Fonts/a.ttf", "TextMesh Pro"),
        ("js/jquery-3.6.0.min.js", "jQuery"),
        ("css/images/ui-icons_ffffff_256x240.png", "jQuery"),
        ("css/images/ui-bg_flat_75_ffffff_40x100.png", "jQuery"),
        ("css/bootstrap.min.css", "Bootstrap"),
    ):
        assert H.engine_of(path) == name, path
    for path in (
        "locales/en.json",
        "levels/level1.pak",
        "src/libegl.c",
        "game_100_percent.pak",
        "my_qt_notes.txt",
        "js/jquery-plugin-of-ours.js",
        "bootstrap.py",
        "src/bootstrap.js.map",
        "x" * 3000 + "/gradlew",
    ):
        assert H.engine_of(path) == "", path


def test_a_folder_for_other_peoples_code_is_known_by_name():
    for path, place in (
        ("third_party/zlib/inflate.c", "third_party"),
        ("src/vendor/a/b.js", "src/vendor"),
        ("a/3rdparty/x.h", "a/3rdparty"),
        ("lib/site-packages/six.py", "lib/site-packages"),
        ("ios/Pods/x/a.m", "ios/Pods"),
        ("deps/lua/lua.c", "deps"),
        ("game.zip!/deps/lua/lua.c", "game.zip!/deps"),
        ("game.zip!/vendor/a.c", "game.zip!/vendor"),
    ):
        assert H.place_of(path) == place, path
    for path in (
        "src/main.py",
        "vendors.txt",
        "external.c",
        "mytool-1.0.whl!/mytool/a.py",
        "assets.zip!/level.json",
        "thirdparty.md",
        "src/deps/solver.py",  # deeper down, a project's own code
        "levels/pods/a.lua",
    ):
        assert H.place_of(path) == "", path


def test_a_package_is_known_by_its_name_or_by_what_lies_in_it():
    for archive, members in (
        ("six-1.0.whl", []),
        ("libs/guava.JAR", ["META-INF/MANIFEST.MF"]),
        ("six-1.0.tar.gz", ["six-1.0/PKG-INFO", "six-1.0/six.py"]),
        ("lib.zip", ["package.json", "index.js"]),
        ("lib.zip", ["lib-master/composer.json"]),
        ("app/libs/camera.aar", []),
        ("vendor-src/six-1.16.0.tar.gz", []),
        ("foo_v2.0-src.7z", []),
        ("npm/left-pad.tgz", []),
    ):
        assert H.is_package(archive, members), archive
    for archive, members in (
        ("art.zip", ["a.png", "b.png"]),
        ("mod.zip", ["data/levels/package.json"]),  # deep in it, it is a part of what somebody put together
        ("a.tar.gz", ["x" * 5000]),
        ("notes.txt", []),
        ("data.tar.gz", []),
        ("levels-2.tar.gz", []),
        ("1.2.tar.gz", []),
        ("game-1.0.zip", ["game.exe"]),  # it is opened, so what lies in it speaks
    ):
        assert not H.is_package(archive, members), archive


def test_a_folder_with_an_everyday_name_says_nothing_of_whose_it_is():
    for folder in ("src", "a/lib", "android-project", "unit_tests", "Misc", ".ci", "x86", "MyGame-android", "UI", ""):
        assert H.everyday(folder), folder
    for folder in ("tests/unity", "src/libircclient", "fcgi-2.4.0", "ZipArchive", "pack.zip!", "renderer2", "SDL"):
        assert not H.everyday(folder), folder


def test_a_java_package_is_named_by_whoever_makes_it():
    for path, maker in (
        ("org/apache/tools/ant/Main.class", "org.apache"),
        ("BOOT-INF/classes/com/foo/App.class", "com.foo"),
        ("META-INF/versions/9/org/foo/App.class", "org.foo"),
        ("build/classes/kotlin/main/com/foo/App.class", "com.foo"),
        ("kotlin/Unit.class", "kotlin"),
        ("javax/annotation/Nullable.class", "javax"),
        ("a/b/c.class", ""),  # packed, so that it says nothing
        ("a.class", ""),
        ("META-INF/x.class", ""),
    ):
        assert H.java_maker(path) == maker, path


def test_the_text_of_a_licence_is_known_by_its_folder():
    for path in ("LICENSES/LGPL-3.0-only.txt", "conf/license/Academic Free License v3.0", "a/licences/MIT"):
        assert H.in_licences(path), path
    for path in ("internal/licenses/licenses.go", "licenses.txt", "licenses/deep/a.txt", "src/a.txt", "licenses/a.svg"):
        assert not H.in_licences(path), path


# ---------------------------------------------------------------- licences
MIT = """The MIT License (MIT)

Copyright (c) 2015 Tom Wesley

Permission is hereby granted, free of charge, to any person obtaining a copy ...
The above copyright notice and this permission notice shall be included in all copies.
"""
GPL = """GNU GENERAL PUBLIC LICENSE
 Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
 Everyone is permitted to copy and distribute verbatim copies, to convey them, and gives no warranty.
"Copyright" also means copyright-like laws that apply to other kinds of works.
  the party's obligations under article 11 of the WIPO copyright treaty adopted on 20 December 1996, or
  similar laws. Those thus making or running the covered works for you must do so exclusively on your behalf.
"""


def test_a_licence_names_who_granted_it_and_not_who_wrote_its_text():
    assert H.names_in_licence(MIT.encode()) == ["Tom Wesley"]
    assert H.names_in_licence(GPL.encode()) == []
    assert H.names_in_licence(("Copyright (C) 2010-2024 Ann Bolt\n" + GPL).encode()) == ["Ann Bolt"]
    assert H.names_in_licence(b"Copyright (c) Microsoft Corporation.\n\nMIT License") == ["Microsoft Corporation"]
    assert H.names_in_licence(b"  Copyright [yyyy] [name of copyright owner]\n") == []
    assert H.names_in_licence(b"More considerations for licensors: copyright 2020 says the wiki\n") == []


def test_which_files_are_the_licence_of_their_folder():
    for name in (
        "LICENSE",
        "LICENSE.md",
        "license.txt",
        "LICENCE",
        "COPYING",
        "COPYING.LESSER",
        "LICENSE-MIT",
        "Copyright",
    ):
        assert H.is_licence(name, "addons/gut"), name
    for name, folder in (
        ("LICENSE", "docs/licenses"),
        ("LICENSE-zlib", "legal"),
        ("license.go", "x"),
        ("copyright.svg", "x"),
        ("licenses.json", "x"),
        ("NOTICE", "x"),
        ("licensing", "x"),
        ("sublicense.txt", "x"),
    ):
        assert not H.is_licence(name, folder), name


def test_the_readme_of_a_folder_can_hold_its_licence(tmp_path):
    for path, text in {
        "README.md": "# The project\n\nCopyright (c) 2020 Bo Chen\n",       # the project's own is no licence of it
        "main.py": "x = 1\n",
        "mock/README.md": "# Mock\n" + "Words. " * 3000 + "\n## License\n\nCopyright (c) 2018 Tom Wesley\n\nPermission",
        "mock/a.rb": "x = 1\n",
        "docs/readme.txt": "What copyright means: (c) 2018 is a sign.\n",
        "docs/b.rb": "x = 1\n",
    }.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    files = {e["path"]: e.get("local", {}).get("licence") for e in fingerprint(tmp_path, Options(hints=True))["files"]}
    assert files["mock/a.rb"] == {"of": "mock", "names": ["Tom Wesley"]}
    assert files["main.py"] is files["docs/b.rb"] is None
    assert [H.licence_size(*x) for x in (("README.md", ""), ("README", "a"), ("readme.go", "a"), ("LICENSE", ""),
                                         ("readme2.md", "a"))] == [0, H.LONG, 0, H.LONG, 0]


def test_each_file_knows_the_licence_nearest_to_it(tmp_path):
    for path, text in {
        "LICENSE": MIT.replace("Tom Wesley", "Moon Harbor"),
        "main.py": "x = 1\n",
        "addons/gut/LICENSE.md": MIT,
        "addons/gut/gut.gd": "extends Node\n",
        "addons/gut/deep/a.gd": "extends Node\n",
        "addons/own.gd": "extends Node\n",
        "lib/COPYING": GPL,
        "lib/z.py": "y = 2\n",
        "lib/deep/LICENSE": GPL,
        "lib/deep/z.py": "y = 3\n",
        "docs/LICENSE": "The same as in the folder above.\n",
        "docs/a.md": "# A\n",
    }.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    b = fingerprint(tmp_path, Options(hints=True))
    assert {e["path"]: e["local"]["licence"] for e in b["files"]} == {
        "main.py": {"of": "", "names": ["Moon Harbor"]},
        "addons/own.gd": {"of": "", "names": ["Moon Harbor"]},
        "docs/a.md": {"of": "", "names": ["Moon Harbor"]},   # a line that says where the licence is, is none
        "lib/z.py": {"of": "lib", "names": []},              # one of its own, though it names nobody
        "lib/deep/z.py": {"of": "lib", "names": []},         # and the same again
        "addons/gut/gut.gd": {"of": "addons/gut", "names": ["Tom Wesley"]},
        "addons/gut/deep/a.gd": {"of": "addons/gut", "names": ["Tom Wesley"]},
    }


def test_the_text_of_a_licence_is_told_from_a_page_about_licences():
    grant = "Permission is hereby granted to anybody, without warranty of any kind. No one is liable. " * 5
    text = H.licence_text(grant.encode())
    assert text and text == H.licence_text(("Copyright (c) 2020 Ann Bolt\n" + grant.upper()).encode())
    assert text != H.licence_text((grant + "And no redistribution.").encode())
    for other in ("#!/bin/sh\n" + grant, "See ../LICENSE.\n",
                  "Our tool complies with the software licenses of its dependencies. This page says how. " * 9):
        assert H.licence_text(other.encode()) == ""
    # whom it is from can stand in a sentence, and at the end of a long one
    assert H.names_in_licence(b"This software is copyright (c) 2013 by Ann Bolt.\n") == ["Ann Bolt"]
    assert H.names_in_licence(b"Copyright (C) 19yy  <name of author>\n") == []
    assert H.names_in_licence(b"   Copyright [yyyy] [name of copyright owner]\n") == []


# ---------------------------------------------------------------- beside a fingerprint
def test_a_fingerprint_notes_what_files_say_only_when_asked(tmp_path):
    (tmp_path / "a.py").write_text("# Copyright 2020 Ann Bolt\n" + "x = 1\n" * 400)
    (tmp_path / "SDL2.dll").write_bytes(b"x" * 2000)
    (tmp_path / "LICENSE").write_text("MIT\n" * 300)
    assert "local" not in fingerprint(tmp_path, Options())["files"][0]
    opts = Options(hints=True, known=DEFAULT_EXCLUDES)
    b = fingerprint(tmp_path, opts)
    assert [(e["path"], e.get("local")) for e in b["files"]] == [
        ("a.py", {"names": ["Ann Bolt"], "line": "Copyright 2020 Ann Bolt"})]
    assert opts.known_paths == ["SDL2.dll"] and b["stats"]["excluded"] == 2  # and the licence, as before


def test_what_lies_in_an_archive_is_looked_at_as_what_lies_beside_it(tmp_path):
    inner = {
        "lib/LICENSE": MIT,
        "lib/z.py": "y = 2\n" * 400,
        "lib/SDL2.dll": "x" * 2000,
        "own.py": "# Copyright 2020 Ann Bolt\n" + "x = 1\n" * 400,
    }
    with zipfile.ZipFile(tmp_path / "game.zip", "w") as z:
        for path, text in inner.items():
            z.writestr(path, text)
    for workers in (1, 2):  # what a worker finds comes back as well
        b = fingerprint(tmp_path, Options(hints=True, known=DEFAULT_EXCLUDES, workers=workers))
        got = {e["path"]: e.get("local", {}) for e in b["files"]}
        licence = {"of": "game.zip!/lib", "names": ["Tom Wesley"]}
        assert got["game.zip!/lib/z.py"] == {"licence": licence}
        assert got["game.zip!/lib/SDL2.dll"] == {"part": True, "licence": licence}
        assert got["game.zip!/own.py"]["names"] == ["Ann Bolt"]
    alone = fingerprint(tmp_path / "game.zip", Options(hints=True, known=DEFAULT_EXCLUDES))
    assert {e["path"]: e.get("local", {}) for e in alone["files"]} == got


def test_a_program_signed_in_the_old_way_names_its_signer():
    ca = P.Authority()
    plain, (key, cert) = P.minimal_pe(b"tool " * 600), ca.issue("Starfall Studio, Inc.")
    old = P.sign_pe(plain, key, cert, [ca.mid], "sha1")
    assert entry_from_bytes(old, "a.dll", Options(hints=True))["local"] == {"old_signer": "Starfall Studio, Inc."}
    assert "local" not in entry_from_bytes(plain, "a.dll", Options(hints=True))
