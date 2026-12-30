"""0.7.9: what a file says about whose it is, for the owner's report (grantstamp.hints). A hint only asks a question, so
these tests are about two things: a holder that is named is found, and a file that names nobody gives nothing."""

import shutil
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
        ("# Redistribution and use in source and binary forms, with or without\n# Author: Bo Chen\n", ["Bo Chen"]),
        ("/* Drops\n * by Ann Bolt\n * Permission to use, copy, modify, and distribute this */", ["Ann Bolt"]),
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


def test_a_text_is_read_in_its_encoding():
    line = "Copyright \u00a9 2010 \u00c9mile Dubois"
    for raw in (line.encode(), line.encode("cp1252"), line.encode("utf-16"), b"\xef\xbb\xbf" + line.encode()):
        assert H.names_in_text(raw) == ["\u00c9mile Dubois"]
    cut = (line + "\n" + "x" * 5000).encode() + "\u00e9".encode()[:1]  # the head ends inside a character
    assert H.names_in_text(cut) == ["\u00c9mile Dubois"]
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
    words += ["Author: ", "* @license MIT\n", "# ", "(c) a\n", "'copyright' => '", "This file is part of ", "a.b.c. - "]
    words += ["Licensed to the ", "{{ year "]
    start = time.monotonic()
    for w in words:
        for head in ("Copyright 2020 ", "(c) ", "/*! ", "# License: MIT\n# Author: ", ""):
            H.names_in_text((head + w * (H.HEAD // len(w))).encode())
            H.names_in_licence((head + w * (H.LONG // len(w))).encode())
    for path in ("a/" * 4000 + "x.c", "x" * 9000 + ".pak", "jquery" + "-min" * 2000 + ".jsx", "." * 5000):
        H.engine_of(path), H.place_of(path), H.is_package("a.zip", [path]), H.everyday(path), H.java_maker(path)
        H.source_of(path), H.is_main(path)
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
    assert files["mock/a.rb"] == {"of": "mock", "names": ["Tom Wesley"], "in": "README.md"}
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
        "main.py": {"of": "", "names": ["Moon Harbor"], "in": "LICENSE"},
        "addons/own.gd": {"of": "", "names": ["Moon Harbor"], "in": "LICENSE"},
        # a line that says where the licence is, is none
        "docs/a.md": {"of": "", "names": ["Moon Harbor"], "in": "LICENSE"},
        "lib/z.py": {"of": "lib", "names": [], "in": "COPYING"},              # one of its own, though it names nobody
        "lib/deep/z.py": {"of": "lib", "names": [], "in": "COPYING"},         # and the same again
        "addons/gut/gut.gd": {"of": "addons/gut", "names": ["Tom Wesley"], "in": "LICENSE.md"},
        "addons/gut/deep/a.gd": {"of": "addons/gut", "names": ["Tom Wesley"], "in": "LICENSE.md"},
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
        licence = {"of": "game.zip!/lib", "names": ["Tom Wesley"], "in": "LICENSE"}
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


# ---------------------------------------------------------------- after the second first-time tester
def test_a_notice_past_the_start_of_a_file_names_its_holder():
    """Lua and stb end with theirs, and what esbuild puts together does too. Only the first 8 KiB were read."""
    far = b"int f(int c) { return toupper(c); }\n" * 400
    lua = far + b"/*\n* Copyright (C) 1994-2015 Lua.org, PUC-Rio.\n*\n* Permission is hereby granted, free of\n*/\n"
    assert H.read(lua, "code") == {
        "names": ["Lua.org", "PUC-Rio"], "line": "Copyright (C) 1994-2015 Lua.org, PUC-Rio."}
    stb = (b"// stb_image, public domain\n" + far
           + b"/*\nALTERNATIVE A - MIT License\nCopyright (c) 2017 Sean Barrett\n*/")
    assert H.read(stb, "code")["names"] == ["Sean Barrett"]
    # in the middle too, and in one long line. What stands at the start comes first, with the line that says it
    both = (b"// Copyright 2015 Ann Bolt\n" + far
            + b"// Adapted from Bo's code (copyright 2026 Bo Chen, MIT license)\n" + far)
    assert H.read(both, "code") == {"names": ["Ann Bolt", "Bo Chen"], "line": "Copyright 2015 Ann Bolt", "lines": {
        "Bo Chen": "Adapted from Bo's code (copyright 2026 Bo Chen, MIT license)"}}
    built = b"var a=1;" * 2000 + b"/*! tabs v2 | (c) 2013 Cy Diaz | MIT */" + b"var b=2;" * 2000
    assert H.read(built, "code")["names"] == ["Cy Diaz"]
    more = b"/* a */f('(c) 2011 Bo Chen');/*! (c) 2014 Gus Hart */f('(c) 2012 Bo Chen');/*! (c) 2015 Ida Jones */"
    assert H.read(built + more, "code")["names"] == ["Cy Diaz", "Gus Hart", "Ida Jones"]
    assert "names" not in H.read(far + b"/* 2010 */ f('(c) 2011 x');\nFoo Works;\n", "code")
    below = b"/* Copyright 1996-2018 by\n   Di Evans and Ed Fox. */\n"
    assert H.read(far + below, "code")["names"] == ["Di Evans and Ed Fox"]
    for text in (b'if (line == "Copyright (C) 1999 Foo Works") skip();\n',         # what a program looks for or prints
                 b'  "sources": ["// Copyright (C) 2016 Bo Chen"]\n',
                 b"// a name like Copyright Bo, with no year, says too little here\n",
                 b"toupper(c) 2019\n", b"var a=1;" * 100 + b"Copyright (c) 2013 Cy Diaz;" + b"var b=2;" * 100):
        assert "names" not in H.read(far + text + far, "code"), text
    # the licence of a README stands at its end, and so does the foot of a page
    page = b"words of a manual, line by line\n" * 400
    assert H.read(page + b"Copyright 2017 Donne Martin\n", "text")["names"] == ["Donne Martin"]
    assert "names" not in H.read(page + b"The copyright of 2017 belongs to Somebody Else, they say.\n", "text")


def test_reading_past_the_start_takes_little_time():
    for line in (b"/* Copyright (c) 2010 Ann Bolt */\n", b"copyright ", b"// (c) 2010 ", b"/*", b"(c) a b 2010 ",
                 b"\xa9 " * 9, b"/* (c) 2010 Ann Bolt */"):
        text = b"x\n" * H.HEAD + line * (4_000_000 // len(line))
        start = time.monotonic()
        H.read(text, "code")
        assert time.monotonic() - start < 3, line


def test_a_file_that_says_where_its_notice_stands_is_whose_that_file_is(tmp_path):
    """"See Copyright Notice in lua.h" stands in 57 of Lua's 59 files, and nobody was asked about them."""
    notice = "/* Copyright (C) 1994-2015 Lua.org, PUC-Rio. */\n"
    files = {"lib/lua/lua.h": notice, "lib/lua/lapi.c": "/*\n** Lua API\n** See Copyright Notice in lua.h\n*/\n",
             "old/lua.h": "/* Copyright 1990 Ed Fox */\n", "lib/lua/sub/x.c": "/* see copyright notice in LUA.H */\n",
             "png/png.h": "/* Copyright (c) 2018 Cosmin Truta */\n",
             "png/pngread.c": "/* For conditions of use, see the disclaimer\n * and license in png.h */\n",
             "dist/a.js": "/*! For license information please see a.js.LICENSE.txt */\nx()\n",
             "dist/a.js.LICENSE.txt": "/*! Copyright 2016 Twitter, Inc. */\n",
             "own/lua.c": "// Copyright 2020 Moon Harbor. See copyright notice in lua.h\n",
             "own/b.c": "// see copyright notice in nowhere.h\n", "own/c.h": "// see the notice in c.h\n",
             "own/d.c": "// licensed, see https://example.org/license.html\n"}
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    got = {e["path"]: e.get("local") or {} for e in fingerprint(tmp_path, Options(hints=True))["files"]}
    assert {p: x["names"] for p, x in got.items() if "names" in x} == {
        "lib/lua/lua.h": ["Lua.org", "PUC-Rio"], "lib/lua/lapi.c": ["Lua.org", "PUC-Rio"], "old/lua.h": ["Ed Fox"],
        "lib/lua/sub/x.c": ["Lua.org", "PUC-Rio"], "png/png.h": ["Cosmin Truta"], "png/pngread.c": ["Cosmin Truta"],
        "dist/a.js": ["Twitter Inc"], "dist/a.js.LICENSE.txt": ["Twitter Inc"], "own/lua.c": ["Moon Harbor"]}
    assert got["lib/lua/lapi.c"]["line"] == "See Copyright Notice in lua.h"
    assert not any("see" in x for x in got.values())


def test_the_file_of_an_add_on_says_who_made_it(tmp_path):
    for name, text, maker in (
        ("plugin.cfg", '[plugin]\nname="Talk"\nauthor="Ada, Bo & more!"\n', "Ada, Bo & more!"),
        ("Cam.uplugin", '{"FriendlyName": "Cam", "CreatedBy": "Epic Games, Inc."}', "Epic Games, Inc."),
        ("package.json", '{"name": "com.foo.bar", "unity": "2021.3", "author": {"email": "a@b", "name": "Foo Works"}}',
         "Foo Works"),
        ("package.json", '{"name": "com.foo.bar", "unity": "2021.3", "author": "Bo Chen"}', "Bo Chen"),
        ("package.json", '{"name": "a.b.c", "unity": "2021.3", "author": "Bo Chen <b@c.example> (https://c.example)"}',
         "Bo Chen"),
        ("package.json", '{"name": "com.unity.timeline", "unity": "2019.3"}', "com.unity"),
        ("package.json", '{"name": "left-pad", "author": "Bo Chen"}', ""),          # npm's: mostly the project's own
        ("plugin.cfg", 'author="Your Name"\n', ""), ("plugin.cfg", "author=\n", ""), ("plugin.cfg", "", "")):
        assert H.maker_of(name, text.encode()) == maker, (name, text)
    assert H.addon_size("plugin.cfg", "addons/talk") and not H.addon_size("plugin.cfg", "") \
        and not H.addon_size("my-plugin.cfg", "a")
    files = {"addons/talk/plugin.cfg": 'author="Ada"\n', "addons/talk/a.gd": "x", "addons/talk/in/LICENSE":
             "Copyright 2020 Bo Chen\n", "addons/talk/in/b.gd": "y", "addons/talk/c.gd": "# Copyright 2020 Cy Diaz\n",
             "own.gd": "z", "LICENSE": "Copyright 2020 Moon Harbor\n"}
    with zipfile.ZipFile(tmp_path / "game.zip", "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    (tmp_path / "game").mkdir()
    zipfile.ZipFile(tmp_path / "game.zip").extractall(tmp_path / "game")
    for root, start in (("game", ""), ("game.zip", "game.zip!/")):
        got = {e["path"].removeprefix(start): e.get("local") or {}
               for e in fingerprint(tmp_path / root, Options(hints=True))["files"]}
        made = {"of": (start + "addons/talk"), "names": ["Ada"], "in": "plugin.cfg"}
        assert got["addons/talk/a.gd"]["maker"] == made and "licence" not in got["addons/talk/a.gd"]
        inner = got["addons/talk/in/b.gd"]
        assert inner["licence"]["names"] == ["Bo Chen"] and "maker" not in inner
        assert got["own.gd"]["licence"]["names"] == ["Moon Harbor"] and got["addons/talk/c.gd"]["names"] == ["Cy Diaz"]


def _png(*chunks: tuple[bytes, bytes]) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + b"".join(struct.pack(">I4s", len(d), t) + d + b"\0\0\0\0" for t, d in (
        (b"IHDR", b"\0" * 13), *chunks, (b"IDAT", b"\1" * 40), (b"IEND", b"")))


def _exif(tag: int, text: bytes, order: str = "<") -> bytes:
    head = (b"II" if order == "<" else b"MM") + struct.pack(order + "HI", 42, 8) + struct.pack(order + "H", 1)
    return head + struct.pack(order + "HHII", tag, 2, len(text) + 1, 26) + b"\0\0\0\0" + text + b"\0"


def _id3(version: int, *frames: tuple[bytes, bytes]) -> bytes:
    def size(n: int) -> bytes:
        if version == 2:
            return n.to_bytes(3, "big")
        return bytes((n >> 7 * k) & 127 for k in (3, 2, 1, 0)) if version == 4 else n.to_bytes(4, "big")
    body = b"".join(t + size(len(d)) + (b"" if version == 2 else b"\0\0") + d for t, d in frames)
    long = bytes((len(body) >> 7 * k) & 127 for k in (3, 2, 1, 0))
    return b"ID3" + bytes([version, 0, 0]) + long + body + b"\xff\xfb" * 99


def _sound(kind: bytes, *said: bytes) -> bytes:
    fields = b"".join(struct.pack("<I", len(x)) + x for x in said)
    return kind + b"\0" * 30 + struct.pack("<I", len(said)) + fields + b"\1" * 99


def _wav(field: bytes, text: bytes) -> bytes:
    info = b"INFO" + struct.pack("<4sI", field, len(text)) + text + b"\0" * (len(text) & 1)
    parts = struct.pack("<4sI", b"fmt ", 16) + b"\0" * 16 + struct.pack("<4sI", b"LIST", len(info)) + info
    return b"RIFF" + struct.pack("<I", 4 + len(parts)) + b"WAVE" + parts


XMP = b"<x:xmpmeta><dc:creator><rdf:Seq><rdf:li>Ann Bolt</rdf:li></rdf:Seq></dc:creator></x:xmpmeta>"


@pytest.mark.parametrize("data, names, line", [
    (_png((b"tEXt", b"Author\0Ann Bolt")), ["Ann Bolt"], "artist: Ann Bolt"),
    (_png((b"tEXt", b"Copyright\0(c) 2019 Bo Chen")), ["Bo Chen"], "copyright: (c) 2019 Bo Chen"),
    (_png((b"zTXt", b"Author\0\0" + zlib.compress(b"Ann Bolt"))), ["Ann Bolt"], "artist: Ann Bolt"),
    (_png((b"iTXt", b"Author\0\0\0en\0\0Ann B\xc3\xb6lt")), ["Ann B\u00f6lt"], "artist: Ann B\u00f6lt"),
    (_png((b"iTXt", b"XML:com.adobe.xmp\0\1\0\0\0" + zlib.compress(XMP))), ["Ann Bolt"], "artist: Ann Bolt"),
    (_png((b"eXIf", _exif(0x8298, b"2020 Cy Diaz"))), ["Cy Diaz"], "copyright: 2020 Cy Diaz"),
    (_png((b"tEXt", b"Software\0Paint 3"), (b"tEXt", b"Comment\0by Ann Bolt")), [], ""),
    (b"\xff\xd8\xff\xe1" + struct.pack(">H", 2 + 6 + 41) + b"Exif\0\0" + _exif(0x013B, b"Di Evans, Bonn", ">")
     + b"\xff\xd9", ["Di Evans", "Bonn"], "artist: Di Evans, Bonn"),
    (b"\xff\xd8\xff\xe1" + struct.pack(">H", 2 + len(XMP)) + XMP + b"\xff\xd9", ["Ann Bolt"], "artist: Ann Bolt"),
    (_id3(3, (b"TIT2", b"\0Song"), (b"TPE1", b"\0Zane Little")), ["Zane Little"], "artist: Zane Little"),
    (_id3(4, (b"TPE1", b"\3Zo\xc3\xab Little\0"), (b"TCOP", b"\1" + "2020 Foo Works".encode("utf-16"))),
     ["Zo\u00eb Little", "Foo Works"], "artist: Zo\u00eb Little"),
    (_id3(2, (b"TP1", b"\0Zane Little")), ["Zane Little"], "artist: Zane Little"),
    (_sound(b"OggS", b"TITLE=chop", b"ARTIST=Kenney"), ["Kenney"], "artist: Kenney"),
    (_sound(b"fLaC", b"artist=Kenney", b"COPYRIGHT=(c) 2010 Foo Works"), ["Kenney", "Foo Works"], "artist: Kenney"),
    (_wav(b"IART", b"Ann Bolt"), ["Ann Bolt"], "artist: Ann Bolt"), (_wav(b"ISFT", b"Paint 3"), [], ""),
    (b"glTF" + b"\2\0\0\0" * 4 + b'{"asset": {"copyright": "2017 (c) Damaged Helmet Works"}}', ["Damaged Helmet Works"],
     "copyright: 2017 (c) Damaged Helmet Works"),
    (b"8BPS" + b"\0" * 90 + XMP, ["Ann Bolt"], "artist: Ann Bolt"), (b"II*\0" + _exif(0x013B, b"Ann Bolt")[4:],
                                                                     ["Ann Bolt"], "artist: Ann Bolt"),
    # a tool that puts itself there, with its version, and what a tool puts where nobody typed a name
    (_png((b"tEXt", b"Author\0Matplotlib v3.11.2, https://matplotlib.org/")), [], ""),
    (_id3(3, (b"TPE1", b"\0Unknown Artist")), [], ""), (_sound(b"OggS", b"ARTIST="), [], ""),
])
def test_a_picture_or_a_sound_can_say_who_made_it(data, names, line):
    kind = entry_from_bytes(data, "x.bin")["kind"]
    assert H.names_in_media(data) == (names, line)
    assert H.read(data, kind if kind in ("image", "binary") else "binary") == (
        {"names": names, "line": line} if names else {})


def test_a_drawing_in_svg_says_it_too_and_a_damaged_picture_says_nothing():
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><metadata><dc:creator><cc:Agent>' \
          b"<dc:title>Lapo Calamandrei</dc:title></cc:Agent></dc:creator>" \
          b"<dc:rights>Copyright 2010 Bo Chen</dc:rights></metadata><g/></svg>"
    assert H.read(svg, "code")["names"] == ["Bo Chen", "Lapo Calamandrei"]
    assert "names" not in H.read(svg.replace(b"Lapo Calamandrei", b"").replace(b"Copyright 2010 Bo Chen", b""), "code")
    whole = [_png((b"tEXt", b"Author\0Ann Bolt")), _png((b"zTXt", b"Author\0\0\1\2\3")), _id3(4, (b"TPE1", b"\0A B")),
             _wav(b"IART", b"Ann Bolt"), _sound(b"OggS", b"ARTIST=Kenney"), _exif(0x013B, b"Ann Bolt")]
    for data in whole:
        for cut in range(0, len(data), 3):
            H.read(data[:cut], "image")
            H.read(data[:cut] + b"\xff" * 40, "binary")
    start = time.monotonic()
    for data in (b"\x89PNG\r\n\x1a\n" + b"\0" * 3_000_000, b"RIFF\0\0\0\0WAVE" + b"\0" * 3_000_000,
                 b"ID3\4\0\0\x7f\x7f\x7f\x7f" + b"A\0" * 1_500_000, b"OggS" + b"\1\0\0\0ARTIST=" * 200_000,
                 b"\xff\xd8" + b"\xff\xe1\0\2" * 700_000, b"8BPS" + b"<dc:creator>" * 200_000):
        H.read(data, "image")
    assert time.monotonic() - start < 5


def test_an_author_with_no_licence_is_told_apart():
    text = b"/**\n * Moon theme.\n * Author: Achim Staebler\n */\na { }\n"
    assert H.read(text, "code") == {"author": ["Achim Staebler"], "line": "Author: Achim Staebler"}
    style = b"/* Monokai style - ported by Luigi Maselli - http://grigio.org */\n"
    assert H.read(style, "code")["author"] == ["Luigi Maselli"]
    assert H.read(b"# written by hand in 2010\n", "code") == {"line": "written by hand in 2010"}
    md5 = b"/*\n * This code was\n * written by Colin Plumb in 1993, no copyright is claimed.\n" \
          b" * This code is in the public domain.\n */\n"
    assert H.read(md5, "code")["names"] == ["Colin Plumb"]
    assert H.read(text.replace(b"Moon", b"MIT license. Moon"), "code")["names"] == ["Achim Staebler"]


@pytest.mark.parametrize("line, names", [
    ("Copyright (c) 2022 Kobalte Contributors \u2014 MIT License", ["Kobalte Contributors"]),
    ("Copyright (c) 2012 Bar Works, BSD-3-Clause license", ["Bar Works"]), ("Copyright 1987 by MIT", ["MIT"]),
    ("Copyright 2000 VA Linux Systems, Inc., Sunnyvale, California.", ["VA Linux Systems Inc"]),
    ("Copyright (c) 2007-2008 Tungsten Graphics, Inc., Cedar Park, TX., USA", ["Tungsten Graphics Inc"]),
    ("Copyright (c) 2011 Zynga Inc., San Francisco, CA 94103", ["Zynga Inc"]),
    ("Copyright (c) 2010 Washington Post", ["Washington Post"]),
    ("Copyright (C) 1991-2, RSA Data Security, Inc. Created 1991. All rights", ["RSA Data Security Inc"]),
    ("Copyright 2010, created by Bo Chen", ["Bo Chen"]),
    ("<QPM:ReleaseCopyright>No License</QPM:ReleaseCopyright>", []), ("Copyright: no", []),
    ("Copyright 2020-CURRENT Rafael Lima, Carlos Silva.", ["Rafael Lima", "Carlos Silva"]),
    ("Copyright \u00a9 2010 Tom \u201cButch\u201d Wesley", ["Tom Butch Wesley"]),
    ("Copyright 2013 Kenney \u201cKenney Pixel\u201d is a trademark", ["Kenney"]),
    ("Copyright 2013 by Iwan Gabovitch, multi-licensed under Creative Commons Attribution", ["Iwan Gabovitch"]),
    ("Copyright (c) 2015 Ann Bolt. Dual-licensed MIT and GPL", ["Ann Bolt"]),
    ("Copyright 2010 Foo Works, modified by Bo Chen", ["Foo Works", "Bo Chen"]),
    ("Copyright 2012 Md. Touhidur Rahman", ["Md. Touhidur Rahman"]),
    ("Copyright (C) @CURRENT_YEAR@ Lite XL Team", ["Lite XL Team"]), ("Copyright (c) ${year} ${author}", []),
    ("Copyright &copy; {currentYear} The Cheerio contributors", ["Cheerio contributors"]),
    ("Copyright (c) {{ year }} Foo Works", ["Foo Works"]), ("Copyright (c) [year] [full name]", []),
    ("Copyright &copy; {{ year }} Contributors to <a href='https://foo.example'>Foo</a>", []),
    ("Copyright: Copyleft 2012 :-)", []), ("Copyright 2010 Public Domain", []), ("Copyright 2019 CC BY-SA", []),
    ("Copyright 2019 CC Attribution-ShareAlike", []), ("Copyright 2012 CC Byrne", ["CC Byrne"]),
])
def test_a_town_and_a_licence_are_no_holders(line, names):
    assert H.names_in_text(line.encode()) == names


def test_a_font_made_on_a_mac_is_read_in_its_own_letters():
    table = "Copyright Kenney 2012\u201cKenney Pixel\u201d".encode("mac-roman")
    names = struct.pack(">3H", 0, 1, 18) + struct.pack(">6H", 1, 0, 0, 0, len(table), 0) + table
    data = b"\0\1\0\0" + struct.pack(">4H", 1, 0, 0, 0) + struct.pack(">4s3I", b"name", 0, 28, len(names)) + names
    assert H.names_in_font(data) == ["Kenney"]


def test_folders_for_libraries_and_add_ons_are_known_by_name():
    games = {"", "game"}
    for path, place in (("code/zlib-1.2.11/a.c", "code/zlib-1.2.11"),
                        ("a/Farseer Physics Engine 3.5/x.cs", "a/Farseer Physics Engine 3.5"),
                        ("mad-0.15.1b/a.c", "mad-0.15.1b"), ("opus-1.3.1-stripped/a.c", "opus-1.3.1-stripped"),
                        ("addons/x/a.gd", "addons"), ("game/addons/x/a.gd", "game/addons"), ("src/addons/x/a.gd", ""),
                        ("Assets/Plugins/X/a.dll", "Assets/Plugins"), ("src/Plugins/a.c", ""),
                        ("docs/v1.2/a.md", ""), ("docs/1.2.3/a.md", ""), ("0.14.0_to_1.0.0_mdx/a", ""),
                        ("win-x64/a", ""),
                        ("x.zip!/game-1.2/a.c", "")):          # an archive of a release has one such folder
        assert H.place_of(path, games) == place, path
    assert H.place_of("game-1.2/src/a.c", (), "game-1.2/") == "" and H.place_of("addons/x/a.py") == ""
    start = time.monotonic()
    H.place_of("a-1.1" * 390 + "/x"), H.place_of("a " * 990 + "/x"), H.made_from("a.meta" * 300)
    assert time.monotonic() - start < 1


def test_what_a_tool_made_from_a_file_is_known_by_its_name():
    assert [H.made_from(p) for p in ("art/b.png.meta", "b.PNG.import", "x.gd.uid", "a.js.map", "kit.meta", "robots.txt",
                                     ".meta", "metadata")] == ["art/b.png", "b.PNG", "x.gd", "a.js", "kit", "", "", ""]


# ---------------------------------------------------------------- after the third first-time tester
@pytest.mark.parametrize("line, names", [
    # what something called copyright says, and not that word in another language
    ("__copyright__ = 'Bo Chen'", ["Bo Chen"]), ('"copyright" => "Foo Works",', ["Foo Works"]),
    ('<string name="app_copyright">Urheberrecht \u00a9 Kenny Root</string>', ["Kenny Root"]),
    ('"copyright": "Urheberrecht (c) 2019 Ann Bolt"', ["Ann Bolt"]),
    ("'copyright' => 'Urheberrecht (c) 2019 Ann Bolt'", ["Ann Bolt"]),
    ("Copyright 2020 Todor Petrov", ["Todor Petrov"]), ("Copyright 2020 TODO: who", []),
    ("<copyright>Phan An \u00a9 2024</copyright>", ["Phan An"]),   # but where the name stands before the sign
    ("'copyright': " * 30 + "'Ann Bolt'", ["Ann Bolt"]),
    # what a build puts the year in for
    ("Copyright (C) @CURRENT_YEAR@ Lite XL Team", ["Lite XL Team"]),
    ('// Copyright (c) 2010 "Cowboy" Ben Alman', ["Cowboy Ben Alman"]),
    ("Copyright (c) 2010 for foo.js: by Ann Bolt", ["Ann Bolt"]),
    ("Copyright (c) 1993 Colin Plumb in", ["Colin Plumb"]), ("Copyright 2020 the", []),
    ("Copyright 2013-2020 Ann Bolt - bolt.example.com | @annbolt", ["Ann Bolt"]), ("(c) 2020 Xiph.Org", ["Xiph.Org"]),
    ("Copyright (C) 1994-2008 Lua.org, PUC-Rio", ["Lua.org", "PUC-Rio"]), ("(c) 2020 - foo.example", ["foo.example"]),
    ("Copyright (C) 1994-2008 PUC-Rio, Lua.org", ["PUC-Rio", "Lua.org"]), ("(c) 2020 Your Name - foo.example", []),
    # words of notices, and names that begin as they do
    ("Copyright URL", []), ("Copyright links", []), ("Copyright my own", []), ("Copyright Grant of Rights", []),
    ("Copyright Grant Skinner", ["Grant Skinner"]), ("copyright = \"Will McGugan\"", ["Will McGugan"]),
    ("Copyright Will be granted", []), ("Copyright 2010 Please keep this", []), ("Copyright 2010 GPL3", []),
])
def test_words_of_notices_and_of_other_languages_are_no_names(line, names):
    assert H.names_in_text(line.encode()) == names


def test_whom_a_file_was_given_to_or_what_it_is_part_of_counts_when_it_names_nobody_else():
    """Nothing in them says whose they are, it said of files that begin with the notice of the Apache foundation."""
    for text, names in (
        ("/*\n * Licensed to the Apache Software Foundation (ASF) under one or more\n * agreements", ["Apache Software "
                                                                                                    "Foundation"]),
        ("// Licensed to the .NET Foundation under one or more agreements.\n", [".NET Foundation"]),
        ("# This file is part of beets.\n#\n# beets is free software\n", ["beets"]),
        ("#  This file is part of Headphones.\n", ["Headphones"]),
        ("/* This file is part of the Moon Harbor package.\n", ["Moon Harbor"]),
        ("/* This file is part of the KDE libraries */", ["KDE libraries"]),
        (" * THIS FILE IS PART OF THE OggVorbis SOFTWARE CODEC SOURCE CODE.   *\n", ["OggVorbis"]),
        (" * This file is part of the Independent JPEG Group's software.\n", ["Independent JPEG Group"]),
        ("# This file is part of beets.\n# Copyright 2016, Adrian Sampson.\n", ["Adrian Sampson"]),
        ("/* This file is part of the test suite. */", []), ("// This file is part of the project.", []),
        ("// This module is part of a set of tools\n", []), ("// This file is part of <http://foo.example>", []),
        ("// This code is part of our pipeline\n", []),
    ):
        assert H.names_in_text(text.encode()) == names, text
    assert H.read(b"# Tool.\n# This file is part of beets.\n", "code")["line"] == "This file is part of beets."


def test_a_blank_line_ends_no_comment_that_marks_each_line():
    for text, names in (
        ("# Foo\n#\n\n# @author Ann Bolt\n# @license MIT\n", ["Ann Bolt"]),
        ("/**\n * Foo\n\n * @author Ann Bolt\n * @license MIT */", ["Ann Bolt"]),
        ("# Foo\ncode()\n# Author: Bo Chen\n# License: MIT\n", []),
        ("# Author: Bo Chen\n#\n# See the terms of the GNU General Public License\n", ["Bo Chen"]),
    ):
        assert H.names_in_text(text.encode()) == names, text


def test_which_licences_at_the_top_are_the_projects_own():
    """LICENSE-PLUGINS was about TIFF and WebP, and whoever made those was taken for the owner of the project."""
    for names, own in (
        (["LICENSE", "LICENSE-PLUGINS", "LICENSE-MIT", "LICENSE-GPL-3.0"], {"LICENSE"}),
        (["LICENSE-MIT", "LICENSE-APACHE", "LICENSE-THIRD-PARTY.txt"], {"LICENSE-MIT", "LICENSE-APACHE"}),
        (["COPYING", "UNLICENSE", "LICENSE-MIT"], {"COPYING", "UNLICENSE"}), (["license.md"], {"license.md"}),
        (["LICENSE-CODE", "LICENSE-logo.md"], set()), (["LICENCE_3rdparty"], set()), ([], set()),
    ):
        assert H.own_licences(names) == own, names


def test_the_licences_at_the_top_that_are_no_own_ones_are_noted_beside(tmp_path):
    def nearest(**files):
        shutil.rmtree(tmp_path / "p", ignore_errors=True)
        for path, text in {"a.py": "x = 1\n", **files}.items():
            path = tmp_path / "p" / path.replace("__", "/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        files = fingerprint(tmp_path / "p", Options(hints=True))["files"]
        return next(e for e in files if e["path"] == "a.py").get("local", {}).get("licence")
    own, bolt = MIT.replace("Tom Wesley", "Moon Harbor"), MIT.replace("Tom Wesley", "Ann Bolt")
    assert nearest(LICENSE=own) == {"of": "", "names": ["Moon Harbor"], "in": "LICENSE"}
    assert nearest(LICENSE=own, **{"LICENSE-PLUGINS": MIT}) == {
        "of": "", "names": ["Moon Harbor"], "in": "LICENSE", "also": ["Tom Wesley"]}
    # one that says which others count names nobody itself
    assert nearest(COPYING="Dual-licensed, see the others.\n", **{"LICENSE-MIT": MIT}) == {
        "of": "", "names": [], "in": "COPYING", "also": ["Tom Wesley"]}
    assert nearest(**{"LICENSE-LOGO": MIT}) == {"of": "", "names": [], "in": "", "also": ["Tom Wesley"]}
    # what stands behind the project's own text is about its parts
    assert nearest(LICENSE=own + "\n" + MIT + "\n" + bolt) == {
        "of": "", "names": ["Moon Harbor"], "in": "LICENSE", "also": ["Tom Wesley", "Ann Bolt"]}
    # in a folder, all of them are about what lies there
    assert nearest(**{"a.py": "x = 1\n", "LICENSE": own}) and [
        e["local"]["licence"] for e in fingerprint(_tree(tmp_path / "q", {
            "lib/z.py": "y = 2\n", "lib/LICENSE": own + "\n" + MIT, "lib/LICENSE-MORE": bolt}),
            Options(hints=True))["files"]] == [
        {"of": "lib", "names": ["Moon Harbor", "Tom Wesley", "Ann Bolt"], "in": "LICENSE"}]
    # a licence that names somebody is the one to look into
    two = fingerprint(_tree(tmp_path / "r", {"lib/z.py": "y = 2\n", "lib/COPYING": GPL, "lib/LICENSE": MIT}),
                      Options(hints=True))["files"]
    assert [e["local"]["licence"] for e in two] == [{"of": "lib", "names": ["Tom Wesley"], "in": "LICENSE"}]
    # an archive in a project has a top too. One there about something else is no licence of the archive
    for inner, licence in (
        ({"LICENSE": own, "LICENSE-LOGO": MIT}, {"of": "x.zip!", "names": ["Moon Harbor"], "in": "LICENSE",
                                                 "also": ["Tom Wesley"]}),
        ({"LICENSE-LOGO": MIT}, None),
    ):
        root = _tree(tmp_path / f"z{len(inner)}", {"b.py": "z = 3\n"})
        with zipfile.ZipFile(root / "x.zip", "w") as z:
            for path, text in {"a.py": "x = 1\n", **inner}.items():
                z.writestr(path, text)
        got = {e["path"]: e.get("local", {}).get("licence") for e in fingerprint(root, Options(hints=True))["files"]}
        assert got == {"b.py": None, "x.zip": None, "x.zip!/a.py": licence}


def _tree(root, files):
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    return root


def test_where_a_picture_or_a_sound_is_from_is_known_by_its_name():
    """38 pictures in a theme for blogs were called "unsplash-gallery-image-1.jpg" and so on, and nobody was asked."""
    for path, source in (
        ("assets/unsplash-gallery-image-1.jpg", "Unsplash"), ("img/ann-bolt-aBcDeF-unsplash.jpg", "Unsplash"),
        ("snd/174027__robinhood76__door.wav", "Freesound"), ("art/kenney_ui-pack/red.png", "Kenney"),
        ("Assets/PolyHaven/rock.glb", "Poly Haven"), ("img/shutterstock_123456.jpg", "Shutterstock"),
        ("img/AdobeStock_12.jpeg", "Adobe Stock"), ("fonts/font-awesome/fa.woff2", "Font Awesome"),
        ("img/unsplash.png", ""), ("icons/unsplash-logo.svg", ""),           # a logo, and one that is drawn in code
        ("src/unsplash/client.py", ""), ("docs/unsplash.md", ""), ("img/splash.png", ""), ("img/kenneys.png", ""),
        ("a/" * 1100 + "unsplash-a-b.png", ""),
    ):
        assert H.source_of(path) == source, path


def test_a_file_that_stands_for_its_folder():
    for path in ("oauthlib/__init__.py", "a/tinyxml2/tinyxml2.cpp", "lib/zstd-1.5/zstd.h", "x/index.js", "x/index.mts",
                 "crate/mod.rs", "src/lib.rs", "Lua/lua54.c"):
        assert H.is_main(path), path
    for path in ("__init__.py", "oauthlib/common.py", "a/index.html", "a/.a", "tinyxml2.cpp"):
        assert not H.is_main(path), path


# ---------------------------------------------------------------- after the fourth first-time tester
def test_a_first_comment_is_found_past_what_has_to_stand_before_it():
    """Of files of PHP, Python and CSS that give their author and a licence, it said that no name was found in them."""
    php = "<?php\n/**\n * SimplePie\n *\n * @author Ryan Parman\n * @license BSD License\n */\nclass X {}\n"
    strict = "<?php\ndeclare(strict_types=1);\n\nnamespace A;\n\n/**\n * Author: Ann Bolt\n * License: MIT\n */"
    css = "/* stylelint-disable */\n/*! normalize.css v8.0.1 | MIT License | github.com/a/normalize.css */\nhtml {"
    page = '<?xml version="1.0"?>\n<!-- Author: Ann Bolt\n     Licensed under the MIT licence -->\n<a/>\n'
    for text, names in ((php, ["Ryan Parman"]), (strict, ["Ann Bolt"]), (css, ["normalize.css"]), (page, ["Ann Bolt"]),
                        ('@charset "UTF-8";\n/* Author: Ann Bolt. MIT license */\n', ["Ann Bolt"]),
                        ("/* eslint-disable */\n/* Author: Ann Bolt. MIT license */\n", ["Ann Bolt"]),
                        ("'use strict';\n/* Author: Ann Bolt. MIT license */\n", ["Ann Bolt"])):
        assert H.read(text.encode(), "code").get("names") == names, text
    # and past nothing else
    for line in ("x = 1;", "/* eslint-disable */ x;"):
        assert "names" not in H.read(f"{line}\n/* Author: Ann Bolt. MIT license */".encode(), "code"), line


def test_who_wrote_a_work_is_said_in_several_ways():
    zlib = "/*\nOriginal code by Lee Thomason (www.example.com)\n\nPermission is granted to anyone to use it\n*/\n"
    given = "/*  Written in 2018 by David Blackman and Sebastiano Vigna (v@acm.example)\n\nTo the extent possible " \
            "under law, the author has dedicated all rights to the public domain worldwide. */\n"
    for text, names in (
        (zlib, ["Lee Thomason"]), (given, ["David Blackman and Sebastiano Vigna"]),
        ("# Original author: Bo Chen\n# License: MIT\n", ["Bo Chen"]),
        ("# Original by Bo Chen\n# License: MIT\n", ["Bo Chen"]),
        ("# Originally written by Bo Chen\n# License: MIT\n", ["Bo Chen"]),
        ("# Developed by Bo Chen\n# License: MIT\n", ["Bo Chen"]),
        ("# Written in 2016-2018 by Bo Chen\n# License: MIT\n", ["Bo Chen"]),
    ):
        assert H.read(text.encode(), "code").get("names") == names, text
        alone = H.read(text.replace("License: MIT", "").encode(), "code")
        assert "License" not in text or "names" not in alone and alone["author"] == names, text


def test_every_author_that_a_file_gives_is_read():
    """It read the first alone. So a file of the owner's and of somebody else was the owner's without a question."""
    two = "/**\n * @author Ryan Parman\n * @author Sam Sneddon\n * @license BSD\n */\n"
    assert H.read(two.encode(), "code") == {
        "names": ["Ryan Parman", "Sam Sneddon"], "line": "@author Ryan Parman",
        "lines": {"Sam Sneddon": "@author Sam Sneddon"}}
    for text in ("__author__ = ['Ann Bolt', 'Bo Chen']\n", '__author__ = ("Ann Bolt", "Bo Chen")  # both\n',
                 "__author__ = [\n    'Ann Bolt',\n    \"Bo Chen (bo@x.example)\",\n]\nx = ['Cy Diaz']\n",
                 "__author__ = ['Ann Bolt',\n              'Bo Chen']   # and more\nx = 'Cy Diaz'\n"):
        assert H.read(text.encode(), "code")["author"] == ["Ann Bolt", "Bo Chen"], text
        assert H.read(f"{text}__license__ = 'MIT'\n".encode(), "code")["names"] == ["Ann Bolt", "Bo Chen"], text
    assert H.read(b"__author__ = [\n    'Ann Bolt',\n]\n", "code")["line"] == "__author__ = [ 'Ann Bolt',"
    assert "author" not in H.read(b"__author__ = AUTHOR\n", "code")
    # and beside a holder, whom it does not repeat
    both = b"# Copyright 2026 Ann Bolt\n# Author: ann bolt\n# Author: Bo Chen\n"
    assert H.read(both, "code") == {"names": ["Ann Bolt"], "line": "Copyright 2026 Ann Bolt", "author": ["Bo Chen"]}
    # who wrote it counts before who made something for it
    text = b"/* Drawn by Ann Bolt\n * Author: Bo Chen\n * License: MIT */\n"
    assert H.read(text, "code")["names"] == ["Bo Chen"]


LIST = """# ------------------
# Authors
# -------
#
#  * Ann Bolt <ann@bolt.example>
#  * Bo CHEN <https://chen.example>
#
# ------------------
# Cy Diaz
"""


@pytest.mark.parametrize("text, names", [
    (LIST, ["Ann Bolt", "Bo CHEN"]), (LIST.replace("Authors", "Original author:"), ["Ann Bolt", "Bo CHEN"]),
    ("# Authors:\n# 1. Ann Bolt\n# 2. Bo Chen\n", ["Ann Bolt", "Bo Chen"]),
    ("/*\n * Author\n *   Ann Bolt\n */", ["Ann Bolt"]), ('"""A tool.\n\nAuthors:\n    Ann Bolt\n"""\n', ["Ann Bolt"]),
    ("/**\n * SoftSerial by Ann Bolt\n *\n * It reads.\n */", ["Ann Bolt"]), ("# by Ann Bolt\n", ["Ann Bolt"]),
    ("# cargo completion\n# By Ann Bolt. Based on that by Bo Chen, http://chen.example\n", ["Ann Bolt"]),
    ("// Hotkeys Plugin by John van der Berg - https://x.example\n", ["John van der Berg"]),
    ("/*\n * @author  ann bolt\n */", ["ann bolt"]), ("/** @author ann bolt <a@bolt.example> */", ["ann bolt"]),
    ("// \\author (c) Ann Bolt (info@bolt.example)\n//        2014-2019, Bolt Works\n", ["Ann Bolt"]),
    # what something is done by, or no name at all
    ("# Generated by Qt Designer\n", []), ("# Variables that are read by VS Code\n", []), ("# Used by Foo Bar\n", []),
    ("# Known by First Name\n", []), ("# by default Foo Bar\n", []), ("# Built by Foo Bar\n", []),
    ("### BY PROGRAMMING LANGUAGE\n", []),
    ("# one\n# two\n# three by Ann Bolt\n", []), ("/* @author the team */", []), ("/* @author see the list */", []),
    ("# Authors\n\n* Ann Bolt\n* Bo Chen\n", []),   # a page in Markdown, of the project's own people
    ("# Authors\n# see the file AUTHORS\n# Ann Bolt\n", []), ("# Authors\n", []), ("x = 1\n# by Ann Bolt\n", []),
])
def test_an_author_is_read_in_more_of_the_ways_in_which_files_give_one(text, names):
    """A list below a heading, a title with "by", names in small letters and Doxygen's own mark were passed over, also
    beside a licence. So files of others were claimed, and no word was said of them."""
    assert H.read(text.encode(), "code").get("author", []) == names
    granted = text.replace("*/", "License: MIT */") if "*/" in text else text.replace(
        '\n"""\n', '\nMIT License\n"""\n') if text[0] == '"' else f"{text}# License: MIT\n"
    assert H.names_in_text(granted.encode()) == (names if text[0] != "x" else [])


def test_what_code_puts_in_something_called_copyright_is_no_name():
    for line in ("dialog.Copyright = BuildCopyrightText ();", "x.copyright = getText(1);", "copyright: format(a, b)"):
        assert H.names_in_text(line.encode()) == [], line
    assert H.names_in_text(b"copyright = Foo Games (c) 2020") == ["Foo Games"]
    assert H.names_in_text(b"Copyright = Moonlit (c) 2020;") == ["Moonlit"]


def test_a_module_of_python_names_its_author_beside_its_licence():
    text = b"\"Makes XML feel like JSON\"\n\nimport x\n\n__author__ = 'Martin Blech'\n__version__ = '1'\n"
    assert H.read(text + b"__license__ = 'MIT'\n", "code")["names"] == ["Martin Blech"]
    alone = H.read(text, "code")
    assert "names" not in alone and alone["author"] == ["Martin Blech"]
    assert "names" not in H.read(text + b"__license__ = None\n", "code")
    assert H.read(b'__author__ = "Ann Bolt (ann@bolt.example)"\n', "code")["author"] == ["Ann Bolt"]


@pytest.mark.parametrize("line, elsewhere", [
    ("Based on https://github.com/x/y", True), ("Original: https://github.com/x/y", True),
    ("Derived from Monokai by noname http://x.example/", True), ("Derived from the Public Domain source code by", True),
    ("Original by Scott Helme.", True), ("Originally by Gordon Matzigkeit <gord@x.example>, 1996", True),
    ("ORIGINALLY FROM CLOUDFLARE WRANGLER: https://x.example", True), ("Original idea: Linguica", True),
    ("Original author: @tfernd", True), ("Original author: Bo Chen https://x.example", True),
    ("Credit: Gianmarco Simone", True), ("Credits to @ann", True), ("Original author: Bo Chen", False),
    ("Credit goes to Bo", True), ("Copied from Flutter", True), ("forked from https://github.com/a/b", True),
    ("Code taken and modified from Material Maker, licensed under MIT", True), ("Shamelessly stolen from Expo", True),
    ("This script is copied from the compvis/stable-diffusion repo", True), ("taken from stackoverflow", True),
    ("Based on a paper by Ernst P. Mucke", True), ("based on work of Rafael Baptista", True),
    ("Adapted with minor changes from github.com/a/b", True), ("translated from the original Fortran", True),
    # what a program does is told in the same words
    ("default derived from Name and Required when it is unset.", False), ("It is derived from DObject", False),
    ("Prints the commit the current branch forked from REF", False), ("original: if File.extname(name)", False),
    ("Original: src/lib.rs", False), ("Tie-break order matches original: Insertion, then Deletion", False),
    ("error in original code: not valid for users", False), ("based on the settings of the user", False),
    ("the rows are copied from the first table", False), ("taken from the list below", False),
    ("credits: 5", False), ("give credit to the user", False), ("numbers imported from a file", False),
    ("ask the original author", False),
])
def test_a_text_that_says_that_something_in_it_comes_from_elsewhere(line, elsewhere):
    """A file with "copied from https://..." was registered as the owner's, and nothing was said of that."""
    code = "x = 1\n" * 30
    for text in (f"# {line}\n{code}", f"{code}  // {line}\n{code}", f"/*\n * Moon.\n *\n * {line}\n */\n{code}",
                 f"\'\'\'\nMoon\n{line}\n\'\'\'\n{code}"):
        said = H.read(text.encode(), "code")
        assert said.get("from", "") == (H.tidy(line).rstrip(" *#;|") if elsewhere else ""), text
        assert "names" not in said
    assert "from" not in H.read(f"{code}say('{line}')\n".encode(), "code")   # only a comment says so of its file


def test_the_line_about_where_something_comes_from_is_shown_so_that_it_can_be_judged():
    two = b"# license:\n#   MIT, see below\n# original source:\n#   https://github.com/a/b\n# Adapted from:\n#  Bo Chen"
    assert H.read(two, "code")["from"] == "original source: https://github.com/a/b"
    assert H.read(two[-26:], "code")["from"] == "Adapted from: Bo Chen"
    assert "from" not in H.read(b"# Adapted from:\n# the list below\n", "code")
    long = "Renders walls in packed square tiles, sized to be as large as possible given the size of the screen. "
    assert H.read(f"// {long}Taken from https://x.example/y as it was\n".encode(), "code")["from"] == (
        "Taken from https://x.example/y as it was")
    drawn = "Renders walls in packed square tiles, sized to be as large as possible given the size of all, taken from "
    said = H.read(f"// {drawn}https://x.example/y as it was\n".encode(), "code")["from"]
    assert said == "sized to be as large as possible given the size of all, taken from https://x.example/y as it was"
    assert H.read(b"// " + b"x" * 200 + b"y copied from Flutter\n", "code")["from"] == "copied from Flutter"
    # a notice that names nobody says no more than that
    for text in ("/*\n * Copyright 2002-2023 the original author or authors.\n */\n",
                 "#\n# Copyright \u00a9 2015-2021 the original authors.\n#\n"):
        said = H.read(text.encode(), "code")
        assert "names" not in said and said["from"] == said["line"] and "the original author" in said["from"]
    # it is cleaned, as every word of a file is before it is shown
    assert H.read("# Copied from Flutter\u202e\x1b[2J\n".encode(), "code")["from"] == "Copied from Flutter"


def test_the_files_in_which_a_project_says_who_made_what_it_ships():
    for path in ("CREDITS.md", "source/AUTH", "AUTHORS", "a/THIRD-PARTY-NOTICES.txt", "third_party.md", "NOTICE",
                 "licenses.txt", "Acknowledgements.rst", "docs/attribution.html"):
        assert H.is_credits(path), path
    # "contributors" is about the project itself, and "auth.md" about signing in
    for path in ("CONTRIBUTORS.md", "docs/auth.md", "credits.png", "src/credits.c", "credits/a.txt", "authority"):
        assert not H.is_credits(path), path
