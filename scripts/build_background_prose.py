#!/usr/bin/env python3
"""Build the prose background list shipped with the fingerprinting package (0.7.5).

Texts that many files carry word for word identify no owner: licences and the notices that point to them, the
headers that tools write, the Project Gutenberg licence, placeholder text. Their prose features must never count
as evidence, so they are removed on both sides, as the strings and chunks backgrounds are.

    python scripts/build_background_prose.py --out src/grantstamp/fingerprint

Sources, each pinned so the list can be built again byte for byte:

- Every licence and licence exception on the SPDX licence list, and the standard notice of each licence that has
  one, read from their SPDX templates. A template marks what a copy may change: list markers (vars named
  "bullet"), optional parts, and parts of one's own, such as a copyright line, written as one example. The SPDX
  License List Matching Guidelines let list markers and optional parts differ, so each template is read with and
  without its optional parts, and with its list markers as written, left out, or written as numbers, letters or
  roman numerals (eleventh and twelfth reviews).
- Texts that no SPDX template holds, from their own sources, each pinned by its SHA-256 (EXTERNAL): the Alliance
  for Open Media's patent licence, Python's licence with its history in the forms its table has had, ICU's licence
  in its old and new forms with the notices of the data it carries, the time zone database's among them, and the
  Contributor Covenant 1.4, 2.0 and 2.1. Google's grants of patent rights for Go and the WebM Project, the
  licences of the software Python incorporates, and Pillow's licence (fourteenth review).
- Notices and stock texts written out below with where they come from: the ASF source header, the GNU notices
  with each address they have had, the notices of GCC and its runtime libraries with the GCC Runtime Library
  Exception, the header of the LLVM Project's files, LibYuv's grant of patent rights (fourteenth review), the
  GNU tools' --version notice, Debian's pointers to its common licences and
  the start of its copyright files, the Internet Society's copyright statement, the CC0 notice for software and
  the Creative Commons notices, the Perl, Boost, Go and Microsoft notices, the docstrip header and character
  table, the gettext header, the LPPL, OFL and EPL notices, the headers and index pages Sphinx writes, the README
  lines that name a licence, Keep a Changelog's header, and the package files that npm, Cargo and the Python
  packaging guide start a project with, with the lines of the guide's tutorial.
- The header and the licence around public domain books from Project Gutenberg, as GITenberg keeps them. Only
  features found in the boilerplate of at least MIN_BOOKS different books count, so no title or author does.
- Placeholder text: the classic Lorem ipsum paragraph, a pangram, and the 150 paragraphs of the lipsum package
  (LIPSUM), each as a short text (thirteenth review), and every k-gram across the join of two in a row, as the
  package sets them (fourteenth review).
- Runs of one byte, as the layer reads them: a long row of one letter, or of 0xFF bytes, which read as the Latin-1
  letter y with diaeresis. NUL bytes give none, as the layer drops them (eighth review).

Which k-grams count. A notice, and any text of at most SHORT bytes of letters and digits, gives every k-gram it
has, so a copy keeps only the features that reach into the text around it or into a part of its own (eleventh
review). A longer text gives its selected k-grams (prose.W), which a copy selects too, but near its edges and
where it differs. Each text is read with "http://" and with "https://" (twelfth review: copies of the Unicode licence
give its address with either).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from grantstamp.fingerprint import prose  # noqa: E402

SPDX = "https://raw.githubusercontent.com/spdx/license-list-data/cc4fe1ac462bd3ad3c81a07234baf7d9541ee871"
SHORT = 2048   # bytes of letters and digits up to which a text gives all its k-grams
GITENBERG = {   # repository: commit
    "Moby-Dick--Or-The-Whale_2701": "bdf1948e6cd00963730971e5624e764a35f238c3",
    "Pride-and-Prejudice_1342": "81db45c9c48c592f0b77f01fc59e677ad0a5634e",
    "Alice-s-Adventures-in-Wonderland_11": "7f18748e114b994d5d9454d5793581bc0b9cf9d7",
    "Frankenstein_84": "c98a483bd1f34e7366126b81bcedd1a6faee636e",
    "A-Tale-of-Two-Cities_98": "0f6111bc7237af7375295ec1754c2e57e19f67f1",
    "The-Adventures-of-Sherlock-Holmes_1661": "7e5dd2703fbf503c004063e96ab7c61262375e5f",
    "Dracula_345": "5216d6ea255fbf8966426a160b68251b18f16907",
    "The-Picture-of-Dorian-Gray_174": "2e7a9776d3179fac76db4370fd66231ac0f4c184",
}
MIN_BOOKS = 2
PLACEHOLDERS = (
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore "
    "magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo "
    "consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla "
    "pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est "
    "laborum.",
    "The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.",
)
START = re.compile(rb"^\*\*\*\s*START OF[^\n]*$", re.M | re.I)
END = re.compile(rb"^\*\*\*\s*END OF[^\n]*$", re.M | re.I)

_RAW = "https://raw.githubusercontent.com"
# The 150 paragraphs of the lipsum package, the dummy text lipsum.com wrote, which documents and examples use
LIPSUM = (f"{_RAW}/PhelypeOleinik/lipsum/c01ed1ccf17592da089b1ab68a9c14626b513b99/lipsum-la.txt",
          "ccfa64336d195fe29bc0eb41bb2f02d5685a257976a4122aae31d68fb0f27c38")
_COVENANT = f"{_RAW}/EthicalSource/contributor_covenant/8d00b9180c88cc0ea63ee291c3a10b96d0f05c31/content/version"
EXTERNAL = (   # url, SHA-256 of its bytes: texts many files carry that no SPDX template holds
    (f"{_RAW}/xiph/rav1e/v0.7.1/PATENTS", "7b14a70c194b19dbd0625e7eac839a63200f67484521ce5e8d8244b127e8907a"),
    (f"{_RAW}/python/cpython/v3.13.1/LICENSE", "78b12c3a81360b357002334f0e70ea0e92eebf7a9b358805c03c48484945f3bb"),
    # its history's table, in the long forms that older copies carry (twelfth review)
    (f"{_RAW}/python/cpython/v3.2.6/LICENSE", "71ecd7f848ffbf67a9859afd7da25f0016621942247b4b7742691956ac82952e"),
    (f"{_RAW}/python/cpython/v3.1.5/LICENSE", "2f506874efe0ed23540eaffb76c2d17f2ef690c57dcaca5617c73e313172086d"),
    (f"{_RAW}/python/cpython/v2.7.3/LICENSE", "d05a17dc80794510aa4310d66b26d9ae3d5d42b8d3689ff08ebd0767e076cfd7"),
    (f"{_RAW}/unicode-org/icu/release-76-1/LICENSE",
     "01edac20612b1e590c1c1cfb02b7218c6adc7b0a944eda7a1e03aeee10725aed"),
    (f"{_RAW}/unicode-org/icu/release-73-2/icu4c/LICENSE",   # the last in the form ICU had from 58 to 73
     "f3005e195ff74d8812cc1f182a1c446fab678d70a10e3dada497585befee5416"),
    (f"{_COVENANT}/2/1/code_of_conduct.md", "c1d88617e6d856a1c8de43e8dab307fd47500b07ec2047efcd5bd692e7dd5080"),
    (f"{_COVENANT}/2/0/code_of_conduct.md", "9bf037243ebb606746c685f6cd6665714fc2239dd097385d9a2e5d4f95148fc2"),
    (f"{_COVENANT}/1/4/code-of-conduct.md", "f7f12911b8c0b73321cc6c6b763b428d7736bcf5c4cf2eca2d81da933d79d852"),
    # Google's grants of patent rights, as Go and the WebM Project carry them, the latter in its old and new words
    # (fourteenth review)
    (f"{_RAW}/golang/go/go1.25.1/PATENTS", "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc"),
    (f"{_RAW}/webmproject/libvpx/v1.15.0/PATENTS", "cc3273e0694ea5896145e0677699b53471b03ea43021ddc50e7923fbb9f5023c"),
    (f"{_RAW}/webmproject/libvpx/v1.0.0/PATENTS", "25dcdbdbd18cb4d15ac41e5af15891ff2f218358625cbc14a7fd0e236e781e44"),
    # the licences of the software Python incorporates, as its documentation gives them, and Pillow's licence, which
    # copies of PIL carry (fourteenth review)
    (f"{_RAW}/python/cpython/v3.13.1/Doc/license.rst",
     "fde6c4707ae1b5a637285ca44162602bd94fa388a6f6157f1e4aceac113b8bde"),
    (f"{_RAW}/python-pillow/Pillow/11.1.0/LICENSE", "17f240ae101143707e5e7303a5d800450d9ccc7475b463cedb555cefdb3c6ece"),
)
FRONT_MATTER = re.compile(r"\A\+\+\+\n.*?\n\+\+\+\n", re.S)   # a static site's header, before a text
MARKER = re.compile(r"(?m)^[ \t]*(?:\(?(?:\d{1,2}|[a-z]|[ivx]{1,5})[.)]|\d+(?:\.\d+)+\.?)[ \t]+")   # a list marker

# The ASF source header, https://www.apache.org/legal/src-headers.html
ASF = """Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License."""

# The header docstrip writes at the top of each file it generates, docstrip.dtx in the LaTeX kernel
DOCSTRIP = """This is file `foo.sty',
generated with the docstrip utility.

The original source files were:

foo.dtx  (with options: `package')

IMPORTANT NOTICE:

For the copyright see the source file.

Any modified versions of this file must be renamed
with new filenames distinct from foo.sty.

For distribution of the original source see the terms
for copying and modification in the file foo.dtx.

This generated file may be distributed as long as the
original source files, as listed above, are part of the
same distribution. (The sources need not necessarily be
in the same archive or directory.)"""

# The header xgettext writes in a new catalogue (GNU gettext). Each "\n" in it is a backslash and an "n", as in
# the files, and the "n" is a letter the layer keeps.
GETTEXT = """# SOME DESCRIPTIVE TITLE.
# Copyright (C) YEAR THE PACKAGE'S COPYRIGHT HOLDER
# This file is distributed under the same license as the PACKAGE package.
# FIRST AUTHOR <EMAIL@ADDRESS>, YEAR.
#
#, fuzzy
msgid ""
msgstr ""
"Project-Id-Version: PACKAGE VERSION\\n"
"Report-Msgid-Bugs-To: \\n"
"POT-Creation-Date: YEAR-MO-DA HO:MI+ZONE\\n"
"PO-Revision-Date: YEAR-MO-DA HO:MI+ZONE\\n"
"Last-Translator: FULL NAME <EMAIL@ADDRESS>\\n"
"Language-Team: LANGUAGE <LL@li.org>\\n"
"Language: \\n"
"MIME-Version: 1.0\\n"
"Content-Type: text/plain; charset=CHARSET\\n"
"Content-Transfer-Encoding: 8bit\\n"
"Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\\n"
"""

# The licences Debian keeps in /usr/share/common-licenses: the name of each file, its versions, and the names its
# copyright files give it
DEBIAN = (("GPL", ("1", "2", "3", ""), ("GNU General Public License", "GPL")),
          ("LGPL", ("2", "2.1", "3", ""), ("GNU Lesser General Public License", "GNU Library General Public License",
                                           "LGPL")),
          ("GFDL", ("1.2", "1.3", ""), ("GNU Free Documentation License", "GFDL")),
          ("Apache", ("2.0",), ("Apache License", "Apache Software License", "Apache")),
          ("MPL", ("1.1", "2.0"), ("Mozilla Public License", "MPL")),
          ("Artistic", ("",), ("Artistic License",)),
          ("CC0", ("1.0",), ("Creative Commons CC0 1.0 Universal license", "CC0 1.0 Universal license",
                             "CC0 Public Domain Dedication", "CC0 license")))
DEBIAN_WHERE = ("On Debian systems", "On Debian GNU/Linux systems")
DEBIAN_WHAT = ("the complete text of", "the full text of", "a copy of", "a full copy of")
DEBIAN_VERB = ("can be found in", "may be found in", "is in", "is available in", "can be found in the file",
               "may be found in the file", "be found in", "can be found in the", "is found in")
# The first line of a machine-readable Debian copyright file (DEP-5), in the forms it has had
DEP5 = ("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/",
        "Format: http://dep.debian.net/deps/dep5")
# The Internet Society's full copyright statement, which RFCs carried from RFC 2026 to 2008
ISOC = """Copyright (C) The Internet Society (2003).  All Rights Reserved.

This document and translations of it may be copied and furnished to others, and derivative works that comment on or
otherwise explain it or assist in its implementation may be prepared, copied, published and distributed, in whole or
in part, without restriction of any kind, provided that the above copyright notice and this paragraph are included on
all such copies and derivative works.  However, this document itself may not be modified in any way, such as by
removing the copyright notice or references to the Internet Society or other Internet organizations, except as needed
for the purpose of developing Internet standards in which case the procedures for copyrights defined in the Internet
Standards process must be followed, or as required to translate it into languages other than English.

The limited permissions granted above are perpetual and will not be revoked by the Internet Society or its successors
or assigns.

This document and the information contained herein is provided on an "AS IS" basis and THE INTERNET SOCIETY AND THE
INTERNET ENGINEERING TASK FORCE DISCLAIMS ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY
THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE."""


# The header of the LLVM Project's files, since its move to the Apache License with LLVM's exceptions
LLVM = """Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
See https://llvm.org/LICENSE.txt for license information.
SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception"""

# Google's grant of patent rights in the words of LibYuv, which Go and the WebM Project word otherwise (EXTERNAL)
LIBYUV = """Additional IP Rights Grant (Patents)

"This implementation" means the copyrightable works distributed by
Google as part of the LibYuv code package.

Google hereby grants to you a perpetual, worldwide, non-exclusive,
no-charge, irrevocable (except as stated in this section) patent
license to make, have made, use, offer to sell, sell, import,
transfer, and otherwise run, modify and propagate the contents of this
implementation of the LibYuv code package, where such license applies
only to those patent claims, both currently owned by Google and
acquired in the future, licensable by Google that are necessarily
infringed by this implementation of the LibYuv code package. This
grant does not include claims that would be infringed only as a
consequence of further modification of this implementation. If you or
your agent or exclusive licensee institute or order or agree to the
institution of patent litigation against any entity (including a
cross-claim or counterclaim in a lawsuit) alleging that this
implementation of the LibYuv code package or any code incorporated
within this implementation of the LibYuv code package constitutes
direct or contributory patent infringement, or inducement of patent
infringement, then any patent rights granted to you under this License
for this implementation of the LibYuv code package shall terminate as
of the date such litigation is filed."""


def gcc_notices() -> list[str]:
    """The notice of GCC and its runtime libraries, under version 3 of the GPL in words of their own ("either
    version 3, or"), and the notice of the GCC Runtime Library Exception that follows it in nearly every file of
    those libraries (fourteenth review)."""
    rle = ("Under Section 7 of GPL version 3, you are granted additional permissions described in the GCC Runtime "
           "Library Exception, version 3.1, as published by the Free Software Foundation.\n\nYou should have received a "
           "copy of the GNU General Public License and a copy of the GCC Runtime Library Exception along with this "
           "program; see the files COPYING3 and COPYING.RUNTIME respectively. If not, see "
           "<http://www.gnu.org/licenses/>.")
    out = [rle]
    for part, who in (("GCC", "GCC"), ("the GNU ISO C++ Library", "This library"), ("GCC", "This file"),
                      ("the GNU Offloading and Multi Processing Library (libgomp)", "Libgomp")):
        out.append(f"This file is part of {part}.\n\n{who} is free software; you can redistribute it and/or modify "
                   "it under the terms of the GNU General Public License as published by the Free Software "
                   f"Foundation; either version 3, or (at your option) any later version.\n\n{who} is distributed in "
                   "the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of "
                   "MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more "
                   f"details.\n\n{rle}")
    return out


def gnu_notices() -> list[str]:
    """The notices the GNU licences ask a work to carry ("How to Apply These Terms to Your New Programs"), for a
    program, a library, a file or software, each version, with and without "or any later version", and with each
    address the Free Software Foundation has had and the link that replaced it."""
    names = (("General Public License", ("1", "2", "3")), ("Lesser General Public License", ("2.1", "3")),
             ("Library General Public License", ("2",)), ("Affero General Public License", ("3",)))
    ends = ("if not, write to the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, "
            "MA 02110-1301 USA.",
            "if not, write to the Free Software Foundation, Inc., 59 Temple Place, Suite 330, Boston, "
            "MA 02111-1307 USA.",
            "if not, write to the Free Software Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.",
            "If not, see <https://www.gnu.org/licenses/>.")
    out = []
    for what in ("program", "library", "file", "software"):
        for name, versions in names:
            for v in versions:
                for which in (f"either version {v} of the License, or (at your option) any later version.",
                              f"version {v} of the License."):
                    for end in ends:
                        out.append(f"This {what} is free software; you can redistribute it and/or modify it under "
                                   f"the terms of the GNU {name} as published by the Free Software Foundation; "
                                   f"{which} This {what} is distributed in the hope that it will be useful, but "
                                   "WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or "
                                   f"FITNESS FOR A PARTICULAR PURPOSE. See the GNU {name} for more details. You "
                                   f"should have received a copy of the GNU {name} along with this {what}; {end}")
    return out


def licence_names(short: str, v: str, names: tuple[str, ...]) -> set[str]:
    """The ways copyright files name a licence and its version: "this license", the name of its file, and each of
    its names with its version written as it is or with ".0" added or taken away."""
    file = f"{short}-{v}" if v else short
    out = {"this license", f"the {file}", f"the {file} license"}
    if "." not in v:
        spelt = {v, f"{v}.0"} if v else set()
    else:
        spelt = {v, v[:-2]} if v.endswith(".0") else {v}
    for n in names:
        out.add(f"the {n}")
        for s in spelt:
            out |= {f"the {n} version {s}", f"version {s} of the {n}", f"the {n}, version {s}", f"the {n} {s}",
                    f"the {n} license, version {s}", f"the {n} version {s} license"}
    return out


def debian_pointers() -> list[str]:
    """The sentences by which Debian's copyright files point to a licence in /usr/share/common-licenses: where
    (DEBIAN_WHERE), what (DEBIAN_WHAT), the licence by one of its names (licence_names) and how it is found
    (DEBIAN_VERB). These forms cover 1,991 of the 2,219 pointers in the copyright files of a Debian 13 system
    whole, and most of the rest in part (twelfth review)."""
    out = []
    for short, versions, names in DEBIAN:
        for v in versions:
            file = f"{short}-{v}" if v else short
            path = f"/usr/share/common-licenses/{file}"
            for n in licence_names(short, v, names):
                for where in DEBIAN_WHERE:
                    for what in DEBIAN_WHAT:
                        for verb in DEBIAN_VERB:   # the path ends the sentence, or "file" follows it
                            text = f"{where}, {what} {n} {verb} `{path}'"
                            out += [f"{text}.", f"{text} file."]
            for where in DEBIAN_WHERE:
                out += [f"{where}, see `{path}'.", f"{where} you can find the complete text of the {file} license in "
                                                    f"`{path}'."]
    # where a GNU notice ends and the pointer begins, as copyright files put them one after the other
    for end in ("If not, see <https://www.gnu.org/licenses/>.", "If not, see <http://www.gnu.org/licenses/>.",
                "51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.",
                "51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA."):
        for where in ("On Debian systems", "On Debian GNU/Linux systems"):
            for full in ("complete", "full"):
                out.append(f"{end} {where}, the {full} text of the GNU General Public License")
                out.append(f"{end} {where}, the {full} text of the GNU Lesser General Public License")
    return out


# The table docstrip writes into each file it generates, as in the LaTeX kernel's docstrip.dtx
CHARACTER_TABLE = r"""%% \CharacterTable
%%  {Upper-case    \A\B\C\D\E\F\G\H\I\J\K\L\M\N\O\P\Q\R\S\T\U\V\W\X\Y\Z
%%   Lower-case    \a\b\c\d\e\f\g\h\i\j\k\l\m\n\o\p\q\r\s\t\u\v\w\x\y\z
%%   Digits        \0\1\2\3\4\5\6\7\8\9
%%   Exclamation   \!     Double quote  \"     Hash (number) \#
%%   Dollar        \$     Percent       \%     Ampersand     \&
%%   Acute accent  \'     Left paren    \(     Right paren   \)
%%   Asterisk      \*     Plus          \+     Comma         \,
%%   Minus         \-     Point         \.     Solidus       \/
%%   Colon         \:     Semicolon     \;     Less than     \<
%%   Equals        \=     Greater than  \>     Question mark \?
%%   Commercial at \@     Left bracket  \[     Backslash     \\
%%   Right bracket \]     Circumflex    \^     Underscore    \_
%%   Grave accent  \`     Left brace    \{     Vertical bar  \|
%%   Right brace   \}     Tilde         \~}"""

# Short notices many files carry, each as its source writes it
STOCK = (
    # Creative Commons' notice for software it dedicates with CC0
    "To the extent possible under law, the author(s) have dedicated all copyright and related and neighboring rights "
    "to this software to the public domain worldwide. This software is distributed without any warranty. You should "
    "have received a copy of the CC0 Public Domain Dedication along with this software. If not, see "
    "<http://creativecommons.org/publicdomain/zero/1.0/>.",
    # the GNU tools' --version notice
    "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>. This is free software: you are "
    "free to change and redistribute it. There is NO WARRANTY, to the extent permitted by law.",
    "License GPLv2+: GNU GPL version 2 or later <https://gnu.org/licenses/gpl.html>. This is free software: you are "
    "free to change and redistribute it. There is NO WARRANTY, to the extent permitted by law.",
    # Perl's notices
    "This library is free software; you can redistribute it and/or modify it under the same terms as Perl itself.",
    "This program is free software; you can redistribute it and/or modify it under the same terms as Perl itself.",
    "This module is free software; you can redistribute it and/or modify it under the same terms as Perl itself.",
    "This is free software; you can redistribute it and/or modify it under the same terms as the Perl 5 programming "
    "language system itself.",
    # Go's and Chromium's, Boost's and Microsoft's headers, and the Rust projects' note on contributions
    "Use of this source code is governed by a BSD-style license that can be found in the LICENSE file.",
    "Distributed under the Boost Software License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at "
    "http://www.boost.org/LICENSE_1_0.txt)",
    "Copyright (c) Microsoft Corporation. All rights reserved. Licensed under the MIT License. See License.txt in the "
    "project root for license information.",
    "Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by "
    "you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or "
    "conditions.",
    # the LPPL notice as Heiko Oberdiek's packages give it
    "This work may be distributed and/or modified under the conditions of the LaTeX Project Public License, either "
    "version 1.3c of this license or (at your option) any later version. This version of this license is in "
    "http://www.latex-project.org/lppl/lppl-1-3c.txt and the latest version of this license is in "
    "http://www.latex-project.org/lppl.txt and version 1.3 or later is part of all distributions of LaTeX version "
    "2005/12/01 or later.",
    # Keep a Changelog's header, at each version of its address
    "# Changelog\n\nAll notable changes to this project will be documented in this file.\n\nThe format is based on "
    "[Keep a Changelog](https://keepachangelog.com/en/1.1.0/),\nand this project adheres to [Semantic Versioning]"
    "(https://semver.org/spec/v2.0.0.html).\n\n## [Unreleased]",
    "# Changelog\n\nAll notable changes to this project will be documented in this file.\n\nThe format is based on "
    "[Keep a Changelog](https://keepachangelog.com/en/1.0.0/),\nand this project adheres to [Semantic Versioning]"
    "(https://semver.org/spec/v2.0.0.html).\n\n## [Unreleased]",
    # the package files npm init and cargo new write
    '{\n  "name": "NAME",\n  "version": "1.0.0",\n  "description": "",\n  "main": "index.js",\n  "scripts": {\n'
    '    "test": "echo \\"Error: no test specified\\" && exit 1"\n  },\n  "keywords": [],\n  "author": "",\n'
    '  "license": "ISC"\n}',
    '{\n  "name": "NAME",\n  "version": "1.0.0",\n  "main": "index.js",\n  "scripts": {\n'
    '    "test": "echo \\"Error: no test specified\\" && exit 1"\n  },\n  "keywords": [],\n  "author": "",\n'
    '  "license": "ISC",\n  "description": ""\n}',
    '[package]\nname = "NAME"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]',
    '[package]\nname = "NAME"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]',
    '[package]\nname = "NAME"\nversion = "0.1.0"\nedition = "2018"\n\n[dependencies]',
)

# The [build-system] table of each build back end, as the Python packaging guide writes it
BUILD_SYSTEMS = (('"hatchling"', "hatchling.build"), ('"setuptools>=61.0"', "setuptools.build_meta"),
                 ('"setuptools>=61"', "setuptools.build_meta"), ('"setuptools"', "setuptools.build_meta"),
                 ('"setuptools>=64"', "setuptools.build_meta"), ('"setuptools>=42", "wheel"', "setuptools.build_meta"),
                 ('"setuptools", "wheel"', "setuptools.build_meta"), ('"flit_core >=3.4,<4"', "flit_core.buildapi"),
                 ('"flit_core>=3.4"', "flit_core.buildapi"), ('"pdm-backend"', "pdm.backend"),
                 ('"poetry-core>=1.0.0"', "poetry.core.masonry.api"), ('"poetry-core"', "poetry.core.masonry.api"),
                 ('"maturin>=1.0,<2.0"', "maturin"), ('"scikit-build-core"', "scikit_build_core.build"),
                 ('"meson-python"', "mesonpy"), ('"uv_build>=0.8,<0.9"', "uv_build"))

# The names READMEs give common licences, in "This project is licensed under the X License"
README_LICENCES = ("MIT", "Apache 2.0", "Apache-2.0", "Apache License 2.0", "GNU GPL v3", "GPL-3.0", "GPLv3",
                   "GNU General Public License v3.0", "GPL-2.0", "BSD 3-Clause", "BSD-3-Clause", "BSD 2-Clause",
                   "BSD-2-Clause", "ISC", "MPL 2.0", "MPL-2.0", "Mozilla Public", "LGPL-3.0", "AGPL-3.0", "Unlicense",
                   "CC0 1.0", "CC BY 4.0", "EPL-2.0", "Zlib", "BSL-1.0")


def sphinx_pages() -> list[str]:
    """The index pages sphinx-quickstart writes, its classic one and its newer one (Sphinx 8.1.3,
    sphinx/templates/quickstart), with placeholders where the project's own name and date go."""
    head = (".. PROJECT documentation master file, created by\n   sphinx-quickstart on DATE.\n   You can adapt this "
            "file completely to your liking, but it should at least\n   contain the {} `toctree` directive.\n\n")
    out = []
    for root in ("root", "master"):
        out.append(head.format(root) + "Welcome to PROJECT's documentation!\n=====\n\n.. toctree::\n   :maxdepth: 2\n"
                   "   :caption: Contents:\n\n\n\nIndices and tables\n==================\n\n* :ref:`genindex`\n"
                   "* :ref:`modindex`\n* :ref:`search`\n")
        out.append(head.format(root) + "PROJECT documentation\n=====\n\nAdd your content using ``reStructuredText`` "
                   "syntax. See the\n`reStructuredText <https://www.sphinx-doc.org/en/master/usage/restructuredtext/"
                   "index.html>`_\ndocumentation for details.\n\n\n.. toctree::\n   :maxdepth: 2\n"
                   "   :caption: Contents:\n")
    return out


def readme_lines() -> list[str]:
    """The lines READMEs use to name their licence, as common README templates write them, alone and under the
    heading of their section."""
    lines = []
    for name in README_LICENCES:
        for file in ("LICENSE", "LICENSE.md", "LICENSE.txt", "[LICENSE](LICENSE)", "[LICENSE.md](LICENSE.md)"):
            lines.append(f"This project is licensed under the {name} License - see the {file} file for details.")
        lines += [f"Distributed under the {name} License. See `LICENSE.txt` for more information.",
                  f"Distributed under the {name} License. See `LICENSE` for more information.",
                  f"This project is licensed under the terms of the {name} license.",
                  f"Licensed under the {name} License."]
    return lines + [f"## {head}\n\n{line}" for head in ("License", "Licence", "LICENSE") for line in lines]


# The lines of the pyproject.toml in the Python packaging guide's tutorial that follow a project's own name and
# description, in the forms the tutorial has had, as many projects copy them
PY_CLASSIFIERS = (("Programming Language :: Python :: 3", "Operating System :: OS Independent"),
                  ("Programming Language :: Python :: 3", "License :: OSI Approved :: MIT License",
                   "Operating System :: OS Independent"))


def pyproject_lines() -> list[str]:
    out = []
    for py in ("3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13"):
        for names in PY_CLASSIFIERS:
            block = "classifiers = [\n" + "".join(f'    "{c}",\n' for c in names) + "]"
            for tail in ('license = "MIT"\nlicense-files = ["LICEN[CS]E*"]', "",
                         '\n[project.urls]\nHomepage = "https://github.com/pypa/sampleproject"\n'
                         'Issues = "https://github.com/pypa/sampleproject/issues"'):
                for lead in ('readme = "README.md"', 'readme = "README.md"\nlicense = {file = "LICENSE"}',
                             *(f'readme = "README.md"\nlicense = {{text = "{x}"}}' for x in README_LICENCES)):
                    out.append(f'{lead}\nrequires-python = ">={py}"\n{block}\n{tail}')
    return out


def creative_commons() -> list[str]:
    """The notices Creative Commons gives works that use its licences, with and without the address to write to."""
    out = []
    for code, title in (("by", "Attribution"), ("by-sa", "Attribution-ShareAlike"),
                        ("by-nd", "Attribution-NoDerivatives"), ("by-nc", "Attribution-NonCommercial"),
                        ("by-nc-sa", "Attribution-NonCommercial-ShareAlike"),
                        ("by-nc-nd", "Attribution-NonCommercial-NoDerivatives")):
        for version, world in (("4.0", " International"), ("3.0", " Unported")):
            line = f"This work is licensed under a Creative Commons {title} {version}{world} License."
            out += [line, f"{line} To view a copy of this license, visit http://creativecommons.org/licenses/{code}/"
                          f"{version}/ or send a letter to Creative Commons, PO Box 1866, Mountain View, CA 94042, "
                          "USA."]
    return out


def notices() -> list[str]:
    """Every notice written out in this script, in each form it is read in."""
    out = [ASF, DOCSTRIP, ISOC, CHARACTER_TABLE, *DEP5, *STOCK]
    for line in DEP5:   # the first line of a Debian copyright file, and the field that follows it
        out += [f"{line}\n{field}" for field in ("Upstream-Name:", "Upstream-Contact:", "Source:", "Files: *")]
    for requires, backend in BUILD_SYSTEMS:
        out.append(f'[build-system]\nrequires = [{requires}]\nbuild-backend = "{backend}"\n\n[project]\nname =')
    out += sphinx_pages() + readme_lines() + creative_commons() + pyproject_lines()
    for charset in ("CHARSET", "UTF-8", "ISO-8859-1"):
        out.append(GETTEXT.replace("CHARSET", charset))
        out.append(GETTEXT.replace("CHARSET", charset).split('"Plural-Forms')[0])
    out += gnu_notices() + gcc_notices() + debian_pointers() + [LLVM, LIBYUV]
    # The LPPL notice, as the LPPL 1.3c gives it for a work to carry
    for version in ("1.3c", "1.3b", "1.3a", "1.3", "1.2"):
        for since in ("version 2008/05/04 or later", "version 2005/12/01 or later", "version 2003/12/01 or later",
                      "version 2008 or later"):
            for status in ("maintained", "author-maintained", "unmaintained"):
                out.append("This work may be distributed and/or modified under the conditions of the LaTeX Project "
                           f"Public License, either version {version} of this license or (at your option) any later "
                           "version. The latest version of this license is in http://www.latex-project.org/lppl.txt "
                           f"and version {version} or later is part of all distributions of LaTeX {since}. This "
                           f"work has the LPPL maintenance status `{status}'. The Current Maintainer of this work "
                           "is")
    # The notice of the SIL Open Font License, as its FAQ gives it, with each address it has had
    for url in ("http://scripts.sil.org/OFL", "https://openfontlicense.org"):
        out.append("This Font Software is licensed under the SIL Open Font License, Version 1.1. This license is "
                   f"copied below, and is also available with a FAQ at: {url}")
    # The short notices of the Eclipse Public Licence
    out += ["This program and the accompanying materials are made available under the terms of the Eclipse Public "
            "License 2.0 which is available at https://www.eclipse.org/legal/epl-2.0/ SPDX-License-Identifier: "
            "EPL-2.0",
            "All rights reserved. This program and the accompanying materials are made available under the terms "
            "of the Eclipse Public License v1.0 which accompanies this distribution, and is available at "
            "http://www.eclipse.org/legal/epl-v10.html"]
    return out


class Var:
    def __init__(self, name: str, original: list) -> None:
        self.name, self.original = name, original


class Optional:
    def __init__(self, children: list) -> None:
        self.children = children


VAR = re.compile(r'<<var;name="([^"]*)";original="')


def parse(s: str, i: int = 0, stop: str | None = None) -> tuple[list, int]:
    """An SPDX template's parts from s[i:], up to <<endOptional>> or, in a var's original text, up to its
    ";match=": text, Optional and Var. A var's original text can hold a var of its own."""
    nodes: list = []
    text: list[str] = []
    while i < len(s) and not (stop and s.startswith(stop, i)) and not s.startswith("<<endOptional>>", i):
        if s.startswith("<<beginOptional", i):
            children, j = parse(s, s.index(">>", i) + 2)
            if not s.startswith("<<endOptional>>", j):
                raise ValueError(f"an optional part without its end at {j}")
            nodes += ["".join(text), Optional(children)]
            text, i = [], j + len("<<endOptional>>")
        elif s.startswith("<<var;", i):
            m = VAR.match(s, i)
            if not m:
                raise ValueError(f"a var not read at {i}")
            original, j = parse(s, m.end(), '";match="')
            nodes += ["".join(text), Var(m.group(1), original)]
            text, i = [], s.index('">>', j + len('";match="')) + 3
        else:
            text.append(s[i])
            i += 1
    nodes.append("".join(text))
    return nodes, i


ROMAN = ("i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x", "xi", "xii", "xiii", "xiv", "xv", "xvi")


def marker(original: str, style: str, letters: bool = False) -> str:
    """A list marker written in another style: its number as a number, a letter or a roman numeral. A single i, v
    or x counts as a roman numeral, or as a letter when letters is true, as in a list that runs from a to k. A
    marker that is no number, letter or roman numeral of 1 to 16, such as "1.2.", "17." or "xx.", stays as it is
    (thirteenth review)."""
    m = re.fullmatch(r"\s*\(?([0-9]{1,2}|[ivx]{1,5}|[a-z])[.)]?\s*", original.lower())
    if not m:
        return original
    v = m.group(1)
    if v.isdigit():
        n = int(v)
    elif len(v) == 1 and (letters or v not in ROMAN):
        n = ord(v) - 96
    elif v in ROMAN:
        n = ROMAN.index(v) + 1
    else:
        return original
    if not 1 <= n <= len(ROMAN):
        return original
    return {"number": f"{n}.", "letter": f"({chr(96 + n)})", "roman": f"({ROMAN[n - 1]})"}[style]


def render(nodes: list, bullets: tuple[str, bool] | bool, optional: bool) -> str:
    """A template's text: its list markers as written (True), left out (False) or in a style of marker() (a style
    and whether a single i, v or x is a letter), and its optional parts or not."""
    out = []
    for n in nodes:
        if isinstance(n, str):
            out.append(n)
        elif isinstance(n, Optional):
            if optional:
                out.append(render(n.children, bullets, optional))
        elif n.name != "bullet" or bullets is True:
            out.append(render(n.original, bullets, optional))
        elif bullets:
            out.append(marker(render(n.original, True, optional), *bullets))
    return "".join(out)


def forms(template: str) -> set[str]:
    """A template's forms: with and without its optional parts, and its list markers as written, left out, or
    written as numbers, letters or roman numerals."""
    nodes, end = parse(template)
    if end != len(template):
        raise ValueError(f"the template stops at {end} of {len(template)}")
    styles = [True, False] + [(s, letters) for s in ("number", "letter", "roman") for letters in (False, True)]
    return {render(nodes, b, o) for b in styles for o in (True, False)}


def external() -> list[str]:
    """The texts of EXTERNAL, checked against their SHA-256, each as written and without its list markers."""
    import hashlib

    out = []
    for url, digest in EXTERNAL:
        data = fetch(url)
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"{url} changed: its SHA-256 is no longer {digest}")
        text = FRONT_MATTER.sub("", prose.decode_file(data))   # as the layer reads it: the AOM text is not UTF-8
        out += [text, MARKER.sub("", text)]
    return out


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def fetch_all(urls: list[str]) -> list[bytes]:
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(fetch, urls))


def book(repo: str, commit: str) -> bytes:
    number = repo.rsplit("_", 1)[1]
    for name in (f"{number}.txt", f"{number}-0.txt", f"pg{number}.txt"):
        try:
            return fetch(f"https://raw.githubusercontent.com/GITenberg/{repo}/{commit}/{name}")
        except urllib.error.HTTPError:
            continue
    raise SystemExit(f"{repo}: no text found at {commit}")


def boilerplate(text: bytes) -> bytes:
    """The parts of a Project Gutenberg file around the book: before its START line and after its END line."""
    start, end = START.search(text), END.search(text)
    if not start or not end or end.start() < start.end():
        raise ValueError("no START and END lines")
    return text[:start.end()] + b"\n" + text[end.start():]


def text_features(text: str, every: bool = False) -> set[int]:
    """All the k-grams' features of a notice or a short text, or else the selected ones."""
    stream = prose.normalized(text.encode("utf-8"), "text.txt")
    return set(prose.features(stream, prose.K, 1 if every or len(stream) <= SHORT else prose.W))


def lipsum() -> list[str]:
    """The paragraphs of LIPSUM, checked against its SHA-256. Each is a short text, so it gives every k-gram, and a
    copy of any of them keeps only the features at its edges (thirteenth review)."""
    import hashlib

    url, digest = LIPSUM
    data = fetch(url)
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{url} changed: its SHA-256 is no longer {digest}")
    return [p for p in re.split(r"\n\s*\n", prose.decode_file(data)) if p.strip()]


def schemes(text: str) -> set[str]:
    """A text as written, with its addresses all "http://", and with them all "https://"."""
    return {text, text.replace("https://", "http://"), text.replace("http://", "https://")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="src/grantstamp/fingerprint")
    args = ap.parse_args()
    feats: set[int] = set()
    licences = json.loads(fetch(f"{SPDX}/json/licenses.json"))["licenses"]
    details = fetch_all([f"{SPDX}/json/details/{x['licenseId']}.json" for x in licences])
    exceptions = json.loads(fetch(f"{SPDX}/json/exceptions.json"))["exceptions"]
    details += fetch_all([f"{SPDX}/json/exceptions/{x['licenseExceptionId']}.json" for x in exceptions])
    texts = headers = 0
    for raw in details:
        d = json.loads(raw)
        for text in forms(d.get("standardLicenseTemplate") or d.get("licenseExceptionTemplate") or ""):
            for url in schemes(text):
                feats |= text_features(url)
            texts += 1
        for text in forms(d.get("standardLicenseHeaderTemplate") or "") - {""}:
            for url in schemes(text):
                feats |= text_features(url, every=True)
            headers += 1
    print(f"SPDX: {len(licences)} licences and {len(exceptions)} exceptions in {texts} forms, {headers} notice "
          f"forms: {len(feats)}")
    for text in external():
        for url in schemes(text):
            feats |= text_features(url)
    print(f"texts of their own sources: {len(EXTERNAL)}, {len(feats)} in all")
    written = notices()
    for text in written:
        for url in schemes(text):
            feats |= text_features(url, every=True)
    print(f"notices written out: {len(written)}, {len(feats)} in all")
    books: Counter[int] = Counter()
    for repo, commit in GITENBERG.items():
        got = set(prose.fingerprints(boilerplate(book(repo, commit)), "book.txt"))
        books.update(got)
    common = {h for h, n in books.items() if n >= MIN_BOOKS}
    print(f"in the boilerplate of at least {MIN_BOOKS} books: {len(common)}")
    feats |= common
    for text in PLACEHOLDERS:
        feats |= text_features(text)
    paragraphs = lipsum()
    for text in paragraphs:
        feats |= text_features(text)
    # lipsum sets its paragraphs in order, so the k-grams across each join are stock text too (fourteenth review)
    for one, two in zip(paragraphs, paragraphs[1:]):
        feats |= text_features(one[-200:] + " " + two[:200], every=True)
    print(f"placeholder text: {len(feats)} in all")
    runs = {h for b in range(256) for h in prose.fingerprints(bytes([b]) * 256, "run.txt")}
    print(f"runs of one byte: {len(runs)}, {len(runs - feats)} of them new")
    feats |= runs
    out = Path(args.out) / "background_prose_v1.u64"
    out.write_bytes(b"".join(h.to_bytes(8, "big") for h in sorted(feats)))
    print(f"{out}: {len(feats)} prose features, k={prose.K}, w={prose.W}")


if __name__ == "__main__":
    main()
