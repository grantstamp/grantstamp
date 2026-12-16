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
  License List Matching Guidelines let list markers and optional parts differ, so each template is read in four
  forms: with list markers and optional parts, without list markers, without optional parts, and without both
  (eleventh review).
- Notices the SPDX list does not hold, written out below with where they come from: the ASF source header, the
  GNU notices with each address they have had, Debian's pointers to its common licences and the first line of its
  copyright files, the Internet Society's copyright statement, the docstrip header, the gettext header, the LPPL
  notice, the OFL notice and the short EPL notices.
- The header and the licence around public domain books from Project Gutenberg, as GITenberg keeps them. Only
  features found in the boilerplate of at least MIN_BOOKS different books count, so no title or author does.
- Placeholder text.
- Runs of one byte, as the layer reads them: a long row of one letter, or of 0xFF bytes, which read as the Latin-1
  letter y with diaeresis. NUL bytes give none, as the layer drops them (eighth review).

Which k-grams count. A notice, and any text of at most SHORT bytes of letters and digits, gives every k-gram it
has, so a copy keeps only the features that reach into the text around it or into a part of its own (eleventh
review). A longer text gives its selected k-grams (prose.W), which a copy selects too, but near its edges and
where it differs. Each notice is read with "http://" and with "https://".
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

# The licences Debian keeps in /usr/share/common-licenses, by the names its copyright files give them
DEBIAN = (("GNU General Public License", "GPL", ("1", "2", "3")),
          ("GNU Lesser General Public License", "LGPL", ("2.1", "3")),
          ("GNU Library General Public License", "LGPL", ("2",)),
          ("GNU Free Documentation License", "GFDL", ("1.2", "1.3")),
          ("Apache License", "Apache", ("2.0",)), ("Mozilla Public License", "MPL", ("1.1", "2.0")),
          ("Artistic License", "Artistic", ("",)), ("Creative Commons CC0 1.0 Universal license", "CC0", ("1.0",)))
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


def debian_pointers() -> list[str]:
    """The sentences by which Debian's copyright files point to a licence in /usr/share/common-licenses: on Debian
    systems or Debian GNU/Linux systems, its complete or full text, by its name with or without a version, or by
    the name of its file, can be or may be found in, or is in, that file."""
    out = []
    for name, short, versions in DEBIAN:
        for v in versions:
            file = f"{short}-{v}" if v else short
            names = [f"the {name}", f"the {file}", f"the {file} license"]
            if v:
                names += [f"the {name} version {v}", f"version {v} of the {name}", f"the {name}, version {v}"]
            for where in ("On Debian systems", "On Debian GNU/Linux systems"):
                for full in ("complete", "full"):
                    for n in names:
                        for verb in ("can be found in", "may be found in", "is in", "is available in"):
                            out.append(f"{where}, the {full} text of {n} {verb} `/usr/share/common-licenses/{file}'.")
    return out


def notices() -> list[str]:
    """Every notice written out in this script, in each form it is read in."""
    out = [ASF, DOCSTRIP, ISOC, *DEP5]
    for charset in ("CHARSET", "UTF-8", "ISO-8859-1"):
        out.append(GETTEXT.replace("CHARSET", charset))
        out.append(GETTEXT.replace("CHARSET", charset).split('"Plural-Forms')[0])
    out += gnu_notices() + debian_pointers()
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


def render(nodes: list, bullets: bool, optional: bool) -> str:
    out = []
    for n in nodes:
        if isinstance(n, str):
            out.append(n)
        elif isinstance(n, Optional):
            if optional:
                out.append(render(n.children, bullets, optional))
        elif bullets or n.name != "bullet":
            out.append(render(n.original, bullets, optional))
    return "".join(out)


def forms(template: str) -> set[str]:
    """A template's four forms: with and without list markers, with and without optional parts."""
    nodes, end = parse(template)
    if end != len(template):
        raise ValueError(f"the template stops at {end} of {len(template)}")
    return {render(nodes, b, o) for b in (True, False) for o in (True, False)}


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
            feats |= text_features(text)
            texts += 1
        for text in forms(d.get("standardLicenseHeaderTemplate") or "") - {""}:
            for url in {text, text.replace("https://", "http://"), text.replace("http://", "https://")}:
                feats |= text_features(url, every=True)
            headers += 1
    print(f"SPDX: {len(licences)} licences and {len(exceptions)} exceptions in {texts} forms, {headers} notice "
          f"forms: {len(feats)}")
    written = notices()
    for text in written:
        for url in {text, text.replace("https://", "http://"), text.replace("http://", "https://")}:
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
    runs = {h for b in range(256) for h in prose.fingerprints(bytes([b]) * 256, "run.txt")}
    print(f"runs of one byte: {len(runs)}, {len(runs - feats)} of them new")
    feats |= runs
    out = Path(args.out) / "background_prose_v1.u64"
    out.write_bytes(b"".join(h.to_bytes(8, "big") for h in sorted(feats)))
    print(f"{out}: {len(feats)} prose features, k={prose.K}, w={prose.W}")


if __name__ == "__main__":
    main()
