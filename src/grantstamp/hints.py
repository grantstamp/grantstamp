# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What a file says about whose it is, for the report that an owner reads before registering (0.7.9).

Nothing here is proof, and nothing here leaves the machine. A hint only asks the owner a question, so that a library
or a font that a project ships is not claimed by mistake. These are the hints:

- the file names someone: a copyright line of a text, the version block of a Windows program, the names in a font
- the file carries a signature that does not count, as one made with SHA-1, but still names someone
- the file has the name of a part that an engine or a tool puts in every project that uses it
- the file is a font that names nobody, or that cannot be read here
- the licence that lies nearest to the file, in its folder or above, names someone, or is one of that folder's own that
  names nobody
- the file lies in a folder that projects keep for other people's code, or in a package

The names come from the files, so they are untrusted text: they are cut, and control characters are taken out.
"""

from __future__ import annotations

import re
import struct
import unicodedata
import zlib
from functools import lru_cache
from typing import Any, Iterable

from .util import sha256_hex

HEAD = 8192          # bytes of a text's start that are read: a copyright line stands at the top
MAX_NAMES = 6        # names kept for one file
MAX_NAME = 80        # characters of one name
MAX_LINE = 120       # characters of the line of a file that is shown to its owner
MAX_FONT = 64 << 20  # bytes of a font that is read
MAX_RESOURCES = 64 << 20   # bytes of a program's resources that are looked through for its version block

# ---------------------------------------------------------------- names
YEAR = r"(?:19|20)\d\d"
# not in a longer word, as "Copyright-Hinweise" and "Copyright- und Lizenzdetails" are
_MARK = re.compile(r"(?:SPDX-File)?copyright(?:text)?\b(?!-\s?[^\W\d_]):?|\(c\)|&copy;|\u00a9", re.I)
_CALL = re.compile(r"\s*[:=]\s*[\w.$]+\(")   # what code gives something called copyright
_YEARS = re.compile(
    rf"\b{YEAR}\b(?:\s*(?:-|to|until|through|\u2013|\u2014|/)\s*(?:\d\d(?:\d\d)?\b|present\b|now\b|today\b))?"
    r"|\b(?:19|20)(?:XX|YY)\b|\bpresent\b", re.I)


def _words(*groups: str) -> str:
    """The alternatives of a pattern, from lines of them with a space between any two."""
    return "|".join(w.replace("_", " ") for g in groups for w in g.split())


# where the holder's name ends: the licence, a sentence, an address
_CUT = re.compile(
    r"\b(?:" + _words(
        r"all_rights? some_rights licen[sc]ed? licen[sc]es? released permission distributed used_with used_under",
        r"with_reserved see published for_more for_details portions_of based_on visit contact") + r")\b"
    r"|\bthis (?:" + _words(
        "file program software code library work font source project document is") + r")\b"
    r"|\bunder (?:the|an?|GNU|A?GPL|LGPL|MIT|BSD|Apache|Creative|CC)\b"
    r"|https?:|\bwww\.|[<>{}|\\\"]|\*/|\s-{2,}|\s{3,}|\t", re.I)
# an abbreviation before a full stop, which ends no sentence: one letter, or one of these
_SHORT = re.compile(r"(?:\b\w|\b(?:" + _words(
    r"inc ltd co corp llc jr sr dr st mr mrs ms prof bros dept univ intl s\.a e\.v b\.v") + r"))$", re.I)
# words after a name that say what kind of holder it is, not who. Two names that differ only by them are one
_KIND = re.compile(r"\b(?:" + _words(
    "inc incorporated corp corporation ltd limited llc llp lp plc gmbh kg ag ab as aps oy oyj bv nv sa sas sarl srl",
    "spa pty pte kk co company companies holdings and the contributors? authors? developers? maintainers? team",
    "project projects others et al its respective original individual various owners? holders? copyright credits?",
    "file members? affiliates subsidiaries or of by a an per") + r")\b")
_LEAD = re.compile(r"^(?:(?:" + _words(
    "and by to from portions? parts? the a an to_the held_by owned_by assigned_to of or and/or") + r")\s+)+", re.I)
# what kind of company it is stands after a comma, and is no name of its own, as in "Foo, Inc."
_KIND_AFTER = re.compile(r",\s*(?=(?:" + _words(
    r"Inc LLC L\.L\.C Ltd Limited Corp Corporation Co GmbH S\.A B\.V PBC LLP LP Pty") + r")\b)", re.I)
# what ends a list of names, as in "Foo and others". Taken off word by word: as a pattern that repeats, it could take
# hours on one odd line (0.7.9 review)
_ENDS = [e.split() for e in ("and/or its affiliates", "and its affiliates", "and affiliates", "et al", "and others",
                             "others", "and")]
# several words in small letters are a phrase, but for one that says so, such as "fd developers"
_GROUP = re.compile(r"\b(?:contributors|authors|developers|maintainers|team|project|community|foundation)$|\s@\s\S+$")
# what a template leaves open names nobody, and neither does a sentence about copyright
_NOBODY = re.compile(r"^(?:" + _words(
    "your_name yourname full_?name author_name company_name insert_.* yyyy year name todo.* none unknown n/?a foo bar",
    "foobar baz blah.* lorem.* acme example organi[sz]ation person_or_organization package_s?_?.* true false null nil",
    r"undefined content value com\.example\S* example\.\w+ john_doe jane_doe open_source dictionary",
    "(?:original|modified|derived|derivative)_works? modifications? additions? changes?",
    "(?:the_)?gnu_(?:lesser_|affero_|library_)?general_public(?:_licen[cs]e)?",
    r"string self text html title const var let return function auto default") +
    r"|name of (?:the )?(?:copyright |author|owner).*|.*\bcopyright holder\b.*|cc[ -]?(?:by|0)\b.*)$", re.I)
_CONSTANT = re.compile(r"[A-Z\d]+(?:_[A-Z\d]+)+")   # a name in code, such as IDC_STATIC
_NOTICE = re.compile(r"^(?:" + _words(
    "notice and or & in on is are laws? license licence information info holders? owners? headers? text date years?",
    "status statement protected claims? assignment act string field for if to as from with this that lines? checks?",
    "you we i it they all any each attribution",
    "page terms policy policies details infringement symbol sign not does will can may must shall should has have was",
    "were be at which where when remains? belongs? files? comments? block messages? materials? works? issues? free",
    "only grants? permissions? transfers? disclaimer marks? tags? labels? property properties values? patents? trade",
    "trademarks?") + r")\b", re.I)
_EDGES = " \t.:-*#'`=~_!$%^+?&[]()\u2013\u2014\u2022\ufffd"   # what can stand around a name and is no part of it
_ASIDE = re.compile(r"^[^\w(\[]*(?:\([^)]*\)|\[[^\]]*\])+\s*(?=[^\W\d_])")   # "[dates of publication] " before a name
# a name's first word: with a capital letter in it, as "Foo", "jQuery" and "id Software" have
_NAME = re.compile(r"(?:The |by )?(?:[^\W\d_a-z]|[a-z]+[A-Z]|[a-z]{1,3} [A-Z])")
# a sign with no word and no year, such as "(c)", counts only before words that each start as a name does, and either at
# the start of a comment or of a part of it, or when an address follows them. Code is full of "(c)"
_BANNER = re.compile(r"\s*(?:/\*+!?|\*)?\s*(?:@(?:license|preserve)\s+)?([\w@./-][\w@./ -]{1,38}?)\s+(?:-\s+)?"
                     r"v?\d+\.\d[\w.+-]*(?=[\s|,*]|$)", re.I)
_GRANTED = re.compile(r"licen[cs]e|\b(?:MIT|BSD|Apache|A?GPL|LGPL|ISC)\b", re.I)
_ADDRESS = re.compile(r"<[^<>\s]+(?:@|://)")
_APART = re.compile(r"(?:^|[|/*#;!,>\u2013\u2014-])[\s*/#!-]*$")
_PROPER = r"(?:[^\W\d_a-z][\w.'\u2019-]*|[a-z]+[A-Z]\w*)"
_SIGNED = re.compile(
    rf"(?:\([cC]\)|&copy;|\u00a9)\s*(?:by\s+)?{_PROPER}(?:,?\s+(?:{_PROPER}|&|and|of|the|for|d[aei]|v[ao]n|de[nr]|"
    r"others?|contributors|authors))*\s*(?:$|[<|,;\]\"'\u2013\u2014]|\*/|-\s|https?:|\.\s|\.$)")
_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")   # what colors a terminal
_WORDS = re.compile(r"[^\W\d_]{2}\S*\s+\S*[^\W\d_]{2}")   # two words, one after the other


def tidy(text: str, most: int = MAX_NAME) -> str:
    """One line of plain characters from a file's own words, cut to so many."""
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= most else text[:most - 3].rstrip() + "..."


@lru_cache(maxsize=1 << 17)   # asked about the same ones many times
def name_key(name: str) -> str:
    """What two spellings of one name have in common: "Valve Corporation" and "VALVE" are one, and so are "The Foo
    Authors" and "Foo contributors". "" for a phrase that names nobody, such as "the original author or authors"."""
    s = unicodedata.normalize("NFKC", name).casefold().replace("'", "").replace("\u2019", "")
    s = re.sub(r"\b([a-z])\.(?=[a-z]\b)", r"\1", s)   # "s.a." and "l.l.c" as one word
    s = re.sub(r"[^\w]+", " ", s).replace("_", " ")
    s = re.sub(r"\s+", " ", _KIND.sub(" ", s)).strip()
    return s if len(s) > 1 and re.search(r"[^\W\d_]", s) else ""


def _sentence_end(s: str) -> str:
    """The text up to its first full stop that ends a sentence."""
    for m in re.finditer(r"\.(?:\s|$)", s):
        if not _SHORT.search(s[:m.start()]):
            return s[:m.start()]
    return s


def _ended(name: str) -> str:
    """A name without what ends a list of names."""
    words = name.split()
    while words:
        bare = [w.strip(",&.;").lower() for w in words[-3:]]
        n = next((len(e) for e in _ENDS if bare[-len(e):] == e), 1 if not bare[-1] else 0)
        if not n:
            break
        del words[-n:]
    return " ".join(words)


def _split(s: str) -> list[str]:
    """The names in the text after a copyright mark and its years."""
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)?", r"\1", s)   # a link in Markdown is its text
    s = re.sub(r"\([^)]*\)|\[[^\]]*\]|(?<=\w)\s\([^)]*$|\S+@\S+|\S+\s(?:at|AT)\s\S+\s(?:dot|DOT)\s\S+", " ", s)
    s = re.sub(r"(?<=\w )\"([\w.' -]{1,30})\"(?= \w)", r"\1", s)   # a nickname, as in: Tom "Butch" Wesley
    s = _KIND_AFTER.sub(" ", _sentence_end(_CUT.split(s, maxsplit=1)[0]))
    s = re.sub(r"\son\s[\s\d/.-]*$", "", s)   # and a day
    out = []
    for part in re.split(r"[,;/]|\s+-\s+|\s[\u2013\u2014\u2022\u00b7]\s", s):
        part = re.sub(r"^[uUrRbBfF]?['`]", "", part).strip(_EDGES)
        part = _ended(_LEAD.sub("", part)).strip(_EDGES)
        if not 0 < len(part) <= 100 or len(part.split()) > 10 or " = " in part or not name_key(part):
            continue
        if not _NOBODY.match(part) and not _CONSTANT.fullmatch(part) and (
                " " not in part or part.lower() != part or _GROUP.search(part)):
            out.append(part)
    return out


def _names_of_line(line: str, strict: bool = False) -> list[str]:
    """The holders that one line names. A line counts when a year stands near its copyright mark, or when the mark is
    the word with its sign, "Copyright (c)", or the word or the sign before a name. So a sentence about copyright, or a
    function's argument named c, gives nothing. ``strict``: a year, or the word with its sign, has to stand there."""
    first = _MARK.search(line)
    if not first:
        return []
    rest = line[first.start():]
    marks = [m.group(0).lower() for m in _MARK.finditer(rest[:40])]
    word = any(m.startswith(("copyright", "spdx")) for m in marks)
    sign = any(not m.startswith(("copyright", "spdx")) for m in marks)
    bare = _MARK.sub("\0", rest)
    if _CALL.match(line, first.end()):
        return []
    year = _YEARS.search(bare[:60])
    # a gap of three spaces ends a name, as in the comment boxes of older code, but not one that a year leaves. A year
    # or a mark between two names stands for a comma, as in "2010 Jane Doe 2024 Foo Games"
    text = re.sub(r"[\s,]*\0[\s\0,]*(.?)", lambda m: (" " if m[1].islower() else ", ") + m[1], _YEARS.sub("\0", bare))
    text = _ASIDE.sub("", text).lstrip(" ,.:;-*/#\t'\"=>[]()\u2013\u2014")
    if not year and not (word and sign):
        name = _SIGNED.match(rest) if not word else None
        if strict or not (_NAME.match(text) if word else name and (
                _APART.search(line[:first.start()]) or _ADDRESS.match(rest, name.end() - 1))):
            return []   # the word before a name, or the sign alone before one
    if not year and _NOTICE.match(text):
        return []
    return _split(re.sub(r"(?<=\s)\d{1,4}(?=[\s,.])|^\d{1,4}\b", " ", text))


def _text(head: bytes) -> str:
    """The start of a text, in the encoding it seems to be in, without what colors a terminal."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = head.decode("utf-16", "ignore")
    else:
        try:
            text = head.decode("utf-8")
        except UnicodeDecodeError as exc:   # it may end inside a character, or be in an older encoding
            text = head[:exc.start].decode("utf-8") if len(head) - exc.start < 4 else head.decode("cp1252", "replace")
    return _ESCAPE.sub("", text)


def names_in_text(head: bytes) -> list[str]:
    """Who the copyright lines at the start of a text name, each once, in order. Of a script or a style with none, the
    library that its first comment says it is, with a version and a licence, as "normalize.css v8.0.1 | MIT"."""
    return _names_in_lines(_text(head).splitlines())[0]


def _shown(line: str) -> str:
    """A line of a text as its owner is shown it, without the marks of a comment."""
    return tidy(line[:400], MAX_LINE).removesuffix("-->").removesuffix("*/").lstrip(" */#;-|<!%").rstrip(" *#;|")


def _names_in_lines(lines: list[str]) -> tuple[list[str], str, dict[str, str]]:
    """The names in the lines of a text, and the line by which its owner can judge it: the first that names someone, or
    else the first with some words. And for each name that stands in another line, that one."""
    out: dict[str, str] = {}
    said, says = "", {}
    for i, line in enumerate(lines):
        if not _MARK.search(line):
            continue
        got = _names_of_line(line[:400])
        if not got and i + 1 < len(lines) and _YEARS.search(line) and _MARK.search(line):
            # the holder on the next line, as in "Copyright 1996-2018 by" and then the names
            left = _YEARS.sub(" ", _MARK.sub(" ", line)).strip(" ,.:;-*/#\t'\"%|=").lower()
            follows = lines[i + 1].strip(" \t*/#;-|'\"")
            if left in ("", "by") and re.match(r"[^\W\d_a-z]", follows) and not _NOTICE.match(follows):
                got = _split(follows[:200])
        for name in got:
            if out.setdefault(name_key(name), tidy(name)) not in says:
                says[out[name_key(name)]] = line
            said = said or line
        if len(out) >= MAX_NAMES:
            break
    if not said:
        said = next((x for x in lines[:200] if _WORDS.search(x[:400]) and not x.startswith("#!")), "")
    said = _shown(said)
    if not out and (by := _author(lines)):
        return *by, {}
    if not out and re.match(r"\s*/\*[*!]", "\n".join(lines[:3])) and any(_GRANTED.search(x[:400]) for x in lines[:6]):
        banner = next((m for x in lines[:3] if (m := _BANNER.match(x[:400]))), None)
        if banner and name_key(banner[1]):
            return [tidy(banner[1])], said, {}
    names = list(out.values())[:MAX_NAMES]
    return names, said, {n: line for n in names if (line := _shown(says[n])) != said}


_COMMENT = re.compile(r"/\*|\*|//|#|--|;|<!--|%|\"\"\"|'''")
_BY = re.compile(r"[*/#;%-]*\s*(?:@author\b|authors?\b(?=\s?:)|(?:written|created) by\b)[\s:]*([^\s:].*)", re.I)
_LICENSED = re.compile(r"@licen[cs]e\b|\blicen[cs]ed? (?:under|:)|\blicen[cs]e:|\breleased under\b|\bpublic domain\b|"
                       r"\b(?:MIT|BSD|Apache|A?GPL|LGPL|ISC|zlib) licen[cs]e", re.I)


def _author(lines: list[str]) -> tuple[list[str], str] | None:
    """Whom the first comment of a script gives as its author, where the same comment grants a licence, and the line
    that says so. An author line alone names people of the project itself."""
    some = [x[:400].strip() for x in lines[:80]]
    start = next((i for i, x in enumerate(some[:20]) if x and not x.startswith("#!")), None)
    if start is None or not _COMMENT.match(some[start]):
        return None
    block, top = some[start].startswith(("/*", "<!--", '"""', "'''")), []
    for x in some[start:start + 60]:
        if not block and not _COMMENT.match(x):
            break
        top.append(x)
        if "*/" in x or "-->" in x or len(top) > 1 and block and x.endswith(('"""', "'''")):
            break
    said = next((x for x in top if _BY.match(x)), None)
    if said is None or not any(map(_LICENSED.search, top)):
        return None
    names = _split(_BY.match(said)[1])   # type: ignore[index]
    return ([tidy(n) for n in names[:MAX_NAMES]], _shown(said)) if names else None


# ---------------------------------------------------------------- licences
_LICENCE = re.compile(r"^(?:licen[cs]es?|copying|copyright|unlicen[cs]e)(?:[.\-_].*)?$", re.I)
_NO_LICENCE = re.compile(r"\.(?:svg|png|json|ya?ml|xml|html?|js|ts|go|php|py|rb|java|cs|c|h|sh|tmpl|css|lock)$", re.I)
_README = re.compile(r"^readme(?:\.\w+)?$", re.I)
_SAID = re.compile(r"^this (?:software|library|program|package|module|work|project) is (?=copyright)", re.I)
LONG = 64 << 10      # bytes of a licence or a README that are read: the Apache License names its holder at its end
_LICENCES = re.compile(r"(?:^|[/_-])(?:licen[cs]es?|legal|copyrights?|notices?)$", re.I)
# whom the texts of licences name themselves, which is not who granted them
_AUTHORS = {"free software foundation", "sam hocevar", "creative commons", "apache software foundation",
            "sil international", "open source initiative"}


def in_licences(path: str) -> bool:
    """Whether a file is the text of a licence in a folder of them, as "LICENSES/LGPL-3.0-only.txt"."""
    folder, _, name = path[-400:].rpartition("/")
    return bool(re.search(r"(?:^|/)licen[cs]es?$", folder, re.I)) and not _NO_LICENCE.search(name)


def is_licence(name: str, folder: str) -> bool:
    """Whether a file, by its name, is the licence of the folder that it lies in. One in a folder of licences is not:
    those are about other things."""
    return bool(_LICENCE.match(name)) and not _NO_LICENCE.search(name) and not _LICENCES.search(folder)


def licence_size(name: str, folder: str) -> int:
    """How many bytes of a file are read for the licence of the folder that it lies in, or 0 when it is none. The README
    of a folder in the project counts too, as that of a library often ends with its licence."""
    return LONG if is_licence(name, folder) or folder and _README.match(name) and not _NO_LICENCE.search(name) else 0


# words that the texts of licences have. A page about licences, or a script that lists them, hardly has three of these
_GRANTS = frozenset("warranty warranties permission permissions permitted redistribute redistribution redistributions "
                    "licensor liability liable hereby granted grants merchantability infringement convey".split())


def licence_text(head: bytes) -> str:
    """What tells the text of one licence from another's: a digest of its words, without the lines that name whom it is
    from. "" for a text that is no licence, such as a line that says where it is."""
    lines = (line.strip(" \t*#/>-") for line in _text(head).splitlines())
    words = re.findall(r"[a-z\d]+", " ".join(line for line in lines if not _MARK.match(line)).lower())
    if head[:2] == b"#!" or len(words) < 50 or len(_GRANTS.intersection(words)) < 3:
        return ""
    return sha256_hex(" ".join(words).encode())[:16]


def names_in_licence(head: bytes) -> list[str]:
    """Whom the licence of a folder names, in lines of their own that start with a copyright mark. A licence's text
    speaks of copyright too, and names who wrote that text."""
    lines = (_SAID.sub("", line.strip(" \t*#/>-")) for line in _text(head).splitlines())
    named = (n for line in lines if _MARK.match(line) for n in _names_of_line(line[:400], strict=True))
    return list({name_key(n): tidy(n) for n in named if name_key(n) not in _AUTHORS}.values())[:MAX_NAMES]


def _plain(value: str) -> list[str]:
    """The names in a field that holds nothing else, such as a program's company."""
    return _names_of_line(value) or _split(_YEARS.sub(" ", _MARK.sub(" ", value)))


# ---------------------------------------------------------------- Windows programs
def _resources(data: Any) -> Any:
    """The resources of a Windows program, as a part of its bytes, or None."""
    if len(data) < 0x40 or bytes(data[:2]) != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 + 240 > len(data) or bytes(data[pe:pe + 4]) != b"PE\0\0":
        return None
    sections, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    folders = pe + 24 + (112 if struct.unpack_from("<H", data, pe + 24)[0] == 0x20B else 96)
    rva, size = struct.unpack_from("<II", data, folders + 8 * 2)
    if not size:
        return None
    for i in range(min(sections, 96)):
        at = pe + 24 + optional + 40 * i + 8
        if at + 16 > len(data):
            return None
        virtual, address, raw, offset = struct.unpack_from("<4I", data, at)
        if address <= rva < address + max(virtual, raw):
            start = offset + rva - address
            return data[start:start + min(size, MAX_RESOURCES)]
    return None


def _version_field(block: bytes, field: str) -> str:
    """A text of a version block, as Windows keeps it: its length, the length of its value, and its kind, then its name
    and its value in UTF-16."""
    key = field.encode("utf-16-le") + b"\0\0"
    i = block.find(key)
    while i >= 6:
        whole, count, kind = struct.unpack_from("<3H", block, i - 6)
        if kind in (0, 1) and count and count <= whole < 4000:
            a = i + len(key)
            a += -(a - (i - 6)) % 4
            text = bytes(block[a:a + 2 * count]).decode("utf-16-le", "replace").split("\0")[0].strip()
            if text:
                return text
        i = block.find(key, i + 2)
    return ""


def names_in_program(data: Any) -> list[str]:
    """Who the version block of a Windows program names: its company, and the holder in its copyright field."""
    block = _resources(data)
    if block is None:
        return []
    block = bytes(block)
    out: dict[str, str] = {}
    for field in ("CompanyName", "LegalCopyright"):
        for name in _plain(_version_field(block, field)[:400]):
            out.setdefault(name_key(name), tidy(name))
    return list(out.values())[:MAX_NAMES]


# ---------------------------------------------------------------- fonts
def _name_table(data: Any) -> bytes:
    """The table of names of a TrueType or OpenType font, of the first font of a collection, or of a WOFF."""
    start = 0
    if bytes(data[:4]) == b"ttcf":
        start = struct.unpack_from(">I", data, 12)[0]
    if bytes(data[:4]) == b"wOFF":
        for i in range(min(struct.unpack_from(">H", data, 12)[0], 128)):
            tag, at, packed, full = struct.unpack_from(">4s3I", data, 44 + 20 * i)
            if tag == b"name" and full <= 1 << 20:
                raw = bytes(data[at:at + packed])
                return zlib.decompressobj().decompress(raw, 1 << 20) if packed < full else raw
        return b""
    for i in range(min(struct.unpack_from(">H", data, start + 4)[0], 128)):
        tag, _, at, size = struct.unpack_from(">4s3I", data, start + 12 + 16 * i)
        if tag == b"name":
            return bytes(data[at:at + min(size, 1 << 20)])
    return b""


def names_in_font(data: Any) -> list[str]:
    """Who a font names: the holder in its copyright line, or else its maker, or else its designer."""
    table = _name_table(data)
    if not table:
        return []
    _, count, text = struct.unpack_from(">3H", table, 0)
    said: dict[int, str] = {}
    for j in range(min(count, 1000)):
        platform, _, _, kind, length, at = struct.unpack_from(">6H", table, 6 + 12 * j)
        if kind in (0, 8, 9) and kind not in said:
            raw = table[text + at:text + at + length]
            got = raw.decode("utf-16-be" if platform in (0, 3) else "latin-1", "replace").strip()
            if got:
                said[kind] = got[:400]
    for kind in (0, 8, 9):
        names = _names_of_line(said.get(kind, "")) if kind == 0 else _plain(said.get(kind, ""))
        if names:
            return list({name_key(n): tidy(n) for n in names}.values())[:MAX_NAMES]
    return []


FONTS = (b"\0\1\0\0", b"OTTO", b"true", b"ttcf", b"wOFF")


def font_of(data: Any) -> Any:
    """The font that a file holds, b"" for one that cannot be read here, or None when it is no font. A WOFF 2 is packed
    with Brotli, which Python does not come with. An old web font (EOT) holds a TrueType font, mostly as it is."""
    head = bytes(data[:36])
    if head[:4] in FONTS:
        return data
    if head[:4] == b"wOF2":
        return b""
    if len(head) == 36 and head[34:36] == b"LP" and head[8:12] in (b"\0\0\1\0", b"\1\0\2\0", b"\2\0\2\0"):
        size, font, _, flags = struct.unpack_from("<4I", head, 0)
        if flags & 0x4 or not 36 < size <= len(data) or not 0 < font < size:   # compressed, or odd
            return b""
        inner = bytes(data[size - font:size])
        return inner.translate(bytes(i ^ 0x50 for i in range(256))) if flags & 0x10000000 else inner
    return None


def read(data: Any, kind: str) -> dict[str, Any]:
    """What a file says of whose it is, by its content (bytes, a memoryview or a map of the file): ``names``, the
    ``line`` of a text by which its owner can judge it, the ``lines`` of the names that stand in others, and ``font``
    for a font that names nobody, or whose names cannot be read here. Few projects draw their own."""
    names: list[str] = []
    font, line, lines = None, "", {}
    try:
        if kind == "pe":
            names = names_in_program(data)
        elif kind in ("code", "text"):
            names, line, lines = _names_in_lines(_text(bytes(data[:HEAD])).splitlines())
        elif kind == "binary" and len(data) <= MAX_FONT:
            font = font_of(data)
            names = names_in_font(font) if font else []
    except (struct.error, ValueError, IndexError, zlib.error):   # a file that is not what it seems says nothing
        pass
    return {**({"names": names} if names else {}), **({"font": True} if font is not None and not names else {}),
            **({"line": line} if line else {}), **({"lines": lines} if lines else {})}


# ---------------------------------------------------------------- places and names of files
# Parts that an engine puts beside every program built on it, and files that tools write into a project or that many
# projects copy whole. The names last where the bytes change with each version: of 68 names in the Chromium Embedded
# Framework of 2019, 61 were there in 2024, and no file kept its bytes. So this is a short list of names, and never one
# of digests. It holds what the lab found in several projects, and the commonest entries of the list of vendored paths
# that GitHub Linguist keeps (0.7.9)
ENGINES = (
    ("Chromium", re.compile(
        r"(?:^|/)(?:locales|qtwebengine_locales)/[a-z]{2,3}(?:-[a-z0-9]+)?(?:_[a-z]+)?\.pak$"
        r"|(?:^|/)(?:chrome_\d+_percent|resources|cef\w*|devtools_resources|qtwebengine\w*)\.pak$"
        r"|(?:^|/)(?:v8_context_snapshot|snapshot_blob|natives_blob)\w*\.bin$|(?:^|/)meipreload/"
        r"|(?:^|/)(?:libegl|libglesv2|ffmpeg|vk_swiftshader)\.dll$", re.I)),
    ("Qt", re.compile(r"(?:^|/)translations/qt\w*\.qm$|(?:^|/)qt\w*_[a-z]{2}(?:_[a-z]+)?\.qm$", re.I)),
    ("Gradle", re.compile(
        r"(?:^|/)gradlew(?:\.bat)?$|(?:^|/)gradle/wrapper/gradle-wrapper\.(?:jar|properties)$", re.I)),
    ("Maven", re.compile(r"(?:^|/)mvnw(?:\.cmd)?$|(?:^|/)\.mvn/wrapper/", re.I)),
    ("the GNU build tools", re.compile(
        r"(?:^|/)(?:config\.(?:guess|sub)|aclocal\.m4|libtool\.m4|lt(?:main\.sh|options\.m4|sugar\.m4|version\.m4|"
        r"~obsolete\.m4)|install-sh|depcomp|texinfo\.tex)$", re.I)),
    ("SDL", re.compile(r"(?:^|/)org/libsdl/app/[^/]+\.java$", re.I)),
    ("TextMesh Pro", re.compile(r"(?:^|/)textmesh ?pro/", re.I)),
    ("jQuery", re.compile(r"(?:^|/)jquery(?:[.-](?:\d\w*|min|slim|ui|migrate|core|effects))*\.(?:js|css)$|"
                          r"(?:^|/)ui-(?:icons_[0-9a-f]{6}_256x240|bg_\w+_\d+x\d+)\.png$", re.I)),
    ("Bootstrap", re.compile(
        r"(?:^|/)bootstrap(?:[.-](?:\d\w*|min|bundle|esm|grid|reboot|utilities|theme|icons|rtl))*\.(?:js|css)$", re.I)),
)
_OTHERS = re.compile(r"(?i:node_modules|bower_components|vendors?|vendored|_vendor|third[_-]?part(?:y|ies)|"
                     r"3rd[_-]?part(?:y|ies)|externals?|extern|extlibs?|site-packages)|Carthage|Pods")
_OTHERS_AT_TOP = re.compile(r"deps|dependencies", re.I)   # deeper down, these are mostly a project's own code
_PACKAGES = (".whl", ".jar", ".aar", ".gem", ".nupkg", ".egg", ".crate", ".tgz")
# archives that are not opened here. One with a version in its name is a release, as "six-1.16.0.tar.gz" is
_PACKED = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz", ".7z", ".rar")
_VERSION = re.compile(r"(?<=[a-z\d])[-_]v?\d+(?:\.\d+)+", re.I)
# what lies at the top of an archive that is a package, or in the one folder that it holds
_MANIFESTS = re.compile(r"(?:[^/]+/)?(?:PKG-INFO|METADATA|setup\.(?:py|cfg)|pyproject\.toml|package\.json|"
                        r"composer\.json|cargo\.toml|go\.mod|pom\.xml|[^/]+\.(?:nuspec|gemspec|podspec|cabal))", re.I)
MAX_PATH = 2000   # characters of a path that are looked at: a crafted archive can hold names of any length


@lru_cache(maxsize=1 << 17)   # asked about the same ones many times
def engine_of(path: str) -> str:
    """The engine or tool that puts a file of this name in a project, or ""."""
    return next((name for name, names in ENGINES if names.search(path)), "") if len(path) <= MAX_PATH else ""


@lru_cache(maxsize=1 << 17)   # asked about the same ones many times
def place_of(path: str) -> str:
    """The folder for other people's code that a file lies in, as the start of its path, or ""."""
    if len(path) > MAX_PATH:
        return ""
    parts = path.split("/")
    for k, part in enumerate(parts[:-1]):
        if _OTHERS.fullmatch(part) or (k == 0 or parts[k - 1].endswith("!")) and _OTHERS_AT_TOP.fullmatch(part):
            return "/".join(parts[:k + 1])
    return ""


def is_package(archive: str, members: Iterable[str] = ()) -> bool:
    """Whether an archive in a project is a package, as others publish their code, by its name or by what is in it."""
    low = archive.lower()
    return low.endswith(_PACKAGES) or low.endswith(_PACKED) and bool(_VERSION.search(low.rsplit("/", 1)[-1])) \
        or any(len(m) <= MAX_PATH and _MANIFESTS.fullmatch(m) for m in members)


# folders with an everyday name say nothing of whose they are. One that is called as a library is, is the library's
_EVERYDAY = frozenset((
    "src source sources include includes inc header headers lib libs library libraries code app apps bin build builds "
    "dist out output doc docs documentation manual test tests testing spec specs fixture fixtures example examples "
    "sample samples demo demos script scripts tool tools util utils utility utilities helper helpers common core "
    "shared base misc other cmake make config configs conf cfg data asset assets resource resources res image images "
    "img icon icons font fonts sound sounds audio music texture textures model models shader shaders ui gui android "
    "ios macos macosx osx mac linux unix windows win win32 win64 x86 x64 arm64 amd64 package packages packaging "
    "plugin plugins module modules component components internal public private static media css js javascript java "
    "python lang language languages locale locales i18n translations main client server www web site website github "
    "workflows ci licenses licences licensing license licence legal platform platforms project projects file files "
    "vendor vendors theme themes style styles extension extensions addon addons mod mods template templates menu map "
    "maps game games engine engines graphics video videos art sprite sprites level levels scene scenes prefab prefabs "
    "material materials animation animations editor runtime user users api cmd pkg type types content contents "
    "install installer").split())
_PORTS = frozenset("android ios macos macosx linux windows test tests docs example examples demo".split())


def everyday(folder: str) -> bool:
    """Whether a folder has a name that any project's own folders have, as "src", "android-project" or "unit_tests"."""
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*", folder.rsplit("/", 1)[-1][:200])]
    return not words or words[-1] in _PORTS or all(w in _EVERYDAY for w in words)


_DOMAINS = frozenset(("com org net io de fr uk ru edu gov me dev eu nl ch at it jp cn br pl cz se no fi dk be es info "
                      "biz xyz app ai co us ca au tv gg sh name").split())


def java_maker(path: str) -> str:
    """Whose package a compiled Java class lies in, as "org.apache", by the start of its folders. Such a package is
    named by the address of whoever makes it, turned round. "" where the folders say nothing, as in packed code."""
    parts = path[:MAX_PATH].split("/")[:-1]
    if "classes" in parts:   # as in BOOT-INF/classes, and in the folder of a build with Gradle: classes/java/main
        parts = parts[parts.index("classes") + 1:]
        parts = parts[2:] if parts[:1] in (["java"], ["kotlin"], ["scala"], ["groovy"]) and parts[1:2] in (
            ["main"], ["test"]) else parts
    if parts[:2] == ["META-INF", "versions"]:
        parts = parts[3:]
    if not parts or len(parts[0]) < 2 and len(parts) < 2 or parts[0] == "META-INF":
        return ""
    if parts[0].lower() in _DOMAINS and len(parts) > 1:
        return ".".join(parts[:2])
    return parts[0] if len(parts[0]) > 2 else ""
