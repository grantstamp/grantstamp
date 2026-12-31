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
- the file is part of an add-on for a game engine, which says who made it
- the file lies in a folder that projects keep for other people's code, in one with a version number, or in a package

The names come from the files, so they are untrusted text: they are cut, and control characters are taken out.
"""

from __future__ import annotations

import re
import struct
import unicodedata
import zlib
from functools import lru_cache
from itertools import islice
from typing import Any, Collection, Iterable

from .util import sha256_hex

HEAD = 8192          # bytes of a text's start that are read in full: a copyright line stands at the top
PAST = 1000          # copyright marks past them that are looked at. Some libraries have their notice at the end
MAX_NAMES = 6        # names kept for one file
MAX_NAME = 80        # characters of one name
MAX_LINE = 120       # characters of the line of a file that is shown to its owner
MAX_LONG = 400       # characters of a line that are read, and bytes before such a mark in which its line has to begin
MAX_FONT = 64 << 20  # bytes of a font that is read
MAX_RESOURCES = 64 << 20   # bytes of a program's resources that are looked through for its version block

# ---------------------------------------------------------------- names
YEAR = r"(?:19|20)\d\d"
# not in a longer word, as "Copyright-Hinweise" and "Copyright- und Lizenzdetails" are
_MARK = re.compile(r"(?:SPDX-File)?copyright(?:text)?(?:\b|(?=__))(?!-\s?[^\W\d_]):?|\(c\)|&copy;|\u00a9", re.I)
# what code gives something called copyright. Some write a space before the arguments
_CALL = re.compile(r"\s*(?:[:=]\s*[\w.$]+\(|=\s*[\w.$]+\s\([^()]*\)\s*;)")
# what stands between such a key and its value
_KEY = re.compile(r"\w*[\"']?\s*(?:(?:=>|[:=,(])\s*[uUrRbBfF]{0,2}[\"'`]|>)")
_YEARS = re.compile(
    rf"\b{YEAR}\b(?:\s*(?:-|to|until|through|\u2013|\u2014|/)\s*(?:\d\d(?:\d\d)?\b|(?:present|now|today|current)\b))?"
    r"|\b(?:19|20)(?:XX|YY)\b|\bpresent\b"   # and what a build puts one in for, as "@CURRENT_YEAR@" and "{{ year }}"
    r"|@\w{0,20}year\w{0,20}@|\$?\{{1,2}[\s\w.]{0,30}year[\s\w.()]{0,30}\}{1,2}", re.I)


def _words(*groups: str) -> str:
    """The alternatives of a pattern, from lines of them with a space between any two."""
    return "|".join(w.replace("_", " ") for g in groups for w in g.split())


# where the holder's name ends: the licence, a sentence, an address
_CUT = re.compile(
    r"\b(?:" + _words(
        r"all_rights? some_rights (?:(?:multi|dual|dually)[_-])?licen[sc]ed? licen[sc]es? released permission",
        r"distributed used_with used_under",
        r"with_reserved see published for_more for_details portions_of based_on visit contact",
        r"created(?!\s+by)") + r")\b"
    r"|\bthis (?:" + _words(
        "file program software code library work font source project document is") + r")\b"
    r"|\bunder (?:the|an?|GNU|A?GPL|LGPL|MIT|BSD|Apache|Creative|CC)\b"
    r"|\b(?:MIT|BSD|ISC|X11|zlib|Apache|Boost|A?GPL|LGPL|MPL)(?:[ -][\w.]+){0,2} licen[cs]ed?\b"
    r"|https?:|\bwww\.|[<>{}|\\\"\u201c\u201d]|\*/|\s-{2,}|\s{3,}|\t", re.I)
# an abbreviation before a full stop, which ends no sentence: one letter, or one of these
_SHORT = re.compile(r"(?:\b\w|\b(?:" + _words(
    r"inc ltd co corp llc jr sr dr st mr mrs ms md prof bros dept univ intl s\.a e\.v b\.v") + r"))$", re.I)
# words after a name that say what kind of holder it is, not who. Two names that differ only by them are one
_KIND = re.compile(r"\b(?:" + _words(
    "inc incorporated corp corporation ltd limited llc llp lp plc gmbh kg ag ab as aps oy oyj bv nv sa sas sarl srl",
    "spa pty pte kk co company companies holdings and the contributors? authors? developers? maintainers? team",
    "project projects others et al its respective original individual various owners? holders? copyright credits?",
    "file members? affiliates subsidiaries or of by a an per") + r")\b")
_LEAD = re.compile(r"^(?:(?:" + _words(
    "and by to from portions? parts? the a an to_the held_by owned_by assigned_to of or and/or",
    "(?:created|edited|modified|adapted|remixed|arranged|composed)_by",
) + r")\s+|for\s[\w.+-]{1,30}:\s+(?=by\s))+", re.I)
# what kind of company it is stands after a comma, and is no name of its own, as in "Foo, Inc."
_KIND_AFTER = re.compile(r",\s*(?=(?:" + _words(
    r"Inc LLC L\.L\.C Ltd Limited Corp Corporation Co GmbH S\.A B\.V PBC LLP LP Pty") + r")\b)", re.I)
# the town and the state of a company in the United States, as in "VA Linux Systems, Inc., Sunnyvale, California"
_TOWN = re.compile(r"(?<=\w)[.,]*,\s*[A-Z][\w.' -]{1,30},\s*(?:" + _words(
    "Alabama Alaska Arizona Arkansas California Colorado Connecticut Delaware Florida Georgia Hawaii Idaho Illinois",
    "Indiana Iowa Kansas Kentucky Louisiana Maine Maryland Massachusetts Michigan Minnesota Mississippi Missouri",
    "Montana Nebraska Nevada New_Hampshire New_Jersey New_Mexico New_York North_Carolina North_Dakota Ohio Oklahoma",
    "Oregon Pennsylvania Rhode_Island South_Carolina South_Dakota Tennessee Texas Utah Vermont Virginia Washington",
    "West_Virginia Wisconsin Wyoming AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT",
    "NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY") +
    r")\b\.?(?:\s\d{5})?(?:,\s*(?:USA|U\.S\.A|US|United States)\b)?")
# what ends a list of names, as in "Foo and others", or stood before a year, as in "written by Foo in 1993". Taken off
# word by word: as a pattern that repeats, it could take hours on one odd line (0.7.9 review)
_ENDS = [e.split() for e in ("and/or its affiliates", "and its affiliates", "and affiliates", "et al", "and others",
                             "others", "and", "in", "since", "from", "to", "a", "the")]
# several words in small letters are a phrase, but for one that says so, such as "fd developers"
_GROUP = re.compile(r"\b(?:contributors|authors|developers|maintainers|team|project|community|foundation)$|\s@\s\S+$")
# what a template leaves open names nobody, and neither does a sentence about copyright
_NOBODY = re.compile(r"^(?:" + _words(
    r"your_name yourname full_?name author_name company_name insert_.* yyyy year name todo\b.* none unknown n/?a foo",
    "bar foobar baz blah.* lorem.* acme example organi[sz]ation person_or_organization package_s?_?.* true false null",
    r"nil public(?:_domain)? copyleft.* please_.* hand me us [al]?gpl[\s\d.v+-]*",
    r"undefined content value com\.example\S* example\.\w+ john_doe jane_doe open_source dictionary",
    "(?:original|modified|derived|derivative)_works? modifications? additions? changes?",
    "(?:the_)?gnu_(?:lesser_|affero_|library_)?general_public(?:_licen[cs]e)?",
    r"string self text html title const var let return function auto default no yes not_applicable") +
    r"|name of (?:the )?(?:copyright |author|owner).*|.*\bcopyright holder\b.*"
    r"|cc[ -]?(?:(?:by|0|zero)\b|attribution|share).*)$", re.I)
_CONSTANT = re.compile(r"[A-Z\d]+(?:_[A-Z\d]+)+")   # a name in code, such as IDC_STATIC
_NOTICE = re.compile(r"^(?:" + _words(
    "notice and or & in on is are laws? license licence information info holders? owners? headers? text date years?",
    "status statement protected claims? assignment act string field for if to as from with this that lines? checks?",
    "you your we our i my it they all any each attribution rights? urls? links? keys? headers? footers?",
    "page terms policy policies details infringement symbol sign not does will can may must shall should has have was",
    "were be at which where when remains? belongs? files? comments? block messages? materials? works? issues? free",
    "only grants? permissions? transfers? disclaimer marks? tags? labels? property properties values? patents? trade",
    "trademarks?") + r")\b", re.I)
_SITE = re.compile(r"[\w-]+(?:\.[\w-]+)*\.[a-z]{2,12}", re.I)   # behind a name and a dash, its address
# words of notices that are first names as well, when nothing but one more word stands behind them, as "Will Smith"
_FIRST = re.compile(r"(?:Will|Grant|May|Mark|MY)\s+[A-Z][\w'-]+\s*(?:$|[\"'`<,;.&(]|and\b)")
_EDGES = " \t.:-*#'`=~_!$%^+?&[]()\u2013\u2014\u2022\ufffd"   # what can stand around a name and is no part of it
_NICK = re.compile(r"^[\s,]*\"([\w.' -]{1,30})\"\s+(?=[^\W\d_a-z])")   # "Butch" Wesley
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


def short(path: str, most: int = MAX_NAME) -> str:
    """A path as it is shown: as tidy() does, but a long one is cut in its middle. Its end says which file it is. Cut
    there, two files of a deep folder looked alike, and the owner signed about one of them (0.7.10)."""
    path = tidy(path, len(path) + 1)
    if len(path) <= most:
        return path
    first = (most - 5) // 3
    return f"{path[:first].rstrip()} ... {path[first + 5 - most:].lstrip()}"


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
    s = re.sub(r"(?<=\w )[\"\u201c]([\w.' -]{1,30})[\"\u201d](?= [^\W\d_a-z])", r"\1", s)   # Tom "Butch" Wesley
    s = _TOWN.sub("", _KIND_AFTER.sub(" ", _sentence_end(_CUT.split(s, maxsplit=1)[0])))
    s = re.sub(r"\son\s[\s\d/.-]*$", "", s)   # and a day
    out = []
    parts = re.split(r"([,;/]|\s+-\s+|\s[\u2013\u2014\u2022\u00b7]\s)", s)
    for between, part in zip(["", *parts[1::2]], parts[::2]):
        part = re.sub(r"^[uUrRbBfF]?['`]", "", part).strip(_EDGES)
        part = _ended(_LEAD.sub("", part)).strip(_EDGES)
        if not 0 < len(part) <= 100 or len(part.split()) > 10 or " = " in part or not name_key(part):
            continue
        if between.strip(",;/ ") and _SITE.fullmatch(part):   # "Ann Bolt - bolt.example" names one
            continue
        if not _NOBODY.match(part) and not _CONSTANT.fullmatch(part) and (
                " " not in part or part.lower() != part or _GROUP.search(part)):
            out.append(part)
    return out


def _names_of_line(line: str, strict: bool = False) -> list[str]:
    """The holders that one line names. A line counts when a year stands near its copyright mark, or when the mark is
    the word with its sign, "Copyright (c)", or the word or the sign before a name. So a sentence about copyright, or a
    function's argument named c, gives nothing. A key called copyright gives what its value says. ``strict``: a year,
    or the word with its sign, has to stand there."""
    first = _MARK.search(line)
    if not first:
        return []
    key = _KEY.match(line, first.end())
    if key and (inner := _MARK.search(line, key.end())):   # as "copyright" in another language, and then the sign
        if got := _names_of_line(line[inner.start():], strict):
            return got
    rest = line[first.start():]
    marks = [m.group(0).lower() for m in _MARK.finditer(rest[:40])]
    word = any(m.startswith(("copyright", "spdx")) for m in marks)
    sign = any(not m.startswith(("copyright", "spdx")) for m in marks)
    bare = _MARK.sub("\0", rest if key is None else "\0" + line[key.end():])
    if _CALL.match(line, first.end()):
        return []
    year = _YEARS.search(bare[:60])
    # a gap of three spaces ends a name, as in the comment boxes of older code, but not one that a year leaves. A year
    # or a mark between two names stands for a comma, as in "2010 Jane Doe 2024 Foo Games"
    text = re.sub(r"[\s,]*\0[\s\0,]*(.?)", lambda m: (" " if m[1].islower() else ", ") + m[1], _YEARS.sub("\0", bare))
    text = _NICK.sub(r"\1 ", _ASIDE.sub("", text)).lstrip(" ,.:;-*/#\t'\"=>[]()\u2013\u2014")
    if not year and not (word and sign):
        name = _SIGNED.match(rest) if not word else None
        if strict or not (_NAME.match(text) if word else name and (
                _APART.search(line[:first.start()]) or _ADDRESS.match(rest, name.end() - 1))):
            return []   # the word before a name, or the sign alone before one
    if not year and _NOTICE.match(text) and not _FIRST.match(text):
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


# what a notice past the start of a text has: the word, or the sign before a year. Code is full of "(c)"
_PAST = re.compile(rb"copyright|(?:\(c\)|\xa9|&copy;)\s?(?:\w+\s){0,3}(?:19|20)\d\d", re.I)
_STARTS = re.compile(r"[\s\"'*_#>\[(|-]{0,12}(?:copyright|\(c\)|\u00a9|&copy;)", re.I)


def _past(data: Any) -> list[tuple[str, str]]:
    """The notices past the start of a text, each with the line after it: lines of a comment, and those that a notice
    starts. In a long line, as a build writes, the comment that holds it. The word in a sentence, or in what a program
    prints, is none."""
    out, end = [], 0
    for m in islice(_PAST.finditer(data, HEAD), PAST):
        at, low = m.start(), max(0, m.start() - MAX_LONG)
        if at < end:   # in the line before
            continue
        part, here = bytes(data[low:at + 2 * MAX_LONG]), at - low
        start = max(part.rfind(b"\n", 0, here), part.rfind(b"\r", 0, here)) + 1
        if not start:
            start = part.rfind(b"/*", 0, here)
            if start < 0:
                continue
        lines = part[start:].splitlines()
        said = lines[0].partition(b"*/")[0]
        if start + len(said) <= here:   # the comment ends before it
            continue
        line, end = _text(said), low + start + len(said)
        if _COMMENT.match(line.lstrip()) or _STARTS.match(line):
            out.append((line, _text(lines[1]) if len(lines) > 1 else ""))
    return out


# where a file says that its notice stands, as "see copyright notice in zlib.h"
_SEE = re.compile(r"\b(?:copyright|licen[cs]e|notice|disclaimer)s?\b[^\n.]{0,50}?\b(?:in|see)\s+(?:the\s+)?(?:file\s+)?"
                  r"[\"'`<(]?([\w+-][\w./+-]{0,80}\.[a-z]\w{0,7})\b", re.I)


def _elsewhere(start: str) -> list[str]:
    """The file that a text says holds its notice, and the line that says so. Lua and zlib say it in most of theirs."""
    m = _SEE.search(start)
    if m is None:
        return []
    line = start[start.rfind("\n", 0, m.start()) + 1:].partition("\n")[0]
    return [m[1].rpartition("/")[2], _shown(line)]


def _shown(line: str) -> str:
    """A line of a text as its owner is shown it, without the marks of a comment."""
    return tidy(line[:400], MAX_LINE).removesuffix("-->").removesuffix("*/").lstrip(" */#;-|<!%").rstrip(" *#;|")


def _names_in_lines(lines: list[str], past: Iterable[tuple[str, str]] = ()) -> tuple[list[str], str, dict[str, str]]:
    """The names in the lines of a text, and the line by which its owner can judge it: the first that names someone, or
    else the first with some words. And for each name that stands in another line, that one. ``past``: what stands past
    these lines (_past), where a notice needs a year, or the word with its sign."""
    out: dict[str, str] = {}
    says: dict[str, str] = {}   # by the name, the line as it is shown

    def add(names: list[str], line: str) -> None:
        for name in names:
            says.setdefault(out.setdefault(name_key(name), tidy(name)), _shown(line))

    def take(line: str, follows: str, strict: bool = False) -> None:
        got = _names_of_line(line[:MAX_LONG], strict)
        if not got and _YEARS.search(line):
            # the holder on the next line, as in "Copyright 1996-2018 by" and then the names
            left = _YEARS.sub(" ", _MARK.sub(" ", line)).strip(" ,.:;-*/#\t'\"%|=").lower()
            follows = follows.strip(" \t*/#;-|'\"")
            if left in ("", "by") and re.match(r"[^\W\d_a-z]", follows) and not _NOTICE.match(follows):
                got = _split(follows[:200])
        add(got, line)
    for line, follows in zip(lines, [*lines[1:], ""]):
        if len(out) >= MAX_NAMES:
            break
        if _MARK.search(line):
            take(line, follows)
    by, licensed = _authors(lines) if not out else ([], False)
    for name, line in by if licensed else ():
        add([name], line)
    if not out and (m := next((m for x in lines[:60] for look in (_GIVEN, _PART_OF)
                               if (m := look.search(x[:MAX_LONG]))), None)):
        name = re.sub(r"['\u2019]s$", "", m[1])
        if name_key(name) and not _NOBODY.match(name) and not _NOTICE.match(name) and (
                _NAME.match(name.lstrip(".")) if " " in name else not everyday(name)):
            add([name], m.string)
    top = [x for x in lines[:8] if not _OPENS.match(x[:MAX_LONG].strip())] if not out else []
    if re.match(r"\s*/\*[*!]", "\n".join(top[:3])) and any(_GRANTED.search(x[:MAX_LONG]) for x in top[:6]):
        banner = next((m for x in top[:3] if (m := _BANNER.match(x[:MAX_LONG]))), None)
        if banner and name_key(banner[1]):
            add([banner[1]], banner.string)
    for line, follows in past:
        if len(out) < MAX_NAMES:
            take(line, follows, True)
    names = list(out.values())[:MAX_NAMES]
    said = says[names[0]] if names else _shown(next((
        x for x in lines[:200] if _WORDS.search(x[:MAX_LONG]) and not x.startswith("#!")), ""))
    return names, said, {n: says[n] for n in names if says[n] != said}


_COMMENT = re.compile(r"/\*|\*|//|#|--|;|<!--|%|\"\"\"|'''")
# what can stand before the first comment of a text: how PHP, XML and a style begin, and notes for tools
_OPENS = re.compile(r"#!|<\?(?:php|xml)?\b|<!doctype\b|@charset\b|[\"']use strict[\"']|declare\s*\(|namespace\s|"
                    r"/\*\s*(?:(?:es|js|ts|css|style)lint|jshint|globals?|prettier|istanbul)\b[^*]*\*/$", re.I)
_BY = re.compile(r"[<!*/#;%-]*\s*(?:[@\\]authors?\b|(?:original\s+)?authors?\b(?=\s?:)|"
                 r"original(?:\s+(?:code|version|source|work|implementation))?(?:\s+written)?\s+by\b|"
                 r"(?:originally\s+)?(?:written|created|coded|developed)"
                 r"(?:\s+in\s+(?:19|20)\d\d(?:\s?[-,]\s?\d{2,4})?)?\s+by\b)[\s:]*([^\s:].*)", re.I)
# the first lines of a comment as a title has it: "SoftSerial by Erik Olieman", or only "by Erik Olieman". Not what
# something is done by, as in "Generated by Qt Designer" and "Read by VS Code"
_TITLE = re.compile(rf"[<!*/#;%-]*\s*(?:(?!by\b)[\w.+'-]+(?:\s+(?!by\b)[\w.+&'()-]+){{0,7}}?(?<!ed)(?<![eow]n)(?<!lt)"
                    rf"(?<!\bread)(?<!\bmade)(?<!\brun)(?<!\bset)(?<!\bis)\s+)?(?-i:[Bb]y)\s+"
                    rf"((?-i:{_PROPER})(?:\s+(?-i:{_PROPER}|d[aei]|v[ao]n|de[nr])){{1,3}}?)"
                    r"(?:\s*(?:$|[<(,|]|\*/|-->|-\s|https?:)|(?<=\w\w\.)\s)", re.I)
# a heading, with a list of names below it, as the completions of zsh have
_AUTHORS_ARE = re.compile(r"[<!*/#;%-]*\s*(?:original\s+)?authors?\s*:?", re.I)
_ITEM_OF = re.compile(r"^[*/#;%\s-]*(?:\d{1,3}[.)]\s+)?")   # what stands before each
_TAGGED = re.compile(r"[<!*/#;%-]*\s*[@\\]authors?\b[\s:]*([a-z]{2,}(?:\s[a-z]{2,}){1,2})\s*(?:$|[<(,]|\S+@)")
_WORDS_ONLY = frozenset("the and for not see all our you your his her its who any this that from with team unknown "
                        "various several many some someone somebody nobody original author authors name of by".split())
_AUTHOR_IS = re.compile(r"__author__\s*=\s*(.+)")   # in Python
_LICENCE_IS = re.compile(r"__licen[cs]e__\s*=\s*[(\[]?[\"']+\w")
# whom a work was given to by all who wrote it, as the Apache Software Foundation, the .NET Foundation and others say
_GIVEN = re.compile(r"\blicensed to (?:the )?([^\n(]{2,60}?)\s*(?:\([^)\n]{1,30}\)\s*)?under one\b", re.I)
# the program that a file belongs to, as the notice of the GNU licences has it
_PART_OF = re.compile(
    r"\bthis (?:file|program|script|code|module|source file) is (?:a )?part of (?:the )?([^\W_][^\n;:<>(\"]{1,60}?)"
    r"(?=\.(?:\s|$)|,|\s*(?:[\n;:<>(\"]|\*/|$)|\s-|\s(?:" + _words(
        "and project program package suite library module plugin framework distribution open source software") +
    r")\b)", re.I)
_LICENSED = re.compile(r"@licen[cs]e\b|\blicen[cs]ed? (?:under|:)|\blicen[cs]e:|\breleased under\b|\bpublic domain\b|"
                       r"\bgeneral public licen[cs]e\b|\bpermission is (?:hereby )?granted\b|"
                       r"\bpermission to use, copy\b|\bredistribution and use in source\b|"   # ISC and BSD
                       r"\b(?:MIT|BSD|Apache|A?GPL|LGPL|ISC|zlib) licen[cs]e", re.I)


_MADE_BY = re.compile(r"\b(?i:written|created|ported|adapted|made|designed|drawn|composed|converted) by\s+"
                      r"([^\W\d_a-z].*)")


def _authors(lines: list[str]) -> tuple[list[tuple[str, str]], bool]:
    """Whom the first comment of a script gives as its authors, each with the line that says so, and whether the same
    comment grants a licence. Or what a module of Python has as its authors, and whether it has a licence. An author
    line alone mostly names people of the project itself."""
    for k, x in enumerate(lines):
        if m := _AUTHOR_IS.match(x[:MAX_LONG]):
            said, line = m[1], x
            if said.lstrip()[:1] in ("[", "("):   # several, which can stand in lines of their own
                said = re.split(r"[\])]\s*(?:#|$)", "\n".join([said, *(y[:MAX_LONG] for y in lines[k + 1:k + 12])]),
                                maxsplit=1, flags=re.M)[0]
                line = x if said in x else f"__author__ = {said}"
            names = [n for some in re.findall(r"[\"']([^\"'\n]+)[\"']", said) for n in _split(some)]
            if names:
                return [(n, line) for n in names[:MAX_NAMES]], any(_LICENCE_IS.match(y[:MAX_LONG]) for y in lines)
    top = _first_comment(lines)
    title = [x for x in top if re.search(r"[^\W\d_]", x)][:2]
    for some, look in ((top, _BY.match), (title, _TITLE.match), (top, _MADE_BY.search)):
        found = [(n, said) for said in some if (m := look(said)) for n in _split(_YEARS.sub(" ", m[1]))
                 if " " not in n or _NAME.match(n)]
        if look == _BY.match:
            found += [(m[1], said) for said in top if (m := _TAGGED.match(said))
                      and _WORDS_ONLY.isdisjoint(m[1].split())] + _listed(top)
        if found:
            return found[:MAX_NAMES], look != _MADE_BY.search and any(map(_LICENSED.search, top))
    return [], False


def _listed(top: list[str]) -> list[tuple[str, str]]:
    """The names in a list below a heading "Authors" in a comment. Not of a page in Markdown, where a heading starts
    with another mark than a list."""
    out: list[tuple[str, str]] = []
    start = next((k for k, x in enumerate(top) if _AUTHORS_ARE.fullmatch(x)), len(top))
    for x in top[start + 1:]:
        if top[start][0] in "*/#;%" and x[:1] != top[start][0]:
            break
        said = _ITEM_OF.sub("", x).strip()
        names = [n for n in _split(said) if _NAME.match(n)] if re.search(r"[^\W\d_]", said) else []
        if not names and (out or said.strip("-=~_*#/ ")):   # the list has ended, or there is none
            break
        out += [(n, x) for n in names]
    return out


def _first_comment(lines: list[str]) -> list[str]:
    """The lines of the comment that a text begins with. A blank line ends none that marks each of its lines."""
    some = [x[:MAX_LONG].strip() for x in lines[:80]]
    start = next((i for i, x in enumerate(some[:20]) if x and not _OPENS.match(x)), None)
    if start is None or not _COMMENT.match(some[start]):
        return []
    block, top = some[start].startswith(("/*", "<!--", '"""', "'''")), []
    for x in some[start:start + 60]:
        if not block and x and not _COMMENT.match(x):
            break
        top.append(x)
        if "*/" in x or "-->" in x or len(top) > 1 and block and x.endswith(('"""', "'''")):
            break
    return top


# a file that says that something in it comes from elsewhere, by an address or a name, as "copied from https://..."
# does. In the lab's 151 repositories, 281 files say so and name no holder, in 68 of them. Often it is about a part of
# the file, so nobody is asked for this alone (0.7.9)
_FROM = re.compile(
    r"\b(?i:copied|copy|taken|borrowed|stolen|lifted|grabbed|imported|vendored|adapted|ported|converted|translated|"
    r"rewritten|modified)\s+(?:(?i:directly|verbatim|mostly|largely|heavily|and|or|modified|adapted|over|with|minor|"
    r"slight|some|changes|modifications|code|in|part|straight|shamelessly)\s+){0,4}(?i:from)\b[\s:]*"
    r"(?:(?i:the|the original)\s+)?[\"'`(<\[]*"
    r"(?:https?://|www\.|(?i:git(?:hub|lab)|stack ?overflow|codepen|gist)\b|"
    r"[\w-]{1,40}/[\w.-]{1,60}\s+(?i:repo|project|on\b)|[A-Z])"
    # a class is derived from another one, and what a program does is based on something, so these need more
    r"|\b(?i:based (?:up)?on|(?:derived|forked) from)\b[^\n]{0,80}?(?:https?://|\bby(?: [A-Z]|$)|\b(?i:work of)\b)"
    r"|\b(?i:original(?:ly)?(?:\s+(?:source|code|version|implementation|script|work|idea|shader|theme))?)"
    r"(?:\s+(?i:by|from)\b|\s*:\s*(?:https?://|www\.))"
    r"|\b(?i:original\s+(?:source|code|version|script|work|idea|shader|theme))\s*:\s*(?:@\w|[A-Z])"
    # the original author of a file is often one of the project's own people, as in some 700 files of one game
    r"|\b(?i:original\s+authors?)\s*:\s*(?:@\w|[^\n]{0,60}?https?://)"
    # a notice that names nobody, as "Copyright 2002-2023 the original author or authors"
    r"|(?i:copyright|\(c\)|\u00a9)[^\n]{0,40}\b(?i:the original authors?)\b"
    r"|\b(?i:credits?)\s*(?::|(?i:to|goe?s? to)\b)\s*(?:(?i:the)\s+)?[\"'`(<\[]*(?:https?://|@?[A-Z@])")


def _came_from(lines: list[str]) -> str:
    """The first line of a comment that says so, or "". With the next one, where it ends in a colon."""
    some = [*_first_comment(lines), "", *(x for x in lines if _COMMENT.match(x.lstrip()))]
    for line, following in zip(some, [*some[1:], ""]):
        if len(line) > MAX_LONG:
            continue
        if line.rstrip().endswith(":"):
            line = f"{line} {_shown(following)}"
        if m := _FROM.search(line):
            begins, near = line.rfind(". ", 0, m.start()) + 1, m.start() - MAX_LINE // 2
            if len(line) > MAX_LINE:   # from the sentence on that says so, or from some words before
                line = line[begins if near <= begins else line.find(" ", near, m.start()) + 1 or m.start():]
            return _shown(line)
    return ""


# files in which a project says who made what it ships. One called "contributors" is about the project itself
_CREDITS = re.compile(r"(?:credits?|authors?|auth|attributions?|acknowledge?ments?|third[-_ ]?part(?:y|ies)\b.*|"
                      r"notices?|copyrights?|licen[sc]es)(?:\.(?:txt|md|markdown|rst|html?|adoc|org|csv))?", re.I)


def is_credits(path: str) -> bool:
    """Whether a file says who made what a project ships, by its name. "auth.md" is about signing in."""
    name = path[-200:].rpartition("/")[2]
    return bool(_CREDITS.fullmatch(name)) and not name.lower().startswith("auth.")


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


# the licence of the project itself, at its top: a plain one, or else one that is called as its text is
_PLAIN = re.compile(r"(?:licen[cs]e|copying|copyright|unlicen[cs]e)(?:\.(?:txt|md|markdown|rst|adoc|org))?", re.I)
_BY_TEXT = re.compile(r"(?:licen[cs]e|copying)[-._ ](?:mit|x11|isc|0?bsd|apache|[al]?gpl|mpl|epl|eupl|cddl|zlib|boost|"
                      r"bsl|cc|artistic|unlicen[cs]e|wtfpl|ofl)(?:\b|_).*", re.I)
# where the text of a licence begins, or is spoken of. A file with two holds more than one
_GRANT = re.compile(r"permission\s+is\s+hereby\s+granted|permission\s+to\s+use,\s+copy|"
                    r"redistribution\s+and\s+use\s+in\s+source|licensed\s+under\s+the\s+apache\s+licen[cs]e|"
                    r"in\s+no\s+event\s+will\s+the\s+authors?\s+be\s+held\s+liable|"
                    r"general\s+public\s+licen[cs]e\s+as\s+published|mozilla\s+public\s+licen[cs]e,\s+v", re.I)


def own_licences(names: Iterable[str]) -> set[str]:
    """Of the licences at the top of a project, by the names of their files, those that are the project's own. What is
    called "LICENSE-PLUGINS" or "LICENSE-THIRD-PARTY.txt" there is about the parts that it ships."""
    some = set(names)
    return {n for n in some if _PLAIN.fullmatch(n)} or {n for n in some if _BY_TEXT.fullmatch(n)}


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


def names_in_licence(head: bytes, top: bool = False) -> list[str]:
    """Whom the licence of a folder names, in lines of their own that start with a copyright mark. A licence's text
    speaks of copyright too, and names who wrote that text. ``top``: of a project's own, only what stands before its
    first text when there are more, as the others are those of the parts that it ships."""
    text = _text(head)
    texts = [m.start() for m in _GRANT.finditer(text)] if top else []
    lines = (_SAID.sub("", line.strip(" \t*#/>-")) for line in text[:texts[0] if len(texts) > 1 else None].splitlines())
    named = (n for line in lines if _MARK.match(line) for n in _names_of_line(line[:MAX_LONG], strict=True))
    return list({name_key(n): tidy(n) for n in named if name_key(n) not in _AUTHORS}.values())[:MAX_NAMES]


def _plain(value: str) -> list[str]:
    """The names in a field that holds nothing else, such as a program's company."""
    return _names_of_line(value) or _split(tidy(_YEARS.sub(" ", _MARK.sub(" ", value)), len(value)))


# ---------------------------------------------------------------- add-ons for game engines
# the file of an add-on that says who made it, for Godot, Unreal and Unity. Other packages say it too, but in the lab
# those in a project's folders were nearly all its own (0.7.9)
_ADDON = re.compile(r"plugin\.cfg|.+\.uplugin|package\.json", re.I)
_MAKER = re.compile(r"^\s*author\s*=\s*\"([^\"\n]+)\"|\"CreatedBy\"\s*:\s*\"([^\"\n]+)\"", re.M | re.I)
_UNITY = re.compile(r"\"unity\"\s*:\s*\"\d")   # which version of Unity a package is for. Those of npm have none
_AUTHOR = re.compile(r"\"author\"\s*:\s*(?:\{[^{}]*?\"name\"\s*:\s*)?\"([^\"\n]+)\"")
_NAMED_SO = re.compile(r"\"name\"\s*:\s*\"([\w-]+\.[\w-]+)\.[^\"\n]+\"")


def addon_size(name: str, folder: str) -> int:
    """How many bytes of a file are read for who made the add-on in its folder, or 0 when it says nothing of that."""
    return LONG if folder and _ADDON.fullmatch(name) else 0


def note_size(name: str, folder: str) -> int:
    """How many bytes of a file are read for what it says of the folder that it lies in."""
    return licence_size(name, folder) or addon_size(name, folder)


def maker_of(name: str, head: bytes) -> str:
    """Who made an add-on, as its own file says, in one piece: some name a whole team there. For a package of Unity that
    does not, the start of its name, as "com.unity" in "com.unity.timeline"."""
    text = _text(head)
    if name.lower().endswith(".json"):
        said = (_AUTHOR.search(text) or _NAMED_SO.search(text)) if _UNITY.search(text) else None
    else:
        said = _MAKER.search(text)
    # without an address behind it, as in "Foo Works <a@foo.example> (https://foo.example)"
    maker = tidy(re.sub(r"(?<=\w)\s*[<(].*", "", next(filter(None, said.groups()), ""))) if said else ""
    return maker if name_key(maker) and not _NOBODY.match(maker) else ""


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
            got = raw.decode("utf-16-be" if platform in (0, 3) else "mac-roman", "replace").strip()
            if got:
                said[kind] = got[:400]
    for kind in (0, 8, 9):
        names = _names_of_line(said.get(kind, "")) if kind == 0 else _plain(said.get(kind, ""))
        if names:
            return list({name_key(n): tidy(n) for n in names}.values())[:MAX_NAMES]
    return []


# ---------------------------------------------------------------- pictures and sounds
# Some say who made them, as most tools for sounds let their users do. In the lab's games those are the sounds and the
# music of others, while of 48,000 pictures in other projects next to none says it (0.7.9)
MAX_MEDIA = 1 << 20   # bytes of one part of such a file that are read
_RDF = re.compile(rb"<dc:(creator|rights)\b[^>]{0,200}>")
_ITEM = re.compile(rb"<(rdf:li|dc:title)\b[^>]*>([^<]{1,300})</\1>")
_SOUND = re.compile(rb"(ARTIST|PERFORMER|COPYRIGHT|ORGANIZATION)=", re.I)
_RIGHTS = ("rights", "copyright", "tcop", "tcr", "icop", "cprt")   # the fields that hold a notice, and no bare name


Fields = list[tuple[str, str]]   # what a file says of itself: the name of a field, and its text


def _in_rdf(data: Any) -> Fields:
    """Of a picture, as Adobe's tools and Inkscape write it."""
    out = []
    for m in islice(_RDF.finditer(data), 20):
        text = bytes(data[m.end():m.end() + 1500]).partition(b"</dc:" + m[1] + b">")
        item = _ITEM.search(text[0])
        if text[1] and (item or b"<" not in text[0]):
            out.append((m[1].decode(), (item[2] if item else text[0]).decode("utf-8", "replace")))
    return out[:4]


def _in_exif(data: Any) -> Fields:
    order = {b"II": "<", b"MM": ">"}[bytes(data[:2])]
    at, out = struct.unpack_from(order + "I", data, 4)[0], []
    for i in range(min(struct.unpack_from(order + "H", data, at)[0], 200)):
        tag, kind, count, value = struct.unpack_from(order + "HHII", data, at + 2 + 12 * i)
        if tag in (0x013B, 0x8298) and kind == 2 and 4 < count < 2000:
            text = bytes(data[value:value + count]).split(b"\0")[0].decode("utf-8", "replace")
            out.append(("artist" if tag == 0x013B else "copyright", text))
    return out


def _in_png(data: Any) -> Fields:
    out, at = [], 8
    for _ in range(10_000):
        if at + 12 > len(data):
            break
        size, kind = struct.unpack_from(">I4s", data, at)
        if kind in (b"tEXt", b"zTXt", b"iTXt", b"eXIf") and size <= MAX_MEDIA:
            field, _, text = bytes(data[at + 8:at + 8 + size]).partition(b"\0")
            if kind == b"eXIf":
                out += _in_exif(bytes(data[at + 8:at + 8 + size]))
            packed = kind == b"zTXt" or kind == b"iTXt" and text[:1] == b"\1"
            text = {b"zTXt": text[1:], b"iTXt": text[2:].split(b"\0", 2)[-1]}.get(kind, text)
            text = zlib.decompressobj().decompress(text, MAX_MEDIA) if packed else text
            if b"<dc:" in text:
                out += _in_rdf(text)
            elif field.lower() in (b"author", b"artist", b"copyright", b"creator"):
                out.append((field.decode().lower(), text.decode("utf-8", "replace")))
        at += 12 + size
    return out


def _in_jpeg(data: Any) -> Fields:
    out, at = [], 2
    while at + 4 <= len(data) and data[at] == 0xFF and data[at + 1] not in (0xD9, 0xDA):
        size = max(2, struct.unpack_from(">H", data, at + 2)[0])
        if data[at + 1] == 0xE1:
            part = bytes(data[at + 4:at + 2 + size])
            out += _in_exif(part[6:]) if part[:6] == b"Exif\0\0" else _in_rdf(part)
        at += 2 + size
    return out


def _in_mp3(data: Any) -> Fields:
    def number(raw: bytes, bits: int) -> int:
        return sum(b << bits * k for k, b in enumerate(reversed(raw)))
    version, out = data[3], []
    at, end, short = 10, min(len(data), 10 + number(bytes(data[6:10]), 7)), version == 2
    for _ in range(1000):
        head = bytes(data[at:at + (6 if short else 10)])
        name = head[:3 if short else 4]
        size = number(head[3:6], 8) if short else number(head[4:8], 7 if version == 4 else 8)
        if at + len(head) >= end or not name.strip(b"\0") or not size:
            break
        if name in (b"TPE1", b"TCOP", b"TP1", b"TCR") and 1 < size < 2000:
            raw = bytes(data[at + len(head):at + len(head) + size])
            text = raw[1:].decode({1: "utf-16", 2: "utf-16-be", 3: "utf-8"}.get(raw[0], "latin-1"), "replace")
            out.append((name.decode().lower(), text.strip("\0\ufeff ").split("\0")[0]))
        at += len(head) + size
    return out


def _in_wav(data: Any) -> Fields:
    out, at = [], 12
    for _ in range(1000):
        if at + 12 > len(data):
            break
        name, size, kind = struct.unpack_from("<4sI4s", data, at)
        inner, end = at + 12, min(len(data), at + 8 + size)
        while name == b"LIST" and kind == b"INFO" and inner + 8 <= end:
            field, length = struct.unpack_from("<4sI", data, inner)
            if field in (b"IART", b"ICOP"):
                text = bytes(data[inner + 8:inner + 8 + min(length, 400)]).split(b"\0")[0]
                out.append((field.decode().lower(), text.decode("utf-8", "replace")))
            inner += 8 + length + (length & 1)
        at += 8 + size + (size & 1)
    return out


def _in_ogg(data: Any) -> Fields:
    """Of an Ogg or FLAC file. Each field stands behind its length."""
    head, out = bytes(data[:MAX_MEDIA]), []
    for m in islice(_SOUND.finditer(head), 20):
        size = struct.unpack_from("<I", head, m.start() - 4)[0]
        if len(m[0]) < size < 2000:
            out.append((m[1].decode().lower(), head[m.end():m.start() + size].decode("utf-8", "replace")))
    return out


def _in_model(data: Any) -> Fields:
    """Of a model in glTF's binary form."""
    m = re.search(rb"\"copyright\"\s*:\s*\"([^\"]{2,300})\"", bytes(data[:MAX_MEDIA]))
    return [("copyright", m[1].decode("utf-8", "replace"))] if m else []


_MEDIA = ((b"\x89PNG\r\n\x1a\n", _in_png), (b"\xff\xd8\xff", _in_jpeg), (b"ID3", _in_mp3), (b"RIFF", _in_wav),
          (b"OggS", _in_ogg), (b"fLaC", _in_ogg), (b"glTF", _in_model), (b"8BPS", _in_rdf), (b"GIF8", _in_rdf),
          (b"II*\0", _in_exif), (b"MM\0*", _in_exif))
_TOOL = re.compile(r"\bv?\d+\.\d|^(?:unknown|various|untitled|artist|author|creator|copyright|admin|user|default)\b",
                   re.I)


def _by_fields(fields: Fields) -> tuple[list[str], str]:
    """The names in what a file says of itself, and the words of the first. A tool that puts itself there, with its
    version, is nobody."""
    out: dict[str, str] = {}
    line = ""
    for field, text in fields:
        text = tidy(text, 300)
        for name in _plain(text):
            if not _TOOL.search(name):
                out.setdefault(name_key(name), tidy(name))
                line = line or tidy(("copyright" if field in _RIGHTS else "artist") + ": " + text, MAX_LINE)
    return list(out.values())[:MAX_NAMES], line


def names_in_media(data: Any) -> tuple[list[str], str]:
    """Who made a picture, a sound or a model, or holds the rights, as it says itself, and the words that say so."""
    head = bytes(data[:12])
    look = next((look for start, look in _MEDIA if head.startswith(start)), None)
    if look is None or look is _in_wav and head[8:] != b"WAVE":
        return [], ""
    return _by_fields(look(data))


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
    """What a file says of whose it is, by its content (bytes or a map of the file): ``names``, the ``line`` by which
    its owner can judge it, the ``lines`` of the names that stand in others, ``see`` for a text that says where its
    notice stands instead, ``author`` for whom it gives as its authors without naming them as holders, ``from`` for the
    line of one that says that something in it comes from elsewhere, and ``font`` for a font that names nobody, or
    whose names cannot be read here. Few projects draw their own."""
    names: list[str] = []
    font, line, lines, see, author, came = None, "", {}, [], [], ""
    try:
        if kind == "pe":
            names = names_in_program(data)
        elif kind in ("code", "text"):
            start = _text(bytes(data[:HEAD]))
            names, line, lines = _names_in_lines(start.splitlines(), _past(data) if len(data) > HEAD else ())
            see = _elsewhere(start) if not names else []
            came = _came_from(start.splitlines())
            by, _ = _authors(start.splitlines())
            if by and not names:
                line = _shown(by[0][1])
            known = set(map(name_key, names))
            author = list({name_key(n): tidy(n) for n, _ in by if name_key(n) not in known}.values())
            if "<svg" in start and (drawn := _by_fields(_in_rdf(data)))[0]:
                line = line if names else drawn[1]
                names, author = list({name_key(n): n for n in (*names, *drawn[0])}.values())[:MAX_NAMES], []
        elif kind == "binary" and len(data) <= MAX_FONT and (font := font_of(data)) is not None:
            names = names_in_font(font) if font else []
        elif kind in ("binary", "image"):
            names, line = names_in_media(data)
    except (struct.error, ValueError, IndexError, KeyError, zlib.error):   # not what it seems, so it says nothing
        pass
    return {**({"names": names} if names else {}), **({"font": True} if font is not None and not names else {}),
            **({"line": line} if line else {}), **({"lines": lines} if lines else {}), **({"see": see} if see else {}),
            **({"author": author} if author else {}), **({"from": came} if came else {})}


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
                          r"(?:^|/)ui-(?:icons_[0-9a-f]{6}_256x240|bg_[\w-]+_\d+x\d+)\.png$", re.I)),
    ("Bootstrap", re.compile(
        r"(?:^|/)bootstrap(?:[.-](?:\d\w*|min|bundle|esm|grid|reboot|utilities|theme|icons|rtl))*\.(?:js|css)$", re.I)),
)
# where many projects have their pictures, sounds and models from, as the names of files and folders say
SOURCES = tuple((name, re.compile(rf"(?:^|(?<=[/\\d_ .-]))(?:{word})(?=[/\\d_ .-])", re.I)) for name, word in (
    ("Unsplash", "unsplash"), ("Pexels", "pexels"), ("Pixabay", "pixabay"), ("Shutterstock", "shutterstock"),
    ("iStock", "istock(?:photo)?"), ("Getty Images", "gettyimages"), ("Adobe Stock", "adobe[_-]?stock|fotolia"),
    ("Depositphotos", "depositphotos"), ("Dreamstime", "dreamstime"), ("Freepik", "freepik"),
    ("Vecteezy", "vecteezy"), ("Flaticon", "flaticon"), ("Freesound", "freesound"), ("Mixkit", "mixkit"),
    ("Zapsplat", "zapsplat"), ("Kenney", "kenney"), ("Poly Haven", "poly[_-]?haven|(?:hdri|texture)[_-]?haven"),
    ("ambientCG", "ambientcg|cc0[_-]?textures"), ("OpenGameArt", "opengameart"), ("Quaternius", "quaternius"),
    ("Mixamo", "mixamo"), ("Wikimedia Commons", "wikimedia"), ("Font Awesome", "font[_-]?awesome")))
_MADE_THINGS = re.compile(r"\.(?:jpe?g|png|webp|gif|psd|tga|tiff?|bmp|hdr|exr|wav|ogg|mp3|flac|opus|m4a|aiff?|mp4|webm|"
                          r"glb|gltf|fbx|obj|blend|dae|ttf|otf|woff2?)$", re.I)
_FREESOUND = re.compile(r"(?:^|/)\d{2,7}__[^/]+?__[^/]+\.\w+$")   # as that site names them: number, person and title
_OTHERS = re.compile(r"(?i:node_modules|bower_components|vendors?|vendored|_vendor|third[_-]?part(?:y|ies)|"
                     r"3rd[_-]?part(?:y|ies)|externals?|extern|extlibs?|site-packages)|Carthage|Pods")
_OTHERS_AT_TOP = re.compile(r"deps|dependencies", re.I)   # deeper down, these are mostly a project's own code
# a folder with the version of a library in its name, as "zlib-1.2.11". In the lab's 206 projects 31 folders count for
# this alone: 19 with 2,146 files of others, and 12 with 23 files of the owners (0.7.9)
_RELEASE = re.compile(r"[a-z][\w .+()-]*?[-_ ]v?\d+(?:\.\d+)+[a-z]?(?:[-_ .][a-z]\w*)*", re.I)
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


@lru_cache(maxsize=1 << 17)
def source_of(path: str) -> str:
    """Where a picture, a sound, a model or a font comes from, by its name or that of a folder, or "". One that is
    called so and nothing else, as "unsplash.png", is a logo."""
    if len(path) > MAX_PATH or not _MADE_THINGS.search(path):
        return ""
    if _FREESOUND.search(path):
        return "Freesound"
    folder, _, name = path.rpartition("/")
    more = len(re.findall(r"[^\W_]+", name)) > 2   # a word beside it, and the ending
    return next((who for who, word in SOURCES if word.search(folder + "/") or more and word.search(name)), "")


def place_of(path: str, games: Collection[str] = (), whole: str = "") -> str:
    """The folder for other people's code that a file lies in, as the start of its path, or "". ``games``: the folders
    that hold a project of the Godot engine, which keeps its add-ons in one beside it. Unity has one for plug-ins.
    ``whole``: what all paths of the project start with. A folder that holds all of it is not called as a library is."""
    if len(path) > MAX_PATH:
        return ""
    parts = path.split("/")
    for k, part in enumerate(parts[:-1]):
        above, here = "/".join(parts[:k]), "/".join(parts[:k + 1])
        if (_OTHERS.fullmatch(part) or (k == 0 or parts[k - 1].endswith("!")) and _OTHERS_AT_TOP.fullmatch(part)
                or part == "addons" and above in games or part == "Plugins" and parts[k - 1:k] == ["Assets"]
                or "!" not in above and _RELEASE.fullmatch(part) and not whole.startswith(here + "/")):
            return here
    return ""


# a file that an engine or a tool makes from another one and keeps beside it, as Unity and Godot do for each of theirs
_TIED = re.compile(r"(.+)\.(?:meta|import|uid|map|asc|sig|sha1|sha256|sha512|md5)", re.I)


def made_from(path: str) -> str:
    """The file that this one was made from by a tool and belongs to, by its name, or ""."""
    m = _TIED.fullmatch(path) if len(path) <= MAX_PATH else None
    return m[1] if m else ""


# what bundlers write for the web, with a hash of what is in the file in its name, as "index-BwZ3x9aK.js" and
# "vendor.3f2a1b9c.chunk.js" (0.7.10): hex digits, of which some are letters, or eight letters and digits of both cases
_BUILT = re.compile(r"(.+?)((?:\.(?:chunk|bundle|min|module|legacy|async))*\.(?:[cm]?js|css|wasm|json|svg|png|jpe?g|"
                    r"gif|webp|avif|ico|woff2?|ttf|otf|eot|mp[34]|webm|ogg|txt|html)(?:\.map)?)", re.I)
_HEX = re.compile(r"(?<![0-9A-Za-z])(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{6,64}(?![0-9A-Za-z])")
_MIXED = re.compile(r"(?<=[-.])(?=[\w-]*[A-Z])(?=[\w-]*[a-z0-9])(?![a-z]*(?:[A-Z][a-z]+)+\d*$)[0-9A-Za-z_-]{8}$")
# what can be such a hash, and a word or a date as well: "QKZWXYAB", "BwZkabcd", "48213957"
_MAYBE = re.compile(r"(?<=[-.])(?=[\w-]*[A-Z0-9])[0-9A-Za-z_-]{8}$")


def unhashed(name: str) -> str:
    """The name of a file from a bundler without the hash in it, which changes with each build, or "" when it holds
    none. "MyWidget" in a name is no hash, nor is "Version2" or a date."""
    return _without(name, _HEX, _MIXED)


def piece(name: str) -> tuple[str, bool]:
    """The same, and whether that was surely a hash. One name in five that esbuild writes holds letters alone, which can
    be a word too. Beside another name that is the same but for such a part, it is the next build of that one."""
    return (sure, True) if (sure := unhashed(name)) else (_without(name, _MAYBE), False)


def _without(name: str, *hashes: re.Pattern[str]) -> str:
    m = _BUILT.fullmatch(name) if len(name) <= 300 else None
    for hashed in hashes if m else ():
        if (cut := hashed.sub("#", m[1])) != m[1] and cut.strip("#-._"):
            return cut + m[2]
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


_MAIN = re.compile(r"__init__\.py|index\.(?:[cm]?[jt]sx?|php)|(?:mod|lib)\.rs", re.I)
_LAST_VERSION = re.compile(r"[-_. ]?v?\d[\d.]*$", re.I)


def is_main(path: str) -> bool:
    """Whether a file stands for all that lies in its folder: a package's first one, as "oauthlib/__init__.py", or one
    that is called as the folder is, as "tinyxml2/tinyxml2.cpp"."""
    folder, _, name = path[-400:].rpartition("/")
    folder, stem = folder.rpartition("/")[2], name.partition(".")[0]
    return bool(folder) and bool(_MAIN.fullmatch(name) or stem and _LAST_VERSION.sub("", stem).lower()
                                 == _LAST_VERSION.sub("", folder).lower())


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
