# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The report that an owner reads before registering: which files may not be theirs, and the owner's answers (0.7.9).

An owner signs a claim over every file of a stamp, so the owner has to say which files are theirs. A project ships
fonts, libraries and parts of an engine that others made. Claimed by mistake, such a file makes agents ask about it
wherever it turns up, and refuses the registration of whoever ships the same one later.

So before anything is sent, the tool asks about the files that something points at (grantstamp.hints), a few to a
question: a folder, or the files that name one person. The owner answers each: mine, not mine, or not sure. Only what
is theirs is registered. Nothing is answered beforehand, a question without an answer stops the registration, and there
is one key to leave everything out and none to keep everything, since a wrong "mine" harms others.

The answers are kept in a file with the project, so the next release asks only about what is new:

- "Mine" holds for the files that it was given for, by their paths, as long as nothing new points at one, and as long
  as one that named the owner too still does. Given for a folder, it says nothing of the few files in it that point at
  somebody else by themselves, as one font among the owner's own files does: those are asked about apart.
- "Not mine" holds for its files, whatever their next version says. One that was given for a folder, or for all the
  files of a name, holds for new files there too. Those are left out and shown, as nobody was asked about them.
- "Not sure", or no answer, leaves a file out for now, with its copies, and it is asked about again until there is one.
- An answer about a part of a question holds for that part alone.
- A name that the owner says is theirs settles the files that were asked about for that name alone, also later on.
- A file that moved keeps its answer. A copy of a file that is not the owner's is not either, or is asked about, where
  the answer was about a whole folder.
- What was left out with --exclude at an earlier release is asked about once it is no longer.
- An archive is the owner's when something in it is.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable

from . import __version__, hints
from .fingerprint.bundle import ANSWERS_SUFFIX
from .util import AnswersError, digest_json, home_dir, now, sha256_hex

REPORT_FORMAT = "grantstamp.report/1"
ANSWERS_FORMAT = "grantstamp.answers/1"
MINE, NOT_MINE, NOT_SURE = "mine", "not mine", "not sure"
ANSWERS = (MINE, NOT_MINE, NOT_SURE)
OPEN_IT = "open"     # in an answers file: ask about this in smaller pieces, as the key o does at a terminal
SMALL = 128          # a check finds next to no smaller file, so one makes a question only if it names someone
COPY = 1024          # from this size on, the same bytes alone make a copy in a check
MOST_OF = 0.8        # a folder is one question when something points at this part of what is in it
FEW_NAMES = 3        # files that name more people than this can be left out at once, but not kept at once
PIECES = 25          # a question is opened into at most so many
DEEP = 64            # folders of a path that are looked at
SHORT = 16           # hex digits of a file's SHA-256 that an answers file keeps
GONE_KEPT = 5000     # files that a release no longer holds whose answers are kept
MAX_ANSWERS = 64 << 20   # bytes of an answers file that is read
# what can point at a file, strongest first
KINDS = ("names", "signer", "engine", "part", "font", "licence", "terms", "folder", "package", "copy", "beside",
         "excluded")
ITSELF = KINDS[:5]             # the kinds that say something of the file itself, not of where it lies
NAMED = ("names", "licence")   # the kinds that say a name, of which spellings differ
LATER = ("copy", "beside")     # what the owner's answers about other files point at
YOU_TOO = "names you"          # kept beside the reasons of a file that names the owner too
OVER = "settled by a name"     # and of one asked about for others in its folder, whose names turned out the owner's


# ---------------------------------------------------------------- what points at a file
Why = tuple[str, str]   # a kind of hint, and what it says: ("names", "Google"), ("folder", "third_party")


def why_text(kind: str, what: str) -> str:
    """A hint in words, after "It"."""
    what = hints.tidy(what, 160)
    return {"names": f"names {what}",
            "signer": f"carries a signature with the name of {what}, which is not counted here",
            "engine": f"has the name of a part of {what}",
            "part": "has the name of a well-known part that many programs ship",
            "font": "is a font whose maker cannot be read here", "licence": f"lies under a licence that names {what}",
            "terms": f"lies under a licence of its own, in {what}, that names nobody",
            "folder": f"lies in {what}, as other people's code often does", "package": f"is in {what}, a package",
            "copy": f"is the same, byte for byte, as {what}, which is not yours",
            "beside": f"lies in {what} with files that you said are not yours",
            "excluded": f"was left out before, with --exclude {what.lstrip('/')}"}[kind]


class Ours:
    """The names that the owner said are theirs. A longer name that holds one of them is another name, as "Foo Games
    Asia" or "Foo Games and Jane Doe" is: the owner is asked about it."""

    def __init__(self, names: Iterable[str] = ()) -> None:
        self.keys = {k for k in map(hints.name_key, names) if k}

    def __contains__(self, name: str) -> bool:
        return hints.name_key(name) in self.keys

    def among(self, names: Iterable[str]) -> bool:
        """Whether one of these names is theirs, or holds one of theirs of two words or more. A single word can be a
        first name that others have too."""
        keys = [hints.name_key(n) for n in names]
        return any(k in self.keys or any(" " in x and f" {x} " in f" {k} " for x in self.keys) for k in keys)


def subject(kind: str, what: str) -> tuple[str, str]:
    """What a question is about, however a name in it is spelt."""
    return kind, hints.name_key(what) if kind in NAMED else what


@dataclass
class Line:
    """One question of the report: a folder, or files that share one reason."""

    kind: str                     # "folder", or the kind of the reason that they share, or "files"
    what: str                     # the folder's path, the name, the engine
    at: list[int]                 # the places of its files in the bundle
    why: Counter[Why]             # what points at them, and at how many
    wide: bool = False            # whether "not mine" covers new files of the same subject as well
    answer: str | None = None
    before: bool = False          # answered at an earlier release
    unanswered: bool = False      # left out for now without an answer, so it is no "not sure" of the owner's
    implied: bool = False         # answered by what the owner said of the same bytes elsewhere, so nobody is asked
    own: int = 0                  # how many of the files name the owner too
    by: Counter[str] = field(default_factory=Counter)   # at how many files each kind of hint points

    @property
    def subject(self) -> tuple[str, str]:
        return subject(self.kind, self.what)

    @property
    def said(self) -> str:
        """The owner's own answer, or ""."""
        return "" if self.unanswered else self.answer or ""

    @property
    def mixed(self) -> bool:
        """Whether its files name so many people that a single "mine" for all of them would say too much."""
        return len(self.at) > 1 and len({hints.name_key(w) for k, w in self.why if k in NAMED}) > FEW_NAMES


@dataclass
class Report:
    """The files of a bundle that may not be the owner's, and what the owner said of them."""

    files: list[dict[str, Any]]
    names: dict[str, list[int]] = field(default_factory=dict)      # each name, and the places of the files with it
    lines: list[Line] = field(default_factory=list)
    signed: dict[str, list[int]] = field(default_factory=dict)     # files with others' signatures, left out unasked
    parts: list[str] = field(default_factory=list)                 # paths left out by the name of a well-known part
    part_files: dict[str, str] = field(default_factory=dict)       # and the SHA-256 of those that were read
    follow: list[int] = field(default_factory=list)                # new files that an earlier "not mine" leaves out
    root: str = ""                                                 # the project's own name, when that is an archive
    packages: frozenset[str] = frozenset()                         # archives in the project that are packages
    wraps: dict[int, list[int]] = field(default_factory=dict)      # the other archives, with the files in each
    inside: list[list[str]] = field(default_factory=list)          # the folders that each file lies in
    held: Counter[str] = field(default_factory=Counter)            # how many files lie in each folder
    sure: set[int] = field(default_factory=set)                    # files that an earlier "mine" still holds for
    moved: dict[int, "Kept"] = field(default_factory=dict)         # of those, the ones with no answer at their path
    within: dict[int, "Kept"] = field(default_factory=dict)        # and those that a "mine" for their folder covers
    late: list[tuple[int, "Kept"]] = field(default_factory=list)   # files left out before for what was said of others
    ours: "Ours" = field(default_factory=lambda: Ours())           # the names that are the owner's
    then: dict[int, frozenset[str]] = field(default_factory=dict)  # what pointed at a file when it was asked about
    was_out: dict[int, str] = field(default_factory=dict)          # files left out with --exclude before, and how

    @property
    def open(self) -> list[Line]:
        return [x for x in self.lines if x.answer is None]

    def places(self, *answers: str) -> list[int]:
        """The places of the files whose question has one of these answers."""
        return sorted(i for x in self.lines if x.answer in answers for i in x.at)

    @property
    def aside(self) -> set[int]:
        """The places of the files that others signed."""
        return {i for at in self.signed.values() for i in at}

    def asks(self, i: int) -> bool:
        """Whether a check can take this file for another's: by its bytes, or as a small text by whom it names."""
        return self.files[i]["size"] >= SMALL or bool(_local(self.files[i]).get("names"))

    def path_of(self, path: str) -> str:
        """A path of the bundle as the report has it."""
        cut = len(self.root) + 2
        return path if not self.root else path + "!" if path == self.root else path[cut:]


def _local(e: dict[str, Any]) -> dict[str, Any]:
    return e.get("local") or {}


def _box(path: str, packages: frozenset[str]) -> str:
    """The package that a file is in, or that it is, or ""."""
    outer = path.split("!/", 1)[0]
    return outer if outer in packages else path if path in packages else ""


def why_of(e: dict[str, Any], ours: Ours, packages: frozenset[str] = frozenset()) -> tuple[Why, ...]:
    """What points at a file, strongest first. A file that names one of ours is ours by its own words, but for whom it
    names beside them. Not so in a folder for other people's code, or in a package: there a copy may name anyone."""
    local, path = _local(e), e["path"]
    names = list(local.get("names") or [])
    others = [n for n in names if n not in ours]
    out: list[Why] = [("names", n) for n in others]
    place, box = hints.place_of(path), _box(path, packages)
    if len(others) < len(names) and not place and not box:
        return tuple(out)
    signer = local.get("old_signer")
    if signer and signer not in ours:
        out.append(("signer", signer))
    if engine := hints.engine_of(path) or box and hints.engine_of(box):
        out.append(("engine", engine))
    if local.get("part"):
        out.append(("part", ""))
    if local.get("font"):
        out.append(("font", ""))
    licence = (local.get("licence") or {}) if not names else {}
    holders = [n for n in licence.get("names") or [] if n not in ours]
    # what the project's own says of others beside the owner is told before anything is signed (settle.py)
    if licence.get("of") or not ours.among(licence.get("names") or []):
        out += [("licence", n) for n in holders]
    if licence.get("of") and not licence["names"]:
        out.append(("terms", licence["of"]))
    if place:
        out.append(("folder", place))
    if box:
        out.append(("package", box))
    return tuple(out)


def _names_ours(e: dict[str, Any], ours: Ours) -> bool:
    return ours.among(_local(e).get("names") or ())


def names_in(files: list[dict[str, Any]], skip: Iterable[int] = ()) -> dict[str, list[int]]:
    """Each name that the files carry, in its commonest spelling, with the places of the files. Most files first. For a
    file that names nobody, the names in the licence that lies nearest to it."""
    spelt: dict[str, Counter[str]] = defaultdict(Counter)
    at: dict[str, list[int]] = defaultdict(list)
    left = set(skip)
    for i, e in enumerate(files):
        local = _local(e) if i not in left else {}
        for n in local.get("names") or (local.get("licence") or {}).get("names") or ():
            key = hints.name_key(n)
            spelt[key][n] += 1
            if not at[key] or at[key][-1] != i:
                at[key].append(i)
    order = sorted(at, key=lambda k: (-len(at[k]), k))
    return {spelt[k].most_common(1)[0][0]: at[k] for k in order}


# ---------------------------------------------------------------- where the files lie
def _folders(path: str, packages: frozenset[str] = frozenset(), wraps: Iterable[str] = ()) -> list[str]:
    """The folders that a file lies in, from the project's own, which is "". An archive is a folder of its own, as
    "six-1.0.whl!", and holds itself too."""
    box = _box(path, packages)
    parts = (box or path).split("/")
    out = ["/".join(parts[:k]) for k in range(min(len(parts), DEEP))]
    return [*out, (box or path) + "!"] if box or path in wraps else out


def _from_inside(files: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    """The files of a project that is one archive, by their paths in it, and the archive's name. So a next version has
    the same paths, whatever its archive is called."""
    root = next((e["path"].split("!/", 1)[0] for e in files if "!/" in e["path"]), "")
    if not root or not all(e["path"] == root or e["path"].startswith(root + "!/") for e in files):
        return files, ""
    out, cut = [], len(root) + 2
    for e in files:
        local = _local(e)
        if licence := local.get("licence"):
            local = {**local, "licence": {**licence, "of": licence["of"][cut:]}}
        path = e["path"][cut:] if e["path"] != root else root + "!"
        out.append({**e, "path": path, **({"local": local} if local else {})})
    return out, root


def _archives(files: list[dict[str, Any]], root: str) -> tuple[frozenset[str], dict[int, list[int]]]:
    """The archives in a project that are packages of others' code, and the places of the others, the project's own
    archive among them, with the places of the files in each."""
    at = {e["path"]: i for i, e in enumerate(files)}
    held: dict[str, list[int]] = defaultdict(list)
    for i, e in enumerate(files):
        box, inner, _ = e["path"].partition("!/")
        if inner and e["size"]:
            held[box].append(i)
    packages = {box for box, some in held.items() if hints.is_package(
        box, [files[i]["path"][len(box) + 2:] for i in some])}
    packages |= {p for p in at if p not in held and hints.is_package(p)}   # one that did not open, or lies in another
    wraps = {at[box]: some for box, some in held.items() if box not in packages and box in at}
    if root and root + "!" in at:
        wraps[at[root + "!"]] = [i for i, e in enumerate(files) if e["size"] and i != at[root + "!"]]
    return frozenset(packages), wraps


_STYLES = frozenset("regular bold italic light medium thin black heavy book semi demi extra ultra oblique condensed "
                    "variable normal roman mono webfont wght".split())


def _fonts(files: list[dict[str, Any]]) -> None:
    """Give a font that cannot be read here the names in the same font in another format, as Foo.ttf beside
    Foo.woff2. One called by its style alone, as "Regular", is the same font only in the same folder."""
    def stem(e: dict[str, Any]) -> str:
        folder, _, name = e["path"].rpartition("/")
        name = name.rpartition(".")[0].lower()
        return f"{folder}/{name}" if set(re.findall(r"[a-z]+", name)) <= _STYLES else name
    dumb = {stem(e) for e in files if _local(e).get("font")}
    known = {stem(e): e["local"]["names"] for e in files if dumb and e["kind"] == "binary" and _local(e).get("names")
             and stem(e) in dumb}
    for e in files if known else ():
        if _local(e).get("font") and stem(e) in known:
            e["local"] = {**{k: v for k, v in e["local"].items() if k != "font"}, "names": known[stem(e)]}


def _java(files: list[dict[str, Any]], packages: frozenset[str]) -> None:
    """Give compiled Java classes the name of whoever makes their package, where the project holds the classes of more
    than one, as a program does that carries its libraries in the same archive. They say nothing else."""
    made: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in files:
        if e["path"].endswith(".class") and not _local(e).get("names") and not _box(e["path"], packages):
            if maker := hints.java_maker(e["path"].rpartition("!/")[2]):
                made[maker].append(e)
    for maker, some in made.items() if len(made) > 1 else ():
        for e in some:
            e["local"] = {**_local(e), "names": [maker]}


def make(files: list[dict[str, Any]], ours: Iterable[str] = (), signed: dict[str, list[int]] | None = None,
         parts: Iterable[str] = (), like: Report | None = None) -> Report:
    """The report for the files of a bundle. ``ours``: the names that the owner said are theirs. ``signed``: files that
    another publisher signed, by its name: they carry no claim, and get no question. Neither do ``parts``. ``like``: an
    earlier report on the same files."""
    if like is not None:   # all but the questions
        out = replace(like, lines=[], follow=[], sure=set(), moved={}, within={}, late=[], then={}, ours=Ours(ours))
    else:
        files, root = _from_inside(files)
        _fonts(files)
        out = Report(files, signed=signed or {}, parts=sorted(parts), root=root, ours=Ours(ours))
        out.packages, out.wraps = _archives(files, root)
        _java(files, out.packages)
        wraps = {files[i]["path"] for i in out.wraps if files[i]["path"] != root + "!"}
        out.inside = [_folders(e["path"], out.packages, wraps) for e in files]
        out.held = Counter(d for some in out.inside for d in some)
        out.names = names_in(files, out.aside)
    out.lines = _lines(out)
    return out


def _lines(report: Report) -> list[Line]:
    """Group the files that something points at. A folder where that is so for most of what is in it is one question,
    with all of its files but those that name the owner alone. So are the packages that lie side by side. The others are
    grouped by their strongest reason."""
    files, packages, aside, inside, wraps = report.files, report.packages, report.aside, report.inside, report.wraps
    ours = report.ours
    why = {i: w for i, e in enumerate(files) if i not in aside and (w := why_of(e, ours, packages))}
    named = {i for i, e in enumerate(files) if _names_ours(e, ours)}
    alone = {i for i in named if i not in why and i not in aside}   # what names the owner alone, out of others' folders
    # folders of which a good part names the owner alone: no question takes in what says nothing there
    own = Counter(d for i in alone for d in inside[i])
    homes = {d for d, n in own.items() if n > (1 - MOST_OF) * report.held[d]}
    # what lies in a folder: each file of 1 KiB or more, each smaller one that something points at, each package once
    flagged: dict[str, bool] = {}
    for i, e in enumerate(files):
        if e["size"] >= (SMALL if i in why else COPY) and i not in aside and i not in alone and i not in wraps:
            unit = _box(e["path"], packages) or e["path"]
            flagged[unit] = flagged.get(unit, False) or i in why
    count: Counter[str] = Counter()
    hinted: Counter[str] = Counter()
    for unit, hint in flagged.items():
        for d in _folders(unit):
            count[d] += 1
            hinted[d] += hint
    whole = {d for d, n in hinted.items() if n >= 2 and n >= MOST_OF * count[d]}
    big = [i for i in why if files[i]["size"] >= SMALL and i not in wraps]
    chief = ""
    if "" in whole:   # the whole project is one question only when most of it names one person, as by its licence
        same = Counter(n for i in big for n in {hints.name_key(w) for k, w in why[i] if k in NAMED})
        chief, most = same.most_common(1)[0] if same else ("", 0)
        if most < MOST_OF * sum(1 for i, e in enumerate(files) if e["size"] >= (SMALL if i in why else COPY)
                                and i not in aside and i not in wraps):
            whole.discard("")
    # and then without what something else points at, such as a library in it, and what lies with that
    odd = {i for i, w in why.items() if any(k not in NAMED or hints.name_key(x) != chief for k, x in w)}
    found, others = Counter(d for i in big for d in inside[i]), Counter(d for i in big if i in odd for d in inside[i])
    foreign = {d for d in whole if d and 2 * others[d] > found[d]}

    def top_of(i: int) -> str | None:
        """The outermost folder around a file that is one question."""
        fits = [d for d in inside[i] if d in whole]
        theirs = next((d for d in fits if d in foreign), None) if fits and not fits[0] else None
        return theirs if theirs is not None or not fits or not fits[0] and i in odd else fits[0]
    # a question is about the lowest folder that holds what was found, so it takes in as few other files as can be. An
    # archive is asked about as one
    tops: dict[str, list[list[str]]] = defaultdict(list)
    for i in big:
        if (top := top_of(i)) is not None:
            tops[top].append(inside[i])
    lowest = {top: next(d for d in reversed(some[0]) if ("!/" not in d or "!/" in top) and all(d in ds for ds in some))
              for top, some in tops.items()}
    lines: dict[tuple[str, str], Line] = {}
    for i, e in enumerate(files):
        if i in aside or i in alone:
            continue
        about = lowest.get(top) if (top := top_of(i)) is not None else None
        if about in inside[i]:
            if i not in why and about in homes:
                continue
            kind, what = "folder", about
        elif box := _box(e["path"], packages):   # with the others of its engine, or those that lie beside it
            engine = hints.engine_of(box)
            kind, what = ("engine", engine) if engine else ("package", box.rpartition("/")[0])
        elif i in why:
            kind, what = why[i][0]
        else:
            continue
        key = hints.name_key(what) if kind in NAMED else what
        line = lines.setdefault((kind, key), Line(kind, what, [], Counter()))
        line.at.append(i)
        line.why.update(why.get(i, ()))
        line.by.update({k for k, _ in why.get(i, ())})
        line.own += i in named
    out = []
    for line in lines.values():
        if not any(map(report.asks, line.at)):
            continue   # too small to be a copy of anything, and they name nobody
        if line.kind in NAMED:   # as most of its files spell it
            key = hints.name_key(line.what)
            line.what = next(w for (k, w), _ in line.why.most_common() if k == line.kind and hints.name_key(w) == key)
        boxes = {_box(files[i]["path"], packages) for i in line.at} if line.kind == "package" else ()
        # one file alone is shown by its path, and one package too, so the answer is about that. A new font that says
        # nothing is another one, by whoever made it. And a folder that is the owner's for a good part stays theirs
        line.wide = len(line.at) > 1 and len(boxes) != 1 and line.kind != "font" and (
            line.kind != "folder" or bool(line.what) and line.what not in homes)
        out.append(line)
    return _sorted(out)


def _sorted(lines: list[Line]) -> list[Line]:
    return sorted(lines, key=lambda x: (x.answer is not None, -len(x.at), x.kind, x.what))


def _line(report: Report, ours: Ours, kind: str, what: str, at: list[int], **more: Any) -> Line:
    """A question about some files, with what points at them."""
    why = [why_of(report.files[i], ours, report.packages) for i in at]
    return Line(kind, what, at, Counter(w for some in why for w in some),
                by=Counter(k for some in why for k in {k for k, _ in some}),
                own=sum(_names_ours(report.files[i], ours) for i in at), **more)


def apart(report: Report, line: Line) -> list[int]:
    """The files of a question about a folder that point at somebody else by themselves, where most there do not. A
    "mine" for the folder does not cover them: one font among many files of the owner's own is easily missed."""
    if line.kind in ITSELF or line.kind in LATER:
        return []
    some = [i for i in line.at if any(k in ITSELF for k, _ in why_of(report.files[i], report.ours, report.packages))]
    return some if len(some) < MOST_OF * len(line.at) else []


def part_of(report: Report, line: Line, without: list[int]) -> Line:
    """A question without some of its files."""
    left = set(without)
    return _line(report, report.ours, line.kind, line.what, [i for i in line.at if i not in left], wide=line.wide)


def by_reason(report: Report, at: list[int]) -> list[Line]:
    """Questions about some files that something points at, by the strongest reason of each."""
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    first: dict[tuple[str, str], Why] = {}
    for i in at:
        why = why_of(report.files[i], report.ours, report.packages)[0]
        groups[subject(*why)].append(i)
        first.setdefault(subject(*why), why)
    return _sorted([_line(report, report.ours, *first[key], some, wide=len(some) > 1 and key[0] != "font")
                    for key, some in groups.items()])


def _common(report: Report, at: list[int]) -> str:
    """The lowest folder that holds all of these files."""
    return next(d for d in reversed(report.inside[at[0]]) if all(d in report.inside[i] for i in at))


def rest_of(folder: str) -> str:
    """What a piece of a question is about that holds the files of a folder which nothing points at."""
    return f"{folder}/*" if folder else "*"


def _libraries(report: Report, *answers: str | None) -> set[str]:
    """The folders of others' libraries, as far as the files tell whose question has one of these answers: the lowest
    folder around two or more of them that name one holder. Right answers about a third of a library left the rest of it
    claimed. A folder whose own name is an everyday word, as "src", is no library. Where half of what lies in it is not
    the owner's, the folder above it is, as "zlib" for "zlib/src". Not a folder that holds a file which names the owner.
    In the 206 projects of the lab, 36 of 45 such questions were about other people's code."""
    files, ours, inside = report.files, report.ours, report.inside
    named = {d for i, e in enumerate(files) if i not in report.aside and _names_ours(e, ours) for d in inside[i]}
    groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    some: Counter[str] = Counter()
    for line in report.lines:
        for i in line.at if line.answer in answers else ():
            some.update(inside[i])
            if not report.asks(i):
                continue
            if line.kind == "folder" and not line.wide:   # what is said now of a folder goes with what was said before
                groups[line.subject].append(i)
            # an answer that covers a folder leaves nothing in it to ask about
            for who in {hints.name_key(n) for kind, n in why_of(files[i], ours, report.packages) if kind in NAMED and (
                    line.kind != "folder" or not line.wide)}:
                for at in {("", who), ("", who, *inside[i][1:2])}:   # and by the outermost folder, as a maker has many
                    groups[at].append(i)

    def shelf(at: list[int]) -> str:
        """The folder of the library that these files are from, or ""."""
        lowest = _common(report, at)
        around = inside[at[0]][:inside[at[0]].index(lowest) + 1]
        if 2 * some[lowest] < report.held[lowest]:
            around = around[-1:]
        return next((d for d in reversed(around) if d.endswith("!") or not hints.everyday(d)), "")
    return {d for at in groups.values() if len(at) > 1 and (d := shelf(at)) and d not in named}


def split(report: Report, line: Line) -> list[Line]:
    """A question opened up: what lies in its folder, piece by piece, or each of its files when they lie side by side.
    What nothing points at is one piece, but for what lies in a folder with files that something points at. Where a
    piece holds all that lies in a folder, its answer covers what comes there later. More than 25 pieces are put
    together by their names, some 12 at a time at first, and each of those can be opened again."""
    ours, files = report.ours, report.files
    common = _common(report, line.at)
    pieces: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i in line.at:
        path, inside = files[i]["path"], report.inside[i]
        deeper = inside[inside.index(common) + 1:]
        if not deeper and common.endswith("!"):   # inside one package: by the folders in it
            rest = path[len(common) + 1:] if path.startswith(common + "/") else ""
            deeper = [f"{common}/{rest.split('/', 1)[0]}"] if "/" in rest else []
        if deeper:
            pieces["folder", deeper[0]].append(i)
        else:
            hint = why_of(files[i], ours, report.packages)
            pieces["files", path if hint else rest_of(common)].append(i)
    plain = [key for key, at in pieces.items() if key[0] == "folder" and not any(
        why_of(files[i], ours, report.packages) for i in at)]
    if len(plain) + (("files", rest_of(common)) in pieces) < len(pieces):   # but not where nothing points at any
        for key in plain:
            pieces["files", rest_of(common)] += pieces.pop(key)
        pieces["files", rest_of(common)].sort()
    out = []
    for (kind, what), at in pieces.items():
        if not at:
            continue
        out.append(_line(report, ours, kind, what, at, wide=len(at) > 1 and len(at) == report.held[what]))
    if len(out) <= PIECES:
        return sorted(out, key=lambda x: (-len(x.at), x.what))
    out.sort(key=lambda x: files[x.at[0]]["path"])
    size = max(2, -(-len(out) // (PIECES // 2)))
    return [_line(report, ours, "files", common, sorted(i for x in out[k:k + size] for i in x.at))
            if len(out[k:k + size]) > 1 else out[k] for k in range(0, len(out), size)]


# ---------------------------------------------------------------- a question in words
def _line_of(e: dict[str, Any], ours: Ours) -> str:
    """The line of a file that is shown with a question: where it names somebody who is not the owner, if it does."""
    local = _local(e)
    other = next((n for n in local.get("names") or [] if n not in ours), "")
    return (local.get("lines") or {}).get(other) or local.get("line") or ""


def describe(report: Report, line: Line) -> tuple[str, list[str]]:
    """What a question is about, and what points at its files. The words of files are cleaned (hints.tidy)."""
    n, files = len(line.at), report.files
    first = files[line.at[0]]
    shown = _line_of(first, report.ours)
    quote = f"It says: \"{shown}\"" if shown else ""
    changed = "If you changed what somebody else wrote, it is not yours alone."
    later = any(k in (*LATER, "excluded") for k, _ in line.why)   # asked about for what was said before
    # how many lie in a folder with others' files, though nothing points at them
    bare = 0 if later else sum(not why_of(files[i], report.ours, report.packages) for i in line.at)
    where = (hints.tidy(line.what.removesuffix("!"), 100) + "/" * (line.what[-1:] != "!") + "," if line.what else
             "a project") + " where most files point at somebody else"
    if n == 1:
        said = ["It " + why_text(*w) + "." for w in line.why]
        if line.own:
            said += [f"It names you too. {changed}" if said else "It names nobody but you."]
        elif not said:
            said += ["Nothing in it says whose it is."] + ([f"It lies in {where}."] if line.kind == "folder" else [])
        return hints.tidy(first["path"].removesuffix("!"), 200), [*said, *([quote] if quote else [])]
    boxes = sorted({b for i in line.at if (b := _box(files[i]["path"], report.packages))})
    many = f", {len(boxes):,} packages" if len(boxes) > 1 else ""
    if line.kind == "package" and len(boxes) == 1:
        head = f"{hints.tidy(boxes[0], 200)} ({n:,} files)"
    elif line.kind in ("folder", "package"):   # the files of a package have a place of their own, as "six-1.0.whl!"
        name = line.what[:-1] if line.what.endswith("!") else line.what + "/" if line.what else "The whole project"
        name = "The project's top folder" if line.kind == "package" and not line.what else hints.tidy(name, 200)
        of = report.held[line.what] if line.kind == "folder" else 0
        head = f"{name} ({n:,} of its {of:,} files{many})" if n < of else f"{name} ({n:,} files{many})"
    elif line.kind == "files" and line.what in report.inside[line.at[0]]:   # a part of what lies in a folder (split)
        last = files[line.at[-1]]["path"]
        head = f"{n:,} files, from {hints.tidy(first['path'], 150)} to {hints.tidy(last, 150)}"
    else:
        head = f"{n:,} files, such as {hints.tidy(first['path'], 200)}"
    by: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for (k, w), c in line.why.most_common():
        by[k].append((hints.tidy(w, 100), c))
    said = []
    for k in KINDS:
        some = line.by[k]
        if not some:
            continue
        who = "They" if some == n else "One of them" if some == 1 else f"{some:,} of them"
        one = some == 1
        few, plain = _few(by[k]), _few(by[k], False)
        said.append(who + " " + {
            "names": f"name{'s' * one} {few}",
            "signer": f"carr{'ies a signature' if one else 'y signatures'} with the name{'s' * (not one)} of {plain}, "
                      f"which {'is' if one else 'are'} not counted here",
            "engine": f"ha{'s the name of a part' if one else 've the names of parts'} of {plain}",
            "part": f"ha{'s the name of a well-known part' if one else 've the names of well-known parts'} that many "
                    "programs ship",
            "font": "is a font whose maker cannot be read here" if one else
                    "are fonts whose maker cannot be read here",
            "licence": f"lie{'s' * one} under a licence that names {few}",
            "terms": f"lie{'s' * one} under a licence of {'its' if one else 'their'} own, in {plain}, that names "
                     "nobody",
            "folder": f"lie{'s' * one} in {plain}, as other people's code often does",
            "package": f"{'is' if one else 'are'} in a package" if len(boxes) < 2 else
                       f"are in packages, such as {plain}",
            "copy": f"{'is a copy of a file that is' if one else 'are copies of files that are'} not yours, such as "
                    + by[k][0][0],
            "beside": f"lie{'s' * one} in {plain} with files that you said are not yours",
            "excluded": f"{'was' if one else 'were'} left out before, with --exclude {by[k][0][0].lstrip('/')}",
        }[k] + ".")
    if line.by["beside"]:
        said.append("Nothing in them says whose they are.")
    elif bare == n and line.kind == "folder":
        said.append(f"They lie in {where}.")
    elif bare and said:
        said.append(f"Nothing points at {'one' if bare == 1 else f'{bare:,}'} of them. Open the question to answer "
                    f"about {'it by itself' if bare == 1 else 'those by themselves'}.")
    if line.own:
        said.append(("One of them names" if line.own == 1 else "They name" if line.own == n else
                     f"{line.own:,} of them name") + f" you too. {changed}")
    if quote and line.kind == "names":
        said.append(f"{hints.tidy(first['path'].rpartition('/')[2], 60)} says: \"{shown}\"")
    return head, said or ["Nothing in them says whose they are."]


def _few(got: list[tuple[str, int]], counted: bool = True) -> str:
    return ", ".join(f"{w} ({c:,})" if counted else w for w, c in got[:3]) + (
        f" and {len(got) - 3:,} more" if len(got) > 3 else "")


# ---------------------------------------------------------------- the owner's answers
def written(text: str) -> bytes:
    """JSON as a file holds it. A file's name can hold bytes that are no UTF-8, which Python reads as surrogates. They
    are written as JSON's own escapes, and read back as they were."""
    return text.encode("utf-8", "backslashreplace")


@dataclass
class Kept:
    """An answer: what it was given for, and each file with its hash and what pointed at it then."""

    kind: str
    what: str
    answer: str
    wide: bool = False
    files: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    about: str = ""     # for whoever reads the file, as the question was shown
    done: bool = False  # a "mine" that covers all of its files. One that somebody wrote into the file may not (apart)

    @property
    def subject(self) -> tuple[str, str]:
        return subject(self.kind, self.what)

    @property
    def apart(self) -> set[str]:
        """The paths that a "mine" does not cover, as apart() says it of a question."""
        if self.answer != MINE or self.done or self.kind in ITSELF or self.kind in LATER:
            return set()
        some = {p for p, (_, words) in self.files.items() if any(w.partition(": ")[0] in ITSELF for w in words)}
        return some if len(some) < MOST_OF * len(self.files) else set()

    @property
    def mark(self) -> str:
        """The start of its id in the file, which says what it is about. So an answer that was moved to another
        question by its id is noticed."""
        return sha256_hex(written("\0".join(self.subject)))[:6]


# where a file stands in two answers, as when somebody edits the file, the one that claims least counts
_CARE = {MINE: 0, OPEN_IT: 1, "": 1, NOT_SURE: 2, NOT_MINE: 3}


@dataclass
class Answers:
    """What the owner said at earlier releases, and says now."""

    names: dict[str, str] = field(default_factory=dict)     # name -> "mine" or "not mine"
    kept: list[Kept] = field(default_factory=list)
    parts: dict[str, str] = field(default_factory=dict)     # a well-known part's path -> "mine" or "not mine"
    part_files: dict[str, str] = field(default_factory=dict)   # and the start of its SHA-256 when that was said
    own_parts: set[str] = field(default_factory=set)        # parts that name the owner alone, which nobody has to say
    path: Path | None = None
    excluded: list[str] = field(default_factory=list)       # what --exclude left out when something was registered
    known: list[str] = field(default_factory=list)          # the names of the owner's account, which are not kept
    key: str = ""                                           # the owner's key, by its id: whose answers these are
    there: set[str] = field(default_factory=set)            # the files that had an answer as the command began
    over: set[str] = field(default_factory=set)             # files whose old question a name has settled since
    text: bytes = b""                                       # the file as it was read or last written

    # ------------------------------------------------------------ on disk
    @classmethod
    def load(cls, path: Path) -> "Answers":
        try:
            if path.stat().st_size > MAX_ANSWERS:
                raise AnswersError(f"{path} is too large for an answers file")
            text = path.read_bytes()
            doc = json.loads(text.decode("utf-8-sig"))
        except FileNotFoundError:
            return cls(path=path)
        except AnswersError:
            raise
        except (OSError, ValueError, RecursionError) as exc:
            raise AnswersError(f"{path} cannot be read: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("format") != ANSWERS_FORMAT:
            raise AnswersError(f"{path} is not an answers file of this version ({ANSWERS_FORMAT})")
        _only(doc, {"format", "about", "key", "names", "parts", "part_files", "excluded", "questions", "files"}, path,
              "the file")
        out = cls(path=path, text=text, key=doc["key"] if isinstance(doc.get("key"), str) else "",
                  names=dict(_pairs(doc.get("names"), path, "names")),
                  parts=dict(_pairs(doc.get("parts"), path, "parts")))
        at = doc.get("part_files")
        out.part_files = {p: v for p, v in at.items() if isinstance(v, str)} if isinstance(at, dict) else {}
        out.excluded = [str(p) for p in doc.get("excluded") or () if p] if isinstance(doc.get("excluded"), list) else []
        asked, files = doc.get("questions") or [], doc.get("files") or {}
        if not isinstance(asked, list) or not isinstance(files, dict):
            raise AnswersError(f"{path}: questions must be a list, and files an object")
        ids = [x.get("id") if isinstance(x, dict) else None for x in asked]
        if not all(isinstance(n, str) and n for n in ids) or len(set(ids)) < len(ids):
            raise AnswersError(f"{path}: each question needs an id of its own")
        out.kept = [_question(x, files.get(x["id"], {}), path) for x in asked]
        out.there = {p for x in out.kept if x.answer in ANSWERS for p in x.files}
        return out

    def save(self) -> None:
        """Write the answers, when they are not what the file holds already. What somebody else wrote there since it was
        read is not written over."""
        if self.path is None:
            return
        doc = {"format": ANSWERS_FORMAT,
               "about": "Which files of this project are its owner's, as the owner answered. An answer is \"mine\", "
                        "\"not mine\" or \"not sure\", and \"open\" asks about a question in smaller pieces. "
                        "Grantstamp reads this file at the next release, and asks only about what is new.",
               "key": self.key, "names": self.names, "parts": self.parts,
               "part_files": {p: v for p, v in self.part_files.items() if p in self.parts},
               **({"excluded": self.excluded} if self.excluded else {}), "questions": [], "files": {}}
        seen: Counter[str] = Counter()
        for x in self.kept:   # the files apart, so that all questions stand together at the top
            seen[x.mark] += 1
            n = f"{x.mark}-{seen[x.mark]}"
            why = sorted({w for _, words in x.files.values() for w in words})
            at = {w: k for k, w in enumerate(why)}
            doc["questions"].append({"id": n, "about": x.about or x.what, "answer": x.answer, "kind": x.kind,
                                     "what": x.what, "covers_new_files": x.wide, "why": why,
                                     **({"done": True} if x.done and x.answer == MINE else {})})
            doc["files"][n] = {p: " ".join([sha, *map(str, sorted(at[w] for w in words))])
                               for p, (sha, words) in x.files.items()}
        text = written(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        if text == self.text:
            return
        self._unchanged()
        try:
            path = self.path.resolve()   # where a link to it points
            new = path.with_name(f".new-{os.getpid()}{ANSWERS_SUFFIX}")   # a name that is no part of a project either
            new.write_bytes(text)
            if path.exists():
                os.chmod(new, path.stat().st_mode & 0o777)
            os.replace(new, path)
        except OSError as exc:
            raise self._unwritten(exc) from exc
        self.text = text

    def _unchanged(self) -> None:
        """Refuse to write over what somebody else wrote since the file was read, such as a correction in an editor."""
        try:
            there = self.path.read_bytes()   # type: ignore[union-attr]
        except FileNotFoundError:
            there = b""
        except OSError as exc:
            raise self._unwritten(exc) from exc
        if there != self.text:
            raise AnswersError(f"{self.path} was changed after this command read it, so it is not written over. Run "
                               "the command again")

    def ready(self) -> None:
        """Find out whether answers can be kept at all, before anybody gives one."""
        if self.path is not None:
            try:
                probe = self.path.resolve().with_name(f".new-{os.getpid()}{ANSWERS_SUFFIX}")
                probe.write_bytes(b"")
                probe.unlink()
            except OSError as exc:
                raise self._unwritten(exc) from exc

    def _unwritten(self, exc: OSError) -> AnswersError:
        return AnswersError(f"the answers cannot be kept in {self.path}: {exc.strerror or exc}. Name another file with "
                            "--answers")

    # ------------------------------------------------------------ what they say
    @property
    def chosen(self) -> list[str]:
        """The names in the files that the owner said are theirs, besides those of the account."""
        return [n for n, said in self.names.items() if said == MINE]

    @property
    def ours(self) -> list[str]:
        return [*self.known, *self.chosen]

    def new_names(self, report: Report) -> dict[str, list[int]]:
        """The names that can settle an open question, and that the owner has not settled yet. One that stands only in
        folders for other people's code, or in packages, settles nothing there."""
        known = {hints.name_key(n) for n, said in self.names.items() if said}
        ours, files = Ours(self.ours), report.files
        at = {i for x in report.open for i in x.at
              if not hints.place_of(files[i]["path"]) and not _box(files[i]["path"], report.packages)}
        return {n: some for n, some in report.names.items()
                if hints.name_key(n) not in known and n not in ours and not at.isdisjoint(some)}

    def is_part(self, path: str) -> bool:
        """Whether a file with the name of a well-known part is the owner's all the same."""
        return self.parts.get(path) == MINE or path in self.own_parts

    def new_parts(self, report: Report) -> list[str]:
        return [p for p in report.parts if self.parts.get(p) not in (MINE, NOT_MINE) and p not in self.own_parts]

    def _by_path(self) -> dict[str, Kept]:
        out: dict[str, Kept] = {}
        for x in self.kept:
            for p in x.files:
                if p not in out or _CARE[x.answer] > _CARE[out[p].answer]:
                    out[p] = x
        return out

    def apply(self, report: Report, unsure: bool = False) -> None:
        """Give the report's questions the answers from before that still hold, and add the files that an earlier answer
        speaks of though nothing points at them now. A question of which a part is answered is cut, so that only what is
        new is asked. ``unsure``: "not sure" holds too, where nobody can be asked again."""
        ours, files, packages = Ours(self.ours), report.files, report.packages
        for x in list(self.kept):   # what a "mine" in the file does not cover has no answer yet
            if some := x.apart:
                self.kept.append(Kept(x.kind, x.what, "", files={p: x.files[p] for p in some}, about=x.about))
                x.files = {p: v for p, v in x.files.items() if p not in some}
        by_path = self._by_path()
        here = {e["path"]: e["sha256"][:SHORT] for e in files}
        moved: dict[str, list[str]] = defaultdict(list)   # by its hash, a file that is no longer at its old path
        for p, x in by_path.items():
            if here.get(p) != x.files[p][0] or x.answer == MINE:   # and a copy of one that the owner said is theirs
                moved[x.files[p][0]].append(p)
        subjects = {x.subject: x for x in sorted(self.kept, key=lambda x: _CARE[x.answer])
                    if x.wide and x.answer in (MINE, NOT_MINE)}
        waits = ("", OPEN_IT, NOT_SURE)

        def by_name(words: Iterable[str]) -> bool:
            """Whether all that pointed at a file then is a name that the owner has since said is theirs."""
            some = [w.partition(": ") for w in words if w != YOU_TOO]
            return bool(some) and all(kind in (*NAMED, "signer") and what in ours for kind, _, what in some)

        void: dict[int, bool] = {}   # by a question of which nobody answered a part

        def was_ours(x: Kept, p: str) -> bool:
            """Whether a file in a question that nobody answered needs no answer now, as the owner has since said whose
            names are theirs. One that nothing pointed at by itself was asked about for the others in its folder."""
            words = x.files[p][1] - {YOU_TOO}
            if words or x.kind != "folder":
                return OVER in words or by_name(words)
            if id(x) not in void:
                left = sum(not by_name(w) for _, w in x.files.values() if w - {YOU_TOO})
                void[id(x)] = left < MOST_OF * len(x.files) and any(by_name(w) for _, w in x.files.values())
            return void[id(x)]

        def holds(x: Kept, p: str, e: dict[str, Any], words: frozenset[str]) -> bool:
            """Whether what was said of the file at this path then still counts for this one."""
            then = x.files[p][1]
            if x.answer == MINE:   # nothing new points at it, and it names the owner if it did
                return words - {YOU_TOO} <= then and (YOU_TOO in words or YOU_TOO not in then)
            return not (x.kind in (*NAMED, "signer") and by_name(then))

        def earlier(i: int) -> tuple[Kept, str] | None:
            """What was answered about this very file, and at which path."""
            e = files[i]
            if e["path"] in by_path:
                at: Iterable[str] = (e["path"],)
            else:
                at = moved.get(e["sha256"][:SHORT], ()) if report.asks(i) else ()
            words = _words_of(e, ours, packages) if at else frozenset()
            fits = [(by_path[p], p) for p in at if holds(by_path[p], p, e, words)]
            return max(fits, key=lambda x: _CARE[x[0].answer], default=None)

        def covered(i: int) -> Kept | None:
            """What was answered about its folder, or about all that name whom it names."""
            e = files[i]
            why = why_of(e, ours, packages)
            alone = not why and _names_ours(e, ours)   # it names the owner, and nothing points elsewhere
            if (x := subjects.get(("excluded", report.was_out.get(i, "")))) and x.answer == NOT_MINE and not alone:
                return x
            for d in reversed(report.inside[i]):
                if x := subjects.get(("folder", d)):   # the nearest one
                    if x.answer == MINE:
                        return None if why else x
                    return None if alone else x
            for kind in NAMED:
                got = [subjects.get((kind, hints.name_key(w))) for k, w in why if k == kind]
                if got and all(x and x.answer == NOT_MINE for x in got):
                    return got[0]
            about = ((k, w.rpartition("/")[0] if k == "package" else w) for k, w in why if k not in NAMED)
            return next((x for s in about if (x := subjects.get(s)) and x.answer == NOT_MINE), None)

        done: dict[tuple[str, int], Line] = {}   # by the answer and what it was given for
        report.follow, report.sure, report.late, report.then = [], set(), [], {}
        report.moved, report.within = {}, {}
        self.over = set()

        odd: set[int] = set()   # answers that belong in the report though nothing points at their files

        def settle(i: int, lined: bool = True) -> Line | None:
            """The earlier answer that settles this file, with the others that it settles. One that is in no question
            needs no "mine": it is registered as any other file that nothing points at. But for one that moved into a
            folder that is not the owner's, that has to be kept, and for one that moved at all, as a folder can be said
            not to be the owner's later."""
            x, p = earlier(i) or (None, "")
            path = files[i]["path"]
            new = x is None or path not in by_path
            if x is not None:
                report.then[i] = x.files[p][1]
            if x is None or x.answer in waits:
                by = covered(i)   # a "mine" for a folder is no answer about a file there that was asked about by itself
                if by is not None and (x is None or by.answer == NOT_MINE):
                    x, new = by, True
            if x is None or x.answer in ("", OPEN_IT) or x.answer == NOT_SURE and not unsure:
                return None
            if x.answer == MINE:
                report.sure.add(i)
                if path not in by_path:
                    (report.moved if p or lined or i in report.was_out else report.within)[i] = x
            line = done.setdefault((x.answer, id(x)), Line(x.kind, x.what, [], Counter(), x.wide, x.answer, True))
            if not lined and x.answer == MINE and (by := covered(i)) is not None and by.answer == NOT_MINE:
                odd.add(id(line))
            if lined or x.answer != MINE or id(line) in odd:
                line.at.append(i)
            if x.answer == NOT_MINE and new and path not in self.there:
                report.follow.append(i)
            return line

        out: list[Line] = []
        lined: set[int] = set()
        for line in report.lines:
            lined.update(line.at)
            rest, hosts = [], Counter()
            for i in line.at:
                if not self.is_part(files[i]["path"]):   # a well-known part that the owner took back is theirs
                    host = settle(i)
                    if host is None:
                        rest.append(i)
                    else:
                        hosts[host.answer or "", id(host)] += 1
            if hosts and rest and not any(map(report.asks, rest)):   # too small to be asked about
                said, most = hosts.most_common(1)[0][0]
                if said != MINE:   # what is left out takes them along. Otherwise they are as any other small file
                    next(x for x in done.values() if id(x) == most).at.extend(rest)
                rest = []
            if not rest:
                continue
            cut = line
            if len(rest) < len(line.at):   # it covers no new files where others in it are the owner's
                mine = any(said == MINE for said, _ in hosts)
                cut = _line(report, ours, line.kind, line.what, rest, wide=line.wide and not mine)
            opened = any((x := by_path.get(files[i]["path"])) and x.answer == OPEN_IT for i in rest)
            pieces = split(report, cut) if opened else []
            out += pieces if len(pieces) > 1 else [cut]
        aside = report.aside
        again: dict[int, tuple[Kept, list[int]]] = {}   # what was asked before and never answered
        was_out: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(files):
            if i in lined or i in aside or self.is_part(e["path"]) or settle(i, False) is not None:
                continue
            if not report.asks(i):
                continue
            x, p = earlier(i) or (None, "")
            later = x is not None and not x.answer and any(w.partition(": ")[0] in LATER for w in x.files[p][1])
            waited = x is not None and x.answer != MINE and not later
            if waited and (x.answer == NOT_SURE or not was_ours(x, p)):
                again.setdefault(id(x), (x, []))[1].append(i)
            elif i in report.was_out and not _names_ours(e, ours):
                was_out[report.was_out[i]].append(i)
            elif later:
                report.late.append((i, x))
            elif waited and not x.files[p][1] - {YOU_TOO}:   # what was asked about others in its folder is over
                self.over.add(p)
        out += [_line(report, ours, x.kind, x.what, at, wide=x.kind == "excluded") for x, at in again.values()]
        for how, at in was_out.items():
            line = _line(report, ours, "excluded", how, at, wide=True)
            line.why["excluded", how], line.by["excluded"] = len(at), len(at)
            out.append(line)
        for line in done.values():
            got = _line(report, ours, line.kind, line.what, sorted(line.at))
            line.at, line.why, line.own, line.by = got.at, got.why, got.own, got.by
        # of the files that are the owner's, only those that something points at belong in the report
        report.lines = _sorted([*out, *(x for x in done.values() if x.at and (
            x.answer != MINE or x.why or id(x) in odd))])

    def more(self, report: Report) -> list[Line]:
        """Questions that the answers so far give rise to. There can be others when these are among the report's."""
        return self._beside(report) or self._copies(report) or self._left(report)

    def _left(self, report: Report) -> list[Line]:
        """Questions about files that an earlier release left out for what was said of others then, and that nothing
        points at now. Not when those others turned out to be the owner's."""
        stand, files = settled(report), report.files
        out = {i for x in report.lines for i in x.at} | report.aside | set(stand.theirs) | set(stand.later)
        mine = {*report.places(MINE), *report.sure} - {*stand.theirs, *stand.later}
        same = {files[i]["sha256"] for i in mine}
        mine |= {i for i, e in enumerate(files) if i not in report.aside and _names_ours(e, report.ours)}
        near = {d for i in mine for d in report.inside[i]}
        some: dict[int, tuple[Kept, list[int]]] = {}
        for i, x in report.late:
            if i not in out and files[i]["sha256"] not in same and not self.is_part(files[i]["path"]) and not (
                    x.kind == "beside" and x.what in near):
                some.setdefault(id(x), (x, []))[1].append(i)
        return [_line(report, report.ours, "files", x.what, at) for x, at in some.values()]

    def _beside(self, report: Report) -> list[Line]:
        """Questions about what lies in a library's folder, by what the owner said is not theirs, and says nothing of
        whose it is."""
        found = _libraries(report, NOT_MINE)
        taken = {i for x in report.lines for i in x.at} | report.aside
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(report.files) if found else ():
            folder = next((d for d in report.inside[i] if d in found), None)   # the outermost
            if folder is not None and i not in taken and i not in report.sure and not self.is_part(e["path"]):
                groups[folder].append(i)
        return [Line("folder", d, at, Counter({("beside", d): len(at)}), wide=True, by=Counter(beside=len(at)))
                for d, at in groups.items() if any(map(report.asks, at))]

    def _copies(self, report: Report) -> list[Line]:
        """Files that would be registered though the same bytes lie in a file that is not the owner's, as a library that
        a build copies elsewhere, or a well-known part under another name. What the owner said of a file by itself
        holds for its copies. What they said of a whole folder may not, as a file of their own can lie in a folder for
        other people's code: then the copies are asked about."""
        files, by_path = report.files, self._by_path()
        parts = {**{p: sha for p, sha in self.part_files.items() if p in self.parts}, **report.part_files}
        theirs = {sha[:SHORT]: p for p, sha in parts.items() if not self.is_part(p)}
        theirs |= {files[i]["sha256"][:SHORT]: files[i]["path"] for i in reversed(report.places(NOT_MINE))
                   if report.asks(i)}
        out = {i for x in report.lines if x.answer != MINE or x.kind == "copy" for i in x.at} | report.aside
        alone = {files[i]["path"] for x in report.lines if x.answer == NOT_MINE and (
            x.kind in ITSELF or len(x.at) == 1) for i in x.at} | {p for p in parts if not self.is_part(p)}
        found: dict[tuple[str, bool], list[int]] = defaultdict(list)
        first = {}   # for each file, one with its bytes that is not the owner's
        for i, e in enumerate(files) if theirs else ():
            first[i] = theirs.get(e["sha256"][:SHORT])
            if i in out or first[i] is None or not report.asks(i) or self.is_part(e["path"]):
                continue
            x = by_path.get(e["path"])
            if x is not None and x.answer == MINE and any(w.startswith("copy: ") for w in x.files[e["path"]][1]):
                continue   # asked and answered at an earlier release
            found[first[i].rpartition("/")[0], first[i] in alone].append(i)
        return [Line("copy", first[at[0]], at, Counter(("copy", first[i]) for i in at), by=Counter(copy=len(at)),
                     answer=NOT_MINE if said else None, implied=said) for (_, said), at in found.items()]

    def keep(self, report: Report) -> None:
        """Take over what the report's questions say, and which of them are open. An answer about a file that this
        release does not hold stays, in case the file comes back, as a debug library does."""
        ours, by_path = Ours(self.ours), self._by_path()
        for p in self.parts:
            if p in report.part_files:
                self.part_files[p] = report.part_files[p][:SHORT]
        new: list[Kept] = []   # with those from before, and then those given now
        now: dict[tuple[str, str], Kept] = {}   # by what an answer is about, the one given now
        put: set[str] = set()
        copied = {i for x in report.lines if x.kind == "copy" for i in x.at}   # asked about last, so that answer counts
        for line in report.lines:
            x = Kept(line.kind, line.what, line.said, line.wide, about=describe(report, line)[0])
            for i in line.at:
                if line.kind != "copy" and i in copied:
                    continue
                e = report.files[i]
                path, old = e["path"], by_path.get(e["path"])
                if not line.said and old is not None and old.answer == NOT_SURE:
                    # asked again and not answered, so the owner is still not sure, also of its bytes now
                    old.files[path] = e["sha256"][:SHORT], old.files[path][1] | _words_of(e, ours, report.packages)
                    continue
                if line.before and i in report.then:
                    words = report.then[i]   # what pointed at it when it was answered
                else:
                    said = (*LATER, "excluded")   # what points at it is no word of the file, nor of its place
                    words = _words_of(e, ours, report.packages) | {_word(w) for w in line.why if w[0] in said} | {
                        w for w in report.then.get(i, ()) if w.partition(": ")[0] in said}
                x.files[path] = e["sha256"][:SHORT], words
                put.add(path)
            if x.files:
                new.append(x)
                if line.said and not line.before:
                    now[x.subject] = x
        # what is left out for the bytes that it shares with a file that waits for an answer waits for one too
        # and so does what lies beside such a file in a library's folder
        asked = {i for x in report.lines for i in x.at}
        waits = {report.files[i]["sha256"]: report.files[i]["path"] for x in report.lines
                 if x.answer in (None, NOT_SURE) for i in x.at}
        stand, late = settled(report), dict(report.late)
        for i in stand.later:
            e = report.files[i]
            kind, what = ("copy", waits[e["sha256"]]) if e["sha256"] in waits else ("beside", stand.near.get(i, ""))
            word, about = frozenset([f"{kind}: {what}"]), f"what lies beside files in {what} that wait for an answer"
            if kind == "copy":
                about = f"what is the same as {what}, which waits for an answer"
            elif i in late and late[i].kind != "beside":   # it waits for more than what lies beside it
                kind, what, word, about = late[i].kind, late[i].what, report.then[i], late[i].about
            if i not in asked and what:
                new.append(Kept(kind, what, "", files={e["path"]: (e["sha256"][:SHORT], word)}, about=about))
                put.add(e["path"])
        # "mine" goes with a file to its new place, where a folder can be said not to be the owner's
        gone_on: dict[int, Kept] = {}
        # and stays with what a "mine" for a folder covered, once another answer about that folder ends it
        ended = {id(x) for x in self.kept if x.wide and now.get(x.subject, x).answer != MINE}
        for i, x in (*report.moved.items(), *((i, x) for i, x in report.within.items() if id(x) in ended)):
            e = report.files[i]
            if i not in asked and e["path"] not in put:
                at = gone_on.setdefault(id(x), Kept(x.kind, x.what, MINE, about=x.about))
                at.files[e["path"]] = e["sha256"][:SHORT], report.then.get(i, frozenset())
                put.add(e["path"])
        new += gone_on.values()
        here = {e["path"] for e in report.files}
        rest = [replace(x, files={p: (v[0], v[1] | {OVER}) if p in self.over else v for p, v in x.files.items()
                                  if p not in put}) for x in self.kept]
        for x in (*rest, *new):   # an older answer about all of the same ends, but for a "mine" where the new is one
            said = now.get(x.subject, x)
            x.wide = x.wide and (said is x or said.answer == x.answer == MINE)
        gone = sum(p not in here for x in rest for p in x.files) - GONE_KEPT
        for x in rest if gone > 0 else ():   # the oldest first
            for p in [p for p in x.files if p not in here][:max(gone, 0)]:
                del x.files[p]
                gone -= 1
        merged: dict[Any, Kept] = {}
        again = {(x.subject, x.answer) for x in new if x.wide}
        # what covers a folder stays also with no file left, but for one that is given again
        for x in [*(x for x in rest if x.files or x.wide and x.answer in (MINE, NOT_MINE) and (
                x.subject, x.answer) not in again), *new]:
            # each "mine" by itself (FEW_NAMES), and each question about a folder that nobody answered (was_ours)
            at = id(x) if x.answer == MINE or not x.answer and x.kind == "folder" else (x.subject, x.answer, x.wide)
            if at in merged:
                merged[at].files.update(x.files)
                merged[at].about = x.about
            else:
                merged[at] = x
        # each where it stood before, and what is new at the end, so that the file of a next release differs by little
        stood: dict[Any, int] = {}
        for n, x in enumerate(self.kept):
            for at in (*x.files, (x.subject, x.answer)):
                stood.setdefault(at, n)
        last = len(self.kept)
        for x in merged.values():
            x.done = x.answer == MINE
        self.kept = sorted(merged.values(), key=lambda x: min(
            (stood.get(p, last) for p in x.files), default=stood.get((x.subject, x.answer), last)))


def _word(why: Why) -> str:
    kind, what = why
    return f"{kind}: {hints.name_key(what) if kind in NAMED else what}"


def _words_of(e: dict[str, Any], ours: Ours, packages: frozenset[str]) -> frozenset[str]:
    """What points at a file, as an answers file keeps it, and whether it names the owner."""
    return frozenset(map(_word, why_of(e, ours, packages))) | ({YOU_TOO} if _names_ours(e, ours) else set())


def _question(x: dict[str, Any], files: Any, path: Path) -> Kept:
    """One answer of the file, read back with its files: each with its hash, and the places of its reasons in "why"."""
    odd = AnswersError(f"{path}: a question needs its kind, what, covers_new_files and why, and its files, as they "
                       "were written")
    if not all(isinstance(x.get(k), str) for k in ("kind", "what")) or not isinstance(files, dict) \
            or not isinstance(x.get("why"), list) or not all(isinstance(w, str) for w in x["why"]):
        raise odd
    about = hints.tidy(str(x.get("about") or x["what"] or x["kind"]))
    _only(x, {"id", "about", "answer", "kind", "what", "covers_new_files", "why", "done"}, path,
          f"the question about {about}")
    out = Kept(x["kind"], x["what"], _answer(x.get("answer"), path, about, (*ANSWERS, OPEN_IT)),
               x.get("covers_new_files") is True, about=str(x.get("about") or ""), done=x.get("done") is True)
    if not x["id"].startswith(out.mark + "-"):
        raise AnswersError(f"{path}: the question about {about} has the id of another one, so its files are not known. "
                           "Change the answers alone, and leave the ids as they were written")
    for p, v in files.items():
        sha, *at = v.split(" ") if isinstance(v, str) else ("", "")
        if not re.fullmatch(r"[0-9a-f]{1,64}", sha) or not all(n.isdecimal() and int(n) < len(x["why"]) for n in at):
            raise odd
        out.files[p] = sha, frozenset(x["why"][int(n)] for n in at)
    cut = out.apart
    people = {w.partition(": ")[2] for p, (_, words) in out.files.items() if p not in cut for w in words
              if w.startswith(tuple(f"{k}: " for k in NAMED))}
    if out.answer == MINE and not out.done and out.kind not in LATER and len(out.files) > 1 \
            and len(people) > FEW_NAMES:
        raise AnswersError(f"{path}: the files of {about} name {len(people)} people or companies, so they cannot be "
                           "kept in one go. Answer \"open\" there and run the command again, to get them in smaller "
                           "pieces")
    return out


def _only(doc: dict[str, Any], keys: set[str], path: Path, where: str) -> None:
    """Refuse a word that means nothing here: a misspelt one would be passed over without a word."""
    odd = sorted(k for k in doc if k not in keys)
    if odd:
        raise AnswersError(f"{path}: {where} holds {hints.tidy(odd[0])!r}, which means nothing there")


def _answer(value: Any, path: Path, what: str, among: tuple[str, ...]) -> str:
    said = str(value or "").strip().lower().replace("-", " ").replace("_", " ")
    if said and said not in among:
        raise AnswersError(f"{path}: the answer for {hints.tidy(what)} is {hints.tidy(said)}. It can be "
                           + ", ".join(f'"{a}"' for a in among[:-1]) + f' or "{among[-1]}"')
    return said


def _pairs(value: Any, path: Path, name: str) -> list[tuple[str, str]]:
    if value is None:
        return []
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise AnswersError(f"{path}: {name} must be an object with an answer for each")
    return [(k, _answer(v, path, k, (MINE, NOT_MINE))) for k, v in value.items()]


def answers_path(project: Path) -> Path:
    """Where the answers for a project are kept: beside its folder, so that a build that empties the folder leaves them,
    and nobody ships them. In the folder when that is a checkout, so that they are kept with the source. In Grantstamp's
    own folder when nothing can be written there."""
    root = project.expanduser().resolve()
    if root.is_dir() and any((root / x).exists() for x in (".git", ".hg", ".svn")):
        place = root / ANSWERS_SUFFIX
    else:
        place = root.with_name(root.name + ANSWERS_SUFFIX) if root.name else None
    try:
        if place is not None and len(os.fsencode(place.name)) < 250 and (place.exists()
                                                                         or os.access(place.parent, os.W_OK)):
            return place
    except OSError:   # a name too long for this disk
        pass
    folder = home_dir() / "answers"
    folder.mkdir(parents=True, exist_ok=True)
    digest = digest_json(written(str(root)).decode())[:12]
    return folder / f"{hints.tidy(root.name[:40]) or 'root'}-{digest}{ANSWERS_SUFFIX}"


# ---------------------------------------------------------------- what a registration takes from it
@dataclass
class Standing:
    """What becomes of each file: the places of those to register, of those that are someone else's, and of those left
    out for now."""

    ours: list[int]
    theirs: list[int]
    later: list[int]
    near: dict[int, str] = field(default_factory=dict)   # of the last, those that only lie beside others, and where


def settled(report: Report) -> Standing:
    """What the answers so far come to. A file is someone else's when the owner said so, or when another publisher's
    signature does. The same bytes as in a file that is left out for now are left out with it, and so is what lies with
    such files in a library's folder. And an archive holds the bytes of its files, so one with nothing of the owner's in
    it is not the owner's either."""
    files, theirs = report.files, set(report.places(NOT_MINE)) | report.aside
    later = (set(report.places(NOT_SURE)) | {i for x in report.open for i in x.at}) - theirs
    near: dict[int, str] = {}
    if later:
        fixed = theirs | report.sure | set(report.places(MINE))
        same = {files[i]["sha256"] for i in later if report.asks(i)}
        later |= {i for i, e in enumerate(files) if e["sha256"] in same} - fixed
        if shelves := _libraries(report, NOT_SURE, None):
            near = {i: d for i, inside in enumerate(report.inside) if i not in fixed and i not in later
                    and (d := next((d for d in inside if d in shelves), ""))}
            twins = {files[i]["sha256"]: d for i, d in near.items() if report.asks(i)}   # and copies of those
            near = {i: d for i, e in enumerate(files) if i not in fixed and i not in later
                    and (d := near.get(i) or twins.get(e["sha256"], ""))}
            later |= near.keys()
    for i, inner in report.wraps.items():
        if i not in theirs and all(k in theirs or k in later for k in inner):
            later.discard(i)
            (theirs if all(k in theirs for k in inner) else later).add(i)
    return Standing([i for i in range(len(files)) if i not in theirs and i not in later], sorted(theirs), sorted(later),
                    {i: d for i, d in near.items() if i in later})


def shipped(claimed: Iterable[dict[str, Any]], theirs: Iterable[dict[str, Any]]) -> list[str]:
    """What a stamp lists as shipped and not claimed: each file's SHA-256 and nothing else, once. Not the smaller files,
    which are never copies in a check, and not the bytes that the owner claims in another file."""
    own = {e["sha256"] for e in claimed}
    return sorted({e["sha256"] for e in theirs if e["size"] >= COPY} - own)


def document(report: Report, answers: Answers, claimed: str) -> dict[str, Any]:
    """The report as the owner keeps it, with the answers. ``claimed``: the digest of the list of files registered. The
    salt is random, so that nobody can guess at what the report says and test the guess with its public digest."""
    ours = Ours(answers.ours)
    return {"format": REPORT_FORMAT, "generator": f"grantstamp-py/{__version__}", "made": now(), "files": claimed,
            "salt": secrets.token_hex(16), "account": list(answers.known),
            "names": {n: MINE if n in ours else answers.names.get(n, "") for n in report.names},
            "questions": [{"kind": x.kind, "what": x.what, "why": sorted(map(_word, x.why)), "answer": x.said,
                           "files": [[report.files[i]["path"], report.files[i]["sha256"]] for i in x.at]}
                          for x in report.lines],
            "signed_by_others": {who: len(at) for who, at in report.signed.items()},
            "well_known_parts": {p: answers.parts.get(p, "") for p in report.parts}}


def as_kept(doc: dict[str, Any]) -> bytes:
    """A file that the owner keeps. The SHA-256 of the report's is the digest in the claim, so any tool can check the
    one against the other."""
    return written(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")


def summary(doc: dict[str, Any]) -> dict[str, Any]:
    """What a stamp says of its report (claims.report_of): its digest, how many questions the owner answered and how
    many stayed open, how many of each kind the owner kept, and how many of the names in the files the owner said are
    theirs, besides those of the account. Files that such a name settles get no question, so without that number a stamp
    would look as if nothing had pointed elsewhere."""
    kept = Counter(x["kind"] for x in doc["questions"] if x["answer"] == MINE)
    answered = sum(1 for x in doc["questions"] if x["answer"])
    ours = Ours(doc["account"])
    return {"digest": "sha256:" + sha256_hex(as_kept(doc)), "questions": answered,
            "open": len(doc["questions"]) - answered, "mine": dict(sorted(kept.items())),
            "names": sum(1 for n, said in doc["names"].items() if said == MINE and n not in ours)}
