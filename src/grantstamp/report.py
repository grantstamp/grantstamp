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
  as one that named the owner too still does. It never holds for a file that comes later, but for one with the same
  bytes. That one is named, and theirs while it is the same (0.7.10). Given for a folder, it says nothing of the few
  files in it that point at somebody else by themselves, as one font among the owner's own files does: those are asked
  about apart.
- "Not mine" holds for its files, whatever their next version says. One that was given for a folder, or for all the
  files of a name, holds for new files there too. Those are left out and shown, as nobody was asked about them.
- "Not sure", or no answer, leaves a file out for now, with its copies, and it is asked about again until there is one.
- An answer about a part of a question holds for that part alone. A question that was opened stays in its pieces, and
  each piece is an entry of its own in the file, called by what it holds.
- A name that the owner says is theirs settles the files that were asked about for that name alone, also later on. What
  is said of files once the name is theirs, or in the same edit, counts over the name (0.7.10).
- A file that moved keeps its answer. A copy of a file that is not the owner's is not either, or is asked about, where
  the answer was about a whole folder. Where a file's old path holds other bytes, and these have an answer of their own,
  the answer that claims least counts (0.7.10).
- What was left out with --exclude at an earlier release is asked about once it is no longer, whatever was said before.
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
from typing import Any, Callable, Container, Iterable, Mapping

from . import __version__, hints
from .fingerprint.bundle import ANSWERS_SUFFIX
from .util import AnswersError, digest_json, home_dir, now, sha256_hex

REPORT_FORMAT = "grantstamp.report/1"
ANSWERS_FORMAT = "grantstamp.answers/2"
OLD_ANSWERS = "grantstamp.answers/1"   # of 0.7.9, which is read too and written anew
MINE, NOT_MINE, NOT_SURE = "mine", "not mine", "not sure"
ANSWERS = (MINE, NOT_MINE, NOT_SURE)
OPEN_IT = "open"     # in an answers file: ask about this in smaller pieces, as the key o does at a terminal
SMALL = 128          # a check finds next to no smaller file, so one makes a question only if it names someone
COPY = 1024          # from this size on, the same bytes alone make a copy in a check
MOST_OF = 0.8        # a folder is one question when something points at this part of what is in it
NEARLY = 0.9         # and one that is the owner's for a good part is none when so much of that lies in folders in it
FEW_NAMES = 3        # files that name more people than this can be left out at once, but not kept at once
PIECES = 25          # a question is opened into at most so many
FILES_SHOWN = 30     # files that are listed by themselves. More are shown by their folders
DEEP = 64            # folders of a path that are looked at
SHORT = 16           # hex digits of a file's SHA-256 that an answers file keeps
GONE_KEPT = 5000     # files that a release no longer holds whose answers are kept
MAX_ANSWERS = 256 << 20   # bytes of an answers file. 400 packages with 460,000 files in them take 69
# what can point at a file, strongest first
KINDS = ("names", "signer", "engine", "source", "part", "font", "licence", "maker", "terms", "folder", "package",
         "copy", "beside", "build", "excluded", "before", "others", "disowned", "kept", "refused", "unsure", "open",
         "late", "along")
ITSELF = KINDS[:6]             # the kinds that say something of the file itself, not of where it lies
SINCE = KINDS[11:]             # and those that say what was said before, of the file or of others, or by others of it
ASKED = {"build", *KINDS[16:]}   # of these, the ones that say nothing of whom the file names
NAMED = ("names", "licence", "maker")   # the kinds that say a name, of which spellings differ
LATER = ("copy", "beside", "build")   # what the owner's answers about other files point at
HEARD = ("others", "disowned")   # what only the registry says of a file (0.7.10)
CLASH = ("kept", "refused", "unsure", "open")   # what was said last of a file that the other answers overrule
TOLD = ("copy: ", "refused: ")   # beside the reasons of a file: whoever kept it knew that the same bytes were refused
NAME, BYTES = 6, 8             # hex digits kept of what the owner looked through: of a name, and of its file's SHA-256
YOU_TOO = "names you"          # kept beside the reasons of a file that names the owner too
OVER = "settled by a name"     # and of one asked about for others in its folder, whose names turned out the owner's
TWIN = "the same as a kept one"   # and of a later copy of a file that the owner kept, about which nobody was asked
NEVER = "nobody was asked"     # and of one that is left out for what the owner said of others
ONCE = "you said mine"         # and of one with no answer, of which the owner has said that too, now or before
WHOLE = "*"                    # in the list of what was looked through in a folder: with all of the project
UNDONE = "?"                   # and there too: another file in the folder still waits for an answer
REST = "rest"                  # the question where nobody is there: what names no holder, to look through
NAMELESS = "in which no copyright holder was found"


# ---------------------------------------------------------------- what points at a file
Why = tuple[str, str]   # a kind of hint, and what it says: ("names", "Google"), ("folder", "third_party")


def joined(some: list[str]) -> str:
    """Some things in a sentence: "a, b and c"."""
    return " and ".join([", ".join(some[:-1]), some[-1]] if len(some) > 1 else some)


def ship_too(counts: Iterable[int], what: str = "it is") -> str:
    """How many other owners ship each of some files and say that ``what`` is not theirs, in words."""
    n = {k for k in counts if k}
    most = max(n, default=1)
    who = f"{'up to ' * (len(n) > 1)}{most:,} other owners too, who say" if most > 1 else "another owner too, who says"
    return f"{who} that {what} not theirs"


def why_text(kind: str, *some: str) -> str:
    """A hint in words, after "It". For the names in one file, all of them."""
    what = joined([hints.short(w, 160) for w in some])
    return {"names": f"names {what}",
            "signer": f"carries a signature with the name of {what}, which is not counted here",
            "engine": f"has the name of a part of {what}", "source": f"is called as what comes from {what} is",
            "part": "has the name of a well-known part that many programs ship",
            "font": "is a font whose maker cannot be read here", "maker": f"is part of an add-on by {what}",
            "folder": f"lies in {what}, as other people's code often does", "package": f"is in {what}, a package",
            "copy": f"is the same, byte for byte, as {what}, which is not yours",
            "beside": f"lies in {what} with files that you said are not yours",
            "build": f"is called as {what} is, but for the part that changes with each build, and that one is not "
                     "yours",
            "excluded": f"fits --exclude {what.lstrip('/')}, which left files out before",
            "before": f"is the same, byte for byte, as {what}, which you registered before",
            "others": f"is shipped by {what}",
            "disowned": "is not yours, as another stamp of yours says",
            "kept": f"is what you said is yours, and the same, byte for byte, as {what}, which waits for an answer"
                    if what else "is what you said is yours, and other answers of yours would leave it out now",
            "refused": "is what you said is not yours, and other answers of yours would register it now",
            "unsure": "was asked about before, and you were not sure",
            "open": "was asked about before, and has no answer yet",
            "late": "was left out before, with other files that had no answer",
            "along": f"lay in {what or 'the top folder'} before, and was left out there with what is not yours"}[kind]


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
    wide: bool = False            # whether "not mine" covers new files of the same subject as well. "Mine" never does
    answer: str | None = None
    before: bool = False          # answered at an earlier release
    unanswered: bool = False      # left out for now without an answer, so it is no "not sure" of the owner's
    implied: bool = False         # answered by what the owner said of the same bytes elsewhere, so nobody is asked
    shared: int = 0               # how many of the files lie under a licence that names the owner beside others
    by: Counter[str] = field(default_factory=Counter)   # at how many files each kind of hint points
    # the licences that point at its files, by their paths, each with whom it names beside the owner, and at how many
    under: Counter[tuple[str, tuple[str, ...]]] = field(default_factory=Counter)
    opened: bool = False          # a piece of a question that the owner opened
    typed: bool = False           # a folder that the owner left out by its name, with all that they had kept in it
    elsewhere: bool = False       # taken over from another stamp of the owner, where nobody could be asked
    passing: bool = False         # and of these, what only a stamp's list says, which the answers do not keep
    entry: Kept | None = field(default=None, repr=False)   # its entry in the answers
    displaced: bool = False       # of what lay at a path of that entry, where another file lies now. It gets its own

    @property
    def subject(self) -> tuple[str, str]:
        return subject(self.kind, self.what)

    @property
    def said(self) -> str:
        """The owner's own answer, or ""."""
        return "" if self.unanswered else self.answer or ""

    @property
    def quiet(self) -> bool:
        """Whether its answer is from before or follows from others, so that nobody was asked in this run."""
        return self.before or self.implied or self.elsewhere

    @property
    def mixed(self) -> bool:
        """Whether its files name so many people that a single "mine" for all of them would say too much. A licence
        counts as one, whoever it names."""
        people = {hints.name_key(w) for k, w in self.why if k in ("names", "maker")}
        return len(self.at) > 1 and len(people) + sum(bool(named) for _, named in self.under) > FEW_NAMES


@dataclass
class Report:
    """The files of a bundle that may not be the owner's, and what the owner said of them."""

    files: list[dict[str, Any]]
    names: dict[str, list[int]] = field(default_factory=dict)      # each name, and the places of the files with it
    lines: list[Line] = field(default_factory=list)
    signed: dict[str, list[int]] = field(default_factory=dict)     # files with others' signatures, left out unasked
    parts: list[str] = field(default_factory=list)                 # paths left out by the name of a well-known part
    part_files: dict[str, str] = field(default_factory=dict)       # and the SHA-256 of those that were read
    part_says: dict[str, list[str]] = field(default_factory=dict)  # and whom these name
    follow: list[int] = field(default_factory=list)                # files that a "not mine" for others leaves out
    never: set[int] = field(default_factory=set)                   # and so those of earlier releases, never asked about
    told: set[int] = field(default_factory=set)                    # of those, the ones that this run has named already
    root: str = ""                                                 # the project's own name, when that is an archive
    packages: frozenset[str] = frozenset()                         # archives in the project that are packages
    wraps: dict[int, list[int]] = field(default_factory=dict)      # the other archives, with the files in each
    inside: list[list[str]] = field(default_factory=list)          # the folders that each file lies in
    held: Counter[str] = field(default_factory=Counter)            # how many files lie in each, but for such archives
    sure: set[int] = field(default_factory=set)                    # files that an earlier "mine" still holds for
    late: list[tuple[int, "Kept"]] = field(default_factory=list)   # files left out before for what was said of others
    ours: "Ours" = field(default_factory=lambda: Ours())           # the names that are the owner's
    tied: dict[int, str] = field(default_factory=dict)             # files made from another one, which go with it
    then: dict[int, frozenset[str]] = field(default_factory=dict)  # what pointed at a file when it was asked about
    older: dict[int, str] = field(default_factory=dict)            # and its bytes then, where it holds others now
    was_out: dict[int, str] = field(default_factory=dict)          # files left out with --exclude before, and how
    was_mine: dict[int, str] = field(default_factory=dict)         # and those registered before, by their old paths
    since: dict[int, Why] = field(default_factory=dict)            # what was said before that a file is asked about for
    listed: dict[int, int] = field(default_factory=dict)           # how many other owners say that it is not theirs
    twins: list[int] = field(default_factory=list)                 # new copies of what the owner kept
    made: set[int] = field(default_factory=set)                    # well-known parts that the owner said they made
    same: set[int] = field(default_factory=set)                    # what the owner kept or signed here, unchanged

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
    place, box = local.get("place"), _box(path, packages)
    if len(others) < len(names) and not place and not box:
        return tuple(out)
    signer = local.get("old_signer")
    if signer and signer not in ours:
        out.append(("signer", signer))
    if engine := hints.engine_of(path) or box and hints.engine_of(box):
        out.append(("engine", engine))
    if source := hints.source_of(path):
        out.append(("source", source))
    if local.get("part"):
        out.append(("part", ""))
    if local.get("font"):
        out.append(("font", ""))
    licence = (local.get("licence") or {}) if not names else {}
    holders = [n for n in licence.get("names") or [] if n not in ours]
    # what the project's own says of others beside the owner is told before anything is signed (settle.py)
    if licence.get("of") or not ours.among(licence.get("names") or []):
        out += [("licence", n) for n in holders]
    maker = (local.get("maker") or {}).get("names") or [] if not names else []
    if maker and not ours.among(maker):
        out += [("maker", n) for n in maker]
    if licence.get("of") and not licence["names"]:
        out.append(("terms", licence["of"]))
    if place:
        out.append(("folder", place))
    if box:
        out.append(("package", box))
    return tuple(out)


def _under(e: dict[str, Any], why: Iterable[Why], ours: Ours) -> tuple[str, tuple[str, ...]] | None:
    """The licence that points at a file, by its path, and whom it names beside the owner."""
    if not any(k in ("licence", "terms") for k, _ in why):
        return None
    licence = _local(e)["licence"]
    path = "/".join(p for p in (licence.get("of"), licence.get("in")) if p)
    return path or "a licence", tuple(n for n in licence["names"] if n not in ours)


def _names_ours(e: dict[str, Any], ours: Ours) -> bool:
    return ours.among(_local(e).get("names") or ())


def _shares(e: dict[str, Any], why: Iterable[Why], ours: Ours) -> bool:
    """Whether the licence that points at a file names the owner beside somebody else."""
    return any(k == "licence" for k, _ in why) and ours.among(_local(e)["licence"]["names"])


def names_in(files: list[dict[str, Any]], skip: Iterable[int] = ()) -> dict[str, list[int]]:
    """Each name that the files carry, in its commonest spelling, with the places of the files. Most files first. For a
    file that names nobody, those in the licence that lies nearest to it, or who made the add-on that it is part of."""
    spelt: dict[str, Counter[str]] = defaultdict(Counter)
    at: dict[str, list[int]] = defaultdict(list)
    left = set(skip)
    for i, e in enumerate(files):
        local = _local(e) if i not in left else {}
        for n in local.get("names") or (local.get("licence") or local.get("maker") or {}).get("names") or ():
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
        local = {k: {**v, "of": v["of"][cut:]} if k in ("licence", "maker") else v for k, v in _local(e).items()}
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


def _places(files: list[dict[str, Any]], root: str) -> None:
    """Note with each file the folder for other people's code that it lies in."""
    paths = [e["path"] for e in files if e["path"] != root + "!"]
    games = {p.rpartition("/")[0] for p in paths if p.rpartition("/")[2] == "project.godot"}
    # all of a release may lie in one folder, which is called as the project is, with its version
    whole = os.path.commonprefix([min(paths), max(paths)]) if paths else ""
    for e in files:
        place = hints.place_of(e["path"], games, whole)
        if place or "place" in _local(e):
            e["local"] = {**_local(e), "place": place}


def _tied(files: list[dict[str, Any]], parts: Iterable[str]) -> dict[int, str]:
    """The files that a tool made from another one of the project, with the path of that one: a file, a well-known part
    that was left out, or a folder, of which Unity keeps such a file too. A level called "maps/dm1.map" beside a folder
    "maps/dm1" is none."""
    there = {e["path"] for e in files} | set(parts)
    folders = {"/".join(p[:k]) for p in {tuple(e["path"].split("/")[:-1]) for e in files} for k in range(1, len(p) + 1)}
    return {i: main for i, e in enumerate(files) if (main := hints.made_from(e["path"])) in there
            or main in folders and e["path"][-5:].lower() == ".meta"}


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
    if like is not None:   # all but the questions, and what the answers made of it
        out = replace(like, lines=[], follow=[], never=set(), sure=set(), late=[], then={}, older={}, since={},
                      twins=[], made=set(), same=set(), tied=_tied(like.files, like.parts), ours=Ours(ours))
    else:
        files, root = _from_inside(files)
        _fonts(files)
        out = Report(files, signed=signed or {}, parts=sorted(parts), root=root, ours=Ours(ours))
        out.packages, out.wraps = _archives(files, root)
        _java(files, out.packages)
        _places(files, root)
        out.tied = _tied(files, out.parts)
        wraps = {files[i]["path"] for i in out.wraps if files[i]["path"] != root + "!"}
        out.inside = [_folders(e["path"], out.packages, wraps) for e in files]
        out.held = Counter(d for i, some in enumerate(out.inside) if i not in out.wraps for d in some)
        out.names = names_in(files, out.aside)
    out.lines = _lines(out)
    return out


def _lines(report: Report) -> list[Line]:
    """Group the files that something points at. A folder where that is so for most of what is in it is one question,
    with all of its files but those that name the owner alone. So are the packages that lie side by side. The others are
    grouped by their strongest reason. An archive that is no package is in none, but what is in it is."""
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
        if e["size"] >= (SMALL if i in why else COPY) and i not in aside and i not in alone and i not in wraps \
                and i not in report.tied:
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
    # where nearly all that was found in such a home lies in folders deeper down, each of those is a question, as the
    # libraries in "src" are, and not all of "src"
    found, below = Counter(), Counter()
    for i in big:
        fits = [d for d in inside[i] if d in whole]
        found.update(d for d in fits if d in homes)
        below.update(d for k, d in enumerate(fits) if d in homes and any(x not in homes for x in fits[k + 1:]))
    whole -= {d for d, n in found.items() if below[d] >= NEARLY * n}
    chief = ""
    if "" in whole:   # the whole project is one question only when most of it names one person, as by its licence
        same = Counter(n for i in big for n in {hints.name_key(w) for k, w in why[i] if k in NAMED})
        chief, most = same.most_common(1)[0] if same else ("", 0)
        if most < MOST_OF * sum(1 for i, e in enumerate(files) if e["size"] >= (SMALL if i in why else COPY)
                                and i not in aside and i not in wraps):
            whole.discard("")
    # and then without what something else points at, such as a library in it, and what lies with that
    odd = {i for i, w in why.items() if any(k not in NAMED or hints.name_key(x) != chief for k, x in w)}
    found, others = (Counter(d for i in some for d in inside[i]) for some in (big, [i for i in big if i in odd]))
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

    def put(line: Line, i: int) -> None:
        line.at.append(i)
        line.why.update(why.get(i, ()))
        line.by.update({k for k, _ in why.get(i, ())})
        line.shared += _shares(files[i], why.get(i, ()), ours)
        if licence := _under(files[i], why.get(i, ()), ours):
            line.under[licence] += 1
    for i, e in enumerate(files):
        if i in aside or i in alone or i in wraps:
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
        put(lines.setdefault((kind, key), Line(kind, what, [], Counter())), i)
    out, small = [], []
    boxed = [set(inner) for i, inner in wraps.items() if inner and files[i]["size"] >= SMALL]
    for line in lines.values():
        if not any(map(report.asks, line.at)) and not any(some <= set(line.at) for some in boxed):
            small += line.at   # too small to be a copy of anything, and they name nobody
            continue
        if line.kind in NAMED:   # as most of its files spell it
            key = hints.name_key(line.what)
            line.what = next(w for (k, w), _ in line.why.most_common() if k == line.kind and hints.name_key(w) == key)
        boxes = {_box(files[i]["path"], packages) for i in line.at} if line.kind == "package" else ()
        # one file alone is shown by its path, and one package too, so the answer is about that. A new font that says
        # nothing is another one, by whoever made it. And a folder that is the owner's for a good part stays theirs
        line.wide = _several(report, line.at) and len(boxes) != 1 and line.kind != "font" and (
            line.kind != "folder" or bool(line.what) and line.what not in homes)
        out.append(line)
    folders = {x.what: x for x in out if x.kind == "folder" and x.wide}
    for i in small if folders else ():   # each goes with the folder that it lies in, as the answer about it will hold
        if x := next((folders[d] for d in reversed(inside[i]) if d in folders), None):
            put(x, i)
    for x in folders.values():
        x.at.sort()
    return _sorted(out)


def _sorted(lines: list[Line]) -> list[Line]:
    return sorted(lines, key=lambda x: (x.answer is not None, -len(x.at), x.kind, x.what))


def _line(report: Report, ours: Ours, kind: str, what: str, at: list[int], **more: Any) -> Line:
    """A question about some files, with what points at them."""
    why = [why_of(report.files[i], ours, report.packages) for i in at]
    since = [report.since[i] for i in at if i in report.since]
    return Line(kind, what, at, Counter([*(w for some in why for w in some), *since]),
                by=Counter([*(k for some in why for k in {k for k, _ in some}), *(k for k, _ in since)]),
                shared=sum(_shares(report.files[i], w, ours) for i, w in zip(at, why)),
                under=Counter(x for i, w in zip(at, why) if (x := _under(report.files[i], w, ours))), **more)


def _several(report: Report, at: list[int]) -> bool:
    """Whether these are more than one file, but for what a tool made from another one."""
    return sum(i not in report.tied for i in at) > 1


def apart(report: Report, line: Line) -> list[int]:
    """The files of a question about a folder that point at somebody else by themselves, where most there do not. A
    "mine" for the folder does not cover them: one font among many files of the owner's own is easily missed."""
    if line.kind in ITSELF or line.kind in LATER:
        return []
    at = {report.files[i]["path"]: i for i in line.at}
    main = {i: at.get(report.tied.get(i, ""), i) for i in line.at}   # what a tool made goes with its file
    some = {i for i in line.at if i not in report.tied and any(
        k in ITSELF for k, _ in why_of(report.files[i], report.ours, report.packages))}
    if len(some) >= MOST_OF * sum(i not in report.tied for i in line.at):
        return []
    return [i for i in line.at if main[i] in some]


def kept_though(report: Report) -> list[Line]:
    """What the owner kept though something in it or around it points elsewhere: what was asked about just now, and of
    earlier answers those of which that is still so."""
    beside = {report.inside[i][-1] for i in report.places(NOT_MINE)}
    return [x for x in report.lines if x.answer == MINE and (not x.before or x.why or not beside.isdisjoint(
        report.inside[i][-1] for i in x.at))]


def part_of(report: Report, line: Line, without: Iterable[int]) -> Line:
    """A question without some of its files."""
    left = set(without)
    return _line(report, report.ours, line.kind, line.what, [i for i in line.at if i not in left], wide=line.wide)


def by_reason(report: Report, at: list[int]) -> list[Line]:
    """Questions about some files, by the strongest reason of each. Those without one are a question by their folder."""
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    first: dict[tuple[str, str], Why] = {}
    place = {report.files[i]["path"]: i for i in at}
    for i in at:   # what a tool made goes with its file
        why = next(iter(why_of(report.files[place.get(report.tied.get(i, ""), i)], report.ours, report.packages)),
                   ("files", rest_of(report.inside[i][-1])))
        groups[subject(*why)].append(i)
        first.setdefault(subject(*why), why)
    return _sorted([_line(report, report.ours, *first[key], some, opened=True, wide=_several(report, some)
                          and key[0] not in ("font", "files")) for key, some in groups.items()])


def _common(report: Report, at: list[int]) -> str:
    """The lowest folder that holds all of these files."""
    return next(d for d in reversed(report.inside[at[0]]) if all(d in report.inside[i] for i in at))


def _within(report: Report, i: int, folder: str) -> bool:
    """Whether a file lies in this folder, which can be one in a package."""
    return folder in report.inside[i] or "!/" in folder and report.files[i]["path"].startswith(folder + "/")


def rest_of(folder: str) -> str:
    """What a piece of a question is about that holds the files of a folder which nothing points at."""
    return f"{folder}/*" if folder else "*"


def _naming_ours(report: Report) -> set[int]:
    """The files that name the owner, which tell of the folders that they lie in. Not a well-known part that the owner
    said is not theirs: the next release leaves it out by its name, and comes to the same questions without it."""
    theirs = set(report.places(NOT_MINE))
    return {i for i, e in enumerate(report.files) if i not in report.aside and _names_ours(e, report.ours) and not (
        i in theirs and _local(e).get("part"))}


def _libraries(report: Report, *answers: str | None) -> set[str]:
    """The folders of others' libraries, as far as the files tell whose question has one of these answers: the lowest
    folder around two or more of them that name one holder. Right answers about a third of a library left the rest of it
    claimed. A folder whose own name is an everyday word, as "src", is no library. Where half of what lies in it is not
    the owner's, the folder above it is, as "zlib" for "zlib/src". Not a folder that holds a file which names the owner.
    A file that stands for its folder is enough alone, as "oauthlib/__init__.py" (hints.is_main)."""
    files, ours, inside = report.files, report.ours, report.inside
    named = {d for i in _naming_ours(report) for d in inside[i]}
    groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    some: Counter[str] = Counter()
    mains: set[str] = set()
    for line in report.lines:
        for i in line.at if line.answer in answers else ():
            some.update(inside[i])
            if not report.asks(i) or i in report.tied:
                continue
            if hints.is_main(files[i]["path"]) and any(k in ITSELF for k, _ in why_of(files[i], ours, report.packages)):
                mains.add(inside[i][-1])
            # what is said now of a folder goes with what was said before, and with what moved out of it to a new one
            if line.kind == "folder" and (not line.wide or line.what not in inside[i]):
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
    found = {d for at in groups.values() if len(at) > 1 and (d := shelf(at))}
    return (found | {d for d in mains if not hints.everyday(d)}) - named - {""}


# what a folder is called in which projects put libraries side by side
_SHELF = re.compile(r"libs?|librar(?:y|ies)|fonts?|plugins?|add-?ons?|mods?", re.I)
_OWN_SHELF = re.compile(r"modules?|packages?|extensions?", re.I)   # here they are often the project's own


def _shelves(report: Report) -> set[str]:
    """The folders for libraries of which much is not the owner's, as the owner said, piece by piece, as "src/lib" with
    Lua and zlib in it. The rest of it is somebody else's too as a rule, and what comes there later. In one that is
    called "lib" or so, a piece counts when something in it is not the owner's and nothing names the owner: more than
    half of them, or five that make a third. In one called "packages" or so, a piece counts when all of it is not the
    owner's, and in any other folder five such pieces that make 80 in 100. With no such bounds, half of the questions in
    the lab were about the owner's own files."""
    theirs = set(report.places(NOT_MINE)) | report.aside
    if len(theirs) < 2:
        return set()
    pieces: dict[str, dict[Any, bool]] = defaultdict(dict)   # what lies in a folder, and whether all of it is theirs
    part: dict[str, set[Any]] = defaultdict(set)             # and of what something is
    for i, inside in enumerate(report.inside):
        if i in report.tied or i in report.wraps or not (i in theirs or report.asks(i)):
            continue
        for d, piece in zip(inside, [*inside[1:], i]):
            pieces[d][piece] = pieces[d].get(piece, True) and i in theirs
            if i in theirs:
                part[d].add(piece)
    named = {d for i in _naming_ours(report) for d in report.inside[i]}
    out = set()
    for d, some in pieces.items():
        if not d or d in named:
            continue
        name, n, m, of = d.rpartition("/")[2], sum(some.values()), len(part[d]), len(some)
        if 5 <= n >= MOST_OF * of or 2 * n > of and _OWN_SHELF.fullmatch(name) or _SHELF.fullmatch(name) and (
                2 <= m and 2 * m > of or 5 <= m and 3 * m > of):
            out.add(d)
    return out


def _unasked(report: Report) -> set[int]:
    """The files that an earlier "not mine" leaves out, and of which the owner never said it: those that came to a
    folder or a name later, and those that lie where a refused one lay and hold something else. Such a file can be the
    next version of that one, and it can be one of the owner's own that another project of theirs has claimed."""
    return report.never | report.older.keys()


def said_not_mine(report: Report) -> set[int]:
    """The files of which the owner said that they are not theirs: by an answer that they were shown with, or that was
    about the same bytes. Not one that only came to such a place later (_unasked), nor one that somebody else signed.
    Of those the owner was only told, and one can be their own, as when it was copied to a folder that is not theirs.
    What a tool made goes with its file, and an archive with all that is in it (0.7.10)."""
    files, theirs, unasked = report.files, set(settled(report).theirs) - report.aside, _unasked(report)
    asked = {i for x in report.lines if x.answer == NOT_MINE for i in x.at if not (x.quiet and i in unasked)}
    same = {files[i]["sha256"] for i in asked if report.asks(i)}
    out = {i for i in theirs if i not in report.tied and i not in report.wraps and (
        i in asked or files[i]["sha256"] in same)}
    out |= {i for i, inner in report.wraps.items() if i in theirs and all(k in out or k in report.tied for k in inner)}
    if report.tied:
        at = {e["path"]: i for i, e in enumerate(files)}
        folders = {main for main in report.tied.values() if main not in at}
        held, gone = (Counter(d for i in some if i not in report.tied for d in folders.intersection(report.inside[i]))
                      for some in (range(len(files)), out))
        out |= {i for i, main in report.tied.items() if i in theirs and (
            at[main] in out if main in at else 0 < held[main] == gone[main])}
    return out


def heard(report: Report, kind: str, signed: Mapping[int, int] | None = None) -> set[int]:
    """The files of which the owner said "mine", and was told at an earlier release what the registry says of them now:
    that others ship them and say that they are not theirs, or that the owner said so before. A "mine" without that is
    no answer to it, as nothing else that is new has one. ``signed``: by which statement each was let go of, as the
    log's entry. What was said before that one is no answer to it either (0.7.10)."""
    return {i for i in {*report.sure, *report.places(MINE)}
            if _word((kind, _entry((signed or {}).get(i, 0)))) in report.then.get(i, ())}


def _entry(n: int) -> str:
    """The statement by which a stamp let go of a file, as the answers have it, or "" for a word in a list alone."""
    return str(n or "")


def only_yours(report: Report, i: int) -> bool:
    """Whether a file names the owner, and nothing points elsewhere. That others ship it too says nothing new."""
    e = report.files[i]
    return _names_ours(e, report.ours) and not why_of(e, report.ours, report.packages)


def listed_line(report: Report, listed: Mapping[int, int], disowned: Mapping[int, int] | None = None) -> list[Line]:
    """Add the questions about files that other owners ship too and say are not theirs, and about those that this owner
    said so of before (``disowned``), each with the log's entry of the statement that they signed, or 0. ``listed``: how
    many owners say so of each. They count as any other question, and the registry says it only once those are
    answered. So a file goes out of the question that it was in, whatever was said there (0.7.10)."""
    disowned = disowned or {}
    those = disowned.keys() | listed.keys()
    for i in those & report.since.keys():   # what it was asked about for stays known, so that this is not asked again
        report.then[i] = report.then.get(i, frozenset()) | {_word(report.since[i])}
    report.listed.update(listed)
    report.since.update({i: ("others", ship_too([n])) for i, n in listed.items()})
    report.since.update({i: ("disowned", _entry(n)) for i, n in disowned.items()})
    if not those:
        return []
    _take(report, those)
    new = [_line(report, report.ours, "files", "", sorted(some)) for some in (
        disowned, listed.keys() - disowned.keys()) if some]
    report.lines = _sorted([*report.lines, *new])
    return new


def _take(report: Report, those: Container[int]) -> None:
    """Take files out of the questions and answers that they are in, and what is said of them there."""
    for x in report.lines:
        left = [i for i in x.at if i not in those]
        if left and len(left) < len(x.at):
            got = _line(report, report.ours, x.kind, x.what, left)
            x.why, x.by, x.shared, x.under = got.why, got.by, got.shared, got.under
        x.at = left
    report.lines = [x for x in report.lines if x.at]
    report.sure = {i for i in report.sure if i not in those}
    report.older = {i: a for i, a in report.older.items() if i not in those}


def split(report: Report, line: Line) -> list[Line]:
    """A question opened up: what lies in its folder, piece by piece. Of what lies there beside other folders, the files
    that point at the same person by themselves are a piece, with what a tool made from them, and the others are one.
    What nothing points at is one piece too, but for what lies in a folder with files that something points at. Opened
    again, a piece without folders and with one reason gives each of its files. Where a piece holds all that lies in a
    folder, its answer covers what comes there later. More than 25 pieces are put together by their names, some 12 at a
    time at first, and each of those can be opened again."""
    ours, files = report.ours, report.files
    common = _common(report, line.at)
    copies = {"kind": "copy", "wide": False} if line.kind == "copy" else {}   # which an answer about others leaves open
    place = {files[i]["path"]: i for i in line.at}
    # inside one package: by the folders in it, from the lowest one that holds all of these files
    box = common if common.endswith("!") else ""
    within = {p: p[len(box) + 1:].split("/")[:-1] for p in place if box and p.startswith(box + "/")}
    deep = len(os.path.commonprefix(list(within.values())))
    pieces: dict[tuple[str, str], list[int]] = {}
    called: dict[tuple[str, str], Why] = {}   # each piece as it is shown, with a name as a file spells it
    for alone in (False, True):   # each file by itself only when there is nothing else to take apart
        pieces = defaultdict(list)
        for i in line.at:
            main = place.get(report.tied.get(i, ""), i)
            path, inside = files[main]["path"], report.inside[main]
            deeper = inside[inside.index(common) + 1:]
            if not deeper and len(inner := within.get(path, ())) > deep:
                deeper = ["/".join([box, *inner[:deep + 1]])]
            why = next(iter(why_of(files[main], ours, report.packages)), ("", ""))
            what = ("folder", deeper[0]) if deeper else ("files", path) if alone else \
                why if why[0] in ITSELF else ("files", rest_of(common))
            pieces[subject(*what)].append(i)
            called.setdefault(subject(*what), what)
        if len(pieces) > 1:
            break
    rest = subject("files", rest_of(common))
    plain = [key for key, at in pieces.items() if key[0] == "folder" and not any(
        why_of(files[i], ours, report.packages) for i in at)]
    if len(plain) + (rest in pieces) < len(pieces):   # but not where nothing points at any
        for key in plain:
            pieces[rest] += pieces.pop(key)
        pieces[rest].sort()
        called.setdefault(rest, ("files", rest_of(common)))
    out = []
    for key, at in pieces.items():
        kind, what = called[key] if at else key
        if len(at) == 1 and kind == "files" and why_of(files[at[0]], ours, report.packages):
            what = files[at[0]]["path"]
        if at:
            all_of_it = len(at) == report.held[what] if kind == "folder" else kind not in ("files", "font")
            out.append(_line(report, ours, kind, what, at, wide=_several(report, at) and all_of_it))
    if len(out) > PIECES:
        out.sort(key=lambda x: files[x.at[0]]["path"])
        size = max(2, -(-len(out) // (PIECES // 2)))
        out = [_line(report, ours, "files", common, sorted(i for x in out[k:k + size] for i in x.at))
               if len(out[k:k + size]) > 1 else out[k] for k in range(0, len(out), size)]
    else:
        out.sort(key=lambda x: (-len(x.at), x.what))
    return [replace(x, **copies) for x in out]


# ---------------------------------------------------------------- a question in words
def _line_of(e: dict[str, Any], ours: Ours) -> str:
    """The line of a file that is shown with a question: where it names somebody who is not the owner, if it does. One
    that names nobody else is better known by where something in it comes from than by its first words."""
    local = _local(e)
    other = next((n for n in local.get("names") or [] if n not in ours), "")
    return (local.get("lines") or {}).get(other) or ("" if other else local.get("from")) or local.get("line") or ""


def _elsewhere(report: Report, line: Line) -> list[str]:
    """The files of an answer about a folder that lie in another one now, by their paths: what moved out of it has the
    answer from there, and so has a later copy of what is in it."""
    return [report.files[i]["path"] for i in line.at if not _within(report, i, line.what)] if line.kind == "folder" \
        else []


def describe(report: Report, line: Line) -> tuple[str, list[str]]:
    """What a question is about, and what points at its files. The words of files are cleaned (hints.tidy)."""
    n, files = len(line.at), report.files
    first = files[line.at[0]]
    shown = _line_of(first, report.ours)
    quote = [f"It says: \"{x}\"" for x in dict.fromkeys((shown, _local(first).get("from"))) if x]
    changed = "is yours if it only mentions them. If you changed what they wrote, it is not yours alone."
    you = [i for i in line.at if _names_ours(files[i], report.ours)]
    only = sum(all(x in report.ours for x in _local(files[i])["names"]) for i in you)   # of these, no other holder
    theirs = "A file that is all theirs is not yours to claim."
    # asked about for what was said before. What --exclude left out then can be asked about for more than that
    later = line.kind == "excluded" or any(k in SINCE and k != "excluded" for k, _ in line.why)
    before = [report.was_mine[i] for i in line.at if i in report.was_mine] if line.kind != "before" else []
    # how many lie in a folder with others' files, though nothing points at them
    here = {files[i]["path"] for i in line.at}
    made = {i for i in line.at if report.tied.get(i) in here}   # these go with their files
    bare = 0 if later else sum(not why_of(files[i], report.ours, report.packages) for i in line.at if i not in made)
    named = hints.short(line.what.removesuffix("!"), 100) + "/" * (line.what[-1:] != "!") if line.what else "a project"
    where = f"{named}{',' * bool(line.what)} where most files point at somebody else"
    if bare == n - len(made) and line.kind == "folder":   # the others there may have been answered before
        there = [i for i, inside in enumerate(report.inside) if line.what in inside and i not in report.tied]
        if 2 * sum(bool(why_of(files[i], report.ours, report.packages)) for i in there) <= len(there):
            others = not {i for i in report.places(NOT_MINE)}.isdisjoint(there)
            where = f"{named} with files that " + ("you said are not yours" if others else "point at somebody else")
    kept = len(report.same.union(report.places(MINE)).intersection(line.at)) if line.kind == "copy" \
        and line.answer is None else 0
    refused = f"in {named}, and you said that what is there is not yours." if line.kind == "before" else \
        "" if not line.by["before"] else "where another file lay, which you had left out." if n == 1 else \
        "where other files lay, which you had left out."
    if refused:   # said in one go, and not for the folder's sake as well
        before = [report.since[i][1] for i in line.at if i in report.since]
    if n == 1:
        kinds: dict[str, list[str]] = defaultdict(list)
        for k, w in line.why:
            kinds[k].append(w)
        said = [_licences(line, 1) if k in ("licence", "terms") else "It " + why_text(k, *some) + "."
                for k, some in kinds.items() if not refused or k not in ("before", "folder")]
        if line.shared:
            said += [theirs]
        if you:
            said += ["It names you, and no other copyright holder." if only else f"It names you too. It {changed}"]
        if kept:
            said += ["But you said that it is yours."]
        if author := [hints.tidy(x) for x in _local(first).get("author") or () if x not in report.ours]:
            said += [f"It gives {joined(author)} as its author{'s' * (len(author) > 1)}."]
        if before:
            said.append(f"You registered it before, as {hints.short(before[0], 160)}."
                        + f" Now it lies {refused}" * bool(refused))
        elif not said or said and not you and kinds.keys() <= ASKED:
            said += ["No copyright holder was found in it."] + [f"It lies in {where}."] * (
                line.kind == "folder" and kinds.keys().isdisjoint(("others", "disowned")))
        return hints.short(first["path"].removesuffix("!"), 200), [*said, *quote]
    if line.kind == REST:
        return f"{n:,} files {NAMELESS}", [
            hints.short(p, 160) for p in in_folders([files[i]["path"] for i in line.at])]
    boxes = sorted({b for i in line.at if (b := _box(files[i]["path"], report.packages))})
    many = f", {len(boxes):,} packages" if len(boxes) > 1 else ""
    if line.kind == "package" and len(boxes) == 1:
        head = f"{hints.short(boxes[0], 200)} ({n:,} files)"
    elif line.kind in ("folder", "package"):   # the files of a package have a place of their own, as "six-1.0.whl!"
        name = line.what[:-1] if line.what.endswith("!") else line.what + "/" if line.what else "The whole project"
        name = "The project's top folder" if line.kind == "package" and not line.what else hints.short(name, 200)
        away = _elsewhere(report, line)
        inner, of = n - len(away), report.held[line.what] if line.kind == "folder" else 0
        head = f"{name} ({inner:,} of its {of:,} files{many})" if inner < of else \
            f"{name} ({inner:,} file{'s' * (inner > 1)}{many})"
        if away:
            some = joined([hints.short(p, 100) for p in away[:3]] + [f"{len(away) - 3:,} more"] * (len(away) > 3))
            head = f"{head}, and elsewhere {some}" if inner else f"{some}, from {name}"
    elif line.kind == "files" and all(line.what in report.inside[i] for i in line.at):   # a part of a folder (split)
        last = line.at[-1]
        head = f"{n:,} files, from {hints.short(first['path'], 150)} to {hints.short(files[last]['path'], 150)}"
        if sum(line.what in inside for inside in report.inside[line.at[0]:last + 1]) > n:   # others lie between them
            head = f"{n:,} files in {named if line.what else 'the project'}: " + first_names(
                [files[i]["path"] for i in line.at])
    else:
        head = f"{n:,} files, such as {hints.short(first['path'], 200)}"
    by: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for (k, w), c in line.why.most_common():
        by[k].append((hints.short(w, 100), c))
    said = []
    for k in KINDS:
        some = line.by[k]
        if not some or k == "terms" and line.by["licence"] or refused and k in ("before", "folder"):   # said elsewhere
            continue
        if k in ("licence", "terms"):
            said.append(_licences(line, some if k == "terms" else some + line.by["terms"]))
            continue
        who = "They" if some == n else "One of them" if some == 1 else f"{some:,} of them"
        one = some == 1
        few, plain = _few(by[k]), _few(by[k], False)
        said.append(who + " " + {
            "names": f"name{'s' * one} {few}",
            "signer": f"carr{'ies a signature' if one else 'y signatures'} with the name{'s' * (not one)} of {plain}, "
                      f"which {'is' if one else 'are'} not counted here",
            "engine": f"ha{'s the name of a part' if one else 've the names of parts'} of {plain}",
            "source": f"{'is' if one else 'are'} called as what comes from {plain} is",
            "part": f"ha{'s the name of a well-known part' if one else 've the names of well-known parts'} that many "
                    "programs ship",
            "font": "is a font whose maker cannot be read here" if one else
                    "are fonts whose maker cannot be read here",
            "maker": f"{'is' if one else 'are'} part of an add-on by {few}",
            "folder": f"lie{'s' * one} in {plain}, as other people's code often does",
            "package": f"{'is' if one else 'are'} in a package" if len(boxes) < 2 else
                       f"are in packages, such as {plain}",
            "copy": f"{'is a copy of a file that is' if one else 'are copies of files that are'} not yours, such as "
                    + by[k][0][0],
            "beside": f"lie{'s' * one} in {plain} with files that you said are not yours",
            "build": f"{'is' if one else 'are'} called as {by[k][0][0]} is, but for the part that changes with each "
                     "build. That one is not yours",
            "excluded": f"fit{'s' * one} --exclude {by[k][0][0].lstrip('/')}, which left files out before",
            "before": f"{'is' if one else 'are'} what you registered before in another place, such as {by[k][0][0]}",
            "others": f"{'is' if one else 'are'} shipped by "
                      + ship_too([report.listed.get(i, 0) for i in line.at], "it is" if one else "they are"),
            "disowned": f"{'is' if one else 'are'} not yours, as another stamp of yours says",
            "kept": f"{'is' if one else 'are'} what you said is yours, and " + (
                f"the same, byte for byte, as what waits for an answer, such as {by[k][0][0]}" if by[k][0][0] else
                f"other answers of yours would leave {'it' if one else 'them'} out now"),
            "refused": f"{'is' if one else 'are'} what you said is not yours, and other answers of yours would "
                       f"register {'it' if one else 'them'} now",
            "unsure": f"{'was' if one else 'were'} asked about before, and you were not sure",
            "open": f"{'was' if one else 'were'} asked about before, and {'has' if one else 'have'} no answer yet",
            "late": f"{'was' if one else 'were'} left out before, with other files that had no answer",
            "along": f"lay in {by[k][0][0] or 'the top folder'} before, and {'was' if one else 'were'} left out there "
                     "with what is not yours",
        }[k] + ".")
    if kept:
        said.append("But you said that they are yours." if kept == n else "But you said that one of them is yours."
                    if kept == 1 else f"But you said that {kept:,} of them are yours.")
    if line.by["beside"] or line.by and line.by.keys() <= ASKED and not you:
        said.append("No copyright holder was found in them.")
    elif bare == n - len(made) and line.kind == "folder":
        said += ["No copyright holder was found in them.", f"They lie in {where}."]
    elif bare and said:
        said.append(("One of them names nobody, and only lies" if bare == 1 else
                     f"{bare:,} of them name nobody, and only lie") + " beside the others. Open the question to answer "
                    f"about {'it by itself' if bare == 1 else 'those by themselves'}.")
    if made and said:
        said.append("A tool made " + ("one of them from another, so it goes with that." if len(made) == 1 else
                                      f"{len(made):,} of them from the others, so they go with those."))
    if line.shared:
        said.append(theirs)
    for some, how in ((only, "you, and no other copyright holder."), (len(you) - only, f"you too. A file {changed}")):
        if some:
            who = "One of them names" if some == 1 else "They name" if some == n else f"{some:,} of them name"
            said.append(f"{who} {how}")
    if before:
        said.append(f"You registered {'one of them' if len(before) == 1 else 'them' if len(before) == n else ''}"
                    f"{f'{len(before):,} of them' if 1 < len(before) < n else ''} before, such as "
                    f"{hints.short(before[0], 160)}." + f" Now they lie {refused}" * bool(refused))
    if shown and line.kind == "names":
        said.append(f"{hints.tidy(first['path'].rpartition('/')[2], 60)} says: \"{shown}\"")
    if came := [files[i] for i in line.at if _local(files[i]).get("from")]:
        said.append(f"{'One of them says' if len(came) == 1 else f'{len(came):,} of them say'} that something in "
                    f"{'it' if len(came) == 1 else 'them'} comes from elsewhere. "
                    f"{hints.tidy(came[0]['path'].rpartition('/')[2], 60)} says: \"{_local(came[0])['from']}\"")
    return head, said or ["No copyright holder was found in them."]


def _licences(line: Line, some: int) -> str:
    """The licences that point at so many files of a question, in words. Each by its path, so that its owner can look,
    and those that name somebody first."""
    order = sorted(line.under.items(), key=lambda x: (not x[0][1], -x[1], x[0]))
    out = []
    for (path, named), n in order[:2]:
        people = [hints.tidy(w, 100) for w in named[:3]] + [f"{len(named) - 3:,} more"] * (len(named) > 3)
        who = joined(people) or "nobody"
        out.append((hints.short(path, 160), who + " beside you" * (line.shared == some), n))
    whose = "it" if len(line.at) == 1 else "them" if some == len(line.at) else \
        "one of them" if some == 1 else f"{some:,} of them"
    if len(order) == 1:
        return f"The licence nearest to {whose} is {out[0][0]}, which names {out[0][1]}."
    more = len(order) - len(out)
    return f"The licences nearest to {whose} are " + ", ".join(
        f"{path} ({n:,}, naming {who})" for path, who, n in out[:-1] if more or len(out) > 1) + (
        ", " if more else " and ") + "{} ({:,}, naming {})".format(out[-1][0], out[-1][2], out[-1][1]) + (
        f" and {more:,} more" if more else "") + "."


def in_folders(paths: list[str], within: str = "", lines: int = FILES_SHOWN) -> list[str]:
    """These paths, or the folders that they lie in when there are more than FILES_SHOWN, as deep as so many allow. At
    most so many ``lines``, and then how many more there are."""
    if len(paths) <= FILES_SHOWN:
        return paths
    best: Counter[str] = Counter()
    for deep in range(1 + (within.count("/") + 1 if within else 0), 12):
        some = Counter("/".join(p.split("/")[:deep]) + "/" * (p.count("/") >= deep) for p in paths)
        if best and len(some) > FILES_SHOWN:
            break
        best = some
    top = [(d, n) for d, n in sorted(best.items(), key=lambda x: (not x[0].endswith("/"), -x[1], x[0]))]
    return [f"{d} ({n:,} file{'s' * (n != 1)})" if d.endswith("/") else d for d, n in top[:lines]] + (
        [f"and {len(top) - lines:,} more"] if len(top) > lines else [])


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
    wide: bool = False  # whether "not mine" covers what comes there later
    files: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    about: str = ""     # for whoever reads the file, as the question was shown, and always what it holds
    # whether the tool took this very answer over already. One that somebody wrote into the file since may not cover all
    # of its files (apart), and was given with the names as the file has them
    done: bool = False
    many: bool = False  # its files name so many people that it has to be opened before any "mine" (Line.mixed)
    opened: bool = False   # a piece of a question that was opened, which stays that piece when it is asked again
    unasked: bool = False  # nobody was asked about these: they are copies of others, or lie beside them
    fresh: bool = False    # somebody wrote this answer into the file since, and no name was chosen after it yet
    # its files that the last version did not hold, or where others lie now, about which there is another answer
    away: set[str] = field(default_factory=set)
    past: set[str] = field(default_factory=set)   # of these, the latter: it holds for their bytes and not for the place
    # of its files, those that hold a later version than the one that the owner spoke of, with the hash of that one
    asked: dict[str, str] = field(default_factory=dict)
    was: str = ""       # what stood there before somebody wrote this answer into the file
    was_unasked: bool = False   # and whether that was nobody's word

    @property
    def subject(self) -> tuple[str, str]:
        return subject(self.kind, self.what)

    def about_bytes(self, path: str) -> str:
        """The start of the hash of what the owner spoke of at this path, which can hold a later version now."""
        return self.asked.get(path) or self.files[path][0]

    def some(self, files: dict[str, tuple[str, frozenset[str]]], **more: Any) -> Kept:
        """An entry like this one, with only these files."""
        return replace(self, files=files, **{
            "about": "", "asked": {p: a for p, a in self.asked.items() if p in files},
            "away": self.away & files.keys(), "past": self.past & files.keys(), **more})

    @property
    def is_copy(self) -> bool:
        """Whether these were left out as copies, without a word of the owner about them."""
        return self.unasked and self.answer == NOT_MINE

    @property
    def is_rest(self) -> bool:
        """Whether this is the open question about what names no holder. It says nothing of a file (Answers.waits)."""
        return self.kind == REST and not self.answer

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
# how the file says that the tool took an answer over. Not in the same words, so that whoever replaces one answer by
# another all over the file does not change this too
_DONE = {MINE: True, NOT_MINE: "n", NOT_SURE: "u", OPEN_IT: "o"}
AWAY = "-"   # stands there before the hash of a file that the last version did not hold, and twice where another file
# has its place, of which something else was said since (0.7.10)
SPOKE = "~"  # and between the hash of a later version of a file and that of the one that the owner spoke of (0.7.10)
EARLIER = "an earlier "   # before a path, for the bytes that the owner refused there, where others lie now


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
    settled_out: set[str] = field(default_factory=set)      # and of that, what the owner said since is theirs
    # what the owner looked through and signed: by its folder, the start of the SHA-256 of each file's name, and that
    # of the SHA-256 of its bytes. With WHOLE among them where that was with all of the project
    looked: dict[str, dict[str, str]] = field(default_factory=dict)
    known: list[str] = field(default_factory=list)          # the names of the owner's account, which are not kept
    key: str = ""                                           # the owner's key, by its id: whose answers these are
    there: set[str] = field(default_factory=set)            # the files that were left out as the command began
    unsure: dict[str, str] = field(default_factory=dict)    # and those of them that the owner was not sure of
    # those left out, or taken for the owner's, without a question, that no signed release told of yet
    untold: set[str] = field(default_factory=set)
    over: set[str] = field(default_factory=set)             # files whose old question a name has settled since
    # what the last question holds, by path, where nobody said yes to it: at a terminal, or in the file
    waits: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    first: dict[str, Kept] = field(default_factory=dict)    # the answer about each file as the command began (_by_path)
    first_parts: dict[str, str] = field(default_factory=dict)   # and those about the well-known parts
    first_part_files: dict[str, str] = field(default_factory=dict)   # with the start of the SHA-256 of each
    asked_parts: dict[str, str] = field(default_factory=dict)   # what they said at a question of parts that were theirs
    again: set[str] = field(default_factory=set)   # parts that the owner made, which are other files now, unanswered
    begin: list[Kept] = field(default_factory=list)         # the entries as they were when a run was last through
    # and so the answers about the parts, with the starts of their hashes, and what was untold
    begun: tuple[dict[str, str], dict[str, str], set[str]] = field(default_factory=lambda: ({}, {}, set()))
    copied: dict[str, bool] = field(default_factory=dict)   # by path and bytes, a copy left out before: NEVER or not
    # what the owner had said of bytes as the command began, wherever these lie now, each with the paths where they lay:
    # those that are not theirs, those that wait for an answer, with the kind of doubt, and those that they kept
    refused: dict[str, list[str]] = field(default_factory=dict)
    doubted: dict[str, str] = field(default_factory=dict)
    owned: dict[str, str] = field(default_factory=dict)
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
        if not isinstance(doc, dict) or doc.get("format") not in (ANSWERS_FORMAT, OLD_ANSWERS):
            raise AnswersError(f"{path} is not an answers file of this version ({ANSWERS_FORMAT}). A newer version of "
                               "grantstamp may have written it")
        _only(doc, {"format", "about", "key", "names", "parts", "part_files", "excluded", "looked_at", "not_told",
                    "questions", "files"}, path, "the file")
        out = cls(path=path, text=text, key=doc["key"] if isinstance(doc.get("key"), str) else "",
                  names=dict(_pairs(doc.get("names"), path, "names")),
                  parts=dict(_pairs(doc.get("parts"), path, "parts")))
        out.first_parts = dict(out.parts)
        at = doc.get("part_files")
        at = {p: v for p, v in at.items() if isinstance(v, str)} if isinstance(at, dict) else {}
        out.part_files = {p: v.removesuffix(UNDONE) for p, v in at.items()}
        out.again, out.first_part_files = {p for p, v in at.items() if v.endswith(UNDONE)}, dict(out.part_files)
        out.excluded = [str(p) for p in doc.get("excluded") or () if p] if isinstance(doc.get("excluded"), list) else []
        out.untold = set(map(str, doc["not_told"])) if isinstance(doc.get("not_told"), list) else set()
        looked = doc.get("looked_at")
        out.looked = {p.strip("/") if p != "." else "": {x[:NAME]: x[NAME:] for x in v.split()}
                      for p, v in looked.items() if isinstance(v, str)} if isinstance(looked, dict) else {}
        asked, files = doc.get("questions") or [], doc.get("files") or {}
        if not isinstance(asked, list) or not isinstance(files, dict):
            raise AnswersError(f"{path}: questions must be a list, and files an object")
        ids = [x.get("id") if isinstance(x, dict) else None for x in asked]
        if not all(isinstance(n, str) and n for n in ids) or len(set(ids)) < len(ids):
            raise AnswersError(f"{path}: each question needs an id of its own")
        out.kept = [y for x in asked for y in _question(x, files.get(x["id"], {}), path, Ours(out.chosen),
                                                        doc["format"] == OLD_ANSWERS)]
        last = {p for x in out.kept for p in x.files if p not in x.away}   # not what only lay there before
        out.there = {p for x in out.kept if x.answer in (NOT_MINE, NOT_SURE) for p in x.files
                     if p not in x.away or p not in last and p not in x.past}
        out.unsure = {p: x.about_bytes(p) for x in out.kept if x.answer == NOT_SURE for p in x.files}
        out._begin()
        return out

    def _begin(self, whole: bool = True) -> None:
        """Note what there is, so that what is said from here on is kept beside it (save_so_far). ``whole``: with the
        parts, about which the owner is asked before their answers are taken over."""
        self.begin = [replace(x, files=dict(x.files), away=set(x.away), past=set(x.past), asked=dict(x.asked))
                      for x in self.kept]
        if whole:
            self.begun = dict(self.parts), dict(self.part_files), set(self.untold)

    def save_so_far(self, report: Report) -> None:
        """Write what the owner said in a run that is not through, beside what the file held as it began. What earlier
        answers cover now is left to the next run, as this one has not held it against what was said last. Else a file
        that lies where a refused one lay would stand there as refused itself after a stop, though the owner had kept
        it elsewhere, and nobody would ask (0.7.10)."""
        lines = [x for x in report.lines if not x.before and not x.implied]
        by, here = _that_count(lines), {e["path"]: e["sha256"][:SHORT] for e in report.files}
        new = [x for x in (self._entry(report, line, by) for line in lines) if x.files]
        put = {p: (sha, sha) for x in new for p, (sha, _) in x.files.items()}
        covers = {x.subject for x in new if x.wide and x.answer == NOT_MINE}
        said, given_up = _spoken(new), _typed_folders(report)
        kept = []
        for x in self.begin:
            left = {p: v for p, v in x.files.items() if p not in put and not (
                x.answer == MINE and p not in here and p.startswith(given_up))}
            old = _of_others_now(x, put, said)
            if left or old or x.wide and x.answer == NOT_MINE and x.subject not in covers:
                kept.append(x if len(left) == len(x.files) else (y := x.some({**left, **old})))
                if kept[-1] is not x:
                    y.away, y.past = {p for p in left if p not in here or p in x.away} | old.keys(), y.past | old.keys()
                    y.asked = {p: a for p, a in y.asked.items() if p not in old}
                    _label(y, here)
        for x in new:
            _label(x, here)
            x.done = bool(x.answer)
        parts, part_files, untold = self.begun
        said = [p for p, answer in self.about_parts.items() if answer != parts.get(p) or p in self.again]
        now = replace(self, kept=[*kept, *new], untold=untold, settled_out=set(), part_files={
            **part_files, **{p: self.part_files[p] for p in said if p in self.part_files}})
        now.save()
        self.text = now.text

    def save(self) -> None:
        """Write the answers, when they are not what the file holds already. What somebody else wrote there since it was
        read is not written over."""
        self._begin()
        if self.path is None:
            return
        parts = self.about_parts
        doc = {"format": ANSWERS_FORMAT,
               "about": "Which files of this project are its owner's, as the owner answered. An answer is \"mine\", "
                        "\"not mine\" or \"not sure\", and \"open\" asks about a question in smaller pieces. "
                        "Grantstamp reads this file at the next release, and asks only about what is new.",
               "key": self.key, "names": self.names, "parts": parts,
               "part_files": {p: v + UNDONE * (p in self.again and not parts[p])
                              for p, v in self.part_files.items() if p in parts},
               **({"excluded": some} if (some := [p for p in self.excluded if p not in self.settled_out]) else {}),
               **({"looked_at": {p or ".": " ".join(sorted(map("".join, v.items())))
                                 for p, v in sorted(self.looked.items())}} if self.looked else {}),
               **({"not_told": sorted(self.untold)} if self.untold else {}), "questions": [], "files": {}}
        seen: Counter[str] = Counter()
        for x in self.kept:   # the files apart, so that all questions stand together at the top
            seen[x.mark] += 1
            n = f"{x.mark}-{seen[x.mark]}"
            why = sorted({w for _, words in x.files.values() for w in words})
            at = {w: k for k, w in enumerate(why)}
            doc["questions"].append({"id": n, "about": x.about or x.what, "answer": x.answer, "kind": x.kind,
                                     "what": x.what, "why": why,
                                     **({"not_mine_covers_new_files": True} if x.wide else {}),
                                     **({"open_first": True} if x.many and x.answer != MINE else {}),
                                     **({"opened": True} if x.opened and x.answer not in (MINE, NOT_MINE) else {}),
                                     **({"unasked": True} if x.unasked and x.answer == NOT_MINE else {}),
                                     **({"waits_with_others": True} if x.unasked and not x.answer else {}),
                                     **({"done": _DONE[x.answer]} if x.done and x.answer else
                                        {"done": _DONE[x.was]} if x.fresh and x.was else {})})
            doc["files"][n] = {p: AWAY * ((p in x.away) + (p in x.past)) + " ".join([
                sha + SPOKE * (p in x.asked) + x.asked.get(p, ""), *map(str, sorted(at[w] for w in words))])
                for p, (sha, words) in x.files.items()}
        text = written(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        if text == self.text:
            return
        if len(text) > MAX_ANSWERS:   # the next run would refuse to read it
            raise AnswersError(f"the answers about so many files take {len(text) >> 20:,} MiB, more than the "
                               f"{MAX_ANSWERS >> 20:,} MiB that are read again. Leave out what others made as a whole "
                               "with --exclude, such as a folder of packages")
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
              if not _local(files[i]).get("place") and not _box(files[i]["path"], report.packages)}
        return {n: some for n, some in report.names.items()
                if hints.name_key(n) not in known and n not in ours and not at.isdisjoint(some)}

    def is_part(self, path: str) -> bool:
        """Whether a file with the name of a well-known part is the owner's all the same."""
        return self.parts.get(path) == MINE or path in self.own_parts

    def _made_since(self, x: Kept, path: str) -> bool:
        """Whether the owner said of a well-known part that they made it, after they had refused it as any other file.
        The tool keeps both answers alike (keep), so where they differ, somebody changed the one about the part."""
        return x.answer == NOT_MINE and self.parts.get(path) == MINE

    @property
    def about_parts(self) -> dict[str, str]:
        """The answers about the well-known parts. What the owner said of one at a question of its own counts."""
        return {**self.parts, **self.asked_parts}

    def new_parts(self, report: Report) -> list[str]:
        return [p for p in report.parts if self.parts.get(p) not in (MINE, NOT_MINE) and p not in self.own_parts]

    def _by_path(self, here: dict[str, str]) -> dict[str, Kept]:
        """The answer about each file that the owner was asked about, by its path. Two can speak of one path, as when a
        file of the owner's took the place of a refused one. Then the one about the very bytes that lie there counts,
        or else the one about what lay there last. Of two such, as a file of 0.7.9 can hold, it is the one that claims
        least. ``here``: the start of the hash of each file of this version, by its path."""
        out: dict[str, tuple[tuple[bool, bool, int], Kept]] = {}
        for x in self.kept:
            for p, (sha, _) in x.files.items() if not x.is_rest else ():
                rank = here.get(p) in (sha, x.asked.get(p, sha)), p not in x.away, _CARE[x.answer]
                if (rank[0] or p not in x.past) and (p not in out or rank > out[p][0]):
                    out[p] = rank, x
        return {p: x for p, (_, x) in out.items() if not x.is_copy}

    def _other_parts(self, report: Report, by_path: dict[str, Kept]) -> None:
        """A "mine" for a file with the name of a well-known part is about that very file. Another one of that name is
        asked about, as it can be the well-known one. part_names sees to those that are left out by their names. These
        are the ones that are read, as in an archive."""
        for e in report.files:
            path, sha = e["path"], e["sha256"][:SHORT]
            if self.parts.get(path) == MINE and _local(e).get("part") and path not in self.own_parts:
                x = by_path.get(path)
                then = self.part_files.get(path) or (x.files[path][0] if x is not None else sha)
                if last_and_said(then)[0] != sha:
                    self.parts[path] = self.first_parts[path] = ""

    def _of_what_lies_there(self, here: dict[str, str]) -> None:
        """Whoever changes an answer in the file speaks of what lies at these paths now. Where other bytes lay there
        when the file was written, what was said before goes on for those, wherever they lie now. But a "mine" may be
        taken back for them too, so they are asked about. So is a file that is gone since, when it comes back. And
        where nothing lies at the paths of an entry, and the same bytes elsewhere, nobody can say which was meant. Of
        an "earlier" file, whose place has another answer, it can only be the file itself."""
        lie = set(here.values())

        def put(x: Kept, files: dict[str, tuple[str, frozenset[str]]], answer: str, once: bool, earlier: bool,
                **more: Any) -> None:
            files = {p: (sha, words | ({ONCE} if once else set()) | ({f"copy: {EARLIER}{p}"} if earlier else set()))
                     for p, (sha, words) in files.items()}
            self.kept.append(x.some(files, answer=answer, away=set(files), wide=False, fresh=False, done=bool(answer),
                                    **more))
            _label(self.kept[-1], here)
            x.about = ""
        for x in [x for x in self.kept if x.fresh]:
            # but not of a path that the entry called "not in this version" beside others, though something is there now
            told = x.files.keys() - x.away or x.files.keys()
            mine, now = x.was == MINE, {here.get(p) for p in told}   # and of the same bytes at another of its paths
            covers = x.wide and x.answer == NOT_MINE and not mine
            old = {p: (a, words) for p, (_, words) in x.files.items() if p not in x.past and (
                (a := x.about_bytes(p)) != here.get(p, a)
                or p in here and p not in told and a not in now and not covers)}
            if old:
                if before := {p: v for p, v in old.items() if v[0] not in now}:
                    put(x, before, "" if mine else x.was, mine, mine, asked={}, unasked=x.was_unasked,
                        past=before.keys() & told)
                x.files = {p: (here[p], v[1]) if p in old else v for p, v in x.files.items()
                           if p in told or p not in old}
                x.asked = {p: a for p, a in x.asked.items() if p not in old}
                x.away &= x.files.keys()
                x.past &= x.files.keys()
                x.about = x.about * (old.keys() <= told)
            there = {v[0] for p, v in x.files.items() if p in here and p not in x.past}
            gone = {p: v for p, v in x.files.items() if p not in here and p not in x.past and (
                v[0] not in there if there else x.about_bytes(p) in lie)}
            if gone and x.was:
                if not there or not x.wide or x.answer != NOT_MINE or x.was == MINE:   # which covers what comes later
                    put(x, gone, "", MINE in (x.was, x.answer), False, **(   # and no more what nobody spoke of yet
                        {"kind": "files", "what": rest_of(""), "opened": True} if x.kind == REST else {}))
                x.files = {p: v for p, v in x.files.items() if p not in gone}
            if not x.about and x.files:
                _label(x, here)
        self.kept = [x for x in self.kept if x.files or not x.fresh or x.wide and x.answer == NOT_MINE]

    def _free(self, x: Kept, p: str, ours: Ours) -> bool:
        """Whether an answer needs no other one now: it was about a name alone that turned out the owner's, or nobody
        was asked about this file by itself."""
        words = x.files[p][1] - {YOU_TOO, TWIN, NEVER, ONCE}
        waits = x.answer in ("", OPEN_IT)
        names = bool(words) and all(k in (*NAMED, "signer") and w in ours for k, _, w in (
            w.partition(": ") for w in words))
        return OVER in words or x.unasked or names and (waits or x.kind in (*NAMED, "signer")) or (
            waits and not words and x.kind == "folder")

    def _of_bytes(self, report: Report, by_path: dict[str, Kept], ours: Ours) -> None:
        """Take down what the owner had said of the bytes of files, for the last check (_clashes). Only what they were
        asked about counts as refused or in doubt. What an answer covers by its path or its folder does not."""
        self.refused, self.doubted, self.owned = {}, {}, {}
        given_up = set()   # what the owner had looked through, and then said is not theirs
        knew = set()       # what they kept though they knew that they had refused the same bytes
        for x in self.kept:
            for p, (sha, words) in x.files.items() if not (x.unasked or x.is_rest) else ():
                if x.answer == MINE or ONCE in words:
                    self.owned.update(dict.fromkeys((sha, x.about_bytes(p)), p))
                    knew |= {sha, x.about_bytes(p)} if any(w.startswith(TOLD) for w in words) else set()
                if x.answer != MINE and NEVER not in words and not (
                        self._free(x, p, ours) or self._made_since(x, p)):
                    if x.answer == NOT_MINE:
                        self.refused.setdefault(x.about_bytes(p), []).append(p)
                    else:
                        self.doubted[x.about_bytes(p)] = "unsure" if x.answer == NOT_SURE else "open"
                    if by_path.get(p) is x and _folder(p) in self.looked:
                        given_up.add((_folder(p), _called(p), x.about_bytes(p)[:BYTES]))
        for p in self.parts:   # so is a well-known part that they said they did not make
            if sha := self._refused_part(report, p):
                self.refused.setdefault(sha, []).append(p)
        for d, some in self.looked.items():
            self.owned.update({sha: d for name, sha in some.items() if sha and (d, name, sha) not in given_up})
        # nobody keeps what they refused without being told of that. So where they were not, the refusal came later
        for sha in self.refused.keys() - knew:
            self.owned.pop(sha, None)
            self.owned.pop(sha[:BYTES], None)

    def _kept_there(self, path: str) -> bool:
        """Whether the owner kept the file at this path, or signed for it, whatever lies there now."""
        x = self.first.get(path)
        return x.answer == MINE if x is not None else _called(path) in self.looked.get(_folder(path), {})

    def was_own(self, sha: str) -> bool:
        """Whether the owner kept a file with these bytes, or looked through it and signed."""
        return sha[:SHORT] in self.owned or sha[:BYTES] in self.owned

    def apply(self, report: Report, unsure: bool = False) -> None:
        """Give the report's questions the answers from before that still hold, and add the files that an earlier answer
        speaks of though nothing points at them now. A question of which a part is answered is cut, so that only what is
        new is asked, and one that was opened comes in the pieces that it had. ``unsure``: "not sure" holds too, where
        nobody can be asked again."""
        ours, files, packages, inside = Ours(self.ours), report.files, report.packages, report.inside
        here = {e["path"]: e["sha256"][:SHORT] for e in files}
        self._of_what_lies_there(here)
        for x in [x for x in self.kept if x.kind == REST]:
            if x.answer in (MINE, OPEN_IT):   # it held all of the project that nothing says anything of
                for p in x.files:   # though a folder counts only once something in it is the owner's (unseen)
                    self.looked.setdefault(_folder(p), {})[WHOLE] = ""
            if not x.answer:   # asked again when nothing else is open, about what is there then (unseen)
                self.waits.update(x.files)
            elif x.answer == MINE:
                self.kept.remove(x)
                self._looked_through(x)
            elif x.answer == OPEN_IT:    # its pieces are questions as any others, and each is a look at its own files
                x.kind, x.what, x.opened = "files", rest_of(""), True
        # copies that were left out unasked are looked at again, as what they are copies of can be the owner's now. By
        # their paths, and by their bytes where they moved. One can have been a copy of several, one after the other
        copies: dict[str, dict[str, None]] = defaultdict(dict)
        for x in self.kept:
            for p, (sha, words) in x.files.items() if x.is_copy else ():
                for w in sorted(words):   # in one order, since that of a set differs from run to run
                    if w.startswith("copy: "):
                        copies[p][w[6:]] = copies[sha][w[6:]] = None
        self.copied = {q: NEVER in words for x in self.kept if x.is_copy for p, (sha, words) in x.files.items()
                       for q in (sha, p)}
        copy_of = {p: x.about_bytes(p) for x in self.kept if x.is_copy for p in x.files}
        for x in list(self.kept):
            some = x.apart   # what a "mine" in the file does not cover has no answer yet
            if x.fresh:   # an answer that was written there with these names beside it counts over them
                x.files = {p: (sha, _knowing(words, ours)) for p, (sha, words) in x.files.items()}
                some &= x.apart   # as it was read: a name that is the owner's since makes it cover no less
                x.fresh = False
                self._looked_through(x)   # one from before is no look at the folder where its file lies now
            if some:
                self.kept.append(Kept(x.kind, x.what, "", files={p: x.files[p] for p in some}, about=_named(x, some)))
                x.files = {p: v for p, v in x.files.items() if p not in some}
                x.about = _named(x, x.files)
            x.done = bool(x.answer)
        by_path = self.first = self._by_path(here)
        self._other_parts(report, by_path)
        report.made = {i for i, e in enumerate(files) if self.parts.get(e["path"]) == MINE}
        last = {p: x for x in self.kept for p in x.files if p not in x.away and not x.is_rest}
        self._of_bytes(report, by_path, ours)
        # by its hash, what was said of a file that is no longer at its path, with that path. And of one that the owner
        # said is theirs, as its copies are too
        moved: dict[str, list[tuple[Kept, str]]] = defaultdict(list)
        # and by its hash, one that only went with others in a folder. Nobody spoke of it, so elsewhere it is a question
        went_along: dict[str, Kept] = {}
        with_them: dict[str, Kept] = {}
        for x in self.kept:
            for p, (sha, words) in x.files.items() if not (x.is_copy or x.is_rest) else ():
                for a in (sha, x.asked[p]) if p in x.asked else (sha,):
                    if NEVER in words and here.get(p) != a:
                        what = x.what if x.kind == "folder" else _folder(p)
                        went_along[a] = with_them.setdefault(what, Kept("along", what, ""))
                    elif here.get(p) != a or x.answer == MINE:
                        moved[a].append((x, p))
        theirs = {x.subject: x for x in self.kept if x.wide and x.answer == NOT_MINE}

        def holds_some(x: Kept, now: bool = True) -> bool:
            """Whether it speaks of one of its paths still, or of one that is there ``now``."""
            return any(by_path.get(p) is x and (p in here or not now) for p in x.files)
        # a folder is the owner's as long as something is there that they kept with it
        mine = {x.subject for x in self.kept if x.answer == MINE and (
            x.wide and holds_some(x) if x.kind == "folder" else holds_some(x, now=False))}
        waits = ("", OPEN_IT, NOT_SURE)
        if any(x.answer in (NOT_MINE, NOT_SURE) for x in self.kept):
            self._moved(report, here)

        def is_own_part(i: int) -> bool:
            """Whether it is a well-known part of the owner's about which there is nothing to ask. What they said of it
            at a question of its own counts, but where they said since that they made it (keep)."""
            path = files[i]["path"]
            if not self.is_part(path) or (x := by_path.get(path)) is None or x.answer in ("", OPEN_IT):
                return self.is_part(path)
            return self._made_since(x, path) or x.answer == MINE and not holds(
                x, path, i, _words_of(files[i], ours, packages))

        def by_name(words: Iterable[str]) -> bool:
            """Whether all that pointed at a file then is a name that the owner has since said is theirs."""
            some = [w.partition(": ") for w in words if w not in (YOU_TOO, OVER, TWIN, NEVER, ONCE)]
            return bool(some) and all(kind in (*NAMED, "signer") and what in ours for kind, _, what in some)

        void: dict[int, bool] = {}   # by a question of which nobody answered a part

        def was_ours(x: Kept, p: str) -> bool:
            """Whether a file in a question that nobody answered needs no answer now, as the owner has since said whose
            names are theirs. One that nothing pointed at by itself was asked about for the others in its folder."""
            words = x.files[p][1] - {YOU_TOO}
            if words - {OVER} or x.kind != "folder":
                return by_name(words)
            if words:
                return True
            if id(x) not in void:
                left = sum(not by_name(w) for _, w in x.files.values() if w - {YOU_TOO})
                void[id(x)] = left < MOST_OF * len(x.files) and any(by_name(w) for _, w in x.files.values())
            return void[id(x)]

        def holds(x: Kept, p: str, i: int, words: frozenset[str]) -> bool:
            """Whether what was said of the file at this path then still counts for this one."""
            sha, then = x.files[p]
            if x.answer != MINE:
                return not (x.kind in (*NAMED, "signer") and by_name(then))
            out = report.was_out.get(i)   # with --exclude, which counts over a "mine" from before
            return words - {YOU_TOO} <= then and (YOU_TOO in words or YOU_TOO not in then) and (
                TWIN not in then and not _local(files[i]).get("part") or files[i]["sha256"][:SHORT] == sha) and (
                out is None or any(w.startswith("excluded: ") for w in then))   # nothing new, and all that there was

        def unchanged(i: int) -> bool:
            """Whether the owner kept this very file at this path, or looked through it before they signed."""
            path, sha, x = files[i]["path"], files[i]["sha256"], by_path.get(files[i]["path"])
            if x is not None:
                return x.answer == MINE and x.files[path][0] == sha[:SHORT]
            return self.looked.get(_folder(path), {}).get(_called(path)) == sha[:BYTES]
        report.same = {i for i in range(len(files)) if i not in report.aside and unchanged(i)}
        # a copy of a kept file is the owner's too, also where both have a new version. But that says nothing of bytes
        # of which the owner has said something else
        for i, e in enumerate(files):
            x, sha = by_path.get(e["path"]), e["sha256"][:SHORT]
            if x is not None and x.answer == MINE and x.files[e["path"]][0] != sha and sha not in self.refused \
                    and sha not in self.doubted and holds(x, e["path"], i, _words_of(e, ours, packages)):
                moved[sha].append((x, e["path"]))

        def earlier(i: int) -> tuple[Kept, str] | None:
            """What was answered about this very file, and at which path. Where its path holds other bytes than then,
            what was said of these counts too, as when a library moved over a file of the owner's."""
            path, sha = files[i]["path"], files[i]["sha256"][:SHORT]
            at = [(by_path[path], path)] if path in by_path else []
            if report.asks(i) and not (at and at[0][0].files[path][0] == sha):
                at += [(x, p) for x, p in moved.get(sha, ()) if p != path or by_path.get(p) is not x]
            words = _words_of(files[i], ours, packages) if at else frozenset()
            return max((x for x in at if holds(*x, i, words)), key=lambda x: _CARE[x[0].answer], default=None)
        # what a tool made goes with its file, but for one with a word of its own: a source map can lie alone at first.
        # That the owner kept the same bytes in another file is none
        for i in list(report.tied):
            x, p = earlier(i) or (None, "")
            if x is not None and (x.answer != MINE or p == files[i]["path"] or p not in here):
                del report.tied[i]
        next_build, as_a_build = self._builds(report, by_path, here, lambda i: (earlier(i) or (None, ""))[0])
        for i in (*next_build, *as_a_build):   # nor does the next build of such a map
            report.tied.pop(i, None)

        # what the owner spoke of in each folder that they refused, by its path from there, and whether that named them
        said_in = {d: {p[len(d) + 1:]: YOU_TOO in words for x in self.kept for p, (_, words) in x.files.items()
                       if p.startswith(d + "/") and NEVER not in words and not x.is_rest}
                   for kind, d in theirs if kind == "folder"}
        shelf = {d for d, some in said_in.items() if any("/" in p for p in some) and (
            all("/" in p for p in some) or any(_local(e).get("place") == d for e in files))}
        came: dict[int, tuple[str, str]] = {}   # what lies in a new folder there, by its place: that one and the shelf

        def covered(i: int) -> Kept | None:
            """The "not mine" for its folder, or for all that name whom it names, that covers a file. One for a folder
            ends at a folder in it that the owner kept, and one for a name where the owner kept a file with it. A folder
            with several libraries is a shelf. A new one on it can be the owner's own, so it is asked about once. So is
            a file there that names nobody but them."""
            e = files[i]
            why = why_of(e, ours, packages)
            alone = not why and _names_ours(e, ours)   # it names the owner, and nothing points elsewhere
            if (x := theirs.get(("excluded", report.was_out.get(i, "")))) and not alone:
                return x
            for d in reversed(inside[i]):   # the nearest one
                if x := theirs.get(("folder", d)):
                    new = e["path"][len(d) + 1:].partition("/")
                    if d in shelf and new[1] and "!" not in new[0] and i not in report.was_mine and not alone \
                            and not any(p.startswith(new[0] + "/") for p in said_in[d]):
                        came[i] = f"{d}/{new[0]}", d
                        return None
                    names_them = _names_ours(e, ours) and all(k != "names" for k, _ in why)
                    return None if alone or names_them and not any(said_in[d].values()) else x
                if ("folder", d) in mine:
                    break
            for kind in NAMED:
                got = [theirs.get(s) if s not in mine else None for k, w in why if k == kind and (s := subject(k, w))]
                if got and all(got):
                    return got[0]
            about = ((k, w.rpartition("/")[0] if k == "package" else w) for k, w in why if k not in NAMED)
            if x := next((theirs[s] for s in about if s in theirs and s not in mine), None):
                return x
            return None if alone else next_build.get(i)

        size: dict[str, bool] = {e["path"]: report.asks(i) for i, e in enumerate(files)}

        def is_open(i: int, x: Kept | None) -> bool:
            """Whether a file waits for the answer that this entry asks for. One too small to be asked about by itself
            does with the others there. Alone it does only where the owner said "not sure", or where a question that was
            opened held no other."""
            return x is not None and x.answer in waits and (bool(x.answer) or not x.unasked and (report.asks(i) or any(
                size.get(p) for p in x.files) or x.opened and x.files.keys() <= size.keys()))

        def waits_itself(i: int) -> bool:
            return is_open(i, (earlier(i) or (None, ""))[0])

        def of_others(x: Kept, p: str) -> Why | None:
            """What was said of others then that a file was asked about for, where that still holds."""
            for kind, _, what in (w.partition(": ") for w in sorted(x.files[p][1])):
                if kind in ("excluded", "before", "along") or kind == "copy" and self._not_theirs(
                        what.removeprefix(EARLIER), by_path):
                    return kind, what
                if kind == "beside" and any(q.startswith(f"{what}/") and k.answer == NOT_MINE
                                            for q, k in by_path.items()):
                    return kind, what
            return ("kept", "") if ONCE in x.files[p][1] else None

        # by its entry, and whether another file lies at its place now, what an earlier answer settles
        done: dict[tuple[int, bool], Line] = {}
        done_ = Kept("", "", MINE)
        report.follow, report.sure, report.late, report.then, report.since, report.twins = [], set(), [], {}, {}, []
        report.never, report.older = set(), {}
        self.over = set()
        went: set[str] = set()       # the old paths of what moved

        def follows(i: int, new: bool = True) -> None:
            """Note a file that an answer about others leaves out, to tell of it until a release is signed. What a tool
            made goes with its file."""
            path = files[i]["path"]
            if (new and path not in self.there or path in self.untold) and i not in report.tied:
                report.follow.append(i)

        turned: dict[int, Why] = {}   # what was the owner's until now, and an answer about others would leave out

        def settle(i: int) -> Line | None:
            """The earlier answer that settles this file, with the others that it settles."""
            x, p = earlier(i) or (None, "")
            new, sha, covering = p != files[i]["path"], files[i]["sha256"][:SHORT], None
            if x is not None:
                report.then[i] = x.files[p][1]
                if (asked := x.about_bytes(p)) != sha:   # it counts for this one by its path alone
                    report.older[i] = asked
            if x is not None and x.answer in (NOT_MINE, NOT_SURE) and i in report.was_mine and not new \
                    and x.files[p][0] != sha and sha not in self.refused and sha not in self.doubted:
                turned[i] = "before", report.was_mine[i]   # it lies where another one lay
                return None
            other = last.get(p) if x is not None and not new and p in x.away else None
            if x is not None and other is not None and other is not x:   # it is back where another one lay meanwhile
                if x.answer == MINE and other.answer in (NOT_MINE, NOT_SURE) and not other.unasked:
                    turned[i] = "refused", ""
                    return None
                new = True   # so that it is told of
            if not waits_itself(i) and (x is None or x.answer in waits) and (by := covered(i)) is not None:
                kept = self._kept_there(files[i]["path"])
                if i in report.was_mine or i in report.was_out and kept:
                    return None   # the owner registered it before, so it did not come with the others
                if kept and report.asks(i) and i not in report.tied:   # as one of theirs that names somebody else now
                    turned[i] = "kept", ""
                    return None
                x = covering = by
                new = True
                report.never.add(i)
                report.older.pop(i, None)
            if x is None or x.answer in ("", OPEN_IT) or x.answer == NOT_SURE and not unsure:
                return None
            if x.answer == MINE:
                report.sure.add(i)
                path = files[i]["path"]
                if p != path and (p in here or p in went):   # the other one is still there, so this is no move
                    report.then[i] |= {TWIN}
                    report.twins.append(i)
                elif TWIN in x.files[p][1] and path in self.untold:   # and no release with it was signed since
                    report.twins.append(i)
                went.add(p)
                if (why := of_others(x, p)) and why[0] != "excluded":
                    report.since[i] = why
            # whoever changes the answer about that path later speaks of what lies there, and not of this one
            displaced = new and here.get(p, sha) != sha and x is not covering
            line = done.setdefault((id(x), displaced), Line(
                x.kind, x.what, [], Counter(), x.wide and not displaced, x.answer, True, opened=x.opened, entry=x,
                displaced=displaced))
            line.at.append(i)
            if x.answer == NOT_MINE:
                follows(i, new)
                if NEVER in report.then.get(i, ()):
                    report.never.add(i)
            return line

        out: list[Line] = []
        pieces: dict[int, tuple[Kept, list[int]]] = {}   # by its entry, each piece of a question that was opened
        opened = {x.what: x for x in self.kept if x.kind == "folder" and (x.opened or x.answer == OPEN_IT)
                  and x.answer in waits and holds_some(x)}
        back: dict[str, list[int]] = defaultdict(list)   # what was registered before and lies in others' folders now

        def piece_of(i: int) -> Kept | None:
            """The piece that a file was in, or for a new one the piece about its folder."""
            x, _ = earlier(i) or (next((opened[d] for d in reversed(inside[i]) if d in opened), None), "")
            return x if x is not None and is_open(i, x) and (x.opened or x.answer == OPEN_IT) else None

        def came_back(i: int) -> bool:
            """Put a file that the owner registered before with the others that lie in a folder which is not theirs."""
            if i not in report.was_mine or i in report.tied or (by := covered(i)) is None:
                return False
            back[by.what if by.kind == "folder" else inside[i][-1]].append(i)
            return True
        lined: set[int] = set()
        for line in report.lines:
            lined.update(line.at)
            rest, hosts = [], Counter()
            for i in line.at:
                if not is_own_part(i):
                    host = settle(i)
                    if host is None:
                        rest += [i] * (i not in turned and i not in came)
                    else:
                        hosts[host.answer or "", id(host)] += 1
            made = [i for i in rest if i in report.tied]   # what a tool made is in a question only with its file
            rest = [i for i in rest if i not in report.tied]
            taken: Counter[int] = Counter()   # by its entry, how many of them are in a piece
            for i in rest:
                if x := piece_of(i):
                    pieces.setdefault(id(x), (x, []))[1].append(i)
                    taken[id(x)] += 1
            rest = [i for i in rest if not piece_of(i) and not came_back(i)]
            if (hosts or taken) and rest and not any(map(report.asks, rest)):   # too small to be asked about
                out_of = Counter({k: n for k, n in hosts.items() if k[0] != MINE})
                rest = [i for i in rest if i not in report.same]   # but what the owner signed stays theirs
                along = [i for i in rest if not waits_itself(i)]
                if taken:   # they wait with a piece
                    pieces[taken.most_common(1)[0][0]][1].extend(along)
                elif along and 2 * out_of.total() > hosts.total():   # most is left out, and takes them along
                    said, most = out_of.most_common(1)[0][0]
                    next(x for x in done.values() if id(x) == most).at.extend(along)
                    for i in along if said == NOT_MINE else ():
                        follows(i)
                        report.never.add(i)
                rest = [i for i in rest if i not in along]
            for some in (rest, *(pieces[k][1] for k in taken)):
                there = {files[i]["path"] for i in some}
                some += [i for i in made if report.tied[i] in there]
            rest.sort()
            was = {i: ("excluded", report.was_out[i]) for i in rest if i in report.was_out}
            report.since.update(was)
            if rest:   # it covers no new files where others in it are the owner's
                kept = any(said == MINE for said, _ in hosts)
                out.append(line if len(rest) == len(line.at) and not was else _line(
                    report, ours, line.kind, line.what, rest, wide=line.wide and not kept))
        aside = report.aside
        again: dict[int, tuple[Kept, list[int]]] = {}   # what was asked before and never answered
        was_out: dict[str, list[int]] = defaultdict(list)
        builds: list[int] = []
        small: dict[str, list[int]] = defaultdict(list)   # too small to be asked about, by what left them out before
        for i, e in enumerate(files):
            if i in lined or i in aside or i in report.wraps or is_own_part(i) or settle(i) is not None \
                    or i in turned or i in came:
                continue
            x, p = earlier(i) or (None, "")
            if x is None and by_path.get(e["path"], done_).answer != MINE:   # its name is the owner's now
                self.over.add(e["path"])
            if i in report.tied or not report.asks(i) and not waits_itself(i):
                if i in report.was_out and i not in report.tied:
                    small[report.was_out[i]].append(i)
                continue
            later = x is not None and not x.answer and x.unasked
            waited = x is not None and x.answer != MINE and not later
            if waited and (x.opened or x.answer == OPEN_IT) and not was_ours(x, p):
                pieces.setdefault(id(x), (x, []))[1].append(i)
                report.since[i] = of_others(x, p) or ("unsure" if x.answer == NOT_SURE else "open", "")
            elif came_back(i):
                pass
            elif waited and (x.answer == NOT_SURE or not was_ours(x, p)):
                again.setdefault(id(x), (x, []))[1].append(i)
                report.since[i] = of_others(x, p) or ("unsure" if x.answer == NOT_SURE else "open", "")
            elif i in report.was_out and not _names_ours(e, ours):
                was_out[report.was_out[i]].append(i)
            elif later:
                report.late.append((i, x))
            elif waited:   # a name that the owner has chosen since settles it
                self.over.add(p)
            elif i in as_a_build and not _names_ours(e, ours):
                builds.append(i)
            elif (x := went_along.get(e["sha256"][:SHORT])) is not None and not _names_ours(e, ours):
                report.late.append((i, x))
                report.then[i] = frozenset([_word((x.kind, x.what))])
        for x, at in pieces.values():
            line = _line(report, ours, x.kind, x.what, sorted(at), wide=x.wide, opened=True, entry=x)
            some = split(report, line) if x.answer == OPEN_IT else []
            out += [replace(p, opened=True) for p in some] if len(some) > 1 else [line]
        for x, at in again.values():
            if x.kind == "excluded":
                at = sorted([*at, *small.pop(x.what, ())])
                report.since.update(dict.fromkeys(at, ("excluded", x.what)))
            out.append(_line(report, ours, x.kind, x.what, at, wide=x.kind == "excluded", entry=x))
        for what, at in was_out.items():
            at = sorted([*at, *small.pop(what, ())])
            report.since.update(dict.fromkeys(at, ("excluded", what)))
            out.append(_line(report, ours, "excluded", what, at, wide=True))
        for what, at in back.items():
            report.since.update({i: ("before", report.was_mine[i]) for i in at})
            out.append(_line(report, ours, "before", what, sorted(at)))
        for what, d in sorted(set(came.values())):
            at = sorted(i for i, (s, _) in came.items() if s == what)
            if any(map(report.asks, at)):
                report.since.update({i: ("beside", d) for i in at})
                out.append(_line(report, ours, "folder", what, at, wide=True))
        report.since.update({**turned, **{i: ("build", as_a_build[i]) for i in builds}})
        for kind in ("kept", "before", "refused"):
            out += by_reason(report, sorted(i for i, why in turned.items() if why[0] == kind))
        out += by_reason(report, builds)
        self._whole_folders(report, out, {i for x in done.values() for i in x.at})
        for i in (i for x in out for i in x.at):   # whoever answers now speaks of what lies there now
            report.older.pop(i, None)
        for line in done.values():
            got = _line(report, ours, line.kind, line.what, sorted(line.at))
            line.at, line.why, line.by = got.at, got.why, got.by
            line.shared, line.under = got.shared, got.under
        report.lines = _sorted([*out, *(x for x in done.values() if x.at)])
        twins = set(report.twins)   # one that the owner kept as a copy, and that lies elsewhere now, has its answer
        self._leave_out_copies(report, copies, copy_of, by_path, {
            i for i in range(len(files)) if i in report.sure and i not in twins
            or files[i]["path"] in by_path and (i in report.sure or waits_itself(i))})
        self._begin(whole=False)

    def _builds(self, report: Report, by_path: dict[str, Kept], here: dict[str, str],
                said: Callable[[int], Kept | None]) -> tuple[dict[int, Kept], dict[int, str]]:
        """The files that a bundler can have written in place of refused ones: called as those are, but for the hash of
        what is in them. Where only one new file can be that, and the refused one is gone, the "not mine" goes on to it.
        Where more can be, as when all pieces are called "index-" and a hash, or the refused one is still there, nobody
        can say which is which. So these are a question, each with the path of the refused one. ``said``: what the owner
        said of a file that lies here."""
        old: dict[tuple[str, str], list[tuple[str, Kept, bool]]] = defaultdict(list)
        last: dict[tuple[str, str], set[tuple[bool, bool]]] = defaultdict(set)   # whether refused, and there at last
        for p, x in by_path.items():
            cut, sure = hints.piece(p.rpartition("/")[2])
            if cut:
                last[_folder(p), cut].add((x.answer == NOT_MINE, p not in x.away))
                if x.answer == NOT_MINE:
                    old[_folder(p), cut].append((p, x, sure))
        # where a piece that is not refused is or was called so too. Not one that was gone when the refused one was
        # there: that is an earlier build of it, and else each next build would be a question for good
        others = {at for at, some in last.items() if (False, True) in some or (
            (False, False) in some and (True, True) not in some)}
        known = {v for some in self.looked.values() for v in some.values()} if old else set()
        new: dict[tuple[str, str], list[tuple[int, bool]]] = defaultdict(list)
        for i, e in enumerate(report.files) if old else ():
            path = e["path"]
            cut, sure = hints.piece(path.rpartition("/")[2])
            at = _folder(path), cut
            if at not in old or i in report.wraps or i in report.aside:
                continue
            x = said(i)
            if x is None and _called(path) not in self.looked.get(at[0], {}) and e["sha256"][:BYTES] not in known:
                new[at].append((i, sure))
            elif x is None or x.answer != NOT_MINE:
                others.add(at)
        goes_on: dict[int, Kept] = {}
        asks: dict[int, str] = {}
        for at, some in new.items():
            path, x, _ = old[at][-1]
            if len(some) == 1 and at not in others and not any(p in here for p, _, _ in old[at]) and (
                    some[0][1] or any(sure for _, _, sure in old[at])):
                goes_on[some[0][0]] = x
            else:
                asks.update({i: path for i, _ in some})
        return goes_on, asks

    def _moved(self, report: Report, here: dict[str, str]) -> None:
        """Note what the owner kept or signed for and what lies elsewhere now, with the same bytes. The lists of earlier
        stamps say it too, but a build machine may have none, and an answer has to hold there as well (0.7.10)."""
        old = {a: p for x in self.kept if x.answer == MINE for p in x.files for a in (x.about_bytes(p), x.files[p][0])
               if here.get(p) != a}
        old |= {sha: p for p, v in self.first_part_files.items() if self.first_parts.get(p) == MINE
                and here.get(p) != (sha := last_and_said(v)[0])}
        there = {(_folder(e["path"]), _called(e["path"]), e["sha256"][:BYTES]) for e in report.files}
        seen = {(name, sha): d for d, some in self.looked.items() for name, sha in some.items()
                if sha and (d, name, sha) not in there}
        folder = {sha: d for (_, sha), d in seen.items()}   # by its bytes alone, where its name is another one too
        for i, e in enumerate(report.files):
            path, sha = e["path"], e["sha256"]
            if i in report.was_mine or not report.asks(i):
                continue
            d = seen.get((_called(path), sha[:BYTES]))
            if (p := old.get(sha[:SHORT])) is not None:
                report.was_mine[i] = p
            elif d is not None:
                report.was_mine[i] = f"{d}/{path.rpartition('/')[2]}".lstrip("/")
            elif (d := folder.get(sha[:BYTES])) is not None:
                report.was_mine[i] = f"a file in {d}/" if d else "a file in the top folder"

    def _whole_folders(self, report: Report, asked: list[Line], settled: set[int]) -> None:
        """Put what is new in a folder with the question about all of that folder, since "not mine" there would cover
        what comes later. Not what names the owner alone, which stays theirs."""
        wide = {x.what: x for x in asked if x.kind == "folder" and x.wide}
        lined = settled | {i for x in asked for i in x.at} | report.aside | report.tied.keys() | report.wraps.keys()
        more: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(report.files) if wide else ():
            if i not in lined and not self.is_part(e["path"]) and not (
                    _names_ours(e, report.ours) and not why_of(e, report.ours, report.packages)):
                if d := next((d for d in reversed(report.inside[i]) if d in wide), None):
                    more[d].append(i)
        for d, at in more.items():
            x = wide[d]
            got = _line(report, report.ours, x.kind, x.what, sorted([*x.at, *at]))
            x.at, x.why, x.by, x.shared, x.under = got.at, got.why, got.by, got.shared, got.under

    def _leave_out_copies(self, report: Report, copies: dict[str, dict[str, None]], copy_of: dict[str, str],
                          by_path: dict[str, Kept], own: set[int]) -> None:
        """What the owner said of a file by itself holds for its copies, so these are in no question. One that was such
        a copy before stays out as long as the other file does, whatever that holds now. It is free once the owner says
        that what it was a copy of is theirs. ``copies``: those, with the paths of what they were copies of.
        ``copy_of``: the start of the hash that both had then. ``own``: the files that have an answer of their own, or
        wait for one."""
        files, tied = report.files, report.tied
        theirs, alone = self._refused(report)
        refused = {files[i]["path"] for i in report.places(NOT_MINE)}
        here = {e["path"] for e in files}
        lined, sure = {i for x in report.lines for i in x.at}, {files[k]["path"]: files[k]["sha256"]
                                                                for k in report.sure}
        same: dict[int, str] = {}
        some = [(i, e) for i, e in enumerate(files) if not (
            i in own or i in tied or i in report.wraps or i in report.aside or e["path"] in refused
            or not report.asks(i) or self.is_part(e["path"]))]
        for i, e in some:
            some_of = list(copies.get(e["path"]) or ({} if e["path"] in by_path else copies.get(
                e["sha256"][:SHORT], {})))
            if (p := theirs.get(e["sha256"][:SHORT])) in alone and (i in lined or some_of):
                same[i] = p
            elif source := next((p for p in some_of if p in refused or p not in here and self._not_theirs(
                    p, by_path)), ""):
                same[i] = source
            elif some_of and i not in lined and not any(p in sure and sure[p][:SHORT] in (
                    e["sha256"][:SHORT], copy_of.get(e["path"], "")) for p in some_of):
                if p := next((p for p in some_of if p in sure), ""):   # another file of theirs lies there now
                    same[i] = EARLIER + p
                    continue
                report.late.append((i, Kept("copy", some_of[0], "")))
                report.then[i] = frozenset([f"copy: {some_of[0]}"])
        if not same:
            return
        those = {files[i]["sha256"]: p for i, p in same.items()}   # which can differ from what they were copies of
        same |= {i: those[e["sha256"]] for i, e in some if i not in same and e["sha256"] in those}
        report.late = [(i, x) for i, x in report.late if i not in same]
        gone = {files[i]["path"] for i in same}
        _take(report, same.keys() | {i for i, main in tied.items() if main in gone})
        # and small files that the owner signed for are no question without them
        _take(report, {i for x in report.open if not any(map(report.asks, x.at)) for i in x.at if i in report.same})
        # one that is a copy by its place alone, with the bytes that it had when it was one
        then = {i: a for i in same if (a := copy_of.get(files[i]["path"], "")) and a != files[i]["sha256"][
            :SHORT] not in theirs}
        report.lines = _sorted([*report.lines, *self._same(report, same, alone | set(same.values()), then)])

    def _not_theirs(self, path: str, by_path: dict[str, Kept]) -> bool:
        """Whether the owner said of the file at this path, or of a well-known part there, that it is not theirs."""
        return path in by_path and by_path[path].answer == NOT_MINE or self.parts.get(path) == NOT_MINE

    def _looked_through(self, x: Kept) -> None:
        """Note the files that the owner answers "mine" about and at which nothing points: they are looked at. Not by an
        answer about single files, which is no look at the folder that they lie in."""
        about_all = x.kind in (REST, "folder") or x.kind == "files" and x.what.endswith("*")
        for p, (sha, words) in x.files.items() if x.answer == MINE and about_all else ():
            if not words:
                self.looked.setdefault(_folder(p), {})[_called(p)] = sha[:BYTES]

    def more(self, report: Report) -> list[Line]:
        """Questions that the answers so far give rise to. There can be others when these are among the report's."""
        for look in (self._beside, self._copies, self._left, self._clashes):
            if out := look(report):
                return out
        later = set(settled(report).later)
        report.late = [(i, x) for i, x in report.late if i in later]   # the others need no answer now
        return []

    @property
    def holds_anything(self) -> bool:
        """Whether there is anything to keep for the next release."""
        return bool(self.kept or self.chosen or self.parts or self.looked or self.excluded)

    @property
    def looked_through(self) -> bool:
        """Whether all of the project was put before the owner once, at the last question or in the answers file."""
        return any(WHOLE in some for some in self.looked.values())

    def new_files(self, report: Report, claimed: Iterable[int], copies: bool = False) -> list[int]:
        """Of the files to register in which no holder was found, those that the owner has not looked through: none was
        called so in their folder then, and none had the same bytes in another, as one that moved has. ``copies``: with
        those that have the bytes of one that is still where it was then, and what waits for a yes, wherever it lies."""
        said = {*report.places(*ANSWERS), *report.sure, *report.made, *report.tied, *report.wraps}
        there = {(_folder(e["path"]), _called(e["path"])): e["sha256"][:BYTES] for e in report.files} if copies else {}
        seen = {x for d, some in self.looked.items() for n, x in some.items() if there.get((d, n)) != x}
        claimed = list(claimed)
        shown = self._shown(report, claimed) if copies else ()
        said -= {i for i in shown if i in report.older}   # theirs by its place alone, and they gave no yes to its bytes
        return [i for i in claimed if i not in said and not _names_ours(e := report.files[i], report.ours) and (
            i in shown or e["sha256"][:BYTES] not in seen
            and _called(e["path"]) not in self.looked.get(_folder(e["path"]), {}))]

    def _shown(self, report: Report, some: Iterable[int]) -> set[int]:
        """Of these files, those that the owner was shown at the last question and did not say yes to, wherever they
        lay then."""
        these = {sha for sha, _ in self.waits.values()}
        return {i for i in some if (e := report.files[i])["path"] in self.waits or (
            e["sha256"][:SHORT] in these and i not in report.same)} if these else set()

    def unseen(self, report: Report) -> list[Line]:
        """The question where nobody can be asked: what would be registered in which no holder was found, in folders
        that nobody has looked through. At a terminal the last question shows it. Without an answer, a registration in a
        build job would sign for files that nobody was ever told of. An answer about one folder is a look at that one.
        Only who looked through all of the project saw the folders above it too, but for one with files that are not
        the owner's. A folder where another file waited then, and still does, was not looked through. And what the owner
        was shown at the last question and did not say yes to is asked about wherever it lies. Not a copy of what is
        registered anyway, as a build makes it (0.7.10)."""
        files = report.files
        waits = {_folder(files[i]["path"]) for x in report.lines if x.answer is None or x.unanswered for i in x.at}
        seen = {d for d, some in self.looked.items() if some.keys() - {WHOLE, UNDONE} and not (
            UNDONE in some and d in waits)}
        above = {"/".join(d.split("/")[:k]) for d in seen if WHOLE in self.looked[d] for k in range(d.count("/") + 2)}
        seen |= above - {_folder(files[i]["path"]) for x in report.lines if x.answer != MINE for i in x.at}
        ours = settled(report).ours
        away = {i for i in self.new_files(report, ours) if _folder(files[i]["path"]) not in seen}
        there = {files[i]["sha256"] for i in ours if i not in away and i not in report.wraps}
        shown = self._shown(report, ours)
        at = [i for i in self.new_files(report, ours, copies=True) if i in shown
              or i in away and files[i]["sha256"] not in there]
        return [Line(REST, "", at, Counter())] if any(map(report.asks, at)) else []

    def ask_later(self, report: Report, claimed: Iterable[int]) -> bool:
        """The owner sees what would be registered, and did not say yes yet. So what is new in it is an open question
        until they do. Returns whether there is any."""
        files, at = report.files, self.new_files(report, claimed, copies=True)   # as they are shown there
        shown = {files[i]["path"] for i in claimed}
        self.waits = {p: v for p, v in self.waits.items() if p not in shown}
        self.waits.update({files[i]["path"]: (files[i]["sha256"][:SHORT], frozenset()) for i in at})
        return any(map(report.asks, at))

    def look(self, report: Report, claimed: Iterable[int]) -> None:
        """Keep that the owner looked through these files, by their folders, names and bytes, so that a later release
        can say which are new. A folder of which nothing is registered was not looked through, whatever was so before.
        Nor was one with files that wait for an answer, but what is registered of it is known."""
        some: dict[str, dict[str, str]] = {}
        for i in claimed:
            e = report.files[i]
            some.setdefault(_folder(e["path"]), {WHOLE: ""})[_called(e["path"])] = e["sha256"][:BYTES]
        for d in {_folder(report.files[i]["path"]) for x in report.lines if x.answer is None or x.unanswered
                  for i in x.at} & some.keys():
            some[d][UNDONE] = ""
        # which ends the open question about them, and no other
        yes = {x for i in claimed for x in (report.files[i]["path"], report.files[i]["sha256"][:SHORT])}
        self.looked, self.waits = some, {p: v for p, v in self.waits.items() if yes.isdisjoint((p, v[0]))}
        there = {e["path"] for e in report.files}
        for x in [x for x in self.kept if x.is_rest]:
            x.files, x.about = {p: v for p, v in x.files.items() if yes.isdisjoint((p, v[0]))}, ""
            _label(x, there)
            if not x.files:
                self.kept.remove(x)
        # and it is the last word about these places, where others lay that were spoken of before
        here = {report.files[i]["path"]: report.files[i]["sha256"][:SHORT] for i in claimed}
        for x in self.kept:
            if past := {p for p in x.files.keys() - x.past if here.get(p, "") not in (
                    "", x.files[p][0], x.about_bytes(p))}:
                x.away, x.past, x.about = x.away | past, x.past | past, ""
                _label(x, there)

    def told(self, report: Report) -> None:
        """Keep that the owner was told of the files that were left out or taken for theirs unasked, once a release is
        signed."""
        self.untold -= {report.files[i]["path"] for i in (*report.follow, *report.twins)}
        self.save()

    def _clashes(self, report: Report) -> list[Line]:
        """Questions about files of which the outcome is not what the owner last said of them, and which are in no
        question of this run. There should be few. What an answer covers is worked out above in many steps, and each
        review of them found mistakes. So this looks at nothing but the end of it, and at what the owner had said by
        then. A mistake becomes a question then, and neither a claim that the owner did not make, nor a file of theirs
        that drops out without a word (0.7.10).

        It goes by the bytes of a file, as a place can hold something else now. What the owner refused, was not sure of
        or never answered about is not registered, wherever it lies, but where they kept it all the same. And what they
        kept or signed for is registered somewhere, or they said of this very file that it is not theirs."""
        files, first, place = report.files, self.first, {e["path"]: i for i, e in enumerate(report.files)}
        asked = {i for x in report.lines if not x.implied and (x.answer is None or not x.before) for i in x.at}
        spoken = {files[i]["sha256"] for i in asked}   # what they say of the same bytes elsewhere counts, or will
        opened = {files[i]["sha256"] for x in report.open for i in x.at}
        refused = {sha: list(some) for sha, some in self.refused.items()}   # and what they refused a moment ago
        for x in report.lines:
            for i in x.at if x.answer == NOT_MINE and not x.before and not x.implied else ():
                if report.asks(i) and i not in report.tied:
                    refused.setdefault(files[i]["sha256"][:SHORT], []).append(files[i]["path"])
        asked |= {i for i, main in report.tied.items() if place.get(main) in asked} | report.aside | report.wraps.keys()
        waits = {files[i]["sha256"]: files[i]["path"] for x in report.lines if x.answer in (None, NOT_SURE)
                 for i in x.at}
        moved = report.sure.difference(report.twins)   # with the answer that they had where they lay
        stand = settled(report)
        ours = set(stand.ours)
        claimed = spoken | {files[i]["sha256"] for i in ours if report.asks(i)}
        # what they kept in this run, and nobody told them that they had refused the same bytes before
        untold = {i for x in report.lines if x.answer == MINE and not x.before for i in x.at
                  if i in ours and i not in report.tied and not any(w.startswith(TOLD) for w in (
                      _word(report.since.get(i, ("", ""))), *report.then.get(i, ())))}
        why: dict[int, Why] = {}
        for i, e in enumerate(files):
            path, sha = e["path"], e["sha256"][:SHORT]
            if not report.asks(i) or self.parts.get(path, "") != self.first_parts.get(path, ""):
                continue
            if i in asked:
                if i in untold and sha in self.refused:
                    why[i] = "copy", self._lay(self.refused[sha], sha, report)
                continue
            x = first.get(path)
            exact = x is not None and x.about_bytes(path) == sha   # they spoke of this very file
            if i in ours:
                then = x.files[path][1] if exact and x is not None else report.then.get(i, ()) \
                    if i in moved and i not in report.older else ()
                if x is not None and x.answer != MINE and not self._free(x, path, report.ours) \
                        and not self._made_since(x, path):
                    why[i] = "refused" if x.answer == NOT_MINE else "unsure" if x.answer == NOT_SURE else "open", ""
                elif sha in refused:   # but where they were told of that, and kept it
                    if not any(w.startswith(TOLD) for w in then):
                        why[i] = "copy", self._lay(refused[sha], sha, report)
                elif sha in self.doubted and not exact and i not in report.same and e["sha256"] not in spoken:
                    why[i] = self.doubted[sha], ""
            elif i in report.tied:   # it goes with its file
                continue
            elif i in report.same:
                why[i] = "kept", waits.get(e["sha256"], "")
            elif exact and x is not None and x.answer in (NOT_MINE, NOT_SURE) and NEVER not in x.files[path][1]:
                continue
            elif e["sha256"] not in claimed and (self.was_own(sha) or i in report.was_mine and not (
                    sha in refused or sha in self.doubted)):
                # it lies where one lay that was left out, or an answer about others covers it
                left_out = path in self.copied if x is None else x.answer != MINE
                why[i] = ("copy", self._lay(refused[sha], sha, report)) if sha in refused else \
                    ("before", report.was_mine[i]) if i in report.was_mine and left_out else ("kept", "")
            elif i not in stand.near and e["sha256"] not in opened and sha not in refused and self._kept_there(path):
                why[i] = "kept", waits.get(e["sha256"], "")   # the next version of one of theirs
        if not why:
            return []
        report.since.update(why)
        for i in why:   # what a tool made is asked about by itself then
            report.tied.pop(i, None)
        report.follow = [i for i in report.follow if i not in why]
        _take(report, why)
        some = [[i for i, (kind, _) in why.items() if kind == k] for k in ("copy", "before")]
        some.append([i for i in why if all(i not in at for at in some)])
        return [_line(report, report.ours, "copy" if at is some[0] else "files", why[at[0]][1], at, opened=True)
                for at in some if at]

    def _lay(self, paths: list[str], sha: str, report: Report) -> str:
        """What to call the file with these bytes that the owner refused, by where it lies, or lay then."""
        here = {e["path"]: e["sha256"][:SHORT] for e in report.files if e["path"] in paths}
        return next((p for p in paths if here.get(p) == sha), "") or (EARLIER if paths[0] in here else "") + paths[0]

    def _left(self, report: Report) -> list[Line]:
        """Questions about files that an earlier release left out for what was said of others then, and that nothing
        points at now. Not when those others turned out to be the owner's. And about those that only went with others
        in a folder that they lie in no more."""
        stand, files = settled(report), report.files
        out = {i for x in report.lines for i in x.at} | report.aside | set(stand.theirs) | set(stand.later)
        mine = {*report.places(MINE), *report.sure} - {*stand.theirs, *stand.later, *report.tied}
        same = {files[i]["sha256"] for i in mine}
        mine |= _naming_ours(report)
        near = {d for i in mine for d in report.inside[i]}
        some: dict[int, tuple[Kept, list[int]]] = {}
        for i, x in report.late:
            if i not in out and files[i]["sha256"] not in same and not self.is_part(files[i]["path"]) \
                    and i not in report.tied and not (x.kind == "beside" and x.what in near):
                some.setdefault(id(x), (x, []))[1].append(i)
        report.since.update({i: (x.kind, x.what) if x.kind == "along" else ("late", "")
                             for x, at in some.values() for i in at})
        return [_line(report, report.ours, "files", x.what, at, opened=True) for x, at in some.values()]

    def _beside(self, report: Report) -> list[Line]:
        """Questions about what lies in a library's folder, or in one that mostly holds others' code, by what the owner
        said is not theirs, and at which nothing else points. Not about the same bytes as in a file that is theirs."""
        found = _libraries(report, NOT_MINE) | _shelves(report)
        kept = {report.files[i]["sha256"] for i in report.places(MINE) if report.asks(i)} if found else ()
        taken = {i for x in report.lines for i in x.at} | report.aside | {
            i for i, e in enumerate(report.files) if e["sha256"] in kept}
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(report.files) if found else ():
            folder = next((d for d in report.inside[i] if d in found), None)   # the outermost
            if folder is not None and i not in taken and i not in report.sure and i not in report.tied \
                    and i not in report.wraps and not self.is_part(e["path"]):
                groups[folder].append(i)
        groups = {d: at for d, at in groups.items() if any(map(report.asks, at))}
        report.since.update({i: ("beside", d) for d, at in groups.items() for i in at})
        return [Line("folder", d, at, Counter({("beside", d): len(at)}), wide=True, by=Counter(beside=len(at)),
                     opened=True) for d, at in groups.items()]

    def _refused(self, report: Report) -> tuple[dict[str, str], set[str]]:
        """The files that are not the owner's, by their bytes, and those of them of which the owner said so by itself,
        and not of their folder."""
        files = report.files
        # also as they were at the last release, since an old one can stay under another name (0.7.10)
        parts = [*((p, sha) for p, v in self.first_part_files.items() if self.first_parts.get(p) == NOT_MINE
                   for sha in last_and_said(v)),
                 *((p, last_and_said(v)[0]) for p, v in self.part_files.items() if p in self.parts
                   and p not in report.part_files), *((p, sha[:SHORT]) for p, sha in report.part_files.items())]
        # the place of a refused file can hold a copy of one of the owner's by now, of which they said no such thing
        own = {files[i]["sha256"][:SHORT] for i in (*report.same, *(report.sure - report.older.keys()), *(
            i for x in report.lines if x.answer == MINE and not x.quiet for i in x.at))}

        theirs = {sha: p for p, sha in parts if not self.is_part(p) and (
            sha not in own or self._refused_part(report, p) == sha)}
        lines = [x for x in report.lines if x.answer == NOT_MINE and not x.implied]
        theirs |= {files[i]["sha256"][:SHORT]: files[i]["path"] for i in sorted((i for x in lines for i in x.at),
                                                                              reverse=True)
                   if report.asks(i) and i not in report.tied and not (
                       i in report.older and files[i]["sha256"][:SHORT] in own)}
        alone = {files[i]["path"] for x in lines if _by_itself(report, x) for i in x.at} | {
            p for p, _ in parts if not self.is_part(p)}
        return theirs, alone

    def _refused_part(self, report: Report, path: str) -> str:
        """The start of the hash that a file with the name of a well-known part had when the owner said that it is not
        theirs, or "". What they said covers a later version by its name, and says nothing of its bytes elsewhere."""
        if self.parts.get(path) != NOT_MINE:
            return ""
        if self.first_parts.get(path) != NOT_MINE:   # a moment ago
            return report.part_files.get(path, "")[:SHORT]
        return last_and_said(self.first_part_files.get(path, ""))[1]

    def _same(self, report: Report, same: dict[int, str], alone: set[str],
              then: dict[int, str] | None = None) -> list[Line]:
        """Lines for the copies of files that are not the owner's, by the folders of those: left out where the owner
        said so of the file itself, and otherwise a question. So is one that the owner kept by itself, as the two
        answers say different things of the same bytes, and one that they registered before as it is. A question that
        follows from answers stays the one that it is, as a piece does. ``then``: the bytes that some of them had when
        they were such copies, where they hold others now."""
        kept = report.same | {i for x in report.lines if x.answer == MINE and x.kind != "copy"
                              and _by_itself(report, x) for i in x.at if not (x.before and i in report.older)}
        # and one at a place of theirs, where the other one is what lies at the place of a refused file by now
        placed = {report.files[i]["path"] for i in report.older}
        kept |= {i for i, p in same.items() if p in placed and self._kept_there(report.files[i]["path"])}
        report.older = {i: a for i, a in report.older.items() if i not in same} | (then or {})
        found: dict[tuple[str, bool], list[int]] = defaultdict(list)
        for i, p in sorted(same.items()):
            found[p.rpartition("/")[0], p in alone and i not in kept].append(i)
        report.since.update({i: ("copy", p) for i, p in same.items()})
        # nobody is asked about these, so they are told of. So is one that they said is theirs a moment ago, with others
        now = {i for x in report.lines if x.answer == MINE and not x.quiet for i in x.at}
        report.follow += [i for (_, said), at in found.items() if said for i in at if i in now or
                          report.files[i]["path"] not in self.there or report.files[i]["path"] in self.untold]
        # nor were they about the bytes, where the other file came to a name or a folder later by itself
        unasked = _unasked(report)
        asked = {report.files[i]["sha256"] for x in report.lines if x.answer == NOT_MINE and not x.implied for i in x.at
                 if not (x.quiet and i in unasked)}
        report.never |= {i for (_, said), at in found.items() if said for i in at if (
            e := report.files[i])["sha256"] not in asked and self._refused_part(report, same[i]) != e["sha256"][:SHORT]
            and self.copied.get(e["path"], self.copied.get(e["sha256"][:SHORT], True))}
        return [Line("copy", same[at[0]], at, Counter(("copy", same[i]) for i in at), by=Counter(copy=len(at)),
                     answer=NOT_MINE if said else None, implied=said, opened=not said)
                for (_, said), at in found.items()]

    def _copies(self, report: Report) -> list[Line]:
        """Files that would be registered though the same bytes lie in a file that is not the owner's, as a library that
        a build copies elsewhere, or a well-known part under another name. What the owner said of a file by itself
        holds for its copies. What they said of a whole folder may not, as a file of their own can lie in a folder for
        other people's code: then the copies are asked about."""
        files, twins = report.files, set(report.twins)
        by_path = self._by_path({e["path"]: e["sha256"][:SHORT] for e in files})
        theirs, alone = self._refused(report)
        out = {i for x in report.lines if x.answer != MINE or x.kind == "copy" and not x.before for i in x.at} | \
            report.aside

        # of which bytes the owner said it, before or in this run, and not only of an older version at the same place
        said = self.refused.keys() | {files[i]["sha256"][:SHORT] for x in report.lines if x.answer == NOT_MINE
                                      and not x.quiet for i in x.at}

        def asked(i: int, sha: str) -> bool:
            """Whether the owner was asked about this copy before, and kept it. Where the other one is the next version
            of what they refused, it may be the next one of the copy that they kept."""
            x = by_path.get(p := files[i]["path"])
            if x is None and i in report.sure and i not in twins:   # it moved since
                return any(w.startswith("copy: ") for w in report.then.get(i, ()))
            return x is not None and x.answer == MINE and (
                sha == x.about_bytes(p) and any(w.startswith("copy: ") for w in x.files[p][1])
                or sha not in said and f"copy: {theirs[sha]}" in x.files[p][1])
        return self._same(report, {i: theirs[sha] for i, e in enumerate(files) if (sha := e["sha256"][:SHORT]) in theirs
                                   and i not in out and i not in report.tied and i not in report.wraps
                                   and report.asks(i) and not self.is_part(e["path"]) and not asked(i, sha)}, alone)

    def _entry(self, report: Report, line: Line, by: dict[int, Line]) -> Kept:
        """A question as the answers file holds it. ``by``: the question whose answer counts for each file, by its
        place (_that_count)."""
        ours, sha = Ours(self.ours), {i: report.files[i]["sha256"][:SHORT] for i in line.at}
        some = apart(report, line)   # which a "mine" does not cover
        at = [i for i in line.at if by.get(i) is line and i not in report.tied]
        # asked again and not answered, so the owner is still as unsure as before. Not of another file that lies there
        unsure = all(self.unsure.get(p := report.files[i]["path"]) == sha[i] or p in self.unsure and report.since.get(
            i, ("",))[0] == "unsure" for i in at)
        x = Kept(line.kind, line.what, line.said or (NOT_SURE if unsure else ""), line.wide, opened=line.opened,
                 unasked=line.implied, many=(part_of(report, line, some) if some else line).mixed)
        said = (*LATER, "excluded", "before", "along", *HEARD,   # no word of the file, nor of its place
                *["refused"] * (line.said == MINE))
        for i in at:   # what goes with its file has no entry, and a copy has the one of the question about it
            e = report.files[i]
            if line.before and i in report.then:
                words = report.then[i] - {OVER}   # what pointed at it when it was answered
            else:
                since = [report.since[i]] if i in report.since else list(line.why)
                if i in report.was_out:   # whatever else it was asked about for, this is answered with it
                    since.append(("excluded", report.was_out[i]))
                words = _words_of(e, ours, report.packages) | {_word(w) for w in since if w[0] in said} | {
                    w for w in report.then.get(i, ()) if w.partition(": ")[0] in said or w == ONCE and not line.said}
            x.files[e["path"]] = sha[i], words - {NEVER} | ({NEVER} if line.quiet and i in report.never else set())
            if (line.before or line.implied) and i in report.older:
                x.asked[e["path"]] = report.older[i]
        if x.files:   # it is called by what it holds, with what a tool made from that
            others = [i for i in line.at if report.files[i]["path"] not in x.files and i not in report.tied]
            x.about = _about(report, part_of(report, line, others) if others else line)
        return x

    def keep(self, report: Report) -> None:
        """Take over what the report's questions say, and which of them are open. Each question is an entry, and an
        earlier one goes on in its own, which is called by what it holds. An answer about a file that this release does
        not hold stays, in case the file comes back, as a debug library does."""
        ours = Ours(self.ours)
        here = {e["path"]: e["sha256"][:SHORT] for e in report.files}
        put: dict[str, tuple[str, str]] = {}   # by its path, what lies there now, and what the owner spoke of
        new: list[Kept] = []
        goes_on: dict[int, Kept] = {}   # by an entry from before, what becomes of it
        stand, lines = settled(report), [x for x in report.lines if not x.passing]
        if self.waits and not any(x.kind == REST and x.answer is None for x in lines):   # it stays open until a yes
            lined = {i for x in lines for i in x.at if not (x.before and x.answer == MINE and i in report.older)}
            if at := sorted(self._shown(report, stand.ours) - lined):
                lines.append(Line(REST, "", at, Counter()))
        for x in lines:   # with what waited and is not in this version
            if x.kind == REST and x.answer is None and x.entry is None:
                x.entry = next((k for k in self.kept if k.is_rest), None)
        by = _that_count(lines)
        # an answer about a well-known part stands with the others about those too. From the next release on, one that
        # is not theirs is left out by its name
        spoken = {(e := report.files[i])["path"]: (x.said, report.older.get(i, e["sha256"][:SHORT]))
                  for i, x in by.items() if x.said in (MINE, NOT_MINE) and _local(report.files[i]).get("part")
                  and i not in report.never}
        self.asked_parts = {p: said for p, (said, _) in spoken.items()}
        read = {e["path"]: e["sha256"] for e in report.files if _local(e).get("part")} | report.part_files
        for p, said in self.about_parts.items():
            if p in read:   # a "not mine" goes on for the next version, by its name
                now = read[p][:SHORT]
                of = spoken[p][1] if p in spoken else now if said != self.first_parts.get(p) else last_and_said(
                    self.part_files.get(p, now))[1]
                self.part_files[p] = now + f"{SPOKE}{of}" * (of != now and said == NOT_MINE)
        for line in lines:
            x = self._entry(report, line, by)
            put.update({p: (sha, x.about_bytes(p)) for p, (sha, _) in x.files.items()})
            if x.files:
                new.append(x)
                if line.entry is not None and not line.displaced:
                    goes_on[id(line.entry)] = x
                line.entry, line.displaced = x, False
        # what is left out for the bytes that it shares with a file that waits for an answer waits for one too
        # and so does what lies beside such a file in a library's folder
        asked = {i for x in report.lines for i in x.at}
        waits = {report.files[i]["sha256"]: report.files[i]["path"] for x in report.lines
                 if x.answer in (None, NOT_SURE) for i in x.at}
        late = dict(report.late)
        with_them: dict[tuple[str, str], Kept] = {}
        for i in stand.later:
            if i in report.tied or i in report.wraps or i in asked:   # it goes with its file, or with what is in it
                continue
            e = report.files[i]
            kind, what = ("copy", waits[e["sha256"]]) if e["sha256"] in waits else ("beside", stand.near.get(i, ""))
            word, about = frozenset([f"{kind}: {what}"]), f"what lies beside files in {what} that wait for an answer"
            if kind == "copy":
                about = f"what is the same as {what}, which waits for an answer"
            elif i in late and late[i].kind != "beside":   # it waits for more than what lies beside it
                kind, what, word = late[i].kind, late[i].what, report.then[i]
                about = f"what waits with others, {what}"
            if what:
                x = with_them.setdefault((kind, what), Kept(kind, what, "", about=about, unasked=True))
                x.files[e["path"]] = e["sha256"][:SHORT], word
                put[e["path"]] = here[e["path"]], here[e["path"]]
        for x in with_them.values():
            x.about = f"{hints.short(x.about, 200)}: {first_names(list(x.files))}"
        new += with_them.values()
        covers = {x.subject for x in new if x.wide and x.answer == NOT_MINE}
        to_come = {report.files[i]["path"] for i in late}
        # not where it is so by its place alone, nor where nobody was asked
        said_of = {report.files[i]["sha256"][:SHORT] for x in report.lines if x.said in (MINE, NOT_MINE) for i in x.at
                   if report.asks(i) and not (x.quiet and (i in report.older or i in report.never))}
        given_up, said = _typed_folders(report), _spoken(new)
        # each where it stood before, and what is new at the end, so that the file of a next release differs by little
        stood: dict[Any, int] = {}
        kept, gone = list(new), []
        for n, x in enumerate(self.kept):
            left = {p: (v[0], v[1] | {OVER}) if p in self.over else v for p, v in x.files.items()
                    if p not in put and not (here.get(p) == x.about_bytes(p) and self._made_since(x, p))}
            if x.is_copy:   # what is here is in a line, or is no copy any more
                left = {p: v for p, v in left.items() if p not in here}
            elif x.answer in (NOT_MINE, NOT_SURE) and (over := {p: left.pop(p) for p in list(left) if p in self.over}):
                # a name that was chosen later settles these, so no answer is said of them any more
                kept.append(Kept(x.kind, x.what, "", files=over, away=over.keys() - here.keys()))
            if x.answer in ("", OPEN_IT):   # it says no more of what is here and in no question, now or later
                left = {p: v for p, v in left.items() if p not in here or p in self.over or p in to_come}
            # and what was the owner's until they changed the answer there is a question for when it comes back
            old = {p: v for p, v in _of_others_now(x, put, said).items() if x.answer in ANSWERS or ONCE in v[1]}
            if x.answer in ("", OPEN_IT, NOT_SURE):   # nor of what is gone, once somebody said whose the same bytes are
                left = {p: v for p, v in left.items() if p in here or v[0] not in said_of}
                old = {p: v for p, v in old.items() if v[0] not in said_of}
            if x.answer == MINE and given_up:   # a folder that was left out by its name goes with what is away from it
                left = {p: v for p, v in left.items() if p in here or not p.startswith(given_up)}
            stood.update({p: n for p in x.files if p not in stood})
            if (now := goes_on.get(id(x))) is not None:
                stood[id(now)] = n
                if now.answer == x.answer:   # with the files that are not in this release. A new answer is not theirs
                    for some in (left, old):
                        for p in [p for p in some if (p not in here or some is old) and p not in now.files]:
                            now.files[p] = some.pop(p)
                            now.away.add(p)
                            if some is old or p in x.past:
                                now.past.add(p)
                            if some is left and p in x.asked:
                                now.asked[p] = x.asked[p]
                            gone.append((now, p))
            covers_more = x.wide and x.answer == NOT_MINE and x.subject not in covers and not (
                x.kind in NAMED and x.what in ours)   # one for a folder or a name stays with no file left
            if left or old or covers_more:
                now = x.some({**left, **old}, wide=x.wide and (bool(left) or covers_more), away={
                    p for p in left if p not in here or p in x.away and here[p] != left[p][0]} | old.keys(),
                    past=x.past & left.keys() | old.keys())
                now.past &= now.away
                now.asked = {p: a for p, a in now.asked.items() if p not in old}
                kept.append(now)
                stood[id(now)] = n
                gone += [(now, p) for p in now.files if p in now.away]
                if x.wide and x.answer == NOT_MINE:
                    covers.add(x.subject)
        for x, p in gone[:max(0, len(gone) - GONE_KEPT)]:   # the oldest first
            del x.files[p]
            x.away.discard(p)
            x.past.discard(p)
            x.asked.pop(p, None)
        for x in kept:
            _label(x, here)
        last = len(self.kept)

        def place(x: Kept) -> tuple[bool, int, bool]:
            at = min((stood[p] for p in x.files if p in stood), default=last)
            return x.unasked, stood.get(id(x), at), id(x) not in stood
        self.kept = sorted((x for x in kept if x.files or x.wide and x.answer == NOT_MINE), key=place)
        for x in self.kept:
            x.done = bool(x.answer)
        out = set(report.places(NOT_MINE))   # but not what the owner took back
        untold = [i for i in report.follow if i in out] + [i for i in report.twins if i in report.sure]
        self.untold = {report.files[i]["path"] for i in untold} | self.untold.difference(
            here).intersection(p for x in self.kept for p in x.files)   # a file that is not here now can come back
        # what --exclude left out before is asked about once. When all of it is the owner's, the pattern says no more
        ours_now, once_out = set(stand.ours), set(report.was_out.values())
        self.settled_out = once_out - {p for i, p in report.was_out.items() if i not in ours_now}


def _folder(path: str) -> str:
    return path.rpartition("/")[0]


def _by_itself(report: Report, line: Line) -> bool:
    """Whether an answer is about its files by themselves, and not about the folder that they lie in: by what they say,
    or as there is one alone, with its copies and the places where it lay."""
    return line.kind in ITSELF or 1 == len({sha for sha, _ in line.entry.files.values()} if line.entry else {
        report.files[i]["sha256"] for i in line.at})


def _that_count(lines: Iterable[Line]) -> dict[int, Line]:
    """By the place of each file, the question whose answer counts for it. One about copies is asked last. Of two such,
    it is the one of this run."""
    out: dict[int, tuple[tuple[bool, bool, int], Line]] = {}
    for x in lines:
        rank = x.kind == "copy", not x.before, _CARE[x.answer or ""]
        for i in x.at:
            if i not in out or rank > out[i][0]:
                out[i] = rank, x
    return {i: x for i, (_, x) in out.items()}


def _spoken(some: Iterable[Kept]) -> set[tuple[str, str]]:
    """What the owner said in these entries: of which bytes, and what."""
    return {(x.about_bytes(p), x.answer) for x in some if not x.unasked for p in x.files}


def _of_others_now(x: Kept, put: dict[str, tuple[str, str]], said: set[tuple[str, str]]) -> dict[
        str, tuple[str, frozenset[str]]]:
    """Of an entry, what the owner said of files at whose paths others lie by now. It goes on for their bytes, as these
    can lie elsewhere, or come back. ``put``: by its path, what lies there now, and what was spoken of there. ``said``:
    what has an entry already (_spoken)."""
    return {} if x.unasked else {p: (a, words) for p, (_, words) in x.files.items() if p in put and (
        a := x.about_bytes(p)) not in put[p] and (a, x.answer) not in said and words.isdisjoint((NEVER, TWIN, OVER))}


def _typed_folders(report: Report) -> tuple[str, ...]:
    """The folders that the owner left out by their names at the last question: with what is away from them."""
    return tuple(f"{x.what}/" for x in report.lines if x.typed)


def _label(x: Kept, here: Container[str]) -> None:
    """Say of an entry what it holds, as whoever changes an answer there has to see what it is about. ``here``: the
    paths of this release."""
    there = [p for p in x.files if p in here and p not in x.away]
    n = len(x.files) - len(there)
    if not there:
        earlier = EARLIER * (n == 1 and not x.files.keys().isdisjoint(here))   # another file lies there now
        x.about = f"not in this version: {earlier}{_named(x, x.files)}" if n else _named(x, ()) + \
            ": what comes there later"
        return
    if not x.about:
        x.about = "settled by a name: " * any(OVER in x.files[p][1] for p in there) + _named(x, there)
    x.about += f", and {n:,} that {'is' if n == 1 else 'are'} not in this version" if n else ""


def _named(x: Kept, paths: Iterable[str]) -> str:
    """What to call an entry that no question of this release is about, by what is left in it: whoever changes an answer
    there takes it for what it is called."""
    some = list(paths)
    if len(some) == 1:
        return hints.short(some[0], 200)
    return f"{hints.short(x.what, 160)}: {first_names(some)}" if some else hints.short(x.what, 200)


def _about(report: Report, line: Line) -> str:
    """What to call a question in the answers file: as it is shown, with the names of its first files where that says
    only how many they are."""
    head, shown = describe(report, line)
    if line.kind == REST and len(line.at) > 1:
        return f"{head}: {', '.join(shown[:12])}"
    if line.kind == "folder" and 1 < len(line.at) < report.held[line.what] and not _elsewhere(report, line):
        return f"{head}: {first_names([report.files[i]['path'] for i in line.at])}"   # there can be more about it
    return head


def first_names(paths: list[str]) -> str:
    """The names of the first of some files, in words."""
    names = [hints.tidy(p.rpartition("/")[2], 60) for p in paths[:3]]
    return ", ".join(names) + (f" and {len(paths) - 3:,} more" if len(paths) > 3 else "")


def _called(path: str) -> str:
    """What an answers file keeps of a file's name that the owner has seen: enough to tell a new one in its folder. With
    4 digits, one new file in 65 would go unnoticed in a folder of a thousand. With 6 it is one in 16,000."""
    return sha256_hex(written(path.rpartition("/")[2]))[:NAME]


def last_and_said(value: str) -> tuple[str, str]:
    """What the file keeps of a well-known part: the start of the hash of what lay there last, and of what the owner
    spoke of, which can be another version."""
    last, _, said = value.partition(SPOKE)
    return last, said or last


def _word(why: Why) -> str:
    kind, what = why
    return f"{kind}: " + (hints.name_key(what) if kind in NAMED else "" if kind == "others" else what)


def _knowing(words: frozenset[str], ours: Ours) -> frozenset[str]:
    """What points at a file, for whoever answers about it with these names as theirs."""
    named = {w for w in words if (x := w.partition(": "))[0] in (*NAMED, "signer") and x[2] in ours}
    return (words - named - {OVER, TWIN, NEVER, ONCE}) | (
        {YOU_TOO} if any(w.startswith("names: ") for w in named) else set())


def _words_of(e: dict[str, Any], ours: Ours, packages: frozenset[str]) -> frozenset[str]:
    """What points at a file, as an answers file keeps it, and whether it names the owner."""
    return frozenset(map(_word, why_of(e, ours, packages))) | ({YOU_TOO} if _names_ours(e, ours) else set())


def _question(x: dict[str, Any], files: Any, path: Path, ours: Ours, old: bool = False) -> list[Kept]:
    """One answer of the file, read back with its files: each with its hash, and the places of its reasons in "why".
    Files that the last version did not hold were not in what the owner read beside it. So they take no new answer, and
    come back as an entry of their own (0.7.10). ``ours``: the names that the file says are theirs. ``old``: whether
    0.7.9 wrote it, which noted only of a "mine" that it had taken it over. So any other answer in it counts as one
    from before, but for one that stands where such a "mine" stood."""
    odd = AnswersError(f"{path}: a question needs its kind, what and why, and its files, as they were written")
    if not all(isinstance(x.get(k), str) for k in ("kind", "what")) or not isinstance(files, dict) \
            or not isinstance(x.get("why"), list) or not all(isinstance(w, str) for w in x["why"]):
        raise odd
    about = hints.tidy(str(x.get("about") or x["what"] or x["kind"]))
    _only(x, {"id", "about", "answer", "kind", "what", "why", "not_mine_covers_new_files", "open_first", "opened",
              "unasked", "waits_with_others", "done"}, path, f"the question about {about}")
    answer = _answer(x.get("answer"), path, about, (*ANSWERS, OPEN_IT))
    # who writes an answer there, beside files that waited with others or were left out with them, has answered
    unasked = x.get("unasked") is True and answer == NOT_MINE or x.get("waits_with_others") is True and not answer
    done = bool(answer) and (x.get("done") == _DONE[answer] or old and answer != MINE and "done" not in x)
    out = Kept(x["kind"], x["what"], answer, x.get("not_mine_covers_new_files") is True,
               about=str(x.get("about") or ""), done=done, many=x.get("open_first") is True,
               opened=x.get("opened") is True, unasked=unasked, fresh=bool(answer) and not done)
    if not x["id"].startswith(out.mark + "-"):
        raise AnswersError(f"{path}: the question about {about} has the id of another one, so its files are not known. "
                           "Change the answers alone, and leave the ids as they were written")
    for p, v in files.items():
        both, *at = v.removeprefix(AWAY).removeprefix(AWAY).split(" ") if isinstance(v, str) else ("", "")
        got = re.fullmatch(rf"([0-9a-f]{{1,64}})(?:{SPOKE}([0-9a-f]{{1,64}}))?", both)
        if not got or not all(n.isdecimal() and int(n) < len(x["why"]) for n in at):
            raise odd
        out.files[p] = got[1], frozenset(x["why"][int(n)] for n in at)
        if got[2]:
            out.asked[p] = got[2]
        if v.startswith(AWAY):
            out.away.add(p)
        if v.startswith(AWAY + AWAY):
            out.past.add(p)
    more: list[Kept] = []
    was = next((said for said, mark in _DONE.items() if x.get("done") == mark), "")
    out.was, out.was_unasked = was * out.fresh, x.get("unasked") is True or x.get("waits_with_others") is True
    if out.fresh and out.away and len(out.away) < len(out.files):
        now = {v[0] for p, v in out.files.items() if p not in out.away}
        there = {p: v for p, v in out.files.items() if p in out.away and v[0] not in now}
        # what was theirs, and may be no more, is asked about when it comes back. A "not mine" that covers what comes
        # there later covers these too, but for such ones
        if there and not (out.wide and answer == NOT_MINE and was != MINE):
            if was == MINE:
                there = {p: (sha, words | {ONCE}) for p, (sha, words) in there.items()}
            more = [Kept(out.kind, out.what, "" if was == MINE else was, files=there, about=_named(out, there),
                         done=was not in ("", MINE), opened=out.opened, unasked=out.was_unasked, away=set(there),
                         past=out.past & there.keys(), asked={p: a for p, a in out.asked.items() if p in there})]
        out = out.some({p: v for p, v in out.files.items() if p not in there}, about=out.about)
    cut = out.apart
    said = {w.partition(": ")[::2] for p, (_, words) in out.files.items() if p not in cut for w in words}
    left = {(kind, who) for kind, who in said if kind in NAMED and who not in ours}   # names said to be theirs since
    people = {who for kind, who in left if kind != "licence"}
    many = out.many and (left == {x for x in said if x[0] in NAMED} or len({who for _, who in left}) > FEW_NAMES)
    if out.answer == MINE and not out.done and out.kind not in LATER and len(out.files) > 1 and (
            len(people) > FEW_NAMES or many):
        raise AnswersError(f"{path}: the files of {about} name more than {FEW_NAMES} people or companies, so they "
                           "cannot be kept in one go. Answer \"open\" there and run the command again, to get them in "
                           "smaller pieces")
    return [out, *more]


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


def answered(report: Report, paths: set[str], what: str) -> None:
    """The owner said of these files, by their paths, that they are not theirs, whatever was said of them before."""
    at = [i for i, e in enumerate(report.files) if e["path"] in paths]
    _take(report, set(at))
    report.lines.append(Line("files", what, at, Counter(), answer=NOT_MINE))


def answers_places(project: Path) -> tuple[Path, Path | None, list[Path]]:
    """Where the answers for a project are kept: beside its folder, so that a build that empties the folder leaves them,
    and nobody ships them. In the folder when that is a checkout, so that they are kept with the source. In Grantstamp's
    own folder when nothing can be written there. A folder can become a checkout later, so where there is no file yet,
    one in another of these places counts (0.7.10). Returns the file, where it belongs when that is another place, and
    other files that are not read."""
    def usable(p: Path) -> bool:
        try:
            return len(os.fsencode(p.name)) < 250 and (p.exists() or os.access(p.parent, os.W_OK))
        except OSError:   # a name too long for this disk
            return False
    root = project.resolve()
    inside = [root / ANSWERS_SUFFIX] if root.is_dir() else []
    beside = [root.with_name(root.name + ANSWERS_SUFFIX)] if root.name else []
    first = inside if inside and any((root / x).exists() for x in (".git", ".hg", ".svn")) else beside
    digest = digest_json(written(str(root)).decode())[:12]
    own = home_dir() / "answers" / f"{hints.tidy(root.name[:40]) or 'root'}-{digest}{ANSWERS_SUFFIX}"
    right = next(filter(usable, first), own)
    there = [p for p in dict.fromkeys([right, *inside, *beside, own]) if usable(p) and p.is_file()]
    if not there:
        right.parent.mkdir(parents=True, exist_ok=True)
        return right, None, []
    return there[0], right if there[0] != right else None, there[1:]


def answers_path(project: Path) -> Path:
    """The file that holds the answers for a project, or will."""
    return answers_places(project)[0]


# ---------------------------------------------------------------- what a registration takes from it
@dataclass
class Standing:
    """What becomes of each file: the places of those to register, of those that are someone else's, and of those left
    out for now."""

    ours: list[int]
    theirs: list[int]
    later: list[int]
    near: dict[int, str] = field(default_factory=dict)   # of the last, those that only lie beside others, and where


def _with_their_files(report: Report, theirs: set[int], later: set[int]) -> None:
    """Put what a tool made from a file, or keeps for a folder, where that is: the owner's when something in the folder
    is, somebody else's when all of it is, and otherwise left out for now."""
    if not report.tied:
        return
    at = {e["path"]: i for i, e in enumerate(report.files)}
    held: dict[str, set[str]] = defaultdict(set)   # what becomes of the files in such a folder
    folders = {main for main in report.tied.values() if main not in at}
    for i, inside in enumerate(report.inside):
        for d in folders.intersection(inside) if i not in report.tied else ():
            held[d].add("theirs" if i in theirs else "later" if i in later else "ours")
    for i, main in report.tied.items():
        m = at.get(main)
        some = held.get(main) or ({"theirs"} if main in report.parts else {"ours"})
        now = ("ours" if "ours" in some else "later" if "later" in some else "theirs") if m is None else (
            "theirs" if m in theirs else "later" if m in later else "ours")
        for where, name in ((theirs, "theirs"), (later, "later")):
            (where.add if now == name else where.discard)(i)


def settled(report: Report) -> Standing:
    """What the answers so far come to. A file is someone else's when the owner said so, or when another publisher's
    signature does. The same bytes as in a file that is left out for now are left out with it, and so is what lies with
    such files in a library's folder. What a tool made from a file goes with it. And an archive holds the bytes of its
    files, so one with nothing of the owner's in it is not the owner's either."""
    files, theirs = report.files, set(report.places(NOT_MINE)) | report.aside
    later = (set(report.places(NOT_SURE)) | {i for x in report.open for i in x.at}) - theirs
    near: dict[int, str] = {}
    if later:
        # but a later version of a kept file counts as the bytes that it is, as nobody spoke of those
        kept = {*report.places(MINE), *report.sure}
        fixed = theirs | report.made | {i for x in report.lines if x.answer == MINE and not x.before for i in x.at} | (
            kept - report.older.keys())
        # and what they signed for as it is waits for no copy that nobody answered about, but for one that they doubt
        doubt = {files[i]["sha256"] for x in report.lines if x.said == NOT_SURE for i in x.at}
        fixed |= {i for i in report.same if files[i]["sha256"] not in doubt}
        # which says nothing of their copies, as long as nobody answered
        unseen = {i for x in report.lines if x.kind == REST and not x.said for i in x.at}
        same = {files[i]["sha256"] for i in later - unseen if report.asks(i) and i not in report.tied}
        later |= {i for i, e in enumerate(files) if e["sha256"] in same} - fixed
        fixed |= report.same | kept   # what the owner kept or signed stays, whatever lies beside it
        if shelves := _libraries(report, NOT_SURE, None):
            near = {i: d for i, inside in enumerate(report.inside) if i not in fixed and i not in later
                    and (d := next((d for d in inside if d in shelves), ""))}
            # and copies of those, but for what a tool made, which goes with its file alone
            twins = {files[i]["sha256"]: d for i, d in near.items() if report.asks(i) and i not in report.tied}
            near = {i: d for i, e in enumerate(files) if i not in fixed and i not in later
                    and (d := near.get(i) or twins.get(e["sha256"], ""))}
            later |= near.keys()
    _with_their_files(report, theirs, later)
    for i, inner in report.wraps.items():
        if i not in report.aside:
            theirs.discard(i)
            later.discard(i)
            if all(k in theirs or k in later for k in inner):
                (theirs if all(k in theirs for k in inner) else later).add(i)
    _with_their_files(report, theirs, later)   # one of an archive too
    return Standing([i for i in range(len(files)) if i not in theirs and i not in later], sorted(theirs), sorted(later),
                    {i: d for i, d in near.items() if i in later})


def shipped(claimed: Iterable[dict[str, Any]], theirs: Iterable[dict[str, Any]]) -> list[str]:
    """What a stamp lists as shipped and not claimed: each file's SHA-256 and nothing else, once. Not the smaller files,
    which are never copies in a check, and not the bytes that the owner claims in another file."""
    own = {e["sha256"] for e in claimed}
    return sorted({e["sha256"] for e in theirs if e["size"] >= COPY} - own)


def document(report: Report, answers: Answers, claimed: str) -> dict[str, Any]:
    """The report as the owner keeps it, with the answers. ``claimed``: the digest of the list of files registered. The
    salt is random, so that nobody can guess at what the report says and test the guess with its public digest. A
    "mine" that another answer about the same files has ended is not in it, nor a copy that nobody was asked about."""
    ours, own = Ours(answers.ours), set(settled(report).ours) - report.tied.keys() - report.wraps.keys()
    last = own - {i for x in report.lines if x.kind == "copy" for i in x.at}   # as for copies, asked about last
    return {"format": REPORT_FORMAT, "generator": f"grantstamp-py/{__version__}", "made": now(), "files": claimed,
            "salt": secrets.token_hex(16), "account": list(answers.known),
            "names": {n: MINE if n in ours else answers.names.get(n, "") for n in report.names},
            "questions": [{"kind": x.kind, "what": x.what, "why": sorted(map(_word, x.why)), "answer": x.said,
                           "files": [[report.files[i]["path"], report.files[i]["sha256"]] for i in x.at]}
                          for x in report.lines if not x.implied and (x.answer != MINE or not (
                              own if x.kind == "copy" else last).isdisjoint(x.at))],
            "signed_by_others": {who: len(at) for who, at in report.signed.items()},
            "well_known_parts": {p: answers.about_parts.get(p, "") for p in sorted(
                {*report.parts, *(report.files[i]["path"] for i in report.made)})}}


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
