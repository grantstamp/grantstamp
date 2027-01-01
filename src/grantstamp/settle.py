# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The questions of the owner's report, asked at a terminal, and the report in words where nobody can be asked (0.7.9).

What a question says comes from grantstamp.report. Names and paths come from the project's files, so they are untrusted
text: they are cut and cleaned before they are shown.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from typing import Any, Callable, Iterable

from . import hints
from .report import (CLASH, FILES_SHOWN, MINE, NAMELESS, NOT_MINE, NOT_SURE, SHORT, Answers, Line, Ours, Report,
                     apart, by_reason, describe, first_names, in_folders, joined, kept_though, last_and_said, make,
                     part_of, settled, split, why_of)

Say = Callable[[str], None]
Ask = Callable[[str], "str | None"]   # a question, and the words typed. None when the input has ended
NAMES_SHOWN = 20
PARTS_SHOWN = 100
LINES_SHOWN = 40
LISTED = 8       # names of files in one sentence
CAME = 12        # files that say where something in them comes from, each in a line


class Stopped(Exception):
    """The owner stopped before every question had an answer. What was answered is kept."""


def count(n: int, what: str = "file") -> str:
    return f"{n:,} {what}" + ("" if n == 1 else "s")


def _none(got: str | None) -> bool:
    """Whether what was typed says that it is none of them. "q" stops, as at every other question."""
    if got is None or got.strip().lower() in ("q", "quit"):
        raise Stopped
    return got.strip().lower() in ("", "0", "n", "no", "none")


# ---------------------------------------------------------------- which names are the owner's
def ask_names(report: Report, answers: Answers, say: Say, ask: Ask) -> None:
    """Ask which of the names in the files are the owner, or people whom the owner acts for. Those shown and not chosen
    are kept as someone else's. A file that names nobody but them needs no question then. The choice is said back, since
    it settles many files, and so is "none of them", as pressing Enter once too often would say it."""
    new = list(answers.new_names(report).items())
    if not new:
        return
    say("The files name these people and companies. Which of them are you, or people that you act for, such as your "
        "team?\n" if len(new) > 1 or not answers.names else
        "The files name someone new. Is it you, or somebody that you act for?\n")
    shown = len(new) if len(new) <= NAMES_SHOWN + 5 else NAMES_SHOWN

    def where(name: str, at: list[int]) -> str:
        """Where a name stands: in the licence of a folder, or in a file."""
        key = hints.name_key(name)
        for i in at[:200]:
            local = report.files[i].get("local") or {}
            licence, made = local.get("licence") or {}, local.get("maker") or {}
            if key in map(hints.name_key, licence.get("names") or []):
                return "named in " + hints.short("/".join(p for p in (licence["of"], licence.get("in")) if p), 80)
            if key in map(hints.name_key, made.get("names") or []):
                return f"named in {hints.short(made['of'], 60)}/{hints.short(made['in'], 40)}"
        return hints.short(report.files[at[0]]["path"], 60) if len(at) <= 3 else ""

    def show(some: list[tuple[int, tuple[str, list[int]]]]) -> None:
        wide = max(len(hints.tidy(n)) for _, (n, _) in some)
        for k, (n, at) in some:
            say(f"  {k:4}  {hints.tidy(n):{min(wide, 48)}}  {count(len(at)):>12}   {where(n, at)}".rstrip())

    numbered = list(enumerate(new, 1))
    show(numbered[:shown])
    while True:
        left = len(new) - shown
        if left:
            most = len(new[shown][1])
            say(f"\n  and {left:,} more, in {count(most)}" + (
                f"{' or fewer' * (most > 1)} each. Type all to see them." if left > 1 else ". Type all to see it."))
        got = ask("\nType their numbers, such as 1 3, or press Enter if none is: ")
        none = _none(got)
        if left and got.strip().lower() == "all":
            show(numbered[shown:])
            shown = len(new)
            continue
        chosen: set[int] = set()
        for part in re.split(r"[,;]", got) if not none else ():
            some = _numbers(part, shown)
            if some is None:   # or a name itself
                some = {k for k, (n, _) in numbered[:shown] if hints.name_key(n) == hints.name_key(part)}
            if not some and part.strip():
                chosen = {0}
                break
            chosen |= some
        if 0 in chosen:
            say(f"Type numbers from 1 to {shown}, each by itself and with a space between them, or nothing.")
            continue
        if chosen:
            say("\nThese are you, or people that you act for. A file that names no other copyright holder is "
                "registered as yours:\n")
            show([x for x in numbered if x[0] in chosen])
            if not yes_or_no("\nIs that right? [y/n] ", ask):
                continue
        elif not any(n in report.ours for n in report.names):   # then every file with a name is asked about
            if not yes_or_no("\nSo none of the names in these files is you, or somebody that you act for? [y/n] ", ask):
                continue
        break
    for k, (n, _) in numbered[:shown]:
        answers.names[n] = MINE if k in chosen else NOT_MINE


def yes_or_no(question: str, ask: Ask) -> bool:
    """An answer that has to be given, y or n. "q" stops, as at every other question."""
    while True:
        got = ask(question)
        if got is None or got.strip().lower() in ("q", "quit"):
            raise Stopped
        if got.strip().lower() in ("y", "yes", "n", "no"):
            return got.strip().lower()[0] == "y"


def _numbers(text: str, most: int) -> set[int] | None:
    """The numbers in "1 3, 5", or None when it holds anything else, or a number that is not on the list. No range, so
    that nobody keeps a long list in one go."""
    words = [w for w in re.split(r"[\s,;]+", text.strip()) if w]
    if not all(re.fullmatch(r"\d{1,6}", w) and 1 <= int(w) <= most for w in words):
        return None
    return {int(w) for w in words}


# ---------------------------------------------------------------- the questions
KEYS = ("  m  mine, or I act for its owner     n  not mine, someone else's     u  not sure, leave it out for now\n"
        "  s  show the files                   o  open it, and answer in smaller pieces\n"
        "  b  back to the question before      x  leave out this and all that is left, for now\n"
        "  q  stop here, and keep the answers")
TAKEN = {MINE: "Kept as yours.", NOT_MINE: "Left out as not yours.", NOT_SURE: "Left out for now."}
NEW_TOO = {True: "Left out as not yours, and so is what comes there later.",    # where the answer is about a folder
           False: "Left out as not yours, and so is any new file with the same reason."}


def show_line(report: Report, line: Line, say: Say) -> None:
    head, said = describe(report, line)
    say(head)
    for text in said:
        say("    " + text)


def ask_lines(report: Report, answers: Answers, say: Say, ask: Ask, save: Callable[[], None],
              told: bool = False) -> None:
    """Ask each question that is open. A question can be opened up, and then its pieces are asked about. ``told``:
    whether the keys were shown before."""
    todo = deque(report.open)
    # what there was before each answer, and before each question that was opened: the lines, what was still to be
    # asked, and whether that was an answer
    done: list[tuple[list[Line], list[Line], bool]] = []
    later = told   # these questions follow from the answers to others
    while todo:
        line = todo.popleft()
        lines, left = list(report.lines), [line, *todo]
        answered = sum(answer for _, _, answer in done)
        say(f"\n{answered + 1} of {answered + 1 + len(todo)}")
        show_line(report, line, say)
        if not told:
            say("\n" + KEYS)
            told = True
        some: list[int] = []
        while True:
            got = ask("\nWhose is it? [m n u s o b x q] ")
            if got is None:
                raise Stopped
            key = got.strip().lower()
            if key in ("m", "mine"):
                some = apart(report, line)   # one "mine" does not cover them
                kept = part_of(report, line, some) if some else line
                if kept.mixed:
                    say("These files name more than three people or companies, so they cannot be kept in one go. "
                        "Type o to answer in smaller pieces.")
                    continue
                if some:
                    more, at = by_reason(report, some), report.lines.index(line)
                    report.lines[at:at + 1] = [kept, *more]
                    todo.extendleft(reversed(more))
                    line = kept
                line.answer = MINE
            elif key in ("n", "not mine"):
                line.answer = NOT_MINE
            elif key in ("u", "not sure"):
                line.answer = NOT_SURE
            elif key == "s":
                for i in line.at[:FILES_SHOWN]:
                    say("    " + hints.short(report.files[i]["path"], 160))
                if len(line.at) > FILES_SHOWN:
                    say(f"    and {count(len(line.at) - FILES_SHOWN)} more. Open the question to see them in parts.")
                continue
            elif key == "o":
                pieces = split(report, line) if len(line.at) > 1 else []
                for x in pieces:
                    x.opened = True   # and open again at the next run, if some of them stay without an answer
                if len(pieces) < 2:
                    say("There is nothing to open: it is one file." if len(line.at) == 1 else
                        "There is nothing smaller in it to ask about.")
                    continue
                report.lines[report.lines.index(line):report.lines.index(line) + 1] = pieces
                todo.extendleft(reversed(pieces))
                done.append((lines, left, False))
                break
            elif key == "b":
                if not done:
                    say(("An earlier answer" if later else "This is the first question. What you said of the names")
                        + " can be changed in the answers file, once you stop here.")
                    continue
                report.lines, left, _ = done.pop()   # one that was opened is closed again
                left[0].answer = None
                todo = deque(left)
                save()
                break
            elif key == "x":
                leave_out([line, *todo])
                todo.clear()
            elif key in ("q", "quit"):
                raise Stopped
            else:
                say(KEYS)
                continue
            say("    " + (NEW_TOO[line.kind == "folder"] if line.wide and line.answer == NOT_MINE else
                          TAKEN[line.answer]) + (
                f" But not {count(len(some))} there that {'points' if len(some) == 1 else 'point'} at somebody else by "
                f"{'itself' if len(some) == 1 else 'themselves'}. {'It comes' if len(some) == 1 else 'They come'} next."
                if some and line.answer == MINE else ""))
            done.append((lines, left, True))
            save()
            break


def ask_yours(paths: list[str], say: Say, ask: Ask, all_the_same: bool = True,
              keep: Callable[[int, bool], None] = lambda k, yes: None) -> dict[int, bool]:
    """Whether files are the owner's: all of them, or each by itself. The answers by the places in the list. With
    ``all_the_same``, somebody registered them first. Without it, Enter leaves a file without an answer (0.7.10).
    ``keep``: takes each answer that is given one by one, as the next question can be where they stop."""
    many = len(paths) > 1
    keys = "y n, s to see all, o for one by one" if many else "y/n" if all_the_same else "y n"
    if all_the_same:
        text = f"{'Are they' if many else 'Is it'} yours all the same? Then you can open a case about that stamp. "
    else:
        text, keys = f"{'Are they' if many else 'Is it'} yours? ", keys + ", Enter to leave it for now"
    while True:
        got = ask(f"\n{text}[{keys}] ")
        key = (got or "").strip().lower()
        if got is None or key in ("q", "quit"):
            raise Stopped
        if key in ("y", "yes", "n", "no"):
            return dict.fromkeys(range(len(paths)), key[0] == "y")
        if not key and not all_the_same:
            return {}
        if many and key == "s":
            for p in paths:
                say("    " + hints.short(p, 160))
        elif many and key == "o":
            out = {}
            for k, p in enumerate(paths):
                say(f"\n{k + 1} of {len(paths)}: {hints.short(p, 160)}")
                for yes in ask_yours([p], say, ask, all_the_same).values():
                    out[k] = yes
                    keep(k, yes)
            return out


# ---------------------------------------------------------------- what is about to be signed
MEDIA = {"picture": "png jpg jpeg gif bmp tga dds psd kra xcf webp svg ico icns hdr exr tif tiff",
         "sound": "wav ogg mp3 flac opus m4a aif aiff mid midi xm it mod s3m sf2 bank wem",
         "video": "mp4 webm mkv avi mov ogv bik usm",
         "model": "fbx obj blend dae gltf glb 3ds md2 md3 md5mesh max ma mb stl ply usd usdz onnx gguf safetensors pt "
                  "pdmodel pdiparams"}
_MEDIA = {ending: what for what, endings in MEDIA.items() for ending in endings.split()}
_PACKED = tuple(f".{ending}" for ending in "gz tgz bz2 tbz2 xz txz zst lzma lz4 7z rar cab iso".split())


def _by_what(report: Report, claimed: set[int]) -> tuple[list[int], list[int], list[int], list[int]]:
    """The files to register that name the owner, those that the owner said are theirs, those in which no copyright
    holder was found, and those that name somebody else, about which there was no question: what a tool made from
    another file, and a well-known part that the owner took back. An archive goes with what is in it."""
    def names(i: int) -> list[str]:
        return (report.files[i].get("local") or {}).get("names") or []
    said = claimed.intersection(report.places(MINE))
    named = {i for i in claimed - said if any(n in report.ours for n in names(i))}
    for some in (said, named):
        some |= {i for i, inner in report.wraps.items() if i in claimed - said and not some.isdisjoint(inner)}
    silent = claimed - said - named
    others = {i for i in silent if names(i)}
    return sorted(named - said), sorted(said), sorted(silent - others), sorted(others)


def about_to_claim(report: Report, claimed: set[int], signs: bool = True, asks: bool = False) -> list[str]:
    """What a registration will sign for, in words: how much, and why it is taken for the owner's. What the owner kept
    although something points elsewhere, and how much is of a kind that hardly ever names anybody, as pictures and
    sounds. And whom the licences at the top of the project name beside the owner, as that of a fork does. Without
    ``signs``, what one would sign for. ``asks``: a person is asked next, and can take something out there."""
    drop = "type its name below to leave it out." if asks else "you can leave out with --exclude."
    named, said_so, silent, others = _by_what(report, claimed)
    parts = [f"{len(named):,} name{'s' * (len(named) == 1)} you" if named else "",
             f"{len(said_so):,} {'is' if len(said_so) == 1 else 'are'} yours as you said" if said_so else "",
             f"{len(others):,} name{'s' * (len(others) == 1)} somebody else" if others else "",
             f"in {len(silent):,} no copyright holder was found" if silent else ""]
    parts = [p for p in parts if p]
    none = f". No copyright holder was found in {'it' if len(silent) == 1 else 'any of them'}."
    out = [f"{count(len(claimed))} " + ("will be registered as yours, with your signature" if signs else
                                        "would be registered as yours")
           + (f": {', '.join(parts[:-1])} and {parts[-1]}." if len(parts) > 1 else none if silent else
              f": {parts[0]}." if parts else ".")]
    kept = [x if claimed.issuperset(x.at) else part_of(report, x, set(x.at) - claimed) for x in kept_though(report)]
    named_there = {i for x in kept if x.kind != "copy" for i in x.at}   # a question about a copy asks about them again
    kept = [x for x in (part_of(report, x, named_there) if x.kind == "copy" else x for x in kept) if x.at]
    if kept:
        out.append("You said that these are yours, though something in them or around them points elsewhere:")
        out += ["  " + _kept(report, x) for x in kept[:LISTED]]
        out += [f"  and {count(len(kept) - LISTED, 'more answer')}"] if len(kept) > LISTED else []
    asked = {i for x in kept for i in x.at}
    if others:
        out.append("This one names somebody else:" if len(others) == 1 else "These name somebody else:")
        out += ["  " + _names_others(report, i) for i in others[:LISTED]]
        out += [f"  and {count(len(others) - LISTED, 'more file')}"] if len(others) > LISTED else []
    if len(silent) > FILES_SHOWN and len(most := _mostly([report.files[i]["path"] for i in silent])) > 1:
        out.append(f"Of those with no holder, {joined(most)}.")
    out += from_elsewhere(report, [*silent, *others, *said_so, *named], asks)
    kinds: Counter[str] = Counter()
    where: Counter[str] = Counter()
    for i in claimed - asked:
        e = report.files[i]
        what = _MEDIA.get(e["path"].rpartition(".")[2].lower())
        if what and not (e.get("local") or {}).get("names"):
            kinds[what] += 1
            where["/".join(e["path"].split("/")[:-1][:3])] += 1
    if kinds:
        said = joined([count(n, what) for what, n in kinds.most_common()])
        most = where.most_common(3 if len(where) > 4 else 4)
        top = [f"{n:,} in {hints.short(folder, 100) + '/' if folder else 'the top folder'}" for folder, n in most]
        if len(where) > len(most):
            top.append(f"{sum(where.values()) - sum(n for _, n in most):,} in {len(where) - len(most):,} more folders")
        out.append(f"Among {'the ' + count(len(claimed)) if len(claimed) > 1 else 'them'} "
                   f"{'is' if sum(kinds.values()) == 1 else 'are'} {said}"
                   + (f": {', '.join(top[:-1])} and {top[-1]}" if len(top) > 1 else "")
                   + f". What you did not make, {drop}")
    credits = sorted((report.files[i]["path"] for i in claimed if hints.is_credits(report.files[i]["path"])),
                     key=lambda p: (p.count("/"), p))[:3]
    if credits and (kinds or silent):
        out.append(f"{joined([hints.short(p, 100) for p in credits])} may say who made some of them, so look into "
                   f"{'it' if len(credits) == 1 else 'them'} first.")
    by = _by_authors(report, silent)
    if by:
        authors = Counter(n for _, who in by for n in who)
        more = f" and {len(authors) - LISTED:,} more" if len(authors) > LISTED else ""
        out.append(f"{count(len(by))} give{'s' * (len(by) == 1)} an author, and no copyright holder: "
                   + ", ".join(f"{who} ({k:,})" for who, k in authors.most_common(LISTED)) + f"{more}."
                   + (" Type s to see which, or an author's name to leave their files out." if asks else ""))
    shut = [i for i in sorted(claimed - asked) if i not in report.wraps and report.files[i]["size"] and (
        report.files[i].get("kind") in ("zip", "tar") or report.files[i]["path"].lower().endswith(_PACKED))]
    if shut:
        out.append(f"{count(len(shut), 'archive')} among them {'is' if len(shut) == 1 else 'are'} not opened here, so "
                   f"nobody asked about what is in {'it' if len(shut) == 1 else 'them'}: {_named(report, shut)}.")
    beside: dict[str, str] = {}
    for i in claimed:
        licence = (report.files[i].get("local") or {}).get("licence") or {}
        if licence and not licence.get("of"):
            some = (*(licence["names"] if report.ours.among(licence["names"]) else ()), *(licence.get("also") or ()))
            beside.update((hints.name_key(n), n) for n in some if n not in report.ours)
    if beside:
        who = [hints.tidy(n) for n in beside.values()]
        who = joined(who[:LISTED] + [f"{len(who) - LISTED:,} more"] * (len(who) > LISTED))
        out.append(f"The licences at the top of the project also name {who}. A file that is all theirs is not yours "
                   "to claim: " + ("type its name below." if asks else "leave such files out with --exclude."))
    return out


def not_yet(report: Report, late: set[int], asks: bool) -> str:
    """The files that waited with others, and are the owner's by an answer that came after the registry was asked about
    the rest, in words. ``asks``: a person is asked next, and can stop there."""
    one = len(late) == 1
    return (f"{count(len(late))} that waited with others {'is' if one else 'are'} yours now, and not in this "
            f"registration: {_named(report, sorted(late))}. " + (
                f"To register {'it' if one else 'them'} too, press Enter here and run the same command again." if asks
                else f"The next release has {'it' if one else 'them'}."))


def elsewhere(report: Report, at: Iterable[int]) -> list[tuple[str, str]]:
    """The files that say that something in them comes from elsewhere, each with the line that says so."""
    return [(e["path"], said) for e in (report.files[i] for i in at) if (
        said := (e.get("local") or {}).get("from"))]


def _by_authors(report: Report, at: Iterable[int]) -> list[tuple[str, list[str]]]:
    """The files that give an author beside the owner, with whom they give. Not those that say that something in them
    comes from elsewhere, as these are told of by that."""
    some = ((e["path"], e.get("local") or {}) for e in (report.files[i] for i in at))
    return [(path, who) for path, said in some if not said.get("from") and (
        who := [hints.tidy(n) for n in said.get("author") or () if n not in report.ours])]


def of_name(report: Report, at: list[int], name: str) -> list[int]:
    """Which of these files name somebody who is called so and is not the owner, as a holder or an author. By their
    places in the list."""
    key = hints.name_key(name)
    said = [report.files[i].get("local") or {} for i in at]
    return [k for k, x in enumerate(said) if key and any(
        hints.name_key(n) == key and n not in report.ours for n in (*(x.get("names") or ()), *(x.get("author") or ())))]


def _by_line(some: list[tuple[str, str]]) -> list[tuple[list[str], str]]:
    """Such files put together by what they say, as a project can have the same line at the top of all its files."""
    out: dict[str, tuple[list[str], str]] = {}
    for path, said in some:
        out.setdefault(said.casefold().rstrip(" ."), ([], said))[0].append(path)
    return list(out.values())


def from_elsewhere(report: Report, at: list[int], asks: bool = False) -> list[str]:
    """Those files, in at most twelve lines, each line that they have in common once, and where to see the others."""
    some = elsewhere(report, at)
    if not some:
        return []
    say, them = ("says", "it") if len(some) == 1 else ("say", "them")
    lines = _by_line(some)
    left = sum(len(paths) for paths, _ in lines[CAME:])
    return [f"{count(len(some))} {say} that something in {them} comes from elsewhere:",
            *(f"  {count(len(paths)) + ', such as ' if len(paths) > 1 else ''}{hints.short(paths[0], 100)}: {said}"
              for paths, said in lines[:CAME]),
            *([f"  and {count(left, 'more file')}. " + (
                "Type s to see all of them first." if asks else "`grantstamp report --json` lists them all.")]
              if left else [])]


def _names_others(report: Report, i: int) -> str:
    """A file that names somebody else and is registered without a question about it, in a line: whom, and why."""
    e = report.files[i]
    who = [hints.tidy(n) for n in e["local"]["names"]]
    why = f"A tool made it from {hints.short(report.tied[i], 100)}, so it goes with that" if i in report.tied else \
        "You said that you made it" if i in report.made else ""
    return f"{hints.short(e['path'], 100)}, with the name{'s' * (len(who) > 1)} of " + joined(
        who[:3] + [f"{len(who) - 3:,} more"] * (len(who) > 3)) + "." + f" {why}." * bool(why)


def _kept(report: Report, line: Line) -> str:
    """What the owner kept with one answer, in a line: with the names of the files, where the answer is about some of a
    folder, and with whom they name."""
    head = describe(report, line)[0]
    if line.kind == "folder" and 1 < len(line.at) < report.held[line.what]:
        head += ": " + first_names([report.files[i]["path"] for i in line.at])
    who = [w for (k, w), _ in line.why.most_common() if k in ("names", "licence", "maker")]
    return head + (f", with the name{'s' * (len(who) > 1)} of " + ", ".join(hints.tidy(w) for w in who[:3])
                   + (f" and {len(who) - 3:,} more" if len(who) > 3 else "") if who else "")


def _mostly(paths: list[str], most: int = 4) -> list[str]:
    """Where most of some files lie, in words, by the outermost folders: a few of them, and how many lie elsewhere."""
    top = Counter(p.partition("/")[0] + "/" if "/" in p else "" for p in paths).most_common()
    some = [f"{n:,} {'are ' * (not k)}in {hints.short(d, 80) or 'the top folder'}"
            for k, (d, n) in enumerate(top[:most])]
    return some + [f"{sum(n for _, n in top[most:]):,} elsewhere"] * (len(top) > most)


def files_to_show(report: Report, claimed: set[int], folder: str = "", among: set[int] | None = None) -> list[str]:
    """The files to register, in lines, for the owner to look through: first those that say that something in them comes
    from elsewhere, or give an author, and then all, those in which no copyright holder was found before the others.
    Many are shown by their folders. ``folder``: only what lies in it, by its name. ``among``: only these, each by
    itself."""
    named, said, silent, others = _by_what(report, claimed)

    def shown(some: list[int]) -> list[int]:
        return [i for i in some if (among is None or i in among) and (
            not folder or (p := report.files[i]["path"]) == folder or p.startswith((f"{folder}/", f"{folder}!")))]
    out: list[str] = []
    came = elsewhere(report, shown([*silent, *others, *said, *named]))
    by = [(path, joined(who)) for path, who in _by_authors(report, shown(silent))]
    for some, one, many, which in (
            (came, "says that something in it comes from elsewhere", "say that something in them comes from elsewhere",
             "which say"), (by, "gives an author, and no copyright holder", "give an author, and no copyright holder",
                            "which give")):
        out += ["", f"{count(len(some))} that {one if len(some) == 1 else many}:"] if some else []
        for paths, line in _by_line(some):
            if len(paths) > LISTED:
                out += [f"    {count(len(paths))}, {which}: {line}",
                        *("        " + hints.short(p, 156) for p in in_folders(paths, folder))]
            else:
                out += [f"    {hints.short(p, 160)}: {line}" for p in paths]
    for one, many, some in ((NAMELESS, NAMELESS, silent),
                            ("that names somebody else", "that name somebody else", others),
                            ("that is yours as you said", "that are yours as you said", said),
                            ("that names you", "that name you", named)):
        paths = [report.files[i]["path"] for i in shown(some)]
        if paths:
            out += ["", f"{count(len(paths))} {many if len(paths) > 1 else one}:"]
            out += ["    " + hints.short(p, 160) for p in (
                in_folders(paths, folder, len(paths)) if among is None else sorted(paths))]
    return out


def stay(report: Report, at: set[int]) -> dict[int, str]:
    """Of some files that the owner leaves out, those that stay all the same: what a tool made from a file goes with
    that file, which is not among them. Each with the path of that file."""
    paths = {report.files[i]["path"] for i in at}
    return {i: main for i in sorted(at) if (main := report.tied.get(i)) is not None and main not in paths}


def take_out(report: Report, answers: Answers, at: list[int], called: str, folders: set[str]) -> str:
    """Leave out files that the owner named at the last question, as not theirs. ``folders``: those that are called so.
    An answer about a folder covers what is new in it, also when only its name was typed, and what the owner had kept in
    it that is away. Returns how many files go, with what a tool made from them, and which they are or where they lie,
    in words."""
    stand = settled(report)
    before = set(stand.ours)
    # an archive is what is in it
    gone = {k for i in at for k in report.wraps.get(i, [i]) if k in before} - report.wraps.keys()
    lined = {i for x in report.lines for i in x.at}   # with what waits there for others' answers
    gone |= {i for i in stand.later if i not in lined and i not in report.wraps
             and not folders.isdisjoint(report.inside[i])}
    for x in report.lines:
        if x.answer == MINE:
            x.at = [i for i in x.at if i not in gone]
    report.lines = [x for x in report.lines if x.at]
    groups: dict[str, list[int]] = {}
    for i in sorted(gone):
        groups.setdefault(next((d for d in report.inside[i] if d in folders), ""), []).append(i)
    for d, some in groups.items():
        what = d or (called if len(some) > 1 else report.files[some[0]]["path"])
        report.lines.append(Line("folder" if d else "files", what, some, Counter(), wide=bool(d), answer=NOT_MINE,
                                 typed=bool(d)))
    for i in gone & report.made | {i for i in gone if report.files[i]["path"] in answers.own_parts}:
        path = report.files[i]["path"]   # a well-known part that the owner had taken back
        answers.parts[path] = NOT_MINE
        answers.own_parts.discard(path)
    here, under = {e["path"] for e in report.files}, tuple(f"{d}/" for d in folders if d)
    away = sum(p.startswith(under) and p not in here for x in answers.kept if x.answer == MINE for p in x.files)
    also = f", and {away:,} that {'is' if away == 1 else 'are'} not in this version" * bool(away)
    answers.keep(report)
    lost = sorted(before - set(settled(report).ours))
    where: Counter[str] = Counter()
    by_name = []
    for i in lost:
        d = next((d for d in report.inside[i] if d in folders), None)
        where[report.inside[i][-1] if d is None else d] += 1
        by_name += [hints.short(report.files[i]["path"], 100)] if d is None else []
    if len(by_name) == len(lost) <= LISTED:
        return f"{count(len(lost))}: {joined(by_name)}{also}"
    most = where.most_common(LISTED)
    some = [(f"{hints.short(d, 100)}/" if d else "the top folder", n) for d, n in most]
    if len(some) == 1:
        return f"{count(len(lost))}, in {some[0][0]}{also}"
    more = len(lost) - sum(n for _, n in most)
    return f"{count(len(lost))}: " + joined([f"{n:,} in {d}" for d, n in some]
                                            + [f"{more:,} in other folders"] * bool(more)) + also


def new_files(report: Report, answers: Answers, claimed: set[int]) -> list[str]:
    """The files to register about which nobody was asked and that were not there when the owner last looked, in lines:
    later copies of what the owner kept, and those in which no copyright holder was found."""
    out: list[str] = []
    twins = [i for i in report.twins if i in claimed and i in report.sure]
    silent = answers.new_files(report, claimed, copies=True) if answers.looked else []
    since = "New since you last looked" if answers.looked_through else "You have not looked at {these} yet"
    for some, head in ((twins, "New, and taken for yours too, as {it} the same bytes as what you said is yours:"),
                       (silent, since + ", and no copyright holder was found in {them}:")):
        if some:
            one = len(some) == 1
            out += [*[""] * bool(out), head.format(it="it holds" if one else "they hold", them="it" if one else "them",
                                                   these="this file" if one else "these files")]
            out += ["    " + hints.short(p, 160) for p in in_folders([report.files[i]["path"] for i in some])]
    return out


# ---------------------------------------------------------------- well-known parts, left out by name
# folders of them, each shown as one
_TOGETHER = re.compile(r"(?:^|.*/)(?:monobleedingedge|projectsettings)(?=/)", re.I)


def ask_parts(report: Report, answers: Answers, says: dict[str, list[str]], say: Say, ask: Ask) -> None:
    """Show the files left out by the name of a well-known part, and ask whether any is the owner's own, as for the
    company that makes the part. ``says``: whom each names, by its path."""
    groups: dict[str, list[str]] = {}
    for p in answers.new_parts(report):
        folder = _TOGETHER.match(p)
        groups.setdefault(folder[0] + "/" if folder else p, []).append(p)
    if not groups:
        return
    many = sum(map(len, groups.values())) > 1
    say("Left out, since " + ("their names are those of well-known parts" if many else
                              "its name is that of a well-known part") + " that many programs ship:\n")
    for k, (name, some) in enumerate(list(groups.items())[:PARTS_SHOWN], 1):
        who = ", ".join(hints.tidy(n) for n in says.get(name) or [])
        say(f"  {k:4}  {hints.short(name, 160)}" + (f"   {count(len(some))}" if name.endswith("/") else "")
            + (f"   it names {who}" if who else "")
            + ("   you made another file of this name" if not answers.again.isdisjoint(some) else ""))
    if len(groups) > PARTS_SHOWN:
        say(f"  and {count(sum(map(len, list(groups.values())[PARTS_SHOWN:])))} more, all in the answers file")
    most = min(len(groups), PARTS_SHOWN)
    while True:
        got = ask("\nDid you make any of them? Type their numbers, or press Enter if not: ")
        chosen = set() if _none(got) else _numbers(got, most)
        if chosen is not None:
            break
        say(f"Type numbers from 1 to {most}, each by itself and with a space between them, or nothing.")
    for k, some in enumerate(groups.values(), 1):
        answers.parts.update(dict.fromkeys(some, MINE if k in chosen else NOT_MINE))
        # with the bytes that it is about, as the terminal can close at the next prompt
        answers.part_files.update({p: report.part_files[p][:SHORT] for p in some if p in report.part_files})
    say("")


def part_names(report: Report, answers: Answers, read: Callable[[str], dict[str, Any]]) -> dict[str, list[str]]:
    """Whom the files left out by their names name themselves, by their paths. One that names the owner and nobody else
    is the owner's own by its own words, as any other file is. One that the owner said is theirs is asked about again
    once its bytes are others, until somebody answers. ``read`` gives what a file says (hints.read), and its SHA-256."""
    ours, says = Ours(answers.ours), {}
    # one that somebody changed in the file, at a question about this part
    now = {p: x.answer for x in answers.kept if x.fresh and x.answer in (MINE, NOT_MINE) for p in x.files}
    before = {sha: said for p, said in answers.parts.items() if said
              for sha in last_and_said(answers.part_files.get(p, ""))}
    for p in report.parts:
        got = read(p)
        sha = got["sha256"]
        says[p] = report.part_says[p] = list(got.get("names") or [])
        report.part_files[p] = sha
        if p in now:
            answers.parts[p], answers.part_files[p] = now[p], sha[:SHORT]
        if not answers.parts.get(p) and sha[:SHORT] in before:   # it moved
            answers.parts[p] = before[sha[:SHORT]]
        if says[p] and all(n in ours for n in says[p]) and answers.parts.get(p) != NOT_MINE:
            answers.own_parts.add(p)
        elif answers.parts.get(p) == MINE and last_and_said(answers.part_files.get(p, sha))[0][:SHORT] != sha[:SHORT]:
            answers.parts[p] = ""
            answers.again.add(p)
    return says


def parts_again(report: Report, answers: Answers) -> list[str]:
    """The well-known parts that the owner had made and that are other files now, while nobody has answered for them. A
    build job left them out as it does with all such parts, so a part of the owner's own dropped out (0.7.10)."""
    return [p for p in report.parts if p in answers.again and not answers.parts.get(p) and not answers.is_part(p)]


def parts_in_words(report: Report, some: list[str], say: Say) -> None:
    """The questions about these, where nobody is asked."""
    for n, p in enumerate(some):
        say("\n" * bool(n) + hints.short(p, 200))
        if who := report.part_says.get(p):
            say(f"    It names {joined([hints.tidy(w) for w in who])}.")
        say("    It has the name of a well-known part that many programs ship.")
        say("    You said that you made the file of this name, and it is another file now.")
        say('    Its answer goes under "parts" in the answers file: "mine" or "not mine".')


# ---------------------------------------------------------------- all of it
def settle(report: Report, answers: Answers, say: Say, ask: Ask) -> Report:
    """Ask the owner everything that is open, and keep each answer as it is given. Returns the report with them. Raises
    Stopped when the owner stops, or the input ends."""
    def save() -> None:   # as the terminal can close at any question
        answers.keep(report)
        answers.save_so_far(report)
    if names := names_kept(report, answers):
        say(names)
    try:
        ask_names(report, answers, say, ask)
        answers.save()   # as the terminal can close at the first question
        report = make(report.files, answers.ours, like=report)
        answers.apply(report)
        told = bool(report.open)
        if told:
            say(f"\n{count(len(report.open), 'question')} about files that may not be yours. What you keep as yours, "
                "you claim with your signature,\nand it can hold up others who ship the same files. What you leave out "
                "is not claimed. An answer can lead to more questions.")
            ask_lines(report, answers, say, ask, save)
        ask_more(report, answers, say, ask, save, told)
        answers.keep(report)
        answers.save()
    except (Stopped, KeyboardInterrupt):
        save()
        raise Stopped from None
    return report


def ask_more(report: Report, answers: Answers, say: Say, ask: Ask, save: Callable[[], None],
             told: bool = False) -> None:
    """Ask what the answers so far give rise to, as each answer can point at other files."""
    while more := answers.more(report):
        report.lines = [*more, *report.lines]
        same = sorted({i for x in more if x.implied for i in x.at}.intersection(report.follow))
        report.told.update(same)
        if same:
            say(f"\nLeft out too, as {'it holds' if len(same) == 1 else 'they hold'} the same bytes as what is not "
                f"yours: {_named(report, same)}")
        n = sum(len(x.at) for x in more if not x.implied)
        if not n:
            continue
        if not more[0].by.keys().isdisjoint((*CLASH, "before")):
            say(f"\nOf {count(n)}, your answers say two different things.")
        else:
            say(f"\nOf the files that are left, {count(n)} " + (
                ("is a copy" if n == 1 else "are copies") + " of what is not yours." if more[0].kind == "copy" else
                ("lies" if n == 1 else "lie") + " beside what you said is not yours." if more[0].kind == "folder" else
                ("was" if n == 1 else "were") + " left out before, with others that had no answer."))
        ask_lines(report, answers, say, ask, save, told)
        told = True


def names_kept(report: Report, answers: Answers) -> str:
    """What the owner said before of the names that stand in these files, or ""."""
    there = {hints.name_key(n) for n in report.names}
    out = []
    for said, what in ((MINE, "yours"), (NOT_MINE, "not yours")):
        some = [hints.tidy(n) for n, x in answers.names.items() if x == said and hints.name_key(n) in there]
        if some:
            more = f" and {len(some) - LISTED:,} more" if len(some) > LISTED else ""
            out.append(f"{', '.join(some[:LISTED])}{more} {'is' if len(some) == 1 else 'are'} {what}")
    return f"You said before that {', and that '.join(out)}." if out else ""


def leave_out(lines: list[Line]) -> None:
    """Leave out the files of questions that nobody has answered. That is no answer, so they are asked about again."""
    for line in lines:
        line.answer, line.unanswered = NOT_SURE, True


def _named(report: Report, places: list[int], most: int = LISTED) -> str:
    """The names of some files, a package once for all that is in it."""
    names: dict[str, int] = {}
    for i in places:
        path = report.files[i]["path"]
        box = path.split("!/", 1)[0]
        names[box if box in report.packages else path] = names.get(box, 0) + 1
    some = [hints.short(p, 100) for p in list(names)[:most]]
    return ", ".join(some) + (f" and {len(names) - most:,} more" if len(names) > most else "")


def followed(report: Report, answers: Answers) -> str:
    """The files that an answer about others leaves out and that nobody was asked about, in words, or "". But for those
    that this run has named already."""
    some = [i for i in report.follow if i not in report.told]
    # the copies of a well-known part of which nobody has said anything yet
    parts = {i for i in some if (why := report.since.get(i, ("", "")))[0] == "copy" and why[1] in report.part_files
             and answers.parts.get(why[1]) != NOT_MINE}
    rest, alike = [i for i in some if i not in parts], [i for i in some if i in parts]
    said = []
    if rest:
        said.append(f"{count(len(rest))} that you were not asked about, as what you said was not yours covers "
                    f"{'it' if len(rest) == 1 else 'them'}: {_named(report, rest)}")
    if alike:
        said.append(f"{count(len(alike))} that you were not asked about, as " + (
            "it holds the same bytes as a file" if len(alike) == 1 else "they hold the same bytes as files")
            + f" with the name of a well-known part: {_named(report, alike)}")
    return ", and ".join(said)


def left_out(report: Report, answers: Answers) -> list[str]:
    """What carries no claim though nobody was asked about it, in words."""
    out = [x for x in (followed(report, answers),) if x]
    # at each release, as one of these can be the owner's own
    later = sorted((report.never & set(settled(report).theirs)) - set(report.follow) - report.told - report.tied.keys())
    if later:
        one = len(later) == 1
        out.append(f"{count(len(later))} that you were never asked about, as {'it' if one else 'they'} came later to "
                   f"what you had said is not yours: {_named(report, later)}")
    waits = [i for x in report.lines if x.before and x.answer == NOT_SURE for i in x.at]
    if waits:
        out.append(f"{count(len(waits))} that you were not sure about: {_named(report, waits)}")
    ours = Ours(answers.ours)
    named = [i for x in report.lines if x.before and x.answer == NOT_MINE for i in x.at if i not in report.never
             and (who := (report.files[i].get("local") or {}).get("names")) and all(n in ours for n in who)]
    if named:
        out.append(f"{count(len(named))} that you said {'is' if len(named) == 1 else 'are'} not yours, though "
                   f"{'it names' if len(named) == 1 else 'they name'} no copyright holder but you now: "
                   f"{_named(report, named)}")
    out += [f"{count(len(at))} signed by {hints.tidy(who) or 'a publisher with no name'}, with a key that you have not "
            "proven" for who, at in sorted(report.signed.items(), key=lambda x: (-len(x[1]), x[0]))]
    parts = [p for p in report.parts if not answers.is_part(p)]
    if parts:
        names = sorted({p.rsplit("/", 1)[-1] for p in parts})
        out.append(f"{count(len(parts))} with the name of a well-known part: "
                   + ", ".join(hints.tidy(n, 60) for n in names[:LISTED])
                   + (f" and {len(names) - LISTED} more" if len(names) > LISTED else ""))
    return out


def outcome(report: Report, answers: Answers, claimed: set[int] | None = None) -> list[str]:
    """What the answers come to, in a few sentences. ``claimed``: the places of the files that are registered, where
    not all that are the owner's are."""
    said, stand = [], settled(report)
    claimed = set(stand.ours) if claimed is None else claimed
    account, ours = Ours(answers.known), Ours(answers.ours)
    by_name = sum(1 for i in claimed if answers.chosen and why_of(report.files[i], account, report.packages)
                  and not why_of(report.files[i], ours, report.packages))
    if by_name:
        names = [hints.tidy(n) for n in answers.chosen]
        rest = f" and {len(names) - LISTED} more" if len(names) > LISTED else ""
        said.append(f"{count(by_name)} {'is' if by_name == 1 else 'are'} yours by the names that you chose: "
                    f"{', '.join(names[:LISTED])}{rest}.")
    unsure = {i for x in report.lines if x.said == NOT_SURE for i in x.at}
    waits = {i for x in report.lines if x.unanswered or x.answer is None for i in x.at}
    near = set(stand.near) - unsure - waits
    folders = [d for d, _ in Counter(stand.near[i] for i in near).most_common()]
    where = ", ".join(hints.short(d.removesuffix("!"), 100) + "/" * (d[-1:] != "!") for d in folders[:LISTED]) + (
        f" and {len(folders) - LISTED:,} more folders" if len(folders) > LISTED else "")
    n = len(set(stand.theirs) & (report.wraps.keys() - report.aside))   # no question counts these, but their files
    boxes = "" if not n else (
        f", and so {'is' if n == 1 else 'are'} {count(n, 'archive')} that hold{'s' * (n == 1)} nothing else")
    for n, one, many in (
            (len(claimed.intersection(report.places(MINE))), "stays in as yours, as you said",
             "stay in as yours, as you said"),
            (len(set(stand.theirs) - report.aside - report.wraps.keys()),
             f"is left out as someone else's{boxes}", f"are left out as someone else's{boxes}"),
            (len(unsure.intersection(stand.later)), "is left out for now, since you are not sure",
             "are left out for now, since you are not sure"),
            (len(waits.intersection(stand.later)), "is left out for now, since nobody has answered",
             "are left out for now, since nobody has answered"),
            (len(set(stand.later) - unsure - waits - near - report.wraps.keys()),
             "is left out for now with those, as it holds the same bytes",
             "are left out for now with those, as they hold the same bytes"),
            (len(near), f"is left out for now with those, as it lies beside them in {where}",
             f"are left out for now with those, as they lie beside them in {where}")):
        if n:
            said.append(f"{count(n)} {one if n == 1 else many}.")
    return said


def names_left(report: Report, answers: Answers, most: int = NAMES_SHOWN) -> str:
    """The names in the files that can settle a question and that nobody has settled, or ""."""
    new = list(answers.new_names(report).items())
    return ", ".join(f"{hints.tidy(n)} ({len(at):,})" for n, at in new[:most]) + (
        f" and {len(new) - most:,} more" if len(new) > most else "")


def in_words(report: Report, answers: Answers, say: Say, lines: list[Line] | None = None,
             rest: str = "which the answers file holds") -> None:
    """The report where nobody is asked: its questions, and what was said before. ``rest``: where the others are."""
    if lines is None:   # of what the owner kept before, what something still points at
        kept = {id(x) for x in kept_though(report)}
        lines = [x for x in report.lines if x.answer != MINE or id(x) in kept]
    for n, line in enumerate(lines[:LINES_SHOWN]):
        if n:
            say("")
        show_line(report, line, say)
        if line.said:
            say(f"    You said{' before' if line.before else ''}: {line.said}.")
    if len(lines) > LINES_SHOWN:
        say(f"\nand {count(len(lines) - LINES_SHOWN, 'more question')}, {rest}")
