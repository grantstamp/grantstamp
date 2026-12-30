# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Files that an owner claims and that are not theirs after all (0.7.10).

Other owners list what they ship and do not claim. Where a stamp claims one of those files, its owner is asked whether
it is theirs. If they made it, there is nothing to do: many projects ship what one made. If not, they sign that, and
their stamps let go of the file, for good. A list by itself, or no answer, changes nothing.

The registry knows a file by its hash. This module finds its path, by the lists that the client keeps of what it
registered (~/.grantstamp/reports), or by a folder that the owner names. What the owner says is
theirs stays on this computer (~/.grantstamp/mine.json), so that nobody asks about it again here. What they sign is kept
too (~/.grantstamp/disclaimed), as the only proof of which files it covers besides the registry's.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import claims, hints
from .util import home_dir, sha256_hex

Say = Callable[[str], None]
KEPT_LISTS = 200   # stamps whose lists are read, the newest
SHOWN = 12         # files that are named at once
SHA256 = re.compile(r"[0-9a-f]{64}")


def kept_lists() -> dict[str, dict[str, tuple[str, str]]]:
    """The files of this owner's stamps, as they are kept here: by each stamp's id, the newest first, the path and the
    hash of each file by its number, as "#3". The newest two hundred stamps."""
    out: dict[str, dict[str, tuple[str, str]]] = {}
    try:
        kept = sorted((home_dir() / "reports").glob("*.files.json"), key=lambda p: -p.stat().st_mtime)
    except OSError:
        return {}
    for path in kept[:KEPT_LISTS]:
        try:
            doc = json.loads(path.read_bytes())
            if doc["stamp"]:
                out[str(doc["stamp"])] = {str(n): (str(p), str(sha)) for n, (p, sha) in doc["files"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):   # no file of ours
            continue
    return out


def list_goes_with(sid: str, new: str) -> None:
    """A stamp moved, and has a new name at the other registry: the list of its files here serves that one too, and so
    does the report that it names. Without them its files could only be named by their hashes."""
    reports = home_dir() / "reports"
    for ending in (".files.json", ".json"):
        try:
            text = (reports / f"{sid}{ending}").read_bytes()
            if ending == ".files.json":
                text = json.dumps({**json.loads(text), "stamp": new}, indent=1).encode() + b"\n"
            (reports / f"{new}{ending}").write_bytes(text)
        except (OSError, ValueError, TypeError):   # none is kept here
            continue


def _mine_file() -> Path:
    return home_dir() / "mine.json"


def said_mine() -> set[str]:
    """The hashes of files that the owner said are theirs, when asked about others' lists."""
    try:
        doc = json.loads(_mine_file().read_bytes())
        return {str(h) for h in doc["files"]}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def say_mine(shas: Iterable[str], yes: bool = True) -> None:
    """Remember that, or that they are not theirs after all. Where it cannot be kept, the owner is only asked again."""
    shas, there = set(shas), {}
    try:
        there = dict(json.loads(_mine_file().read_bytes())["files"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if not shas or not yes and shas.isdisjoint(there):
        return
    now = dict.fromkeys(shas, time.strftime("%Y-%m-%d")) if yes else {}
    there = {**{h: v for h, v in there.items() if h not in shas}, **now}
    try:
        path = _mine_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        new = path.with_name(f".new-{os.getpid()}-{path.name}")
        new.write_text(json.dumps({
            "about": "The SHA-256 of files that you said are yours, though others ship them too.",
            "files": there}, indent=1) + "\n")
        os.replace(new, path)
    except OSError:
        pass


@dataclass
class Mine:
    """Files that this owner claims, with what is known here to call them by."""

    held: dict[str, list[str]]                                     # by hash, the stamps that claim it
    lists: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)   # kept_lists()
    here: list[tuple[str, str]] = field(default_factory=list)      # path and hash, of a folder that the owner named
    titles: dict[str, tuple[str, str]] = field(default_factory=dict)   # titles(), the newest stamp first
    _paths: dict[str, dict[str, list[str]]] = field(default_factory=dict, repr=False)   # of the lists, by hash

    def paths(self, sha: str, sid: str) -> list[str]:
        """The paths of a file in a stamp, as the list that is kept here has them, that of each of its copies."""
        if sid not in self._paths:
            at: dict[str, list[str]] = defaultdict(list)
            for path, h in self.lists.get(sid, {}).values():
                at[h].append(path)
            self._paths[sid] = dict(at)
        return self._paths[sid].get(sha, [])

    def name(self, sha: str, sid: str = "") -> str:
        """What to call a file: by its path in a stamp, or in the newest one with a list that has it, with those of its
        copies there. Or by what else is known of it."""
        from .report import joined

        some = [sid] if sid else [*self.titles, *self.lists]
        paths = next((p for x in some if (p := self.paths(sha, x))), None) or [p for p, h in self.here if h == sha]
        if paths:
            copies = [hints.tidy(p, 120) for p in paths[1:3]] + [f"{len(paths) - 3:,} more"] * (len(paths) > 3)
            return hints.tidy(paths[0], 160) + (f", and its cop{'y' if len(paths) == 2 else 'ies'} "
                                                f"{joined(copies)}" if copies else "")
        of = "" if sid else next(iter(self.held.get(sha) or []), "")
        return (f"a file of {self.title(of)}, sha256 " if of else "sha256 ") + f"{sha[:16]}..."

    def claims(self, sid: str, sha: str) -> bool:
        """Whether a stamp claims a file. "" stands for any of them."""
        return sid in self.held.get(sha, ()) if sid else bool(self.held.get(sha))

    def stamps(self, sha: str) -> list[str]:
        """The stamps that claim a file, the newest first."""
        some = self.held.get(sha, [])
        return [sid for sid in self.titles if sid in some] or some

    def known(self, sha: str) -> list[str]:
        """Every path that a file is known by here."""
        lists = [sorted(self.paths(sha, sid)) for sid in [*self.titles, *self.lists]]
        return list(dict.fromkeys([p for some in lists for p in some] + [p for p, h in self.here if h == sha]))

    def title(self, sid: str) -> str:
        title, version = self.titles.get(sid, ("", ""))
        return f"{hints.tidy(f'{title} {version}'.strip(), 80)} ({sid})" if title else sid

    def by_stamp(self, shas: Iterable[str], only: set[str] | None = None) -> dict[str, list[str]]:
        """The files that each stamp would let go of, the newest stamp first. ``only``: of these stamps. An archive goes
        with the last of its files, as far as the stamp's list is kept here and ``held`` knows of them (around)."""
        out: dict[str, set[str]] = defaultdict(set)
        for sha in shas:
            for sid in self.held.get(sha) or []:
                if only is None or sid in only:
                    out[sid].add(sha)
        for sid, gone in out.items():
            for h, inner in _archives(self.lists.get(sid, {})):
                if sid in self.held.get(h, ()) and inner & gone and not any(
                        sid in self.held.get(x, ()) for x in inner - gone):
                    gone.add(h)
        order = {sid: i for i, sid in enumerate(self.titles)}
        return {sid: sorted(some) for sid, some in sorted(out.items(), key=lambda x: (
            order.get(x[0], len(order)), x[0]))}


def _archives(files: dict[str, tuple[str, str]]) -> list[tuple[str, set[str]]]:
    """The archives in a stamp's list: the hash of each, and those of the files in it."""
    inner: dict[str, set[str]] = defaultdict(set)
    for path, h in files.values():
        if "!/" in path:
            inner[path.partition("!/")[0]].add(h)
    return [(h, inner[path]) for path, h in files.values() if path in inner]


def around(lists: dict[str, dict[str, tuple[str, str]]], shas: Iterable[str]) -> set[str]:
    """These files, with the archives that hold one of them and all that is in those: what to ask the registry about."""
    out = set(shas)
    more = [{h, *inner} for files in lists.values() for h, inner in _archives(files) if inner & out]
    return out.union(*more)


def titles(c: Any, oid: str) -> dict[str, tuple[str, str]]:
    """The titles of an owner's live stamps and their versions, the newest first."""
    some = [s for s in c.owner_stamps(oid)["stamps"] if s.get("status") in ("active", "conflict")]
    return {s["id"]: (str(s["title"]), str(s.get("version") or "")) for s in reversed(some)}


def same_title(a: str, b: str) -> bool:
    """Whether two stamps are of one project, as far as their titles say."""
    return " ".join(a.split()).casefold() == " ".join(b.split()).casefold()


def find(words: list[str], lists: dict[str, dict[str, tuple[str, str]]], here: list[tuple[str, str]], root: Path,
         ) -> tuple[dict[str, dict[str, dict[str, str]]], list[str]]:
    """The files that the owner named, by each word: their paths and hashes, by the stamp whose list has them, in the
    order of the lists. A word is a path, a folder or a pattern as --exclude reads it. In a folder that the owner named
    (``here``), or else in the lists that are kept here. Or it is a hash, or a file on this disk, which ``here`` has
    then too. What no list says stands by "". And the words that name nothing."""
    from .fingerprint.bundle import called

    def among(word: str, some: list[tuple[str, str]]) -> dict[str, str]:
        names = [p.replace("!/", "/").removesuffix("!") for p, _ in some]
        return dict(some[i] for i in called(word.replace("!/", "/"), names, root))
    out: dict[str, dict[str, dict[str, str]]] = {}
    odd = []
    for word in words:
        got: dict[str, dict[str, str]] = {}
        if SHA256.fullmatch(word.lower()):
            got[""] = {word: word.lower()}
        elif some := among(word, here):
            got[""] = some
        else:
            got = {sid: some for sid, files in lists.items() if (some := among(word, list(files.values())))}
            if not got and (path := Path(os.path.expanduser(word))).is_file():
                here.append((word, _hash_of(path)))
                got[""] = dict(here[-1:])
        if got:
            out[word] = got
        else:
            odd.append(word)
    return out, odd


def as_now(found: Iterable[dict[str, str]]) -> tuple[set[str], set[str]]:
    """Of the files at some paths, in the stamps of one project, the newest first: the contents that the newest stamp
    with each path has there, by their hashes. And the other contents that older stamps have at these paths."""
    now: dict[str, str] = {}
    all_: set[str] = set()
    for files in found:
        now = {**files, **now}
        all_.update(files.values())
    return set(now.values()), all_.difference(now.values())


def _hash_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def keep(said: dict[str, Any], path_of: Callable[[str], str]) -> Path:
    """Keep what the owner signs, with the files that it covers and what they are called, before it is sent."""
    folder = home_dir() / "disclaimed"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{said['stamp']}-{sha256_hex(said['claim'].encode())[:16]}.json"
    path.write_text(json.dumps({**said, "files": [[path_of(h), h] for h in said["files"]]}, indent=1) + "\n")
    return path


def let_go(c: Any, mine: Mine, stamps: dict[str, list[str]], say: Say) -> tuple[int, list[str]]:
    """Sign for each stamp that these files are not the owner's, and send it. Returns how many stamps let go of them,
    and why others did not."""
    import httpx

    from .client import RegistryError

    def kept(said: dict[str, Any]) -> None:
        keep(said, lambda h: mine.name(h, said["stamp"]))
    done, failed = 0, []
    for n, (sid, shas) in enumerate(stamps.items()):
        shas = sorted(shas)
        try:
            if len(shas) > claims.MAX_DISCLAIMED and sid in mine.lists:   # the registry could say it at the last part
                rest = {h for _p, h in mine.lists[sid].values()}.difference(shas)
                if not any(sid in some for some in c.claiming(rest).values()):
                    failed.append(f"{mine.title(sid)}: the stamp would claim nothing any more. Withdraw it instead: "
                                  f"`grantstamp withdraw {sid}`")
                    continue
            for k in range(0, len(shas), claims.MAX_DISCLAIMED):
                c.disclaim(sid, shas[k:k + claims.MAX_DISCLAIMED], keep=kept)
        except (RegistryError, httpx.TransportError) as exc:
            d = getattr(exc, "detail", "the registry could not be reached, or its answer was lost")
            why = f"{mine.title(sid)}: {d.get('error') if isinstance(d, dict) else d}"
            if isinstance(exc, RegistryError) and exc.status != 429:
                failed.append(why)
                continue
            left = len(stamps) - n - 1   # the others would fail alike
            failed.append(why + (f". Nor for the {left:,} after it, which {'was' if left == 1 else 'were'} not sent"
                                 if left else "") + ". Run this again" + " later" * isinstance(exc, RegistryError)
                          + ": what was done stays done")
            break
        done += 1
        say_mine(shas, yes=False)
        say(f"  {mine.title(sid)} let go of {len(shas):,} file{'s' * (len(shas) != 1)}")
    return done, failed
