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
    """What this owner's live stamps claim of some files."""

    held: dict[str, list[str]]                                     # by hash, the stamps, the newest first
    lists: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)   # kept_lists()
    here: dict[str, str] = field(default_factory=dict)             # paths by hash, of a folder that the owner named
    titles: dict[str, str] = field(default_factory=dict)           # the stamps' titles and versions
    _paths: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)   # of the lists, by hash

    def path(self, sha: str) -> str:
        """The path of a file, as the newest stamp with a list has it, or what else is known of it."""
        at = self.held.get(sha) or []
        for sid in at:
            if sid in self.lists and sid not in self._paths:
                self._paths[sid] = {h: p for p, h in reversed(self.lists[sid].values())}   # the first of its copies
            if path := self._paths.get(sid, {}).get(sha):
                return path
        if sha in self.here:
            return self.here[sha]
        return f"a file of {self.title(at[0])}, sha256 {sha[:16]}..." if at else f"sha256 {sha[:16]}..."

    def title(self, sid: str) -> str:
        return f"{hints.tidy(self.titles[sid], 80)} ({sid})" if self.titles.get(sid) else sid

    def by_stamp(self, shas: Iterable[str], only: str | None = None) -> dict[str, list[str]]:
        """The files that each stamp would let go of, the newest stamp first."""
        out: dict[str, list[str]] = defaultdict(list)
        for sha in shas:
            for sid in self.held.get(sha) or []:
                if only is None or sid == only:
                    out[sid].append(sha)
        order = {sid: i for i, sid in enumerate(self.titles)}
        return dict(sorted(out.items(), key=lambda x: (order.get(x[0], len(order)), x[0])))


def titles(c: Any, oid: str) -> dict[str, str]:
    """The titles of an owner's live stamps with their versions, the newest first."""
    some = [s for s in c.owner_stamps(oid)["stamps"] if s.get("status") in ("active", "conflict")]
    return {s["id"]: f"{s['title']} {s.get('version') or ''}".strip() for s in reversed(some)}


def find(words: list[str], lists: dict[str, dict[str, tuple[str, str]]], here: dict[str, str], root: Path,
         only: str | None = None) -> tuple[set[str], list[str]]:
    """The hashes of the files that the owner named: a hash, a path, a folder or a pattern as --exclude reads it, in any
    list that is kept here and in ``here``, or a file on this disk. And the words that name nothing."""
    from .fingerprint.bundle import called

    out: set[str] = set()
    odd = []
    for word in words:
        got: set[str] = set()
        if SHA256.fullmatch(word.lower()):
            got.add(word.lower())
        for sid, files in lists.items() if only is None else ((only, lists.get(only, {})),):
            some = list(files.values())
            names = [p.replace("!/", "/").removesuffix("!") for p, _ in some]
            got.update(some[i][1] for i in called(word, names, root))
        some = list(here.items())
        got.update(some[i][0] for i in called(word, [p for _, p in some], root))
        if not got and (path := Path(os.path.expanduser(word))).is_file():
            got.add(_hash_of(path))
        out |= got
        odd += [] if got else [word]
    return out, odd


def _hash_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def keep(said: dict[str, Any], path_of: Callable[[str], str]) -> Path:
    """Keep what the owner signs, with the files that it covers and their paths, before it is sent."""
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

    done, failed = 0, []
    for n, (sid, shas) in enumerate(stamps.items()):
        shas = sorted(shas)
        try:
            for k in range(0, len(shas), claims.MAX_DISCLAIMED):
                c.disclaim(sid, shas[k:k + claims.MAX_DISCLAIMED], keep=lambda said: keep(said, mine.path))
        except RegistryError as exc:
            d = exc.detail
            failed.append(f"{mine.title(sid)}: {d.get('error') if isinstance(d, dict) else d}")
            continue
        except httpx.TransportError:   # the others would fail alike
            left = len(stamps) - n - 1
            failed.append(f"{mine.title(sid)}: the registry could not be reached, or its answer was lost"
                          + (f". Nor for the {left:,} after it, which {'was' if left == 1 else 'were'} not sent" if left
                             else "") + ". Run this again: what was done stays done")
            break
        done += 1
        say_mine(shas, yes=False)
        say(f"  {mine.title(sid)} let go of {len(shas):,} file{'s' * (len(shas) != 1)}")
    return done, failed
