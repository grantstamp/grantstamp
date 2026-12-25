# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The memory of the server's process (0.7.8): what is freed goes back to the system, and work that would take more than
the process may have is refused, rather than the whole registry stopped.

What a request may take is counted, by sizes measured in the lab (matching, BOUNDS). A count misses what nobody thought
of, and says nothing of what else goes on: bodies that wait, a check map being made, an answer being sent. So this is a
second line. It reads what the process really has. Elasticsearch works the same way. Its circuit breakers add up
estimates, and since 7.0 the breaker above them reads the real use of the heap (indices.breaker.total.use_real_memory).
"""

from __future__ import annotations

import contextvars
import ctypes
import os
from pathlib import Path
from typing import Callable

M_TRIM_THRESHOLD, M_MMAP_THRESHOLD, BLOCK = -1, -3, 1 << 20

# What stays free of what the process may have. A step of matching can take some 50 MB between two looks
RESERVE = 64 << 20

STATM = Path("/proc/self/statm")
# Where a container's limit stands: control groups version 2, and version 1. Neither says one where there is none
LIMITS = (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"))


# What the process had for all else when the request at work in this thread began its turn (app.in_turn, Since).
# What a caller can count missed much of what a request holds, its features and the arrays of matching, so a process
# that kept memory said 200 while it refused a check for good (eighteenth review)
BEFORE: contextvars.ContextVar[Since | None] = contextvars.ContextVar("grantstamp.before", default=None)

# What a process keeps for good once it has served a request, at most: what the request took, and at most KEPT. The
# arenas of the C library and of Python keep what its objects left with holes. Measured: 12 to 18 MiB more after checks
# of 24 to 54 MiB, with the lists of common features read as it begins (background.read_all). A refusal counts only
# where a process that has served that request once could give it again: else a small host started again after each
# large check that it served (nineteenth review)
KEPT = 32 << 20

# What a request may take in all, for each byte of its body: its document, its features and its matching. Measured: a
# check of 40 MiB took 2.6 times as much at its peak (eighteenth review). A refusal in its turn counts it too, as a
# check that no process could match was refused in matching, at a step that a new process could give (nineteenth
# review)
WHOLE = 3


class Since:
    """What the process had for all else as a request's turn began. ``mine``: the bytes that its body takes, with their
    spare room. ``others``: what the bodies of other requests hold, as they come and go. What the process has more
    later is the request's, less what those bodies took meanwhile: counted with it, a refusal asked a small host for
    more than it could give at rest, and it failed its health check for good (eighteenth review)."""

    def __init__(self, mine: int, others: Callable[[], int]) -> None:
        self.mine, self.others, self.at = mine, others, others()
        self.base = used() - mine

    def held(self, has: int) -> int:
        return has - self.base - (self.others() - self.at)

    def rest(self) -> int:
        """What the process had as the turn began, less all bodies then."""
        return self.base - self.at


class Short(Exception):
    """The process has too little memory left for what was asked of it."""


def _memory_goes_back() -> Callable[[], None]:
    """Ask glibc to give memory back to the system sooner. What it returns gives back the free pages between blocks in
    use. Neither does anything where the C library has no such call (musl, macOS, Windows).

    BLOCKS. A block of BLOCK bytes or more is mapped by itself, so it goes back as soon as it is freed, and a body that
    grows is moved by the system without a copy. glibc starts out so, from 128 KiB. But when it frees such a block, it
    serves the next ones of that size from its heap, up to 32 MiB. Several large bodies that grow at once then leave
    holes there that nothing else fits. Setting the size stops that (mallopt(3), M_MMAP_THRESHOLD). In the lab it
    saved 140 MB of 500.

    ENDS. What is free at the end of a thread's arena goes back only once it is longer than a limit, and malloc_trim(3)
    leaves it there. glibc raises that limit too, to twice the largest block that it has unmapped. So 27 MB stayed
    after an upload. The limit is BLOCK now (M_TRIM_THRESHOLD)."""
    try:
        libc = ctypes.CDLL(None)
        trim, mallopt = libc.malloc_trim, libc.mallopt
    except (AttributeError, OSError, TypeError):
        return lambda: None
    mallopt(M_MMAP_THRESHOLD, BLOCK)
    mallopt(M_TRIM_THRESHOLD, BLOCK)
    return lambda: trim(ctypes.c_size_t(0)) and None


# Give the memory that is free back to the system. The C library keeps the smaller blocks, in the arena they came
# from, for threads that use the same arena. So it was a matter of luck whether a match could use what its request's
# document had taken. Called in each turn, once the body is parsed and at the end, it takes some milliseconds for a
# large request and far under one for a small one.
hand_back = _memory_goes_back()


def used() -> int:
    """The bytes of memory that the process has now, or 0 where the system does not say (Linux does)."""
    try:
        return int(STATM.read_bytes().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, IndexError, ValueError, AttributeError):
        return 0


def allowed() -> int:
    """The bytes that the container may have, or 0 if it has no limit, or none that it says."""
    for path in LIMITS:
        try:
            most = int(path.read_text())   # "max" is no number
        except (OSError, ValueError):
            continue
        if 0 < most < 1 << 50:   # version 1 says a number near 2**63 for none
            return most
    return 0


class Watch:
    """The process's memory against the most it may have: ``most`` bytes, or what the container allows. 0: no limit."""

    def __init__(self, most: int = 0) -> None:
        self.most = most or allowed()
        self.refused = 0     # the most that a request asked for and it could not give, since it last could
        self.start = 0       # the least that the process had when stuck() was asked, as once it had begun
        self.working: Since | None = None   # the request in matching's turn (app.in_turn)
        self.bodies: Callable[[], int] = lambda: 0   # what the bodies of requests hold now (app.Bodies)

    def need(self, size: int = 0, keep: bool = True, held: int = 0, whole: int = 0) -> None:
        """Raise Short unless the process can take so many bytes more, and keep RESERVE free. ``keep``: whether a
        refusal counts for stuck(), as it does for a request, and not for the registry's own work, as a map.
        ``held``: what the request holds already, which a process that has just begun would have to give it too
        (seventeenth review), and at least what BEFORE says. ``whole``: what the request may need in all, where its
        caller can tell no more, and in its turn at least WHOLE times its body. A refusal counts what the request held
        and asked, and only where such a process could give it all, and again once it has served it (KEPT): else a
        request too large for the host would start it again and again (nineteenth review). Counted as all, a refusal
        asked a process at rest for more than the request needed (eighteenth review)."""
        if not self.most or used() + size + RESERVE <= self.most:
            return
        hand_back()   # what is free, but still counts as the process's
        has = used()
        if has + size + RESERVE > self.most:
            before = BEFORE.get()
            if before is not None:
                held = max(held, before.held(has))
                whole = max(whole, WHOLE * before.mine)   # what all its steps may need, as when it came
            want = max(held + size, whole)
            if keep and (self.start or has) + min(want, KEPT) + want + RESERVE <= self.most:
                self.refused = max(self.refused, held + size)
            raise Short(f"this server has too little memory left for this now: its process may have "
                        f"{self.most / 2**20:,.0f} MB. Try again in a minute, or with fewer files at a time")

    def rest(self, has: int) -> int:
        """What the process would have without what its requests hold now: their bodies, and all that the request in
        matching's turn took. Asked with that, a health check beside a large check at work failed under honest load,
        and a small host stopped taking requests (eighteenth review)."""
        working = self.working
        return working.rest() if working is not None else has - self.bodies()

    def stuck(self) -> bool:
        """Whether the process keeps too much to give a request what it could not give it, and a process that has
        just begun could (need): for more, a new start would not help, and a request too large for the host would
        start it again and again (app.py, memory_stuck). It is asked without what the requests at work hold (rest).
        Once it can, that is forgotten."""
        if not self.most:
            return False
        has = used()   # asked by the health check, often, and first once the app has begun (at rest, most times)
        self.start = min(self.start, has) if self.start else has
        if self.rest(has) + self.refused + RESERVE > self.most:
            hand_back()   # what is free, but still counts as the process's
            if self.rest(used()) + self.refused + RESERVE > self.most:
                return True
        self.refused = 0
        return False
