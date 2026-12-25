# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The event loop that answers the network never waits for the database (0.7.8).

Most of the registry's routes are ``async def``, and use the database one statement after another. The database has
one connection. While an upload is stored, its transaction holds that connection, and a route that needed it waited
on the event loop. Nothing was answered meanwhile. Beside an upload of 63 MiB and a few lookups, a health check
waited 11 seconds.

FastAPI's advice for a database library that cannot be awaited is a plain ``def`` route, which runs in a pool of
threads. But these routes were written to run one at a time. Between two awaits, no other of them changes what a route
has read: that no one else holds a key, an identity or a domain, for example. In a pool, two of them could both find
it free. Django has the same problem with code written for one thread, and runs all of it in one thread
(sync_to_async, thread_sensitive). So these routes keep one thread, but no longer the network's: a second event loop
runs them. The first one reads requests, sends answers and says that the registry is alive.

What runs in worker threads can still change what a route has read: a request in its turn (app.Gate), and the sweep. So
a route that decides by something they write reads it again in the transaction that writes its own change.

ANSWERS. A ``def`` route runs in a worker thread, but its answer becomes JSON in the loop that calls it. For 5,000
entries of the log that takes some 60 ms here, and longer on a small instance, while the health check waits. So these
routes are called from a third loop, which never waits for the database. A refusal can name thousands of stamps, so it
becomes JSON where its route ran.

The database layer notices a use on the wrong loop (db.ConnectionLock).

TURNS. The other ``async def`` routes use the database in their loop, which waits for it meanwhile. So they have a
loop of their own, the lookups' loop, apart from the routes of matching. One request at a time works there, the
networks in turn, as for matching (app.OneAtATime): one that took turns with others there would wait for each of
theirs at each of its steps. Its turn lasts while it runs there, and not while it waits for a worker thread. Held
while one waited for an agent's key directory, which may take ten seconds, it would hold up every other lookup, and
one whose fetch led back to the registry would wait for itself.

THREADS. The worker threads of a loop were handed out in the order that they were asked for, in front of the
connection's fair lock, and the work of the request in matching's turn waited for one, holding the turn (eighteenth
review). Now the networks of the requests take turns for threads too: in_thread() uses WORK_THREADS threads, and the def
routes take as many of the answers' loop as the app lets in at once (keep_routes_off_the_network_loop, admit).
Matching's turn has a thread of its own (app.py).

OUTSIDE. Some work waits on another server: an agent's key directory, a domain's records, the address of a webhook.
It has a few threads of its own, OUTSIDE_THREADS, apart from those of the rest, and the networks of the requests take
turns there (out_there).

ERRORS. An error holds the calls that it passed through, and so all that they had at hand: a request's body, or the
document parsed from it. When a worker thread hands it to a loop, it also ends up in a ring. One of those calls holds
the future, and the future holds the error. Python frees a ring only when it next looks for rings, which can be many
requests later. in_thread() hands an error over without what the calls held, and in no ring.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import threading
import traceback
import weakref
from collections import Counter, deque
from concurrent.futures import Future
from typing import Any, Callable, Coroutine, Sequence

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from .db import FOR_MANY, FREE_LOOP, SHARE

BODY = "grantstamp.body"   # in a request's scope: the body that the app's middleware has read (app.Body)
RECEIVE = "grantstamp.receive"   # in a request's scope: the server's own receive (KeepReceive)


def _let_go(error: BaseException) -> None:
    """Empty the calls that an error passed through, and those of its causes. A log still shows where it was raised."""
    seen: list[BaseException] = []
    errors: list[BaseException | None] = [error]
    while errors:
        e = errors.pop()
        if e is not None and not any(e is x for x in seen):
            seen.append(e)
            traceback.clear_frames(e.__traceback__)
            errors += [e.__cause__, e.__context__]


def caught(fn: Callable[..., Any], *args: Any, **kw: Any) -> tuple[BaseException | None, Any]:
    """What ``fn`` raises and what it returns, one of them None (ERRORS)."""
    try:
        return None, fn(*args, **kw)
    except BaseException as exc:
        _let_go(exc)
        return exc, None


def settled(error: BaseException | None, result: Any) -> Any:
    """What caught() caught: raised or returned here."""
    if error is None:
        return result
    try:
        raise error
    finally:
        del error   # else this call, which the error holds from now on, would hold the error


class Turn:
    """A request's turn in the lookups' loop (TURNS), changed in that loop alone. ``inside`` lets one request at a
    time in, with ``await inside.enter(request)`` and ``inside.leave(request)``."""

    def __init__(self, inside: Any, request: Request) -> None:
        self.inside, self.request = inside, request
        self.held = False
        self.gone = False   # its sender has left: if it has not begun, it never does
        self.first: tuple[asyncio.AbstractEventLoop, asyncio.Task[Any] | None] | None = None   # while it waits for
        # its first turn: its loop and its task

    async def take(self, first: bool = False) -> None:
        if first:
            if self.gone:   # it left while the loop was at work for another, before this one began
                raise asyncio.CancelledError
            self.first = (asyncio.get_running_loop(), asyncio.current_task())
        try:
            await self.inside.enter(self.request)
        finally:
            self.first = None
        self.held = True
        if first and self.gone:   # it left as its turn came
            self.let_go()
            raise asyncio.CancelledError

    def let_go(self) -> None:
        if self.held:
            self.held = False
            self.inside.leave(self.request)

    def sender_left(self) -> None:
        """Called from the network's loop: a request whose sender has left goes out of line, if it still waits for
        its first turn, or has not begun, as while the loop is at work for another. Then it noticed nothing, and
        such a lookup was still answered once the loop was free (eighteenth review). Once at work, it ends its work,
        as one that waits for a thread could not be stopped there."""
        self.gone = True
        first = self.first
        if first is not None:
            first[0].call_soon_threadsafe(self._out, first[1])

    def _out(self, task: asyncio.Task[Any] | None) -> None:
        if task is not None and self.first is not None and self.first[1] is task:
            task.cancel()


TURN: contextvars.ContextVar[Turn | None] = contextvars.ContextVar("grantstamp.turn", default=None)

WORK_THREADS = 16      # the work of requests in worker threads, which mostly waits for the database (THREADS)
OUTSIDE_THREADS = 8    # an agent's first request, a domain's proof and a new webhook are seldom many at once


class Threads:
    """Worker threads, the networks of the requests in turn, by SHARE (THREADS, OUTSIDE). As many as ``threads`` work
    at once. One is started for work that comes while fewer do, and it ends once no work waits. Threads that stayed
    and waited were woken one for each piece of work, so a burst that came before the first woke went to fewer threads
    than it could have. ``name``: of its threads."""

    def __init__(self, threads: int, name: str = "grantstamp-work") -> None:
        self.threads, self.name = threads, name
        self._lock = threading.Lock()
        self._lines: dict[str, deque[tuple[Any, ...]]] = {}   # by network, the next first
        self._workers = 0

    def run(self, share: str, fn: Callable[..., Any], args: tuple[Any, ...], kw: dict[str, Any]) -> Future[Any]:
        """A future of what caught() gives for ``fn``, called in the turn of the network ``share``."""
        done: Future[Any] = Future()
        item = (contextvars.copy_context(), fn, args, kw, done)
        with self._lock:
            line = self._lines.setdefault(share, deque())
            line.append(item)
            if self._workers < self.threads:
                try:
                    threading.Thread(target=self._work, name=self.name, daemon=True).start()
                except RuntimeError as exc:   # no thread can start, as at a limit of processes
                    if not self._workers:     # and none at work takes it: it ends here, else it would wait for good
                        line.remove(item)
                        if not line:
                            del self._lines[share]
                        done.set_running_or_notify_cancel()
                        done.set_result((RuntimeError(str(exc)), None))
                else:
                    self._workers += 1   # counted only once it began, under the lock that it takes first
        return done

    def _next(self) -> tuple[Any, ...] | None:
        for share in list(self._lines):
            line = self._lines.pop(share)
            while line:
                item = line.popleft()
                if item[-1].set_running_or_notify_cancel():   # else its request has gone
                    if line:
                        self._lines[share] = line   # its network comes last now
                    return item
        return None

    def _work(self) -> None:
        while True:
            with self._lock:
                item = self._next()
                if item is None:
                    self._workers -= 1
                    return
            context, fn, args, kw, done = item
            del item
            done.set_result(context.run(caught, fn, *args, **kw))
            del context, fn, args, kw, done   # nothing of the request stays with the thread


WORK, OUTSIDE = Threads(WORK_THREADS), Threads(OUTSIDE_THREADS, "grantstamp-outside")


async def in_thread(fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
    """What ``fn`` gives, called in one of WORK's threads (THREADS), whose errors hold nothing of the request
    (ERRORS). A request in the lookups' loop lets its turn go meanwhile, and waits for it again after (TURNS)."""
    return await _in(WORK, fn, args, kw)


async def out_there(fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
    """As in_thread(), in one of the threads for work that waits on another server (OUTSIDE)."""
    return await _in(OUTSIDE, fn, args, kw)


async def _in(threads: Threads, fn: Callable[..., Any], args: tuple[Any, ...], kw: dict[str, Any]) -> Any:
    turn = TURN.get()
    held = turn is not None and turn.held
    if held:
        turn.let_go()   # type: ignore[union-attr]
    got = [await asyncio.wrap_future(threads.run(SHARE.get(), fn, args, kw))]
    if held:
        await turn.take()   # type: ignore[union-attr]
    return settled(*got.pop())   # held by no variable here, where an error would come to hold it


class RoutesLoop:
    """An event loop in a thread of its own, started when the first route needs it. ``many``: its uses of the
    database stand for a line of many networks (db.FOR_MANY)."""

    def __init__(self, name: str, many: bool = False) -> None:
        self.name, self.many, self._starting = name, many, threading.Lock()
        self._runs: tuple[asyncio.AbstractEventLoop, asyncio.Event] | None = None

    @staticmethod
    def _run(up: Future[tuple[asyncio.AbstractEventLoop, asyncio.Event]], many: bool) -> None:
        async def stay() -> None:
            stop = asyncio.Event()
            up.set_result((asyncio.get_running_loop(), stop))
            await stop.wait()
        me = threading.get_ident()
        if many:
            FOR_MANY.add(me)
        try:
            asyncio.run(stay())
        finally:
            FOR_MANY.discard(me)

    def _loop(self) -> asyncio.AbstractEventLoop:
        with self._starting:
            if self._runs is None:
                up: Future[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = Future()
                threading.Thread(target=self._run, args=(up, self.many), name=self.name, daemon=True).start()
                self._runs = up.result()
            return self._runs[0]

    async def run(self, work: Coroutine[Any, Any, Any]) -> Any:
        """The result of ``work``, run in this loop. It is cancelled when its caller is."""
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(work, self._loop()))

    def close(self) -> None:
        with self._starting:
            runs, self._runs = self._runs, None
        if runs is not None and not runs[0].is_closed():
            runs[0].call_soon_threadsafe(runs[1].set)


class KeepReceive:
    """Keeps the server's own ``receive`` in the scope of each request, so that _left() reads it there. Read through
    each middleware that wraps it, every read made a task group, and the end of the wait left them in rings, some
    14 KB for each request (fifteenth review). The outermost of the app's middleware."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        scope[RECEIVE] = receive
        try:
            await self.app(scope, receive, send)
        finally:   # the server's request holds the scope, and this its request: else they would hold each other
            scope.pop(RECEIVE, None)


async def _left(request: Request) -> None:
    """Return once the request's sender has left, as the network's loop hears of it. The body is all in by then, so
    nothing else reads from the request. If that cannot be told, never (fourteenth review)."""
    receive = request.scope.get(RECEIVE, request.receive)
    try:
        while (await receive())["type"] != "http.disconnect":
            pass
    except Exception:  # noqa: BLE001
        await asyncio.Event().wait()


class AtWork:
    """The requests at work or waiting, by the networks that they come from (0.7.8). ``networks`` names a request's
    networks from the widest down, and ``most`` how many of each may be at once: of an IPv4 address or an IPv6 /48,
    then of one of its /56s, then of one of its /64s. Each request holds its connection, some 70 KB, so one
    network's crowd took the memory of all, in the line for the turn (fifteenth review) and in that of the routes'
    loop (sixteenth). The shares of the smaller networks leave room in a /48 to the others in it. Past them, a
    request is told at once to come back. Changed in the network's loop alone."""

    def __init__(self, networks: Callable[[Request], Sequence[str]], most: Sequence[int], busy: str) -> None:
        self.networks, self.most, self.busy = networks, tuple(most), busy
        self.by: Counter[str] = Counter()
        self.all = 0   # at work or waiting, of every network

    def enter(self, request: Request) -> list[str] | None:
        """The networks that the request now counts in, or None when one of them has as many as it may."""
        nets = list(self.networks(request))[:len(self.most)]
        if any(self.by[net] >= most for net, most in zip(nets, self.most)):
            return None
        for net in nets:
            self.by[net] += 1
        self.all += 1
        return nets

    def leave(self, nets: list[str]) -> None:
        for net in nets:
            self.by[net] -= 1
            if self.by[net] <= 0:
                del self.by[net]
        self.all -= 1


def keep_routes_off_the_network_loop(app: FastAPI, stay: frozenset[str], at_work: AtWork | None = None,
                                     inside: Any = None, free: frozenset[str] = frozenset(),
                                     admit: Any = None) -> None:
    """Every route that ``app`` is given from now on runs in the routes' loop if it is ``async def``, and is called from
    the answers' loop if it is ``def`` (ANSWERS). Not so those of the paths in ``stay``, which must answer whatever else
    happens and use no database. ``at_work`` counts those that it moves, and turns away those past its shares.
    The routes in ``free``, as "METHOD path", never use the database in their loop: those of matching, which wait for
    the turn and work in worker threads, and a few others. In the tests, one that did would be an error
    (db.FREE_LOOP). The other ``async def`` routes run in the lookups' loop, one at a time, in turn (TURNS).
    ``inside``: what lets them in, as Turn says. It must hand the turn on only once those that are ready to run there
    have come into line (app.Gate). Handed on at once, the next was chosen before they came, and they began in the
    order they came, each to its end. ``admit``: what lets a ``def`` route take a thread (THREADS), with ``await
    admit.enter(request)`` and ``admit.leave(request)``, in the answers' loop."""
    routes, lookups = RoutesLoop("grantstamp-routes"), RoutesLoop("grantstamp-lookups", many=True)
    answers = RoutesLoop("grantstamp-answers")
    for each in (routes, lookups, answers):
        weakref.finalize(app, each.close)

    class Route(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()
            if self.path in stay:
                return handler
            is_free = any(f"{method} {self.path}" in free for method in self.methods)
            loop = (routes if is_free else lookups) if inspect.iscoroutinefunction(self.endpoint) else answers

            async def answered(request: Request) -> Response:
                turn = TURN.get()
                try:
                    if loop is routes:
                        FREE_LOOP.set(threading.get_ident())   # in this task's context alone
                    if turn is not None:
                        await turn.take(first=True)
                    if loop is answers and admit is not None:
                        request.state.in_line = True   # so it is taken out of line if its sender leaves
                        try:
                            await admit.enter(request)
                        finally:
                            request.state.in_line = False
                        try:
                            return await handler(request)
                        finally:
                            admit.leave(request)
                    return await handler(request)
                except HTTPException as exc:
                    if isinstance(exc.detail, str):
                        raise
                    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
                finally:
                    if turn is not None:
                        turn.let_go()

            async def run_there(request: Request) -> Response:
                nets = at_work.enter(request) if at_work is not None else []
                if nets is None:   # its networks have as many at work or waiting as they may
                    return JSONResponse({"detail": at_work.busy, "busy": True},   # type: ignore[union-attr]
                                        status_code=503, headers={"Retry-After": "15"})
                try:
                    return await worked(request)
                finally:
                    if at_work is not None:
                        at_work.leave(nets)

            async def worked(request: Request) -> Response:
                # as the app's middleware holds it: neither copied nor awaited in the other loop. It reads the body of
                # every request that uses the database, and a route that does not reads none
                held = request.scope.get(BODY)
                request._body = held.data if held is not None else b""
                turn = Turn(inside, request) if inside is not None and loop is lookups else None
                given = TURN.set(turn)   # in the context of the work, copied as it is sent to its loop
                try:
                    work = asyncio.ensure_future(loop.run(answered(request)))
                finally:
                    TURN.reset(given)
                gone = asyncio.ensure_future(_left(request))
                try:
                    await asyncio.wait({work, gone}, return_when=asyncio.FIRST_COMPLETED)
                    while not work.done():   # its sender has left. Only one that waits for its turn stops for that
                        if turn is not None:
                            turn.sender_left()
                        elif getattr(request.state, "in_line", False):
                            work.cancel()
                        await asyncio.wait({work}, timeout=1)
                finally:
                    gone.cancel()
                try:
                    return work.result() if not work.cancelled() else Response(status_code=400)
                finally:   # an error that is raised here holds this frame, which then holds neither task (ERRORS)
                    del work, gone
            return run_there

    app.router.route_class = Route
