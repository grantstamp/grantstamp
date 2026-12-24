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

ERRORS. An error holds the calls that it passed through, and so all that they had at hand: a request's body, or the
document parsed from it. When a worker thread hands it to a loop, it also ends up in a ring. One of those calls holds
the future, and the future holds the error. Python frees a ring only when it next looks for rings, which can be many
requests later. in_thread() hands an error over without what the calls held, and in no ring.
"""

from __future__ import annotations

import asyncio
import inspect
import threading
import traceback
import weakref
from concurrent.futures import Future
from collections import Counter
from typing import Any, Callable, Coroutine, Sequence

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool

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


async def in_thread(fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
    """What ``fn`` gives, called in a worker thread, whose errors hold nothing of the request (ERRORS)."""
    return settled(*await run_in_threadpool(caught, fn, *args, **kw))


class RoutesLoop:
    """An event loop in a thread of its own, started when the first route needs it."""

    def __init__(self, name: str) -> None:
        self.name, self._starting = name, threading.Lock()
        self._runs: tuple[asyncio.AbstractEventLoop, asyncio.Event] | None = None

    @staticmethod
    def _run(up: Future[tuple[asyncio.AbstractEventLoop, asyncio.Event]]) -> None:
        async def stay() -> None:
            stop = asyncio.Event()
            up.set_result((asyncio.get_running_loop(), stop))
            await stop.wait()
        asyncio.run(stay())

    def _loop(self) -> asyncio.AbstractEventLoop:
        with self._starting:
            if self._runs is None:
                up: Future[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = Future()
                threading.Thread(target=self._run, args=(up,), name=self.name, daemon=True).start()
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


def keep_routes_off_the_network_loop(app: FastAPI, stay: frozenset[str], at_work: AtWork | None = None) -> None:
    """Every route that ``app`` is given from now on runs in the routes' loop if it is ``async def``, and is called from
    the answers' loop if it is ``def`` (ANSWERS). Not so those of the paths in ``stay``, which must answer whatever else
    happens and use no database. ``at_work`` counts those that it moves, and turns away those past its shares."""
    routes, answers = RoutesLoop("grantstamp-routes"), RoutesLoop("grantstamp-answers")
    weakref.finalize(app, routes.close)
    weakref.finalize(app, answers.close)

    class Route(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()
            if self.path in stay:
                return handler
            loop = routes if inspect.iscoroutinefunction(self.endpoint) else answers

            async def answered(request: Request) -> Response:
                try:
                    return await handler(request)
                except HTTPException as exc:
                    if isinstance(exc.detail, str):
                        raise
                    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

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
                work = asyncio.ensure_future(loop.run(answered(request)))
                gone = asyncio.ensure_future(_left(request))
                try:
                    await asyncio.wait({work, gone}, return_when=asyncio.FIRST_COMPLETED)
                    while not work.done():   # its sender has left. Only one that waits for its turn stops for that
                        if getattr(request.state, "in_line", False):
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
