# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The event loop that answers the network never waits for the database (0.7.8).

Most of the registry's routes are ``async def``, and use the database one statement after another. The database has
one connection. While an upload is stored, its transaction holds that connection, and a route that needed it waited
on the event loop. Nothing was answered meanwhile. Beside an upload of 63 MiB and a few lookups, a health check
waited 11 seconds.

FastAPI's advice for a database library that cannot be awaited is a plain ``def`` route, which runs in a pool of
threads. But these routes were written to run one at a time. Between two awaits, nothing else changes what a route
has read: that no one else holds a key, an identity or a domain, for example. In a pool, two of them could both find
it free. Django has the same problem with code written for one thread, and runs all of it in one thread
(sync_to_async, thread_sensitive). So these routes keep one thread, but no longer the network's: a second event loop
runs them. The first one reads requests, sends answers and says that the registry is alive.

The database layer notices a use on the wrong loop (db.ConnectionLock).
"""

from __future__ import annotations

import asyncio
import inspect
import threading
import weakref
from concurrent.futures import Future
from typing import Any, Callable, Coroutine

from fastapi import FastAPI, Request, Response
from fastapi.routing import APIRoute

BODY = "grantstamp.body"   # in a request's scope: the body that the app's middleware has read (app.Body)


class RoutesLoop:
    """An event loop in a thread of its own, started when the first route needs it."""

    def __init__(self) -> None:
        self._starting = threading.Lock()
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
                threading.Thread(target=self._run, args=(up,), name="grantstamp-routes", daemon=True).start()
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


def keep_routes_off_the_network_loop(app: FastAPI, stay: frozenset[str]) -> None:
    """Every ``async def`` route that ``app`` is given from now on runs in the routes' loop, but those of the paths in
    ``stay``, which must answer whatever else happens and use no database. ``def`` routes run in worker threads, as
    before."""
    loop = RoutesLoop()
    weakref.finalize(app, loop.close)

    class Route(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()
            if self.path in stay or not inspect.iscoroutinefunction(self.endpoint):
                return handler

            async def run_there(request: Request) -> Response:
                # as the app's middleware holds it: neither copied nor awaited in the other loop. It reads the body of
                # every request that uses the database, and a route that does not reads none
                held = request.scope.get(BODY)
                request._body = held.data if held is not None else b""
                return await loop.run(handler(request))
            return run_there

    app.router.route_class = Route
