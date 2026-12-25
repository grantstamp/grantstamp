# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Long answers: pages of the log, proofs, and the evidence of maps (0.7.8).

An answer can list very many entries of the log. It is written as they come from the database, and only its text is
held, until its reader has it. A reader can be slow, and can ask for many. So these answers hold at most ANSWERS bytes
together. Where one more passes that, the address whose answers hold the most gives way: the last of them is refused, or
cut off if it is being sent. So no address keeps the answers of another out. One answer alone may be longer.

An answer is sent in parts, each once the reader took the one before. So what a slow reader has yet to take waits here,
where it counts, and not a second time in its connection. A reader must take SLOWEST bytes a second on average, once
READER_WAITS seconds are over. One that does not is cut off. Its connection ends before the answer does, so it knows.

STALLED. A reader can also ask for something and take nothing of it at all, be it a page or a file of a map. Some parts
of the answer then wait in its connection. Such a connection ends after a minute, whatever was asked for (Registry).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from collections.abc import Generator, Iterator, Mapping
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import Response

ANSWERS = 32 << 20
PART = 64 << 10                         # sent at once. An answer that is no longer counts nowhere, and always goes out
SLOWEST, READER_WAITS, STALLED = 20_000, 30, 60
CUT = "grantstamp.cut"                  # in a request's scope: what ends its connection at once


class Registry(FastAPI):
    """The app, which can end the connection of a reader that takes nothing (STALLED). Only the server that runs it
    knows the connection. With uvicorn, what sends an answer belongs to an object that has it. With any other server,
    the parts that wait in a connection stay until its reader has gone."""

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        connection = getattr(getattr(send, "__self__", None), "transport", None)
        if connection is None:
            return await super().__call__(scope, receive, send)
        scope[CUT] = connection.abort
        loop = asyncio.get_running_loop()

        async def timely(message: Any) -> None:
            ends = loop.call_later(STALLED, connection.abort)
            try:
                await send(message)
            finally:
                ends.cancel()
        await super().__call__(scope, receive, timely)


class Answers:
    """What the long answers hold together, at most ``most`` bytes."""

    def __init__(self, most: int = ANSWERS) -> None:
        self.most = most
        self.lock = threading.Lock()    # they are written in worker threads
        self.rooms: list[Room] = []     # in the order they began

    def room(self, address: str) -> Room:
        """Room for an answer to a reader at this address."""
        return Room(self, address)

    def held(self) -> int:
        return sum(r.size for r in self.rooms if not r.over)


class Room:
    """What one answer holds of Answers."""

    def __init__(self, answers: Answers, address: str) -> None:
        self.answers, self.address, self.size = answers, address, 0
        self.gone = False     # it gave way to another
        self.over = False     # it holds nothing any more. Set without the lock: Python can free an answer anywhere

    def grow(self, size: int) -> None:
        """Hold so many bytes from now on, or refuse the request."""
        if size <= PART:
            return
        with self.answers.lock:
            rooms = [r for r in self.answers.rooms if not r.over]
            if not self.size and not self.gone:
                rooms.append(self)
            self.size = size
            while not self.gone and len(rooms) > 1 and sum(r.size for r in rooms) > self.answers.most:
                by: Counter[str] = Counter()
                for r in rooms:
                    by[r.address] += r.size
                most = max(by.values())
                last = [r for r in rooms if by[r.address] == most][-1]
                last.gone = True
                rooms.remove(last)
            self.answers.rooms = rooms
        if self.gone:
            raise HTTPException(503, "the registry is sending other long answers: try again shortly",
                                headers={"Retry-After": "15"})


class Long(Response):
    """An answer that is sent in parts, to a reader that takes them."""

    def __init__(self, text: bytearray, room: Room, headers: Mapping[str, str]) -> None:
        super().__init__(media_type="application/json", headers={**headers, "content-length": str(len(text))})
        self.body, self.room = memoryview(text), room

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        ends = time.monotonic() + READER_WAITS + len(self.body) / SLOWEST
        sending: asyncio.Future[None] | None = None
        try:
            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            for i in range(0, len(self.body), PART):
                part = bytes(self.body[i:i + PART])
                sending = asyncio.ensure_future(send({"type": "http.response.body", "body": part, "more_body": True}))
                while not sending.done():
                    left = ends - time.monotonic()
                    if self.room.gone or left <= 0:
                        scope.get(CUT, bool)()
                        return
                    await asyncio.wait({sending}, timeout=min(1.0, left))
                sending.result()
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            if sending is not None:
                sending.cancel()   # nothing, once it is done
            self.room.over, self.body = True, memoryview(b"")

    def __del__(self) -> None:   # also of an answer whose reader left before it began
        self.room.over = True


def written(said: dict[str, Any], headers: Mapping[str, str] | None = None, room: Room | None = None) -> Response:
    """An answer, as JSON. An iterator in it is a list that comes some at a time. Each part is held only as text once it
    came, so the answer takes little more than its own length."""
    def text(value: Any) -> bytes:   # as FastAPI writes an answer
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    room, out = room or Answers().room(""), bytearray(b"{")
    try:
        for name, value in said.items():
            out += (b"," if len(out) > 1 else b"") + text(name) + b":"
            if isinstance(value, Iterator):
                out += b"["
                for part in filter(None, value):
                    out += (b"" if out.endswith(b"[") else b",") + text(part)[1:-1]
                    room.grow(len(out))
                out += b"]"
            else:
                out += text(value)
        out += b"}"
        room.grow(len(out))
    except BaseException:   # it holds the calls that it passed through, and so this text and what the lists hold
        room.over = True
        out.clear()
        for value in said.values():
            if isinstance(value, Generator):
                value.close()
        raise
    return Long(out, room, headers or {})
