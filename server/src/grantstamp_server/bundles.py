# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Reads the JSON of a check or an upload into little memory (0.7.8).

Almost all of a large request is features: 16 hex digits each, in a list for each layer of each file. In JSON one takes
19 bytes. As text in a Python list it takes some 80, and as a number some 40 more. So a check of 40 MiB from the lab,
one repository of notebooks, took 780 MB, and the hosted instance has 512 MB.

Here each list of features becomes one Features, 8 bytes a feature. The lists that clients send, in lower case and with
one space or none between two features, are lifted out of the body before the JSON is parsed, so their text never
becomes Python objects. A list written another way is turned into a Features as soon as its layer is parsed. A list
that holds anything but 16 hex digits stays as it is, for the endpoint to refuse. digest() gives such a document the
digest that the document as sent has, whichever way its lists were written.

VALUES. What is left of the document becomes Python objects, which take far more memory than their text. Each object
costs the text a comma, a colon or an opening bracket. So these are counted before the text is parsed, and a document
may hold MAX_VALUES of them, and MAX_TEXT bytes. The largest of the lab's 159 real checks holds 204,000 of them besides
its features, in 1.4 MB. A part of an upload holds at most 16 MiB of entries, and one from a client before 0.7.2 may
hold signatures.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from typing import Any, Iterator

import numpy as np

from grantstamp.util import canonical_json, hex_to_u64

MAX_VALUES = 500_000
MAX_TEXT = 17 * 1024 * 1024
_ROWS = 65_536   # how many features one step handles, so that a step's copies stay small
_SHORT = 64      # a list of at most this many is read as text, several times as fast as through arrays
_LIST = {b",": re.compile(rb'"[0-9a-f]{16}"(?:,"[0-9a-f]{16}")*'),
         b", ": re.compile(rb'"[0-9a-f]{16}"(?:, "[0-9a-f]{16}")*')}
_LAYER = b'"h":'
_NIBBLE = np.full(256, 255, dtype=np.uint8)   # what each byte is worth as a hex digit in lower case, or 255
_NIBBLE[np.frombuffer(b"0123456789abcdef", dtype=np.uint8)] = np.arange(16, dtype=np.uint8)
_QUOTE, _COMMA = ord('"'), ord(",")


class TooMuch(ValueError):
    """A document that holds more than VALUES allows."""


class Features:
    """The features of one layer, as a request gave them: ``raw`` holds 8 bytes for each, in order. It stands where the
    list of texts stood, with its length and its texts one by one. ``text`` holds the digits as sent when some were in
    upper case, since the digest of the request covers them."""

    __slots__ = ("raw", "text")

    def __init__(self, raw: bytes, text: bytes | None = None) -> None:
        self.raw, self.text = raw, text

    @classmethod
    def of(cls, texts: Any) -> Features | None:
        """A list of texts as Features, or None if any is not exactly 16 hex digits."""
        if isinstance(texts, Features):
            return texts
        if not isinstance(texts, list):
            return None
        if not texts:
            return cls(b"")
        try:
            joined = "".join(texts)   # a TypeError unless all are texts
            if len(joined) != 16 * len(texts) or max(map(len, texts)) != 16:
                return None
            raw = bytes.fromhex(joined)   # it passes over spaces, so the length shows them
        except (TypeError, ValueError):
            return None
        if len(raw) != 8 * len(texts):
            return None
        return cls(raw, None if raw.hex() == joined else joined.encode("ascii"))

    @classmethod
    def lifted(cls, body: bytes, start: int, end: int) -> Features | None:
        """The features whose JSON lies between these places, the text of a list without its brackets. Each is a quote,
        16 digits and a quote, with a comma between two, or a comma and a space. None if they are written another
        way."""
        between = b", " if body[start + 18:start + 20] == b", " else b","
        step = 18 + len(between)
        n, rest = divmod(end - start + len(between), step)
        if n < 1 or rest:
            return None
        if n <= _SHORT:
            if not _LIST[between].fullmatch(body, start, end):
                return None
            return cls(bytes.fromhex(body[start + 1:end - 1].replace(b'"' + between + b'"', b"").decode("ascii")))
        ends = np.frombuffer(between, dtype=np.uint8)
        out = []
        for lo in range(0, n, _ROWS):
            k = min(_ROWS, n - lo)
            last = lo + k == n
            text = np.frombuffer(body, dtype=np.uint8, count=step * k - (len(between) if last else 0),
                                 offset=start + step * lo)
            rows = (np.concatenate([text, ends]) if last else text).reshape(-1, step)
            if not ((rows[:, 0] == _QUOTE).all() and (rows[:, 17] == _QUOTE).all() and (rows[:, 18:] == ends).all()):
                return None
            digits = _NIBBLE[rows[:, 1:17]]
            if (digits == 255).any():
                return None
            out.append((digits[:, ::2] << 4 | digits[:, 1::2]).tobytes())
        return cls(b"".join(out))

    def __len__(self) -> int:
        return len(self.raw) // 8

    def __iter__(self) -> Iterator[str]:
        for lo in range(0, len(self), _ROWS):
            some = self._digits(lo).decode("ascii")
            for i in range(0, len(some), 16):
                yield some[i:i + 16]

    def __eq__(self, other: object) -> bool:
        """Equal to another with the same texts, and to the list of them."""
        if isinstance(other, Features):
            return self.raw == other.raw and self.text == other.text
        return list(self) == other if isinstance(other, list) else NotImplemented

    def __repr__(self) -> str:
        """As the list prints: where an endpoint takes the text of whatever it was sent, it is the text it was."""
        return repr(list(self))

    def _digits(self, lo: int) -> bytes:
        if self.text is not None:
            return self.text[16 * lo:16 * (lo + _ROWS)]
        return self.raw[8 * lo:8 * (lo + _ROWS)].hex().encode("ascii")

    def u64(self) -> Any:
        """The features as unsigned 64-bit numbers, in the order they were sent."""
        return np.frombuffer(self.raw, dtype=">u8").astype(np.uint64)

    def json(self) -> Iterator[bytes]:
        """The JSON of the list as sent, in pieces."""
        yield b"["
        n = len(self)
        for lo in range(0, n, _ROWS):
            digits = np.frombuffer(self._digits(lo), dtype=np.uint8).reshape(-1, 16)
            rows = np.empty((len(digits), 19), dtype=np.uint8)
            rows[:, 0] = rows[:, 17] = _QUOTE
            rows[:, 1:17] = digits
            rows[:, 18] = _COMMA
            piece = rows.tobytes()
            yield piece if lo + _ROWS < n else piece[:-1]
        yield b"]"


def numbers(features: Any) -> Any:
    """A layer's features, a Features or a list of texts, as unsigned 64-bit numbers in the order they were sent. A text
    that is not 16 hex digits is a ValueError."""
    if isinstance(features, Features):
        return features.u64()
    return np.array([hex_to_u64(x) for x in features], dtype=np.uint64)


def fits(text: bytes) -> bytes:
    """The text of a document, if it may be parsed (VALUES)."""
    if len(text) > MAX_TEXT:
        raise TooMuch(f"the request holds more than {MAX_TEXT:,} bytes besides its features")
    if sum(text.count(c) for c in (b",", b":", b"[", b"{")) > MAX_VALUES:
        raise TooMuch(f"the request's JSON holds more than {MAX_VALUES:,} values besides its features. Write a list of "
                      "features with no spaces in it, or one after each comma, and in lower case")
    return text


def loads(body: bytes) -> Any:
    """The document that json.loads(body.decode()) gives, but with a Features for each list of features under "h". The
    same errors come from it, and a TooMuch for one that holds too much."""
    token = secrets.token_hex(16)   # names a list lifted out. Made for this call, so no body can hold it
    lifted: list[Features] = []
    parts: list[bytes] = []
    at, i = 0, body.find(_LAYER)
    while i >= 0:
        start = i + len(_LAYER)
        start += 1 if body[start:start + 1] == b" " else 0
        if body[start:start + 1] != b"[":
            i = body.find(_LAYER, start)
            continue
        end = body.find(b"]", start)   # digits, quotes and commas hold none, so a list of features ends here
        if end < 0:
            break
        got = Features.lifted(body, start + 1, end)
        if got is not None:
            if 4 * len(lifted) > MAX_VALUES:   # each stand-in, in its layer, counts as four
                raise TooMuch(f"the request holds more than {MAX_VALUES // 4:,} lists of features")
            parts += [body[at:start], f'{{"{token}":{len(lifted)}}}'.encode("ascii")]
            lifted.append(got)
            at = end + 1
        i = body.find(_LAYER, end)
    if lifted:
        body = b"".join([*parts, body[at:]])
    del parts

    def seen(d: dict[str, Any]) -> Any:
        if len(d) == 1 and token in d:
            return lifted[d[token]]
        h = d.get("h")
        if type(h) is list and h:
            got = Features.of(h)
            if got is not None:
                d["h"] = got
        return d
    return json.loads(fits(body).decode("utf-8") or "{}", object_hook=seen)


def plain(body: bytes) -> Any:
    """The document of a request that holds no bundle."""
    return json.loads(fits(body).decode("utf-8") or "{}")


def digest(obj: Any) -> str:
    """grantstamp.util.digest_json() of a document that may hold Features: the SHA-256 of its canonical JSON."""
    token = secrets.token_hex(16)
    found: list[Features] = []

    def marked(o: Any) -> Any:
        """A copy with the token for each Features, in the order that sorted keys give them. With loops, not
        comprehensions: up to Python 3.11 those take a second frame, so half as deep a document would fail."""
        if isinstance(o, Features):
            found.append(o)
            return token
        if isinstance(o, dict):
            d = {}
            for k in (sorted(o) if all(isinstance(k, str) for k in o) else o):
                d[k] = marked(o[k])
            return d
        if isinstance(o, (list, tuple)):
            some = []
            for v in o:
                some.append(marked(v))
            return some
        return o
    h = hashlib.sha256()
    pieces = canonical_json(marked(obj)).split(f'"{token}"'.encode("ascii"))
    for i, piece in enumerate(pieces):
        h.update(piece)
        if i < len(found):
            for some in found[i].json():
                h.update(some)
    return h.hexdigest()
