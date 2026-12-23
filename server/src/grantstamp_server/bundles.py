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

VALUES. What is left of the document becomes Python objects, which can take far more memory than their text. So the most
that they can take is worked out before the text is parsed, and a document that could take more than a request may is
refused. Each value costs the text a comma, a colon or an opening bracket, and each of those counts as VALUE bytes. That
is about the most one took in any shape of JSON tried here: a dict for each pair, with a key of its own. A real
request's take some 35. Text counts by its width. Python holds a text in 1, 2 or 4 bytes a character, whichever its
widest one needs, so one emoji makes a long text four times as large. It counts twice while it is parsed, as a whole
and in the values. Of the checks of the lab's 151 repositories, the largest held 243,000 values besides its features,
in 2.1 MB of text, which counts as 31 MB. A part of an upload holds at most 16 MiB of entries, and one from a client
before 0.7.2 may hold signatures.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sys
from typing import Any, Callable, Iterator

import numpy as np

from grantstamp.util import ODD_ESCAPE, canonical_json, hex_to_u64, holds_odd_text

# The most bytes that a value takes besides its text (VALUES). Python 3.10's dicts are larger
VALUE = 110 if sys.version_info >= (3, 11) else 135
MAX_MEMORY = 128 << 20    # the most a request's document may take, unless its caller says otherwise
PLAIN_MEMORY = 40 << 20   # and one that holds no bundle. The largest, a call to the token service, counts as 35 MB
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


class OddText(ValueError):
    """A document with a text that could be neither stored nor digested."""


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
        return f"Features({len(self)})"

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


_TEXT = re.compile(rb'"[^"]*"')   # a text in JSON that holds no quote


def weigh(text: bytes | bytearray) -> tuple[int, int]:
    """The most memory that this JSON takes while it is parsed, and the most that its values take after (VALUES)."""
    top = 0 if text.isascii() else int(np.frombuffer(text, dtype=np.uint8).max())   # the first byte of its widest one
    width = 4 if top >= 0xF0 else 2 if top >= 0xC4 else 1
    values = VALUE * sum(text.count(c) for c in (b",", b":", b"[", b"{")) + len(text)
    longest = 0
    if width > 1 or b"\\u" in text:
        # Which of its texts are wide: an escape can stand for a wide character too. A quote in one of them hides where
        # it ends, and a pattern that allows for quotes takes 120 bytes for each, so then all of it counts as wide
        for one in [text] if b'\\"' in text else (m.group() for m in _TEXT.finditer(text)):
            if b"\\u" in one or not one.isascii():
                # An escape writes one character as six. One behind another backslash may be none
                chars = len(one) - 5 * (one.count(b"\\u") - one.count(b"\\\\u"))
                values += max(0, 4 * chars - len(one))
                longest = max(longest, chars)
    # A text with escapes is put together in a buffer that grows, and is made anew each time it turns wider, from 2
    # bytes a character to 4 too. The document is decoded into such a buffer first, before any value is made
    decoding = 6 * len(text) if width == 4 else 0
    return max(decoding, values + len(text) * width + 7 * longest // 2), values


def _parsed(text: bytes | bytearray, most: int, hook: Callable[[dict[str, Any]], Any] | None = None,
            remedy: str = "", need: Callable[[int], None] | None = None) -> tuple[Any, int]:
    """The document, if it may be parsed, and the most memory that it takes (VALUES). ``remedy``: what its sender can do
    if it may not. ``need``: called with the memory that the parse can take, before it."""
    parsing, held = weigh(text)
    if parsing > most:
        raise TooMuch(f"the request's JSON could take more than {most / 2**20:,.0f} MB of memory besides its features, "
                      "the most it may here" + (f". {remedy}. Features count too in a list written with upper-case "
                                                "letters, or with other spaces than one after each comma" if remedy
                                                else ""))
    if need is not None:
        need(parsing)
    doc = json.loads(text.decode("utf-8") or "{}", object_hook=hook)
    if ODD_ESCAPE.search(text) and holds_odd_text(doc):   # UTF-8 itself holds neither, but an escape can
        raise OddText("the request holds a text that is not Unicode, or a NUL")
    return doc, held


def loads(body: bytes | bytearray, most: int = MAX_MEMORY, remedy: str = "",
          need: Callable[[int], None] | None = None) -> tuple[Any, int]:
    """The document that json.loads(body.decode()) gives, but with a Features for each list of features under "h", and
    the most memory that it takes besides those. The same errors come from it, and a TooMuch for one that could take
    more than ``most`` bytes, which says what its sender can do (``remedy``). ``need``: as in _parsed()."""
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
            if 4 * VALUE * len(lifted) > most:   # each stand-in, in its layer, counts as four values
                raise TooMuch(f"the request holds more than {most // (4 * VALUE):,} lists of features"
                              + (f". {remedy}" if remedy else ""))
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
    return _parsed(body, most, seen, remedy, need)


def plain(body: bytes | bytearray, most: int = PLAIN_MEMORY) -> Any:
    """The document of a request that holds no bundle."""
    return _parsed(body, most)[0]


def digest(obj: Any) -> str:
    """grantstamp.util.digest_json() of a document that may hold Features: the SHA-256 of its canonical JSON."""
    token = secrets.token_hex(16)
    found: list[Features] = []   # in the order that sorted keys give them

    def stand_in(o: Any) -> str:
        if not isinstance(o, Features):
            raise TypeError(f"{type(o).__name__} has no form in JSON")
        found.append(o)
        return token
    h = hashlib.sha256()
    for i, piece in enumerate(canonical_json(obj, stand_in).split(f'"{token}"'.encode("ascii"))):
        h.update(piece)
        if i < len(found):
            for some in found[i].json():
                h.update(some)
    return h.hexdigest()
