# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Cheap file-kind detection from magic bytes and extensions."""

from __future__ import annotations

import re
from pathlib import PurePath

from .image import IMAGE_EXTENSIONS
from .strings import CODE_EXTENSIONS

ARCHIVE_EXTENSIONS = {".zip", ".jar", ".apk", ".aab", ".ipa", ".xpi", ".nupkg", ".whl", ".pak.zip"}
TAR_EXTENSIONS = {".tar"}


def detect(head: bytes, name: str) -> str:
    ext = PurePath(name).suffix.lower()
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe":
        return "java-class" if ext == ".class" else "macho"
    if head[:4] == b"XEX2":
        return "xex"
    if head[:4] == b"dex\n":
        return "dex"
    if head[:4] == b"\x00asm":
        return "wasm"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    if head[:8] == b"\x89PNG\r\n\x1a\n" or head[:3] == b"\xff\xd8\xff" or head[:6] in (b"GIF87a", b"GIF89a") \
            or head[:2] == b"BM" or (head[:4] == b"RIFF" and head[8:12] == b"WEBP") or head[:4] == b"DDS ":
        return "image"
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if is_text(head):
        return "code" if ext in CODE_EXTENSIONS else "text"
    return "binary"


def executable(kind: str, head: bytes) -> bool:
    """Whether a file is an executable whose header checks out: a PE whose DOS header points, within the first
    64 KiB, to its signature "PE\\0\\0", or an ELF whose identification bytes give a class and a byte order of 1 or
    2, and version 1."""
    if kind == "pe" and len(head) >= 0x40:
        at = int.from_bytes(head[0x3C:0x40], "little")
        return head[at:at + 4] == b"PE\x00\x00"
    return kind == "elf" and len(head) >= 7 and head[4] in (1, 2) and head[5] in (1, 2) and head[6] == 1


_BINARY_SIGNATURES = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                      b"\xca\xfe\xba\xbe", b"XEX2", b"\x00asm", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff",
                      b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00")
_DIB_HEADERS = (12, 40, 52, 56, 64, 108, 124)   # the sizes of a BMP's information header


def binary_format(head: bytes) -> bool:
    """Whether a file starts as a program or an image of a known format: a Mach-O, Java class, XEX2, WebAssembly,
    PNG, JPEG, TIFF or ICO file by its signature, which no text starts with, or a PE, ELF, DEX, GIF, BMP, WebP or DDS
    file whose header checks out, so that a text that only starts with the same letters, such as "MZ", "BM" or
    "GIF89a", is not taken for one (eighth review). Such a file gets no prose layer: its tables, palettes, pixels
    and metadata are no words of its own, and two such files share them (ninth review). A copy deliberately made
    to start as one is a disguise, which no look at a header can tell from the real thing."""
    if head.startswith(_BINARY_SIGNATURES):
        return True
    if head[:2] == b"MZ":
        return executable("pe", head)
    if head[:4] == b"\x7fELF":
        return executable("elf", head)
    if head[:4] == b"dex\n":
        return head[4:7].isdigit() and head[7:8] == b"\x00"
    if head[:6] in (b"GIF87a", b"GIF89a") and len(head) >= 13:
        at = 13 + (3 << ((head[10] & 7) + 1) if head[10] & 0x80 else 0)   # after the global colour table
        if head[at:at + 1] == b"\x21":   # an extension, by its label
            return head[at + 1:at + 2] in (b"\x01", b"\xf9", b"\xfe", b"\xff")
        if head[at:at + 1] == b"\x2c" and len(head) > at + 9:   # an image: its LZW minimum code size
            at += 10 + (3 << ((head[at + 9] & 7) + 1) if head[at + 9] & 0x80 else 0)
            return len(head) > at and 2 <= head[at] <= 8
        return False
    if head[:2] == b"BM":
        return len(head) >= 18 and int.from_bytes(head[14:18], "little") in _DIB_HEADERS
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return head[12:16] in (b"VP8 ", b"VP8L", b"VP8X")
    if head[:4] == b"DDS ":
        return head[4:8] == b"\x7c\x00\x00\x00"
    return False


def reads_as_text(kind: str, head: bytes) -> bool:
    """Whether a file gets the prose layer, given its first 64 KiB: any file but code and a program or an image whose
    format checks out (binary_format), if its start reads as text (text_start). A NUL made a text binary, and two
    letters such as "BM" or "MZ" an image or a program, so either had hidden a copy from the prose layer (seventh
    and eighth reviews). Code keeps winnow, and a program or an image its own layers."""
    return kind != "code" and not binary_format(head) and text_start(head)


_LONE = re.compile("[\ud800-\udfff]")   # a surrogate left alone once pairs are decoded


def utf16_units(data: bytes, big: bool) -> str:
    """UTF-16, as the Encoding Standard decodes it: each code unit that is no part of a surrogate pair gives U+FFFD,
    and an odd last byte too, but one U+FFFD for it and a lead surrogate just before it."""
    even = len(data) & ~1
    text = data[:even].decode("utf-16-be" if big else "utf-16-le", "surrogatepass")
    if even < len(data) and not (text and "\ud800" <= text[-1] <= "\udbff"):
        text += "\ufffd"
    return _LONE.sub("\ufffd", text)


def text_start(head: bytes) -> bool:
    """Whether a file's start reads as text. Of its first 8 KiB, at least 95% must be text:
    - after a UTF-16 byte order mark, its characters but NUL, of which the C0 and C1 controls other than tab, line
      feed and carriage return, and U+FFFD, are not text
    - if the first 64 KiB hold no NUL byte, 0x09, 0x0A, 0x0D, 0x20 to 0x7E and every byte from 0x80 are text, so a
      text in any 8-bit encoding reads as text
    - otherwise the NUL bytes must be at most 1% of the first 64 KiB, or all at even or all at odd places, as in
      UTF-16 without a byte order mark, and with them left out, 0x09, 0x0A, 0x0D, 0x20 to 0x7E and the bytes of
      well-formed UTF-8 sequences are text. NUL bytes are the mark of binary data, whose other bytes would read as
      Latin-1 letters (ninth review), so a file that holds more must read as ASCII or UTF-8 without them."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        chars = utf16_units(head[2:8194], head[0] == 0xFE).replace("\x00", "")
        bad = sum(1 for c in chars if c < " " and c not in "\t\n\r" or "\x7f" <= c <= "\x9f" or c == "\ufffd")
        return bool(chars) and 20 * bad <= len(chars)
    nuls = head.count(b"\x00")
    if not nuls:
        return bool(head) and is_text(head)
    if 100 * nuls > len(head) and nuls not in (head[0::2].count(0), head[1::2].count(0)):
        return False
    sample = head.replace(b"\x00", b"")[:8192]
    text = sample.decode("utf-8", errors="surrogateescape")
    bad = sum(1 for c in text if c < " " and c not in "\t\n\r" or c == "\x7f" or "\udc80" <= c <= "\udcff")
    return bool(sample) and 20 * bad <= len(sample)


def is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head:
        return False
    sample = head[:8192]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return printable / len(sample) >= 0.95


EXECUTABLE_KINDS = {"pe", "elf", "macho", "xex", "dex", "wasm", "java-class"}
