# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Cheap file-kind detection from magic bytes and extensions."""

from __future__ import annotations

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


def reads_as_text(kind: str, head: bytes) -> bool:
    """Whether a file gets the prose layer: plain text, or a file that would be plain text but for its NUL bytes.
    A single NUL makes a file binary, and so would have hidden a text from the prose layer (seventh review)."""
    if kind == "text":
        return True
    rest = head.replace(b"\x00", b"")
    return kind == "binary" and bool(rest) and is_text(rest)


def is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head:
        return False
    sample = head[:8192]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return printable / len(sample) >= 0.95


EXECUTABLE_KINDS = {"pe", "elf", "macho", "xex", "dex", "wasm", "java-class"}
