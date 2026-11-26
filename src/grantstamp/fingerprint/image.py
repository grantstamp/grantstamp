# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Perceptual difference hash (dHash) for images, if Pillow is installed.

Re-encoding, resizing or recompressing an image leaves its dHash within a few
bits of the original, so textures and artwork copied into a port still match.
"""

from __future__ import annotations

from pathlib import Path

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tga", ".tif", ".tiff", ".dds", ".ico"}

try:  # optional dependency
    from PIL import Image  # type: ignore

    HAVE_PIL = True
except Exception:  # noqa: BLE001
    HAVE_PIL = False


def dhash_path(path: Path) -> str | None:
    if not HAVE_PIL:
        return None
    try:
        with Image.open(path) as im:
            im = im.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            px = list(im.getdata())
    except Exception:  # noqa: BLE001
        return None
    bits = 0
    for y in range(8):
        row = px[y * 9:(y + 1) * 9]
        for x in range(8):
            bits = (bits << 1) | (1 if row[x] < row[x + 1] else 0)
    return f"{bits:016x}"


def hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def bands(dhash_hex: str) -> list[int]:
    """Four 16-bit bands tagged with their index; identical band => candidate match."""
    v = int(dhash_hex, 16)
    return [(i << 16) | ((v >> (48 - 16 * i)) & 0xFFFF) for i in range(4)]
