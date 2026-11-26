# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Content-defined chunking (CDC) with a vectorised buzhash, for byte-level similarity.

Chunk boundaries depend only on the bytes in a 32-byte rolling window, so an
insertion or a patch changes only the chunks around it; everything else still
matches. This is what lets a patched executable, an edited asset or a file
embedded inside a bigger archive still match its registered original.

The rolling hash is a polynomial hash over a 32-byte window, computed with
numpy prefix sums in 16 MiB blocks. The byte table and the multiplier are
fixed constants, so any implementation in any language reproduces the same
boundaries.
"""

from __future__ import annotations

import hashlib
import mmap
from pathlib import Path

import numpy as np

from .sampling import DOMAIN_CHUNK

WINDOW = 32
MASK_BITS = 12  # ~4 KiB expected distance between candidate boundaries
MIN_CHUNK = 2048
MAX_CHUNK = 65536
BLOCK = 16 * 1024 * 1024

# Protocol constants: T[i] = first 4 bytes (big-endian) of sha256("dm/buz/v1" || i);
# the rolling hash is the polynomial  h_i = sum_{j<WINDOW} T[b_{i-j}] * P^j  (mod 2^32).
_TABLE = np.array(
    [int.from_bytes(hashlib.sha256(b"dm/buz/v1" + bytes([i])).digest()[:4], "big") for i in range(256)],
    dtype=np.uint32,
)
_P = np.uint32(0x9E3779B1)                 # odd, so invertible mod 2^32
_Q = np.uint32(pow(0x9E3779B1, -1, 1 << 32))
_SHIFT = np.uint32(32 - MASK_BITS)
_POW_CACHE: dict[int, tuple[np.ndarray, np.ndarray]] = {}


def _powers(n: int) -> tuple[np.ndarray, np.ndarray]:
    """P^i and P^-i (mod 2^32) for i < n, cached per block size."""
    if n not in _POW_CACHE:
        if len(_POW_CACHE) > 4:
            _POW_CACHE.clear()
        with np.errstate(over="ignore"):
            p = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, _P, dtype=np.uint32)]), dtype=np.uint32)
            q = np.cumprod(np.concatenate([[np.uint32(1)], np.full(n - 1, _Q, dtype=np.uint32)]), dtype=np.uint32)
        _POW_CACHE[n] = (p, q)
    return _POW_CACHE[n]


def _candidates(buf: np.ndarray, offset: int) -> np.ndarray:
    """Global end offsets p where the window of bytes [p-WINDOW, p) hits the mask.

    With x_k = T[b_k], a_k = x_k * P^-k and S = cumsum(a):
    h_i = (S_i - S_{i-WINDOW}) * P^i, all mod 2^32. Six vector operations per block.
    """
    n = buf.shape[0]
    if n < WINDOW:
        return np.empty(0, dtype=np.int64)
    ppow, qpow = _powers(BLOCK + WINDOW)
    with np.errstate(over="ignore"):
        a = _TABLE[buf] * qpow[:n]
        s = np.cumsum(a, dtype=np.uint32)
        win = s[WINDOW - 1:].copy()
        win[1:] -= s[: n - WINDOW]
        h = win * ppow[WINDOW - 1:n]
    hits = np.flatnonzero((h >> _SHIFT) == 0) + (WINDOW - 1)
    return hits.astype(np.int64) + offset + 1


def boundaries(data, size: int) -> list[int]:
    """Chunk end offsets for the first ``size`` bytes of ``data`` (last one is ``size``)."""
    if size == 0:
        return []
    arr = np.frombuffer(data, dtype=np.uint8, count=size)
    parts = []
    start = 0
    while start < size:
        lo = max(0, start - (WINDOW - 1))
        hi = min(size, start + BLOCK)
        c = _candidates(arr[lo:hi], lo)
        parts.append(c[c > start].copy())
        start = hi
    del arr
    cands = np.concatenate(parts).tolist() if parts else []
    ends: list[int] = []
    last = 0
    for p in cands:
        while p - last > MAX_CHUNK:
            last += MAX_CHUNK
            ends.append(last)
        if p - last >= MIN_CHUNK:
            ends.append(p)
            last = p
    while size - last > MAX_CHUNK:
        last += MAX_CHUNK
        ends.append(last)
    if last < size:
        ends.append(size)
    return ends


def chunk_hashes(data, size: int) -> list[int]:
    base = hashlib.sha256(DOMAIN_CHUNK + b"\x00")
    out: list[int] = []
    prev = 0
    with memoryview(data) as mv:
        for end in boundaries(data, size):
            h = base.copy()
            piece = mv[prev:end]
            h.update(piece)
            piece.release()
            out.append(int.from_bytes(h.digest()[:8], "big"))
            prev = end
    return out


def chunk_hashes_file(path: Path, max_bytes: int) -> tuple[list[int], bool]:
    """Hash chunks of a file (memory-mapped). Returns (hashes, truncated)."""
    size = path.stat().st_size
    if size == 0:
        return [], False
    n = min(size, max_bytes)
    with open(path, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            hashes = chunk_hashes(mm, n)
        finally:
            try:
                mm.close()
            except BufferError:
                pass
    return hashes, size > max_bytes
