# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""String features: the layer that survives recompiling, porting and decompiling.

Compilers, platform translators and decompilers change code bytes, but they
keep the program's text: UI messages, error strings, asset paths, shader names,
format strings. A decompiled C file still contains those strings as literals.
So we extract printable strings from binaries and string literals from source
code, normalise both the same way, and compare the sets.

The rules are simple on purpose so other implementations (including the
in-browser checker) produce identical features:

1. ASCII runs: maximal runs of bytes 0x20-0x7E, length >= 6, over raw bytes.
2. UTF-16LE runs (non-text files only): runs of (0x20-0x7E, 0x00) pairs, >= 6 chars.
3. Literal segments: inside every run that contains a double quote, take each
   "..." literal, split it on backslash escapes, keep the pieces.
4. Code files (by extension) contribute literal segments only, not whole lines.
5. Normalise: collapse whitespace, strip, keep if length >= 6, at least 4 ASCII
   letters, and at least 60% letters/digits/spaces. Truncate to 256 chars.
6. Split: identifier-like features (no spaces or slashes, e.g. "OpenBlob",
   "System.Runtime") form the "symbols" layer; the rest form "strings".
"""

from __future__ import annotations

import re

from .sampling import DOMAIN_STRING, h64

ASCII_RUN = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
LITERAL = re.compile(r'"((?:[^"\\]|\\.){4,})"')
ESCAPE = re.compile(r"\\(?:x[0-9A-Fa-f]{1,4}|u[0-9A-Fa-f]{4}|[0-7]{1,3}|.)")
_WS = re.compile(r"\s+")
# Identifier-like strings (no spaces, no path separators) are mostly API and symbol
# names shared by every program that links the same library. They go into a
# separate "symbols" layer with stricter thresholds.
SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:$@]*$")

MAX_LEN = 256

CODE_EXTENSIONS = {
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inl", ".m", ".mm",
    ".cs", ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".swift", ".js", ".jsx",
    ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".php", ".lua", ".gd", ".hlsl",
    ".glsl", ".shader", ".cg", ".vert", ".frag", ".comp", ".asm", ".s", ".dart",
    ".zig", ".nim", ".v", ".sv", ".vhd", ".sql", ".sh", ".ps1", ".pl", ".r",
}


def normalize(s: str) -> str | None:
    s = _WS.sub(" ", s).strip()
    if len(s) < 6:
        return None
    s = s[:MAX_LEN]
    letters = sum(1 for ch in s if ("a" <= ch <= "z") or ("A" <= ch <= "Z"))
    if letters < 4:
        return None
    good = sum(1 for ch in s if ch.isalnum() or ch == " ")
    if good * 10 < len(s) * 6:
        return None
    return s


def literals(run: str) -> list[str]:
    """What LITERAL.finditer(run) finds, its group, in time in step with the run. Each part of a literal has one
    reading, so a try from a quote either ends at an unescaped quote or fails. A try that ends at a quote too soon
    is followed by a try from that quote: one from an escaped quote before it would read the same parts and end
    there too. A try that reaches the end of the run read every later quote as escaped, and a try from any of them
    would read the rest the same way, so the search stops. As a regular expression it took time that grows with
    the square of such a run (third review)."""
    out = []
    n = len(run)
    i = run.find('"')
    while i >= 0:
        j, count, end = i + 1, 0, -1
        while j < n:
            c = run[j]
            if c == '"':
                end = j
                break
            if c == "\\":
                if j + 1 >= n:
                    break
                j += 2
            else:
                j += 1
            count += 1
        if end < 0:
            break
        if count >= 4:
            out.append(run[i + 1:end])
            i = run.find('"', end + 1)
        else:
            i = end
    return out


def _literal_segments(run: str) -> list[str]:
    out = []
    for lit in literals(run):
        for piece in ESCAPE.split(lit):
            out.append(piece)
    return out


def extract(data: bytes, *, is_code: bool, is_text: bool) -> set[str]:
    """Return the normalised string feature set for a file's bytes."""
    feats: set[str] = set()
    for m in ASCII_RUN.finditer(data):
        run = m.group(0).decode("ascii")
        if '"' in run:
            for seg in _literal_segments(run):
                n = normalize(seg)
                if n:
                    feats.add(n)
        if not is_code:
            n = normalize(run)
            if n:
                feats.add(n)
    if not is_text:
        for m in UTF16_RUN.finditer(data):
            run = m.group(0)[::2].decode("ascii")
            n = normalize(run)
            if n:
                feats.add(n)
    return feats


def split(feats: set[str]) -> tuple[set[str], set[str]]:
    """Return (specific strings, symbol-like strings)."""
    symbols = {f for f in feats if SYMBOL.match(f)}
    return feats - symbols, symbols


def hashes(feats: set[str]) -> list[int]:
    return [h64(DOMAIN_STRING, s.encode("ascii")) for s in feats]
