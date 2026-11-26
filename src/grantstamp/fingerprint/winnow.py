# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Code and text similarity by winnowing (Schleimer, Wilkerson and Aiken, 2003).

The same algorithm MOSS uses for plagiarism detection. Source text is
tokenised, identifiers are normalised (so renaming variables does not hide a
copy), every run of K tokens is hashed, and in every window of W hashes the
minimum is kept. Any shared run of at least K + W - 1 tokens is guaranteed to
produce a shared fingerprint.
"""

from __future__ import annotations

import re

from .sampling import DOMAIN_WINNOW, h64

K = 12
W = 8

TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^\sA-Za-z0-9_]")
COMMENT_LINE = re.compile(r"(//|#)[^\n]*")
COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.S)
STRING_LIT = re.compile(r'"(?:[^"\\\n]|\\.)*"' + r"|'(?:[^'\\\n]|\\.)*'")

KEYWORDS = set(
    """
    if else for while do switch case default break continue return goto try catch finally throw
    class struct union enum interface namespace using import package module public private protected
    static const volatile extern inline virtual override final abstract new delete this self super
    void int char short long float double bool boolean unsigned signed auto var let def fn func function
    true false null nil none None True False and or not in is lambda yield async await match
    """.split()
)


def tokens(text: str) -> list[str]:
    text = COMMENT_BLOCK.sub(" ", text)
    text = STRING_LIT.sub(' "S" ', text)
    text = COMMENT_LINE.sub(" ", text)
    out = []
    for t in TOKEN.findall(text):
        c = t[0]
        if c == "_" or ("a" <= c <= "z") or ("A" <= c <= "Z"):
            out.append(t if t in KEYWORDS else "I")
        elif "0" <= c <= "9":
            out.append("N")
        else:
            out.append(t)
    return out


def fingerprints(text: str) -> list[int]:
    toks = tokens(text)
    if len(toks) < K:
        return []
    grams = [h64(DOMAIN_WINNOW, " ".join(toks[i:i + K]).encode("utf-8")) for i in range(len(toks) - K + 1)]
    if len(grams) <= W:
        return [min(grams)]
    picked: set[int] = set()
    for i in range(len(grams) - W + 1):
        picked.add(min(grams[i:i + W]))
    return sorted(picked)
