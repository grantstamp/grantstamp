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


_QUOTE = re.compile(r"[\"']")
_BODY = {'"': re.compile(r'(?:[^"\\\n]|\\.)*'), "'": re.compile(r"(?:[^'\\\n]|\\.)*")}


def strip_block_comments(text: str) -> str:
    """COMMENT_BLOCK.sub(" ", text), in time in step with the text. The expression tries every opening in turn and
    reads to the end when none closes, so a text of openings took time that grows with its square (0.7.5 review).
    With no closing after an opening there is none after a later one either, so the rest stays."""
    out, at = [], 0
    while True:
        s = text.find("/*", at)
        if s < 0:
            break
        e = text.find("*/", s + 2)
        if e < 0:
            break
        out.append(text[at:s])
        out.append(" ")
        at = e + 2
    out.append(text[at:])
    return "".join(out)


def replace_strings(text: str) -> str:
    """STRING_LIT.sub(' "S" ', text), in time in step with the text. A literal's parts have one reading, so a try
    from a quote ends at the same quote or fails at a line break, a lone backslash or the end. Every quote of the
    same kind before that point was escaped in it, and a try from one of them reads the rest the same way and
    fails there too, so it is skipped. Quotes of the other kind are still tried."""
    out, at, i = [], 0, 0
    futile = {'"': -1, "'": -1}
    while True:
        m = _QUOTE.search(text, i)
        if m is None:
            break
        p = m.start()
        q = text[p]
        if p < futile[q]:   # the next try is at a quote of the other kind before that point, or at any after it
            other = text.find("'" if q == '"' else '"', p + 1, futile[q])
            i = other if other >= 0 else futile[q]
            continue
        j = _BODY[q].match(text, p + 1).end()
        if j < len(text) and text[j] == q:
            out.append(text[at:p])
            out.append(' "S" ')
            at = i = j + 1
        else:
            futile[q] = j
            i = p + 1
    out.append(text[at:])
    return "".join(out)


def tokens(text: str) -> list[str]:
    text = strip_block_comments(text)
    text = replace_strings(text)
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
