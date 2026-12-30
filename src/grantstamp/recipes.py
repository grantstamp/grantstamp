# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Fingerprint procedures ("recipes") that owners define and anyone can run.

The built-in layers treat every file the same way. An owner often knows better what makes their
content theirs: the dialogue lines of a script, the rows of a dataset, the sentences of a book. A
recipe is the owner's written procedure for turning a file into a set of items; each item is hashed
to one feature. The owner publishes the recipe with the stamp, and an agent runs the same recipe on
the file in front of it, so both sides compute the same features without the content leaving either
machine.

A recipe is data, not code. It is a short list of steps taken from the fixed set below, with no
regular expressions, no loops and no access to anything but the file's bytes, so running a stranger's
recipe is safe and takes time proportional to the file's size. Items shorter than MIN_ITEM bytes are
never hashed: a procedure cannot be written to match everything.

    {"format": "grantstamp.recipe/1",
     "name": "subtitle-lines",
     "about": "Each spoken line, without timing or markup, lower-cased.",
     "applies": {"extensions": [".srt", ".vtt"]},
     "steps": [{"op": "decode"}, {"op": "strip", "what": ["markup"]}, {"op": "lower"},
               {"op": "split", "by": "lines"}, {"op": "strip", "what": ["digits", "punctuation"]},
               {"op": "collapse"}, {"op": "drop", "shorter_than": 16}]}
"""

from __future__ import annotations

import hashlib
import json
import re
import string
from typing import Any

from .normalization import nfkc
from .util import canonical_json, shown

FORMAT = "grantstamp.recipe/1"
MAX_DOC_BYTES = 4096
MAX_STEPS = 12
MIN_ITEM = 12              # bytes; shorter items are never features
MAX_ITEM = 4096            # bytes; longer items are cut before hashing
MAX_INPUT = 32 * 1024 * 1024
MAX_ITEMS = 1_000_000
KINDS = ("text", "code", "binary", "pe", "elf", "macho", "java-class", "dex", "wasm", "xex", "image")
ENCODINGS = ("utf-8", "utf-16", "latin-1")
STRIP = ("punctuation", "digits", "whitespace", "markup")
SPLIT = ("lines", "paragraphs", "sentences", "words", "bytes")
JSON_TAKE = ("keys", "values", "pairs")

_PUNCT = {ord(c): " " for c in string.punctuation + "\u201c\u201d\u2018\u2019\u00ab\u00bb\u2026\u2013\u2014\u00a1\u00bf\u3001\u3002\u300c\u300d\u300e\u300f"}
_DIGITS = {ord(c): None for c in string.digits}
_MARKUP = re.compile(r"<[^<>\n]{0,400}>")
_SPACE = re.compile(r"\s+")
_SENTENCE = re.compile(r"(?<=[.!?\u3002\uff01\uff1f])\s+|\n+")
_PARAGRAPH = re.compile(r"\n\s*\n+")
_WORD = re.compile(r"\w+", re.UNICODE)


class RecipeError(ValueError):
    pass


# ---------------------------------------------------------------- validation
def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise RecipeError(msg)


def validate(doc: Any) -> dict[str, Any]:
    """Check a recipe and return it in normal form. Raises RecipeError with the reason."""
    _need(isinstance(doc, dict), "a recipe is a JSON object")
    _need(doc.get("format") == FORMAT, f'format must be "{FORMAT}"')
    unknown = set(doc) - {"format", "name", "about", "applies", "steps"}
    _need(not unknown, f"unknown fields: {shown(*sorted(unknown))}")
    name, about = doc.get("name"), doc.get("about", "")
    _need(isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,39}", name) is not None,
          "name: 2 to 40 characters from a-z, 0-9 and hyphen")
    _need(isinstance(about, str) and 10 <= len(about) <= 600,
          "about: say in 10 to 600 characters what the procedure captures, for the people who will read the stamp")
    applies = doc.get("applies") or {}
    _need(isinstance(applies, dict) and not set(applies) - {"kinds", "extensions"}, "applies: kinds and/or extensions")
    kinds = applies.get("kinds", ["text", "code"] if not applies.get("extensions") else [])
    exts = applies.get("extensions", [])
    _need(isinstance(kinds, list) and all(k in KINDS for k in kinds), f"applies.kinds: any of {', '.join(KINDS)}")
    _need(isinstance(exts, list) and len(exts) <= 20 and
          all(isinstance(e, str) and re.fullmatch(r"\.[a-z0-9]{1,12}", e) for e in exts),
          "applies.extensions: up to 20 lower-case extensions such as .srt")
    _need(bool(kinds or exts), "applies: name at least one kind or extension")
    steps = doc.get("steps")
    _need(isinstance(steps, list) and 1 <= len(steps) <= MAX_STEPS, f"steps: 1 to {MAX_STEPS} steps")

    state = "bytes"  # what the previous step left: bytes, text or items
    clean = []
    for i, st in enumerate(steps):
        where = f"step {i + 1}"
        _need(isinstance(st, dict) and isinstance(st.get("op"), str), f"{where}: an object with an op")
        op = st["op"]
        args = {k: v for k, v in st.items() if k != "op"}

        def only(*names: str) -> None:
            more = set(args) - set(names)
            _need(not more, f"{where} ({op}): unknown setting {shown(*sorted(more))}")

        if op == "decode":
            only("encoding")
            _need(state == "bytes", f"{where}: decode must be the first step")
            _need(args.get("encoding", "utf-8") in ENCODINGS, f"{where}: encoding is one of {', '.join(ENCODINGS)}")
            state = "text"
        elif op in ("lower", "nfkc", "collapse", "trim"):
            only()
            _need(state != "bytes", f"{where}: {op} needs text; start with decode")
        elif op == "strip":
            only("what")
            what = args.get("what")
            _need(state != "bytes", f"{where}: strip needs text; start with decode")
            _need(isinstance(what, list) and what and all(w in STRIP for w in what),
                  f"{where}: what is a list from {', '.join(STRIP)}")
        elif op == "split":
            only("by", "size")
            by = args.get("by")
            _need(by in SPLIT, f"{where}: by is one of {', '.join(SPLIT)}")
            _need(state == ("bytes" if by == "bytes" else "text"),
                  f"{where}: split by {by} needs {'the raw bytes (no decode before it)' if by == 'bytes' else 'undivided text'}")
            if by == "bytes":
                _need(isinstance(args.get("size"), int) and 16 <= args["size"] <= 4096, f"{where}: size is 16 to 4096")
            else:
                _need("size" not in args, f"{where}: size is only for split by bytes")
            state = "items"
        elif op == "json":
            only("take")
            _need(state == "text", f"{where}: json needs undivided text")
            _need(args.get("take") in JSON_TAKE, f"{where}: take is one of {', '.join(JSON_TAKE)}")
            state = "items"
        elif op == "drop":
            only("shorter_than", "longer_than")
            _need(state == "items", f"{where}: drop needs items; split first")
            _need(bool(args) and all(isinstance(v, int) and 1 <= v <= MAX_ITEM for v in args.values()),
                  f"{where}: shorter_than and/or longer_than, 1 to {MAX_ITEM}")
        elif op == "shingle":
            only("size")
            _need(state == "items", f"{where}: shingle needs items; split first")
            _need(isinstance(args.get("size"), int) and 2 <= args["size"] <= 32, f"{where}: size is 2 to 32")
        else:
            raise RecipeError(f"{where}: unknown op {shown(op)}")
        clean.append({"op": op, **args})
    _need(state == "items", "the steps must end with items: add a split or json step")
    out: dict[str, Any] = {"format": FORMAT, "name": name, "about": about.strip(), "steps": clean,
                           "applies": {k: v for k, v in (("kinds", sorted(set(kinds))), ("extensions", sorted(set(exts)))) if v}}
    _need(len(canonical_json(out)) <= MAX_DOC_BYTES, f"a recipe is at most {MAX_DOC_BYTES} bytes")
    return out


def digest(doc: dict[str, Any]) -> str:
    """The recipe's identity: the SHA-256 of its normal form. Two identical procedures share one."""
    return hashlib.sha256(canonical_json(validate(doc))).hexdigest()


def applies(doc: dict[str, Any], kind: str, path: str) -> bool:
    rule = doc.get("applies") or {}
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    return kind in rule.get("kinds", ()) or (bool(ext) and ext in rule.get("extensions", ()))


# ---------------------------------------------------------------- running
def _json_items(text: str, take: str) -> list[str]:
    try:
        root = json.loads(text)
    except ValueError:
        return []
    out: list[str] = []
    stack: list[tuple[str, Any]] = [("", root)]
    while stack and len(out) < MAX_ITEMS:
        path, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                p = f"{path}.{k}" if path else str(k)
                if take == "keys":
                    out.append(p)
                stack.append((p, v))
        elif isinstance(node, list):
            stack.extend((path + "[]", v) for v in node)
        elif node is not None and take != "keys":
            val = node if isinstance(node, str) else json.dumps(node)
            out.append(val if take == "values" else f"{path}={val}")
    return out


def _text_op(op: str, st: dict[str, Any], s: str) -> str:
    if op == "lower":
        return s.lower()
    if op == "nfkc":
        return nfkc(s)
    if op == "collapse":
        return _SPACE.sub(" ", s).strip()
    if op == "trim":
        return s.strip()
    for what in st["what"]:  # strip
        if what == "punctuation":
            s = s.translate(_PUNCT)
        elif what == "digits":
            s = s.translate(_DIGITS)
        elif what == "whitespace":
            s = _SPACE.sub("", s)
        else:
            s = _MARKUP.sub(" ", s)
    return s


def items(doc: dict[str, Any], data: bytes) -> list[bytes]:
    """Run the procedure and return the items that would be hashed (after the length floor)."""
    value: Any = bytes(data[:MAX_INPUT])
    for st in doc["steps"]:
        op = st["op"]
        if op == "decode":
            value = value.decode(st.get("encoding", "utf-8"), "replace")
        elif op == "split":
            by = st["by"]
            if by == "bytes":
                n = st["size"]
                value = [value[i:i + n] for i in range(0, len(value) - n + 1, n)][:MAX_ITEMS]
            elif by == "lines":
                value = value.splitlines()
            elif by == "paragraphs":
                value = _PARAGRAPH.split(value)
            elif by == "sentences":
                value = _SENTENCE.split(value)
            else:
                value = _WORD.findall(value)
            value = value[:MAX_ITEMS]
        elif op == "json":
            value = _json_items(value, st["take"])
        elif op == "drop":
            lo, hi = st.get("shorter_than", 0), st.get("longer_than", 1 << 62)
            value = [x for x in value if lo <= len(x) <= hi]
        elif op == "shingle":
            n = st["size"]
            joiner = b"" if value and isinstance(value[0], bytes) else " "
            value = [joiner.join(value[i:i + n]) for i in range(0, max(0, len(value) - n + 1))]
        elif isinstance(value, list):
            value = [_text_op(op, st, x) for x in value]
        else:
            value = _text_op(op, st, value)
    out = []
    for x in value:
        b = x if isinstance(x, bytes) else x.encode("utf-8")
        if len(b) >= MIN_ITEM:
            out.append(b[:MAX_ITEM])
    return out


def hashes(doc: dict[str, Any], data: bytes, recipe_digest: str | None = None) -> list[int]:
    """The 64-bit features of a file under this recipe. Features of different recipes never collide."""
    domain = b"gs/recipe/v1/" + bytes.fromhex(recipe_digest or digest(doc))
    return [int.from_bytes(hashlib.sha256(domain + b"\x00" + it).digest()[:8], "big") for it in items(doc, data)]


# ---------------------------------------------------------------- recipes that ship with the protocol
def _std(name: str, about: str, steps: list[dict[str, Any]], **applies_: Any) -> dict[str, Any]:
    return validate({"format": FORMAT, "name": name, "about": about, "steps": steps,
                     **({"applies": applies_} if applies_ else {})})


STANDARD: dict[str, dict[str, Any]] = {r["name"]: r for r in (
    _std("lines", "Each line of text, lower-cased, without markup, punctuation, digits or extra spaces. "
                  "Survives reformatting, renumbering and re-ordering of lines.",
         [{"op": "decode"}, {"op": "nfkc"}, {"op": "strip", "what": ["markup"]}, {"op": "lower"},
          {"op": "split", "by": "lines"}, {"op": "strip", "what": ["punctuation", "digits"]}, {"op": "collapse"}, {"op": "drop", "shorter_than": 20}]),
    _std("sentences", "Each sentence of prose, lower-cased, without markup or punctuation. "
                      "Survives re-wrapping, conversion between formats and quoting of passages.",
         [{"op": "decode"}, {"op": "nfkc"}, {"op": "strip", "what": ["markup"]}, {"op": "lower"},
          {"op": "split", "by": "sentences"}, {"op": "strip", "what": ["punctuation"]}, {"op": "collapse"},
          {"op": "drop", "shorter_than": 24}]),
    _std("word-shingles", "Every run of eight consecutive words, lower-cased. "
                          "Survives changes to layout, punctuation and line breaks, and finds excerpts.",
         [{"op": "decode"}, {"op": "nfkc"}, {"op": "strip", "what": ["markup"]}, {"op": "lower"},
          {"op": "split", "by": "words"}, {"op": "shingle", "size": 8}]),
    _std("json-pairs", "Each path=value pair of a JSON document. Survives re-ordering of keys and "
                       "re-indentation, and finds records copied into another file.",
         [{"op": "decode"}, {"op": "json", "take": "pairs"}, {"op": "collapse"}], extensions=[".json"]),
)}


def load(name_or_path: str) -> dict[str, Any]:
    """A standard recipe by name, or a recipe read from a JSON file."""
    if name_or_path in STANDARD:
        return STANDARD[name_or_path]
    import os
    from pathlib import Path

    p = Path(os.path.expanduser(name_or_path))
    if not p.is_file():
        raise RecipeError(f"{name_or_path}: not a standard recipe ({', '.join(STANDARD)}) and not a file")
    try:
        return validate(json.loads(p.read_text("utf-8")))
    except ValueError as exc:
        raise RecipeError(f"{p}: {exc}") from exc
