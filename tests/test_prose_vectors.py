"""Known-answer vectors of the prose layer, version 1 (tests/data/prose_v1_vectors.json).

They pin what release 0.7.5 computes, in each Python that CI runs, and test_js_parity.py checks the browser checker
against the same vectors. A change to how prose features are computed is a new layer version (protocol Section 22).
So a test here fails only if version 1 changed by mistake: in this code, in the chunking layer's table it borrows,
in NumPy, or in a Python's Unicode data. Every character in the vectors was assigned in Unicode 13.0, the version of
Python 3.10, or is one that step 5 removes by its fixed lists. The protocol fixes version 1 for such text (Section
4.7).
"""

import base64
import hashlib
import json
from html.entities import html5
from pathlib import Path

import numpy as np

from grantstamp.fingerprint import cdc, prose
from grantstamp.fingerprint.sampling import DOMAIN_PROSE

DATA = json.loads((Path(__file__).resolve().parent / "data" / "prose_v1_vectors.json").read_text())


def letters(size: int) -> bytes:
    """The vectors' rule for a long text: ASCII letters from SHA-256 in counter mode."""
    out = bytearray()
    i = 0
    while len(out) < size:
        out += bytes(97 + b % 26 for b in hashlib.sha256(b"grantstamp prose v1 " + i.to_bytes(4, "big")).digest())
        i += 1
    return bytes(out[:size])


def made(v: dict) -> bytes:
    if v["rule"] == "letters":
        return letters(v["size"])
    return (chr(int(v["char"], 16)) * v["count"]).encode()


def digest(feats: list[int]) -> str:
    return hashlib.sha256(b"".join(f.to_bytes(8, "big") for f in feats)).hexdigest()


def test_the_constants_of_version_1_stay():
    """The values the layer's features depend on. The table and multiplier are the chunking layer's
    (Section 4.1): a new chunking layer must leave them to this one."""
    assert DOMAIN_PROSE == b"dm/prose/v1" and DATA["domain"] == "dm/prose/v1"
    assert (prose.K, prose.W, prose.MAX_STREAM, prose.MARK_RUN, prose.MAX_BYTES) == (32, 32, 8 << 20, 30, 8 << 20)
    table = b"".join(int(x).to_bytes(4, "big") for x in cdc._TABLE)
    assert hashlib.sha256(table).hexdigest() == "83f3c2afad9b2cf56d05fc0388b06d3b2277ed2e2a9d3f206d2cc448c8d7798a"
    assert int(cdc._P) == 0x9E3779B1 and int(cdc._Q) * 0x9E3779B1 % (1 << 32) == 1
    named = "\n".join(f"{k}\t{v}" for k, v in sorted(html5.items())).encode()
    assert len(html5) == 2231   # HTML's named references, which the WHATWG declines to extend (its FAQ)
    assert hashlib.sha256(named).hexdigest() == "4f298bdc8c2f4ba6f3e9783ea0f756e7600bc6497c2a1a6caf9162044e803df6"


def test_each_vector_gives_its_stream_and_features():
    bad = []
    for v in DATA["vectors"]:
        data = base64.b64decode(v["data"])
        stream = prose.normalized(data, v["file"])
        feats = [f"{f:016x}" for f in prose.fingerprints(data, v["file"])]
        if hashlib.sha256(stream).hexdigest() != v["stream_sha256"] or len(stream) != v["stream_bytes"] \
                or feats != v["features"]:
            bad.append(v["name"])
    assert not bad and len(DATA["vectors"]) == 67, bad


def test_the_vectors_made_by_rule_give_theirs():
    """A stream of more than 2 MiB, which the code takes in slices, and a text that NFKC makes longer than the
    8 MiB the stream keeps."""
    for v in DATA["made"]:
        data = made(v)
        stream = prose.normalized(data, v["file"])
        feats = prose.fingerprints(data, v["file"])
        assert hashlib.sha256(stream).hexdigest() == v["stream_sha256"] and len(stream) == v["stream_bytes"], v["name"]
        assert digest(feats) == v["features_sha256"] and len(feats) == v["feature_count"], v["name"]
    assert [v["stream_bytes"] for v in DATA["made"]] == [2_500_000, prose.MAX_STREAM]


def test_the_vectors_agree_where_the_layer_promises_it():
    """A reflowed copy and a lowercased copy give the text's own stream. So does the text in XML in UTF-16, either
    way round, and in markup that starts with an element of HTML. A web page with a title, and XML with a field
    before the text, give the title's or field's word and then the text, the same in both. A start tag does not
    make a Markdown or plain-text file markup, so its name stays as a word. Hexadecimal data gives no features."""
    by = {v["name"]: v for v in DATA["vectors"]}
    same = {by[n]["stream_sha256"] for n in ("plain", "plain-reflowed", "plain-lowercased", "utf16-xml-le",
                                             "utf16-xml-be", "markup-element-start")}
    assert len(same) == 1
    assert by["plain-in-a-page"]["stream_sha256"] == by["markup-by-start"]["stream_sha256"]
    assert by["plain-in-a-page"]["stream_bytes"] == by["plain"]["stream_bytes"] + len("keeper")
    assert by["markup-start-in-markdown"]["stream_bytes"] == by["plain"]["stream_bytes"] + len("divdiv")
    assert by["markup-start-in-text"]["stream_bytes"] == by["plain"]["stream_bytes"] + len("htmlhtml")
    assert by["hex-only"]["features"] == [] and by["hex-and-words"]["features"]
    assert by["metadata-without-body"]["stream_bytes"] == 0 and by["letters-31"]["features"] == []
    assert len(by["letters-32"]["features"]) == 1


def test_each_character_of_unicode_13_gives_what_it_gave():
    """Each code point assigned in Unicode 13.0: what normalize() keeps of it alone, of it and U+0301, and of a, it
    and U+0301, which show how it composes and where its combining class puts it, and whether it counts as a
    mark. Python 3.10 to 3.15 and the browser checker in Node.js agree on all of them
    (docs/design/0.7.5-prose.md). A runtime whose Unicode data changed one of them would change features: the
    blocks named here hold it."""
    chars = DATA["characters"]
    blocks: dict[int, "hashlib._Hash"] = {}
    count = 0
    for part in chars["assigned"].split(";"):
        a, _, b = part.partition("-")
        for cp in range(int(a, 16), int(b or a, 16) + 1):
            ch = chr(cp)
            capped = prose.cap_marks("a" + ch * 31) != "a" + ch * 31
            h = blocks.setdefault(cp >> 12, hashlib.sha256())
            h.update(cp.to_bytes(4, "big") + prose.normalize(ch).encode() + b"\x01"
                     + prose.normalize(ch + "\u0301").encode() + b"\x01"
                     + prose.normalize("a" + ch + "\u0301").encode() + (b"1" if capped else b"0") + b"\x00")
            count += 1
    got = {f"{k:x}": h.hexdigest()[:16] for k, h in sorted(blocks.items())}
    assert count == chars["count"] == 281392
    assert got == chars["blocks"], [k for k in got if got[k] != chars["blocks"].get(k)]


def test_a_file_over_8_mib_gets_no_prose_layer():
    """The limit on a file's size belongs to version 1 too (Section 4.7): 8 MiB of text gets the layer, a byte more
    gets none."""
    from grantstamp.fingerprint import entry_from_bytes

    text = (letters(1 << 20) + b" ") * 8
    at = entry_from_bytes(text[: 8 << 20], "at.txt")
    over = entry_from_bytes(text[: (8 << 20) + 1], "over.txt")
    assert "prose" in at and "prose" not in over


def test_ties_go_to_the_leftmost_k_gram(monkeypatch):
    """In a window, the leftmost of equal selection hashes is picked (step 7). Two different k-grams share a 32-bit
    hash too seldom for a vector to hold one, so the hashes are set here."""
    stream = bytes(range(97, 97 + 12))
    hashes = {6: [3, 1, 2, 1, 4, 1], 4: [9, 5, 7, 5]}

    def rolling(s, k=prose.K):
        return np.array(hashes[len(s) - k + 1], dtype=np.uint32)

    monkeypatch.setattr(prose, "rolling", rolling)
    assert prose.select(stream, k=7, w=3) == [1, 3]   # windows [3,1,2] [1,2,1] [2,1,4] [1,4,1]: rightmost gives 1,3,5
    assert prose.select(stream[:12], k=9, w=32) == [1]   # fewer k-grams than a window: one window
