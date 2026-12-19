# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Write the known-answer vectors of the prose layer, version 1 (dm/prose/v1).

    python3.10 scripts/build_prose_vectors.py

The vectors pin what release 0.7.5 computes. Each holds a file's bytes and name, the SHA-256 of its prose stream
(steps 1 to 7 of protocol Section 4.7) and its features (step 8). Two more are made by a rule, so the file stays
small: a stream of more than 2 MiB, which crosses the slices the code works in, and a text that NFKC makes longer
than the 8 MiB the stream keeps. The file also holds a digest of what each character assigned in Unicode 13.0
gives, alone and before an acute accent, by blocks of 4096 code points.

Every character in the vectors was assigned in Unicode 13.0, the version Python 3.10 knows, or is one that step 5
removes by its fixed lists. Python 3.10 to 3.15 and the browser checker in Node.js then give the same features
(docs/design/0.7.5-prose.md). So the script must run under a Python whose Unicode data is 13.0, and it refuses to
run under any other.

Never write the file again for version 1. It is normative: an implementation that gives other results for any
vector does not compute dm/prose/v1. A change to how features are computed is a new layer version (Section 22).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from grantstamp.fingerprint import prose  # noqa: E402

OUT = ROOT / "tests" / "data" / "prose_v1_vectors.json"


class Det:
    """Numbers from SHA-256 in counter mode, the same in every Python."""

    def __init__(self, seed: str) -> None:
        self.seed, self.n, self.buf = seed.encode(), 0, b""

    def below(self, k: int) -> int:
        if len(self.buf) < 4:
            self.buf += hashlib.sha256(self.seed + self.n.to_bytes(8, "big")).digest()
            self.n += 1
        x, self.buf = int.from_bytes(self.buf[:4], "big"), self.buf[4:]
        return x % k

    def pick(self, seq):
        return seq[self.below(len(seq))]


def assigned_13() -> list[tuple[int, int]]:
    """The code points assigned in Unicode 13.0, surrogates and noncharacters aside, as ranges."""
    ranges: list[list[int]] = []
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF or unicodedata.category(chr(cp)) == "Cn":
            continue
        if ranges and ranges[-1][1] == cp - 1:
            ranges[-1][1] = cp
        else:
            ranges.append([cp, cp])
    return [(a, b) for a, b in ranges]


def chars(lo: int, hi: int, cats: str) -> list[str]:
    return [chr(c) for c in range(lo, hi + 1) if unicodedata.category(chr(c))[0] in cats]


BLOCKS = {   # name: (letter ranges, mark ranges)
    "latin": ([(0x00C0, 0x024F)], [(0x0300, 0x036F)]),
    "greek": ([(0x0370, 0x03FF), (0x1F00, 0x1FFF)], [(0x0300, 0x0345)]),
    "cyrillic": ([(0x0400, 0x04FF)], [(0x0483, 0x0489)]),
    "armenian": ([(0x0531, 0x0587)], []),
    "hebrew": ([(0x05D0, 0x05EA)], [(0x0591, 0x05C7)]),
    "arabic": ([(0x0620, 0x064A), (0x0660, 0x06D3)], [(0x064B, 0x065F)]),
    "devanagari": ([(0x0904, 0x0939), (0x0966, 0x096F)], [(0x093A, 0x094F)]),
    "bengali": ([(0x0985, 0x09B9)], [(0x09BC, 0x09CD)]),
    "tamil": ([(0x0B85, 0x0BB9), (0x0BE6, 0x0BEF)], [(0x0BBE, 0x0BCD)]),
    "thai": ([(0x0E01, 0x0E30), (0x0E32, 0x0E33), (0x0E40, 0x0E46)], [(0x0E31, 0x0E31), (0x0E34, 0x0E3A)]),
    "lao": ([(0x0E81, 0x0EB0), (0x0EB2, 0x0EB3)], [(0x0EB4, 0x0EBC)]),
    "tibetan": ([(0x0F40, 0x0F6C)], [(0x0F71, 0x0F84)]),
    "myanmar": ([(0x1000, 0x102A)], [(0x102B, 0x103E)]),
    "georgian": ([(0x10D0, 0x10FF), (0x1C90, 0x1CBF)], []),
    "hangul": ([(0xAC00, 0xD7A3), (0x1100, 0x11FF)], []),
    "ethiopic": ([(0x1200, 0x135A)], [(0x135D, 0x135F)]),
    "cherokee": ([(0x13A0, 0x13FD), (0xAB70, 0xABBF)], []),
    "syllabics": ([(0x1401, 0x166C)], []),
    "khmer": ([(0x1780, 0x17B3)], [(0x17B6, 0x17D3)]),
    "mongolian": ([(0x1820, 0x1878)], []),
    "han": ([(0x4E00, 0x9FFC)], []),
    "kana": ([(0x3041, 0x3096), (0x30A1, 0x30FA)], [(0x3099, 0x309A)]),
    "han-ext-b": ([(0x20000, 0x2A6DD)], []),
    "gothic": ([(0x10330, 0x1034A)], []),
    "deseret": ([(0x10400, 0x1044F)], []),
    "osage": ([(0x104B0, 0x104FB)], []),
    "adlam": ([(0x1E900, 0x1E94B), (0x1E950, 0x1E959)], [(0x1E944, 0x1E94A)]),
    "nko": ([(0x07CA, 0x07EA)], [(0x07EB, 0x07F3)]),
    "tifinagh": ([(0x2D30, 0x2D67)], []),
}


def pseudo_text(name: str, size: int = 360) -> str:
    """Words of letters of one script, some with marks after them, between spaces, commas and line breaks."""
    rng = Det("prose-v1/" + name)
    letters_r, marks_r = BLOCKS[name]
    letters = [c for lo, hi in letters_r for c in chars(lo, hi, "LN")]
    marks = [c for lo, hi in marks_r for c in chars(lo, hi, "M")]
    out: list[str] = []
    n = 0
    while n < size:
        word = []
        for _ in range(2 + rng.below(6)):
            word.append(rng.pick(letters))
            if marks and rng.below(10) < 3:
                word.append(rng.pick(marks))
        w = "".join(word)
        out.append(w + rng.pick([" ", " ", " ", ", ", ". ", "\n"]))
        n += len(w) + 1
    return "".join(out)


# An English paragraph written for these vectors, in ASCII.
PLAIN = (
    "The lighthouse keeper counted the ships that passed each night and wrote their names in a narrow book.\n"
    "Some nights there were none, and he wrote the weather instead: wind from the west, a little rain, the sea\n"
    "the colour of slate. In the spring of the third year a ship came in close and dropped a crate on the rocks.\n"
    "Inside were seeds, a letter in a hand he did not know, and a map of an island that was not on any chart.\n"
    "He planted the seeds along the path to the lamp room. By midsummer the path was a wall of blue flowers,\n"
    "and the ships, which had never once slowed for him, began to pass a little nearer to the shore.\n"
)


def reflowed(text: str) -> str:
    words = text.split()
    lines, line = [], ""
    for w in words:
        if len(line) + len(w) + 1 > 52:
            lines.append(line)
            line = w
        else:
            line = (line + " " + w).strip()
    lines.append(line)
    return "\n".join(lines).replace("'", "\u2019").replace(":", " \u2014") + "\n"


def vectors() -> list[tuple[str, str, bytes]]:
    v: list[tuple[str, str, bytes]] = []
    v.append(("plain", "notes.txt", PLAIN.encode()))
    v.append(("plain-reflowed", "notes.md", reflowed(PLAIN).encode()))
    v.append(("plain-lowercased", "notes.txt", PLAIN.lower().encode()))
    v.append(("plain-in-a-page", "page.html", (
        "<!DOCTYPE html><html><head><title>Keeper</title><style>p { margin: 0 }</style>"
        "<script>var a = '<p>not text</p>';</script></head><body><!-- a comment -->"
        + "".join(f"<p class=\"x\">{line.replace('a', '&#97;', 1).replace('and', '&amp;and', 1)}</p>\n"
                  for line in PLAIN.splitlines())
        + "</body></html>").encode()))
    for name in BLOCKS:
        v.append(("script-" + name, name + ".txt", pseudo_text(name).encode()))
    compat = ("\uff26\uff55\uff4c\uff4c\uff57\uff49\uff44\uff54\uff48 \ufb01ne \ufb00ort \ufb03x \u2460\u2461\u2462 "
              "x\u00b2y\u00b3 \U0001d400\U0001d401\U0001d402 \u216b \uf900\uf901\uf902 \uff76\uff9e\uff77\uff9e "
              "\u3131\u314f\u3134 \u00bd \u2153 \u3392 \u33a1 \ufdfa \u2126 \u212a \u212b " * 6)
    v.append(("compatibility", "compat.txt", compat.encode()))
    case = ("Stra\u00dfe STRASSE \u1e9e \u0131\u0130 I\u0307 \u01f0 J\u030c \u0390 \u03b0 \u0149 "
            "\u039f\u0394\u039f\u03a3 \u03bf\u03b4\u03bf\u03c2 \u03a3\u0391\u03a3 \u1fb3 \u1fbc \u13f8 \uab70 "
            "\u1c90\u10d0 \U00010400\U00010428 \u0130stanbul " * 8)
    v.append(("case", "case.txt", case.encode()))
    rng = Det("prose-v1/marks")
    mk = chars(0x0300, 0x036F, "M") + ["\u0316", "\u0327", "\u05b0", "\u064b", "\u093c", "\u20dd", "\U0001d167"]
    runs = []
    for count in (0, 1, 29, 30, 31, 32, 45):
        runs.append("a" + "".join(rng.pick(mk) for _ in range(count)) + "bcd ")
        runs.append("\u0e01" + "\u0e33" * count + "\u0e02 ")
        runs.append("\uff76" + "\uff9e" * count + "\uff77 ")
    runs.append("\u1100\u1161\u11a8 \u1100\u1161 \u1112\u1175\u11ab \uac00\u11a8 " * 4)
    runs.append("q\u0307\u0323 q\u0323\u0307 a\u0323\u0302 \u1ead " * 4)
    v.append(("marks", "marks.txt", "".join(runs).encode()))
    hidden = ("in\u200bvis\u200cible\u200d \u00adsoft\u00adhy\u00adphens \ufeffbom \ufe0fselect\U000e0100ors "
              "\u202ebidi\u202c \u2066iso\u2069 tag\U000e0041\U000e0042s \u180eMongol \U0001d173 "
              "\x01ctl\x1f\x7f\x85\x9f"
              "non\ufdd0char\ufffe\U0001fffe acters ")
    v.append(("ignorable", "hidden.txt", (hidden * 6).encode() + b"nul\x00 bytes\x00 in\x00 text " * 6))
    body = reflowed(PLAIN) + "\u00e9t\u00e9 \u4e2d\u6587 \U0001d509 "
    v.append(("utf16-le", "wide.txt", b"\xff\xfe" + body.encode("utf-16-le") + b"\x00\xd8x\x00" + b"\x41"))
    v.append(("utf16-be", "wide.txt", b"\xfe\xff" + body.encode("utf-16-be") + b"\xdc\x00\x00y" + b"\x00"))
    xml = "<?xml version=\"1.0\"?><doc><p>" + PLAIN.replace("\n", "</p><p>") + "</p></doc>"
    v.append(("utf16-xml-le", "doc.conf", xml.encode("utf-16-le")))
    v.append(("utf16-xml-be", "doc.conf", xml.encode("utf-16-be")))
    raw = bytearray()
    for i, line in enumerate(PLAIN.splitlines()):
        raw += line.encode() + [b"\xe9", b"\x80\x81", b"\xc0\xaf", b"\xf5", b"\xbf", b"\xff\xfe"][i % 6] + b" "
    raw += "caf\u00e9 na\u00efve".encode("latin-1") + b" \xa0\xb5\xdf\xfe "
    v.append(("bytes-not-utf8", "legacy.txt", bytes(raw)))
    markup = (
        "<html><body><p>Fish &amp; chips &notit; &notin; &AElig &eacute;t&eacute; &#233;&#xE9;&#XE9 &#128;&#x9F;"
        "&#0;&#xD800;&#x110000;&#65;&#x41 &unknown; &lt;b&gt;</p>"
        "<textarea><b>kept as text</b></textarea><title>a <i>title</i></title>"
        "<a href='x>y' title=\"<p>\">link text</a><!-- gone --><![CDATA[cdata]]> </> <!doctype x><?pi x?>"
        "<script>gone()</script><style>.gone{}</style><SCRIPT type=x>gone</SCRIPT >after"
        "<plaintext><b>rest is text &amp; stays</b>"
    )
    v.append(("markup", "page.htm", (markup * 3).encode()))
    v.append(("markup-by-start", "notes.conf", ("<?xml version='1.0'?>\n<note><to>Keeper</to><body>"
                                                + PLAIN + "</body></note>").encode()))
    v.append(("markup-start-in-markdown", "notes.md", ("<div>" + PLAIN + "</div>").encode()))
    v.append(("markup-start-in-text", "notes.txt", ("<html>" + PLAIN + "</html>").encode()))
    v.append(("markup-element-start", "chat.log", ("<mark>" + PLAIN + "</mark>").encode()))
    meta = ("Metadata-Version: 2.1\nName: demo\nClassifier: License :: OSI Approved :: MIT License\n"
            "Classifier: Programming Language :: Python :: 3\n\n" + PLAIN)
    v.append(("metadata", "METADATA", meta.encode()))
    v.append(("metadata-crlf", "PKG-INFO", meta.replace("\n", "\r\n").encode()))
    v.append(("metadata-without-body", "demo.egg-info", meta.split("\n\n")[0].encode()))
    for n in (0, 1, 31, 32, 33, 62, 63, 64, 65, 400):
        rng = Det(f"prose-v1/len{n}")
        v.append((f"letters-{n}", "short.txt", "".join(chr(97 + rng.below(26)) for _ in range(n)).encode()))
    v.append(("one-letter-run", "run.txt", b"a" * 5000))
    v.append(("period-two", "run.txt", b"ab " * 2000))
    v.append(("hex-only", "hex.txt", b"0123456789abcdef 0x7f DEADBEEF\n" * 40))
    v.append(("hex-and-words", "hex.txt", b"0123456789abcdef deadbeef cafe babe face feed bead xyz\n" * 20))
    # bytes 0x80 to 0x9F: Latin-1 reads them as control characters, which step 5 drops, where Windows-1252 has letters
    v.append(("bytes-0x80-to-0x9f", "legacy.txt", b"c\x9cur \x8aerbo \x9fve \x80uro \x85 \x8c\x9c \x8e\x9e " * 12
              + PLAIN.encode()))
    v.append(("joiner-and-selectors", "joined.txt", (
        "e\u034f\u0301t\u034fe\u0301 caf\u034fe\u0301 a\u180bb\u180cc\u180dd\u180ee\u180ff \u1100\u034f\u1161 "
        "o\u0308\u034f\u0301 q\u0323\u034f\u0307 " * 10 + PLAIN).encode()))
    v.append(("markup-kept-as-text", "kept.html", (
        "<p>before</p><noscript><b>no script</b> &amp; more</noscript><noembed><i>no embed</i></noembed>"
        "<noframes><u>no frames</u></noframes><iframe><p>in a frame</p></iframe><xmp><b>xmp</b></xmp>"
        "<!-- a --!> after one <!--> after two <!---> after three <!-- x -- y --> after four "
        "<title>a <b>title</b></title><p>" + PLAIN + "</p>").encode()))
    return v


def letters(size: int) -> bytes:
    """size ASCII letters a to z, from SHA-256 in counter mode."""
    out = bytearray()
    i = 0
    while len(out) < size:
        out += bytes(97 + b % 26 for b in hashlib.sha256(b"grantstamp prose v1 " + i.to_bytes(4, "big")).digest())
        i += 1
    return bytes(out[:size])


def digest(feats: list[int]) -> str:
    return hashlib.sha256(b"".join(f.to_bytes(8, "big") for f in feats)).hexdigest()


def block_digests(ranges: list[tuple[int, int]]) -> dict[str, str]:
    """For each block of 4096 code points: SHA-256 over its assigned code points, each as 4 bytes, then what
    normalize() gives as UTF-8 for it alone, for it and U+0301, and for a, it and U+0301, each but the last
    followed by 0x01, then 1 if a run of 31 of it after a letter loses one, else 0, then a NUL. The first 16 hex
    digits are kept. The two with U+0301 show how it composes and where its combining class puts it."""
    blocks: dict[int, hashlib._Hash] = {}
    for a, b in ranges:
        for cp in range(a, b + 1):
            ch = chr(cp)
            capped = prose.cap_marks("a" + ch * 31) != "a" + ch * 31
            h = blocks.setdefault(cp >> 12, hashlib.sha256())
            h.update(cp.to_bytes(4, "big") + prose.normalize(ch).encode() + b"\x01"
                     + prose.normalize(ch + "\u0301").encode() + b"\x01"
                     + prose.normalize("a" + ch + "\u0301").encode() + (b"1" if capped else b"0") + b"\x00")
    return {f"{k:x}": h.hexdigest()[:16] for k, h in sorted(blocks.items())}


def main() -> None:
    if unicodedata.unidata_version != "13.0.0":
        sys.exit(f"needs a Python whose Unicode data is 13.0 (3.10), not {unicodedata.unidata_version}")
    ranges = assigned_13()
    assigned = set()
    for a, b in ranges:
        assigned.update(range(a, b + 1))
    out = []
    for name, fname, data in vectors():
        text = prose.read(data, fname)
        # every character was assigned in Unicode 13.0, or is one step 5 removes by its fixed lists
        assert all(ord(c) in assigned or prose.drop_ignored(c) == "" for c in text), name
        stream = prose.normalized(data, fname)
        feats = prose.fingerprints(data, fname)
        out.append({"name": name, "file": fname, "data": base64.b64encode(data).decode(),
                    "stream_sha256": hashlib.sha256(stream).hexdigest(), "stream_bytes": len(stream),
                    "features": [f"{f:016x}" for f in feats]})
    made = []
    big = letters(2_500_000)
    s = prose.normalized(big, "big.txt")
    f = prose.fingerprints(big, "big.txt")
    made.append({"name": "letters-2500000", "rule": "letters", "size": 2_500_000, "file": "big.txt",
                 "stream_sha256": hashlib.sha256(s).hexdigest(), "stream_bytes": len(s),
                 "features_sha256": digest(f), "feature_count": len(f)})
    long = ("\ufdfa" * 300_000).encode()
    s = prose.normalized(long, "long.txt")
    f = prose.fingerprints(long, "long.txt")
    made.append({"name": "nfkc-past-the-cut", "rule": "repeat", "char": "fdfa", "count": 300_000, "file": "long.txt",
                 "stream_sha256": hashlib.sha256(s).hexdigest(), "stream_bytes": len(s),
                 "features_sha256": digest(f), "feature_count": len(f)})
    doc = {
        "about": "Known-answer vectors of the prose layer, dm/prose/v1 (protocol Section 4.7). Normative: written "
                 "once by scripts/build_prose_vectors.py and never again for version 1.",
        "domain": "dm/prose/v1",
        "repertoire": "Unicode 13.0",
        "vectors": out,
        "made": made,
        "letters_rule": "size ASCII letters: for i = 0, 1, ..., SHA-256(\"grantstamp prose v1 \" || i as 4 bytes, "
                        "big-endian), each byte b as the letter 97 + b mod 26, cut to size",
        "characters": {
            "rule": "per block of 4096 code points: SHA-256 over each code point assigned in Unicode 13.0 "
                    "(surrogates and noncharacters aside), in order, as 4 bytes big-endian, then normalize() as "
                    "UTF-8 of it alone, of it and U+0301, and of a, it and U+0301, each but the last followed by "
                    "0x01, then 1 if cap_marks() shortens a letter and 31 of it, else 0, then a NUL. The first 16 "
                    "hex digits are kept.",
            "assigned": ";".join(f"{a:x}" if a == b else f"{a:x}-{b:x}" for a, b in ranges),
            "count": len(assigned),
            "blocks": block_digests(ranges),
        },
    }
    OUT.write_text(json.dumps(doc, indent=0, ensure_ascii=True) + "\n")
    print(f"{OUT}: {len(out)} vectors, {len(made)} made by rule, {len(assigned)} characters, "
          f"{OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
