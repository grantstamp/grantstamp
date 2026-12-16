"""The in-browser checker must compute exactly the same features as Python."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from grantstamp.fingerprint import entry_from_bytes, prose, strings
from grantstamp.fingerprint.filetypes import detect
from grantstamp.fingerprint.sampling import DOMAIN_STRING, h64
from grantstamp.markers import find_markers, marker

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "src" / "grantstamp" / "site" / "assets" / "grantstamp-check.js"

NODE_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const out = [];
for (const f of process.argv.slice(3)) {
  const bytes = new Uint8Array(readFileSync(f));
  const kind = mod.detect(bytes, f);
  const feats = mod.extractStrings(bytes, { isCode: kind === "code", isText: kind === "code" || kind === "text" });
  const { specific, symbols } = mod.splitFeatures(feats);
  const hs = (await Promise.all(specific.map(mod.stringHash))).sort();
  const hy = (await Promise.all(symbols.map(mod.stringHash))).sort();
  out.push({ file: f, kind, hashes: hs, symbols: hy, markers: mod.findMarkers(bytes) });
}
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_matches_python(tmp_path, builds):
    sid = "stamp_0k3x9m2q7v4r8t6w"
    files = [builds["release"], builds["stripped"], ROOT / "examples" / "toygame" / "src" / "game.c"]
    extra = tmp_path / "notes.txt"
    extra.write_text('Dialogue: "Welcome aboard, courier" and \\n escapes\nPlain line of readable text here\n')
    utf = tmp_path / "wide.bin"
    utf.write_bytes(b"\x00\x01" + ("Wide string resource " + marker(sid)).encode("utf-16-le") + os.urandom(64))
    files += [extra, utf]
    script = tmp_path / "parity.mjs"
    script.write_text(NODE_SCRIPT)
    res = subprocess.run(["node", str(script), JS.as_uri(), *map(str, files)], capture_output=True, text=True,
                         check=True)
    js = {r["file"]: r for r in json.loads(res.stdout)}
    for f in files:
        data = Path(f).read_bytes()
        kind = detect(data[:65536], str(f))
        feats = strings.extract(data, is_code=kind == "code", is_text=kind in ("code", "text"))
        specific, symbols = strings.split(feats)
        py_hashes = sorted(f"{h64(DOMAIN_STRING, s.encode('ascii')):016x}" for s in specific)
        py_symbols = sorted(f"{h64(DOMAIN_STRING, s.encode('ascii')):016x}" for s in symbols)
        r = js[str(f)]
        assert r["kind"] == kind, f
        assert r["hashes"] == py_hashes, f
        assert r["symbols"] == py_symbols, f
        assert r["markers"] == find_markers(data), f
    assert js[str(utf)]["markers"] == [sid]


PROSE_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const out = [];
for (const f of process.argv.slice(3)) {
  const bytes = new Uint8Array(readFileSync(f));
  const entry = await mod.fingerprintBytes(bytes, f);
  out.push({ file: f, stream: Buffer.from(mod.proseStream(bytes, f)).toString("hex"),
             hashes: await mod.proseHashes(bytes, f), entry });
}
console.log(JSON.stringify(out));
"""

def _pe(payload: bytes) -> bytes:
    """A PE whose header checks out, with a payload of text after it."""
    head = bytearray(0x80)
    head[:2] = b"MZ"
    head[0x3C:0x40] = (0x80).to_bytes(4, "little")
    return bytes(head) + b"PE\x00\x00" + bytes(260) + payload


PROSE_SAMPLES = {
    "plain.txt": ("The OLD house, \u201cstood\u201d \u2014 at the END.\n\u03a3\u039f\u03a6\u039f\u03a3 \u03c3\u03bf\u03c6\u03cc\u03c2. "
                  "Stra\u00dfe \u0130stanbul \ufb01ne \u00bd \u2460 \u216b x\u00b2 caf\u00e9 cafe\u0301\n") * 30,
    "page.html": ("<!DOCTYPE html><html><head><style>p{color:red}</style><script type='x'>var a='<b>';</script>"
                  "</head><body><!-- note --><p class=\"x\">Caf&eacute; &amp; cr&#232;me &#x1F600; &bogus; &#0;</p>"
                  "<![CDATA[ raw <i>text</i> ]]><SCRIPT>bad()</script ></body></html>\n") * 12,
    "lead.txt": "\ufeff  <not markup> yet it starts with a bracket, and has words enough for k-grams\n" * 6,
    "hanzi.txt": "".join(chr(0x4E00 + (i * 7919) % 20000) for i in range(3000)),
    "feed.xml": "<?xml version='1.0'?><rss><item><![CDATA[<p>Hello &lt;world&gt; feed</p>]]></item></rss>\n" * 9,
    "astral.txt": "\U00010400\U00010428 Deseret and \U0001d509\U0001d52f mathematical letters \uff21\uff22 \uff76\uff80 " * 12,
    "short.txt": "too short",
    "fillers.txt": "Hangul\u1160 fillers\u3164 show\u115f nothing\uffa0 at all, so they never count as letters here " * 9,
    "apos.xhtml": "<html><body><p>It&apos;s the reader&apos;s own copy &bogus; &#0; of the text, kept whole</p></body></html>" * 9,
    "fffd.txt": "I don\ufffdt know what \ufffdquoted\ufffd caf\u00e9 words mean, said the scraped page again. " * 9,
    "zalgo.txt": "".join(c + "\u0300\u0316\u0301\u0327" * (i % 4) for i, c in enumerate("Zalgo text with marks on letters " * 20)),
    "marks.txt": ("a" + "\u0316\u0301" * 50 + "c" + "\u0301" * 35 + "\u0327 e" + "\U0001d167" * 40 + " words follow ") * 9,
    "refs.html": ("<p>&#0000084;he &#x00071;uick &#98rown &Acy;&acy; &notit; &amp &AMP; caf&eacute &#128;&#x8A; "
                  "&nosuch; &#" + "9" * 40 + "; &#x110000; &#55296; AT&T &#x;</p>\n") * 9,
    "comments.htm": ("<!-->shown<!--->shown too<!-- hidden --!>after<script>x()</script/>between<script>y()</script x>"
                     "<style>p{}</style/>styled < 3 and <? pi ?> <!x> end</>\n") * 9,
    "hidden.txt": ("L'e\u034f\u0301te\u0301 a\u0300 la fore\u0302t, o\u200bu\u0300 \u00ad le c\u0153ur \x01\u0301bat, "
                   "\U000e0101ma\u0302itre et \u2060e\u0301le\u0300ve, e\ufdd0\u0301 \U0010fffe. ") * 12,
    "tokens.html": ("<div title=\"<!--\">shown one<i title=\"-->\">two</i></div><style>/* <script> */</style>three"
                    "<script>var s = '<!--';</script>four<xmp><!--</xmp>five<? pi < x > ?>six<a href=\"x>y\">seven</a>"
                    "<title>T&amp;C</title><textarea><b>eight</b></textarea>nine < ten </> </ x> <3 <A B='c'>eleven"
                    "</A ><!DOCTYPE z>twelve<p class=a\"b>thirteen\n") * 9,
    "unclosed.htm": "<p>before the break <b title=\"oops>after it, all as written</b> and more words to read\n" * 9,
    "plain.htm": "<p>head words <plaintext><p>all raw from here, tags and all</p> to the end of the file\n" * 9,
}


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_prose_matches_python(tmp_path):
    files = []
    for name, text in PROSE_SAMPLES.items():
        f = tmp_path / name
        f.write_text(text, encoding="utf-8")
        files.append(f)
    stray = tmp_path / "stray.txt"   # one stray byte in a UTF-8 text changes nothing (found in review)
    stray.write_bytes(PROSE_SAMPLES["hanzi.txt"].encode() + b"\n\xa0\n")
    files.append(stray)
    latin = tmp_path / "latin1.txt"
    latin.write_bytes(b"Caf\xe9 cr\xe8me br\xfbl\xe9e and \x80\x81 bytes \xff that are not UTF-8, in a longer line " * 12)
    files.append(latin)
    nul = tmp_path / "nul.txt"   # a NUL makes the file binary, and it keeps its prose layer (seventh review)
    nul.write_bytes(PROSE_SAMPLES["plain.txt"].encode()[:200] + b"\x00" + PROSE_SAMPLES["plain.txt"].encode()[200:])
    files.append(nul)
    hidden = tmp_path / "hidden.html"   # bytes in a comment decide nothing (seventh review)
    hidden.write_bytes(b"<!-- " + bytes(range(0x80, 0xc0)) * 300 + b" -->" + PROSE_SAMPLES["refs.html"].encode())
    files.append(hidden)
    body = PROSE_SAMPLES["plain.txt"]
    import prosecases

    made = [(name, data) for name, data in prosecases.images() if name.split("-")[1] in ("4", "8")]
    for name, data in made + [("title.html", b"<title>" + bytes(range(0x80, 0x100)) * 40 + b"</title>" + body.encode()),
                       ("magic-bm.txt", b"BM\n" + body.encode()), ("magic-pk.txt", b"PK\x03\x04" + body.encode()),
                       ("u16le.txt", b"\xff\xfe" + body.encode("utf-16-le")), ("u16be.txt", body.encode("utf-16-be")),
                       ("tool.py", b"def f():\n    return 1  # \x00 " + body.encode()),
                       ("game.exe", _pe(body.encode())), ("mz.txt", b"MZ" + body.encode()),
                       ("prog.elf", b"\x7fELF\x02\x01\x01" + bytes(9) + body.encode()), ("elf.txt", b"\x7fELF" + body.encode()),
                       ("mixed.txt", b"caf\xe9 \xe2\x82A \xe0\xa0\xe0\xa0\x80 \xed\xa0\x80 \xc0\x80 \xf0\x9f\x98 " * 40),
                       ("nul-style.html", b"<p>Intro.</p><sty\x00le>" + body.encode() + b"</style>"),
                       ("nul-end.html", b"<script>x</scr\x00ipt>" + body.encode() + b"</script><p>Outro.</p>"),
                       ("u16-page.html", b"\xff\xfe" + ("<p>Intro.</p>\u733ctyle>" + body).encode("utf-16-le")),
                       ("u16-be.txt", b"\xfe\xff" + body.encode("utf-16-be") + b"\x00"),
                       ("dds.txt", b"DDS is a format. " + body.encode()), ("gif.txt", b"GIF89a format, ok?" + body.encode()),
                       ("fake.gif", b"GIF89a" + bytes(7) + b"\x21\xf9" + body.encode()),
                       ("dense-nul.txt", body.encode().replace(b"e", b"\x00")),
                       ("latin-nul.txt", (b"caf\xe9 \xe0 la for\xeat " * 2000)[:20000] + b"\x00" + b"a" * 9000),
                       ("u16.xml", ('<?xml version="1.0"?><doc><p>' + body + "</p></doc>").encode("utf-16-le")),
                       ("u16be.svg", ('<?xml version="1.0"?><svg><text>' + body + "</text></svg>").encode("utf-16-be")),
                       ("u16.htm", ('<?xml version="1.0"?><p>' + body + "</p>").encode("utf-16-le")),
                       ("p1.txt", b"P1 is the first point. " + body.encode()), ("tool.ps1", b"\xff\xfe" + body.encode("utf-16-le")),
                       ("xex.txt", b"XEX2 is the executable format. " + body.encode()),
                       ("grey.csv", b"\n".join(b",".join(b"%d" % (200 + (i * j) % 50) for i in range(40)) for j in range(40))),
                       ("bits.xbm", b"#define a_width 8\nstatic char a_bits[] = {" + b", ".join(b"0x%02x" % (i % 7) for i in range(400)) + b"};"),
                       ("icon.xpm", b'/* XPM */\nstatic char *a[] = {"2 2 1 1", ". c #fff", "..", ".."};\n' + body.encode()),
                       ("foo.svg", ('<?foo?><svg><text>' + body + "</text></svg>").encode("utf-16-le")),
                       ("hashes.txt", (body + " " + " ".join(["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] * 30)).encode()),
                       ("fonts.conf", ('<?xml version="1.0"?>\n<fontconfig><match><edit name="hintstyle">' + body
                                       + "</edit></match></fontconfig>").encode()),
                       ("office.dtd", b"<!--\n Licensed to the ASF.\n-->\n<!ELEMENT a (b)>\n" + body.encode()),
                       ("README.md", ('<p align="center"><img src="x.png"></p>\n\n' + body).encode()),
                       ("README", ('<p align="center"><img src="x.png"></p>\n\n' + body).encode()),
                       ("page.tmpl", b"\xef\xbb\xbf  <!DOCTYPE HTML>\n<p>" + body.encode()),
                       ("u16.page", b"\xfe\xff" + ("<HTML><p>" + body).encode("utf-16-be")),
                       ("Makefile", body.encode()), ("app.js.map", body.encode()), ("run", b"#!/bin/sh\n" + body.encode()),
                       ("ls-R", body.encode()), ("FindX.CMAKE", body.encode()), ("ls-R-TEXMFMAIN", body.encode()),
                       ("ls-Rx", body.encode()),
                       # a package's metadata: its description only, after the header (fourteenth review)
                       ("METADATA", b"Metadata-Version: 2.1\nName: x\nClassifier: Topic :: Text\n\n" + body.encode()),
                       ("PKG-INFO", b"Metadata-Version: 1.1\r\nName: x\r\n\r\n" + body.encode()),
                       ("pkg/metadata", b"Name: x\nSummary: " + body.encode()),
                       ("u16/METADATA", b"\xff\xfe" + ("Name: x\n\n" + body).encode("utf-16-le")),
                       ("html/PKG-INFO", b"<html><p>Name: x</p>\n\n<p>" + body.encode()),
                       ("nul/METADATA", b"Name: x\n\x00\n" + body.encode()),
                       ("Pkg-1.0.egg-info", b"Metadata-Version: 1.2\nName: x\nClassifier: Topic :: Text\n\n" + body.encode()),
                       ("u16x/METADATA", ('<?xml version="1.0"?>\nName: x\n\n' + body).encode("utf-16-le")),
                       ("tsconfig.tsbuildinfo", body.encode()), ("frag2.tmpl", b"<hr />" + body.encode()),
                       ("frag3.tmpl", b"<section \n>" + body.encode()),
                       ("tsconfig.json", body.encode()), ("tsconfig.base.json", body.encode()),
                       ("tsconfig.md", body.encode()),
                       ("frag.tmpl", b"<section>" + body.encode()),
                       ("spans", b"<article>" + "".join(f"<span>{w}</span> " for w in body.split()).encode())]:
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        files.append(f)
    script = tmp_path / "prose.mjs"
    script.write_text(PROSE_SCRIPT)
    res = subprocess.run(["node", str(script), JS.as_uri(), *map(str, files)], capture_output=True, text=True,
                         check=True)
    js = {r["file"]: r for r in json.loads(res.stdout)}
    for f in files:
        data = f.read_bytes()
        r = js[str(f)]
        assert r["stream"] == prose.normalized(data, str(f)).hex(), f
        assert r["hashes"] == [f"{h:016x}" for h in prose.fingerprints(data, str(f))], f
        # the browser sends what a Python check sends, before the registry drops background features
        py = entry_from_bytes(data, str(f))
        assert r["entry"]["kind"] == py["kind"] and ("prose" in r["entry"]) == ("prose" in py), f
        if "prose" in py:
            assert r["entry"]["prose"]["h"] == r["hashes"] == py["prose"]["h"], f
    assert bytes.fromhex(js[str(tmp_path / "page.html")]["stream"]).startswith("caf\u00e9cr\u00e8me".encode())
    assert js[str(nul)]["entry"]["kind"] == "binary" and js[str(nul)]["hashes"]
    assert js[str(hidden)]["stream"].endswith(js[str(tmp_path / "refs.html")]["stream"])


STRIP_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
console.log(JSON.stringify(JSON.parse(readFileSync(process.argv[3], "utf-8")).map((s) => mod.stripMarkup(s))));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_strips_markup_as_python_does(tmp_path):
    import random

    pieces = ["<!--", "-->", "--!>", "<!-->", "<!--->", "-", "!", "<", ">", "<script", "<SCRIPT", "</script",
              "</Script ", "</script/", "</style x", " ", "\t", "/", "<style", "</style", "x", "<![CDATA[", "]]>",
              "&amp;", "&#233;", "&eacute;", "&#xD800;", "\u0130", "\u017f", "\u013c", "<3", "< b", "<?", "<!x>", "</>",
              "'", '"', "=", "<a ", "<A b=", " c='", '"x>y"', "<xmp>", "</xmp>", "<title>", "</TITLE >", "<plaintext>",
              "<textarea>", "</textarea>", "<p", "</p", "<!DOCTYPE", "\U0001d509", "<\U0001d509", "<a \U0001d509=", "\n",
              "\x00", "<\x00", "<sty\x00le>", "</scr\x00ipt>", "--\x00>", "<iframe>", "</iframe>", "<noembed>", "</noembed>",
              "<noframes>", "</NOFRAMES>", "<noscript>", "</noscript x>"]
    rng = random.Random(4)
    cases = ["".join(rng.choice(pieces) for _ in range(rng.randint(0, 40))) for _ in range(3000)]
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "strip.mjs").write_text(STRIP_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "strip.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    assert json.loads(res.stdout) == [prose.strip_markup(c) for c in cases]


REFS_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
console.log(JSON.stringify(JSON.parse(readFileSync(process.argv[3], "utf-8")).map((s) => mod.decodeReferences(s))));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_reads_references_as_python_does(tmp_path):
    import random
    from html.entities import html5

    names = sorted(html5)
    rng = random.Random(7)
    pieces = ["&", "#", "x", "X", ";", "0", "9", "1", "f", "F", "a", " ", "\t", "\n", "<", "\u00e9", "\U0001d509",
              "&#", "&#x", "&amp", "&lt;", "&notit;", "&#128;", "&#x8a", "&#0;", "&#xD800;", "&#1114112;"]
    cases = []
    for _ in range(4000):
        parts = [rng.choice(pieces) if rng.random() < 0.8 else "&" + rng.choice(names)[:rng.randint(1, 33)]
                 for _ in range(rng.randint(0, 30))]
        cases.append("".join(parts))
    cases += ["&" + n for n in names] + ["&" + n[:-1] + "zz" for n in names if n.endswith(";")]
    cases += ["&#" + "0" * 50 + "65", "&#x" + "0" * 50 + "41;", "&#" + "9" * 500 + ";", "&" + "a" * 40 + ";"]
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "refs.mjs").write_text(REFS_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "refs.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    assert json.loads(res.stdout) == [prose.references(c) for c in cases]


READ_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const cases = JSON.parse(readFileSync(process.argv[3], "utf-8"));
const hex = (text) => Buffer.from(text, "utf16le").toString("hex");
console.log(JSON.stringify(cases.map((h) => {
  const bytes = Uint8Array.from(Buffer.from(h, "hex"));
  const head = bytes.subarray(0, 65536);
  return [hex(mod.decodeFile(bytes)), hex(mod.decodeFile(bytes, true)), mod.binaryFormat(head), mod.textStart(head),
          mod.textStart(head, true), mod.readsAsText(mod.detect(bytes, "x.txt"), head, "x.txt"),
          mod.readsAsText(mod.detect(bytes, "x.svg"), head, "x.svg"), mod.readsAsText(mod.detect(bytes, "x.ps1"), head, "x.ps1"),
          mod.startsAsMarkup(head), mod.readsAsText(mod.detect(bytes, "x.conf"), head, "x.conf"),
          hex(mod.readText(bytes, "x.conf")), hex(mod.readText(bytes, "x.md"))];
})));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_reads_bytes_as_python_does(tmp_path):
    """Each byte that is no part of valid UTF-8 reads as Latin-1, a byte order mark makes UTF-16, NULs go but in
    markup, and the same files get the prose layer: the same programs and images are known by their headers, and
    the same starts read as text, with NUL bytes at any density and place (eighth and ninth reviews), and the same
    starts are markup (eleventh review)."""
    import random

    import prosecases
    from grantstamp.fingerprint.filetypes import binary_format, detect, reads_as_text, starts_as_markup, text_start

    rng = random.Random(12)
    good = ["caf\u00e9", "\u4e2d", "\U0001d509", "abc ", "\ufffd", "\ufeff"]
    bad = [b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\xa0", b"\xe0\x80\x80", b"\xed\xa0\x80", b"\xf0\x9f\x98",
           b"\xf4\x90\x80\x80", b"\xf5", b"\xff\xfe", b"\xfe\xff", b"\x00", b"BM", b"PK\x03\x04", b"MZ", b"<", b">"]
    cases = []
    for _ in range(3000):
        parts = [rng.choice(good).encode() if rng.random() < 0.6 else rng.choice(bad) for _ in range(rng.randint(0, 25))]
        cases.append(b"".join(parts))
    cases += [bytes([a, b, c]) for a in (0xe0, 0xed, 0xf0, 0xf4) for b in (0x80, 0x9f, 0xa0, 0xbf) for c in (0x41, 0x80)]
    cases += prosecases.heads(seed=22) + [data for _, data in prosecases.images()]
    (tmp_path / "cases.json").write_text(json.dumps([c.hex() for c in cases]))
    (tmp_path / "read.mjs").write_text(READ_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "read.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    for c, (plain, markup, known, starts, mstarts, reads, mreads, code, sniff, creads, conf, md) in zip(
            cases, json.loads(res.stdout)):
        assert bytes.fromhex(plain).decode("utf-16-le", "surrogatepass") == prose.decode_file(c), c[:40]
        assert bytes.fromhex(markup).decode("utf-16-le", "surrogatepass") == prose.decode_file(c, True), c[:40]
        head = c[:65536]
        assert (known, starts, mstarts) == (binary_format(head), text_start(head), text_start(head, True)), c[:40]
        assert reads == reads_as_text(detect(head, "x.txt"), head, "x.txt"), c[:40]
        assert mreads == reads_as_text(detect(head, "x.svg"), head, "x.svg"), c[:40]
        assert code is False and reads_as_text(detect(head, "x.ps1"), head, "x.ps1") is False, c[:40]
        assert (sniff, creads) == (starts_as_markup(head), reads_as_text(detect(head, "x.conf"), head, "x.conf")), c[:40]
        assert bytes.fromhex(conf).decode("utf-16-le", "surrogatepass") == prose.read(c, "x.conf"), c[:40]
        assert bytes.fromhex(md).decode("utf-16-le", "surrogatepass") == prose.read(c, "x.md"), c[:40]


TABLES_SCRIPT = """
const mod = await import(process.argv[2]);
console.log(JSON.stringify({ ignorable: mod.IGNORABLE, nonchars: mod.NONCHARACTERS,
                             html5: Object.fromEntries(mod.html5Table()) }));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_tables_are_pythons(tmp_path):
    """The browser holds HTML's named references and the default-ignorable code points as prose.py has them."""
    from html.entities import html5

    (tmp_path / "tables.mjs").write_text(TABLES_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "tables.mjs"), JS.as_uri()], capture_output=True, text=True,
                         check=True)
    got = json.loads(res.stdout)
    assert [tuple(r) for r in got["ignorable"]] == list(prose.IGNORABLE)
    assert [tuple(r) for r in got["nonchars"]] == list(prose.NONCHARACTERS)
    assert got["html5"] == html5


NAMES_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const names = JSON.parse(readFileSync(process.argv[3], "utf-8"));
console.log(JSON.stringify(names.map((n) => [mod.codeByName(n), mod.isMarkup(n), mod.isMetadata(n),
  mod.isMarkup(n, new TextEncoder().encode("<html>"))])));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_knows_code_and_markup_by_name_as_python_does(tmp_path):
    """The browser must give the prose layer to the same files as Python: code, build files and generated data by
    their names, templates of them by ".in", and markup by its name. Only spot checks pinned this (twelfth review)."""
    from grantstamp.fingerprint import filetypes as ft

    exts = sorted(ft.CODE_EXTENSIONS | ft.NOT_PROSE_EXTENSIONS | ft.MARKUP_EXTENSIONS | ft.TEXT_EXTENSIONS
                  | {".in", ".conf", ".json", ".rst", ".tex", ""})
    bases = sorted(ft.NOT_PROSE_NAMES | ft.METADATA_NAMES) + [p + "x" for p in ft.NOT_PROSE_PREFIXES] + [
        "readme", "notes", "ls-r", "makefile", ".in", "a", "tsconfig.base.json", "tsconfig.md", "jsconfig.x",
        "tsconfig.tsbuildinfo", "x.egg-info", "PyGObject-3.48.2.egg-info", ".egg-info", "egg-info", "p\u212ag-info",
        "server.\u212aey"]
    names = []
    for stem in ("a", "Config.H", "dir/sub/file", "x.y"):
        for e in exts:
            names += [stem + e, stem + e.upper(), stem + e + ".in", stem + e + ".IN", stem + e + ".in.in"]
    for b in bases:
        names += [b, b.upper(), b + ".in", "dir/" + b, b.capitalize() + ".in", b + ".txt"]
    names += ["..in", "..IN", "a..in.in", "x" + ".in" * 1500, "pkg/..IN", ".in", "a.", "a.b.", ".pem"]
    (tmp_path / "names.mjs").write_text(NAMES_SCRIPT)
    (tmp_path / "names.json").write_text(json.dumps(names))
    res = subprocess.run(["node", str(tmp_path / "names.mjs"), JS.as_uri(), str(tmp_path / "names.json")],
                         capture_output=True, text=True, check=True)
    got = json.loads(res.stdout)
    want = [[ft.code_by_name(n), ft.is_markup(n), ft.is_metadata(n), ft.is_markup(n, b"<html>")] for n in names]
    assert len(names) > 1500 and got == want, [n for n, g, w in zip(names, got, want) if g != w][:10]
    assert ft.code_by_name("Makefile.in") and ft.code_by_name("config.h.in") and not ft.code_by_name("README.in")


DECODE_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const cases = JSON.parse(readFileSync(process.argv[3], "utf-8"));
console.log(JSON.stringify(cases.map((h) => Buffer.from(mod.proseStream(Uint8Array.from(Buffer.from(h, "hex")), "x.txt")).toString("hex"))));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_decodes_bytes_as_python_does(tmp_path):
    """Valid and invalid UTF-8 mixed: the browser's decoder and Python's agree on what is a character, and so on
    the stream of letters and digits."""
    import random

    rng = random.Random(11)
    good = ["caf\u00e9", "\u4e2d\u6587", "\u041c\u043e", "\U0001d509", "abc ", "\u00ff\u0100", "\ufffd"]
    cases = []
    for _ in range(1500):
        parts = []
        for _ in range(rng.randint(1, 30)):
            if rng.random() < 0.7:
                parts.append(rng.choice(good).encode())
            else:
                parts.append(bytes(rng.randrange(0x80, 0x100) for _ in range(rng.randint(1, 4))))
        cases.append(b"".join(parts).hex())
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "decode.mjs").write_text(DECODE_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "decode.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    assert json.loads(res.stdout) == [prose.normalized(bytes.fromhex(c), "x.txt").hex() for c in cases]


MARKS_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
console.log(JSON.stringify(JSON.parse(readFileSync(process.argv[3], "utf-8")).map((s) => mod.capMarks(s))));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_caps_runs_of_marks_as_python_does(tmp_path):
    """A run of more than 30 marks keeps its first 30, in both runtimes, whatever the marks and wherever the run."""
    import random

    rng = random.Random(17)
    marks = ["\u0300", "\u0316", "\u0327", "\u05b0", "\u064b", "\u093c", "\u093e", "\u0e31", "\u20dd",
             "\U0001d167", "\U000e0100", "\ufe20", "\uff9e", "\uff9f", "\u0e33", "\u0eb3"]
    other = ["a", "Z", " ", "\u00e9", "\u4e2d", "\U0001d509", "\ufffd", "\n"]
    cases = []
    for _ in range(400):
        parts = []
        for _ in range(rng.randint(1, 8)):
            parts.append(rng.choice(other))
            parts.append("".join(rng.choice(marks) for _ in range(rng.choice([0, 1, 29, 30, 31, 32, 60, 75]))))
        cases.append("".join(parts))
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "marks.mjs").write_text(MARKS_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "marks.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    assert json.loads(res.stdout) == [prose.cap_marks(c) for c in cases]


LONG_LINE_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const bytes = new Uint8Array(readFileSync(process.argv[3]));
for (const [isCode, isText] of [[false, true], [true, true], [false, false]]) {
  const feats = [...mod.extractStrings(bytes, { isCode, isText })].sort();
  console.log(JSON.stringify(feats));
}
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_reads_a_line_of_megabytes(tmp_path):
    """One line of 8 MiB, with a long quoted string, and a long UTF-16 run: the browser's regular expressions once
    ran out of stack on such runs (second review). Its loops find what Python's expressions find."""
    words = b"words and spaces " * ((8 << 20) // 17)
    data = (b'start "' + b"a quoted string that goes on " * 40000 + b'" then ' + words + b' "short" "\\" end'
            + ("wide text " * 450000).encode("utf-16-le"))
    f = tmp_path / "line.bin"
    f.write_bytes(data)
    (tmp_path / "line.mjs").write_text(LONG_LINE_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "line.mjs"), JS.as_uri(), str(f)], capture_output=True, text=True,
                         check=True)
    got = [json.loads(x) for x in res.stdout.splitlines()]
    want = [sorted(strings.extract(data, is_code=c, is_text=t)) for c, t in ((False, True), (True, True), (False, False))]
    assert got == want and all(got)


SLOW_SCRIPT = """
const mod = await import(process.argv[2]);
const enc = new TextEncoder();
const t = performance.now();
for (const text of ["a" + "\\u0301\\u0316".repeat(250000), "a" + "\\u0301\\uff9e".repeat(200000)]) {
  mod.proseStream(enc.encode(text), "x.txt");
}
console.log(((performance.now() - t) / 1000).toFixed(2));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_runs_of_marks_take_no_time(tmp_path):
    """A megabyte of marks, or of marks and characters NFKC turns into marks, once took minutes in the browser."""
    (tmp_path / "slow.mjs").write_text(SLOW_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "slow.mjs"), JS.as_uri()], capture_output=True, text=True, check=True)
    assert float(res.stdout) < 5


STRINGS_FUZZ_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const cases = JSON.parse(readFileSync(process.argv[3], "utf-8"));
const flags = [[false, true], [true, true], [false, false]];
console.log(JSON.stringify(cases.map((h) => {
  const b = Uint8Array.from(Buffer.from(h, "hex"));
  return flags.map(([isCode, isText]) => [...mod.extractStrings(b, { isCode, isText })].sort());
})));
const t = performance.now();
mod.extractStrings(new TextEncoder().encode('x "' + '\\\\"'.repeat(400000)), { isCode: true, isText: true });
console.log(((performance.now() - t) / 1000).toFixed(2));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_finds_strings_as_python_does(tmp_path):
    """Quotes, backslashes, NUL bytes and runs that end mid-escape: the browser's loops find what Python finds,
    and a run of escaped quotes takes no time (third review)."""
    import random

    rng = random.Random(23)
    alphabet = b'"\\ab Zx01_./\x00\n\xff'
    cases = [bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 200))).hex() for _ in range(3000)]
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    (tmp_path / "fuzz.mjs").write_text(STRINGS_FUZZ_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "fuzz.mjs"), JS.as_uri(), str(tmp_path / "cases.json")],
                         capture_output=True, text=True, check=True)
    got, secs = res.stdout.splitlines()
    want = [[sorted(strings.extract(bytes.fromhex(h), is_code=c, is_text=x)) for c, x in ((False, True), (True, True),
                                                                                         (False, False))]
            for h in cases]
    assert json.loads(got) == want
    assert float(secs) < 5


PROSE_V1_SCRIPT = """
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
const mod = await import(process.argv[2]);
const doc = JSON.parse(readFileSync(process.argv[3], "utf-8"));
const sha = (b) => createHash("sha256").update(b).digest("hex");
const be4 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const out = { vectors: [], made: [], blocks: {}, count: 0 };
for (const v of doc.vectors) {
  const bytes = new Uint8Array(Buffer.from(v.data, "base64"));
  const stream = mod.proseStream(bytes, v.file);
  out.vectors.push({ name: v.name, stream: sha(stream), bytes: stream.length,
                     features: await mod.proseHashes(bytes, v.file) });
}
function letters(size) {
  const got = new Uint8Array(size);
  for (let i = 0, at = 0; at < size; i++) {
    for (const b of createHash("sha256").update(Buffer.concat([Buffer.from("grantstamp prose v1 "), be4(i)])).digest()) {
      if (at < size) got[at++] = 97 + (b % 26);
    }
  }
  return got;
}
for (const v of doc.made) {
  const bytes = v.rule === "letters" ? letters(v.size)
    : new TextEncoder().encode(String.fromCodePoint(parseInt(v.char, 16)).repeat(v.count));
  const stream = mod.proseStream(bytes, v.file);
  const feats = await mod.proseHashes(bytes, v.file);
  out.made.push({ name: v.name, stream: sha(stream), bytes: stream.length, count: feats.length,
                  features: sha(Buffer.concat(feats.map((h) => Buffer.from(h, "hex")))) });
}
const enc = new TextEncoder();
const blocks = new Map();
for (const part of doc.characters.assigned.split(";")) {
  const [a, b] = part.split("-");
  for (let cp = parseInt(a, 16), hi = parseInt(b ?? a, 16); cp <= hi; cp++) {
    const ch = String.fromCodePoint(cp);
    const run = "a" + ch.repeat(31);
    const key = (cp >> 12).toString(16);
    if (!blocks.has(key)) blocks.set(key, createHash("sha256"));
    blocks.get(key).update(Buffer.concat([be4(cp), Buffer.from(enc.encode(mod.normalizeProse(ch))), Buffer.from([1]),
                                          Buffer.from(enc.encode(mod.normalizeProse(ch + "\\u0301"))), Buffer.from([1]),
                                          Buffer.from(enc.encode(mod.normalizeProse("a" + ch + "\\u0301"))),
                                          Buffer.from(mod.capMarks(run) !== run ? "1" : "0"), Buffer.from([0])]));
    out.count++;
  }
}
for (const [k, h] of blocks) out.blocks[k] = h.digest("hex").slice(0, 16);
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_gives_the_prose_v1_vectors(tmp_path):
    """The browser checker against the known-answer vectors of the prose layer, version 1, as test_prose_vectors.py
    checks Python: each vector's stream and features, the two made by rule, and what each character assigned in
    Unicode 13.0 gives alone. A browser that knows another Unicode version gives the same for all of them."""
    path = ROOT / "tests" / "data" / "prose_v1_vectors.json"
    doc = json.loads(path.read_text())
    (tmp_path / "v1.mjs").write_text(PROSE_V1_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "v1.mjs"), JS.as_uri(), str(path)], capture_output=True, text=True,
                         check=True)
    got = json.loads(res.stdout)
    bad = [v["name"] for v, g in zip(doc["vectors"], got["vectors"])
           if (g["stream"], g["bytes"], g["features"]) != (v["stream_sha256"], v["stream_bytes"], v["features"])]
    assert not bad and len(got["vectors"]) == len(doc["vectors"]) == 67, bad
    for v, g in zip(doc["made"], got["made"]):
        assert (g["stream"], g["bytes"], g["features"], g["count"]) == (
            v["stream_sha256"], v["stream_bytes"], v["features_sha256"], v["feature_count"]), v["name"]
    assert got["count"] == doc["characters"]["count"]
    assert got["blocks"] == doc["characters"]["blocks"], \
        [k for k in got["blocks"] if got["blocks"][k] != doc["characters"]["blocks"].get(k)]


TIES_SCRIPT = """
const mod = await import(process.argv[2]);
console.log(JSON.stringify([mod.selectStarts(Uint32Array.from([3, 1, 2, 1, 4, 1]), 3),
                            mod.selectStarts(Uint32Array.from([9, 5, 7, 5]), 32)]));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_ties_go_to_the_leftmost_k_gram(tmp_path):
    """The browser picks the leftmost of equal selection hashes in a window, as Python does (test_prose_vectors.py)."""
    (tmp_path / "ties.mjs").write_text(TIES_SCRIPT)
    res = subprocess.run(["node", str(tmp_path / "ties.mjs"), JS.as_uri()], capture_output=True, text=True, check=True)
    assert json.loads(res.stdout) == [[1, 3], [1]]
