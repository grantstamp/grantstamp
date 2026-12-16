"""Test helpers: files that decide which files get the prose layer, and how a file's bytes are read (ninth review).

Real images of every format the layer knows, made with Pillow when it is there, the first bytes of each format with
and without a header that checks out, texts that start with a format's first letters, NUL bytes at every density
and on even or odd places, UTF-16 with and without a byte order mark, and bytes of every kind mixed."""

from __future__ import annotations

import io
import random

TEXT = ("It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of "
        "foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light. ")

SIGNATURES = [b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
              b"XEX2", b"\x00asm", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00",
              b"MZ", b"\x7fELF", b"dex\n", b"GIF87a", b"GIF89a", b"BM", b"RIFF", b"DDS ", b"PK\x03\x04", b"\xff\xfe",
              b"\xfe\xff", b"P1", b"P2", b"P3", b"P4", b"P5", b"P6", b"P7", b"P8", b"<\x00?\x00", b"\x00<\x00?"]


def pe(at: int, payload: bytes = b"", sig: bytes = b"PE\x00\x00") -> bytes:
    """A DOS header pointing to at, where sig stands."""
    head = bytearray(max(0x40, at + len(sig)))
    head[:2] = b"MZ"
    head[0x3C:0x40] = at.to_bytes(4, "little")
    head[at:at + len(sig)] = sig
    return bytes(head) + payload


def gif(table: int | None, block: bytes, local: int | None = None, code_size: int = 2) -> bytes:
    """A GIF header with a global colour table of 3 * 2^(table+1) bytes (or none), then block: 0x21 and a label, or
    0x2C and an image descriptor with its own table and its LZW minimum code size."""
    out = bytearray(b"GIF89a" + (4).to_bytes(2, "little") * 2 + bytes([0x80 | table if table is not None else 0, 0, 0]))
    if table is not None:
        out += (bytes(range(256)) * 4)[:3 * (2 << table)]
    out += block
    if block[:1] == b"\x2c":
        out += bytes(8) + bytes([0x80 | local if local is not None else 0])
        if local is not None:
            out += bytes(3 * (2 << local))
        out += bytes([code_size, 2, 0x4C, 0x01, 0x00, 0x3B])
    return bytes(out)


def images() -> list[tuple[str, bytes]]:
    """Real images of every format, light and dark, small and large, with a web palette, with XMP metadata first."""
    try:
        from PIL import Image, PngImagePlugin
    except ImportError:
        return []
    rng = random.Random(9)
    out = []
    xmp = ('<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="Adobe '
           'XMP Core 5.6"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description '
           'xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="Adobe Photoshop CC 2019 (Windows)"/>'
           '</rdf:RDF></x:xmpmeta>' + " " * 2000 + '<?xpacket end="w"?>')
    for size in (4, 8, 12, 32):
        for light in (True, False):
            px = [tuple(rng.randrange(200, 256) if light else rng.randrange(0, 90) for _ in range(3))
                  for _ in range(size * size)]
            im = Image.new("RGB", (size, size))
            im.putdata(px)
            for fmt, mode, kw in (("GIF", "P", {}), ("PNG", "RGB", {}), ("BMP", "RGB", {}), ("TIFF", "RGB", {}),
                                  ("ICO", "RGBA", {}), ("WEBP", "RGB", {}), ("JPEG", "RGB", {}), ("DDS", "RGBA", {}),
                                  ("TGA", "RGB", {}), ("PPM", "RGB", {}), ("PPM", "L", {}), ("PPM", "1", {})):
                pic = im.convert("P", palette=Image.Palette.WEB) if mode == "P" else im.convert(mode)
                if fmt == "PNG":
                    info = PngImagePlugin.PngInfo()
                    info.add_itxt("XML:com.adobe.xmp", xmp)
                    kw = {"pnginfo": info}
                if fmt == "TIFF":
                    kw = {"compression": "raw"}
                buf = io.BytesIO()
                try:
                    pic.save(buf, fmt, **kw)
                except (OSError, KeyError, ValueError):
                    continue
                kind = {"L": "pgm", "1": "pbm"}.get(mode, fmt.lower()) if fmt == "PPM" else fmt.lower()
                out.append((f"{kind}-{size}-{'light' if light else 'dark'}.{kind}", buf.getvalue()))
    return out


def heads(seed: int = 21, count: int = 3000) -> list[bytes]:
    """Starts of files that exercise every rule of which files get the layer, and of how bytes are read."""
    rng = random.Random(seed)
    text = TEXT.encode()
    cases: list[bytes] = [b"", b"\x00", b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00", b"BM", b"GIF89a", b"MZ" + bytes(62)]
    for sig in SIGNATURES:   # each first bytes, then text, then binary, then cut short
        cases += [sig + text * 3, sig + bytes(rng.randrange(256) for _ in range(200)), sig, sig[:-1] + text]
    for at in (0x40, 0x80, 0x3FFC, 0xFFFC, 0xFFFD, 0x10000, 0xFFFFFFFF):   # where the PE header may be
        cases += [pe(at, text) if at < 0x20000 else pe(0x40, text)[:0x3C] + at.to_bytes(4, "little") + text,
                  pe(at, text, b"PE\x00\x01") if at < 0x20000 else b"MZ" + text]
    for b4, b5, b6 in ((1, 1, 1), (2, 2, 1), (2, 1, 2), (3, 1, 1), (1, 0, 1), (2, 2, 0)):
        cases.append(b"\x7fELF" + bytes([b4, b5, b6]) + bytes(9) + text)
    for v in (b"035\x00", b"035\n", b"03a\x00", b"0350", b"03"):
        cases.append(b"dex\n" + v + text)
    for table in (None, 0, 3, 7):
        for block in (b"\x21\xf9", b"\x21\xfe", b"\x21\x01", b"\x21\xff", b"\x21\x20", b"\x21", b"\x2c", b"\x3b", b","):
            cases.append(gif(table, block))
            cases.append(gif(table, block) + text)
        for local in (None, 0, 5):
            for code in (0, 1, 2, 8, 9, 0x20):
                cases.append(gif(table, b"\x2c", local, code))
        cases.append(gif(table, b"\x2c")[:20])
    cases += [b"GIF89a format, ok? " + text, b"GIF89a" + bytes(7) + b"\x2c" + bytes(9)]
    for size in (12, 40, 52, 56, 64, 108, 124, 0, 13, 0x20202020):
        cases.append(b"BM" + bytes(12) + size.to_bytes(4, "little") + text)
    cases += [b"BMW cars are made in Germany. " + text, b"BM" + bytes(12) + b"\x28\x00"]
    for chunk in (b"VP8 ", b"VP8L", b"VP8X", b"VP8x", b"ABCD", b"VP8"):
        cases.append(b"RIFF\x10\x00\x00\x00WEBP" + chunk + text)
    cases += [b"RIFF\x10\x00\x00\x00WAVEfmt " + text, b"RIFF is a container. " + text]
    # Netpbm: numbers after white space and comments, or not. P7 with ENDHDR, or not. Texts that start with P1.
    light = bytes(rng.randrange(200, 256) for _ in range(300))
    for head in (b"P5\n4 3\n255\n", b"P6 4 3 255 ", b"P5\t4\r3\n255\r", b"P5 # made by hand\n4 3\n# max\n255\n",
                 b"P5#c\n4 3 255\n", b"P4 16 16\n", b"P1\n2 2\n", b"P2 2 2 255\n", b"P3\n2 2\n255\n", b"P5 4 3 255",
                 b"P5 4 3\n", b"P5 4 x 255\n", b"P5\n4 3 255x", b"P54 3 255\n", b"P5 # no end", b"P7\nWIDTH 2\nENDHDR\n",
                 b"P7 WIDTH 2 ENDHDR\n", b"P7\nENDHDR", b"P8 4 3 255\n", b"P1 is the first point. ", b"P2P networks "):
        cases += [head + light, head + text]
    cases += [b"XEX2" + bytes(12) + light, b"XEX2" + bytes([0, 0, 0, 1]) * 2 + b"\x00\x00\x00\x01" + light,
              b"XEX2 is the executable format. " + text, b"XEX2" + b"\x01" * 4 + bytes(4) + b"\x01" * 4 + light,
              b"XEX2" + b"\x01" * 8 + bytes(4) + light]
    # P7 with ENDHDR past the first 8 KiB, P7 with no white space after it, XPM, ImageMagick's pixel lists
    cases += [b"P7\n# " + b"x" * 9000 + b"\nENDHDR\n" + light, b"P7WIDTH 2\nENDHDR\n" + light, b"P7\r\nENDHDR\r\n" + light,
              b"/* XPM */\nstatic char *a[] = {\"2 2 1 1\", \". c #fff\", \"..\", \"..\"};\n", b"! XPM2\n2 2 1 1\n",
              b"# ImageMagick pixel enumeration: 2,2,255,srgb\n0,0: (255,255,255)  #FFFFFF  white\n", b"/* XPM ", b"# Image"]
    # markup that starts with "<?x" in UTF-16, or "<?" and something else
    for decl in ('<?xml version="1.0"?>', "<?xml-stylesheet?>", "<?foo?>", "<?XML?>"):
        for body in ("<p>" + TEXT + "</p>", "<p>" + "\u4e2d\u6587" * 300 + "</p>", "<p>" + "\ue000" * 300 + "</p>"):
            cases += [(decl + body).encode("utf-16-le"), (decl + body).encode("utf-16-be"), (decl + body).encode("utf-16-le")[:-1]]
    # samples of exactly 8 KiB: what lies past them decides nothing (tenth review's mutants)
    cases += [b"\xff\xfe" + ("a" * 4096 + "\x01" * 4096).encode("utf-16-le"), b"a" * 8192 + b"\x01" * 8192,
              ("a" * 4096 + "\u00e9" * 4096).encode("utf-16-le"), ("a" * 4096 + "\u00e9" * 4096).encode("utf-16-be"),
              b"a" * 70000 + b"\x00", b"\xe9t\xe9 " * 5000 + b"\x00", (b"\xe9t\xe9 " * 5000)[:20000] + b"\x00" + b"a" * 9000]
    # random code units after a mark, private use and noncharacters among them
    for _ in range(60):
        units = [rng.randrange(0x10000) for _ in range(rng.randint(1, 3000))]
        cases.append(b"\xff\xfe" + b"".join(u.to_bytes(2, "little") for u in units))
    cases.append(b"\xff\xfe" + ("\ue000" * 100 + "text " * 200).encode("utf-16-le"))
    cases.append(b"\xff\xfe" + ("\ufdd0\uffff" * 50 + "text " * 200).encode("utf-16-le"))
    cases.append(b"\xff\xfe" + ("\U000f0000" * 60 + "text " * 200).encode("utf-16-le"))   # private use beyond the BMP
    cases.append(b"\xfe\xff" + ("\U0010fffd" * 60 + "text " * 200).encode("utf-16-be"))
    cases.append(b"\xff\xfe" + ("\uf8ff" * 60 + "text " * 200).encode("utf-16-le"))   # the last of the BMP's
    for size in (b"\x7c\x00\x00\x00", b"\x7c\x00\x00\x01", b"is a", b"\x7c"):
        cases.append(b"DDS " + size + text)
    # NUL bytes: few, many, on even places, on odd places, in runs
    for n in (len(text) * 3, 100, 101, 199, 200, 201, 6400):
        body = (text * (n // len(text) + 2))[:n]
        for k in (0, 1, 2, 3, n // 100, n // 100 + 1, n // 50):
            spots = sorted(rng.sample(range(n), min(k, n)))
            data = bytearray(body)
            for s in spots:
                data[s] = 0
            cases.append(bytes(data))
    cases += [TEXT.encode("utf-16-le") * 3, TEXT.encode("utf-16-be") * 3, (TEXT + "\u0100").encode("utf-16-le") * 3,
              b"\x00" + TEXT.encode("utf-16-le") * 3, TEXT.encode("utf-32-le") * 2, bytes(64) + text * 3]
    # UTF-16 with a byte order mark: any code units, lone surrogates, an odd last byte
    units = [0x41, 0x20, 0x0A, 0x09, 0x00, 0x01, 0x7F, 0x85, 0x9F, 0xA0, 0xE9, 0x4E2D, 0xD800, 0xDBFF, 0xDC00, 0xDFFF,
             0xFEFF, 0xFFFD, 0xFFFE, 0x0100]
    for _ in range(400):
        big = rng.random() < 0.5
        seq = b"".join(rng.choice(units).to_bytes(2, "big" if big else "little") for _ in range(rng.randint(0, 60)))
        if rng.random() < 0.3:
            seq += bytes([rng.randrange(256)])
        cases.append((b"\xfe\xff" if big else b"\xff\xfe") + seq)
    # starts by which browsers know markup, near misses, and scripts, which keep the layer (eleventh review)
    for start in (b'<?xml version="1.0"?>', b"<?XML ", b"  \n\t<!DOCTYPE html>", b"<!doctype HTML ",
                  b"<!DOCTYPE fontconfig>", b"<!-- note -->", b"<!--\n", b'<p align="center">', b"<P>", b"<pre>",
                  b"<br/>", b"<b>", b"<a href=x>", b"<html", b"\xef\xbb\xbf<?xml ", b"\xef\xbb\xbf  <BODY>", b"#!/bin/sh\n",
                  b"#! /usr/bin/env perl\n", b"# !not a script\n", b" #!/bin/sh\n", b"\x0b<?xml ", b"\x0c<p>",
                  b"\x00<!DOCTYPE html>", b"<\x00?xml ", b"\xa0<p>", b"\xef\xbb\xbf\xef\xbb\xbf<p>",
                  b" " * 1440 + b"<?xml ", b" " * 1441 + b"<?xml ", b"\t" * 1442 + b"<p>", b"\n" * 1443 + b"<p>",
                  b"\xef\xbb\xbf" + b" " * 1440 + b"<?xml ", b"\x00" * 2000 + b"<?xml ", b'<Project Sdk="x">',
                  b"<fontconfig>", b"<a:b-c.d_e>", b"<a\nhref>", b"<x/>", b"<abc@x.org>", b"<0x>", b"< p>", b"<\xe9t\xe9>",
                  b"<!DOCTYPE\tsvg>", b"<!DOCTYPEsvg>", b"<!---->", b"<?xml", b"<", b"<fontconfig>\n  <dir>",
                  b"<project>\r\n<modelVersion>", b"<x/>\t<y/>", b"<x />", b"<x/ ><y>", b"<x  y = 1>", b"<x\n_y=1>",
                  b"<x :y='1'>", b"<x y>", b"<x y z=1>", b"<x -y=1>", b"<nick> hello", b"<nick>\n\n<other> hi",
                  b"<bigaf>\n0 0", b"<P\t>", b"<ab>", b"<h1>", b"<H2>", b"<FONT >", b"<tables>", b"<br\n>",
                  b"<section>", b"<ARTICLE>", b"<template/>", b"<span>x", b"<em >", b"<selectedcontent>", b"<svg>",
                  b"<math/>", b"<sections>", b"<input file>", b"<Search>", b"<h6>", b"<h7>", b"<sub/ >", b"<td/>x",
                  b"<i>", b"<q/>", b"<u >", b"<hr />", b"<section \n>", b"<P\t/>", b"<sections >", b"<hr /x",
                  b"<mark> nick", b"<em/ >"):
        cases.append(start + text)
    for start in ("<?xml version='1.0'?>", "<html>", "<!DOCTYPE fontconfig>", " \n<?xml ", "<?xmlfoo"):
        cases += [b"\xff\xfe" + (start + TEXT).encode("utf-16-le"), (start + TEXT).encode("utf-16-be"),
                  (start + TEXT).encode("utf-16-le")]
    # bytes of every kind mixed, with and without NULs
    good = ["caf\u00e9", "\u4e2d\u6587", "\U0001d509", "abc ", "\ufffd", "\ufeff", "\n", "\t"]
    bad = [b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\xa0", b"\xed\xa0\x80", b"\xf0\x9f\x98", b"\xf4\x90\x80\x80", b"\xff",
           b"\x01", b"\x1b", b"\x7f", b"\x00", b"\x00\x00"]
    while len(cases) < count:
        parts = [rng.choice(good).encode() if rng.random() < 0.85 else rng.choice(bad)
                 for _ in range(rng.randint(0, 120))]
        start = rng.choice(SIGNATURES) if rng.random() < 0.2 else b""
        cases.append(start + b"".join(parts))
    return cases
