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
              b"\xfe\xff"]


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
                                  ("TGA", "RGB", {})):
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
                out.append((f"{fmt.lower()}-{size}-{'light' if light else 'dark'}.{fmt.lower()}", buf.getvalue()))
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
    cases += [TEXT.encode("utf-16-le") * 3, TEXT.encode("utf-16-be") * 3, (TEXT + "Ā").encode("utf-16-le") * 3,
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
    # bytes of every kind mixed, with and without NULs
    good = ["café", "中文", "\U0001d509", "abc ", "�", "﻿", "\n", "\t"]
    bad = [b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\xa0", b"\xed\xa0\x80", b"\xf0\x9f\x98", b"\xf4\x90\x80\x80", b"\xff",
           b"\x01", b"\x1b", b"\x7f", b"\x00", b"\x00\x00"]
    while len(cases) < count:
        parts = [rng.choice(good).encode() if rng.random() < 0.85 else rng.choice(bad)
                 for _ in range(rng.randint(0, 120))]
        start = rng.choice(SIGNATURES) if rng.random() < 0.2 else b""
        cases.append(start + b"".join(parts))
    return cases
