# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Cheap file-kind detection from magic bytes and extensions."""

from __future__ import annotations

import re
from pathlib import PurePath

from .image import IMAGE_EXTENSIONS
from .strings import CODE_EXTENSIONS

ARCHIVE_EXTENSIONS = {".zip", ".jar", ".apk", ".aab", ".ipa", ".xpi", ".nupkg", ".whl", ".pak.zip"}
TAR_EXTENSIONS = {".tar"}


def detect(head: bytes, name: str) -> str:
    ext = PurePath(name).suffix.lower()
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe":
        return "java-class" if ext == ".class" else "macho"
    if head[:4] == b"XEX2":
        return "xex"
    if head[:4] == b"dex\n":
        return "dex"
    if head[:4] == b"\x00asm":
        return "wasm"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    if head[:8] == b"\x89PNG\r\n\x1a\n" or head[:3] == b"\xff\xd8\xff" or head[:6] in (b"GIF87a", b"GIF89a") \
            or head[:2] == b"BM" or (head[:4] == b"RIFF" and head[8:12] == b"WEBP") or head[:4] == b"DDS ":
        return "image"
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if is_text(head):
        return "code" if ext in CODE_EXTENSIONS else "text"
    return "binary"


def executable(kind: str, head: bytes) -> bool:
    """Whether a file is an executable whose header checks out: a PE whose DOS header points, within the first
    64 KiB, to its signature "PE\\0\\0", or an ELF whose identification bytes give a class and a byte order of 1 or
    2, and version 1."""
    if kind == "pe" and len(head) >= 0x40:
        at = int.from_bytes(head[0x3C:0x40], "little")
        return head[at:at + 4] == b"PE\x00\x00"
    return kind == "elf" and len(head) >= 7 and head[4] in (1, 2) and head[5] in (1, 2) and head[6] == 1


MARKUP_EXTENSIONS = frozenset({".html", ".htm", ".xhtml", ".xht", ".xml", ".svg", ".rss", ".atom", ".opf", ".ncx",
                               ".xsl", ".xslt", ".dtd", ".ent"})
# Names of plain text, Markdown and the like: such a file is read as it is, whatever it starts with (seventh review)
TEXT_EXTENSIONS = frozenset({".txt", ".text", ".md", ".markdown", ".mdown", ".mkd", ".mkdn", ".mdwn", ".mkdown",
                             ".mdx", ".rmd", ".qmd", ".rst", ".adoc", ".asciidoc", ".org"})
UTF16_XML = (b"<\x00?\x00x\x00", b"\x00<\x00?\x00x")   # "<?x" in UTF-16, by which browsers detect it
# The tags by which browsers know HTML in a file of unknown type (WHATWG MIME Sniffing, 7.1)
HTML_TAGS = ("html", "head", "script", "iframe", "h1", "div", "font", "table", "a", "style", "title", "b", "body",
             "br", "p")
# The elements of HTML, as the HTML standard's section 4 has them, and svg and math (fourteenth review)
HTML_ELEMENTS = (
    "html", "head", "title", "base", "link", "meta", "style", "body", "article", "section", "nav", "aside", "h1", "h2",
    "h3", "h4", "h5", "h6", "hgroup", "header", "footer", "address", "p", "hr", "pre", "blockquote", "ol", "ul", "menu",
    "li", "dl", "dt", "dd", "figure", "figcaption", "main", "search", "div", "a", "em", "strong", "small", "s", "cite",
    "q", "dfn", "abbr", "ruby", "rt", "rp", "data", "time", "code", "var", "samp", "kbd", "sub", "sup", "i", "b", "u",
    "mark", "bdi", "bdo", "span", "br", "wbr", "ins", "del", "picture", "source", "img", "iframe", "embed", "object",
    "video", "audio", "track", "map", "area", "table", "caption", "colgroup", "col", "tbody", "thead", "tfoot", "tr",
    "td", "th", "form", "label", "input", "button", "select", "datalist", "optgroup", "option", "textarea", "output",
    "progress", "meter", "fieldset", "legend", "selectedcontent", "details", "summary", "dialog", "script",
    "noscript", "template", "slot", "canvas", "svg", "math")


def _either_case(word: str) -> str:
    return "".join(f"[{c.upper()}{c}]" if "a" <= c <= "z" else c for c in word)


_TAG, _WS = r"<[A-Za-z][A-Za-z0-9._:-]*", r"[\t\n\f\r ]"
# How markup begins, in XML and in HTML: an XML declaration, a comment, a document type declaration (ASCII letters
# of either case) and white space, or one of HTML_TAGS (either case) and a space or ">". Or the start tag of an HTML
# element (HTML_ELEMENTS, either case), white space or none, and "/>" or ">", as fragments of HTML start (fourteenth
# and fifteenth reviews). Or another
# start tag, "<" and an ASCII letter, then ASCII letters, digits, ".", "-", "_" or ":", with an attribute or with
# another tag after it, as an XML file may start with its root element (twelfth review). Another start tag alone,
# as in "<nick> words" at the start of a chat log, is not enough (thirteenth review).
MARKUP_START = re.compile("|".join((
    r"<\?xml", "<!--", "<!" + _either_case("doctype") + _WS,
    "<(?:" + "|".join(_either_case(t) for t in HTML_TAGS) + ")[ >]",
    "<(?:" + "|".join(_either_case(t) for t in HTML_ELEMENTS) + ")" + _WS + "*/?>",
    _TAG + _WS + "+[A-Za-z_:][A-Za-z0-9._:-]*" + _WS + "*=",   # an attribute
    _TAG + _WS + "*/?>" + _WS + "*<")))   # another tag after it
SNIFF = 1445   # bytes of a file's start that are looked at, after a byte order mark, as 7.1 reads a resource header


def starts_as_markup(head: bytes) -> bool:
    """Whether a file starts as markup begins (MARKUP_START), after white space (eleventh and twelfth reviews). Its
    first SNIFF bytes are read after a byte order mark of UTF-8 or UTF-16, and as UTF-16 if they start with "<?x" in
    UTF-16, as browsers detect XML's encoding. Otherwise they are read one byte to a character, NUL bytes left out,
    as the plain reading leaves them out, so a NUL changes nothing here either."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        start = utf16_units(head[2:2 + SNIFF], head[0] == 0xFE)
    elif head[:6] in UTF16_XML:
        start = utf16_units(head[:SNIFF], head[0] == 0)
    else:
        start = head[3 if head[:3] == b"\xef\xbb\xbf" else 0:][:SNIFF].replace(b"\x00", b"").decode("latin-1")
    return MARKUP_START.match(start.lstrip("\t\n\f\r ")) is not None


def is_markup(name: str = "", head: bytes = b"") -> bool:
    """Markup by its name, or by its start (starts_as_markup) if its name is not that of plain text, so an XML
    file named, say, .conf loses its tags too (prose step 3, eleventh review). Markdown that starts with a tag is
    read as it is (seventh review). A Python package's metadata (is_metadata) is never markup, in its reading and in
    the test of its start (fifteenth review)."""
    if is_metadata(name):
        return False
    ext = PurePath(name).suffix.lower()
    return ext in MARKUP_EXTENSIONS or ext not in TEXT_EXTENSIONS and starts_as_markup(head)


# Code and generated data known by their names, which get no prose layer though they are of kind text: build files,
# source maps, libtool's libraries, dvips' encodings, METAFONT sources, pkg-config files, certificates and keys,
# PostScript and font metrics, whose glyph names unrelated files share, syntax definitions, whose keyword lists
# they share, TypeScript's default configurations and its build info, which lists the files of a toolchain, and
# TeX's file indexes, ls-R and those named ls-R- (eleventh to fifteenth reviews).
NOT_PROSE_EXTENSIONS = frozenset({".map", ".cmake", ".mk", ".mak", ".bat", ".cmd", ".la", ".lai", ".enc", ".m4",
                                  ".am", ".ac", ".mf", ".pc", ".tsbuildinfo", ".pem", ".crt", ".cer", ".csr", ".key",
                                  ".pub", ".p7b", ".p7c", ".crl", ".ps", ".eps", ".pro", ".afm", ".pfa", ".lang"})
NOT_PROSE_NAMES = frozenset({"makefile", "gnumakefile", "cmakelists.txt", "cmakecache.txt", "configure",
                             "config.status", "libtool", "ls-r", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                             "authorized_keys", "known_hosts", "tsconfig.json", "jsconfig.json"})
NOT_PROSE_PREFIXES = ("ls-r-", "makefile.")
# Python packages' metadata: a header of fields, whose classifiers unrelated packages share, and then, from metadata
# version 2.1, the package's description. The prose layer reads only what follows the header (prose.read,
# fourteenth review), also in the single file distutils writes, named <name>.egg-info (fifteenth review).
METADATA_NAMES = frozenset({"metadata", "pkg-info"})


def is_metadata(name: str) -> bool:
    """A Python package's metadata by its name: METADATA, PKG-INFO, or a name that ends with ".egg-info", case
    aside."""
    base = PurePath(name).name.lower()
    return base in METADATA_NAMES or base.endswith(".egg-info")


def code_by_name(name: str) -> bool:
    """Code by its name, for the prose layer: an extension of code (CODE_EXTENSIONS), of a build file or of
    generated data (NOT_PROSE_EXTENSIONS), or the name of one (NOT_PROSE_NAMES, or a name that starts with one of
    NOT_PROSE_PREFIXES, such as Makefile.win), case aside. A name that ends with ".in", as a template of a file
    does, such as Makefile.in or config.h.in, counts as the name with each last ".in" taken off, while more than
    ".in" is left (twelfth review). The extension is what follows the last "." that does not start the name, as
    the browser checker takes it. A loop on the name, not a path, so no name can make it fail (thirteenth
    review). The loop moves an end, so it takes time in proportion to the name (fourteenth review)."""
    base = PurePath(name).name.lower()
    end = len(base)
    while end > 3 and base.endswith(".in", 0, end):
        end -= 3
    base = base[:end]
    dot = base.rfind(".")
    ext = base[dot:] if dot > 0 else ""
    return (ext in CODE_EXTENSIONS or ext in NOT_PROSE_EXTENSIONS or base in NOT_PROSE_NAMES
            or base.startswith(NOT_PROSE_PREFIXES))


_BINARY_SIGNATURES = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                      b"\xca\xfe\xba\xbe", b"\x00asm", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"II*\x00",
                      b"MM\x00*", b"\x00\x00\x01\x00")
_DIB_HEADERS = (12, 40, 52, 56, 64, 108, 124)   # the sizes of a BMP's information header


def binary_format(head: bytes) -> bool:
    """Whether a file starts as a program or an image of a known format: a Mach-O, Java class, WebAssembly, PNG,
    JPEG, TIFF or ICO file by its signature, which no text starts with, an XPM image or an ImageMagick pixel list by
    its first line, or a PE, ELF, XEX2, DEX, GIF, BMP, WebP, DDS or binary Netpbm file whose header checks out, so
    that a text that only starts with the same letters, such as "MZ", "BM", "GIF89a" or "P5", is not taken for one
    (eighth, tenth and eleventh reviews). Such a file gets no prose layer: its
    tables, palettes, pixels and metadata are no words of its own, and two such files share them (ninth and tenth
    reviews). A copy deliberately made to start as one is a disguise, which no look at a header can tell from the
    real thing."""
    if head.startswith(_BINARY_SIGNATURES):
        return True
    if head[:2] == b"MZ":
        return executable("pe", head)
    if head[:4] == b"\x7fELF":
        return executable("elf", head)
    if head[:4] == b"XEX2":   # an Xbox 360 program: its reserved field is zero
        return head[12:16] == b"\x00\x00\x00\x00"
    if head[:4] == b"dex\n":
        return head[4:7].isdigit() and head[7:8] == b"\x00"
    if head[:6] in (b"GIF87a", b"GIF89a") and len(head) >= 13:
        at = 13 + (3 << ((head[10] & 7) + 1) if head[10] & 0x80 else 0)   # after the global colour table
        if head[at:at + 1] == b"\x21":   # an extension, by its label
            return head[at + 1:at + 2] in (b"\x01", b"\xf9", b"\xfe", b"\xff")
        if head[at:at + 1] == b"\x2c" and len(head) > at + 9:   # an image: its LZW minimum code size
            at += 10 + (3 << ((head[at + 9] & 7) + 1) if head[at + 9] & 0x80 else 0)
            return len(head) > at and 2 <= head[at] <= 8
        return False
    if head[:2] == b"BM":
        return len(head) >= 18 and int.from_bytes(head[14:18], "little") in _DIB_HEADERS
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return head[12:16] in (b"VP8 ", b"VP8L", b"VP8X")
    if head[:4] == b"DDS ":
        return head[4:8] == b"\x7c\x00\x00\x00"
    if head[:1] == b"P" and head[1:2] in (b"4", b"5", b"6", b"7"):
        return _netpbm(head)
    return head.startswith((b"/* XPM */", b"! XPM2", b"# ImageMagick pixel enumeration:"))


_NETPBM_SPACE = b" \t\r\n"


def _netpbm(head: bytes) -> bool:
    """A binary Netpbm image (tenth review): P4 to P6 with two numbers (P4) or three after white space and comments,
    a "#" to the next carriage return or line feed, and white space after the last, all in the first 64 KiB. P7
    (PAM) with white space after it and a line ENDHDR. A light one holds no NUL, and its pixels read as Latin-1
    letters. The plain ones, P1 to P3, write pixels as decimal numbers, which give no prose feature (prose step 8),
    so a text that starts with P1 and numbers keeps its layer (eleventh review)."""
    if head[1:2] == b"7":
        return head[2:3] in (b"\r", b"\n", b" ", b"\t") and b"\nENDHDR\n" in head
    at = 2
    for _ in range(2 if head[1:2] == b"4" else 3):
        start = at
        while at < len(head) and (head[at] in _NETPBM_SPACE or head[at] == 0x23):
            if head[at] == 0x23:   # a comment, to the next carriage return or line feed
                while at < len(head) and head[at] not in b"\r\n":
                    at += 1
            else:
                at += 1
        if at == start:
            return False
        digits = at
        while at < len(head) and 0x30 <= head[at] <= 0x39:
            at += 1
        if at == digits:
            return False
    return at < len(head) and head[at] in _NETPBM_SPACE


def reads_as_text(kind: str, head: bytes, name: str = "") -> bool:
    """Whether a file gets the prose layer, given its first 64 KiB: any file but code and a program or an image whose
    format checks out (binary_format), if its start reads as text (text_start). Code is of kind code or has a name of
    code (code_by_name), as code saved as UTF-16 has (tenth and eleventh reviews). A NUL made a text binary, and two
    letters such as "BM" or "MZ" an image or a program, so either had hidden a copy from the prose layer (seventh
    and eighth reviews). Code keeps the layers it had before, and so do a program and an image."""
    if kind == "code" or code_by_name(name):
        return False
    return not binary_format(head) and text_start(head, is_markup(name, head))


_LONE = re.compile("[\ud800-\udfff]")   # a surrogate left alone once pairs are decoded


def utf16_units(data: bytes, big: bool) -> str:
    """UTF-16, as the Encoding Standard decodes it: each code unit that is no part of a surrogate pair gives U+FFFD,
    and an odd last byte too, but one U+FFFD for it and a lead surrogate just before it."""
    even = len(data) & ~1
    text = data[:even].decode("utf-16-be" if big else "utf-16-le", "surrogatepass")
    if even < len(data) and not (text and "\ud800" <= text[-1] <= "\udbff"):
        text += "\ufffd"
    return _LONE.sub("\ufffd", text)


def text_start(head: bytes, markup: bool = False) -> bool:
    """Whether a file's start reads as text. Of its first 8 KiB, at least 95% must be text:
    - after a UTF-16 byte order mark, or in markup that starts with "<?x" in UTF-16 (eleventh review), its
      characters but NUL, of which the C0 and C1 controls other than tab, line feed and carriage return, U+FFFD,
      the private use characters and the noncharacters are not text, so random bytes after a mark do not read as
      text (tenth review)
    - if the first 64 KiB hold no NUL byte, 0x09, 0x0A, 0x0D, 0x20 to 0x7E and every byte from 0x80 are text, so a
      text in any 8-bit encoding reads as text
    - otherwise, of the first 64 KiB with their NUL bytes left out, the first 8 KiB, where 0x09, 0x0A, 0x0D, 0x20
      to 0x7E and the bytes of well-formed UTF-8 sequences of two to four bytes are text. And if the NULs are more
      than 1% of the first 64 KiB, they must be all at even or all at odd places, as in UTF-16 without a byte order
      mark. NUL bytes are the mark of binary data, whose other bytes would read as Latin-1 letters (ninth review),
      so a file that holds any must read as ASCII or UTF-8 without them. A text in Latin-1 or another legacy
      encoding does so only if almost all of it is ASCII."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff") or markup and head[:6] in UTF16_XML:
        mark = 2 if head[:2] in (b"\xff\xfe", b"\xfe\xff") else 0
        chars = utf16_units(head[mark:mark + 8192], head[0] in (0xFE, 0x00)).replace("\x00", "")
        bad = sum(1 for c in chars if c < " " and c not in "\t\n\r" or "\x7f" <= c <= "\x9f" or c == "\ufffd"
                  or "\ue000" <= c <= "\uf8ff" or c >= "\U000f0000" or "\ufdd0" <= c <= "\ufdef"
                  or (ord(c) & 0xFFFE) == 0xFFFE)
        return bool(chars) and 20 * bad <= len(chars)
    nuls = head.count(b"\x00")
    if not nuls:
        return bool(head) and is_text(head)
    if 100 * nuls > len(head) and nuls not in (head[0::2].count(0), head[1::2].count(0)):
        return False
    sample = head.replace(b"\x00", b"")[:8192]
    text = sample.decode("utf-8", errors="surrogateescape")
    bad = sum(1 for c in text if c < " " and c not in "\t\n\r" or c == "\x7f" or "\udc80" <= c <= "\udcff")
    return bool(sample) and 20 * bad <= len(sample)


def is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head:
        return False
    sample = head[:8192]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return printable / len(sample) >= 0.95


EXECUTABLE_KINDS = {"pe", "elf", "macho", "xex", "dex", "wasm", "java-class"}
