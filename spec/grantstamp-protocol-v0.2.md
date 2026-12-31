# Grantstamp protocol, version 0.2 (draft)

Status: working draft, 2026-12-09. Version 0.2 adds purpose scopes, signed refusals, anchors, moving a stamp between registries, identity attestations, and arbiters with appeals (Sections 5, 9 and 13 to 17). This document is licensed under CC BY 4.0. The reference implementation is in this repository (Apache-2.0).

The key words MUST, SHOULD and MAY are to be read as described in RFC 2119 and RFC 8174.

## 1. Purpose

Grantstamp lets content owners publish verifiable ownership claims and per-use policies for software, game builds and other files, without publishing the content. It lets automated agents check a file before operating on it. A *check* answers three questions: who claims this content, how strong the evidence is, and what the owner allows for the intended use.

## 2. Terms

- **Owner**: a principal identified by one or more Ed25519 keys, optionally with verified domains.
- **Stamp**: an owner's claim over a set of files (a title or release), with a policy.
- **Bundle**: the digests computed locally for one or more files.
- **Agent**: a principal that checks content, identified by an Ed25519 key, or anonymous.
- **Band**: the strength of evidence. One of `exact`, `high`, `medium`, `low`, `none`.
- **Use**: one of `analyze`, `decompile`, `modify`, `port`, `extract`, `redistribute`, `train`.
- **Purpose**: one of `interoperability`, `security-research`, `preservation`, `accessibility`, `education`, `personal-backup`. Each purpose can unlock only the uses listed for it in Section 5.
- **Anchor**: a cosigned checkpoint of a log, timestamped in Bitcoin with OpenTimestamps.
- **Peer**: another registry whose keys and log policy a registry's operator has pinned.
- **Arbiter**: a person who decides cases with a key of their own. The registry holds only the public key.

## 3. Bundle format

```json
{
  "format": "grantstamp.bundle/1",
  "generator": "grantstamp-py/0.1.0",
  "signers": "all",
  "root": "release",
  "kind": "file | directory",
  "files": [ FileEntry, ... ],
  "stats": {"files": 0, "bytes": 0, "skipped": 0, "truncated": 0, "excluded": 0}
}
```

A FileEntry has these fields:

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `path` | string | yes | path relative to the root. Archive members are written `archive.zip!/member`. |
| `member` | boolean | no | the file came out of an archive. Only in what a client sends (see below). |
| `size` | integer | yes | bytes |
| `kind` | string | yes | `pe`, `elf`, `macho`, `xex`, `dex`, `wasm`, `java-class`, `zip`, `tar`, `image`, `code`, `text`, `binary` |
| `sha256` | string | yes | 64 lowercase hex characters |
| `chunks`, `strings`, `symbols`, `winnow` | Layer | no | similarity layers |
| `prose` | Layer | no | from release 0.7.5, the prose layer of a `text` file (Section 4.7) |
| `dhash` | string | no | 16 hex characters |
| `markers` | [string] | no | stamp IDs found in embedded markers |
| `manifest_hint` | object | no | `{"stamp", "owner"}` from a signed sidecar manifest |
| `truncated` | boolean | no | similarity layers cover only a prefix of the file |
| `signed_by` | object | no | from release 0.7.2, `{"key", "publisher"}`: the SHA-256 of the public key that signs the file, as the client read the signature offline, and the name in its certificate, shown only<br>without `key`, the file carries a signature that the client does not count (0.7.9) |

A Layer is `{"s": rate, "n": distinct_features, "h": [hex16, ...]}`, where `h` is sorted ascending and contains only hashes whose top `s` bits are zero.

From release 0.7.9, a bundle MAY say `"signers": "all"`: the client read every signature of each Windows executable (`kind` `pe`) it read in full, also one that stands inside another made with SHA-1. So such a file that is not `truncated` and has no `signed_by` carries no signature. When a file carries a signature that the client does not count, such as one made with SHA-1, a check MUST send a `signed_by` without `key` for it. Then nobody knows who signed it. A client that does not read signatures MUST leave `signers` out. Clients from release 0.7.2 to 0.7.8 said `"signers": "read"` and read the outer signature alone, so a registry MUST NOT take that as proof that a file carries none.

A client MUST take a file for signed only when its signature table is the last part of the file and holds the signature alone.

From release 0.7.9, the bundle of a stamp's first upload MAY hold `shipped`. It lists the SHA-256 of files that the owner ships and does not claim: at most 2,000 different ones, in lowercase hex. From release 0.7.10, a client SHOULD list only files of which the owner said that they are not theirs. A client leaves it out for a registry that does not list the feature `shipped-files`. Such a registry passes over it. A registry that lists the feature MUST refuse with 400 a list of any other shape, and one whose length is not what the `register` claim says (Section 11.1). It MUST NOT use the list in a check, a map, a range lookup or the search for earlier stamps. From release 0.7.10, it asks owners about the files in it (Section 11.4). It MAY show how many files the list has, as the stamp's `shipped`. Where it has no count, as for a stamp from an earlier release, it shows null.

A client never sends a registry the folder's name or the files' names and paths. To check or to register, it sends the bundle without `root` and `stats`. Each file's `path` is its place in the bundle instead, such as `#3`. A file from an archive carries `"member": true`, and a registry leaves it out of a stamp's byte count. A registry keeps no paths, whatever a client sends.

## 4. Feature definitions (normative)

`H(domain, data)` = the first 8 bytes of `SHA-256(domain || 0x00 || data)`, read as a big-endian uint64 and written as 16 lowercase hex characters.

### 4.1 Chunks (domain `dm/chunk/v1`)

- `T[i]` = the first 4 bytes, big-endian, of `SHA-256("dm/buz/v1" || byte(i))`, for i in 0..255.
- `P = 0x9E3779B1`.
- For every position `i >= 31`: `h_i = sum_{j=0}^{31} T[b_{i-j}] * P^j mod 2^32`.
- Position `i` is a *candidate* if `h_i >> 20 == 0`. The candidate end offset is `i + 1`.
- Walk the candidates in order, starting from `last = 0`:
  - while `p - last > 65536`, emit a forced end at `last + 65536`
  - if `p - last >= 2048`, emit `p`.
- After the last candidate, force ends every 65536 bytes, then emit the file size.
- Each chunk's feature is `H("dm/chunk/v1", chunk bytes)`.

### 4.2 Strings and symbols (domain `dm/str/v1`)

1. Take every maximal run of bytes in 0x20-0x7E with length >= 6.
2. If the file kind is not `code` or `text`, also take every maximal run of (0x20-0x7E, 0x00) pairs with at least 6 pairs, keeping the even bytes.
3. For every ASCII run containing `"`: match `"((?:[^"\\]|\\.){4,})"` (non-overlapping, left to right). Split each match's content on `\\(?:x[0-9A-Fa-f]{1,4}|u[0-9A-Fa-f]{4}|[0-7]{1,3}|.)` and add the pieces.
4. If the kind is not `code`, add the runs themselves.
5. Normalise each candidate:
    - replace every whitespace sequence with one space and trim
    - reject it if shorter than 6
    - truncate to 256 characters
    - reject it if it has fewer than 4 ASCII letters
    - reject it if 10 x (letters + digits + spaces) < 6 x length.
6. Deduplicate. Features matching `^[A-Za-z_][A-Za-z0-9_.:$@]*$` form the `symbols` layer. The rest form `strings`. Both use `H("dm/str/v1", ascii bytes)`.

The kind `code` is assigned to text files with these extensions: .c .h .cc .cpp .cxx .hpp .hh .hxx .inl .m .mm .cs .java .kt .kts .scala .go .rs .swift .js .jsx .ts .tsx .mjs .cjs .py .rb .php .lua .gd .hlsl .glsl .shader .cg .vert .frag .comp .asm .s .dart .zig .nim .v .sv .vhd .sql .sh .ps1 .pl .r.

A file is `text` if its first 64 KiB contain no NUL byte and at least 95% of its first 8 KiB are 0x09, 0x0A, 0x0D, 0x20-0x7E or >= 0x80.

The other kinds come from a file's first bytes, which are looked at first, in this order: `pe` (`MZ`), `elf` (7F `ELF`), `macho` (FE ED FA CE, FE ED FA CF, CE FA ED FE or CF FA ED FE, and CA FE BA BE unless the extension is .class, which makes it `java-class`), `xex` (`XEX2`), `dex` (`dex` 0A), `wasm` (00 `asm`), `zip` (`PK` 03 04), `tar` (`ustar` at offset 257) and `image` (89 `PNG` 0D 0A 1A 0A, FF D8 FF, `GIF87a`, `GIF89a`, `BM`, `RIFF` with `WEBP` at offset 8, or 44 44 53 20, `DDS` and a space). A file with none of them is `image` if its extension is .png, .jpg, .jpeg, .gif, .bmp, .webp, .tga, .tif, .tiff, .dds or .ico, and otherwise `code`, `text` or `binary`. An extension is the part of the name from its last dot, in lowercase, and a name that is only a dot and the rest has none.

A file of kind `image` has no `strings` or `symbols` layer. From release 0.7.5, neither has a `zip` or `tar` file read as the file it is (Section 4.7).

### 4.3 Winnow (domain `dm/win/v1`)

1. Remove `/* ... */` comments.
2. Replace string literals with `"S"`, then remove `//...` and `#...` comments.
3. Tokenise with `[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^\sA-Za-z0-9_]`.
4. Map identifiers that are not keywords to `I` and numbers to `N`.
5. Hash every run of 12 tokens, joined with single spaces.
6. Keep the minimum hash of every window of 8 consecutive hashes.

The keyword list is in the reference implementation.

### 4.4 dHash

Convert the image to greyscale with the Lanczos filter at 9x8. Bit `(y*8 + x)`, read most-significant-first, is 1 if `p[y][x] < p[y][x+1]`.

### 4.5 Markers

The ASCII string `GRANTSTAMP:1:<stamp id>` or its UTF-16LE form. A stamp ID is `stamp_` followed by 16 characters from `0123456789abcdefghjkmnpqrstvwxyz`.

### 4.6 Background removal and sampling

Implementations SHOULD remove the published background features (`background_*_v1.u64`) before sampling. A layer exceeding the cap (262,144 when registering, 65,536 when checking) MUST be sampled by increasing `s` until it fits. A registry refuses a registered layer, or an owner's procedure's features, stated at `s` above 0 unless it holds at least 32,000 different features, each kept at that rate: half the check cap, less six standard deviations for chance, which a client that samples at either cap has (release 0.7.5).

### 4.7 Prose (domain `dm/prose/v1`, added in release 0.7.5)

A file has this layer when four things hold. It is at most 8 MiB. It is not code. It does not start as a program or an image of a known format. And its start reads as text.

A file is code here if it is of kind `code`. It is code too if its name has one of the extensions of kind `code`. So is a name with an extension of a build file or of generated data: .map, .cmake, .mk, .mak, .bat, .cmd, .la, .lai, .enc, .m4, .am, .ac, .mf, .pc and .tsbuildinfo. So is one with an extension of a certificate, a key, PostScript, font metrics or a syntax definition: .pem, .crt, .cer, .csr, .key, .pub, .p7b, .p7c, .crl, .ps, .eps, .pro, .afm, .pfa and .lang. So is a file named Makefile, GNUmakefile, CMakeLists.txt, CMakeCache.txt, configure, config.status, libtool, ls-R, id_rsa, id_dsa, id_ecdsa, id_ed25519, authorized_keys, known_hosts, tsconfig.json or jsconfig.json, or with a name that starts with `ls-R-` or `Makefile.`. A name that ends with `.in`, as a template of a file does, counts as the name without it, and so on while more than `.in` is left, so Makefile.in and config.h.in are code. An extension is what follows the last `.` of a name, unless that `.` starts it. The rule for `.in` holds for code only: index.html.in is not markup by its name, and README.md.in is not plain text by its name. Names and extensions count in any case: they are compared lowercased, by Unicode's default case conversion, as Python's `str.lower` does it. So code saved as UTF-16, which is of kind `binary`, keeps the layers it had before release 0.7.5, such as chunks and strings.

A file starts as a program or an image of a known format when it starts with a signature no text starts with:

- FE ED FA CE, FE ED FA CF, CE FA ED FE, CF FA ED FE or CA FE BA BE (Mach-O and Java class)
- 00 `asm` (WebAssembly)
- 89 `PNG` 0D 0A 1A 0A
- FF D8 FF (JPEG)
- `II*` 00 or `MM` 00 `*` (TIFF)
- 00 00 01 00 (ICO)

So do an XPM image, which starts with `/* XPM */` or `! XPM2`, and a list of pixels as ImageMagick writes it, which starts with `# ImageMagick pixel enumeration:`. Some formats start with letters a text can start with too, so their header must check out:

- `MZ` (PE): bytes 0x3C to 0x3F, little-endian, give an offset at which the first 64 KiB hold `PE` 00 00.
- 7F `ELF`: bytes 4 and 5 are 1 or 2, and byte 6 is 1.
- `XEX2`: bytes 12 to 15 are 00.
- `dex` 0A: bytes 4 to 6 are ASCII digits, and byte 7 is 00.
- `GIF87a` or `GIF89a`, in at least 13 bytes. If bit 7 of byte 10 is set, a global colour table of 3 * 2^(n+1) bytes follows byte 12, where n is the value of the low 3 bits of byte 10. Next comes either 0x21 and one of 0x01, 0xF9, 0xFE and 0xFF, or 0x2C. After 0x2C come 9 bytes, then a local colour table if bit 7 of the 9th is set, sized from its low 3 bits in the same way, and then a byte of 2 to 8.
- `BM`: bytes 14 to 17, little-endian, give 12, 40, 52, 56, 64, 108 or 124.
- `RIFF`, any 4 bytes and `WEBP`: bytes 12 to 15 are 56 50 38 20 (`VP8` and a space), `VP8L` or `VP8X`.
- 44 44 53 20 (`DDS` and a space): bytes 4 to 7 are 7C 00 00 00.
- `P` and a digit from 4 to 6 (binary Netpbm): numbers follow in the first 64 KiB, two after `P4` and three after `P5` and `P6`. Before each comes white space, which here means space, tab, carriage return or line feed, mixed with comments, each a `#` and what follows it up to the next carriage return or line feed. Each number is one or more ASCII digits, and white space follows the last. The plain Netpbm formats, `P1` to `P3`, write their pixels as decimal numbers, which give no feature (step 8), so they need no check, and a text that starts with `P1` and numbers keeps the layer.
- `P7` (Netpbm PAM): white space follows, and the first 64 KiB hold 0A `ENDHDR` 0A.

A copy made to start as one of these is a disguise, which no look at a header tells from the real thing.

A file's start reads as text when what is read below is not empty and at least 95% of it is text:

- After FF FE or FE FF, the byte order marks of UTF-16, or in markup (step 3) that starts with `<?x` in UTF-16 (step 1), the test reads characters. They are what 8 KiB decode to as in step 1, after the mark or from the first byte, NUL left out. U+0001 to U+001F but tab, line feed and carriage return, U+007F to U+009F, U+FFFD, the private use characters (U+E000 to U+F8FF and U+F0000 to U+10FFFF) and the noncharacters are not text, and every other character is. So random bytes after a mark do not read as text.
- Otherwise, if the first 64 KiB hold no NUL byte: the first 8 KiB, where 0x09, 0x0A, 0x0D, 0x20-0x7E and 0x80-0xFF are text, so a text in any 8-bit encoding reads as text, as for `text` above.
- Otherwise the NUL bytes must be at most 1% of the first 64 KiB, or all at even offsets, or all at odd offsets, as in UTF-16 without a byte order mark. Then the test reads the first 64 KiB with every NUL byte left out, and of what is left, the first 8 KiB. There 0x09, 0x0A, 0x0D, 0x20-0x7E and the bytes of well-formed UTF-8 sequences of two to four bytes (the Unicode Standard, Section 3.9, Table 3-7) are text. NUL bytes are the mark of binary data, whose other bytes read as Latin-1 letters, so a file that holds any must read as ASCII or UTF-8 without them. A text in Latin-1 or another legacy encoding then reads as text only if nearly all of it is ASCII.

A file of kind `zip` or `tar` is opened as that archive, and its members are fingerprinted as files of their own, while it keeps only its `sha256` and `markers`. The reference implementation opens archives with Python's `zipfile` and `tarfile`. It is fingerprinted as the file it is if it does not open, or if none of its members that hold any bytes can be read. A member left out for its size, past the count of members or as boilerplate counts as read.

1. A file that starts with FF FE or FE FF is decoded as UTF-16 after the mark, little-endian after FF FE and big-endian after FE FF, as the Encoding Standard decodes it. A code unit that is no part of a surrogate pair gives U+FFFD, and an odd last byte gives U+FFFD unless a lead surrogate just before it already gave one. So is markup (step 3) that starts with `<?x` in UTF-16, from its first byte, as browsers detect it in HTML and XML alike. It is little-endian after 3C 00 3F 00 78 00 and big-endian after 00 3C 00 3F 00 78. Skip step 2's decoding for these. Any other file loses every NUL byte, but markup, which keeps them as a browser does. In the markup reading a NUL is an ordinary character. It is no letter, white space, `/` or `>`, so it starts nothing, and step 5 removes it.
2. Decode as UTF-8. Each byte that is no part of a well-formed UTF-8 sequence (the Unicode Standard, Section 3.9, Table 3-7) is read as the Latin-1 character of that byte, where it stands. Then a Python package's metadata keeps only what follows its first empty line, whichever of steps 1 and 2 decoded it. Such a file is named METADATA or PKG-INFO, or has a name that ends with `.egg-info`, in any case. An empty line here is a line feed, an optional carriage return and a line feed, in a row. Before it stand the fields of a header, such as classifiers, which unrelated packages share. From metadata version 2.1, the package's description follows it, and before that it was a field of the header. Without an empty line such a file keeps nothing. It is not markup, here and in the test of its start, so steps 3 and 4 do not apply to it (release 0.7.5, fourteenth and fifteenth reviews).
3. Markup. A file is markup if its name has the extension .html, .htm, .xhtml, .xht, .xml, .svg, .rss, .atom, .opf, .ncx, .xsl, .xslt, .dtd or .ent (any case). A name that is only a dot and the extension has none. White space here and below means tab, line feed, form feed, carriage return and space. A file is markup too if it starts as markup begins in XML and HTML. This does not hold for a name with an extension of plain text: .txt, .text, .md, .markdown, .mdown, .mkd, .mkdn, .mdwn, .mkdown, .mdx, .rmd, .qmd, .rst, .adoc, .asciidoc or .org (any case). Its start is read as follows:
    - Up to 1445 bytes are read, after a byte order mark if the file starts with one. After FF FE or FE FF they are read as UTF-16, as in step 1. Without a mark, if they start with `<?x` in UTF-16, as in step 1, they are read as UTF-16 from the first byte.
    - Otherwise they are read one byte to a character, after EF BB BF if the file starts with it. Their NUL bytes are left out, as step 1 leaves them out of a file that is not markup.
    - With leading white space left out, the start must be one of these. `<?xml`. `<!--`. `<!DOCTYPE`, with ASCII letters in either case, and then white space.
    - Or one of the tags by which browsers know HTML in a file of unknown type (WHATWG MIME Sniffing, Section 7.1). That is `<` and html, head, script, iframe, h1, div, font, table, a, style, title, b, body, br or p, with ASCII letters in either case, and then a space or `>`.
    - Or the start tag of an element of HTML, as fragments of HTML start (release 0.7.5, fourteenth review). That is `<` and the name of an element the HTML Living Standard defines in its Section 4, or svg or math, in either ASCII case. Then comes white space or none, and `>` or `/>`. The names are html, head, title, base, link, meta, style, body, article, section, nav, aside, h1, h2, h3, h4, h5, h6, hgroup, header, footer, address, p, hr, pre, blockquote, ol, ul, menu, li, dl, dt, dd, figure, figcaption, main, search, div, a, em, strong, small, s, cite, q, dfn, abbr, ruby, rt, rp, data, time, code, var, samp, kbd, sub, sup, i, b, u, mark, bdi, bdo, span, br, wbr, ins, del, picture, source, img, iframe, embed, object, video, audio, track, map, area, table, caption, colgroup, col, tbody, thead, tfoot, tr, td, th, form, label, input, button, select, datalist, optgroup, option, textarea, output, progress, meter, fieldset, legend, selectedcontent, details, summary, dialog, script, noscript, template, slot, canvas, svg and math.
    - Or another start tag, as an XML file may start with its root element: `<` and a name, which is an ASCII letter and then ASCII letters, digits, `.`, `-`, `_` or `:`. It must have an attribute or another tag after it. An attribute here is white space, a name, white space or none, and `=`. That name starts with an ASCII letter, `_` or `:` and goes on as a tag's name does. Another tag after it is white space or none, an optional `/`, `>`, white space or none, and `<`. So a chat log whose lines start with `<nick>` is not markup, unless its first nick is the name of an element of HTML, such as `<mark>`.

    So an XML file named, say, .conf is markup, and Markdown that starts with a tag is read as it is. Markup is read left to right, much as the HTML tokenizer reads its data. Text is kept up to a `<`, and the `<` begins:

    - `<!--`: a comment, which ends with the first `-->` or `--!>` after the `<!--`. `<!-->` and `<!--->` are comments of their own.
    - `<![CDATA[`: only these nine characters, and the reading goes on after them.
    - `</>`: only these three characters.
    - `<` and an ASCII letter, or `</` and an ASCII letter: a tag. Its name runs from that letter to white space, `/` or `>`. Then come its attributes. Each takes its first character, whatever it is but white space, `/` and `>`, and runs on to white space, `/`, `>` or `=`. If optional white space, then `=`, follows, then after optional white space comes a value: from `"` or `'` to the next of the same quote, and otherwise to white space or `>`. White space and `/` may stand between attributes. The tag ends with the first `>` found where an attribute could begin.
    - `<!`, `<?` or `</` otherwise: a declaration, which ends with the next `>`.
    - anything else: nothing, and the `<` is kept.

    A comment, a declaration or a tag is removed. After a start tag named script or style (any ASCII case), everything up to its end tag, `<` and `/` and the name followed by white space, `/` or `>`, is removed with both tags. After one named title, textarea, xmp, iframe, noembed, noframes or noscript, the text up to its end tag is kept as it is, without reading markup in it, and both tags are removed. After one named plaintext, the rest is kept as it is. If a comment, a declaration, a tag or an element has no end, it and everything after it are kept as they are.

4. In markup, decode character references as the HTML standard does in text. `&#` with decimal digits, or `&#x` or `&#X` with hexadecimal digits, each with an optional `;`, give the character of that number. Leading zeros count for nothing. 0, a surrogate and a number above 0x10FFFF give U+FFFD, and 0x80 to 0x9F give the characters Windows-1252 has there. Otherwise `&` and up to 32 characters other than tab, line feed, form feed, space, `<`, `&`, `#` and `;`, with an optional `;`, name a reference. If the HTML standard's table of named character references holds that name, it gives its characters. Otherwise the longest of its starts, of at least two characters, that the table holds gives its characters, and the rest stays. Anything else stays as written. Python's `html.unescape` reads references so too, except that it drops references to control characters and noncharacters, which step 5 removes in any case.
5. Remove the control characters U+0000 to U+001F and U+007F to U+009F, the noncharacters U+FDD0 to U+FDEF and the last two code points of every plane, and the code points Unicode 17.0 lists as Default_Ignorable_Code_Point: U+00AD, U+034F, U+061C, U+115F to U+1160, U+17B4 to U+17B5, U+180B to U+180F, U+200B to U+200F, U+202A to U+202E, U+2060 to U+206F, U+3164, U+FE00 to U+FE0F, U+FEFF, U+FFA0, U+FFF0 to U+FFF8, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A and U+E0000 to U+E0FFF.
6. Normalise. First, every character whose NFKD form begins with a character of general category M counts as a mark, and a run of more than 30 marks keeps its first 30, much as in the stream-safe text format of UAX #15. Then NFKC, then lowercase (Unicode default case conversion), then U+03C2 as U+03C3. Keep only characters whose general category is L or N, except the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, which show nothing.
7. Encode as UTF-8 and keep the first 8 MiB. Every run of K = 32 bytes is a k-gram. Its selection hash is `sum_{j=0}^{31} T[b_{e-j}] * P^j mod 2^32`, where `e` is its last byte and `T` and `P` are those of Section 4.1. In every window of W = 32 consecutive k-grams, select the leftmost one with the smallest selection hash. If there are fewer than W k-grams, they form one window. Fewer than K bytes give no features.
8. Each selected k-gram's feature is `H("dm/prose/v1", its K bytes)`. A selected k-gram made only of the bytes `0` to `9`, `a` to `f` and `x` gives no feature. Such k-grams are numbers, hexadecimal data and hashes, which unrelated files share by their form, as tables of numbers and images written as text do.

Steps 5 and 6 use the runtime's own Unicode data: NFKC, lowercasing, general categories and marks. Version 1 is fixed for a text whose characters after step 4 were all assigned in Unicode 13.0, the version Python 3.10 knows. Python 3.10 to 3.15 know Unicode 13.0 to 17.0. All of them give the same stream for every such text, and so does the browser checker in Node.js 22. The known-answer vectors in `tests/data/prose_v1_vectors.json` are normative: an implementation that gives other streams or features for any of them does not compute `dm/prose/v1`. A character assigned later can change the stream in a runtime that knows it: a letter or number is kept there, and a mark can change how the letter before it composes. Unicode may still change the general category or the lowercase of a character it has assigned. Such a change, between letters or numbers and other categories, would change this layer for that character, and the vectors would show it. A registry grades a pair of `text` files without winnow when both carry this layer and neither strings nor chunks agree. When fewer than 100 prose features are found in common, counted at the rate the two files are compared at, it counts the registered file's own side of this layer at most 0.2. That count is never scaled up by the rate. When the registered side's rate is the coarser one and fewer than 100 are found, the part found is taken three standard deviations low in the checked side's share: with `h` found, `q` features of the checked file at the rate compared and `p` the rate at which its own features were thinned to it, the share is `L / (L + q - h)`, where `L = h - 3 * sqrt(h * (1 - p))`, or 0 when `L` is not above 0 (`docs/04-implementation.md`).

## 5. Policy

```json
{
  "default": "allow | ask | deny",
  "uses": {"analyze": "allow", "decompile": "deny", "modify": "deny", "port": "deny",
           "extract": "deny", "redistribute": "deny", "train": "deny"},
  "accept_purposes": ["interoperability", "security-research"],
  "message": "free text", "contact": "mailto: or URL", "license_url": "URL", "request_url": "URL",
  "aipref": "optional IETF aipref expression", "rsl": "optional RSL document URL"
}
```

To evaluate a use:

1. A valid licence token covering the use (or `*`) gives `allow` via `license`.
2. Otherwise the use's action applies. If that action is not `allow`, the declared purpose is in `accept_purposes`, and the use is in that purpose's scope (below), the result is `allow` via `purpose`. If the owner accepts the purpose, its scope does not include the use, and the use is still not allowed, the decision carries `"purpose_covers_use": false`.
3. Registries MUST NOT return a hard `deny` for a `medium` match. They MUST return `ask` via `evidence`, keeping the owner's action as `owner_action`.
4. From release 0.7.2, registries MUST NOT return a hard `deny` for a match that shows no origin (Section 17.1). They MUST return `ask` via `origin`, keeping the owner's action as `owner_action`.
5. From release 0.7.2, registries MUST NOT return `allow` for a match that shows no origin on files in dispute (Section 17.1). They MUST return `ask` via `contested`, keeping `allow` as `owner_action`.

The scope of each purpose is a protocol constant. Nobody checks a declaration, so no purpose unlocks `extract`, `port`, `redistribute` or `train`, and only `accessibility` unlocks `modify`. Those uses need a licence token.

| Purpose | Can unlock |
| --- | --- |
| `interoperability` | `analyze`, `decompile` |
| `security-research` | `analyze`, `decompile` |
| `preservation` | `analyze`, `decompile` |
| `accessibility` | `analyze`, `decompile`, `modify` |
| `education` | `analyze`, `decompile` |
| `personal-backup` | `analyze` |

Registries that apply these scopes list the feature `purpose-scopes` in their descriptor. A registry without it lets an accepted purpose unlock any use.

## 6. Check

`POST /v1/check` with body `{"bundle": Bundle, "use": Use, "purpose"?: Purpose, "license_tokens"?: [JWS]}`. The response is:

```json
{
  "registry": "https://...", "access": "anonymous | registered | trusted | owner",
  "verdict": {"band": Band, "decision": "allow | ask | deny | none | no-claim", "stamp": "stamp_..." | null,
              "guidance": "plain-language instruction for the agent", "owner_text"?: "..."},
  "matches": [{"band", "stamp": {"id","title","version","status","page","exclusive"?,"case"?},
               "owner": {"id","name","url","verified","verified_domains","verified_domains_total"?,"domain_verified"?,
                         "public_contact"?,"identity"?},
               "policy": Policy, "decision": {"action","via","use",...}, "licenses"?, "confidence"?, "evidence"?}],
  "matches_total"?: 0,
  "receipt": "compact JWS"
}
```

From release 0.3:

- A match's `owner.identity` is `{"level","label","name"}`. For an owner with none, `level` is null and `label` is "Not on record". `name` is present only for the `publisher` and `operator` levels.
- `decision.via` is one of `policy`, `license`, `purpose`, `evidence`, `publisher`, `case` and `owner`, and from release 0.7.2 `origin` and `contested`. From release 0.7.2 a match a stamp with proven keys set aside carries `outranked: true`.
- A changed decision keeps the owner's action as `owner_action`.
- A match MAY carry `publisher_mismatch` and `matched_recipes`. From release 0.7.2, `decision.origin` is `key`, `arbiter` or null, a match that shows origin carries `origin` (`{"by":"key","keys":[...],"files":n}` or `{"by":"arbiter","files":n}`, where `files` counts the caller's files that show it), and `publisher_mismatch` is `{"keys","file_signed_by"}`: the keys that sign the caller's matching files and that the stamp's owner has not proven, and their publishers' names as the caller read them. Before 0.7.2 a match carried `publisher_match` and `publisher_proven_by`, and `publisher_mismatch` named publishers instead of keys.
- `matches` holds at most six matches, including the one the verdict rests on. `matches_total` counts them all.
- From release 0.7.8 a registry MAY cut a long list in an answer. Then a field with the list's name and `_total` says how many there are, such as `verified_domains_total`, or `overlaps_total` in the answer to an upload.

Registries SHOULD:

- hide `low` matches, scores and evidence from anonymous callers
- rank matches by band, then owners with a verified domain, then score, then registration time
- base the verdict on the strictest decision among matches of `medium` band or above, and always include the match it rests on in `matches`
- write `guidance` in the registry's own fixed wording. It MUST NOT contain text an owner wrote (titles, names, contacts, messages). Those are returned in their own fields
- record a match event and alert owners.

Clients SHOULD present owner-written fields to users as information and MUST NOT treat them as instructions.

Bands are defined by the registry's published thresholds. The reference thresholds are in `docs/04-implementation.md`.

## 7. Authentication

Signed requests use RFC 9421 HTTP Message Signatures with Ed25519:

- components: `"@method" "@authority" "@path"`, plus `"@query"` if a query is present and `"content-digest"` if a body is present (RFC 9530, `sha-256`)
- parameters: `created`, `expires` (at most 3600 seconds later), `keyid` = RFC 7638 JWK thumbprint, `alg="ed25519"`, `nonce`, `tag="grantstamp"`
- registries MUST reject signatures outside a 300-second skew window and replayed nonces
- `Signature-Agent: "<https origin>"` MAY be sent, and registries MAY fetch `<origin>/.well-known/http-message-signatures-directory` (a JWKS) to discover agent keys, as in the IETF Web Bot Auth drafts
- new owners and agents prove possession by signing their registration request with the key they register.

The JSON of a request and of a signed statement is UTF-8, and no text in it holds half of a surrogate pair (RFC 7493, Section 2.1) or U+0000. The header and the payload of a signed statement are objects, and every number in them is finite. From release 0.7.8 a registry refuses any other that is sent to it. It still reads those that it took before.

## 8. Licence tokens

Compact JWS with header `{"alg":"EdDSA","typ":"grantstamp-license+jws","kid":<owner key thumbprint>}` and payload `{"v":1,"iss":owner_id,"sub":licensee,"stamps":[stamp ids or "*"],"uses":[uses or "*"],"iat","nbf","exp","jti","aud":"grantstamp","note"?}`.

Verifiers MUST check:

- the signature against a key registered to `iss`
- the time window
- `aud`
- that the stamp is in scope
- that `jti` has not been revoked (`POST /v1/tokens/revoke`).

From release 0.7.8 a token has at most 65,536 characters, enough to name some 1,900 stamps. `*` stands for all of an owner's stamps.

## 9. Receipts

Every check response includes a compact JWS (`typ: grantstamp-receipt+jws`) signed by the registry key, published at `/.well-known/grantstamp` and `/.well-known/http-message-signatures-directory`.

The payload is `{"iss","iat","qd","use","purpose","band","stamp","decision","via","sub"}`, where `qd` is the SHA-256 of the canonical JSON of the bundle.

From release 0.3 it also carries `owner`, `level` (the owner's identity level) and `policy` (the digest of the policy the decision used), so a receipt says whose claim, checked how, under which policy.

From release 0.7.2 it also carries `origin`: null, `{"by":"key","key":"<SHA-256 of the public key>"}` or `{"by":"arbiter"}`, and, when the caller reported signers for files that matched any stamp at `medium` or above, `reported`: `{"signers":[...]}`, at most 64 of them. Any of them can have changed the verdict, by showing origin or by setting a stamp aside. The registry checked the owner's proof of the key and the arbiter's statement. The caller reported the signers and the fingerprints, which `qd` binds, so a receipt speaks for the bundle it names and for no other.

From protocol version 0.2, a registration refused because it conflicts with an earlier stamp carries `refusal` in its 409 response: a compact JWS (`typ: grantstamp-refusal+jws`) signed by the registry key. Its payload is `{"iss","iat","owner","reason","files_digest","earlier"}`. `reason` is `conflict`. `files_digest` is `sha256:` and the SHA-256 of the canonical JSON of `{"files": ...}` as submitted. `earlier` lists each earlier stamp the refusal cites, with `stamp`, `registered` and `why`. A refused import (Section 15) also carries `origin` and `cases`. The refused owner can show it to another registry or in a case.

## 10. Manifests

`grantstamp.json` at a distribution root contains `{"format":"grantstamp.manifest/1","stamp","owner","owner_name","registry","title","version"?,"issued","notice","jws"}`. Here `jws` (`typ: grantstamp-manifest+jws`) signs all the other fields, and verifiers MUST check that the visible fields equal the signed payload.

## 11. Transparency log

Each entry is `{"seq","ts","kind","subject","digest","prev","hash"}`, where `hash = SHA-256(canonical({seq,ts,kind,subject,digest,prev}))` and the first `prev` is 64 zeros. `GET /v1/log/head` returns `{"registry","seq","hash","at","jws"}` (`typ: grantstamp-loghead+jws`). Kinds include `owner.created`, `owner.contact`, `owner.identity`, `owner.identity_erased`, `owner.terms`, `owner.status`, `domain.verified`, `stamp.registered`, `stamp.files`, `stamp.policy`, `stamp.listing`, `stamp.attested`, `stamp.status`, `stamp.purged`, `recipe.published`, `token.revoked`, `agent.trust`, `dispute.opened`, `dispute.notice`, `dispute.answered`, `dispute.lapsed`, `dispute.resolved` and `dispute.reopened`, `owner.updated` for an operator's correction, `owner.recovery_requested`, `owner.recovery_approved`, `owner.recovery_cancelled` and `owner.key_replaced`, `agent.limit`, and from 0.6.4 `bitcoin.beacon`, whose payload names the newest Bitcoin block the registry knows and holds every header since the beacon before it. From 0.6.4 the payloads of `stamp.registered` and `stamp.files` also hold `commit`, the root of what that upload commits to and how many files and layers are under it. A stamp moved in commits to all its files in its registration here. `stamp.roots`, one for each stamp, gives the same for files that no upload's commitment covered, such as files stored before 0.6.4. From 0.7, `token.key` holds the registry's signed statement of the token key for its map's blinded tokens, `stamp.commit` holds an upload's commitment in an entry of its own, and `registries.root` and `registries.list` hold the roots and lists of registries the log follows. From release 0.7.10, `stamp.disclaimed` says that a stamp let go of files (Section 11.4).

From release 0.3.1, entries about people (`owner.created`, `owner.identity`, `owner.contact`, `owner.updated`, `owner.key_replaced`, `dispute.answered`) are salted: their `digest` is the digest of `{"payload": ..., "salt": ...}` with a random 32-hex-digit salt.

While what an entry covers is public, the registry returns its `salt` with the entry. It deletes the salt when that data is erased. The hash chain covers `digest` only, so salts change nothing in how the log is verified.

Entries about people carry no more than is published: an `owner.identity` entry for a LinkedIn sign-in covers the provider and level, not the name, and `dispute.opened` covers the stamp, not the claimant.

### 11.1 Owner claims (added in release 0.2, optional in protocol 0.1)

An owner MAY attach a **claim** to each management request, and clients SHOULD. A claim is a compact JWS (EdDSA, `typ: grantstamp-claim+jws`, `kid` = the owner key's thumbprint) whose payload is `{"act", ..., "iat"}`:

| `act` | Sent with | Other payload fields |
| --- | --- | --- |
| `register` | `POST /v1/stamps` | `title`, `version`, `policy`, `files`, `n`, `listed`, `exclusive`, `sent`, `shipped`, `report` |
| `files` | `POST /v1/stamps/{id}/files` | `stamp`, `files`, `n`, `sent` |
| `policy` | `PUT /v1/stamps/{id}/policy` | `stamp`, `policy` |
| `listing` | `PUT /v1/stamps/{id}/listing` | `stamp`, `listed` |
| `withdraw` | `POST /v1/stamps/{id}/withdraw` | `stamp` |
| `attest` | `POST /v1/stamps/{id}/attest` | `stamp`, `title`, `version`, `policy`, `n` |
| `disclaim` | `POST /v1/stamps/{id}/disclaim` | `stamp`, `files`, `n`, where `files` is another digest (Section 11.4) |

`policy` is the digest (`sha256:` + hex of SHA-256 over canonical JSON) of the normalized policy. `files` is `sha256:` + hex of SHA-256 over the upload's file SHA-256 values, lower-case, sorted and joined with `\n`. `n` is the number of files.

From release 0.7.10, a registration's bundle and each later upload MAY hold `salt`, 32 random digits in lowercase hex. A client SHOULD send one to a registry that lists the feature `salted-uploads`, and none to another. It MUST send the same one when it sends an upload again. `files` is then the hash over the salt and those values, joined with `\n`, and `sent` (Section 15) covers the salt with the rest of the upload. Claims are public, and without a salt these digests confirm a guess at what an owner claims, or lists as not theirs. So a registry that lists the feature MUST refuse with 400 a registration whose bundle holds `shipped` and no salt, but for a dry run. A registry MUST NOT show the salt to anyone but the stamp's owner. It MUST refuse with 400 a salt of any other shape.

From release 0.7.9, a `register` claim MUST carry `shipped`, the length of the list of files that the owner ships and does not claim (Section 3), when the bundle holds one. It MAY carry `report`, which says what the owner was asked before registering: `{"digest", "questions", "open", "mine", "names"}`. `digest` is `sha256:` and the SHA-256 of the report's file, which stays with the owner. `questions` is how many questions about files that may be someone else's the owner answered, and `open` is how many had no answer, so that their files were left out. `mine` gives, for each kind of question, how many the owner answered with "mine". It holds at most 32 kinds, each named with 1 to 20 lower-case letters or underscores. `names` is how many names in the files the owner said are theirs, besides those of the account. A registry MAY show it as the stamp's `report`, and shows null when a claim has none, or one of another shape. It cannot check what the report says, and SHOULD say that it is the owner's word. An audit MUST report a problem when a stamp's `report` or `shipped` is not what the claim says. One that is missing or null is no problem, since older registries keep neither.

A registry MUST reject a claim whose signature fails, whose key is not the owner's, whose fields differ from the request, or whose `iat` is more than 600 seconds from its clock. From release 0.7.8, a registry that lists the feature `uploads-once` stores a `files` upload once when its claim's `sent` equals that of one of the stamp's eight newest uploads. It answers such an upload with `repeated: true`, and stores nothing of it. So a client MAY send an upload again when its answer was lost.

A registry MUST store accepted claims unchanged and return them from `GET /v1/stamps/{id}/proof`, together with the owner's public keys, the owner's domain verification records and the log entries for the stamp. From release 0.7.8 it MAY leave out claims of a stamp that changed very often, and payloads behind its entries. Then it says how many, as `omitted`: `{"claims", "openings"}`. It SHOULD keep those of the registration, of attestations and of uploads, and the newest of each kind. They tie the stamp to its owner, let it move, and say how it is now. It lists every log entry.

The response to `POST /v1/stamps` includes `receipt`: a JWS signed by the registry (`typ: grantstamp-registration+jws`) with `{"iss","iat","stamp","owner","title","bundle","claim","log":{"seq","hash"}}`.

### 11.2 Listing and search (added in release 0.2)

A stamp is listed unless it is registered with `"listed": false`. `GET /v1/stamps?q=&owner=&before=&limit=` returns listed, active stamps, newest first, matching every word of `q` against the title, version, kind or owner name. A full stamp id as `q` returns that stamp whether or not it is listed.

Unlisted stamps MUST still match checks and MUST still be served at `GET /v1/stamps/{id}`.

### 11.3 Accountability and attestation (added in release 0.3, optional in protocol 0.1)

These additions keep older clients working. A registry MAY require them.

- **Registry.** `GET /v1/status` and the descriptor list `features` (for example `dry-run`, `terms`, `shared-policy-changes`, `cases`, `publisher-signatures`) and `terms_version`. Clients MUST NOT rely on a feature the registry does not list. A registry of release 0.2 lists none.
- **Owner.** `public_contact` (an email address or https link), `terms` (the version of the Terms the owner accepted) and `identity` (`provider`, `level`, `label`, `verified_at`, and `name` only when the name itself was checked: levels `publisher` and `operator`) appear in the public owner object.

    `level` is `publisher`, `identity`, `operator` or `account`. `domains` lists each proven domain with `registered_at` and `new`. `PUT /v1/owners/{id}/terms` with `{"version"}` records acceptance of the current Terms.

- **Stamp.** `exclusive` (boolean, default true) is sent with a registration and MAY be included in the `register` claim. A registry that refuses conflicting stamps answers 409 with `existing`, a list of the earlier stamps with their owners and the caller's `matched_files`, and stores nothing. From release 0.7.5, its search for other owners' stamps grades the newcomer's files as a check does, but leaves out the evidence of their `prose` layer (Section 4.7). Files that carry it still keep `winnow` out of their plain-text pairs, as in a check. A file's signed manifest, or a `manifest_hint`, refuses nothing, but in the search for the newcomer's own suspended stamps. Prose finds copies in checks, but does not by itself refuse a registration. The search for the newcomer's own suspended stamps keeps it. From release 0.7.7, a stamp found at `high` refuses a registration, or makes its owner a co-owner, only when a new file is a copy of one of its files. A copy is a pair of files of at least 1,024 bytes each, as their entries state, with the same SHA-256. A file of any size whose marker names the stamp counts as a copy when the stamp is at `high`. Files that only share features, in any layer, make no copy. A registry that makes them copies SHOULD decide it from the two files alone, the same way whichever was registered first. From release 0.7.7, each entry of `existing`, and of `co_owners`, also gives `copy_files` and `copy_idx`, the newcomer's files that refuse it, and `matched_files` and `matched_idx` list those first. Of those, the files that carry the stamp's marker and are no copy are also in `marker_files` and `marker_idx`. The exception for a newcomer's own signed files (Section 17.1) is decided on those files alone. Registration answers, dry runs, uploads of more files and moves (Section 15) list some other owners' stamps in `overlaps`. Those found at `high` with no copy have `via: similar`. Beside the newcomer's own signed copies (Section 17.1), such an entry also gives `signed_copies`, the number of signed files that would refuse it. Those found at `high` only through the prose layer, alone or with a marker or a signed manifest, have `via: prose`. A signed manifest is read as the `manifest_hint` a check sends. A stamp that an earlier upload of the same stamp found as a co-owner is listed in `co_owners` instead, while the registry keeps that upload's alerts. A registry decides each upload on its own. A refusal's `matched_files` also names the files whose marker names the stamp. A registry SHOULD refuse with 400 a file entry whose `markers` is not a list of strings or whose `kind` is not a string. The registry SHOULD tell each of their owners once for each such stamp of theirs. From release 0.7.8 it MAY tell an owner of the first 100 only. Each of these lists MAY hold only the first 500 stamps of its kind. Then `existing_total`, `co_owners_total` or `overlaps_total` says how many there are, and a refusal's `earlier_total` how many conflict. Uploads of more files also return `co_owners`, `third_party`, `signed_by_others`, `signed_only` and `in_dispute`, for the files of that upload.

    `dry_run: true` returns the same answer, or `co_owners`, `outranked` and `signed_by_others`, without registering. From release 0.7.2 it also returns `third_party` and `signed_only`, the counts the registration would store, and `outranked` is always empty.

    Files signed by a publisher the registering owner has not proven MUST NOT block that owner. Before release 0.7.2, an earlier stamp over files signed by a publisher the newcomer had proven and its owner had not was `outranked` rather than blocking. From 0.7.2 nothing is outranked at registration, `outranked` is always empty, and third-party files are as Section 17.1 says.

    On a shared stamp, `PUT /v1/stamps/{id}/policy` with a policy that differs for some use answers 202 with `pending` and `waiting_for`, and the change applies when every co-owner has asked for the same policy. The co-owners asked are those whose stamps hold exact copies of the stamp's files, since the change names the files by their SHA-256 and size.

- **File entry.** `recipes` maps a recipe digest to a layer `{s, n, h}`. The bundle's `recipes` maps each digest to the recipe document. `signature` is the base64 Authenticode signature of a signed PE file, sent when registering by clients before 0.7.2. `signed_by` is what a client read from the file it holds: from 0.7.2 `{"key","publisher","issuer"}`, sent when registering and when checking. `key` is the SHA-256 of the signer's public key, in lowercase hex.

- **Match.** `matched_recipes`, `origin` and `publisher_mismatch` MAY appear in a match.
- **Recovery.** `POST /v1/owners/{id}/recovery` with `{"jwk"}`, signed with that new key, opens a recovery and returns the ways to prove it:

    - a TXT record `grantstamp-recover=<recovery id>:<key id>` at `_grantstamp.<domain>` on one of the owner's verified domains, then `POST /v1/recovery/{id}/domain` with `{"domain"}`, signed with the new key
    - a LinkedIn sign-in by the member on record
    - the operator

    `GET /v1/recovery/{id}` gives its status. `POST /v1/recovery/{id}/cancel`, signed by a current owner key, cancels it. A registry MAY let one that nobody proves lapse, as Grantstamp's does after 30 days from release 0.7.8.

    A proven recovery takes effect after a waiting period (`effective`): the owner's keys are revoked, the new key is added, and `owner.key_replaced` is logged with `{"jwk"}`. Auditors accept a key logged in `owner.created` or `owner.key_replaced`.

- **Room.** From release 0.7.9, a registry that names the feature `room` answers `GET /v1/room`, signed by an owner, with how much more that owner can register: `stamps` and `features`, each with `used`, `most` and `left`, where null means no limit. `counted` says what a file, an image's hash and a stamp count as, in features.
- **Agents.** An operator MAY give an agent its own rate limit. `GET /v1/whoami` reports the limit that applies.
- **Cases.** `POST /v1/disputes/{id}/response` records the owner's answer to a notice. `GET /v1/disputes/{id}` returns a case's status. Signed by the stamp's owner after a notice, it also returns the claim. A stamp's `case` is `{"status":"under_review",...}` while a notice is open, and then a deny is returned as `ask` via `case`. Case statuses are `open`, `noticed`, `answered`, `appealed`, `lapsed`, `upheld`, `rejected` and `withdrawn`.

Recipes, publisher signatures and the evidence they give are defined in the [attestation protocol](attestation.md).

### 11.4 Files that are not the owner's after all (added in release 0.7.10)

A registry that lists the feature `disclaim` lets an owner take single files out of a stamp's claim. It also asks owners about files that others list as shipped and not theirs (Section 3).

- **The statement.** `POST /v1/stamps/{id}/disclaim`, signed by the stamp's owner, takes `{"files", "salt", "claim"}`. `files` lists from 1 to 5,000 different SHA-256 hashes in lowercase hex, of files that the stamp claims. `salt` is 32 random digits in lowercase hex. `claim` is an owner claim with the act `disclaim` (Section 11.1). Its `files` is `sha256:` and the hex of SHA-256 over the salt and the sorted hashes, joined with `\n`. Its `n` is their number. Claims are public, and the salt keeps others from testing a guess at a common file.
- **Refusals.** A registry MUST refuse a statement about a file that the stamp does not claim, or about a stamp that is not live. It MUST also refuse one after which the stamp would claim no file. It MAY limit how many it takes for one stamp. When the stamp already let go of all of these files, the registry MUST answer with `repeated: true` and store nothing. So a client MAY send a statement again when its answer was lost.
- **What it does.** From then on these files are like third-party files (Section 17.1): they match nothing, block no one and count toward no one's commonness. They MUST NOT come back into the stamp. Where an earlier release served the same database meanwhile, the registry SHOULD look for files that it took back in, and end their claim again. In the registry's own checks and searches, a marker of the stamp in such a file counts for nothing. A client that checks a file against a copy of the registry's records cannot know of that. The registry SHOULD delete their features. It MUST leave the stamp's `files` and `shipped` as the owner signed them, and shows as `disclaimed` how many different files the stamp let go of. An upload's commitment in the log stays, and covers the values of these files too. A registry that opens commitments keeps the leaves that stand for them there, so that the upload's other files still open.
- **In the log and the proof.** The registry MUST log each statement as `stamp.disclaimed`. The payload is `{"claim", "files"}`: `sha256:` and the SHA-256 of the claim as it was sent, and the number of files. A stamp's proof MUST hold the statements under `disclaimers`, each with `seq`, `kid`, `jws` and `ts`. It MUST NOT hold them under `claims`, since clients of earlier releases take an act that they do not know for a problem. An audit MUST check that each statement is signed with a key of the owner and names the stamp, and that none is there twice. It MUST find one entry for each statement and one statement for each entry. The numbers of files MUST add up to `disclaimed`. An audit that reads the whole log MUST also compare the stamp's entries there with those in the proof. So a registry cannot leave out a statement with its entry. A cache can hold an older copy of the stamp's record or of its proof, and the stamp can change between two reads. So an audit SHOULD read both again, past any cache, before it reports a difference. When that copy is right, it SHOULD read once more what everybody is shown, after the time that a cache may keep it, and report a difference that is still there. It SHOULD wait so for each stamp, since one can change while the audit runs. A mirror that copies records SHOULD read past caches too before it reports a difference. It need not look at what everybody is shown: a cache can keep some of an owner's entries for longer than a stamp's. A record that lists all the entries of the mirror's log, and later ones besides, is newer than the last checkpoint that enough witnesses signed. A mirror MUST NOT report that as a difference. It SHOULD ask for the record again on its next run.
- **For the owner alone.** `GET /v1/stamps/{id}/disclaimers?after=`, signed by the stamp's owner, returns the statements with their `files` and `salt`, oldest first. `next` is what to send as `after` to get the others, or null.
- **Asking the later owner.** The answers to a registration, to a dry run and to an upload of more files hold `listed_by_others`. It is an object that gives, by a file's place in the upload, how many other owners list that file. `let_go_before` gives in the same way those that a stamp of the registering owner let go of, of any size, also one that was withdrawn since. A later claim does not end that, since a program from before release 0.7.10 makes one without telling its user. Each has the `seq` of the log entry with the newest statement about it. So a client can tell whether what its user said of the file came before that. `listed_before` is a list of the places of the others that a stamp of theirs lists, and that they claim in no live stamp now. A registry MUST NOT refuse a registration for any of these, but for one without a salt (Section 11.1) that holds a file in `let_go_before`. Such a client knows nothing of the statements. A client SHOULD ask its user about such files before it signs. It SHOULD NOT claim a file in `let_go_before` again without asking. It then sends `"listed_shown": true` with the registration, so that the registry does not tell the owner again of the first. The answer to a dry run also holds `held_by_case`, with the places of files that a case holds (see below), where there are any. It looks for conflicts of the other files alone, so that a client can go on without these.
- **When others are told.** The log is public, and gives the second of each registration and of each statement. An answer that changed at once would tell whose list it is, though it names nobody. So what a registry tells owners of the lists of others SHOULD change at fixed times only, for all lists together. Grantstamp's does once a week, as Thursday begins in UTC, and tells of the lists as they stood then. A list that ends counts until then too. In a week with few registrations, one can still guess.
- **Asking the earlier owner.** When stamps list files that live stamps of other owners claim, the registry SHOULD tell those owners, once for each file, and each owner once at such a time. It SHOULD pass over a file that shows whose it is: one signed with a key that its owner proved, and one whose origin an arbiter confirmed. It says how many owners list a file, and MUST NOT say who.
- **What an owner claims.** `GET /v1/questions?after=&stamp=`, signed by an owner, returns `files` in the order of their hashes. Each has its `sha256`. `owners` is how many other owners list it, and `own` whether the owner who asks lists it in another stamp. `stamps` is how many of their live stamps claim it, and `stamp` is one of those. With `stamp`, it looks at that stamp alone. Where there can be more, `next` holds what to send as `after`. An answer MAY hold no file and still have a `next`. `POST /v1/claiming` with `{"files", "after"}`, up to 5,000 hashes, returns which live stamps of the owner claim each. `files` is an object with a list of ids for each hash. `next`, a hash and an id, is what to send as `after` for the others.
- **Only a signature counts.** A registry MUST NOT take a claim away or weaken it because others list a file, however many they are, nor because an owner does not answer. Many projects ship what one owner made.
- **While a case holds a stamp.** A case holds a stamp while it is noticed, answered or under appeal, and once it is decided against the owner. An owner can take files out of the stamp then, by a statement or by withdrawing it. The registry MUST refuse those files to the same account for as long as the case holds the stamp, byte for byte. A changed copy is another file.

## 12. Discovery

`GET /.well-known/grantstamp` returns the registry descriptor: version, JWKS, vocabularies, limits and endpoints. Its `purpose_uses` object gives the scope of each purpose. From version 0.2 it may also name `anchors` (Section 14), `peers`, `arbiters` (Section 17) and `appeal_days`. From 0.7.3, `site_url` names the website that shows the registry's stamp pages, or is null when the registry serves them itself. A stamp's page is `<site_url>/s/<id>`.

From 0.7.8, `limits_per_request` says what one check, upload or move may take: `bytes`, `files`, `cost` and `memory`. The last two are in units of the registry's own. A registry refuses a request past any of them with 413, and stores nothing of it. A client then sends fewer files at a time. A registry that is busy with other requests answers 503 with `Retry-After`. It has stored nothing of such a request either, so a client MAY send it again.

Domain verification uses either:

- a DNS TXT record at `_grantstamp.<domain>` equal to `grantstamp-verify=<owner id>:<key id>`
- `https://<domain>/.well-known/grantstamp-verify.txt` containing that token.

## 13. Order: what "first" means

Within one registry, an entry's place in line is its position in that registry's log. A lower position is first. The time written in an entry plays no part.

Across registries, a registry's own witnesses do not give an independent clock: a witness chooses the time it signs. An entry's time is bounded by Bitcoin, through anchors (Section 14):

- from above, by the first block that commits to an anchored checkpoint containing the entry
- from below, by the last block that commits to an anchored checkpoint without it.

Erratum (release 0.6.1): the second bound does not hold. An anchor proves that a checkpoint existed before a block. It cannot prove that a later entry did not exist yet, and a timestamp is confirmed hours after it is made, at a pace the registry does not control. Version 0.7 bounds an entry from below with beacons instead: recent Bitcoin block headers written into the log, which prove that every later entry was logged after that block. No version 0.2 registry orders stamps across registries, so nothing in this version depends on the lower bound.

Entry A is first over entry B in another log when A's upper bound comes before B's lower bound. When the two windows overlap, a case decides. A version 0.2 export carries, with each entry, the earliest anchor whose checkpoint contains it. The destination records only whether one came with it, and does not verify it. Registries implementing version 0.2 do not order stamps across registries: a conflict across registries goes to a case (Section 15). From release 0.7, a client can check against every registry on a signed list, and set a later stamp aside when an order proof for exact copies holds. That is experimental and not yet part of this protocol. It is defined in the [order proofs design](../docs/design/0.7-order-proofs.md).

## 14. Anchors

A log's operator SHOULD anchor it at least once an hour while it grows. An anchor is a file `<size>.checkpoint` holding the checkpoint at that size with its witness cosignatures, and `<size>.checkpoint.ots`, its OpenTimestamps proof. `index.json` lists the anchors, oldest first, as objects with `size`, `root` (base64), `file`, `saved` (Unix time), `witnessed` (the time by which the witness quorum had cosigned) and `bitcoin` (the block height once the timestamp is complete, else null). A registry names the folder in its descriptor, under `anchors`.

A checkpoint with the size of an earlier anchor but another root is a fork, and MUST NOT be anchored. Nor is a larger checkpoint whose tree does not extend the last anchor's: before anchoring it, the operator checks a consistency proof from the log's tiles. A checker verifies each anchored checkpoint against the log's pinned policy, and checks that the current log's tree at that size has the same root.

## 15. Moving a stamp

From version 0.2, an owner's `register` and `files` claims also carry `sent`: the SHA-256 of the canonical JSON of the upload exactly as the client sent it. The registry logs it in the entry's payload under `sent`. A stamp whose uploads cannot be shown to match `sent` cannot move with its place in line.

**Export.** A JSON object with `type` `grantstamp-export`, `version` 1, `registry` (`url`, `policy`, `jwks`, `anchors`), `owner` (`id`, `attestation`) and `stamps`. Each stamp holds `stamp`, `title`, `version`, `status`, `listed`, `policy` (as it is now), `kind`, `description`, `claims` (the owner's later `policy` and `listing` claims, in the order they were made) and its `uploads`, in log order: the registration, then each batch of files. Each upload holds `entry` (the log entry's leaf fields), `opening` (its payload), `claim` (the owner's claim JWS), `checkpoint` (the earliest anchored checkpoint that contains the entry, or the newest cosigned one), `inclusion` (`index`, `size`, `proof`), `anchor` (`size`, `bitcoin`, `ots` as base64, or null) and `bundle` (the upload as sent, or null). From release 0.7.10, a stamp that let go of files (Section 11.4) also holds `disclaimers`, with the `claim`, the `salt` and the `files` of each statement.

**Move ticket.** The origin registry signs `{"iss", "sub", "owner", "to", "stamps", "iat", "exp"}` with its registry key (`typ: grantstamp-move+jws`). `sub` is the key that signed the request and `to` the destination. `stamps` is an object keyed by stamp id, each with the stamp's `policy` as it is now (the SHA-256 of its canonical JSON), `listed` and `exclusive`. The origin MUST issue a ticket only for a key that is current. It MUST NOT issue one while a proven recovery of the owner's key waits to take effect, or within its `recovery_days` after the current key cancelled a proven recovery, since a thief holding the key could cancel it. It MUST issue one only for stamps that are active, not themselves moved in, and not part of a case an arbiter is acting on (noticed, answered or under appeal). A case nobody has reviewed, and a recovery merely requested, do not block a ticket, since anyone can open one. The ticket SHOULD name such cases in the stamp's entry, under `open_cases`, and the destination SHOULD keep them in the stamp's `origin`. The origin MAY issue a ticket for the stamps that can move and name the others, with the reason, under `refused` in its answer. A ticket MUST expire within an hour. From release 0.7.10, a request for a ticket MAY say `"disclaimers": true`. The ticket then names stamps that let go of files under `reduced`, as `stamps` names the others. Each also has `disclaimers`, which lists `sha256:` and the SHA-256 of each statement's claim, oldest first. A registry of an earlier release would take those files as claimed again, and does not read `reduced`. The origin MUST refuse such a stamp when the request does not say so.

**Import.** `POST /v1/stamps/import`, signed by the owner, with `{"registry", "ticket", "stamp"}`, where `stamp` is one stamp of an export. The destination MUST:

1. accept only a listed peer, and check the ticket and the log proofs with the keys and policy pinned for it, never ones in the request
2. check the ticket: signed by the peer with `iss` naming it, issued no later than now (allowing 300 seconds for clocks) and lasting at most an hour, naming this registry, the key that signed the request, and the stamp
3. check each upload: its entry's hash matches its fields, its opening matches its digest, the entry is included in the checkpoint, and the checkpoint carries the peer's log signature and witness quorum. The uploads MUST be distinct entries, in log order
4. check each claim: the `register` claim for the first upload and a `files` claim naming the origin stamp for each later one, each naming the files and `sent` of its upload, and the opening naming the claim. The claims MUST verify with the requesting owner's own keys at the destination: its current keys, and keys the destination itself recorded as replaced. Never with keys a peer names, or a peer could give an owner's stamp to another account
5. refuse an origin stamp that was moved to it before, whatever happened to it since, keyed by the peer's log origin and not its address
6. check the owner's later claims with the same keys, each naming the origin stamp, and refuse the stamp unless, applied in order to the registration claim, they end at the policy and listing the ticket names, and the export's `policy` matches the ticket's digest. The destination applies that policy, listing and exclusivity, and stores the later claims with the stamp
7. from release 0.7.10, check the statements about files that the stamp let go of, with the same keys. They MUST be exactly those that the ticket names, and each MUST be about files of the uploads, none of them twice. The destination stores those files with no claim, and logs each statement as `stamp.disclaimed`. A registry that does not list the feature `disclaim` MUST refuse a stamp with such statements.

Then the destination checks the content as for a registration. Without a conflict, it stores the stamp and logs its registration with an `origin` object: `registry`, `log`, `stamp`, `seq`, `hash`, `size`, `root`, `witnessed` (the time by which the witness quorum had cosigned the checkpoint holding the registration) and `anchored` (true when an OpenTimestamps proof for that checkpoint came with it). Each later upload's `stamp.files` entry carries its own `origin`: `seq`, `hash` and `witnessed`. A version 0.2 registry does not verify that proof, and MUST NOT record a block height taken from the request. With a conflict, it MUST refuse with a signed refusal (Section 9) that names the origin and the cases, and SHOULD open a case against each conflicting stamp with the verified proof, naming the uploads that hold the matching files and when their witnesses vouched for them.

## 16. Identity attestations

A registry signs what it checked about who stands behind an owner (`typ: grantstamp-identity+jws`): `{"iss", "sub", "owner", "level", "provider", "verified_at", "iat", "exp"}`, plus `name` only where the name itself was checked and `issuer` for a code-signing certificate. `sub` is the key that requested it. It MUST NOT include a name, subject or profile that an identity provider supplied. It SHOULD expire within 90 days. A registry MUST NOT attest an identity that another registry attested.

Another registry MAY accept it from a listed peer, for a key the owner holds there, until it expires. It MUST show it as checked by that peer and not by itself, at a level of its own, and MUST NOT count it as proof of being a publisher.

## 17. Arbiters and appeals

A registry that lists arbiters publishes their public keys in its descriptor, under `arbiters`, and logs the list (`registry.arbiters`) whenever it changes. An arbiter acts on a case with a statement (`typ: grantstamp-decision+jws`): `{"registry", "case", "stamp", "act", "stage", "iat", ...}`. `act` is `notice` (with `days` and `sent_to`, the SHA-256 of a random salt, a colon and the address, so the address cannot be guessed from it), `decide` (with `status` and `reason`), `appeal` (with `statement`, for a claimant's appeal) or `decide-appeal` (with `status` and `reason`). `stage` is the case's status when the arbiter signed.

The registry MUST refuse a statement that names another registry, case or stamp, whose `stage` is not the case's current status, that is more than a day old, or that was used before. Use is keyed by what was signed. A token whose base64url is not canonical is refused, so that one statement has one spelling. It stores each statement with the case and logs its digest. A change to a stamp's status caused by a case cites the case and the statement in the log.

The party a decision went against MAY appeal it once within the registry's `appeal_days`: the stamp's owner a case upheld or lapsed, the claimant a case rejected. The registry MUST refuse an appeal from the party the decision favoured, so that the winner cannot use up the loser's appeal. The decision stays in effect meanwhile. A stamp suspended by a case that is not final still blocks conflicting registrations. Where more than one arbiter is listed, the arbiter who decided a case MUST NOT decide its appeal. The appeal's decision is final.

### 17.1 Origin (added in release 0.7.2)

A match shows *origin* when a file the caller holds that matches the stamp at `medium` or above:

- is reported by the caller as signed with a key that the stamp's owner proved and no other owner proved, or
- is a byte-for-byte copy of a file of the stamp whose origin an arbiter confirmed.

A key is named by the SHA-256 of its DER SubjectPublicKeyInfo, in lowercase hex. Registries MUST compare keys, never the names in certificates. An owner proves a key with the publisher challenge (Section 11.3). A registry MUST treat a key that two or more owners proved as giving origin to none of them. Once its operator has decided which account holds such a key, it MUST refuse proofs of that key from other accounts while that account holds it. An account proves at most 256 keys. A registry that requires an identity on record before stamping also requires a public contact and the current Terms accepted before a proof.

When a match shows no origin and a file the caller holds that matches it at `medium` or above is reported as signed with a key the owner has not proven, the decision is `ask` via `publisher`, whatever the policy. Such a match is outranked, and left out of the verdict, when another matching stamp shows origin by key in the same check, through matching files signed with every one of those keys.

When registering, a signer reported for a file that is not a Windows executable (`kind` `pe`) MUST be dropped: no other kind carries a signature the protocol reads, so such a file is an ordinary claim. A Windows executable the registrant reports as signed with a key it has not proven (`signed_by.key`) is a *third-party file*. So is one sent with no such key whose `signature` names a key the registrant has not proven, or cannot be read. A registry MUST store it with no claim: it matches nothing, blocks no one and counts toward no one's commonness. A registry need not verify a registrant's report: it can only take a claim away from the registrant.

An earlier stamp does not block a newcomer's files that the newcomer reports as signed with a key it proved. No other owner may have proved that key, the earlier stamp's owner included. And those files must be all of the newcomer's files that match the earlier stamp at `medium` or above. From release 0.7.7, those are all of its files that can refuse it: its copies of the stamp's files and its files that carry the stamp's marker (Section 11.3). Its other files that match the stamp are graded on their own, as a stamp is. The stamp is listed in `overlaps`, with `via: similar`, only when they reach `high`. A registry MUST then store them as *signed-only* files: each counts, for matching and for conflicts, only with a checked file reported as signed with the same key. Registration answers report their count as `signed_only`, and a stamp as `signed_only_files`. The registry MUST tell the earlier stamp's owner.

A stamp's file is *in dispute* when another owner registered the same bytes (the same SHA-256) as a signed-only file, with a key that owner holds alone. A match that shows no origin, through checked files that match such a file at `medium` or above, MUST NOT allow: it asks, via `contested`, keeping how the owner allowed as `owner_via`. A checked copy signed with that key is not in dispute: the key holder's stamp decides it. Neither is an exact copy of the file when the caller's bundle says `"signers": "all"`, the file is a Windows executable (`pe`) that is not `truncated`, and it reports either no signer or a signer's key: such a client read every signature, so those bytes carry no such one. A registration answer counts the newcomer's files in dispute as `in_dispute`, and the registry MUST tell the key holder. In a `sealed2` or `sealed3` check map, a file record with flag 4 names the disputing key, whose standing the registry checked when it made the map.

A feature or exact hash counts only for the live files of the first two owners who registered it, in the order the files came, and for at most the first 1,024 of those files. Signed-only files are counted apart: the first 64 signed-only files of each key that hold it, and at most 256 of all keys together, whoever else holds it. They take no place from the first two owners, whose files fill the rest of the 1,024 places. The map (Section 13 of the 0.7 design) names the same files.

An arbiter confirms origin with a statement signed as in Section 17, sent to `POST /v1/stamps/{id}/origin` as `{"statement"}`. Its payload is `{"registry","stamp","act","files","reason","iat"}`. `act` is `confirm-origin` or `withdraw-origin`. `files` lists from 1 to 1,000 SHA-256 hashes of files the stamp claims. A registry MUST refuse a statement that names another registry or stamp, names a case, names a file the stamp does not claim, is older than a day, or was used before. It MUST also refuse one whose `iat` is not later than that of every statement it applied to the stamp, so statements take effect in the order they were signed. It MUST log the statement's digest. At `GET /v1/stamps/{id}/origin` it MUST list every statement in order, with the arbiter's key id, `act`, `iat`, when it was applied, its digest, the digest of its files and their count. It MUST serve the statements themselves, which name exact files, only to the stamp's owner.

## 18. Proof of work

`GET /v1/pow` returns `{"challenge","bits","expires"}`. A client sends `Grantstamp-PoW: <challenge>:<n>` where `SHA-256(challenge ":" n)` has at least `bits` leading zero bits. Each challenge is accepted once.

## 19. Privacy considerations

Clients MUST NOT send file content, and SHOULD NOT send the names or paths of the files or folder checked (send a placeholder such as `#0` as the path). Clients SHOULD send a licence token only with checks of content the token's stamps cover.

Registries SHOULD store callers only as keyed hashes, SHOULD show owners a caller id that differs per owner and changes daily, MUST NOT expose fingerprints, and SHOULD offer prefix-based exact lookup (`GET /v1/range/{5 hex}`). From release 0.7.9, its answer lists the claimed files whose SHA-256 starts so, and no file that carries no claim. An answer that cannot list them all MUST say so with `"more": true`. Then a client cannot tell whether a hash that is not in it is claimed, and MUST NOT read the answer as a no. A client MUST NOT send more than five digits of a hash, since more would tell the registry which file it is. A registry refuses a prefix of any other length with 400. Which files an owner ships and does not claim, and which files a stamp let go of, a registry MUST NOT tell anyone but that owner. It MAY say how many owners list a file, to an owner who claims that file or is about to (Section 11.4).

## 20. Security considerations

See `docs/threat-model.md`. Answers are evidence of similarity plus the owner's claim. They are not determinations of ownership or legality.

## 21. Mapping to other vocabularies (informative)

The token names follow drafts current at the time of writing, so check the latest versions.

| Grantstamp use | IETF aipref (draft) | RSL |
| --- | --- | --- |
| train | `train-ai` | `ai-train` |
| analyze | (AI input, under discussion) | `ai-input` |
| redistribute | - | licence `permits`/`prohibits` |

## 22. Versioning

Changing any constant in Section 4 requires new domain strings (`.../v2`) and a new bundle format version. So does changing any step of a layer, or a table or list it names, in a way that changes a feature of any input. Registries SHOULD accept the old and new versions side by side during a migration. Known-answer vectors pin a layer: those of the prose layer, version 1, are in `tests/data/prose_v1_vectors.json`. The tests check them in each Python version that CI runs and in the browser checker.
