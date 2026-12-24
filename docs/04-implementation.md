# 4. Implementation

## Repository map

```
src/grantstamp/     client package `grantstamp` (Apache-2.0)
  fingerprint/      bundle.py (files, folders, zip/tar), cdc.py, strings.py, winnow.py, prose.py,
                    image.py, sampling.py, background.py (+ background_*_v1.u64), filetypes.py
  logs/             the log policies a release pins
  site/             the website: home, check, stamps (search), security, status, docs/<version>/,
                    assets/ (CSS, fonts, JS); built by scripts/build_site.py
  cli.py  client.py  mcp_server.py  hook.py  keep.py                  commands, client, agent tools
  crypto.py  httpsig.py  hybrid.py  claims.py  tokens.py  policy.py     keys, signatures, claims, licences
  publisher.py  recipes.py  manifest.py  markers.py  pow.py  util.py  brand.py
  tlog.py  note.py  witness.py  mirror.py  anchor.py  ots.py  bitcoin.py  the log, witnesses, mirrors, anchors
  checkmap.py  maptokens.py  oprf.py  sealmap.py                        checks through maps, blinded tokens
  registries.py  commit.py  order.py  orderproof.py  portable.py        the list, order proofs, moves
server/src/grantstamp_server/
                    registry package `grantstamp-server` (AGPL-3.0-only): app.py (FastAPI),
                    matching.py, rules.py, store.py, db.py, net.py, ratelimit.py, pages.py, admin.py,
                    config.py, cli.py, logtree.py (the log), nodemap.py and nodecheck.py (the check
                    map), beacons.py, peers.py, arbiter.py, atrest.py (sealed private data), wake.py
                    (the database's budget), bundles.py (what a request sends), memory.py (what the
                    process has left), offloop.py (which loop runs what), answers.py (long answers),
                    alerts.py (webhooks), edge.py (caches in front)
tests/              about 1,300 tests in 62 files, run on SQLite and again with every registry on Postgres
bench/              run_bench.py + RESULTS.md (detection); load_bench.py + LOAD.md (speed and size)
examples/           demo.py (end-to-end story), toygame/ (sample C "game")
integrations/       Claude Code, Claude Desktop, Cursor, VS Code configs; agent instructions;
                    join/ (the witness and mirror kits' pinned requirements)
scripts/            build_site.py and build_art.py (the website), build_card.py, build_background.py and
                    build_background_prose.py,
                    pin_image.py and pin_kit.py (installs pinned by hash), rebrand.py, announce.py
spec/               grantstamp-protocol-v0.2.md, attestation.md
```

## Fingerprinting algorithms

All feature hashes are `first 8 bytes of SHA-256(domain || 0x00 || data)`, read as a big-endian unsigned 64-bit integer. The domains are protocol constants: `dm/chunk/v1`, `dm/str/v1`, `dm/win/v1` and `dm/prose/v1`.

**Content-defined chunking** (`cdc.py`):

- Polynomial rolling hash over a 32-byte window: `h_i = sum_{j<32} T[b_{i-j}] * P^j mod 2^32`. Here `T[i]` is the first 4 bytes of `SHA-256("dm/buz/v1" || i)` and `P = 0x9E3779B1`.
- A boundary falls where the top 12 bits of `h` are zero. Chunks are 2 KiB to 64 KiB, about 6 KiB on average.
- It is computed with numpy prefix sums: `h_i = (S_i - S_{i-32}) * P^i`, where `S` is the cumulative sum of `T[b_k] * P^{-k}`. Throughput is about 70 MB/s per core.
- It is tested against a brute-force reference.

**Strings** (`strings.py`):

1. Take ASCII runs of `0x20-0x7E` of at least 6 bytes. Non-text files also contribute UTF-16LE runs.
2. Inside runs that contain a quote, take every `"..."` literal, split it on backslash escapes, and keep the pieces.
3. Code files (by extension) contribute literal pieces only.
4. Normalise each feature: collapse whitespace, then keep it if its length is at least 6, it has at least 4 ASCII letters, and at least 60% of it is letters, digits or spaces. Truncate to 256 characters.
5. Split identifier-like features (`^[A-Za-z_][A-Za-z0-9_.:$@]*$`) into the `symbols` layer.

The browser checker (`site/assets/grantstamp-check.js`) implements exactly the same rules, and `tests/test_js_parity.py` proves it bit for bit.

**Winnowing** (`winnow.py`): tokenise and drop comments. Replace string literals with "S", identifiers (except keywords) with "I" and numbers with "N". Hash every 12-token k-gram and keep the minimum of every 8-hash window.

**Prose** (`prose.py`, 0.7.5): every file whose start reads as text, but code and the programs and images whose headers show what they are (`filetypes.py`). Code is known by its kind or by its name. So are build files, generated data, METAFONT sources, certificates and keys, PostScript and font metrics, syntax definitions, and TypeScript's default configurations and build info, and their templates, whose names end in `.in`. A Python package's metadata gives only what follows the fields of its header: its description, from metadata version 2.1. A file without a NUL byte may be in any 8-bit encoding. A file with NUL bytes in its first 64 KiB must read as ASCII or UTF-8 without them. If they are more than 1% of its start, it must hold them as UTF-16 does. So nearly every image, font and other binary file, whose bytes would read as Latin-1 letters, gets no layer (ninth and tenth reviews). Decode a file with a UTF-16 byte order mark as UTF-16, and so a markup file that starts with `<?x` in UTF-16. Leave out every NUL byte of any other file, but in markup, where a browser keeps them. Decode as UTF-8, and read each byte that is no part of a valid UTF-8 sequence as its Latin-1 character, where it stands. So no bytes put into a text change how the rest of it reads. Markup, by its name or by its start as XML and HTML begin, but not in a file named as plain text, is read left to right much as the HTML tokenizer reads it. A start tag alone does not make a file markup: it needs an attribute or another tag after it, or to be the tag of an element of HTML. It loses its comments, declarations, tags, scripts and styles. A `<` counts only where a tag can begin. Its character references are decoded as HTML decodes them. Control characters, default-ignorable code points and noncharacters go, since they show nothing. A run of more than 30 combining marks, counting characters that decompose into one, keeps its first 30, much as in Unicode's stream-safe format. Then NFKC, lowercase, and keep only letters and digits, but not the Hangul fillers, which show nothing. At most 8 MiB of what is left counts. Every run of 32 bytes of it is a k-gram. The chunking layer's rolling hash ranks them, and the leftmost smallest of every 32 in a row is kept, about 46 for each KiB of text. Its feature is the hash of its 32 bytes, but one made only of digits, a to f and x gives none, as numbers, hex data and hashes are shared by their form. A background list of some 493,000 features is removed on both sides. It holds every licence on the SPDX list, common notices, the stock lines of tools and dummy text. Reflowing, lowercasing, other quotes and dashes, excerpts and a page of markup around a text keep its features. Time and memory are bounded. An ordinary 8 MiB text takes about a second and 300 MB in Python, and about 2 seconds in a browser. A text made to have as many k-grams selected as possible takes some 7 seconds and 750 MB in Python, and up to about 17 seconds and 0.9 GB for its whole entry. In a browser it takes about 20 seconds and 1 GB, and the page waits for it. The rules are in the protocol, Section 4.7, and the browser checker follows them, proven by `tests/test_js_parity.py` for the texts it covers. Runtimes agree on every character assigned up to the oldest Unicode version among them: Python 3.10 knows Unicode 13.0.

**dHash** (`image.py`, needs Pillow): convert to greyscale, resize to 9x8, compare adjacent pixels to get 64 bits. Stored with four 16-bit bands for candidate lookup. The registry reads nothing from the hash of a flat image (see Matching).

**Markers** (`markers.py`): `GRANTSTAMP:1:stamp_<16 chars>` in ASCII or UTF-16LE. `grantstamp marker <stamp> --lang c|cpp|csharp|rust|...` prints a snippet that keeps the notice in release builds (`__attribute__((used))`, `/include:` for MSVC, `AssemblyMetadata` for .NET, `#[used]` for Rust).

**Sampling** (`sampling.py`): when a layer has more features than a cap (262,144 when registering, 65,536 when checking), keep only hashes whose top `s` bits are zero, increasing `s` until the count fits. Two sampled sets stay comparable: filter both to the larger `s`.

**Background** (`background.py`): curated Windows/MSVC/runtime strings, plus every string and chunk seen in at least 5 (strings) or 3 (chunks) of 2,106 Linux system executables. This gives 66,758 string hashes and 375 chunk hashes, removed on both sides. Rebuild or extend it with `scripts/build_background.py`. Prose has its own list (0.7.5), of 493,119 features. It holds every licence and licence exception on the SPDX list, and their standard notices. Each template is read with and without its optional parts, and with its list markers as written, left out, or written as numbers, letters or roman numerals. It also holds texts that no SPDX template holds, pinned by their SHA-256, such as ICU's licence, the Contributor Covenant, Google's grants of patent rights and the licences of the software Python incorporates. And it holds common notices SPDX lacks, such as those of GCC's runtime libraries and of the LLVM Project, Debian's pointers to its licences and the stock lines of tools. It holds the Project Gutenberg licence and header, placeholder text with the lipsum package's paragraphs, and runs of one byte. Such a run is a long row of one letter, or of 0xFF bytes, which read as the Latin-1 letter y with diaeresis. A notice or a text of up to 2 KiB of letters gives all its k-grams, and a longer text its selected ones. It is kept as a sorted array and searched. `scripts/build_background_prose.py` builds it from sources pinned by commit or by SHA-256.

**Excludes**: `grantstamp register` skips common third-party runtimes (vcruntime, msvcp, steam_api, SDL2, libcef, UnityPlayer, ...) unless `--no-default-excludes` is passed. A fingerprint of a folder, for registering or checking, also leaves out files that many projects carry word for word: licence texts (`LICENSE`, `COPYING`), ignore lists (`.gitignore`), codes of conduct and empty package markers. A file fingerprinted on its own is kept.

## Matching and bands (`grantstamp_server/matching.py`)

Each feature counts once for each registered file, however often an upload listed it (0.6.6). For each (query file, registered file) pair, a layer's containment is `max(hits / |query features|, hits / |registered features|)`, both measured at the larger sampling rate. A feature or hash counts only for the live files of the first two owners who registered it, in the order the files came, and for at most the first 1,024 of those files (0.7.2). Later holders take nothing away from earlier ones. Third-party files hold nothing.

| Layer | high (hits, containment) | medium | low |
| --- | --- | --- | --- |
| chunks | 4, 0.5 | 4, 0.2 | 8, 0.05 |
| strings | 20, 0.6 | 6, 0.3 | 10, 0.1 |
| winnow | 10, 0.5 | 6, 0.25 | 6, 0.1 |
| prose | 20, 0.5 | 6, 0.25 | 6, 0.1 |
| symbols | 60, 0.7 | 25, 0.45 | 20, 0.15 |
| dhash | Hamming distance <= 4 | <= 10 | none |
| exact | same SHA-256 gives **exact**, for a checked file of at least 1 KiB (0.6.6), registered as at least 1 KiB too (0.7), among the files the hash counts for (see above). |

An image hash with at most 5 bits set, or at most 5 clear, counts for nothing (0.7.7). It comes from an image that is flat, or nearly so, at 9x8 pixels. Empty images give one, as do icons whose shape is only in their alpha channel and the dark first frames of terminal recordings. Any two such hashes of one kind, both nearly clear or both nearly set, differ in at most 10 bits. So they would always match, whatever the images show. In the lab's 151 repositories, such hashes made 6,597 of the 6,705 pairs of images from different repositories within 4 bits, and 14,832 of the 16,280 within 5 to 10. An exact copy of such an image still matches by its bytes.

Winnow suits code. On a file the checker's client calls plain text (`kind: text`), winnow alone grades a pair **low** at most. It counts in full when strings or chunks agree on the same pair, with at least 3 hits and 10% containment (0.7.4). When both files of a plain-text pair carry the prose layer, and neither strings nor chunks agree, winnow is left out of that pair, and prose grades it (0.7.5). Code in a file with an extension the client does not know as code keeps winnow when strings or chunks agree. Stamps and clients from before 0.7.5 have no prose layer, so the 0.7.4 rule still covers them.

When fewer than 100 prose features are found in common, about 2 KiB of text, the prose layer counts the registered file's own side at most 0.2: low at most. So a registered text under about 2 KiB never counts in full by its own side. Otherwise anyone could register a common notice or a famous speech first, and claim through prose every text that quotes it. Since the rule looks at what is found, padding a registration claims no more. A checked file that is mostly the passage still matches by its own side, as a copy should. Whole lines, winnow and owners' procedures keep their own rules, as in 0.7.4. A short passage quoted with its line breaks, or found by a procedure such as word shingles, can still be claimed through them. A rule for short texts across layers is a question for a later version: a registrant can send no prose layer at all, and texts made mostly of symbols have few prose features.

What is found is counted at the rate the two files are compared at, and never scaled up to the line. Which features a rate keeps is public, so a scaled count let a registrant pick, out of a long text, a passage whose features the rate keeps far more often than chance (seventh review). A check is sampled above 65,536 features, about 1.4 MiB of text, at the first rate, above about 2.8 MiB at the second and above about 5.6 MiB at the third. Inside such a check, a full copy of a registered text counts in full only when 100 of its features are found at the check's rate. About half the copies of a text of 200 features, some 4 KiB of English, do at the first rate, of 400 at the second and of 800 at the third, and nearly all from about a seventh more. The others are found low. A passage chosen for the features a rate keeps needs fewer: a search of 3.4 MiB of English found passages that count in full from 154, 302 and 534 features. Under 100 features, about 2 KiB, none does. Checking such a file in parts finds them in full. When the registered side's rate is the coarser one and fewer than 100 are found, the part found is also taken three standard deviations low in the checked side's share, since the few features the registrant's rate keeps may be lucky ones. With h found, q features of the checked file at that rate, and p the rate its own features were thinned by, the share is L / (L + q - h), where L = h - 3 sqrt(h (1 - p)), or 0 when L is not above 0. A checked file that is all the passage keeps its full share once L is above 0: from 5 found when the registrant's rate is one step coarser than the check's, 7 at two steps, 8 at three and 9 beyond. Larger finds keep theirs.

Every layer and owners' procedure stated at a sampling rate above 0 must hold at least 32,000 different features, each kept at that rate: half the check cap of 65,536, less six standard deviations for chance. A client that samples has as many, all but about once in a billion, at either cap, since it samples only above the cap. Bundles made with the check cap were always taken, so the floor is the check cap's. A rate stated for a small layer made every comparison with it run at that rate, where the few features kept may be lucky ones. A registrant who pads a layer with made-up features can still meet the floor, which the margin above answers for prose. In the other layers such a rate can still raise a checked file's share, as in 0.7.4.

The registry grades every pair of a checked file and a registered file that share a feature. From release 0.7.8 it reads a request's features straight into arrays, 8 bytes a feature, where Python's texts and numbers took some 120. It holds the body once, and frees it before it matches. Then it takes the checked files a group at a time. A group weighs at most 500,000, unless one file alone weighs more. A file's weight counts its features in each layer where the registry found any of them, and the rows they make, one for each file that a feature counts for. It also counts the pairs that its exact copies, its image hash and the tables below can make. The registry makes a group's features and pairs when the group starts, and frees them before the next one. In each layer it first grades the pairs that share enough to reach a band there. Only a pair that reaches one, or that an exact copy, an owner's procedure or an image hash makes, is then graded with all its layers, some 100,000 pairs at a time. For each stamp it keeps only what the answer lists: the checked files it was found in, three bytes each, its band and its shares. The answer is the same as when every pair was held at once.

A layer's lowest band asks for some features in common: four chunks, 20 symbols, eight features of an owner's procedure, or six of any other layer. So a registered file that shares fewer with all the checked files together can match none of them. It still counts as a holder of its features, but the registry does not read its row. In the lab that leaves out four in five of the files that hold a feature of a check.

Files that a tool makes from one template share most of their features with each other. Of 2,478 headers that one project generates, a winnow feature is held by up to 1,024, so a check of them against an earlier version made 126 million rows. For such a layer the registry keeps the features that make most rows as bits, 64 features to a word. What two files share is then the set bits of a few words. Counting that check's pairs takes half a second so, where row by row it takes five. A table of bits is made only where it costs less than half of the rows it saves. A layer's other features are counted row by row, and a pair's two counts are added up.

These were measured in a server on Postgres that held 33 of the lab's repositories (23 December 2026). A check of 261 notebooks, 40 MiB as sent, peaks at about 270 MB of memory where release 0.7.7 took 1.1 to 1.3 GB, and takes less than half of the time. The largest check in the lab, 54 MiB, peaks at 230 MB where it took 829 MB. An upload of 63 MiB, close to the most the registry takes by default, peaks at 203 MB. A check of the 2,478 generated headers against two earlier versions takes 4 to 6 seconds and 185 MB, where it took 33 seconds. Requests made to come close to each limit, up to twelve at a time, brought the registry to at most 370 MB. The free hosted instance has 512 MB.

One request may cost at most 300 million, all its searches together. The cost follows the time that the work takes. Its unit is one row that matching makes, about 70 ns in the lab. Asking the database for a feature costs 25, a row it reads 20, and who holds a file 20. A registered file's row costs 150, a pair it grades 8, a stamp found 500, and one that the answer reads 2,500 more. These weights were measured over 151 public repositories, each checked against all of them. The time that a check took was 0.8 to 4.2 times what its cost says, and mostly 1.5 times. The cost is counted as the work comes, and what the groups would cost is counted before any of them is graded.

A request may take at most 128 MB of memory besides the features it sends. That counts what its JSON holds, the features it finds, the files that hold them, the tables, and the pairs of a group while it is graded. It also counts the stamps it finds, the files that match them, and what the answer says of each. Each part counts by its size as measured in the lab, as it comes. What a step takes for a moment counts only where the step has no size of its own. In the lab that was 47 MB at most, in eleven shapes of request (23 December 2026). The commitment that an upload's log entry holds is worked out a file and a layer at a time, and the room for the largest is asked for first. A request past either limit is refused with a 413 that says what to do. The client sends that part of a registration again as two uploads. A move or a change of policy can hold the files of several uploads, so it may cost as much for each 5,000 of them. GitHub's GraphQL API also works out a call's load before it runs it, and refuses a call that would pass its limit. Elasticsearch refuses a response with more aggregation buckets than a setting allows. In the lab, the costliest of the 151 repositories cost 141 million, and the largest took 74 MB. An operator can raise both limits, as `GRANTSTAMP_MAX_COST` and `GRANTSTAMP_MAX_MEMORY`.

The default quotas and the two limits fit together. The quotas count what fills the database, in features. From release 0.7.8 a file counts as 5 features too, an image's hash as 4 and a stamp as 50. So a whole registry can hold at most some 67,000 stamps, or 440,000 files, that match one checked file. Others can have registered those files as signed-only too, any number of times. A check or an upload of one file, as the client makes it, stays below both limits even then. In the lab, one file was checked and uploaded in ten kinds of registry, each full by its quotas. The server took at most 7 seconds and 271 MB of memory (23 December 2026). With the database 57 ms away, two of those kinds took 6 to 15 seconds. An operator who raises the quota of the whole registry raises the two limits with it. The registry states what one request may take in its descriptor, under `limits_per_request`: the bytes of its body, its files, its cost and its memory.

A check's answer describes at most six stamps. Of up to 20 stamps found, the registry reads all that an answer can say. Of more, it reads what decides, 5,000 stamps at a time, and then the rest for the six alone. One request tells an owner of at most 100 of its stamps, and all owners together of 2,000: the strongest matches first, and the first of every owner before the second of any. Each is an event or an alert, a row that stays for months, and a file can match very many stamps. A caller that finds a stamp again within the hour, in the same band and with the same decision, is counted in the event that is there. An alert about the same caller, stamp and decision comes again after four hours, as Prometheus's Alertmanager repeats one by default.

Events, and alerts about checks, have room of their own: a fifth and a tenth of what the database may take. Past it the oldest go, once an hour, or sooner when many came. They go from the owners who have most of them. Each owner keeps as many as fit when all have the same share, so checks of one owner's stamps cost only that owner's history. The journal of systemd has a size of its own too, and drops its oldest files first. Alerts about cases, keys and shared content stay for 12 months.

An answer lists the first 20 domains that a stamp's owner proved, those that count, and says how many there are. One DNS record can prove every name under a domain. An owner can prove 100, and its own page lists them all.

What a request takes is counted by sizes measured in the lab, and a count can miss something. So the server also looks at how much memory its process really has. A request gets 503 with Retry-After when less than 64 MB of what the container allows would stay free. Elasticsearch has such a second check too, since its version 7.0. Its circuit breakers add up estimates, and one above them reads the real use of the heap. The server says at its start how much its process may have. An operator can state it, in bytes, as `GRANTSTAMP_PROCESS_MEMORY`.

The quotas and the limits by the day count what fills the database in the same way, by sizes measured in the lab. A hosted database that is full refuses every write, and a check writes too. So the server also looks at the database's real size, once a minute at most. Past `GRANTSTAMP_DB_ROOM`, 900 MB by default, it answers registrations, uploads and changes with 507. Checks go on, and leave no events and alerts. The changes of a stamp or an account and the tokens revoked are counted from the log. The other limits by the day live in the server's memory. They begin again when it starts, and each server has its own. The quotas and the room are read from the database.

A search for conflicts leaves out the registrant's own live stamps, which it would not report. They still count as holders of what they hold. So an owner with many releases of one project can register the next one at little more than the cost of reading their rows. An answer that names many stamps lists fewer of the files that match each: some 500,000 in all in each kind of list, and never fewer than 250 for a stamp. It gives the names of some 20,000 files at most. The answer to an upload describes the first 500 stamps of each kind, and says how many there are. Every one of them counts in the decision. A change of policy looks for the contents of its stamp that other owners hold too, each once, since only a copy makes a co-owner. Most stamps share none, and one statement says so. A caller's licence tokens are read once, however many stamps the check finds.

A body has bounds of its own. A check, an upload and a move may send as much as `GRANTSTAMP_MAX_BODY` says, the token service 8 MiB, and every other route 1 MiB. JSON can take far more memory than its text. So the registry works out the most that a body's JSON can take, besides its features, before it parses it. Each comma, colon and opening bracket counts 110 bytes, or 135 on Python 3.10, whose objects are larger. Text counts by its widest character, since Python holds a text in 1, 2 or 4 bytes a character. A check, an upload or a move whose JSON could take more than the 128 MB is refused, and any other call whose JSON could take more than 40 MB. Of checks of the lab's 151 repositories, the largest held 243,324 values and 2.1 MB of text, which counts as 31 MB. A body or a signed statement with a text that no database stores is refused too: one with a NUL, or with half of a surrogate pair.

The registry asks the database which files hold a request's features, up to 32,768 features in one statement on Postgres. The features go out as one packed array, and the answer comes back packed, 12 bytes a row. An answer of more than 250,000 rows is not sent. The registry then counts each feature's rows, and asks for runs of features that fit. A feature that alone has more is read in pages, in the order of the files' ids, and only the files that can still count are kept from page to page. So no feature is refused for being common. For each file the registry then reads who holds it: its stamp's status, its owner and its key. It keeps the rows that count, and reads full rows only for those of their files that can match. A feature can be held by tens of thousands of files, of which at most 1,024 count. A search for conflicts also asks for suspended stamps, and keeps at most as many files of theirs, which take no one's place. In the lab, the most-held feature is held by 46,134 files.

A hosted database is a round trip away for each statement, some 57 ms from the first registry's host. So a request makes about as many statements for many stamps or files as for a few. To match a check of 2,829 files, the registry makes 40 statements where release 0.7.7 made 1,028, and receives 4.3 MB where it received 18.8 MB. To register 754 files it makes 73 where it made 2,508.

A check or an upload is matched, answered and stored in a worker thread, so the registry answers other requests meanwhile, its health check and pages among them. Before release 0.7.8 it did all of this in its event loop, which then answered nothing else until it was done. The database has one connection, and storing an upload holds it. A route that needed it then waited on the event loop, and held up every answer. So these routes now run in an event loop of their own, in one thread, as Django keeps code written for one thread together. The other routes run in worker threads, and a third loop turns their answers into JSON, since a long one takes tens of milliseconds. The health check never waits for either. A lookup can still wait until an upload is stored.

One request has its turn at a time, since the memory of matching is bounded for one request, not for several. A check, an upload, a move, a change of policy, a withdrawal and an arbiter's statement about a case each do all their work in one turn. So no other of them comes in between unseen. The JSON of a check, an upload or a move is parsed in its turn too, so while it waits it holds the bytes it sent and its connection, some 70 KB. So at most 32 requests of one network are at work or wait at once, whatever they ask for, and the next gets 503 with Retry-After at once. That is an IPv4 address, or an IPv6 /48. Of these 32, at most 16 come from one of its /56s and 8 from one of its /64s, so that one customer leaves room to the others in its /48. No network's requests can then take the memory of all. Lookups take no turn for matching. The routes that read the database in their event loop have a loop of their own, apart from those of matching. One request at a time is at work there, the networks in turn, as for matching. A request lets its turn there go while it waits for a worker thread, and takes it again after. Work that waits on another server has eight threads of its own, apart from those of the rest, and the networks take turns there too. Such work reads an agent's key directory, a domain's records or the address of a webhook. Uses of the database's one connection that wait take turns by network too, and each hands it on. Those of the lookups' loop, of the request in matching's turn and of the sweep wait for one other at most, as many networks wait for each of them. So one network's many lookups leave every other network its turns. What a crowd of requests took stays with the process once they have gone, most of it free inside, so the watch would refuse every request after it. So `/healthz` asks the watch for as much as the most that it refused a request since it last could give that, with what the request held already. It answers 503 when the watch cannot give it, whatever works or waits, and the platform starts the process again. Render does so after 60 seconds of failed health checks. A refusal counts only where a process that has just begun could give it all, as a new start would not help with more, and the registry's own work, as a map, counts not. In its turn, a request holds at least what the process took since the turn began: its features and the arrays of matching, which its own count missed. A request refused as it comes counts as three times its body, what it may take in all. A check of 40 MiB took 2.6 times as much at its peak. So a small host does not start again and again for a check that no new process could take. The networks that requests come from take turns: an IPv4 address, or an IPv6 /48, within it its /56s, and within each of those its /64s. The callers in one take turns too. So one that sends hundreds at once waits behind itself, and another's request comes after one of each network at most. When the turn went by /64, one IPv6 customer's /48 took a place for each of its /64s in every round. A request whose sender leaves while it waits goes out of line, and none joins it when the server has too little memory left. Fair queueing shares a network link between its sources in the same way (RFC 970), and Kubernetes its API server between its clients. A request waits for its turn. One that comes while another of its caller's waits or works waits up to 20 seconds, then gets 503 with Retry-After, as the token service answers. When every request waited at most that long, twenty addresses that each kept one check in line could keep all others out, once a round of their turns took longer. A request that goes away keeps its turn until its work ends, so two never work at once. The client sends a call again when the registry answers 503 with a Retry-After of at most a minute, up to three times. It sends the later uploads of a registration up to twelve times, since half a registration is worse than a slow one. A later upload that never reached the registry, as while it restarts, is sent again for up to a minute. One that is sent again is stored once: the registry finds the digest of what was sent among the claims of the stamp's eight newest uploads, under the stamp's lock, and answers `repeated`. So after a connection lost on the way, or a gateway's error, the client sends it again too, where the registry lists `uploads-once`. Elsewhere the command stops, names the stamp, and says that the stamp may hold that upload too. The hook does not send it again, and waits at most 8 seconds for an answer. An operator sets the wait as `GRANTSTAMP_MATCH_WAIT`.

The bodies of the requests at work at once hold at most the largest body and 8 MiB more, so many large bodies are never read at once. A body takes room as its bytes come, not for what it says it will send. That of a check, an upload or a move gives it back once its JSON is read, any other once it is answered. The bodies from one address hold no more than the largest body together, so they leave the 8 MiB to others. One that has come for over 20 seconds gives way when another needs its room. Apache's web server also gives a body 20 seconds at first, and then cuts it off. An operator sets the budget as `GRANTSTAMP_BODY_BUDGET`.

A check costs its caller one unit of its rate for every 50 files, one for every 4 MiB that it sends, which it pays before its turn, or one for every 10 million that matching it costs, whichever is most. What it costs to match is known only afterwards, so a caller can come to owe some. Every public read of the database has a rate too, by address: 6,000 a minute. One that can take much from the database also pays by what it took, one unit for 20,000 bytes, and an entry of the log counts as 200. Tiles of the log's hashes come from memory and the files of maps from disk, so they are free. An address or an account whose limit is full again is forgotten, so many callers take little memory.

A proof or a page of the log can be long, and its text is held until its reader has it. Such answers hold at most 32 MB together, those of up to 64 KiB aside. Where one more passes that, the address whose answers hold the most gives way: its last one gets 503, or ends early if it is being sent. One alone may be longer. An answer goes out in parts, each once the reader took the one before. A reader must take 20,000 bytes a second on average, once 30 seconds are over. And the connection of a reader that takes nothing for a minute ends, whatever it asked for.

Memory that a request is done with goes back to the system at once. An error in Python holds the calls it passed through, with all that they had at hand. Handed from a thread to an event loop, it also ends up in a ring, which Python frees only when it next looks for rings. So the registry empties those calls before it hands an error over. The C library, glibc, keeps large blocks that are freed for later use, up to 32 MiB each, and several large bodies that grow at once leave holes between them. So the server asks it to map each block of 1 MiB or more by itself. In the lab that saved 140 MB of 500. It also asks it to give back the free end of each thread's heap from 1 MiB on, where some 27 MB stayed after an upload.

Python runs one thread at a time. One that gives its turn up waits for it for up to 5 ms while another computes, and a match gives its turn up at every read and every large step. So in the lab, a check of 2 seconds took 56 beside one thread that computed without pause. The server sets that wait to 0.1 ms, and the same check takes 3.5 seconds there. The other thread loses some 15% of its speed.

Per stamp:

- the band is the best pair
- three or more query files at medium upgrade the stamp to **high**. From release 0.7.5, copies of one file (the same SHA-256) count once, and a file at medium through the prose layer alone does not count
- a marker or signed manifest naming the stamp makes it **medium**, or **high** if any other evidence agrees.

A registration is refused when another owner's live stamp matches it at high or exact and the two cannot share it ([Who can stamp](accountability.md)). From release 0.7.7, a file of the new content must also be a copy of one of the stamp's files. A copy is the same bytes, in files of at least 1 KiB, as their entries state. So is a file of any size that carries the stamp's marker, with any other evidence. Near copies are listed, not refused. The first builds of 0.7.7 refused them too: files that hold 90% of each other's chunks or strings, and one file 90% inside the other. Reviews then found that a file registered later could get its first owner's own file refused, the same file registered again. Each time, the two files of a pair were read differently. One rule worked one way only. A share was counted for one file and estimated from a sample for the other. And a feature counts only for the first owners that hold it, so what a pair shared depended on other files and on time. Two files are the same bytes or not whichever is new. A hash too counts only for the first owners that hold it, in the order the files came, so an earlier owner's file keeps its place while its stamp is live. A rule for near copies that reads both files alone, the same way whichever is new, is planned with the earlier owner's versions. Winnow would make no copy in any case, since it reads only structure. In JSON and other data that is all it reads. And code a tool writes from one template shares all of its structure: small Django migrations, settings and manage.py, or protobuf's modules, hold 16 to 55 features each. A refusal names the copies first, under `copy_files` and `copy_idx`, and the files that carry the marker and are no copy also under `marker_files` and `marker_idx`. A policy change asks the co-owners whose stamps hold exact copies of the stamp's files, as in 0.7.6, since it names the files by their digests. A newcomer whose copies, and files that carry the marker, are all signed with a key it proved, and the earlier owner did not, is not refused. Those copies then count only for copies signed with that key (0.7.2). Its other files are graded on their own, and the stamp is listed under `overlaps` only if they are high. Another owner's stamp found high with no copy is listed under `overlaps` and its owner is told, as for prose below. From release 0.7.5, that search grades the new files as a check does, but leaves out what their prose layer finds. Prose finds reflowed and lowercased copies of a text in checks. But texts that many files carry, and data written as words, match through it too, so it does not by itself refuse a registration. Files that carry prose still keep winnow out of their plain-text pairs, as in a check. A folder's signed manifest refuses no registration over another owner's stamp, since a component someone ships carries its owner's manifest. It counts only with prose: in the search for overlaps, and in the search for the owner's own suspended stamps, where it can refuse. So a stamp that a manifest lifts from what the older layers find is high in a check, but neither refused nor listed, as in 0.7.4. The search for the owner's own suspended stamps keeps prose, and refuses on any high match there, copy or not, since a case suspended that stamp. The registry decides each upload on its own. So evidence that adds up across files, such as three files at medium or a marker with other evidence, adds up only within one upload.

Results are ordered by band, then owners with a verified domain, then score, then earliest registration, then stamp id. The verdict is the strictest decision among matches of medium band or above.

Policy is applied at medium and above. **Medium turns deny into ask**, so only high and exact can produce a hard deny. **A deny needs origin** (0.7.2): a matched file, at medium or above, signed with a key the stamp's owner proved and no other owner proved, as the checker reported it, or an exact copy of a file an arbiter confirmed. Without it a deny becomes ask, with `via: origin`. A matched file signed with a key the owner has not proven makes any decision ask, with `via: publisher`, unless another file shows origin. Such a match is outranked when another matching stamp's owner proved those keys. See [Origin before power](design/0.7.2-origin.md). Anonymous callers do not see low matches or any scores. Registered agents see low matches and match counts. Trusted agents and the owner see full evidence and scores.

## Security primitives

- **Keys**: Ed25519 via `cryptography`. The key id is the RFC 7638 JWK thumbprint (test vector from RFC 8037 included).
- **Requests**: RFC 9421 HTTP Message Signatures covering `@method @authority @path [@query] [content-digest]`, with `created`, `expires`, `keyid`, `alg="ed25519"`, `nonce` and `tag="grantstamp"`. The body is bound by RFC 9530 `Content-Digest`. The registry enforces a 5-minute skew window and a nonce replay cache. `Signature-Agent` triggers Web Bot Auth key-directory discovery. The agent is its origin, and the key that signed is the one that is added. An account that only names the address is another one (0.7.8).
- **Tokens, manifests, receipts, log heads**: compact JWS (EdDSA) over canonical JSON (sorted keys, no floats, JCS-equivalent for these types).
- **Transparency log**: `hash = SHA-256(canonical({seq, ts, kind, subject, digest, prev}))`, chained from 64 zeros, with a signed head at `/v1/log/head`. `grantstamp log verify` checks the whole chain, and `grantstamp audit` also compares it with the public witness.
- **Owner claims** (`claims.py`): the client signs a compact JWS (`typ: grantstamp-claim+jws`) for every registration, upload, policy change, listing change and withdrawal. The registry checks it against the request, stores it and serves it at `/v1/stamps/{id}/proof`. The registry cannot produce a valid claim, so it cannot create or alter a stamp on its own. See [Verify a stamp yourself](verification.md).
- **Registration receipts**: the response to `POST /v1/stamps` includes a JWS (`typ: grantstamp-registration+jws`) signed by the registry, naming the stamp, the bundle digest, the claim's hash and the log entry.
- **Caller address**: rate limits for anonymous callers use the address from the header named by `GRANTSTAMP_IP_HEADER`, or else the `GRANTSTAMP_PROXY_HOPS`-th entry from the right of `X-Forwarded-For`. The left-hand entries are whatever the caller sent and are never trusted. On Render the header defaults to `CF-Connecting-IP`.
- **Fair use**: each owner has a ceiling on stamps and on stored fingerprint features. A file counts as 5 features too, an image's hash as 4 and a stamp as 50, so files without features have a limit as well (0.7.8). What is never deleted has a limit by the day (0.7.8). A stamp changes at most 100 times, and so does an owner's account. An owner revokes at most 1,000 tokens, and adds at most 20 MB of claims, policies and alerts to other owners. One address opens at most 100 new accounts and 100 cases, and changes accounts at most 500 times. Owners without a verified domain share one pool of features. They add at most 5 MB of claims, policies and alerts each, and 15 MB together. New accounts add 5 MB together, and so do cases of people who are not on record, so none of the three keeps out another. All together add 100 MB. The last half of what many share is for addresses that added less than 100 KB that day, and of what new accounts share for those that opened fewer than five. So it takes hundreds of addresses to use it all. An IPv6 customer holds a /56 or a /48 (RIPE-690), so what one /64 adds counts in its /56 and its /48 too. A /56 may add as much as one address, and a /48 four times as much, in new accounts too. An agent's first signed request is answered as an unsigned one would be, and its key is not kept, when no new account may be added for it. That is so once new accounts have added their 5 MB, or half of it and its address opened five or added 100 KB that day. It is so too once its address has opened as many as it may. Its next requests from that address are too, for ten minutes, with no new fetch of its directory, and then its key is tried again. A limit by the day fills again evenly, so a first day can take up to twice the number. A database that is nearly full takes nothing new (`GRANTSTAMP_DB_ROOM`). The registry as a whole has a ceiling sized to its database. The settings are `GRANTSTAMP_QUOTA_*`, and 0 turns a ceiling off. Anonymous callers are counted per IPv4 address or per IPv6 /64.
- **Proof of work**: `GET /v1/pow` returns an HMAC-signed challenge. The client finds `n` such that `SHA-256(challenge:n)` has at least `bits` leading zero bits (20 by default, about a second) and sends `Grantstamp-PoW: challenge:n` for extra anonymous quota, usable once.

## HTTP API

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /.well-known/grantstamp` | none | descriptor: version, signing keys, vocabularies, limits, endpoints |
| `GET /.well-known/http-message-signatures-directory` | none | registry JWKS (to verify receipts and webhooks) |
| `POST /v1/check` | optional | `{bundle, use, purpose?, license_tokens?}` -> verdict, matches, receipt<br>One request matches at a time: 503 with Retry-After when another is matching (0.7.8) |
| `GET /v1/range/{prefix5}` | optional | exact-hash suffixes for a 5-hex-character prefix |
| `POST /v1/owners` | signed by the new key | `{name, contact?, url?, jwk}` |
| `GET /v1/owners/{id}` | none | public profile, verified domains, stamps |
| `POST /v1/owners/{id}/domains` | owner | `{domain}` -> DNS and HTTPS challenge |
| `POST /v1/owners/{id}/domains/{domain}/verify` | owner | checks DNS TXT `_grantstamp.<domain>` or `https://<domain>/.well-known/grantstamp-verify.txt` |
| `PUT /v1/owners/{id}/webhook` | owner | `{url, format: json\|slack\|discord}` |
| `GET /v1/alerts?since=` | owner | the newest 100 alerts of each kind, `more` with the number of the others by kind, and a summary of events by stamp (0.7.8) |
| `POST /v1/stamps` | owner | `{title, version?, kind?, description?, policy?, bundle, listed?, exclusive?, dry_run?, claim?}` -> stamp, co_owners, marker, notice, receipt<br>409 with the earlier stamps if the registration conflicts |
| `POST /v1/stamps/{id}/files` | owner | append more files (the CLI splits large builds)<br>`{files, claim?}`<br>409 for a stamp that was withdrawn (0.7.8)<br>an upload whose claim's `sent` is that of one of the stamp's eight newest is stored once, and answered with `repeated` (0.7.8) |
| `PUT /v1/stamps/{id}/policy` | owner | replace the policy<br>`{policy, claim?}`<br>One that waits for other owners tells each of them once. At most 20 a day wait (0.7.8) |
| `PUT /v1/stamps/{id}/listing` | owner | show the stamp in search or keep it out<br>`{listed, claim?}` |
| `POST /v1/stamps/{id}/withdraw` | owner | withdraw a stamp and delete its fingerprints<br>`{claim?}` |
| `POST /v1/stamps/{id}/attest` | owner | add an owner claim to a stamp registered without one<br>`{claim}` |
| `GET /v1/stamps?q=&owner=&before=&limit=` | optional | search listed stamps by title, version, kind or owner name |
| `GET /v1/stamps/{id}`, `GET /s/{id}` | none | public stamp as JSON, and its page. With a website (`GRANTSTAMP_SITE_URL`), `/s/{id}` sends the visitor to the page there |
| `GET /v1/stamps/{id}/proof` | none | owner claims, owner keys and DNS records, and every log entry about the stamp and its owner. Of a stamp that changed very often, `omitted` says how many claims and payloads are left out (0.7.8) |
| `GET /s/{id}/qr.svg`, `qr.png`, `badge.svg` | none | QR code for the stamp's page, and a badge |
| `GET /v1/stamps/{id}/snippet?lang=` | none | marker source snippet |
| `POST /v1/tokens/verify`, `POST /v1/tokens/revoke` | none (verify), owner of a stamp (revoke) | licence tokens |
| `POST /v1/tokens` | none | map tokens for features, sent as they are `{epoch, exact, chunks, ...}`, or blinded `{epoch, blinded: {layer: [elements]}}` (0.7). A blinded answer holds the evaluated elements and one proof for each layer. At most 65,536 blinded features a call, or 200,000 as they are. Each costs 1/50 (exact) or 1/250 of a call. For an earlier week, or an earlier key by `key_generation`: blinded only, at most 1,024 a call, at four times the price (0.7). One call at a time: 503 with Retry-After when busy |
| `GET /v1/tokens/key` | none | the token key of 0.7's blinded map tokens, signed with the registry key, and the log entry that holds it (0.7) |
| `GET /v1/log/first-maps` | none | each map generation's entry with its first-map evidence, sealed under the outputs of files' hashes. `?after=&limit=`, in this order and as plain numbers, so that a cache keeps one copy of each page (0.7) |
| `GET /v1/log/commits` | none | entries that hold uploads' commitments, oldest first, with their public payloads: root, count of parts and the upload's entry. `?after=&limit=` (0.7) |
| `GET /map/open/{week}/{name}` | none | a file of opening data, sealed: a head or a page of leaf hashes. The generation's `openings.json` lists them (0.7) |
| `POST /v1/agents` | signed by the new key | register an agent key |
| `GET /v1/agents/{id}` | none | a registered agent key |
| `POST /v1/disputes`, `GET /v1/disputes/{id}`, `GET /v1/disputes/new?stamp=` | none | cases against a stamp. The form is on the website (`/case.html?stamp=`) when there is one |
| `POST /v1/disputes/{id}/response` | owner | answer a notice an arbiter issued<br>`{statement, evidence?}` |
| `POST /v1/disputes/{id}/appeal` | owner | the stamp's owner appeals a decision, once (0.6) |
| `POST /v1/disputes/{id}/arbiter` | the arbiter's signature | an arbiter's signed notice, decision or decision on an appeal (0.6) |
| `PUT /v1/owners/{id}/contact` | owner | set the public contact shown on stamps |
| `GET /v1/owners/{id}/stamps` | owner | all of the owner's stamps, unlisted ones included |
| `PUT /v1/owners/{id}/terms` | owner | accept the registry's current Terms |
| `POST /v1/owners/{id}/move`, `POST /v1/stamps/import` | owner | a ticket to move stamps to another registry, and a stamp moved here from a peer, with its proof (0.6) |
| `GET`, `POST /v1/owners/{id}/identity/attestation` | owner | an identity attestation to carry to another registry, or one from a peer (0.6) |
| `POST /v1/owners/{id}/recovery`, `GET /v1/recovery/{rid}`, `POST .../domain`, `POST .../cancel` | the new key, or the current one to cancel | replace a lost owner key after proof and a waiting period |
| `GET /v1/identity/linkedin/callback`, `POST /v1/identity/linkedin/confirm` | the sign-in | the end of the one-time LinkedIn sign-in |
| `POST /v1/owners/{id}/identity/linkedin` | owner | start the one-time LinkedIn sign-in<br>returns a link |
| `POST /v1/owners/{id}/identity/publisher`, `.../publisher/verify` | owner | get a challenge<br>send it back signed with a code-signing certificate. The key is recorded by the SHA-256 of its public key (0.7.2) |
| `DELETE /v1/owners/{id}/codesign-keys/{key}` | owner | forget a code-signing key the owner proved (0.7.2) |
| `POST /v1/stamps/{id}/origin`, `GET /v1/stamps/{id}/origin` | the arbiter's signature, none or owner | an arbiter's signed statement that exact files of the stamp come from its owner, or withdrawing it. The list of statements: their digests for anyone, the statements themselves for the stamp's owner (0.7.2) |
| `GET /v1/recipes`, `GET /v1/recipes/{digest}` | none | fingerprint procedures that owners of live stamps published |
| `GET /v1/log`, `GET /v1/log/head` | none | transparency log |
| `GET /log/checkpoint`, `GET /log/tile/...` | none | the log as static files (c2sp.org/tlog-tiles): the newest checkpoint the witnesses cosigned, and the tiles |
| `GET /v1/log/checkpoint/latest` | none | the newest checkpoint before witnesses cosign it. Witnesses start here |
| `GET /v1/log/policy` | none | which key signs the log, which witnesses cosign it and how many must (c2sp.org/tlog-policy) |
| `POST /v1/log/cosign` | the witness's signature | a witness that cannot be reached hands in its cosignature |
| `GET /v1/log/proof/{seq}` | none | an inclusion proof for one entry |
| `GET /map/latest.json`, `GET /map/{generation}/...` | none | the newest check map's notice, and each generation's files |
| `GET /registries/{name}` | none | a root or a list of registries that the log holds, named by the hash of its signed part (0.7) |
| `GET /v1/bitcoin/beacons?after=` | none | the log's beacons, each with the Bitcoin headers since the one before (0.6.4). Also the newest block the registry knows and its pinned block |
| `POST /v1/bitcoin/headers` | none | Bitcoin headers from anyone, up to 2,016 at a time. Each one is checked against Bitcoin's rules. `grantstamp bitcoin feed` sends them (0.6.5) |
| `GET /v1/pow`, `GET /healthz` | none | utilities |
| `GET /v1/stats` | none | counts of owners, stamps, files and checks. `counted` says when they were taken, up to 45 minutes before. |
| `GET /v1/status` | none | version, build commit, database health and size, log head. `database.checked` says when the registry last asked its database. The answer can be up to 45 minutes old while the database sleeps. |
| `GET /v1/whoami` | optional | the caller's class and rate limit, as the registry sees it |
| `GET /v1/docs` | none | OpenAPI UI (it was at `/docs` in 0.1, and `/docs/` now serves this documentation) |

The check response looks like this:

```json
{
  "registry": "https://registry.grantstamp.io",
  "access": "anonymous",
  "verdict": {"band": "high", "decision": "deny", "stamp": "stamp_...", "guidance": "This content is very likely derived from ..."},
  "matches": [{"band": "high", "stamp": {"id": "stamp_...", "title": "...", "page": ".../s/stamp_..."},
               "owner": {"name": "...", "verified": true, "verified_domains": ["..."]},
               "policy": {"default": "ask", "uses": {"port": "deny", "...": "..."}},
               "decision": {"action": "deny", "via": "policy", "use": "port", "contact": "..."}}],
  "receipt": "eyJhbGciOiJFZERTQSIs..."
}
```

## Command-line reference

| Command | What it does |
| --- | --- |
| `grantstamp keygen [--role owner\|agent]` | create `~/.grantstamp/<role>.key` |
| `grantstamp owner create --name ... [--url --contact --public-contact]` | create the owner and save the id in `~/.grantstamp/config.json` |
| `grantstamp owner domain <domain>` / `verify <domain>` | domain challenge, then verification |
| `grantstamp owner webhook <url> --format slack` | alerts to Slack, Discord or JSON |
| `grantstamp register <path> --title ... [--preset --policy --contact --manifest --exclude --unlisted]` | fingerprint locally, sign a claim and register a stamp<br>saves the receipt |
| `grantstamp policy <stamp> --preset ...`, `withdraw <stamp>` | manage stamps |
| `grantstamp list <stamp>`, `unlist <stamp>` | show a stamp in search or keep it out |
| `grantstamp search <words> [--owner]` | search listed stamps |
| `grantstamp qr <stamp> [--out file.png]` | save the QR code for a stamp's page |
| `grantstamp attest <stamp>` | sign a stamp that was registered with 0.1 |
| `grantstamp audit [<stamp> ...] [--witness --no-dns --json]` | verify the log, its daily copies and stamps<br>exits 1 on any problem |
| `grantstamp alerts [--hours 24]` | matches, probing, co-owners, notices |
| `grantstamp owner contact <email or link>`, `owner sign-in`, `owner publisher`, `owner terms --accept` | put yourself on record |
| `grantstamp owner keys [--withdraw KEY]` | the code-signing keys you proved, and whether each shows origin |
| `grantstamp arbiter origin <stamp> --file SHA256 --reason ... [--withdraw]` | an arbiter confirms the origin of exact files, or withdraws it |
| `grantstamp case <case>`, `grantstamp respond <case> --statement ... --evidence ...` | read and answer a notice |
| `grantstamp recipe list`, `show <name>`, `test <recipe> <file>` | fingerprint procedures you define |
| `grantstamp token issue --stamp ... --to ... --uses port,modify [--days]`, `verify`, `revoke` | licence tokens |
| `grantstamp marker <stamp> --lang cpp`, `manifest <stamp> --dir build/` | embedded notice and signed sidecar |
| `grantstamp check <path> --use port [--purpose --token --exit-code]` | check before working<br>exits 2 on deny and 3 on ask |
| `grantstamp fingerprint <path> [--out bundle.json]` | local fingerprint, no network |
| `grantstamp agent register --name ... [--url]` | sign agent requests from now on |
| `grantstamp log verify`, `show <id>`, `dispute <stamp> ...` | auditing and public actions |
| `grantstamp serve [--db --public-url --dev]`, `grantstamp mcp` | run the registry or the MCP server |
| `grantstamp admin --db ... verify-domain\|verify-identity\|trust-agent\|stamp-status\|owner-status\|queue\|disputes\|notice\|resolve\|export-owner\|erase-identity\|stats` | operator actions (logged) |

Environment variables: `GRANTSTAMP_REGISTRY`, `GRANTSTAMP_HOME`, `GRANTSTAMP_DB` (or `DATABASE_URL`), `GRANTSTAMP_PUBLIC_URL`, `GRANTSTAMP_REGISTRY_KEY`, `GRANTSTAMP_DEV`, `GRANTSTAMP_POW_BITS`, `GRANTSTAMP_LIMIT_ANONYMOUS` (and the other `LIMIT_*` variables), `GRANTSTAMP_IP_HEADER`, `GRANTSTAMP_PROXY_HOPS`, `GRANTSTAMP_QUOTA_STAMPS_UNVERIFIED`, `GRANTSTAMP_QUOTA_FEATURES_UNVERIFIED`, `GRANTSTAMP_QUOTA_STAMPS_VERIFIED`, `GRANTSTAMP_QUOTA_FEATURES_VERIFIED`, `GRANTSTAMP_QUOTA_FEATURES_UNVERIFIED_TOTAL`, `GRANTSTAMP_QUOTA_FEATURES_TOTAL`, `GRANTSTAMP_COMMIT`, `GRANTSTAMP_COMMON_OWNERS`, `GRANTSTAMP_OPEN_REGISTRATION`, `GRANTSTAMP_HOOK_FAIL_CLOSED`.

## MCP tools (`grantstamp-mcp` or `grantstamp mcp`)

- `check_ownership(path, intended_use="analyze", purpose?, license_token?)` returns the decision, band, guidance, stamp, owner, the policy for that use and a receipt.
- `fingerprint_summary(path)` summarises the local identity layers (no network).
- `get_stamp(stamp_id)`, `search_stamps(query, limit?)` and `verify_license_token(token, stamp_id?)`.
- Server instructions tell the model when to call `check_ownership` and how to follow each decision.

## Claude Code hook (`grantstamp-hook`)

The hook reads the PreToolUse JSON on stdin and watches Read, Edit, MultiEdit, Write and Bash calls. Bash commands are scanned for file arguments. A file is watched if it has a binary, game-archive or model extension, or if it is binary, and it is at least 512 bytes. Other text files get a private exact-copy lookup first, and a file that carries a Grantstamp notice is checked in full.

It infers the use. Read means analyze. Edit or Write means modify. A Bash command with objdump, r2, ghidra and similar tools means decompile. With recompilers or wine it means port.

It prints `permissionDecision: deny|ask` with the owner's guidance and stays silent otherwise. Results are cached per file hash for an hour. If the registry is unreachable the hook fails open, unless `GRANTSTAMP_HOOK_FAIL_CLOSED=1` is set.

## Tests and benchmark

```bash
pytest                                   # the Postgres tests run if GRANTSTAMP_TEST_PG is set
GRANTSTAMP_TEST_ALL_PG=postgresql://... pytest   # every test's registries on Postgres, as the hosted one runs
python examples/demo.py                  # end-to-end story in ~10 s
python bench/run_bench.py                # detection + cross-match + throughput -> bench/RESULTS.md
python bench/load_bench.py --db postgresql://...   # speed and storage with 3,000 files -> bench/LOAD.md
```

Benchmark summary, at prototype scale (see [bench/RESULTS.md](../bench/RESULTS.md)):

- **Detection.** Recompiled toy-game variants all matched high, and the exact copy matched exact. The variants covered gcc and clang at -O0, -O2, -O3, -Os and -O3 with LTO, plus stripped, 50 bytes flipped and half the strings rewritten. The ported folder matched exact (copied assets) and synthetic decompiler output matched high.
- **Cross-matches.** 400 Linux executables were checked against 60 others registered under 60 owners, with 0 medium-or-higher matches across different Debian source packages. All 21 medium or high matches were within the same source package (real shared code).
- **Speed.** About 23 MiB/s per core for all layers on random data, with parallel workers for large folders. With 3,000 real executables registered on PostgreSQL, a check round trip takes 12 ms at the median and 66 ms at the 95th percentile on a 2-CPU machine, and one server process answers about 65 checks a second ([bench/LOAD.md](../bench/LOAD.md)).
- **Size.** About 76 KB of database per registered executable (842 features at 92 bytes each, indexes included).
