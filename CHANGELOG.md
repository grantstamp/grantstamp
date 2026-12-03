# Changelog

## Unreleased

- **The function behind 0.7's blinded tokens.** `grantstamp.oprf` is the partly oblivious function of RFC 9497 (POPRF), over ristretto255 with SHA-512. A client blinds each feature, and the server never sees it. The layer and epoch go in the clear. With each answer the server proves, for the whole batch, that it used its key. It passes the RFC's test vectors for all three modes. Secret scalars are handled and compared in constant time. It brings a new dependency, rbcl (MIT), which wraps libsodium. rbcl leaves a copy of libsodium in the temporary folder each time it loads, and grantstamp deletes that copy once it is loaded.
- **A token key for the map, signed and logged.** A registry with a check map derives its token key from its registry key and a generation number (`GRANTSTAMP_TOKEN_KEY_GENERATION`, 1 by default). So it keeps no new secret, and a new number gives a new key. It signs the key with its registry key and logs that as `token.key`, before any map made with it. `GET /v1/tokens/key` serves the statement the log holds.
- **The check map's tokens come from that key.** A token is now the first 16 bytes of the function's output for a feature, with the layer and the epoch as its public input. Each map's notice names the whole key. A check through hosts reads that key from the notice, which the log holds, and sends its features blinded. Each layer's answer must prove that this very key made it. A client pads every layer's count to a power of two, at least 64, with features that match nothing, so the count cannot say which registered file was checked. Features sent as they are still get the same tokens, so clients from before 0.7 keep working.
- **What a call to the token service costs.** Each feature now costs real work, about 0.1 ms, blinded or not. So a fuzzy feature now costs 1/250 of a call against the rate limit, up from 1/1000. An exact hash still costs 1/50. The service works on one call at a time, and a call that waits more than 20 seconds is told to come back. A blinded call holds at most 65,536 features. Features sent as they are keep their limit of 200,000.
- **Changing the key.** `grantstamp admin rotate-map-key` now says how: raise `GRANTSTAMP_TOKEN_KEY_GENERATION` and restart. `grantstamp admin build-map` refuses settings whose key is not the one the registry logged. A generation below 1 stops the registry at its start.
- **The check map is sealed.** A copy of the map now shows tokens, sealed entries and sealed records, and how many there are. Each entry opens with the rest of its feature's output from the token service, so only for someone who holds the feature. It names the files that have the feature by handles, with a share of each file's record key. As many shares as the weakest match needs, or the file's exact hash, rebuild the key and open the file's record and its stamp's record: owner, status, policy and the rest. A sealed value is tied to its keys, and a record that should open and does not stops the check as a bad map. Features that matching ignores stay in the map, naming no files. Listed stamps are found by their markers as before. Clients and mirrors before 0.7 cannot read a sealed map. The design is docs/design/0.7-sealed-map.md.
- **A check through hosts answers as the registry does.** Weak matches are left out, as the registry leaves them out for anyone who does not sign. Markers are read as matching reads them, and an unlisted stamp's alias is no marker. A file registered as smaller than 1 KiB matches nothing exactly, at the registry as in the map. A map whose thresholds are not the client's is refused. Reads from a host stop at the length the notice gives, and a host whose bundles or records cannot be read is skipped for the next.
- **A build of the map never stops on one row.** A hash that is a listed stamp's marker value loses its exact entry, and a rate or count out of range is kept within range.
- **Crowded features count for nothing.** Matching ignores a feature or a file that more than 1,024 live files hold, as one entry of the map names no more.
- **Each read is one round trip.** On Postgres every read was three statements: BEGIN, the read, and COMMIT, each a round trip to a database far away. The registry's connection now commits each statement as it runs, and only a transaction sends BEGIN and COMMIT. So a read, or a single write, takes about a third of the time it did.
- **Every public request reads the database a fixed number of times.** On the free plans each read takes about 170 ms. A test now counts the reads of each public request and of a map build, and none may grow with the data. The list of stamps read four times for each owner on the page, and now reads three times in all. A badge read the whole stamp, 11 times, and now reads three times. A map build read a few times for each stamp, and now reads as often however many stamps there are.
- **A restored map is the same map.** A map's owners are read as of the time in its notice, so a domain that comes of age, or an identity that expires, no longer stops a restart from bringing back the same generation. An owner's checked names are read once for a stamp page or a check, however many publishers signed the files.
- **Tokens and the newest map leave the database asleep.** The registry keeps the newest map generation in memory, and reads it again only when it builds one, or in the sweep. So the token service and `/map/latest.json` read nothing, and no longer count as work that wakes the database. A check through hosts now works while the registry rests. A signed caller's key is kept in memory for ten minutes from when the database last confirmed it, so its signature and nonce are checked with no read, while the registry rests too. A key not kept counts as anonymous while the registry rests, and an agent keeps the last limit known. After a restart the registry brings its map back at once, and a map or token request asks the map service to catch up whenever it holds no map of the current week and a build could start. A body sent to the token service is held to 8 MB, more than a call can need.
- **A mirror that falls behind says so.** When the registry cannot be read, the mirror kit's run publishes the last good copy again, as before, and now says so in its summary. Once the newest cosignature in its copy is more than six hours old, the run fails. Until 0.6.9, mirror runs timed out on the registry and stayed green for two days while their copies fell behind. The website's own copy says so too, but never stops a deploy.
- **The status page shows how far each mirror is behind.** Your browser reads each of the project's mirrors' own checkpoint, and the page says how many entries it holds and when it was last cosigned. A mirror whose newest cosignature is more than six hours old shows as behind.
- **The log holds the list of registries.** An operator puts a signed root or list of registries into the log with `grantstamp admin log-registries FILE`. A root must follow the last root logged, signed by enough keys of both, and may name the lowest list it accepts, so lists from before a theft of list keys stop counting. A list must be signed by enough list keys of the newest root, and follow the last list logged. The log keeps only the signed part and the signatures that count, and two operators at once cannot both log a list with one number. The registry serves each by the hash of its signed part, at `/registries/sha256-<hex>.json`. Mirrors copy them, and keep only exact copies of what the log holds.
- **A client follows the list of registries.** `grantstamp registries update` walks from the root a release ships through every newer root in the project's log, and takes the newest list. It reads the log and the lists through mirrors, at the newest checkpoint any place shows, with tiles from any place that has them right, so one stale, blocked or broken place cannot hold it back. It never falls back to an older checkpoint, and refuses a log that went back or shows two histories. It reads the log with the newest root's witness policy, and a list counts under the root in force when it was logged. `show` lists the registries a check goes to, `add` and `drop` keep your own changes on this machine, and a list whose log was not seen cosigned in 30 days is said to be out of date. `keygen` and `sign` are for the holders of the root and list keys, offline. This release ships no root yet.
- **A check against every registry.** Experimental: `grantstamp check --registries` checks against every registry on the accepted list, each read through its map from its hosts. Within one registry its own rules apply. Across registries the most restrictive decision applies. A registry that does not answer keeps the check from allowing, unless `--allow-partial`. A match at a registry that closed asks. Strong matches on the same files at two or more registries ask too, naming every owner, because which upload came first cannot be shown until order proofs come. A host that fails in any way is passed over, and a registry that fails in any way counts as not answering. A check that reaches no registry cannot allow. Registries retired for misbehaviour, and closed ones past their last day, are not read, and every answer names them. A map holds no image hashes, so an image that no registry matched byte for byte asks too: only your own registry can check it. A list entry may now name a registry's mirrors.

## 0.6.9 (2026-12-03)

- **Fixed: the checkpoint took 17 seconds to serve.** The registry read its database once for each cosignature it keeps, and it keeps 48 for each witness. With a hosted database, that took about 17 seconds. Mirror jobs that read the checkpoint on the half hour, when every job runs, timed out after 30 seconds. They kept their last good copy, so they stayed green but fell behind. Serving the checkpoint now reads the database twice.
- **Fixed: a new check map after every deploy.** A restart rebuilds the current map from the database. But it still counted a Bitcoin beacon as a change, as 0.6.8 no longer does elsewhere. So a restart after any beacon built and logged a new map, and every deploy is a restart. The daily witness commit deploys the registry too.

## 0.6.8 (2026-12-03)

- **Fixed: a new check map every hour.** Since 0.6.5, each hourly Bitcoin beacon counted as a change, so the registry built and logged a new map every hour, though nothing in it had changed. A mirror trusts the log only up to the last cosigned checkpoint, and the newest map was usually logged after it, so most mirror runs copied the log but not the map. Now a beacon is no change.
- **A host one map ahead of the log is still used.** A copy or a check that finds a host serving a map that the log it trusts does not name yet uses the map before, which hosts keep.

## 0.6.7 (2026-12-03)

The registry keeps less. At its first start it seals what it kept before and clears file paths, and a version before it cannot read what is sealed. So make a branch of the database before you upgrade.

- **The registry keeps less.** A registration no longer sends the folder's name or the files' names and paths: each file is named by its place, as checks already did, and a file from an archive says so. The registry keeps no paths at all, and clears those it kept before, including any that older clients still send. A conflict still names your own files by their paths, on your machine.
- **Private data sealed at rest.** Owners' private contacts and webhook URLs, the names, links and notes from identity checks, agents' contacts, and the names and contacts of people who open cases are encrypted in the database with AES-256-GCM, under a key derived from the registry key. When `GRANTSTAMP_REGISTRY_KEY` gives that key and the database keeps no copy of it, a copy of the database alone does not hold them. A registry says at every start when its database holds the key, and `grantstamp admin drop-stored-key` removes a copy that an earlier start kept. Each sealed value names its field and row. The identifier each identity check gives is kept only as a keyed hash. Rows kept before are sealed at the next start, and the tables are then rewritten, so the plain values leave no copy behind. The sweep seals anything an older registry writes while a deploy runs both. A registry started with a different registry key, or without its key, stops at once, before it seals anything.
- **Operator commands use the registry's own key.** `grantstamp admin` takes `GRANTSTAMP_REGISTRY_KEY` from the same settings as the registry, never makes a key, and stops when the key is missing or wrong, or when the registry has not yet started with this version.
- **Small maps are fetched whole.** A check through hosts fetches every bundle of a map of up to 64 bundles, in order, whatever it looks up. So a host cannot tell which parts a check needed.

## 0.6.6 (2026-12-03)

- **Fixed: a feature listed many times counted many times.** An upload could list one feature twenty times, and matching counted twenty hits. So a file could grade high on a single string, and a late claim on one chunk of someone else's file, listed four times, passed the conflict check and then graded high on their content. Now an upload keeps each feature once, and matching counts each feature once for each file, also for features kept before.
- **Uploads are checked.** Every file entry must have a SHA-256 of 64 hex digits, a size, and in each layer a sampling rate from 0 to 63 and features of 16 hex digits. Before, a bad entry could be stored, and later stop a build of the check map.
- **Fixed: an empty file or a licence text matched as an exact copy.** A check counted any byte-identical file as an exact copy, however small or common. So once a stamp held an empty file, every check of a folder with an empty file was told to stop, and later exclusive stamps that held one were refused. Now a checked file under 1 KiB is never an exact copy, by its own size, which a stamp cannot change. A file that three or more owners hold counts for nothing, as a feature does. Only owners of live stamps count toward that, for features too. And a fingerprint of a folder leaves out licence texts, ignore lists, codes of conduct and empty package markers, when registering and when checking alike.

## 0.6.5 (2026-12-01)

- **Anyone can hand the registry Bitcoin headers.** On its host, the registry could not reach either source: mempool.space failed with no route over IPv6, and blockstream.info answered 429 Too Many Requests. So 0.6.4 logged no beacon. Now `POST /v1/bitcoin/headers` takes headers from anyone. The registry checks each one against Bitcoin's rules from its pinned block, so nobody who feeds it has to be trusted. The project's half-hourly job hands in new headers with `grantstamp bitcoin feed`, from GitHub's network. The registry's own fetches now use IPv4 only, unless a proxy carries them.
- **Following Bitcoin is sturdier.** A header must carry the work its own bits claim before the registry works out a new window's difficulty, and that is worked out once for each block. So a flood of headers at the end of a window costs little. A refresh and a feed that overlap no longer leave the registry stuck on an older block. `GET /v1/bitcoin/beacons` names the newest block the registry knows, with its time, right after a restart too, and names the pinned block.
- **Feeding is sturdier.** Each source's headers go in on their own, from the registry's newest block. So a source that lists blocks wrongly spoils nothing another sends, and one that fails part of the way still hands in what it sent. `grantstamp bitcoin feed` fails when it leaves the registry hours behind Bitcoin, so the job's warning shows. The job's step runs even when the witness step before it failed.

## 0.6.4 (2026-12-01)

The registry logs Bitcoin beacons, and each upload commits to its files. These are the first two pieces of order proofs, from the 0.7 design. Two new log kinds and a new field in upload entries. Clients, witnesses and mirrors from 0.6.3 keep working.

- **Beacons.** The registry follows Bitcoin from a block pinned in each release, through mempool.space and blockstream.info. It trusts neither: it checks every header against Bitcoin's rules, and follows the chain with the most work. Right before each upload, and once an hour, it logs a beacon: the newest block it knows, with every header since the beacon before. It names no block older than six hours, and a source that fails, sends too much or takes too long is passed over. No one can know a block's hash before the block is found, so every later entry came after that block. `GET /v1/bitcoin/beacons` serves them. Setting: `GRANTSTAMP_BITCOIN_SOURCES`. This is the first half of order proofs (0.7 design, Section 3).
- **Each upload commits to its files.** Each registration and each later upload logs one root over what it holds: for each file, its SHA-256, its whole image hash and every stored feature, each as a leaf with a salt of its own, and for each layer what grading uses from it. The registry keeps the secret seed that makes the salts, so it can later open any one leaf, and an opening shows nothing about the others, in that file or any other. A file may hold at most 262,144 features in one layer, the most a registration keeps. Files stored before 0.6.4 get their roots in one `stamp.roots` entry for each stamp, a few stamps at a time. This is the second half of order proofs. Openings reach checks in a later step.
- **The witness and mirror kits run only what their owners pinned.** A fork installs the files listed in its `requirements.txt`, each checked by hash. A release reaches a fork only when its owner takes it.
- **The hosted timer can start a workflow with a token of its own.** A target with `@NAME` at the end uses the token in the secret `NAME`. So the project's timer can start a witness in someone else's fork. The template now wakes on the hour and the half hour.

## 0.6.3 (2026-11-30)

A budget keeps the registry's database within its free plan. No protocol changes.

- **The registry rests instead of running out.** Neon's free plan gives the database 100 CU-hours a month, and stops it for the rest of the month when they are used up. Anyone sending one request every few minutes could get there, because each request keeps the database awake for 5 more minutes. Now the registry counts how long its database has been awake, from the start and the end of each use. It spends the month's budget evenly over the days left, and keeps back enough for the project's jobs. When today's share is spent, it rests. Then requests are let in only in the 3 minutes after each half hour, when the jobs run. A request turned away is turned away before its body is read. One let in must send all of its body first, and is asked again once it has. A request let in may begin to use the database for 30 seconds more, and one that has begun may finish, so nothing it writes is cut in two. Every other use is refused at the database itself: a request that waits before its first use, the sweep, and work left running in the background. Other requests are answered `503` with the time it opens again: JSON for the API, a page for a stamp link and an image for a badge, with the CORS headers a browser needs to read it. Pages, status and health checks keep working. While it rests, status and stats answer from the last snapshot, however old.
- **What it holds, tested.** A simulated month of a request every 2 minutes, with requests that wait before they use the database and one use that runs for 15 minutes each day, keeps the database awake 279 hours, within the budget of 300. The tests count that from when each use began and ended, apart from the registry's own count. In the simulation the jobs are never turned away.
- **The jobs wait for an opening, or leave the work to the next one.** In this repository, a backup run of the witness and mirror jobs waits for the next opening, and so does a run started by hand with "wait". A run from the timer that starts too late leaves the work to the next tick. So does a step that finds the registry closed: the command line now exits with code 75 when the registry rests, and the jobs take that as "next time". The daily witness waits too.
- **What it cannot do.** Someone sending a request every few minutes can still use up a day's share within a few hours of midnight UTC. Then the registry is open only those few minutes each half hour until the next day. That is better than a database stopped for the rest of the month. The count assumes the database never grows past `GRANTSTAMP_DB_CU`, so set the Neon compute's autoscaling maximum to it. Neon also wakes the database now and then for its own work, which the registry cannot see, so the budget stays well below the allowance. When the registry first starts with a budget, it cannot know what the month has used, so it assumes an even share so far.
- **Settings:** `GRANTSTAMP_DB_BUDGET_CU_HOURS` (75 a month), `GRANTSTAMP_DB_CU` (0.25), `GRANTSTAMP_TICK_MINUTES` (30, and it must divide a day) and `GRANTSTAMP_OPEN_MINUTES` (3). Set the budget to `0` for a database that is not counted by the hour. SQLite never rests. A value that is not a number, or is out of range, is reported, and the default or the nearest allowed value is used.
- `GET /v1/status` gains `resting`, the time the registry opens again while it rests. The status page and the home page show it.
- **Calls to servers that callers name have a total deadline.** An agent's key directory, a domain's verification file and an owner's webhook must answer in full within 10 seconds. After that the call is cancelled and its connection closed, so nothing is left running. A key directory must also be under 64 KB, and only the first 4 KB of a verification file is read. Before, each read had a time limit but the whole call did not, so a server that sent a byte at a time could hold a request for hours. An agent's key directory is also fetched off the main loop, so other requests do not wait for it.
- **A body is counted as it arrives,** against the 64 MB limit, also when the request did not say how long it is. Before, only a stated length was checked.
- A new generation of the check map is recorded in one step, so it is never left half recorded.

## 0.6.2 (2026-11-30)

The website's pages and its status page no longer keep the database awake. No protocol changes.

- **Status and stats come from a snapshot when there is no real work.** Every page of the website asks the registry for its status, for the build line at the bottom, and the status page asks every minute. Each of those requests used to read the database, so page views and an open status page kept it awake. Now status and stats read the database only within a minute of real work: an API, log or stamp page request, or the registry's start. Otherwise they answer from the newest snapshot that is under 45 minutes old and healthy. The sweep takes one during real work. With SQLite nothing changes, because a database file never sleeps.
- **Only real work runs the sweep:** API, log and stamp page requests. It runs in a worker thread, one at a time, so other requests do not wait for it. The registry's copy of the website, its files, robots.txt and health checks do not run it. Status and stats run it only when they have to read the database, because no healthy snapshot under 45 minutes old exists. With SQLite, every request but a health check runs it, as before.
- **The answers say how old they are.** `GET /v1/status` gains `database.checked`, when the registry last asked its database, and `GET /v1/stats` gains `counted`. While the database sleeps, `ok` and the log head can be up to 45 minutes old. A monitor can read `database.checked` to see how old they are. The status page shows it.
- **The Stamps page shows the newest stamps from the website's mirror,** refreshed every 30 minutes, so a visit does not wake the database. A search asks the registry itself.
- robots.txt asks crawlers to keep out of `/log/`, which is for witnesses and mirrors.
- The project's witnesses and mirrors now run every 30 minutes, on one timer, so the database wakes once for all of them.

## 0.6.1 (2026-11-30)

The registry lets its database sleep, and one erratum. No protocol or API changes.

- **Health checks no longer wake the database.** Every request ran a sweep of the database at most once a minute, health checks included. The host's health check and the uptime monitors kept the database awake about half the day. Neon's free plan counts compute by the hour and suspends a project that uses up its monthly allowance, and at that pace the registry would have run out near the end of each month. Other requests still run the sweep, so alerts and lapses go out with the next real request.
- **Erratum to Section 13 of the protocol.** The lower bound it gives for an entry's time does not hold: an anchor proves a checkpoint existed before a block, not that a later entry did not exist yet. No version 0.2 registry orders stamps across registries, so nothing depended on it. Version 0.7 replaces it with beacons.
- The anchor audit says "1 checkpoint" and "is", where it said "1 checkpoints" and "are".

## 0.6.0 (2026-11-29)

Owners keep their place in line. Protocol 0.2. The design, and how an independent review changed it, is in docs/design/0.6-place-in-line.md.

- **Move a stamp to another registry.** `grantstamp owner export` writes every stamp with its proofs. `grantstamp owner move --to URL` asks the stamp's registry for a move ticket and moves each stamp to the destination. The ticket is signed by the origin, lasts an hour, and names the destination, the owner's current key, and each stamp's policy and listing as they are now. The origin issues none while a proven recovery of the owner's key waits to take effect, or for 7 days after the current key cancels one. Nor does it issue one for a stamp in a case an arbiter is acting on. A ticket names the cases about a stamp that nobody has reviewed yet, and the destination keeps them with the stamp. The destination accepts only registries its operator lists as peers. It checks the ticket and every log proof with the keys it pinned for that peer, and the owner's claims with the owner's own keys there, never with keys the peer names. It applies the stamp's current policy, and takes each origin stamp once, ever. A stamp signed with a key you have since replaced moves only to a registry that knew that key as yours. Without a conflict the stamp is stored with its origin. With one, the stamp is not moved: a case is opened, so that a person decides with the proof in hand.
- **An anchor every hour.** While the log grows, the cosign job timestamps the newest cosigned checkpoint in Bitcoin with OpenTimestamps, once an hour. Each new anchor must extend the one before, checked from the log's own tiles. The job runs on its own and fails where it can be seen. The anchors are published at grantstamp.io/registry/anchors. `grantstamp audit --anchors` checks them against the current log.
- **Arbiters sign every notice and decision.** An arbiter keeps their own key. The registry holds only public keys, lists them in its descriptor and its log, and refuses a notice or decision that no arbiter signed. Each statement names the registry, the case and its stage, and is used once. A token has one spelling: one whose base64url is not canonical is refused. A statement is recorded as used in the same step that applies it. A decision restores only a stamp that a case suspended, never one its owner withdrew or the operator suspended. Every change of a stamp's status now records why. When a registry first starts on 0.6, a stamp that a case suspended before is marked as held by that case, once, so the case can still restore it. When a decision leaves a stamp suspended, the arbiter is told. The operator's own commands need a signed statement as soon as the log lists an arbiter.
- **Appeals.** The side that lost can appeal a decision once, within 30 days. The decision stays in effect until the appeal is decided. A stamp a case suspended keeps blocking conflicting registrations until every such case is final. A claimant's appeal is private: the case shows only its digest.
- **Identity that travels.** `grantstamp owner attestation` gets what the registry checked about who stands behind you, signed, for 90 days. A peer registry shows it as checked by the other registry, not by itself, and never counts it as proof of being a publisher.
- **A declared purpose unlocks only reading and decompiling, plus changes for accessibility.** Until now, a purpose the owner accepted unlocked any use. Under the `standard` policy, a caller who declared interoperability could port a build, and one who declared security research could patch it. No purpose now unlocks extracting, porting, redistributing or training. The registry lists the scopes in its descriptor under `purpose_uses` and announces the feature `purpose-scopes`. A decision says when a declared purpose does not cover the use, and an owner's alert names the purpose a caller declared.
  - What changes for existing policies: under `open`, a purpose no longer turns `train: ask` into allow. Under `modding-friendly`, extracting stays ask whatever the purpose. Custom policies that relied on a purpose for porting, extracting or changing now need licence tokens.
  - Receipts issued before this change can show `via: purpose` for uses that are now out of scope. A client older than 0.6 that checks through mirrors still applies the old rule on its own machine.

- **A refusal is signed.** When a registration conflicts with an earlier stamp, the answer carries a refusal signed with the registry's key. It names the refused owner, the earlier stamps it cites and why, and a digest of the files sent. The client saves it in `~/.grantstamp/refusals/`.
- **Owners' claims sign each upload.** The register and files claims now include `sent`, the digest of the upload exactly as sent, and the registry logs it. The client keeps every upload in `~/.grantstamp/bundles/`.
- **What first means** is defined in the protocol (Section 13): order in one log, and Bitcoin anchors across logs. In 0.6 a conflict across registries goes to a case. Ordering by the anchors comes in 0.7.
- The client keeps one owner account per registry, so one key can hold accounts at several.
- **Audit moved stamps with 0.6.** A client older than 0.6 reports problems when it audits a moved stamp, because the claims made at its first registry name the stamp's id there.
- **Jobs that hold a key, a token or a publishing credential install only tools pinned by hash** (`.github/*-requirements.txt`) and run grantstamp from the checkout, with `python -m grantstamp`. This covers both witness jobs, the anchor job, the website job, the release and the posting jobs. The release builds the packages in a job that holds no credential, and publishes them from another. The MCP publisher it downloads is checked against its published hash, and `server.json` uses the registry's current schema. Only the steps that push get the token. Still to do: the registry's container image installs its dependencies unpinned.
- The registry's stamp pages use plain ASCII.

## 0.5.0 (2026-11-29)

The story, told plainly, and the rules for running the project. No protocol or API changes.

- **A home page that tells the story:** why it matters, what others have done, the principles, how a check works, who has to be trusted for what, and where the project came from and goes next.
- **A new look, the register office.** Paper and ink. Violet marks only the owner. Each role keeps one colour in every drawing.
- **Docs grouped by what the reader came to do**, with two new pages: How a check works, and How trust works.
- **One place for status.** The status page says who runs each part today and what is not done yet. Other pages link to it.
- **How the project is run** (GOVERNANCE.md) and a **roadmap** (ROADMAP.md).
- **The GTA VI account is checked against its sources**, starting from Take-Two's notice in GitHub's public DMCA archive.
- **Claims match the code.** Two independent reviews removed claims that went further than the software. The limits they found are now on the status page.
- **No prices.** The pricing page is gone. The service runs on free plans.
- The README tells the same story. The current docs are plain ASCII. GitHub workflows that do not push use the Node 24 versions of their actions.

## 0.4.6 (2026-11-29)

Clients know the second witness, and the pages say what runs today. No code changes.

- **The pinned witness policy lists a second witness**, `second`, run from `grantstamp/grantstamp-witness`. The quorum is unchanged. Both witnesses are the project's own, so the second adds redundancy, not independence.
- **The pages say what runs today:** two witnesses that cosign every 5 minutes, two mirrors refreshed every 10 minutes, a Cloudflare Worker as the timer, and the check map published. They also say why two witnesses of the same operator prove no more than one.

## 0.4.5 (2026-11-29)

Mirrors and witnesses no longer depend on GitHub's scheduler. No protocol or API changes.

- **GitHub's scheduler is no longer the timer.** It skipped runs for hours at a time. The mirror and witness workflows now run when something starts them, and the operator picks what does.
- **`grantstamp trigger`** starts a mirror or witness workflow on GitHub: once, in a loop, or from the machine's cron with `--install`. It needs a token that can start that workflow and nothing else. The token is kept in a private file and never written into cron.
- **`grantstamp witness run`** keeps a witness going on one's own machine, with no GitHub at all.
- **`grantstamp mirror --every --serve`** keeps a mirror folder up to date and serves it.
- **A hosted timer** for Cloudflare Workers is in `integrations/join/timer/`.
- **Run a mirror or a witness** was rewritten. It says what each role does and needs, then gives two ways: fork `grantstamp-mirror` or `grantstamp-witness` on GitHub, or run everything on one's own machine.

## 0.4.4 (2026-11-29)

The check map survives a restart, and a kit for running a mirror or a witness. No protocol or API changes.

- **The same check map comes back after a restart.** A registry without a disk of its own lost its map files on every restart. It then built a new generation and added a `map.generation` entry to the log each time. It now writes the same generation again and logs nothing, when nothing changed. A registry started under 0.4.3 or earlier adds one or two last entries after the upgrade.
- **Run a mirror or a witness.** A new page walks through both, with two ready workflow files in `integrations/join/`. It also says what a registry's operator does when someone sends one.
- The witness and mirror jobs run more often, because GitHub skips many scheduled runs.

## 0.4.3 (2026-11-29)

One fix, and documentation that shows how 0.4 holds together. No protocol or API changes.

- **A mirror that cannot be reached is skipped.** `grantstamp check --via-hosts` stopped with an error when the first mirror was down or lacked a file. It now tries the next one, as it already did for a mirror that fails a check.
- **A forced check-map build waits.** `grantstamp admin build-map` now waits for a build that is running, where it used to do nothing.
- **Documentation.** A new page, "Mirrors and witnesses", publishes the 0.4 design. The architecture page is rewritten around who holds what, and says what runs on grantstamp.io today. There are five diagrams. Long paragraphs are split. Lists that showed as one block of text now show as lists.
- **Website.** The home page has a section on witnesses and mirrors. The security page is revised for 0.4.

## 0.4.2 (2026-11-28)

A log that anyone can serve and nobody can quietly change. See `docs/design/0.4-untrusted-nodes.md`.

- **Tiled transparency log.** The registry also publishes its log as an RFC 6962 Merkle tree in the C2SP formats: signed checkpoints at `/log/checkpoint`, tiles and entry bundles at `/log/tile/`, the log key and witness policy at `/v1/log/policy`. The 0.3 hash chain and `/v1/log/head` stay.
- **Witnesses.** The registry pushes checkpoints to C2SP witnesses (`GRANTSTAMP_WITNESS_POLICY`) and accepts cosignatures from scheduled witnesses at `/v1/log/cosign`. With a quorum set, `/log/checkpoint` serves only cosigned checkpoints. `grantstamp witness serve`, `witness cosign` and `witness submit` run a witness. A witness saves its state before any cosignature leaves it. An hourly GitHub witness is included (`.github/workflows/cosign.yml`).
- **Mirrors.** `grantstamp mirror` copies the log and the records of listed stamps into a folder any web host can serve, checking everything and fetching only what is new. `grantstamp audit --from` and `grantstamp log show --from` check a mirror without asking the registry. The website keeps an hourly mirror at `/registry/` and falls back to it while the registry sleeps.
- **Pinned log keys.** `grantstamp log pin` remembers a registry's log key and witnesses. A policy file in `src/grantstamp/logs/` pins it for every user of a release.
- **Unlisted stamps are no longer named in the public log.** From now on, a log entry about an unlisted stamp names it by the SHA-256 of its id. Entries made before 0.4 still name it.
- **Checks answered by untrusted hosts (experimental, off by default).** With `GRANTSTAMP_MAP=1` the registry publishes a check map: keyed tokens of every registered feature (exact hashes included), sorted in a Merkle tree, with small JSON files, all committed to by `map.generation` entries in the log. `POST /v1/tokens` makes tokens and counts every feature against the rate limit. Mirrors copy the current map, so every mirror can answer checks. `grantstamp check --via-hosts` verifies everything against the witnessed log and grades the evidence with the registry's own matching code. Image hashes, owners' procedures, publisher signatures and licence tokens still need the registry. `grantstamp admin build-map` and `rotate-map-key` manage it. A host's map counts only if it is the registry's current one, or was made in the last 2 hours. A client never accepts a log older than one it saw. Each host is tried on its own, and the registry is last.
- **Mirrored records are tied to the log.** A record must list exactly the log's entries for its stamp and its owner, and say what the latest entries say. Every key that signed a claim must be one the log recorded for the owner. The registry now keeps the payload behind each stamp entry and serves it with the proof, along with keys replaced by a recovery. An operator's edit to an owner is logged one field per entry.

## 0.3.1 (2026-11-27)

Accountability before ownership. See `docs/design/0.3-accountability.md`.

- **Owners must be on record, reachable and bound by the Terms before they can stamp.** `grantstamp owner sign-in` (formerly `owner verify-identity`, which still works) is a one-time LinkedIn sign-in. Stamps say what that establishes: "A LinkedIn sign-in stands behind this account. Identity not checked." The name from LinkedIn is held by the operator and not published. Stronger levels: checked by the operator (`grantstamp admin verify-identity`), or a code-signing certificate (`grantstamp owner publisher`); their names are published because they were checked. `grantstamp owner contact` sets the public contact shown on every stamp. `grantstamp owner create --accept-terms` and `grantstamp owner terms --accept` record acceptance of the Terms. `GRANTSTAMP_REQUIRE_IDENTITY=0` turns this off.
- **The registry no longer holds conflicting stamps.** A registration that conflicts with an earlier stamp is rejected with the earlier stamps, their owners and the files that matched listed. Owners can share content with `grantstamp register --shared` when every co-owner uses the same policy (the same action for every use and the same accepted purposes), and change that policy together: the change applies once every co-owner asks for it. An owner whose stamp was suspended after a case cannot register the same content again. The `conflict` status is no longer assigned.
- **Cases.** Only a notice issued by the operator (`grantstamp admin notice --sent-to ...`) starts a response window (14 days by default), and only a notice with a recorded address can lapse. The owner reads the claim with `grantstamp case` and answers with `grantstamp respond`. While a notice is open the stamp is "Under review" and agents ask instead of refusing. An unanswered notice, or a case upheld by the operator, suspends the stamp. The claim is shown to the owner only after a notice. Owners are alerted when a case is decided. New operator commands: `admin queue`, `admin export-owner`, `admin erase-identity`, `admin owner-edit`; `admin resolve` refuses to uphold a case before the owner was heard (`--without-notice`) and to change a decided case (`--reopen`, logged as a reopening).
- **Domain age.** The registry records when a proven domain was registered and shows it on the stamp page. A domain younger than 90 days (`GRANTSTAMP_DOMAIN_MIN_AGE_DAYS`) does not yet count. Free subdomains (github.io, eu.org and similar) are refused. New dependency for the server: `tldextract`.
- **Attestation protocol** (`spec/attestation.md`): exact, generic and procedural evidence. Owners can fingerprint with a procedure of their own: `grantstamp register --recipe NAME|FILE`, `grantstamp recipe list|show|test`. A recipe is a short, declarative list of steps that anyone can run safely. `GET /v1/recipes` lists the ones in use; the client, the MCP server and the hook run them before a check, within a time budget. Four standard recipes ship with the protocol.
- **Publisher signatures.** The registry verifies the Authenticode signature of each signed executable in a stamp and shows who published it. Publishers are compared exactly with names the owner has proven, never with the name the account chose. When a file's signer is not proven to be the stamp's owner, the stamp page says so and agents are told to ask; such files never block other owners, and a publisher who proves the signature can register over that stamp. `grantstamp owner publisher` lets an owner prove they hold a code-signing certificate (SHA-256 signatures), which records the identity level `publisher`. Revocation is checked against the issuer's signed revocation list, outside the request loop, with a time budget. New client dependencies: `asn1crypto`, `mscerts`. New settings: `GRANTSTAMP_CODESIGN_ROOTS`, `GRANTSTAMP_MAX_SIGNATURES`, `GRANTSTAMP_REVOCATION_BUDGET`.
- **What agents receive.** Guidance is in the registry's own wording and never contains owner-written text; titles, names, contacts and messages come in separate fields marked as data. Each match carries the owner's identity level and label, public contact and case status. A folder is judged by its strictest match. Receipts also name the owner, the identity level and the policy digest. The MCP tool returns a summary built on the same rules. Policy text fields are single-line with length limits, and links must be https.
- **Privacy.** Checks no longer send the folder's name or file names and paths. Saved licence tokens are sent only to the stamps they were issued for. Owners see callers under an id that differs per owner and changes daily. Events and alerts are deleted after 12 months (`GRANTSTAMP_RETENTION_DAYS`). Request logs are off. A case's claimant is named to the owner only with a notice and never in the public log.
- **Compatibility.** `GET /v1/status` lists the registry's `features` and `terms_version`. The client asks a registry for a dry run only when it offers one, so a 0.3 client no longer creates a duplicate stamp on a 0.2 registry.
- The Claude Code hook caches answers per registry and set of saved tokens, and never caches a failure. It now follows chained shell commands, `cd`, redirections, wildcards and folders, reads the scripts a command runs for file paths, checks files with a Grantstamp notice, and gives other text files a private exact-copy lookup (`GRANTSTAMP_HOOK_TEXT`).
- **Lost-key recovery.** `grantstamp owner recover` lets a new key take over an owner account once proven through a verified domain, the LinkedIn member on record, or the operator (`admin approve-recovery`), after a waiting period (`GRANTSTAMP_RECOVERY_DAYS`, 7) in which the current key is alerted and can cancel (`--cancel`).
- **Per-agent rate limits** for AI providers: `admin agent-limit`.
- **Salted log entries** about people: the salt is published while the data is public and deleted when it is erased, so a digest cannot confirm a guess afterwards.
- Every alert kind now reaches the owner's webhook, including those made by operator commands and by the registry's own sweep, each with its own wording.
- Owner names cannot read like the registry's labels ("Identity checked...", "Domain verified...").
- New settings for registries other than the hosted one: `GRANTSTAMP_TERMS_VERSION` (`none` turns acceptance off), `GRANTSTAMP_TERMS_URL`, `GRANTSTAMP_PRIVACY_URL`, `GRANTSTAMP_CASE_POLICY_URL`.
- Stamp page: "Domain verified" in place of "Verified owner"; "Owner not verified" now reads "No verified domain"; a stamp that is not active says so above its policy. Missing pages get a page, not JSON.
- New settings: `GRANTSTAMP_LINKEDIN_CLIENT_ID`, `GRANTSTAMP_LINKEDIN_CLIENT_SECRET`, `GRANTSTAMP_LINKEDIN_PRODUCT`, `GRANTSTAMP_LINKEDIN_VERSION`, `GRANTSTAMP_DOMAIN_MIN_AGE_DAYS`, `GRANTSTAMP_NOTICE_DAYS`, `GRANTSTAMP_RETENTION_DAYS`.
- The Terms, privacy notice and case policy are published on the website, versioned 2026-11-27.
- **Website.** A new design in one typeface (Archivo), built around the Grantstamp seal: a guilloche rosette in the home hero, a full navigation footer, a link-preview card, a home-screen icon and a `security.txt`. Stamp pages show the owner's policy as a schedule and a seal that changes with the stamp's state (registered, under review, suspended); README badges show an open case. The hero's live facts wait for a registry that is waking up. Keyboard focus, contrast and phone layouts were checked on every page, and motion stops for visitors who ask for less of it.

## 0.2.1 (2026-11-26)

Trust without trusting the registry:

- **Owner claims.** The client signs every registration, upload, policy change, listing change and withdrawal with the owner's key. The registry verifies, stores and publishes the claims at `GET /v1/stamps/{id}/proof`, so it cannot create or alter a stamp on its own. `grantstamp attest <stamp>` adds a claim to a stamp registered with 0.1.
- **Registration receipts.** `POST /v1/stamps` returns a receipt signed by the registry that names the log entry. The CLI saves it in `~/.grantstamp/receipts/`.
- **`grantstamp audit`.** Verifies the log chain and its signed head, compares the log with the public witness, and checks each stamp's claims, logged owner key and DNS record. Exits 1 on any problem.
- **Witness timestamps.** The daily witness job also timestamps each saved log head with OpenTimestamps.

Hardening:

- **Rate limits can no longer be dodged with a forged `X-Forwarded-For` header.** The registry reads the caller's address from the header its edge sets (`GRANTSTAMP_IP_HEADER`, `CF-Connecting-IP` on Render) or from the right-hand end of `X-Forwarded-For` (`GRANTSTAMP_PROXY_HOPS`). In 0.1 it trusted the left-hand entry, which the caller controls.
- **Fair-use ceilings** on stamps and stored fingerprint features (`GRANTSTAMP_QUOTA_*`): per owner (far lower before a domain is verified), for all unverified owners together, and for the registry as a whole. `grantstamp admin purge-stamp` frees the space a junk stamp took.
- Anonymous callers on IPv6 are rate-limited per /64, not per address.
- **Withdrawing a stamp deletes its fingerprints.** The stamp's record and log entries remain.
- `GET /v1/status` (version, build commit, database health and size, log head), `GET /v1/whoami`, and a `ratelimit-remaining` response header. Statistics are cached for 30 seconds.
- Registry: answer `HEAD` wherever `GET` is served, so uptime monitors and link checkers no longer get 405.
- The database upgrades itself: new columns are added on start.

Stamps:

- **Search**: `GET /v1/stamps?q=`, `grantstamp search`, and a search page on the website.
- **Unlisted stamps**: `grantstamp register --unlisted`, `grantstamp list` and `unlist`. Unlisted stamps still match checks and keep their page.
- **QR codes and badges**: `/s/{id}/qr.svg`, `/s/{id}/qr.png`, `/s/{id}/badge.svg`, `grantstamp qr`. The stamp page is redesigned and shows the owner's signature and log entries.

Website and documentation:

- New home page, and new pages for stamp search, security, pricing and status.
- Versioned documentation at `/docs/<version>/`, built by `scripts/build_site.py`, with new guides for owners, agents and verification.
- `bench/load_bench.py` and `bench/LOAD.md`: speed and storage measured with 3,000 registered files.

Changed:

- The registry's OpenAPI page moved from `/docs` to `/v1/docs`; `/docs/` now serves the documentation.
- `grantstamp-server` now depends on `segno` (QR codes).

## 0.1.2 (2026-11-26)

- Registry server: reconnects to Postgres after hosted databases (such as Neon) pause and close idle connections, and recovers after a failed statement instead of failing every later request. A new Postgres test kills the server's connection mid-run.
- Release workflow: a re-run after a partial upload skips files already on PyPI.
- Announce workflow: fixed a YAML error that failed it on every push.
- Archiving: Zenodo and citation metadata (`.zenodo.json`, `CITATION.cff`). Each GitHub release now gets a DOI.

## 0.1.0 (2026-11-26)

First public prototype.

- Two packages from one repository: `grantstamp` (client, CLI, MCP server, agent hook, website; Apache-2.0) and `grantstamp-server` (registry; AGPL-3.0-only). The client never depends on the server.

- Layered fingerprints: SHA-256, content-defined chunks, strings, symbols, code winnowing, image dHash, embedded markers, and signed `grantstamp.json` manifests.
- Registry server (FastAPI) on SQLite or Postgres. It supports owner keys and domain verification, stamps with per-use policies, checks graded in confidence bands, licensee tokens, signed receipts, a hash-chained transparency log, alerts and webhooks (JSON, Slack, Discord), disputes, rate limits with proof-of-work relief, and k-anonymity exact lookup.
- RFC 9421 HTTP Message Signatures (Ed25519) for owners and agents, with Web Bot Auth key-directory discovery.
- `grantstamp` command-line tool, MCP server, and Claude Code PreToolUse hook.
- Website with an in-browser file check that matches the Python features bit for bit.
- Benchmark: recompiled, stripped, patched, ported and decompiled variants all match high or exact. There were no medium-or-higher cross-matches between different source packages in a 400-binary sample.
