# 3. Architecture

Grantstamp is built so that nobody has to trust a server.

Owners sign their own stamps. The registry puts them in order in a public log and signs it. Witnesses cosign that log. Mirrors copy it. An agent can read from any of them and check every byte.

![Who holds what: owners sign stamps, the registry orders them in a signed log, witnesses cosign it, mirrors copy it, and an agent verifies everything.](img/network.svg)

## Who does what

| Role | Run by | Holds | Trusted for |
| --- | --- | --- | --- |
| Owner | Each owner | Their own signing key | Their own claims |
| Registry | The project | All records, private data, the log key | Putting writes in order. A lie is caught by the witnesses. |
| Witnesses | The project today (two GitHub jobs), then others | The last log head they cosigned | Not helping the registry show two histories |
| Mirrors | Anyone | Copies of the log, the public records and the check map | Nothing, except being reachable |
| Agent, or any reader | Everyone | The log's public key and the list of witnesses | Itself |

Three things follow from this.

- **The registry cannot forge a stamp.** It does not hold the owner's key.
- **The registry cannot rewrite history.** Witnesses cosign a log only when it extends the one they saw before.
- **A mirror cannot change, hide or add anything.** Every file it serves must hash up to the signed log. A mirror has one power left: silence.

The full design, with what each party could try and what catches it, is in [Mirrors and witnesses](design/0.4-untrusted-nodes.md).

## What runs today

The design lets anyone run a witness or a mirror. Who runs each part today, and what is not done yet, is kept in one place: the [status page](https://grantstamp.io/status.html).

## The software

One Python package holds the client. A second holds the registry server. The website is static.

![The software and where it runs: the command line tool on the owner's machine, the MCP server, hook and check page on the agent's machine, the registry's parts, and the witnesses, mirrors and owner's channel outside it.](img/software.svg)

| Component | Code | Runs where | Talks to |
| --- | --- | --- | --- |
| Fingerprint engine | `src/grantstamp/fingerprint/` | wherever the content is | nothing (offline) |
| CLI | `src/grantstamp/cli.py` | owner and agent machines | registry, mirrors |
| MCP server | `src/grantstamp/mcp_server.py` | agent's machine, started by the AI client | registry |
| Claude Code hook | `src/grantstamp/hook.py` | agent's machine, started by Claude Code | registry |
| Log and proofs | `src/grantstamp/tlog.py`, `note.py` | every machine that verifies | nothing (offline) |
| Mirror | `src/grantstamp/mirror.py` | any machine, then any static web host | registry, or another mirror |
| Witness | `src/grantstamp/witness.py` | a scheduled job or a small server | registry |
| Registry API | `server/src/grantstamp_server/app.py` (AGPL-3.0) | your server (Render, VPS, Docker) | database, webhooks, DNS over HTTPS |
| Matching | `grantstamp_server/matching.py` | registry | database |
| Log tree | `grantstamp_server/logtree.py` | registry | database, witnesses |
| Check map | `grantstamp_server/nodemap.py`, `nodecheck.py` | registry builds it, clients read it | mirrors |
| Storage | `grantstamp_server/db.py`, `store.py` | registry | SQLite (default) or PostgreSQL |
| Website | `src/grantstamp/site/` | GitHub Pages, and the registry itself | registry API |

## A check at the registry

This is the usual path. `POST /v1/check` does these steps in order.

1. **Authenticate.** The caller is anonymous, or signs as an agent or an owner. Unknown keys can be found through `Signature-Agent`.
2. **Rate-limit** by caller class. Anonymous callers can add quota with a proof-of-work header.
3. **Parse** the bundle and drop background features: common runtime strings and chunks.
4. **Look up** exact SHA-256 hashes, and each similarity layer's hashes in the inverted index.
5. **Suppress** features shared by three or more different owners.
6. **Grade** each pair of query file and registered file. Aggregate per stamp. Apply marker and manifest claims.
7. **Apply the policy.** For medium and above, evaluate the owner's policy for the use, purpose and licence tokens. Medium turns deny into ask.
8. **Record** events and raise alerts for matches and probing. Webhooks go out in the background.
9. **Answer** with the bands, decisions, guidance text and a receipt signed by the registry.

## A check through a mirror

This path is experimental and off by default. It lets a mirror answer a check without being trusted, and without learning the file's fingerprints. While a map is small, a check fetches all of it, so the mirror cannot tell which parts the check needed. From a larger map it fetches only those parts, and the mirror sees which.

![A check through a mirror in five steps: get the log checkpoint, get the check map's notice, ask the token service for tokens, get the map pieces, then grade the evidence locally.](img/check-through-mirrors.svg)

- The mirror holds a **check map**: keyed tokens of every registered feature, sorted in a Merkle tree that the log commits to. From 0.7 each token's entry is sealed, and so are the records of files and stamps. They open only for a check that holds enough of a file to match it ([the sealed map](design/0.7-sealed-map.md)).
- Only the registry's **token service** can turn a file's features into tokens. It counts every one against a rate limit. From 0.7 a client can send its features blinded, so the service never sees them, and each answer carries a proof that the key the registry signed and logged made it.
- A token that is in the map is a match. A token that falls inside a piece of the map without being in it is **proven absent**. So a mirror cannot hide a match.
- The agent grades the evidence with the registry's own matching code.

A mirror that fails any check, lacks a file or does not answer is skipped. The registry is the last resort.

One limit remains. The token service runs at the registry, so a check through mirrors still needs the registry awake. Auditing a mirror does not: `grantstamp audit --from <mirror>` works with the registry switched off.

## Data model

- **owners**: name, contact, URL, status, webhook.
- **keys**: Ed25519 JWKs by RFC 7638 thumbprint (`kid`), each belonging to an owner or an agent.
- **domains**: challenge, method (dns or https), verification time and the date the domain was registered.
- **identities**: who stands behind an owner, the level at which it was checked, and when.
- **agents**: name, URL, trust (registered, trusted or blocked).
- **stamps**: title, version, kind, policy (JSON), status, whether the stamp is exclusive or shared, file count and bundle digest. Status is active, suspended or withdrawn. Stamps from before 0.3 may be in conflict.
- **files**: place in its upload (no path since 0.6.7), size, kind, SHA-256, per-layer sampling rate and kept count, dHash, and the signer the registrant's client reported. From 0.7.2, whether it is a third-party file, the arbiter statement that confirmed its origin, and the key a signed-only file counts for. From 0.7.10, whether its owner let go of it.
- **shipped** (0.7.9): the hashes of files that a stamp's owner ships and does not claim. From 0.7.10 also of those that the stamp let go of, and by which statement.
- **lists** (0.7.10): for each owner and file, how many of the owner's stamps list it so, and whether others are told of it, which changes once a week.
- **disclaimers** (0.7.10): what owners signed about files that a stamp lets go of, with the salt of each statement's digest. **barred**: the hashes of what an owner took out of a stamp while a case held it, so that the same account does not register them again. **questions**: the hashes of files that an owner claims and others list as not theirs, and when the owner was asked about each.
- **recipes**: fingerprint procedures that owners published.
- **feats**: an inverted index `(layer, h, file_id)`, with hashes stored as signed 64-bit integers.
- **events**: every match, with the caller as an id that differs per owner and changes daily. The same caller, stamp, band and decision within one hour is one row, with the number of checks (0.7.8). Deleted after 12 months, or before when there are very many: the oldest go first, of the owners who have most.
- **alerts**: match, probing, co-owner, prose-overlap, overlap, policy-proposed, signed-only, in-dispute, key-contested, asked, dispute, notice and lapsed alerts. Deleted after 12 months.
- **codesign_keys** (0.7.2): the code-signing keys each owner proved, by the SHA-256 of the public key. **codesign_pins**: keys whose holder the operator decided. **origin_statements**: arbiters' statements about the origin of exact files.
- **log**: the transparency log. Each entry holds a digest, never the data itself. The same entries form a hash chain (0.3) and the leaves of a Merkle tree (0.4).
- **log_cosigs**: the witnesses' cosignatures on log heads.
- **revocations**: revoked licence-token ids.
- **disputes**: cases, notices and answers.

## Security boundaries

- **Content never crosses the network.** Only digests do.
- **No LLM in the registry path.** Matching, policy decisions, signing and storage are deterministic. LLMs may help with support and documentation. They never read or decide cases, and never get access to the fingerprint store or keys.
- **Fingerprints are write-only from outside.** No endpoint returns them. Exact hashes can be range-queried by prefix, which reveals only that some registered file has that hash.
- **Every write is signed.** Owners sign with their key. The registry verifies the signature, the timestamp window, the nonce (replay protection) and the body digest.
- **Every stamp carries its owner's claim.** The client signs a claim over the title, version, policy and file hashes. The registry stores and publishes it. So the registry cannot create or change a stamp on its own, and anyone can check that with `grantstamp audit`.
- **Mirrors hold no private data and no fingerprints.** They hold the log, the public records of listed stamps, and keyed tokens.
- **Outbound requests are SSRF-guarded.** Webhooks, domain checks and agent key directories must be https and resolve to public addresses. Dev mode relaxes this.
- **Registry key.** It signs receipts, log heads and webhooks, and from 0.6.7 it seals private data at rest. It is generated on first start and stored in the database, or provided as `GRANTSTAMP_REGISTRY_KEY` (PEM) so it survives database resets. Only the second keeps it out of the database, so that a copy of the database cannot open what is sealed. A registry that keeps it in the database, or holds a copy of it there, says so in its log at every start. `grantstamp admin drop-stored-key` removes the copy.

## Scaling path

| Stage | Change |
| --- | --- |
| Prototype (now) | 1 registry instance, SQLite or PostgreSQL, in-memory rate limits, and a cache in front. The log is a Merkle tree served as static tiles, so reads can already move to mirrors. Measured with 3,000 registered files on a 2-CPU machine: 12 ms median check, about 65 checks a second, about 76 KB of database per executable ([bench/LOAD.md](../bench/LOAD.md)). |
| More readers | More mirrors on static hosts and CDNs. The token service on an always-on host, apart from the registry. |
| Thousands of stamps | PostgreSQL, a connection pool, Redis rate limits |
| Millions of files | Fixed-size sketches per file in place of one index row per feature. Tables partitioned by hash. Batch upload via object storage. Check maps built incrementally. |
| Billions of files | Move the `feats` index to a key-value store such as ScyllaDB or RocksDB, sharded by hash prefix |
| Function-level similarity | Add an approximate-nearest-neighbour index such as pgvector or FAISS for code embeddings |
| Speed | Port the fingerprint core to Rust with the same protocol constants. Ship it as a wheel, and as WebAssembly for the browser. |
