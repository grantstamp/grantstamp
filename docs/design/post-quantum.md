# Planning for quantum computers

Status: draft plan, written on 7 December 2026, and revised after an independent review the same day. The first step, hybrid root and list keys, is released in 0.7.1. Decisions still open are marked "Open".

A quantum computer large enough to run Shor's algorithm would break the public-key cryptography that Grantstamp uses today. None exists yet, and no one knows when one will. NIST plans to deprecate these algorithms after 2030 and to disallow them after 2035 (NIST IR 8547). This plan says what such a computer would break, what it would not, and what Grantstamp changes first.

## What would break

- **Every signature.** Grantstamp signs with Ed25519: the registry's checkpoints, its witnesses' cosignatures, refusals, map notices, owners' and publishers' statements, and arbiters' decisions. From a public key alone, such a computer could sign as that key. The list of registries and its root are signed with pairs of keys since 0.7.1.
- **The token key.** Blinded tokens use ristretto255. The token service publishes its public key, so that clients can check its answers. From that key, such a computer could work out the private key, and compute tokens without the service.

## What would not

- **Hashes and the log.** SHA-256, Merkle trees, tiles and the proofs that a log only grows rest on hashes alone. A quantum computer gains too little against them to matter.
- **Bitcoin anchors and beacons.** An anchor's OpenTimestamps proof is a chain of hashes into a Bitcoin block header, and a header's place rests on proof of work. A beacon is a block hash. Neither rests on a signature.
- **Each upload's commitment to its files.** It is made of hashes too.
- **Shamir's scheme.** It splits each file's record key in the sealed map. Fewer shares than the threshold say nothing about the key, whatever the computer. But the shares are sealed under tokens, which fall with the token key (below). And a token key split among registries in 0.9 would still fall through its public key.
- **Encryption at rest.** Private data is encrypted with AES-256-GCM, under keys derived from the seed of the registry's key. From the public key, a quantum computer would find the private scalar, not the seed. So keys derived from the seed stay secret. That is why no secret may ever be derived from the scalar, or from a Diffie-Hellman result.

## What stays true after that day

The past stays provable. Every hour the registry anchors its log to Bitcoin. Changing what an anchored log said would take a hash collision or a rewrite of Bitcoin's chain. So who was first, for every upload logged before that day, still holds after it.

The log also keeps old signatures useful. A statement that was logged and anchored before that day was signed before anyone could forge it. After that day, a signature that no anchor dates shows nothing, because anyone could have made it.

So the plan has two parts. Every key becomes a hybrid pair before that day: Ed25519 and a post-quantum signature, where both must verify. And an audit learns to rest on anchors alone for what came before that day.

## What the sealed map promises

The sealed map stays sealed against today's computers. Against a quantum computer the token key falls, as above. This is what that changes.

- **Still true.** A file's record opens only for someone who holds, or can guess, enough of the file's features. Tokens and seals come from those features. The token key adds a step that the token service does today, and nothing more.
- **Lost.** The token service's rate limit, and with it the protection of content that can be guessed. Someone who holds the key can test many guesses offline, such as a list of known files, and see which are registered. Each map generation's token key can be worked out from the public key logged with it. So an old map that someone kept can be tested offline too, with the files withdrawn since.
- **Still private.** What a client sent to the token service. Blinding multiplies by a random number, so a blinded request says nothing about its features, whatever the computer.
- **Which parts a check reads.** A check reads a map of up to 64 bundles, or 16,384 tokens, whole. A larger map is read only in the parts that a check needs. Once the token key falls, a host that noted which parts a check read could test guesses against them. The live registry's map is close to that size. Open: how a check reads a large map without showing that.
- **Mirrors change nothing.** A map is served to every check, so a map that mirrors did not copy would still be public.

So the docs say this plainly, and tokens are derived so that a post-quantum OPRF can be added beside the current one later. A token then comes from both outputs together, and holds while either function holds. No post-quantum OPRF is standardized yet. Open: which one, once there is one.

## The plan, by version

### 0.7: hybrid root and list keys, before the first root

The project's owner has not made the first root and list keys yet. They are the trust anchor that each release ships. If a release ships an Ed25519 root, moving to another algorithm later takes a new root signed by the old one. After that day, anyone could forge that signature for a root of their own, and every client that had not moved yet would follow it. So the first root is hybrid from the start, and so is every list key. The owner makes the keys once this ships, not before.

- **Each key is a pair.** An Ed25519 key and an ML-DSA-65 key (FIPS 204), in one entry of the root, with one key id over both. The ML-DSA key is a JSON Web Key of type AKP, as RFC 9964 defines.
- **Each signature is a pair.** Both halves sign the same document, with a label that says what it is for. The ML-DSA half passes the label as its context. A key counts toward its threshold only when both halves verify. An Ed25519 key alone does not count, in a root or for a list.
- **Why ML-DSA-65.** The cryptography library that the client already uses has it, from version 48. A signature is 3,309 bytes and a public key 1,952 bytes. That costs nothing in a document signed a few times a year. Its security level 3 gives margin for keys meant to last decades. SLH-DSA (FIPS 205) rests on hashes alone, which is safer still, but that library does not offer it yet. Open: SLH-DSA instead, once it does.
- **Older copies of the library.** A copy older than version 48, or one built on an OpenSSL without ML-DSA, cannot check a pair. Such a client says so and accepts no root and no list. Everything else it does works as before, so the client's lowest version of the library stays where it is.
- **Making the keys.** `grantstamp registries keygen` makes both halves at once, offline, in one file that names the pair. `grantstamp registries sign` signs with both, and refuses a file whose halves are not the pair it names.
- **Keys that would weaken a pair.** A root may not name an Ed25519 key of small order, under which anyone can sign, or a key with its private part.

### 0.8: checkpoints and owners' keys

- **Checkpoints signed twice.** The registry adds an ML-DSA-44 signature line to each checkpoint. It uses the C2SP format for ML-DSA-44 cosignatures, which commits to the signer's name. A client from before 0.8 ignores a line from a key it does not know. But it refuses a checkpoint over 64 KiB, and each ML-DSA-44 line takes about 3.3 KB. So about 18 such lines fit, which is room for a registry and its witnesses. The list names each registry's ML-DSA-44 key. Open: the exact line, which follows C2SP.
- **Owners may commit to a post-quantum key.** An owner's record can hold the hash of a post-quantum public key they will use later, and the log anchors it within the hour. After that day, a key whose hash an anchor dates from before it can be trusted, where a new Ed25519 signature cannot. 0.8 already lets a stamp move after its owner replaced a key, so this joins that work.
- **Tokens from more than one function.** Registering without being read sends owners through the blinded function too. Both kinds of token are derived with room for a second function, as above.

### 0.9: witnesses

- **Witnesses cosign twice.** The witness kit cosigns each checkpoint with Ed25519 and with ML-DSA-44, in the C2SP format. Clients require both kinds from the outside witnesses that the list names.
- **The split token key.** The threshold OPRF of 0.9 is designed with the second function in mind.

### 1.0: before the protocol freezes

- **Every signed format names its algorithm,** so that a later change needs no new format. Where a format allows more than one signature, as signed notes do, a client ignores lines it does not know and requires the ones its policy names.
- **An audit that rests on anchors.** For history before a given day, an audit can rest on Bitcoin anchors alone and set signatures aside. That is how the past is checked after that day.
- **Owners' and arbiters' keys** become hybrid pairs too.
- **The outside security review** covers this plan.

## The connection

The registry is served through Cloudflare, which has been in front of Render since 8 December 2026. The website is served from GitHub Pages. Whether a visitor's connection uses post-quantum key exchange depends on them. Cloudflare offers it by default to clients that support it. What a check sends to the token service is blinded either way. What the user's own registry is sent, such as image hashes, is protected only by the connection. Someone who records that traffic today could read it once the key exchange falls. Open: confirm that both hosts offer X25519MLKEM768, and what to do if one does not.

## Not planned

- **Keeping the sealed map from mirrors.** As above, a map is served to every check anyway.
- **Post-quantum signatures alone.** A hybrid pair holds while either half holds. ML-DSA is young next to Ed25519, so Ed25519 stays.
