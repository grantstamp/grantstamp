# Verify a stamp yourself

A registry that records who owns what must not be able to change its own records quietly. Grantstamp is built so that you can check a stamp, and the registry's whole history, without taking the registry's word for anything.

## The one command

```bash
pip install grantstamp
grantstamp audit stamp_m6q21daksxa188bx
```

```
log: OK, 12 entries chain to the signed head 0645dbb439050e21...
witness: 3 of 3 saved heads are still in the log (saved 2026-11-26 to 2026-11-28)
stamp_m6q21daksxa188bx "Grantstamp 0.1.0" by The Grantstamp Authors: OK, signed by the owner (1 claims)
  grantstamp.io: DNS record names the owner's key
```

The command exits with status 1 if anything fails, so it can run in CI. `--json` prints the full report.

## From any mirror

From version 0.4, the log is also a Merkle tree in the standard transparency-log format ([C2SP tlog-tiles](https://c2sp.org/tlog-tiles)). Any web host can serve a copy. You do not have to trust the copy, because the audit checks it:

```bash
grantstamp log pin                      # once: remember the registry's log key and witnesses
grantstamp audit --from https://grantstamp.io/registry stamp_m6q21daksxa188bx
```

The audit then checks four things:

1. The checkpoint (the tree size and root) carries the pinned key's signature.
2. Enough witnesses have cosigned it. Each witness cosigns only a history that extends the one it saw before.
3. Every tile and entry adds up to that root.
4. The history extends the one this computer saw last time. A copy that is behind, or that tells a different story, fails.

Each stamp's record must then match the log. It must list exactly the log's entries for the stamp and its owner. Its owner, title, policy, status and listing must be what the latest entries say. Every key that signed a claim must be one the log recorded for the owner. The registry itself is never asked.

`--max-age 7200` also refuses a checkpoint that no witness quorum has cosigned in the last two hours. That stops a copy from showing an old view. It needs witnesses: with a policy that has none, the audit says so instead of pretending to check.

To keep a copy of your own:

```bash
grantstamp mirror https://registry.grantstamp.io/log ./grantstamp-mirror
```

Run it again to update. It fetches only what is new, and checks everything before it writes. Serve the folder with any static host. To run a witness, see [Run a mirror or a witness](join.md).

## What it checks, and what each check rules out

**1. The log chains.** Every registration, policy change, withdrawal and case decision is an entry in an append-only log. Each entry includes the hash of the one before it, and the registry signs the newest hash (the *head*). The audit downloads the log and recomputes every hash.

*Rules out:* an entry edited or removed in the middle, unless everything after it is recomputed too.

**2. The witness still agrees.** Recomputing the chain is not hard for whoever runs the registry. So every day a job outside the registry saves the signed head to the [public repository](https://github.com/grantstamp/grantstamp/tree/main/witness), and OpenTimestamps anchors that file to Bitcoin. The audit checks that every saved head is still in today's log at the same position.

*Rules out:* rewriting or truncating history after it has been witnessed. Anyone can keep their own witness file too: `curl https://registry.grantstamp.io/v1/log/head >> my-heads.jsonl`, then `grantstamp audit --witness my-heads.jsonl`.

**3. The owner signed the stamp.** When an owner registers, changes a policy, lists, unlists or withdraws, the client signs a small statement called a *claim* with the owner's key. The registry stores the claims and publishes them at `/v1/stamps/{id}/proof`. The audit verifies each signature and compares the signed title, version, policy and listing with what the registry shows now. When an owner lets go of files of a stamp, they sign that too (0.7.10). The log records each such statement and how many files it is about, and the audit compares both with what the stamp shows. Since it has read the whole log, it also finds an entry about the stamp that the registry leaves out. A cache on the way can hold an older copy for a while. So the audit reads the stamp's record and proof again, past any cache, before it says that something is wrong. Then it reads what everybody is shown once more, which has to be right too. Else a registry could tell the truth to an audit alone. It waits about a minute at most for a cache, for each stamp that needs it. A mirror reads past caches too before it says that something is wrong, and keeps what it finds there. Whether everybody is shown the same is for an audit to say. A record can also be newer than the last checkpoint that enough witnesses signed, for up to half an hour. The mirror says how many are, and copies them on its next run (0.7.10).

*Rules out:* the registry inventing a stamp, renaming one, loosening or tightening a policy, saying that an owner let go of files, or withdrawing a stamp on its own. It would need the owner's private key. It also rules out that a registry hides what its own log records of a stamp.

**4. The key is the owner's.** The owner's public key was written to the log when the owner was created, and the DNS record that verified the owner's domain contains that key's id: `_grantstamp.example.com TXT "grantstamp-verify=own_...:<key id>"`. The audit looks the record up through two public DNS resolvers.

*Rules out:* the registry swapping in a key of its own for an owner with a verified domain. The record lives in the owner's DNS, which the registry does not control.

## Check an order proof

From 0.7, a check against every registry can show that one stamp's claim on a file came before another registry's upload of the same bytes. It can save each proof it rests on:

```bash
grantstamp registries update
grantstamp check ./build --registries --proofs ./proofs
```

Until the project makes its first root, `grantstamp registries update` needs a root given with `--root`.

Anyone can check a proof again later, from the two logs:

```bash
pip install grantstamp-server         # an audit grades maps with the code checks run
grantstamp audit --order ./proofs/order-<hash>-<earlier host>-<later host>-<tag>.json
```

A proof is a JSON document of about 25 KB. It carries what hosts may drop:

- the evidence that a check could find the first claim in its registry's map
- the Bitcoin anchor of a checkpoint in which that map was current
- each registry's map entry for the file at the proof's checkpoint
- each file, opened under its upload's commitment
- each later stamp's first upload, and the beacon before it
- the Bitcoin headers in between

The audit reads both logs again through their mirrors, under the policies the signed list pins, and checks every rule again. It asks each token service again, blinded. A log that no longer holds the proof's checkpoint showed two histories, and the audit says so. So does a place that shows another history. Where the audit cannot tell, because no place serves the tiles to read a log back to a checkpoint some place shows, it does not pass.

*Rules out:* a registry dating its own upload earlier, or hiding an earlier upload of its own. Order rests on Bitcoin blocks and on hash links that anyone can check, not on a registry's clock. The full rules are in [Order proofs](design/0.7-order-proofs.md).

## What the audit cannot tell you

- **That the owner really owns the content.** A stamp is the owner's claim. The identity on record, the domain and any publisher signature show who is making it. The registry refuses conflicting stamps, and a case decides between competing claimants. See [Who can stamp, and conflicts](accountability.md).
- **That fingerprints were not removed.** The registry never publishes fingerprints, so nobody outside can count them. An owner can check their own stamp at any time with `grantstamp check` on their own build.
- **Anything about stamps registered before 0.2**, until their owner adds a signature with `grantstamp attest <stamp>`. The audit says so for each one.
- **That the registry answered a check honestly.** Each answer carries a receipt signed by the registry, so a wrong answer is evidence you can keep and show.
- **That hosts served the map an order proof dates from.** The proof shows that a check could find the claim in that map, not that hosts served the rest of it.

## Doing it by hand

Everything the command uses is public.

| What | Where |
| --- | --- |
| Log entries | `GET /v1/log?after=0&limit=5000` |
| Signed head | `GET /v1/log/head` |
| Registry keys | `GET /.well-known/grantstamp` (`jwks`) |
| Witness | [`witness/heads.jsonl`](https://github.com/grantstamp/grantstamp/blob/main/witness/heads.jsonl) and `witness/ots/` |
| A stamp's claims, owner keys and DNS records | `GET /v1/stamps/{id}/proof` |

An entry's hash is `SHA-256` of the canonical JSON of `{seq, ts, kind, subject, digest, prev}` (keys sorted, no spaces). The first entry's `prev` is 64 zeros.

A claim is a compact JWS signed with EdDSA, with the header `{"alg": "EdDSA", "typ": "grantstamp-claim+jws", "kid": "<key id>"}`. The key id is the RFC 7638 thumbprint of the owner's public key. The payloads are:

| `act` | Fields |
| --- | --- |
| `register` | `title`, `version`, `policy`, `files`, `n`, `listed`, `exclusive`, `sent` |
| `files` | `stamp`, `files`, `n`, `sent` |
| `policy` | `stamp`, `policy` |
| `listing` | `stamp`, `listed` |
| `withdraw` | `stamp` |
| `attest` | `stamp`, `title`, `version`, `policy`, `n` |

`policy` is `sha256:` plus the SHA-256 of the canonical JSON of the policy as published. `files` is `sha256:` plus the SHA-256 of the upload's file hashes, lower-case, sorted and joined with newlines. From release 0.7.10, an upload also holds a random salt, which comes before the hashes there, and which `sent` covers too. Only the owner and the registry see it, so these digests confirm no guess at the files. Every payload also has `iat`.

## For owners

- Keep the receipt the registry returns when you register. It is saved in `~/.grantstamp/receipts/` and names the log entry for your stamp.
- If you registered with version 0.1, run `grantstamp attest <stamp>` once.
- If your key is lost, recover the account with `grantstamp owner recover` (see the owner guide). If it was stolen, write to security@grantstamp.io as well, so the operator can watch for misuse during the waiting period.
