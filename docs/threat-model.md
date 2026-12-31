# Threat model

Assets:

- the integrity of claims (who owns what)
- owners' fingerprints, which stay server-side
- the privacy of people checking
- the registry's signing key
- availability.

| Threat | Attack | What limits it today | Planned |
| --- | --- | --- | --- |
| Oracle / probing | edit a file and re-check until it stops matching | coarse bands and no scores for anonymous callers<br>low bands hidden<br>rate limits<br>proof-of-work relief only<br>probing alerts after 5 near-misses per hour<br>fingerprints never served | randomised responses near thresholds<br>per-stamp query budgets |
| Fingerprint evasion | rewrite strings, re-encode assets, obfuscate | several independent layers<br>markers<br>benchmark tracks robustness | function-level embeddings<br>asset perceptual hashes for audio and meshes |
| Griefing checks with a near copy | register a near copy of someone's file with a stricter policy, so that checks of the original ask | from 0.7.7 the near copy is listed, not refused, and checks take the strictest decision<br>its owner is told at once when the registry finds it high, and can open a case<br>a claim with no origin asks, and never denies<br>an excerpt, or a copy padded with new text, registers the same way | order proofs for near copies (0.7.11)<br>an alert when a stamp found only at medium makes checks of an owner's files ask |
| False ownership claim | register someone else's popular build | owners must be on record<br>a registration that overlaps an existing stamp at high or exact is refused, from 0.7.7 only over a copy of one of its files<br>from 0.7.7, one that overlaps it at high with no copy is stored, listed and its earlier owner told<br>from 0.7.5, one that overlaps it only through prose, alone or with a marker, is stored, listed and its earlier owner told<br>from 0.7.2, a claim that shows no origin can only ask: deny needs a file signed with a key the owner proved, or an arbiter's confirmation of the exact file<br>cases, notices and suspensions<br>transparency log<br>fair-use ceilings per owner | store-publisher proof<br>package attestations<br>third-party identity verification<br>delegated keys<br>a rule for near copies that reads both files alone, the same way whichever is new<br>a layer of code that keeps names, for that rule<br>a rule for an earlier owner's versions, dated by when each file was registered, so a version someone else stamped first does not refuse its owner |
| Claiming third-party components | register a game that bundles common runtimes | default excludes<br>files signed with a key the owner has not proven carry no claim<br>from 0.7.9, the owner is asked about files that name someone else, are parts of an engine or lie in a folder for others' code<br>a file in question is claimed only when they say that it is theirs<br>from 0.7.10, an owner who claims a file is asked when others say that it is not theirs, and can let go of it<br>without origin, a claim can only ask<br>background lists | NIST's list of known files as one more hint<br>engine and runtime background packs |
| Griefing with markers | paste another owner's marker into unrelated files | a marker alone gives medium (which becomes ask, not deny)<br>high needs corroborating evidence<br>at registration, a file with an earlier stamp's marker refuses the upload that holds it when anything else there matches, as in 0.7.6, and only that upload's sender can put it there | signed markers bound to build hashes |
| Signature forgery or replay | forge owner requests<br>replay a captured request | Ed25519 RFC 9421 signatures over method, authority, path, query and body digest<br>5-minute window<br>nonce cache | key rotation API<br>hardware-key support |
| Key compromise (owner) | stolen `owner.key` | operator can suspend<br>transparency log shows every change<br>a lost key is replaced through a verified domain, the LinkedIn member on record or the operator, after a waiting period in which the current key is alerted and can cancel | owner-driven rotation<br>multiple keys per owner |
| Key compromise (registry) | forged receipts | key held in an environment variable<br>JWKS published<br>daily witness of log heads<br>log heads cosigned by a witness the registry's host cannot sign for | key rotation with overlapping validity<br>witnesses run by other parties |
| History rewrite | operator edits past registrations | hash-chained log<br>signed heads<br>daily copy of the log head in Git, timestamped with OpenTimestamps<br>`grantstamp audit` compares the log with the witness<br>from 0.4, a Merkle tree log that witnesses cosign only when it extends what they saw<br>from 0.6, the newest cosigned checkpoint anchored in Bitcoin every hour | witnesses run by other parties, with a quorum |
| Operator alters or invents a stamp | the registry changes a title or policy, or registers content under an owner's name | owner claims: every registration and change is signed by the owner's key and published at `/v1/stamps/{id}/proof`<br>the DNS verification record names that key<br>`grantstamp audit` checks both | claims required for every stamp<br>fingerprint-set commitments an owner can verify |
| Storage exhaustion | fill the database with junk stamps | ceilings on stamps and stored features per owner, far lower before a domain is verified<br>files and stamps count too (0.7.8)<br>one shared pool for all unverified owners, so many throwaway accounts gain nothing<br>limits by the day on what is never deleted: log entries, claims, accounts and cases, for each account, each address and all together, with half of what many share for those who add little (0.7.8)<br>repeated checks are counted, not stored again, and their history has a size of its own (0.7.8)<br>the evidence of maps counts as its owner's, and the oldest goes first (0.7.8)<br>a ceiling for the whole registry, and one for the database's real size, past which checks still go on (0.7.8)<br>withdrawing deletes fingerprints<br>the operator can purge a stamp | per-registry capacity alarms |
| SSRF via webhooks or verification | point a webhook at internal addresses | https only<br>DNS resolution must be public<br>no redirects | egress proxy |
| Query privacy | learn what a user is working on | digests, sizes and file types only, never file or folder names<br>callers shown to owners under an id that differs per owner and changes daily, from a key deleted after two days<br>query bundles not stored<br>events deleted after 12 months<br>licence tokens sent only to the stamps they cover<br>k-anonymity exact lookup<br>from 0.7, blinded tokens: the token service learns nothing about the features it is sent | private set intersection for exact hashes |
| Denial of service | flood checks | per-caller token buckets keyed on an address the caller cannot forge (the edge's own header, or the right-hand end of `X-Forwarded-For`)<br>body size limit<br>limits on the cost and the memory of one request (0.7.8)<br>proof-of-work<br>cached status and statistics<br>since 8 December 2026, a cache in front that serves the log and the map and limits API calls per address | more rules at the edge<br>more than one instance<br>signed-agent priority lanes |
| Abuse of guidance | trick agents into refusing legitimate work | policies with accepted purposes<br>licence tokens<br>medium becomes ask<br>owner self-check allowed | provider-side appeal flows |

Out of scope: a fully offline attacker who never checks. Grantstamp raises cost and shortens the owner's response time for cooperating ecosystems. It does not make content uncrackable.

## Added in 0.4

Version 0.4 lets anyone serve the registry's data. A host that serves it is trusted for nothing. The full list of what a host could try is in [Mirrors and witnesses](design/0.4-untrusted-nodes.md).

| Attack | What stops or limits it | What remains |
| --- | --- | --- |
| A mirror changes a record or a policy | The hash no longer matches the log, or the owner's signature fails | Nothing |
| A mirror hides or adds a match | The map piece no longer hashes to the root the log committed to | Nothing |
| A mirror serves an old copy | The token service names the current map<br>a client never accepts a log older than one it saw<br>old cosignatures are refused | Answers up to 2 hours old |
| A mirror goes silent or slow | The client tries the next mirror, then the registry | Slower checks |
| A mirror tries to read the data | It holds keyed tokens. Only the token service can make them, and it counts every one. From 0.7 everything else in the map is sealed: a file's stamp, owner and policy open only for someone who holds enough of the file. | It can see which parts of a large map a client fetches, how many entries, files and stamps a map has, and what changed between two maps of one week |
| The registry shows different histories to different people | Witnesses cosign only a history that extends what they saw | Today both cosigning witnesses are the project's own, so one takeover of its GitHub organisation reaches both. An independent witness, required by the quorum, is needed. |
| The token service is down | Checks at the registry and audits of mirrors do not need it | Checks through mirrors stop |

## Added in 0.3

| Attack | What stops or limits it | What remains |
| --- | --- | --- |
| Stamp someone else's content first | An identity on record and a public contact are required<br>from 0.7.2, without origin the stamp cannot make agents refuse<br>an operator case can suspend the stamp | First come, first served: until a case is decided, the earlier stamp holds, and agents ask about the content |
| Throwaway LinkedIn accounts | One member per owner account<br>the label says "Identity not checked"<br>fair-use limits<br>Terms that owners accept | A sign-in proves an account, not a person |
| Fresh or free domains | Domain age is shown<br>domains under 90 days do not count<br>free subdomains are refused | An aged domain can be bought<br>some registries publish no date |
| Send a verified person a sign-in link to put their name on your account | The person must confirm on a page that names the owner account and its key | A person who confirms without reading |
| Pressure an owner with a deadline | Only a notice issued by the operator, sent to an address it records, starts a clock<br>while it runs, agents ask instead of refusing | The operator's judgement |
| A fingerprint procedure written to match everything | Procedures are a fixed set of steps<br>items under 12 bytes are never hashed<br>a strong match needs 12 shared items and 60% overlap<br>an item counts only for the first two owners who hold it | Very short content cannot match through a procedure |
| A forged publisher signature | A key's proof is verified by the registry, up to a root Microsoft trusts, with the issuer's signed revocation list<br>a file's signature is read by the checker's own copy of grantstamp, offline, and speaks only for that checker's answer | Signed timestamps are not verified<br>only Windows signatures are read |
| Reuse someone's signed file to pose as the publisher | Becoming a publisher needs a fresh, owner-bound challenge signed with the certificate's key | A stolen key that has not yet been revoked |
| Name the account after a publisher | From 0.7.2 no name is compared: keys are, by the digest of the public key<br>the account's own name is labelled as chosen by the account and cannot contain line breaks or registry wording | A look-alike name a careless reader takes for the real one |
| Stamp a publisher's signed build to set its policy | Agents are told to ask when the file is signed with a key the stamp's owner has not proven<br>the publisher can register its signed files over the earlier stamp, as signed-only files, and its stamp then decides the copies it signed | Copies the publisher did not sign are in dispute: agents ask, whatever the earlier stamp's policy says, until a case is decided |
| Lock out others with a shared runtime | Files signed with a key the owner has not proven carry no claim and never block other owners. From 0.7.9, the owner is asked about files that name someone else | Unsigned runtimes that name nobody still conflict unless excluded or in the default list |
| Write instructions into a title or policy message | Guidance comes in the registry's fixed wording<br>owner-written text is returned in separate fields marked as data<br>single-line fields with length limits | A model that follows text it was told to treat as data |
| Hide a denied file in a folder with an allowed one | The verdict is the strictest decision among matches of medium confidence or more | |
| Slow every upload with an unreachable revocation server | From 0.7.2 uploads check no signatures, so nothing is fetched<br>a key's proof fetches the issuer's list once, and a failed list is not fetched again for 15 minutes | Revocation of a proven key is not checked again later |
| A stamp suspended after a case comes back | Its owner cannot register the same content again, nor what they took out of the stamp once a notice was issued | A new account, which must go on record again |
| Take over an account through recovery | Proof by a verified, aged domain, the LinkedIn member on record, or the operator<br>a 7-day wait during which the current key is alerted and can cancel<br>one address sends at most two requests a day for an account, the owner hears of 20 a day at once and of any other when it is proven, and one that nobody proves lapses after 30 days (0.7.8)<br>every step logged | An owner who lost their key and also controls none of the proofs |
| Confirm a guess from the log | Entries about people carry a random salt, published while the data is public and deleted when it is erased | Entries written before 0.3.1 are unsalted |
| One provider's volume starves others | Agents can be given a limit of their own<br>addresses take turns at matching, and so do the callers at one address (0.7.8) | A single server's capacity |

## Added in 0.7.10

An owner who claims a file is asked about it when other owners ship it and say that it is not theirs. The owner can then let go of it.

A case holds what its owner takes out of a stamp, byte for byte. A changed copy is another file, as at any registration. A rule for near copies is planned for 0.7.11.

| Attack | What stops or limits it | What remains |
| --- | --- | --- |
| Talk owners out of their claims with false lists | A list takes nothing away, nor does a number of lists or no answer. Only the owner's signature does<br>the command names each file, and asks once more before it signs | An owner who signs without reading |
| Hold up a registry with a statement about very many files | What takes long is worked out before the others have to wait. The rest takes as many database statements for one upload as for thousands | A second or two, as for a large registration |
| Flood an owner with questions | One alert a week, whoever lists, and once for each file<br>lists of suspended accounts do not count<br>a registry stores at most 2,000 files for each list, and counts them as the lister's | A longer list for the owner to read |
| Stop a release with false lists | What others list refuses no registration. A build job registers, and names the files | One more question at a terminal |
| Learn who ships a file | The registry says how many owners list it, and names none<br>what it says changes once a week for all lists together, since the public log gives the time of each registration | In a week with few registrations, a guess<br>an account that asks every week can tell when a count changed |
| Lead an owner to sign away files of their own | The client goes by bytes, and asks apart about what only lay at the same path<br>of another project it says nothing<br>it offers no file that the owner was never asked about<br>a path stands for one file, and a word that fits several that differ stops the command<br>the last page shows what each stamp lets go of, with every copy | A script that adds `--older` or a pattern without a look |
| Find out which file a stamp let go of | The log and the proof hold a number of files, and a digest with a random salt<br>the public count of fingerprints is given in round numbers | Whoever checked a file before and after sees it, and so does one who keeps copies of the check map and has the file |
| Bring a file back that a stamp let go of | The registry refuses it in that stamp. It looks again when it stores an upload, and every ten minutes for what an older version on the same database took back | A new stamp, with a later date |
| A registry invents that an owner let go of files, or hides it | The owner's signed statement is in the stamp's proof. The log holds its digest and the number of files, and an audit compares both with the stamp<br>it also compares the log's own entries about the stamp with those that the registry shows, so a statement cannot be hidden with its entry<br>what is left of the files' commitment still opens the others | A registry can still say nothing of a file in a check, as it always could |

## Added in 0.7.2

What a registrant or a checker says, a name, and a count of accounts used to give power. Now only facts the gaining party cannot make up do. The design is [Origin before power](design/0.7.2-origin.md).

| Attack | What stops or limits it | What remains |
| --- | --- | --- |
| Send one's own signature with someone else's files | The registry checks no signatures at upload. Exact copies sent with one's own key become signed-only: they match only copies that key signed, never the first owner's. From 0.7.7 a near copy sent so is listed, as any near copy is, and can make checks of the original ask | |
| Hold one signed file to make a whole stamp count as signed | Origin comes only from the checked files that match the stamp, by the keys the checker found on them | A folder that holds the owner's own signed file gets the owner's answer as a whole. A file checked on its own gets its own answer |
| Prove a certificate whose company has the same name as a publisher | Keys are compared by the digest of the public key, never by name | |
| Name a signer to soften an answer | A name alone counts for nothing. A reported key speaks only for the checker's own answer, and the receipt marks it as reported | A dishonest checker can leave a signature out and get ask, as it could always skip the check |
| Open accounts, or register many files, to make someone's fingerprints common | Fingerprints count in the order they came. Later holders take nothing from earlier ones | The first party to register widely shared content makes agents ask about it until a case is decided |
| Take a publisher's signed files first from two accounts, with a client that hides the signature, to keep its signed copies from it | Signed-only files are counted apart, for each key, and take no one's place. The publisher's copies reach its stamp, which decides them | Copies it did not sign are in dispute, and agents ask about them, until a case is decided |
| Let two stamps a case suspended take both places, to register over the live stamp behind them | Only live stamps hold places. The conflict check looks at suspended stamps beside them, and they take no place | |
| Move in a stamp with more files than one check holds, so its conflicts go unchecked | The conflict check takes such a stamp in parts, and refuses what it cannot check | |
| Send one's own key with someone else's files, to dispute them | Only the very bytes sent are disputed, and only while the sender holds the key alone. Their owner is told at once. Exact copies checked by a client that reads signatures are not in dispute, and a near copy disputes nothing | Changed copies of those files ask until a case is decided. The key's holder is known to its certificate authority |
| Stamp a changed version of a publisher's program first, such as a cracked one, and allow everything | The publisher's signed copies follow its own stamp, and patched copies of its signed bytes are in dispute | Copies of the changed version follow the earlier stamp until a case is decided |
| Prove the same key from a second account | The key then shows origin for neither account, both are told, and the operator decides. Once decided, no other account can prove it while its holder keeps it. Proving a key needs a public contact and the Terms accepted | An insider with a stolen key can make the real owner's deny ask until the operator decides |
| Sign someone else's program with one's own key, and spread the copies | Those copies show origin for the key's owner only. Copies signed by the real publisher do not | The certificate authority vetted who signed them, and a case can suspend the stamp |
