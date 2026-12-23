# Register your first stamp

This takes about ten minutes. Everything runs on your machine except the last step of each command, which sends hashes to the registry.

## 1. Install the client

```bash
pip install grantstamp        # or: pipx install grantstamp
```

Python 3.10 or newer. On Ubuntu and Debian, use `pipx` or a virtual environment.

## 2. Create your key and your owner account

```bash
grantstamp keygen
grantstamp owner create --name "Starfall Studio" --url https://starfall.example \
    --public-contact legal@starfall.example
```

`owner create` shows the registry's [Terms](TERMS.md) and asks you to accept them. Pass `--accept-terms` to accept without being asked. You cannot stamp until you have accepted them. Read them later, or accept a new version, with `grantstamp owner terms`.

The name is yours to choose. Stamps show it as "name chosen by the account", because the registry does not check it.

`keygen` writes `~/.grantstamp/owner.key`. That key is how the registry knows you: it signs every stamp and every change. **Back it up somewhere off this machine.** If you lose it, see "Lost your key?" below.

The public contact is an email address or an https link. It is shown on every stamp you register, so that anyone, including the registry, can reach you. Change it with `grantstamp owner contact`.

## 3. Put yourself on record

A registry cannot prove who owns a file. It can make sure every claim has a reachable party behind it who answers for it. You cannot stamp until you are on record.

```bash
grantstamp owner sign-in
```

The command prints a LinkedIn link. Sign in once, accept the Terms and confirm on the page that the owner account is yours. After that your key is all you need. You never sign in again.

Your stamps then say "A LinkedIn sign-in stands behind this account. Identity not checked", because that is what a sign-in establishes. LinkedIn does not verify who you are. Your name from LinkedIn is kept for the registry operator and is not published.

Two stronger levels exist:

- **Checked by the registry.** If you have no LinkedIn account, or want a stronger label, write to contact@grantstamp.io and say who you are and how to reach you. A person checks and records it, and your stamps show the name they checked.
- **Publisher proven.** If your organisation has a code-signing certificate, run `grantstamp owner publisher`, sign the challenge it writes with that certificate, and send it back with `grantstamp owner publisher --signed FILE`. The command prints the exact signing commands. This is the strongest level and the only one that identifies an organisation: your stamps show the organisation named in the certificate. It also records the certificate's key, so that files you signed with it make agents follow your deny (see [Signed executables](#signed-executables-and-what-makes-agents-refuse)).

One LinkedIn member can stand behind one owner account.

## 4. Verify a domain

```bash
grantstamp owner domain starfall.example
```

The command prints a DNS TXT record for `_grantstamp.starfall.example` and, as an alternative, a small file to serve at `https://starfall.example/.well-known/grantstamp-verify.txt`. Add either one, then:

```bash
grantstamp owner verify starfall.example
```

The record contains your key's id, so anyone can later confirm from DNS alone that your domain vouches for your key. A verified domain is shown on your stamps and raises your fair-use limits. An account can verify up to 100.

The registry also records when the domain was registered and shows it. A domain registered less than 90 days ago is shown as a new domain and does not count as verified until it is older. Names handed out by hosting and free-subdomain services, such as `github.io`, are not accepted.

## 5. Register a build

```bash
grantstamp register ./build --title "Starfall Courier" --version 0.9.4 \
    --preset standard --contact legal@starfall.example --manifest
```

`--preset standard` picks one of four ready-made policies. Step 6 explains them, and you can change yours at any time.

What happens:

1. Every file in `./build` is fingerprinted locally. Common third-party runtimes are skipped.
2. The registry is asked whether anyone has stamped this content already (see "First come, first served" below). Nothing is stored at this step.
3. You sign a claim: the title, version, policy and the list of file hashes.
4. The registry stores the fingerprints, your policy and your signed claim, adds an entry to the public log, and returns a receipt.

The command prints the stamp id and its public page, and saves the registry's receipt in `~/.grantstamp/receipts/`.

Add `--unlisted` to keep the stamp out of search, for example before a release. An unlisted stamp still matches checks and still has a page for anyone with the link.

From version 0.4, the public log names an unlisted stamp by a hash of its id, so the log cannot be used to find it. Mirrors do not copy unlisted stamps. The check map, where the registry publishes one, holds each unlisted stamp under an alias that changes with the map's key. Its owner, policy and date are sealed, and open only for someone who holds the file.

Change it later with `grantstamp list <stamp>` and `grantstamp unlist <stamp>`.

### First come, first served

If another owner stamped the same content first, your registration is refused before anything is stored. You are shown their stamps, how to reach them, and which of your files matched. Through release 0.7.6, the registry never held two stamps that disagree over similar content.

From release 0.7.7, only a copy refuses: a file that is one of their files byte for byte, of 1 KiB or more. Unrelated projects share generated files, notebook structure and stock text, so files that are only similar do not refuse. Nor does a near copy: a file with a line added or its names changed, an excerpt, a copy padded with new text, a program built again, or an image encoded again or resized. Rules that refused near copies let a file registered later get its first owner's own file refused. So they wait for a rule that reads both files the same way whichever is new. Stamps found high with no copy are listed under `overlaps`, and their owners are told. Checks find both stamps, and a case decides which one stands. A file of any size that carries their stamp's marker still refuses when anything else matches. The refusal names it apart, as a file that carries its marker.

So someone can stamp a version of your files that you have not stamped yet, such as a build of your next version. It is listed against your earlier stamp, and you are told. When you register that version, you are refused over their copies. Open a case about their stamp, since yours came first. A rule that spares an earlier owner's versions is planned. The refusal names your copies first. They are often files neither of you wrote, such as a vendored library or a public data set. Leave them out with `--exclude` and register again.

From release 0.7.5, one layer does not refuse on its own: prose, which finds a text whatever its line breaks and case. Texts that many files carry match through it too. So a registration whose text matches another owner's stamp only through prose is stored. The answer lists those stamps under `overlaps`. The client shows them and asks before it registers, at a terminal. Without one, as in a script, it registers and says so. Each of their owners is told once for each such stamp of theirs. If such a stamp copies your text, open a case.

The refusal is signed by the registry. It names you, the earlier stamps it cites and why, and a digest of the files you sent. The client saves it in `~/.grantstamp/refusals/`. You can show it in a case, or to another registry.

If those files are someone else's, such as a library or runtime you ship, leave them out with `--exclude` and register again. Otherwise talk to the other owner, or open a case with the registry and show your proof.

Several owners can stamp the same content when all of them say so and all use the same policy:

```bash
grantstamp register ./build --title "Joint Game" --shared
```

A stamp is exclusive unless you pass `--shared`. Co-owners change their policy together: `grantstamp policy` on a shared stamp proposes the change, and it takes effect when every co-owner has asked for the same policy. More in [Who can stamp, and conflicts](accountability.md).

### Signed executables, and what makes agents refuse

Your stamp makes an agent refuse a use only when something ties the file it checks to you. That is origin:

- **Your signature.** If you sign your `.exe` and `.dll` files with a code-signing certificate, prove that you control its key with `grantstamp owner publisher` before you register. A file an agent checks that carries your signature, made with that key, shows origin. `grantstamp owner keys` lists the keys you proved.
- **An arbiter's confirmation.** For files you cannot sign, such as text, pictures and source code, write to the registry operator with your evidence. An arbiter can confirm that exact files of your stamp come from you. Byte-for-byte copies of them then show origin.

Without origin, a match makes agents ask the user instead of refusing. An allow still allows.

When you register, your copy of grantstamp reads every signature, offline. A file signed with a key you have not proven, such as a runtime you ship, is listed as a third-party file. It carries no claim: it matches nothing and blocks no one. `register` tells you before anything is stored. If the key is yours, prove it and register the files again. If the files are someone else's, you can leave them out with `--exclude`.

A key that another account also proved shows origin for neither account. You are told if that happens. Write to the operator.

If someone stamped your signed files before you, prove your key and register them anyway. They become signed-only files: they count for copies signed with your key, and for those your stamp decides. Copies you did not sign follow the earlier stamp until a case is decided. Open one, and once the earlier stamp is suspended, register the files again.

### Your own fingerprint procedure

The built-in fingerprints treat every file alike. For text and structured data you can add a procedure of your own that says what identifies your content, for example the spoken lines of a script:

```bash
grantstamp recipe list                      # the standard procedures
grantstamp recipe show lines > mine.json    # start from one and edit it
grantstamp recipe test mine.json FILE       # see what it would fingerprint
grantstamp register ./script --title "Courier script" --recipe mine.json
```

A procedure is a short list of fixed steps, not code, so agents can run it safely. It is published with your stamp. See the [attestation protocol](../spec/attestation.md).

## 6. Choose what you allow

A policy sets allow, ask or deny for each use.

| Preset | analyze | decompile | modify | extract | port | redistribute | train | Accepted purposes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `all-rights-reserved` | ask | deny | deny | deny | deny | deny | deny | none |
| `standard` | allow | deny | deny | deny | deny | deny | deny | interoperability, security research |
| `modding-friendly` | allow | ask | allow | ask | deny | deny | deny | those two, plus preservation and accessibility |
| `open` | allow | allow | allow | allow | allow | allow | ask | all six |

An accepted purpose lets a caller through when the caller declares it, but only for reading and decompiling, and for changes that serve accessibility. No purpose unlocks extracting, porting, redistributing or training. Those need a licence token from you. The registry does not check a declaration. It records it in the receipt, so accept a purpose only if you are content to take the caller's word.

| Purpose | Can unlock |
| --- | --- |
| `interoperability` | `analyze`, `decompile` |
| `security-research` | `analyze`, `decompile` |
| `preservation` | `analyze`, `decompile` |
| `accessibility` | `analyze`, `decompile`, `modify` |
| `education` | `analyze`, `decompile` |
| `personal-backup` | `analyze` |

The six purposes are interoperability, security research, preservation, accessibility, education and personal backup.

Change it at any time:

```bash
grantstamp policy stamp_... --preset modding-friendly --request-url https://starfall.example/mods
```

Use `--policy policy.json` for a custom policy. The fields are in the [protocol](../spec/grantstamp-protocol-v0.2.md).

## 7. Let your partners through

```bash
grantstamp token issue --stamp stamp_... --to "PortCo" --uses port,modify --days 90
```

Send the token to your partner. Their agent presents it with the check and gets *allow (licensed)* instead of *deny*. Revoke it with `grantstamp token revoke <jti>`.

## 8. Hear about matches

```bash
grantstamp owner webhook https://hooks.slack.com/services/... --format slack
grantstamp alerts
```

The registry keeps your alerts for 12 months. `grantstamp alerts` lists the newest 100 of each kind at any time, and says how many more there are. A webhook, if you set one, also receives each alert as it happens. The registry sends no email.

You are alerted when:

- a check matches your stamp at high or exact
- one caller keeps probing near-misses
- another owner registers as a co-owner of your shared content, or proposes a new shared policy
- another owner registers text that matches your stamp at high through the prose layer alone (0.7.5)
- another owner registers files that match your stamp at high, none of them a copy of your files (0.7.7)
- a case about one of your stamps is opened, noticed, lapses or is decided

If you set a webhook, every alert also goes there: alerts about checks usually within seconds, the others the next time the registry handles an API request, usually within half an hour. The notice of a case, and what else was decided about your stamps or keys, goes before all others. When your address fails twice in a row, the registry waits ten minutes before it sends it more. An alert that could not be sent within two days is not sent any more, and stays in the list (0.7.8). One check, or one registration by someone else, alerts you about at most 100 of your stamps. You hear again of a caller that goes on checking a stamp after four hours, or at once when the decision changes (0.7.8). `grantstamp alerts` counts every check. Callers appear under an id that is different for each owner and changes every day.

## 9. Share and embed

- **Link and QR code.** Every stamp has a page at `https://grantstamp.io/s/<id>`, with a QR code. `grantstamp qr stamp_... --out stamp.png` saves the code for a box, a store page or a slide. The page opens in any browser at once. Link previews and tools that run no script see it within half an hour of registering, when the website next copies the registry. An unlisted stamp's page opens in a browser only.
- **Badge.** `https://registry.grantstamp.io/s/<id>/badge.svg` is a small image for a README. Link it to the stamp's page.
- **Notice in the build.** `grantstamp marker stamp_... --lang cpp` prints a snippet that compiles a short notice into your next build. Agents that read the file see it and check first.
- **Signed manifest.** `--manifest` writes `grantstamp.json` into the build folder for you to ship with it.

## If someone opens a case

A case alone asks nothing of you. If an arbiter finds that it has merit, the arbiter emails you a notice with a date:

```bash
grantstamp case <case>                                   # the claim and the proof offered
grantstamp respond <case> --statement "..." --evidence https://...
```

While the notice is open your stamp shows "Under review" and agents ask their users instead of refusing. If the date passes without an answer, the stamp is suspended.

Each notice and decision is signed by an arbiter, and the case shows the signed statement. If you disagree with a decision, you can appeal once, within 30 days:

```bash
grantstamp appeal <case> --statement "..." --evidence https://...
```

The decision stays in effect until the appeal is decided. See the [case policy](DISPUTES.md).

## Take your stamps elsewhere

Your stamps are not locked in. Another registry can take them, with proof of when they were first logged here.

```bash
grantstamp owner export --out my-stamps.json                    # every stamp and its proofs, in one file
grantstamp owner attestation                                    # what this registry checked about you, signed
grantstamp --registry https://other.example owner create ...    # an account there, with the same key
grantstamp --registry https://other.example owner attestation --present ~/.grantstamp/attestations/<file>.jws
grantstamp owner move --to https://other.example                # move your active stamps there
```

- **What travels.** For each upload, the log entry, its place in the log's anchored checkpoints, your signed claim and the upload exactly as you sent it. The client keeps each upload in `~/.grantstamp/bundles/` as soon as the registry accepts it. Your later changes of policy and listing travel too, as you signed them, so the stamp arrives as it is now. A stamp registered before 0.6, or from another computer, can be exported but cannot move with its place in line.
- **What the other registry needs.** It must list this registry as a peer, with its keys pinned by its operator. `owner move` checks that first, and asks nothing of either registry if it does not. You need an account there with the same key.
- **A move ticket.** `owner move` asks this registry for a ticket that names your current key, the other registry and the stamps. It lasts an hour. This registry issues it only for stamps that are active and not in a case an arbiter is acting on. It issues none while a proven recovery of your key waits to take effect, or for 7 days after your current key cancels one, since a thief who holds your key could cancel it. So once your recovery is proven, someone who stole your key cannot move your stamps before the operator can look. A case nobody has looked at yet does not stop a move, since anyone can open one. The ticket names it, and the other registry keeps that note with the stamp.
- **Your keys.** The other registry checks your signed claims with your keys there. A stamp signed with a key you have since replaced moves only to a registry that knew that key as yours.
- **Once.** A stamp moves to a given registry once. A stamp that was moved in cannot move again with its first place in line.
- **A conflict goes to a person.** If the other registry already holds a conflicting stamp, your stamp is not moved. You get a signed refusal, and a case is opened there with your proof. An arbiter decides which stamp stands. A stamp there that the other layers find high with no copy is no conflict, nor is one that only the prose layer finds. Your stamp moves, no case is opened, and that stamp's owner is told.
- **Your identity.** The attestation lasts 90 days. The other registry shows it as attested by this one. It does not count there as proof that you are a software publisher: prove that there again.

## Fair-use limits

Registration is free. To keep one account from filling the registry, each owner has a fair-use ceiling on stored fingerprint features. A file counts as 5 features too, an image as 4 more and a stamp as 50 (0.7.8):

| | Features | About as much as |
| --- | --- | --- |
| Before you verify a domain | 250,000 | 110 MB of executables, or 1.4 GB of art and data files |
| After you verify a domain | 2,000,000 | 880 MB of executables, or 11 GB of art and data files |

Executables carry many more features per megabyte than textures or audio, because their strings and symbols are fingerprinted too. `grantstamp register --dry-run` shows what a build would use. Owners who have not verified a domain also share one pool of 1,000,000 features between them, so verify early. If you need more room, write to contact@grantstamp.io.

## Lost your key?

A new key can take over your owner account once you prove it is you:

```bash
grantstamp owner recover own_...              # writes a new key and prints the ways to prove it
grantstamp owner recover --domain starfall.example   # after adding the DNS record it prints
grantstamp owner recover --status
```

You can prove it with a DNS record on a domain the account verified, by signing in with the LinkedIn account on record, or by writing to the registry operator.

Once proven, the new key takes over after 7 days and the old one stops working. In that time the account's current key is alerted and can stop it with `grantstamp owner recover --cancel <recovery>`, so a stranger who asks gains nothing while your key is in your hands. A request that nobody proves lapses after 30 days (0.7.8).

## Withdrawing

```bash
grantstamp withdraw stamp_...
```

The stamp stops matching and its fingerprints are deleted from the registry. The stamp's record and its log entries remain, because the log is append-only.
