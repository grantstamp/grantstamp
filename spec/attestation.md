# Grantstamp attestation protocol

Version 1 (draft for Grantstamp 0.3). Licensed CC BY 4.0.

This document says what an owner attests when they register a stamp, what evidence each kind of
attestation gives, and how an agent reproduces it. It complements the protocol specification, which
defines the wire format.

## 1. Who attests, and who answers for it

The owner produces every attestation on their own machine, with their own tools. The registry does not
receive the content, does not run any model, and does not judge whether a claim is true.

It checks that
the attestation is well formed, that it was signed by the owner's key, that the owner is accountable (an
identity on record and a public contact), and that it does not conflict with an earlier stamp. Then it
publishes it.

The owner answers for the claim. A person who relies on a stamp answers for how they use it.

## 2. What is attested: three kinds of evidence

A stamp can carry any mix of the three. The registry reports which kind produced a match.

| Kind | What the owner attests | Exact or generic | Survives |
|---|---|---|---|
| **Exact** | "This exact file is mine": the SHA-256 of each file | exact for this content | nothing. Any change breaks it. |
| **Generic** | "Content resembling this is mine": features from the built-in layers (chunks, strings, symbols, code k-grams, image hash) | generic for all content | patching, recompiling, re-encoding, embedding |
| **Procedural** | "What my procedure extracts from this content is mine": features from a recipe the owner chose or wrote | exact for the parts the owner names, generic for the rest | whatever the owner's procedure ignores |

Exact evidence cannot be wrong and cannot be stretched. Generic evidence is the protocol's own method and
the fallback for owners who define nothing. Procedural evidence lets an owner say what identifies their
content in their own terms: the spoken lines of a script, the rows of a dataset, the sentences of a book.

## 3. Procedural evidence: recipes

A recipe is the owner's written procedure for turning a file into a set of items. Each item is hashed to
one 64-bit feature.

- **A recipe is data, not code.** It is a JSON list of at most 12 steps from a fixed set: `decode`,
  `nfkc`, `lower`, `strip`, `collapse`, `trim`, `split`, `json`, `drop`, `shingle`. There are no regular
  expressions, loops or outside inputs. Anyone can run a stranger's recipe safely, in time proportional
  to the file's size.

- **A recipe is public and documented.** Its `about` field says, in the owner's words, what it captures.
  The stamp page shows it. The recipe is published in the registry and recorded in the public log.

- **A recipe is identified by its digest**, the SHA-256 of its normal form. Features are hashed under that
  digest, so features of different recipes never collide and identical procedures are shared.

- **A recipe cannot be written to match everything.** Items shorter than 12 bytes are never hashed. A
  match needs at least 8 items in common, and 12 with 60% overlap to count as strong. Items that three or
  more owners have in common are ignored. A stamp carries at most 4 recipes and an owner publishes at
  most 12.

Four standard recipes ship with the protocol: `lines`, `sentences`, `word-shingles` and `json-pairs`.
An owner uses them as they are, or copies one and changes it.

### How an owner writes one

```
grantstamp recipe list                      # the standard procedures
grantstamp recipe show lines > mine.json    # start from one
grantstamp recipe test mine.json FILE       # see exactly which items it would fingerprint
grantstamp register FOLDER --title "..." --recipe mine.json
```

An owner may use any tool to draft a recipe, including a language model of their own choosing. The model
never sees the registry and the registry never sees the model: the model only helps write a JSON file,
`grantstamp recipe test` shows what that file extracts, and the owner decides whether that is what
identifies their work.

A useful request to a model is: "Here is a sample of my content and the list of
allowed steps. Write a recipe whose items are the parts that would still be present if someone
reformatted, excerpted or converted this content, and explain each step."

### How an agent reproduces it

Before checking a file, an agent fetches `GET /v1/recipes` (the recipes used by live stamps, most used
first, cached for an hour), validates each one itself, runs those whose `applies` rule covers the file,
and sends the resulting features with the rest of the fingerprint.

The reference client, the MCP server
and the hook do this automatically. An agent that skips this step still gets exact and generic matches.

## 4. Publisher signatures

A signed Windows executable carries the code-signing certificate of its publisher, issued by a
certificate authority that vetted the organisation. The protocol draws two separate facts from such
certificates and keeps them apart.

**Who published a file.** A client reads the signature of each signed executable itself, offline: the
signature, the certificate chain up to a root that Microsoft trusts, that the certificate is for code
signing, and that the signature covers this very file. It sends the signer's key, the SHA-256 of its public
key, and the publisher's name. Anyone who holds a file holds its signature, so this fact says nothing about
the person who sends it. From 0.7.2 the registry does not check it, and need not:

- When an owner registers, a file signed with a key that owner has not proven is a third-party file. It is
  listed with no claim. The report can only take a claim away from the registrant.
- When an agent checks, the key decides only that agent's own answer. A file signed with a key the stamp's
  owner proved shows origin, so the owner's deny holds. A file signed with another key makes the answer ask.
  The receipt lists the signers as reported.

Before 0.7.2 the registry verified the signatures that a registrant attached and compared publishers by
name. Nothing tied an attached signature to the file it came with, and two companies can share a name, so
both were dropped. See [Origin before power](../docs/design/0.7.2-origin.md).

**Who holds the signing key.** An owner can prove they are the publisher:

```
grantstamp owner publisher                       # writes a challenge, valid for 24 hours
# sign the challenge with the code-signing certificate, text included
grantstamp owner publisher --signed grantstamp-challenge.txt.p7
```

The registry accepts the signature only if the certificate is valid today, chains to a trusted root, is
a code-signing certificate, and the signed text is the challenge issued to that owner.

It then records
the identity level `publisher`: the organisation named in the certificate and the authority that issued
it. This is the strongest identity level, and the only one that identifies an organisation. It also
records the key, by the SHA-256 of its public key. Files signed with that key show origin for the owner's
stamps, as long as no other owner proved the same key.

**Revocation.** The registry reads the issuing authority's certificate revocation list, and accepts it
only if the authority signed it and it is still current. A revoked certificate cannot be used to become
a publisher.

If the list cannot be fetched, the result is recorded as not checked. It is never assumed good. A key
proven before its certificate was revoked stays recorded until its owner or the operator withdraws it.

Not checked in this version: signed timestamps. A file's certificate chain is judged at a time when its
certificate was valid, so files signed years ago still read. Only Windows PE signatures are read. The
design leaves room for other signature formats (macOS, Android, package signing): each would add a
reader that produces the same two facts.

## 5. What the registry reports

For every match the registry returns the band (exact, high, medium, low), the kind of evidence behind it
and, for procedural evidence, the digest of the recipe that matched. An agent can fetch that recipe at
`GET /v1/recipes/{digest}` and tell the user what the owner says it captures.

## 6. Limits of this version

- Recipes work on text and structured text. Images, audio and video have only exact and generic evidence.
- The browser checker does not run recipes yet.
- A recipe says what the owner considers identifying. It is the owner's assertion, not proof of authorship.
