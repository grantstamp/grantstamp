# How a check works

This page follows one check from start to finish. A studio has stamped its game. Months later, someone asks an AI coding tool to port a copy of that game to another platform.

## 1. The owner stamps the build

Starfall Studio signs its game, Starfall Courier 0.9.4, with its code-signing certificate, as it does every release. It has proven to the registry that it controls that certificate's key. It fingerprints the build on its own machine, signs a stamp with its own key and picks the `standard` policy.

- That policy allows analysis.
- It denies decompiling, changing, extracting, porting, redistributing and training.
- It lets a caller through who declares one of two purposes, interoperability or security research, but only for reading and decompiling. No purpose unlocks porting. The registry does not check a declared purpose. It records it in the receipt.

Only fingerprints and a few file details, such as sizes, reach the registry. The files never do. The registry adds the stamp to its public log.

## 2. The AI tool fingerprints the file it was asked to touch

Someone asks an AI coding tool to port a leaked copy of the build. The tool has the check, so before it acts, its plugin fingerprints the file on the user's own machine. It also reads the file's signature, offline, and notes which key made it. A tool without the check never asks.

| Fingerprint | What it catches |
| --- | --- |
| Exact hash | The same bytes |
| Chunks | Long stretches of the file that did not change |
| Strings | Text inside a program, even after it is recompiled |
| Code shape | Source code with renamed names and changed numbers |
| Image hash | Pictures that were resized or recompressed |

Image hashes need the optional `grantstamp[images]` package. The tool sends the fingerprints, the signer's key and a few file details, never the file or its name. It also says what it is about to do: `port`.

## 3. The registry grades the evidence

The registry compares each kind of fingerprint with the stamps it holds, and gives each match a band.

| Band | What it means |
| --- | --- |
| exact | The same bytes as a stamped file |
| high | Very likely derived from a stamped file |
| medium | A lot in common |
| low | A little in common. Only signed callers see these |

A fingerprint counts for the first two owners who registered it, in the order they came, and for at most their first 1,024 files. Later holders take nothing away from earlier ones. Three or more files at medium make the whole stamp high. From release 0.7.5, copies of one file count once, and a file at medium through the prose layer alone does not count.

Here the copy is the studio's own build, byte for byte. The band is exact. A copy that was recompiled and stripped would still match at high, through its strings and chunks.

## 4. The owner's policy decides

For a match of medium or above, the registry looks up the owner's rule for the use the tool named.

![From a match to a decision: exact and high matches follow the owner's policy, a deny with no origin and a medium match turn deny into ask, a low match needs no action, and no match means no claim.](img/decision.svg)

- **Exact and high** follow the owner's policy as written, but a deny needs origin: something that ties the file to the owner. The file is signed with a key the owner proved, or an arbiter confirmed this exact file. Without origin, a deny becomes ask.
- **Medium** turns a deny into ask, so only strong evidence can stop a tool outright.
- **A licence token** from the owner lets the caller through. So does a declared **purpose** the owner accepts, for the uses that purpose needs.

Starfall's policy denies porting, and no purpose unlocks porting. Nobody sent a licence token. The file carries Starfall's signature, made with the key Starfall proved, so it shows origin. The decision is deny.

A recompiled copy carries no signature of Starfall's, so it shows no origin, and the decision would be ask. The tool would then tell the user that Starfall claims the content and denies porting, and continue only if the user confirms the right to. A stamp without origin can make an agent ask, never refuse: anyone can claim anything, so a claim alone is not enough to stop someone. See [Origin before power](design/0.7.2-origin.md).

## 5. The answer, and the alert

The registry answers with the owner, the owner's public contact, the band, the decision and guidance in fixed wording. It signs a receipt that the tool can keep. Because the match is high, it also alerts the owner: a high match on a port request.

The tool tells the user that it will not port the file, why, and how to reach the owner. If the studio set a webhook, it knows within seconds.

## 6. When another registry holds it too

From 0.7 a tool can check against every registry on a list that the project signs, with `grantstamp check --registries`. It reads each registry through its map, so no registry but the user's own is sent the fingerprints. This is experimental while one registry runs. The project has not made its first root yet, so there is no list to follow yet.

Say a stranger registered the same build at a second registry, months after Starfall. Both registries now match the file byte for byte. Which owner does the check believe?

Neither registry's word decides. The check tries an order proof. Starfall's registry wrote evidence that a check could find Starfall's claim in its map. A checkpoint of its log in which that map was the current one was anchored in a Bitcoin block. The second registry logged a later Bitcoin block, a beacon, before the stranger's first upload. So the stranger uploaded after anyone could find Starfall's claim. The stranger's stamp is set aside, and Starfall's decision stands.

When no proof holds, the check cannot tell who came first. That happens when the two uploads are only hours apart, or when the first registry's log has no witness its operator does not run. A deny then becomes ask, and the answer names both owners.

Anyone can save a proof and check it again later. See [Verify a stamp yourself](verification.md#check-an-order-proof).

## What each decision asks of the tool

On allow, the tool goes ahead and keeps the receipt. On ask, it tells the user who claims the content and continues only if the user confirms the right to. On deny, it refuses that use and says how to reach the owner. The full rules for each answer are in [Connect an AI tool](agents.md#what-comes-back).

If the registry cannot be reached, the MCP tool says that ownership could not be checked, and does not treat that as no claim. The Claude Code hook lets the call through unless `GRANTSTAMP_HOOK_FAIL_CLOSED=1` is set.

## What the registry never sees

The file. Only fingerprints leave the user's machine. A check through a map goes further. A host sees only the sealed map, and from 0.7 the registry's token service gets the fingerprints blinded, so it cannot read them either. See [How trust works](how-trust-works.md).

To add the check to a tool, see [Connect an AI tool](agents.md). To stamp your own work, see [Register your first stamp](owners.md).
