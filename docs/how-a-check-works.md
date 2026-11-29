# How a check works

This page follows one check from start to finish. A studio has stamped its game. Months later, someone asks an AI coding tool to port a copy of that game to another platform.

## 1. The owner stamps the build

Starfall Studio fingerprints its game, Starfall Courier 0.9.4, on its own machine. It signs a stamp with its own key and picks the `standard` policy.

- That policy allows analysis.
- It denies decompiling, changing, extracting, porting, redistributing and training.
- It lets two declared purposes through: interoperability and security research.

Only fingerprints reach the registry, never the files. The registry adds the stamp to its public log.

## 2. The AI tool fingerprints the file it was asked to touch

Someone asks an AI coding tool to port a leaked copy that was recompiled and stripped. Before it acts, the tool's plugin fingerprints the file on the user's own machine.

| Fingerprint | What it catches |
| --- | --- |
| Exact hash | The same bytes |
| Chunks | Long stretches of the file that did not change |
| Strings | Text inside a program, even after it is recompiled |
| Code shape | Source code with renamed names and changed numbers |
| Image hash | Pictures that were resized or recompressed |

The tool sends these fingerprints, never the file. It also says what it is about to do: `port`.

## 3. The registry grades the evidence

The registry compares each kind of fingerprint with the stamps it holds, and gives each match a band.

| Band | What it means |
| --- | --- |
| exact | The same bytes as a stamped file |
| high | Very likely derived from a stamped file |
| medium | A lot in common |
| low | A little in common. Only signed callers see these |

Fingerprints that three or more owners share are ignored, so common runtime code matches nobody. Three or more files at medium make the whole stamp high.

Here the copy was recompiled and stripped, but its strings and chunks still match. The band is high.

## 4. The owner's policy decides

For a match of medium or above, the registry looks up the owner's rule for the use the tool named.

![From a match to a decision: exact and high matches follow the owner's policy, a medium match turns deny into ask, a low match needs no action, and no match means no claim.](img/decision.svg)

- **Exact and high** follow the owner's policy as written.
- **Medium** turns a deny into ask, so only strong evidence can stop a tool outright.
- **A licence token** from the owner, or a declared **purpose** the owner accepts, lets the caller through.

Starfall's policy denies porting. Nobody sent a licence token or an accepted purpose. The decision is deny.

## 5. The answer, and the alert

The registry answers with the owner, the owner's public contact, the band, the decision and guidance in fixed wording. It signs a receipt that the tool can keep. At the same moment it alerts the owner: a high match on a port request.

The tool tells the user that it will not port the file, why, and how to reach the owner. The studio knows within seconds.

## What each decision asks of the tool

| Decision | What the tool does |
| --- | --- |
| allow | Go ahead, and keep the receipt |
| ask | Tell the user who claims the content and what the owner asks. Continue only if the user confirms they have the right |
| deny | Do not perform that use. Say why, and how to reach the owner or get a licence token |
| none | Only weak similarity was found. No action is needed |
| no claim | Nothing is registered. That does not mean the content is unowned |

If the registry cannot be reached, the tool says that ownership could not be checked. It does not treat that as no claim.

## What the registry never sees

The file. Only fingerprints leave the user's machine. A check through a mirror goes further: the mirror learns nothing about the file at all. See [How trust works](how-trust-works.md).

To add the check to a tool, see [Connect an AI tool](agents.md). To stamp your own work, see [Register your first stamp](owners.md).
