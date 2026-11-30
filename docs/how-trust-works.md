# How trust works

Grantstamp is built so that you can check most of what the registry says, instead of taking its word. This page says who holds what, what each party cannot do, and what you still have to trust today.

![Who holds what: owners sign stamps, the registry orders them in a signed log, witnesses cosign it, mirrors copy it, and anyone who checks verifies everything.](img/network.svg)

## Who holds what

| Role | Holds | Trusted for |
| --- | --- | --- |
| Owner | Their own signing key | Their own claims |
| Registry | All records, private data and the log's key | Putting writes in order. A lie is caught by the witnesses |
| Witnesses | The last log head they cosigned | Not helping the registry show two histories |
| Mirrors | Copies of the log, the public records and the check map | Nothing, except being reachable |
| Anyone who checks | The log's public key and the list of witnesses | Itself |

## What each party cannot do

- **The registry cannot forge a stamp.** Each stamp is signed with its owner's key, and the registry never holds that key.
- **The registry cannot rewrite history quietly.** Every change is an entry in a public log built as a Merkle tree. Witnesses cosign a new log head only when it extends the one they cosigned before. Every hour the newest cosigned checkpoint is also anchored in Bitcoin with OpenTimestamps, and once a day the log head is saved outside the registry. The witnesses' protection is only as strong as they are independent, and today they are the project's own. Bitcoin is not.
- **A mirror cannot change, hide or add anything without being caught.** Every file it serves must add up to the log head that the registry signed and the witnesses cosigned. A mirror can still go silent, or answer checks from a copy up to 2 hours old. A silent mirror is skipped.
- **A check through a mirror shows the mirror no fingerprints.** It sees only which parts of the map are fetched. This path is experimental and off by default. The mirror holds keyed tokens, and only the registry's token service can turn a file's fingerprints into tokens. A token that is missing is proven missing, so a mirror cannot hide a match.

- **Nobody can decide a case without an arbiter's signature.** Each notice and decision is signed by an arbiter's own key, which the registry never holds, and shown with the case. The side that lost can appeal once.
- **An owner can leave with their place in line.** Each stamp can be exported with proof of where and when it was logged, and moved to another registry that lists this one as a peer.

## Check it yourself

    grantstamp audit stamp_...
    grantstamp audit --from https://grantstamp.io/registry stamp_...
    grantstamp audit --anchors

The first command asks the registry. It checks the log, the daily copies and the owner's signature on the stamp. The second reads a mirror instead, so it works with the registry switched off, and it also checks the witnesses' cosignatures. The third checks every Bitcoin anchor against the current log. Each one fails loudly if anything is off. See [Verify a stamp yourself](verification.md).

## What you still have to trust today

- **One registry** admits owners, puts stamps in order and answers checks, under public rules. It could refuse someone. Its answers to checks are not recorded in the log, so you trust that they are right. A changed history would be caught once a witness is run by someone else.
- **Every witness and mirror is the project's own.** Whoever controls the project's GitHub organisation controls both witnesses. A witness run by someone else, and required by the quorum, closes that gap.
- **Checks through mirrors** still need the registry's token service.

The current list is on the [status page](https://grantstamp.io/status.html). The full design is in [Mirrors and witnesses, in depth](design/0.4-untrusted-nodes.md). What comes next is in the [roadmap](../ROADMAP.md).
