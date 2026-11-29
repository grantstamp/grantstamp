# How trust works

Grantstamp is built so that nobody has to take the registry's word for anything. This page says who holds what, what each party cannot do, and what you still have to trust today.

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
- **The registry cannot rewrite history quietly.** Every change is an entry in a public log built as a Merkle tree. Witnesses cosign a new log head only when it extends the one they cosigned before. Once a day the log head is also saved outside the registry and timestamped in Bitcoin.
- **A mirror cannot change, hide or add anything.** Every file it serves must add up to the log head that the registry signed and the witnesses cosigned. A mirror has one power left: silence. A silent mirror is skipped.
- **A check through a mirror tells the mirror nothing about the file.** The mirror holds keyed tokens, and only the registry's token service can turn a file's fingerprints into tokens. A token that is missing is proven missing, so a mirror cannot hide a match.

## Check it yourself

    grantstamp audit stamp_...
    grantstamp audit --from https://grantstamp.io/registry

The first command checks a stamp, its owner's signature, the log and the witnesses' cosignatures. The second does the same from a mirror, with the registry switched off. Either one fails loudly if anything is off. See [Verify a stamp yourself](verification.md).

## What you still have to trust today

- **One registry** admits owners and puts stamps in order, under public rules. It could refuse someone. It cannot lie about what it did without being caught.
- **Every witness and mirror is the project's own.** Whoever controls the project's GitHub organisation controls both witnesses. A witness run by someone else, and required by the quorum, closes that gap.
- **Checks through mirrors** still need the registry's token service.

The current list is on the [status page](https://grantstamp.io/status.html). The full design is in [Mirrors and witnesses, in depth](design/0.4-untrusted-nodes.md). What comes next is in the [roadmap](../ROADMAP.md).
