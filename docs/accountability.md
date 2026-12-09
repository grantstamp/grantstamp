# Who can stamp, and what happens in a conflict

Nobody can prove ownership of a file to a registry. Grantstamp does not try. It makes sure that every claim has a reachable party behind it who answers for it, and that it never holds two claims that disagree. It accepts claims by default. The party who makes a claim answers for it.

## Accountability comes before ownership

An owner account can stamp only when it has an identity on record and a public contact, and has accepted the registry's [Terms](TERMS.md).

| Level | The stamp page says | How |
| --- | --- | --- |
| Publisher | "Publisher proven with a code-signing certificate from ..." | The owner signed a challenge with a code-signing certificate, so a certificate authority has vetted the organisation |
| Identity | "Identity verified through LinkedIn" | LinkedIn's own identity verification, where a registry has access to it |
| Operator | "Identity checked by the registry operator" | A person at the registry checked who the owner is |
| Account | "A LinkedIn sign-in stands behind this account. Identity not checked." | A one-time LinkedIn sign-in |

Any level is enough to stamp. The label says what was checked and no more. The owner signs in or signs a challenge once. Afterwards the owner's key is all that is needed, and the record stays valid if the outside service changes.

**What is published.** The stamp page shows the level. It shows a name only when the name itself was checked: the organisation named in the code-signing certificate, or the name the operator checked.

The name from a LinkedIn sign-in is held by the registry operator and is not published. Someone answers for the account, without the registry announcing who they are.

The owner name at the top of every stamp is chosen by the account and is shown as "name chosen by the account". It cannot contain line breaks or look like a registry label.

Stamps registered before version 0.3 remain valid and are labelled "Not on record".

## Domains

Control of a domain is shown on the stamp, with the date the domain was registered. A domain less than 90 days old is shown as new and does not yet count. Free subdomains are not accepted. A domain's age survives a sale, and some registries publish no date, so treat it as one signal among several.

## Publisher signatures

A signed Windows executable names its publisher. The registry verifies those signatures itself, including whether the certificate was revoked, and shows "Files signed by" on the stamp page. Anyone who has a file has its signature, so this shows who published the files, not who registered the stamp.

The registry compares the publisher with the names this owner has proven: by the publisher challenge, or the name the operator checked. The comparison is exact, ignoring case, punctuation and company suffixes such as "Inc." or "Ltd". An account named after a publisher proves nothing. When they differ:

- the stamp page shows "Includes files signed by another publisher"
- an agent that checks such a file is told to ask the user rather than follow the stamp's policy, unless the stamp also holds files signed with the owner's own proven certificate
- those files never block another owner from registering them. A runtime or library you ship but did not write therefore cannot lock others out, and you can leave it out of your stamp with `--exclude`
- an owner who later proves they are that publisher can register the files. The earlier stamp no longer blocks them, its owner is told, and agents follow the publisher's stamp.

## No conflicting stamps

A stamp is exclusive, or shared with other owners who use the same policy. Before anything is stored, the registry looks for live stamps of other owners that match the new content exactly or closely.

| Earlier stamp | New stamp | Policies | Result |
| --- | --- | --- | --- |
| exclusive | any | any | refused |
| shared | exclusive | any | refused |
| shared | shared | differ for any use | refused |
| shared | shared | the same for every use | accepted as co-owner |

A refusal lists every earlier stamp, its owner, the public contact, which of your files matched, and the reason. Nothing is stored. Order of entry decides. The same check runs when files are added to a stamp.

Co-owners change their shared policy together. When one of them asks for a new policy, the others are told, and the change takes effect once every co-owner has asked for the same one. Until then the old policy stays in force for all of them.

An owner whose stamp was suspended after a case cannot register the same content again. They can write to the operator.

This means a party who stamps first holds the content until a case is decided. That is the cost of having no conflicting states, and the reason for the levels above and for the case process below.

## Cases, notices and suspension

![What happens to a case: anyone opens it, a person reads it, a notice gives the owner 14 days, and the stamp stays or is suspended.](img/case.svg)

Anyone can open a case against a stamp. Opening one obliges the owner to nothing and starts no clock: a report may be an honest complaint or an attempt to pressure an owner with a deadline. The full process is in the [case policy](DISPUTES.md). In short:

1. A person at the registry reads the case and the proof offered.
2. If it has merit, the registry issues a notice to the stamp's owner, by email to the contacts the owner gave, with a date to answer by (14 days unless stated otherwise). The owner can then read the claim with `grantstamp case <case>`.
3. While the notice is open the stamp shows "Under review", and agents are told to ask the user instead of refusing.
4. The owner answers with `grantstamp respond <case> --statement "..." --evidence <link>`.
5. No answer by the date: the stamp is suspended, and the owner is told.
6. An answer: an arbiter decides on the proof. If only the claimant has shown proof, the stamp is suspended. Otherwise it stays. The side that lost can appeal once.

A suspended stamp stops matching. Once the case is final, it no longer blocks other owners. Every step is written to the public log, without the claimant's name.

## Who answers for what

The owner answers for the truth of their claim and their policy. A person who relies on a stamp answers for how they use it. The registry records, checks the form of what it is given, and applies the rules on this page. It does not decide ownership.
