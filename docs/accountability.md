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

## Origin: what a stamp can make an agent do

A claim alone is a party's word. It can make an agent ask. It can make an agent refuse only when something ties the files checked to the stamp's owner. That is *origin*, and there are two ways to show it:

- **A key the owner proved.** A signed Windows executable carries its publisher's code-signing certificate. An owner proves they control that certificate's key by signing a fresh challenge with it (`grantstamp owner publisher`). A file the agent checks that is signed with that key shows origin for that owner's stamps. Keys are compared by the SHA-256 of the public key, never by the names in certificates: two companies can share a name.
- **An arbiter's confirmation.** For files that carry no signature, an owner writes to the registry with evidence. An arbiter checks it and confirms the origin of exact files of the stamp. A byte-for-byte copy of such a file shows origin. A modified copy does not.

| The owner's policy | Origin shown | No origin shown |
| --- | --- | --- |
| deny | deny, on a high or exact match | ask |
| ask | ask | ask |
| allow | allow | allow, marked as such |

When the file an agent checks is signed with a key the stamp's owner has not proven, the agent is told to ask, whatever the policy. The file names someone else as its publisher.

A key that two or more accounts proved shows origin for none of them, until the registry operator decides which account holds it. Both accounts are told. The operator withdraws the key from the other accounts (`grantstamp admin withdraw-key`). From then on, no other account can prove it while the account that holds it keeps it.

The design, and what it does not cover, is in [Origin before power](design/0.7.2-origin.md).

## Third-party files

The owner's copy of grantstamp reads every signature in the folder it registers, offline. A file signed with a key the owner has not proven carries no claim: it matches nothing, blocks no one and counts for no one. The stamp lists it as a third-party file, and from release 0.7.9 as shipped and not claimed. A signed runtime or library that you ship but did not write therefore never locks others out. To claim files signed with your own key, prove the key first, then register them.

From release 0.7.9, an owner is also asked about files that others may have made, before anything about the project is sent. Those that the owner says are not theirs are no part of the claim. The stamp lists them apart, as shipped and not claimed, and nothing is matched with them. The questions, and what a stamp says about them, are in [Which files are yours](owners.md#which-files-are-yours). The registry cannot check the answers. They are the owner's word, and the signed claim holds the digest of the report that they are in.

From release 0.7.10, such a list can also ask a question, at a registry that has that turned on. The public one has it off for now. Where another stamp claims one of those files, its owner is asked whether it is theirs, and learns how many owners say that it is not theirs. Many projects ship what one owner made, so a list takes nothing away. Nor does a number of lists, or no answer. If the file is not theirs, the owner signs that, and the stamp lets go of it for good. Its other files keep their place in line. More in [Letting go of a file](owners.md#letting-go-of-a-file).

The registry does not check signatures when files are registered. What a registrant says about its files can take a claim away from itself. It can touch another owner's files in one way only: a registrant that proved a key can say another stamp's exact files are signed with it, which puts changed copies of them in dispute, and their owner is told.

## No conflicting stamps

A stamp is exclusive, or shared with other owners who use the same policy. Before anything is stored, the registry looks for live stamps of other owners of which a new file is a copy. From release 0.7.7, a copy is a file that is one of the stamp's files byte for byte, from 1 KiB. A file under 1 KiB is no copy, and nor is one of the stamp's files under 1 KiB. A file of any size that carries the stamp's marker counts as a copy when anything else matches. Near copies are listed, and their originals' owners are told. Rules that refused them were tried in the first builds of 0.7.7. Each let a file registered later get its first owner's own file refused, so they wait for a rule that reads both files the same way whichever is new. Two files are the same bytes or not whichever came first. A hash counts only for the first owners that hold it, in the order the files came, so an earlier owner's file keeps its place while its stamp is live.

| Earlier stamp | New stamp | Policies | Result |
| --- | --- | --- | --- |
| exclusive | any | any | refused |
| shared | exclusive | any | refused |
| shared | shared | differ for any use | refused |
| shared | shared | the same for every use | accepted as co-owner |

A refusal lists every earlier stamp, its owner, the public contact, which of your files matched, and the reason. Nothing is stored. Order of entry decides. The same check runs when files are added to a stamp.

A stamp that the other layers find high in the new content, with no file a copy of its files, refuses nothing and makes no co-owner (0.7.7). The registry lists it in its answer, under `overlaps`, and tells its owner. Checks find both stamps, as before, and a case decides which one stands. Through release 0.7.6 every high match refused, and unrelated projects found high matches in each other all the time. They came from generated files, the structure of notebooks, flat images, and stock text that several files at medium carried. In the lab, 119 of 151 unrelated public repositories could not register as exclusive stamps. With this rule, 10 could not. Each holds files that the other holds too, byte for byte: vendored libraries, public data, test fixtures, files that tools and templates write, a badge, and workflow files one author reused. Of 120 copies made of 30 of those repositories, 89 were refused. The other 31 hold no file of 1 KiB or more as it was, and each is listed with its original found at high. A registry sees only what a client sends, and a copier can leave any layer out, so a refusal never stopped a copier anyway. It warns an honest registrant who is about to claim someone else's files. A listing warns them too, since the client asks at a terminal before it registers.

From release 0.7.5, this search grades the new content as a check does, but leaves out what its prose layer finds. Prose finds changed copies of a text in checks, such as a reflowed or lowercased one. But texts that many files carry, and data written as words, also match through it, so it does not by itself refuse a stamp. A reflowed copy of a stamped text can then be stamped by someone else. The registry lists such stamps in its answer, under `overlaps`, as it lists the stamps above, and tells their owners. Checks find both stamps, and a case decides which one stands.

Co-owners change their shared policy together. When one of them asks for a new policy, the others are told, and the change takes effect once each of them has asked for the same one. Until then the old policy stays in force for all of them. The registry finds a file's co-owners as it finds matches, and a file counts for the first two other owners who hold it. So a third co-owner of the same files is neither told nor waited for. Checks then take the strictest of the policies.

An owner whose stamp was suspended after a case cannot register the same content again, nor a reflowed copy of it, since this check keeps prose. They can write to the operator.

This means a party who stamps first holds the content of its files until a case is decided. That is the cost of refusing conflicting claims at registration, and the reason for the levels above and for the case process below. From release 0.7.7, stamps that match only through similar files can disagree. Checks take the strictest decision among them, and a case decides which stands. So someone can stamp a version of an owner's files that the owner has not stamped yet, and the owner's own registration of that version is then refused over the copies. The owner is told of the first stamp, and a case decides. One exception: a publisher whose signed files someone else stamped first can still register them, once it has proven its key. They become *signed-only* files: each counts only for copies signed with the publisher's key, and for those copies the publisher's stamp decides. A copy the key did not sign, such as a patched one, still follows the earlier stamp until a case is decided. That stamp shows no origin for it, so where its owner denies, agents ask. Where its owner allows, agents ask too when the earlier stamp holds the very bytes the publisher registered: those bytes are in dispute. So does a check of them from a client before 0.7.2, which reports no keys. The earlier stamp's owner is told of the signed-only files. A signature sent with someone else's very files works the same way, so it takes nothing from them: only the key's holder can sign a copy. From 0.7.7, a near copy sent with a signature is listed instead, as any near copy is. Checks of the original can then ask over it until a case decides.

Fingerprints count in the order they came to the registry. A fingerprint counts for the first two owners who hold it, and for at most their first 1,024 files. Later holders take nothing away from earlier ones, so opening accounts cannot erase anyone's match. Signed-only files are counted apart, for each key. So accounts that took a publisher's files first cannot keep its signed copies from it.

## Cases, notices and suspension

![What happens to a case: anyone opens it, a person reads it, a notice gives the owner 14 days, and the stamp stays or is suspended.](img/case.svg)

Anyone can open a case against a stamp. Opening one obliges the owner to nothing and starts no clock: a report may be an honest complaint or an attempt to pressure an owner with a deadline. The full process is in the [case policy](DISPUTES.md). In short:

1. A person at the registry reads the case and the proof offered.
2. If it has merit, the registry issues a notice to the stamp's owner, by email to the contacts the owner gave, with a date to answer by (14 days unless stated otherwise). The owner can then read the claim with `grantstamp case <case>`.
3. While the notice is open the stamp shows "Under review", and agents are told to ask the user instead of refusing.
4. The owner answers with `grantstamp respond <case> --statement "..." --evidence <link>`.
5. No answer by the date: the stamp is suspended, and the owner is told.
6. An answer: an arbiter decides on the proof. If only the claimant has shown proof, the stamp is suspended. Otherwise it stays. The side that lost can appeal once.

A suspended stamp stops matching. Once the case is final, it no longer blocks other owners. Until then it blocks a registration of the same content, so that a won appeal finds it unclaimed. That holds for an owner who shares the content with it too. Such an owner cannot register those files again, or change the policy, until the case is final. A rule for this is planned. Every step is written to the public log, without the claimant's name.

An arbiter can also confirm, with a signed statement, that exact files of a stamp come from its owner (`grantstamp arbiter origin`), and take that back the same way. The registry checks the arbiter's signature, keeps the statement and logs its digest. Anyone can see at `/v1/stamps/<stamp>/origin` which arbiter acted, what it did and when, with the digests the log holds. The statements themselves name exact files, so only the stamp's owner gets them, and can show them to anyone. They take effect in the order they were signed: one signed before a statement already applied is refused.

## Who answers for what

The owner answers for the truth of their claim and their policy. A person who relies on a stamp answers for how they use it. The registry records, checks the form of what it is given, and applies the rules on this page. It does not decide ownership.
