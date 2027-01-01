# Roadmap

Where Grantstamp is going, version by version. No dates are promised.

Each version is proven by tests before it ships, including tests on real infrastructure. A version says what the software can do. The [status page](https://grantstamp.io/status.html) says who actually runs it. The words "independent" and "decentralized" wait until people outside the project run part of the network.

## 0.5: the story, and the rules for running the project

Released on 29 November 2026.

- A website that tells the story plainly: the problem, what others have done, the idea, how it works, and what is still missing.
- Documentation grouped by the reader's task.
- [How the project is run](GOVERNANCE.md), and this roadmap.
- One page that says what runs today. Every other page takes its status from it.
- No protocol changes.

## 0.6: owners keep their place in line

Released on 29 November 2026. Releases up to 0.6.10 added to it.

- A declared purpose unlocks only reading and decompiling, plus changes for accessibility. No purpose unlocks extracting, porting, redistributing or training.
- A refusal is signed, with its reason and the earlier stamps it cites.
- An owner can export their stamps with their proofs and move them to another registry, with proof of when each was first logged. A conflict at the destination goes to a case.
- Identity becomes a signed statement that the owner carries, checked by rule.
- Case decisions are signed by arbiters with keys of their own, separate from the registry's key. They can be appealed once.
- The log is anchored to Bitcoin every hour.
- The protocol says what "first" means within one registry and across several.

## 0.7: more than one registry, to read

Released in parts. 0.7.0 holds the list, the check against every registry, blinded tokens, the sealed map, and order proofs for exact copies. 0.7.1 makes root and list keys pairs, for after quantum computers, and readies a registry for a cache in front. 0.7.2 lets a stamp make agents refuse only when something ties the file to its owner: a key the owner proved, or an arbiter's confirmation ([Origin before power](docs/design/0.7.2-origin.md)). 0.7.3 puts stamp pages on the website, and the registry stops serving pages of the site. 0.7.4 stops the code fingerprints alone from matching plain text. 0.7.5 adds fingerprints for prose, so a reflowed, lowercased or excerpted copy of a text is found. 0.7.6 normalizes text in time in step with its length, on Windows and on older Pythons too. 0.7.7 refuses a registration only over a file that is one of the earlier stamp's files byte for byte, or carries its marker, and matches faster. 0.7.8 bounds what one request can take from a registry, so a small server goes on answering beside large ones. 0.7.9 asks owners, before they register, which files are theirs, and claims nothing in the others. 0.7.10 keeps what an owner answered from release to release, and never registers what they refused. It also holds the way to let go of single files of a stamp, which a registry has off until its operator turns it on. Planned next are fewer false alarms when a whole project is checked, a simpler way to keep the owner's answers, and room for more projects on the public map. Letting go of single files comes to the public registry once every case of it is checked. The check against every registry stays experimental until a second registry runs. Order proofs for near copies, and a witness the project does not run, follow in 0.7 releases after that.

- Tools check against every registry on a list that the project signs and publishes, reading each one through its map. Maps hold the fingerprint layers for code and text, and what the rules about publishers need. Images, recipes and licences are checked only at the user's own registry, which sees what it is sent, and every answer says which layers it could not check. A check that cannot reach a registry does not allow.
- When two uploads at two registries are about ten hours apart, and both logs kept their beacons and anchors, anyone can check from Bitcoin which came first, once the earlier registry's log has a witness its operator does not run. Anchors show that an upload existed before a Bitcoin block. Beacons, which every registry must log, show that it did not exist yet. Each upload commits to its own files, and the proof opens them from hosts. A registry's own witnesses do not count as a clock, because a witness chooses the time it signs. An anchor counts only for a log that a witness outside its registry cosigns.
- When the order cannot be shown, a check that would deny asks instead, and names both owners. Registries never open cases by themselves.
- Blinded tokens: a token service learns nothing about the features it is sent, and cannot make one match a map entry it does not match.
- A sealed map: every entry is filed under a token and sealed with that token's key. A host, a mirror or a crawler without the content sees only tokens and sealed entries. A file's owner and policy open only for someone who holds enough of the file to match it.
- The registry keeps less: no file paths, and private contacts, webhook addresses and identity records encrypted at rest. A check fetches the whole map while it is small, so a host cannot tell which parts it needed. Released in 0.6.7.
- The pinned witness policy requires a witness the project does not run.
- Token, map and tile reads, and order proofs, leave the registry's database asleep. Released in 0.7.0.
- Every public request reads the database a fixed number of times, however much the registry holds. A test holds each one to a budget. Released in 0.7.0.
- A mirror that falls behind says so, and fails once its copy is six hours old. The status page shows how far each mirror is behind. Released in 0.7.0.
- A registry that cannot be reached is named in every check, and the check cannot allow. One that closed in good standing stays readable while its token service answers, and a match there leads to "ask". One retired for misbehaviour is skipped, and named. Released in 0.7.0.
- Origin before power: a deny needs a file signed with a key its owner proved, or an exact file an arbiter confirmed. Otherwise it asks. Keys are compared, never names. A registrant's or a checker's word never strengthens a claim. A key holder's word can put copies of the exact files it names in dispute, so agents ask. Later accounts take nothing from earlier ones. Released in 0.7.2. Next: wording that calls an owner a claimant until origin is shown, more ways to show origin (package attestations, then a key notice built into files), and written rules for arbiters.
- Keys for after quantum computers, starting with the root. Before the project makes its first root, every root and list key becomes a pair of an Ed25519 key and an ML-DSA key. Released in 0.7.1. A signature counts only when both halves verify. The [plan](docs/design/post-quantum.md) says what a quantum computer would break, what it would not, and the steps after this one.

## 0.8: more than one registry, to register

- A registry refuses a conflict with any registry on the list, from signed answers that the owner's client gathers for a log size fixed in advance.
- Every upload is checked, and checked again for a day.
- The rules within one registry, such as publishers and exclusive stamps, hold across registries.
- A stamp signed with a key its owner has since replaced may move to a registry that never knew that key, with proof the destination checks itself.
- Registering without being read: an owner registers through the blinded function too, so a registry never holds readable fingerprints, paths or the titles of unlisted stamps. A record opens only with its stamp id or with the content. Listed stamps stay public, by their owners' choice.
- Proven code-signing keys are checked again on a schedule: a key whose certificate is revoked stops showing origin. An account recovered through a domain does not inherit keys without proving them again.
- The registry signs each checkpoint with ML-DSA too. An owner can commit to a post-quantum key, dated by the log's anchors. Tokens are derived so that a post-quantum function can be added beside the current one.

## 0.9: no single holder of the keys

- The token key is split among independent registries, so no single operator can evaluate it alone or test guesses offline, and a registry's stamps stay checkable while it is down.
- Every registry on the list has witnesses its operator does not run, and clients require them.
- Witnesses cosign with ML-DSA too, and clients require both kinds of cosignature from outside witnesses.

## 1.0: stable and tested

- A frozen protocol, in which every signed format names its algorithm. An audit can rest on Bitcoin anchors alone for history before a given day.
- Arbiters from outside the project, chosen under written rules, with a second arbiter so that appeals go to someone else.
- An outside security review.
- A test network of several registries, witnesses and mirrors, attacked on purpose, in the test suite.
