# Roadmap

Where Grantstamp is going, version by version. No dates are promised.

Each version is proven by tests before it ships, including tests on real infrastructure. A version says what the software can do. The [status page](https://grantstamp.io/status.html) says who actually runs it. The words "independent" and "decentralized" wait until people outside the project run part of the network.

## 0.5: the story, and the rules for running the project

- A website that tells the story plainly: the problem, what others have done, the idea, how it works, and what is still missing.
- Documentation grouped by the reader's task.
- [How the project is run](GOVERNANCE.md), and this roadmap.
- One page that says what runs today. Every other page takes its status from it.
- No protocol changes.

## 0.6: owners keep their place in line

- A declared purpose unlocks only reading and decompiling, plus changes for accessibility. No purpose unlocks extracting, porting, redistributing or training.
- A refusal is signed, with its reason and the earlier stamps it cites.
- An owner can export their stamps with their proofs and move them to another registry, with proof of when each was first logged. A conflict at the destination goes to a case.
- Identity becomes a signed statement that the owner carries, checked by rule.
- Case decisions are signed by arbiters with keys of their own, separate from the registry's key. They can be appealed once.
- The log is anchored to Bitcoin every hour.
- The protocol says what "first" means within one registry and across several.

## 0.7: more than one registry

- Registries read each other's logs and refuse a conflict with any of them.
- Order across registries comes from the Bitcoin anchors, checked by each registry. When the anchors cannot tell, a case decides. A registry's own witnesses do not count as a clock, because a witness chooses the time it signs.
- Clients read from every registry on a signed list, and can write to any of them.
- Checks through mirrors no longer depend on one registry.
- A stamp signed with a key its owner has since replaced can move to a registry that never knew that key, with proof the destination checks itself.

## 1.0: stable and tested

- A frozen protocol.
- Arbiters from outside the project, chosen under written rules, with a second arbiter so that appeals go to someone else.
- An outside security review.
- A test network of several registries, witnesses and mirrors, attacked on purpose, in the test suite.
