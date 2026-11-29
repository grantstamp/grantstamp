# Case policy

Effective 27 November 2026. This policy applies to the registry at registry.grantstamp.io. Other registries running the same software set their own.

**Who can open a case:** anyone, through the form linked on every stamp page (`/v1/disputes/new?stamp=...`) or `POST /v1/disputes`. Give your name, a contact address, the reason and links to your proof.

**Typical reasons:**

- "This is my content, and someone else stamped it first."
- "The stamp claims third-party or open-source components."
- "The policy blocks lawful use."
- "The owner is impersonating someone."

**Opening a case does not start a clock.** A case may be an honest complaint or an attempt to pressure an owner. The stamp's owner owes no answer until the registry issues a notice, and is not told who opened the case until then.

**Process:**

![What happens to a case: anyone opens it, a person reads it, a notice gives the owner 14 days, and the stamp stays or is suspended.](img/case.svg)

1. The registry records the case. The public log gets an entry with the case id and the stamp, not the claimant's name or contact.
2. A person reads it and the proof offered.
3. If the case has no merit, it is rejected and nothing changes.
4. If it has merit, the registry issues a **notice**: it emails the stamp's owner at the contacts the owner gave and alerts them, with a date to answer by. The date is 14 days after the notice unless the notice says otherwise.

    The registry records where the notice was sent. A notice that was never sent cannot suspend anything.

    From then on the owner can read the claim, including the claimant's name, contact and proof, with `grantstamp case <case>`.

5. While the notice is open, the stamp page shows "Under review", and agents that check the content are told to ask their user rather than refuse.
6. The owner answers with a statement and proof, such as store-publisher pages, code-signing certificates, dated source history, contracts or registrations: `grantstamp respond <case> --statement "..." --evidence <link>`.
7. **No answer by the date:** the stamp is suspended, and the owner is told.
8. **An answer:** a person reads both sides. If only the claimant has shown proof, the case is upheld and the stamp is suspended. Otherwise the case is rejected and the stamp stays.
9. The outcome is recorded in the public log with a short note. The claimant's name and contact are not published.

**What suspension means:** the stamp stops matching and no longer blocks other owners, so the claimant can then register. The stamp's owner cannot register the same content again. They can write to the registry.

The stamp's record and log entries remain. The registry suspends a stamp without a notice only when its owner agrees, and the log entry says so.

**Decided cases** stay decided, and the stamp's owner is told the outcome. The registry reopens a case only when new proof is offered. A reopening has its own entry in the log.

**What the registry does not do:** it does not decide who owns content in law. It decides only whether a stamp stays in the registry, on the proof it was shown.

**Repeat abuse:** owners with upheld cases for false claims may be suspended. People who open abusive cases may be rate-limited or blocked.

**Timelines:** acknowledgement within 3 business days, and a first decision on merit within 14 days.

**Contact:** legal@grantstamp.io.
