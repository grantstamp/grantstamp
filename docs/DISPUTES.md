# Dispute policy (draft)

**Who can file:** anyone, through the form linked on every stamp page (`/v1/disputes/new?stamp=…`) or `POST /v1/disputes`. Give your name, a contact address, the reason and evidence links.

**Typical reasons:**
- "This is my content."
- "The stamp claims third-party or open-source components."
- "The policy blocks lawful use."
- "The owner is impersonating someone."

**Process:**
1. The registry logs the dispute (it appears in the transparency log) and alerts the stamp's owner.
2. The owner has 7 days to respond with evidence, such as store-publisher pages, code-signing certificates, domain control or contracts.
3. A person decides; automated tools may summarise evidence but never decide.
4. The outcome is one of:
   - *rejected*: no change;
   - *upheld*: the stamp is suspended or files are removed;
   - *withdrawn*.
5. The outcome is recorded in the transparency log with a short public note.

**Interim measures:** while a dispute is open, the operator may mark a stamp as *conflict*. Agents then see the claim as disputed, and medium matches turn deny into ask.

**Repeat abuse:** owners with upheld disputes for false claims may be suspended. People who file abusive disputes may be rate-limited or blocked.

**Timelines:** acknowledgement within 3 business days; decision target 14 days.
