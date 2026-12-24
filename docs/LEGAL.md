# Legal notes

*Version of 23 December 2026. For rights holders, authorities, courts, and anyone who audits this project. This page says how Grantstamp relates to some laws, and how to reach us about them. "We" means the project's maintainer, who also operates the hosted registry today. The page is not legal advice, and it does not claim that the project meets every rule it names.*

## In short

- Grantstamp records what owners say about their own files, so that AI tools can ask before they act. It decides nothing about ownership or the law.
- The registry stores fingerprints and statements. It never receives the files.
- To report a copyright infringement in the registry or in the project's repository, see [Copyright notices](#copyright-notices).
- To object to a stamp, open a case. A person decides, and the side that lost can appeal once. See the [case policy](DISPUTES.md).
- To ask for data as an authority, see [Requests from authorities](#requests-from-authorities).
- Write to legal@grantstamp.io.

## Who answers for what

| Part | What it is | Who answers for it |
| --- | --- | --- |
| The code | Open-source software and a protocol | The project, maintained by Souvik Das |
| The hosted registry | A prototype service at registry.grantstamp.io | Its operator, today the maintainer |
| Any other registry | The same software, run by someone else | Whoever runs it |

The [Terms](TERMS.md) and the [privacy notice](PRIVACY.md) cover the hosted registry only.

The registry answers a check with what the owner stated. It blocks nothing itself, and it takes nothing down. Whoever runs a tool decides whether the tool follows the answer.

## What a stamp is not

- **Not a copyright registration.** No office has examined it. In the United States, the owner of a US work generally needs a registration, or the refusal of one, before suing over it (17 U.S.C. 411(a)).
- **Not proof of ownership.** It shows that an account signed a claim over these fingerprints, and that the public log held the claim by a certain time.
- **Not a qualified time stamp.** EU law presumes the date of a qualified electronic time stamp to be right (Regulation (EU) No 910/2014, Article 41). Grantstamp's dates come from no qualified provider. They rest on a public log, its witnesses and Bitcoin, which anyone can check.
- **Not a lock.** It does not control access to a work, and it does not stop a copy.
- **Not a takedown notice.** Nothing is removed anywhere because a stamp exists.
- **Not a finding.** A match says that files are alike. It does not say that anyone infringed.

## How the project relates to some laws

### United States

- **Copyright notices (17 U.S.C. 512, part of the DMCA).** The registry stores texts that owners send: titles, descriptions, policies and fingerprint procedures. Such a text could infringe someone's copyright, and so could a file in the project's repository. We take notices about both, as described below.
- **Circumvention (17 U.S.C. 1201).** The software reads files that the person who runs it can already open. It breaks no encryption and no copy protection.
- **Copyright management information (17 U.S.C. 1202).** That section protects information such as an owner's name, terms of use, and numbers that refer to them. An owner can put a stamp's number into a file, or ship a signed manifest with it. Whether that counts is for a court to say. The software has no command that removes it.

### European Union

- **Text and data mining (Directive (EU) 2019/790, Article 4).** Anyone may mine works they can lawfully access, unless the owner reserved that right in an appropriate way. For works online, the directive names machine-readable means. A Grantstamp policy can refuse training, and a tool can read it. We do not say that a policy alone is a valid reservation. In December 2026, what counts as machine-readable is a question before the EU's Court of Justice. Owners of works online should also use the means that crawlers read, such as robots.txt.
- **AI Act (Regulation (EU) 2024/1689, Article 53(1)(c)).** Providers of general-purpose AI models must have a policy to respect EU copyright law, and to find and follow such reservations. That duty is theirs. Checking the registry is free. It is on no official list of ways to opt out.
- **Personal data (GDPR, Regulation (EU) 2016/679).** The [privacy notice](PRIVACY.md) says what the registry holds, for how long, and how to get, correct or delete it. Entries of the public log are never deleted. An entry holds its kind, an id, a time and a digest, and no name or text.

Other countries have rules of their own. This page does not cover them.

## Copyright notices

Send a notice to legal@grantstamp.io. It should hold what 17 U.S.C. 512(c)(3) asks for:

1. the signature of the copyright owner, or of someone who may act for the owner. A typed name is enough for us
2. the work that you say is infringed
3. the material, and where it is: a link, a stamp's id, or a file's path in the repository
4. your address, phone number and email address
5. a statement that you believe in good faith that neither the owner, the owner's agent nor the law allows this use
6. a statement that the notice is accurate and, under penalty of perjury, that you may act for the owner.

**What we do.** We confirm a notice within 3 business days. When it is complete, we act on it promptly, and tell the person who supplied the material. That can mean taking down a text or a file, suspending a stamp, or deleting its fingerprints. The public log keeps its entry, which holds a digest and not the material. A stamp's proof also shows its title, version and policies, as its owner signed them, and no command removes those. We cannot delete copies that others made of the public record.

**If your material was taken down by mistake,** send a counter-notice to the same address. It needs:

1. your signature
2. what was taken down, and where it was
3. a statement, under penalty of perjury, that you believe in good faith that this was a mistake, or that the material was misidentified
4. your name, address and phone number
5. a statement that you accept the US federal court for your address, or for ours if you live outside the United States, and legal papers from the sender of the notice.

We pass it on to the sender. We restore the material after 10 to 14 business days, unless the sender tells us of a court action (17 U.S.C. 512(g)).

Someone who knowingly misstates facts in either notice can be liable for damages (17 U.S.C. 512(f)). We suspend the accounts of owners who infringe repeatedly.

A notice about the project's code can also go to GitHub, which hosts it.

**Did someone stamp your work?** Open a case instead. The registry holds no copy of the work that could be removed. A case needs no lawyer, and a person reads it.

## Requests from authorities

**Much is public, and needs no request:**

- the log of every registration, change and decision
- each listed stamp, with its policy and signed claims
- the names that owners chose, and their public contacts
- the outcome of cases.

[Verify a stamp yourself](verification.md) shows how to check these without trusting us.

**The hosted registry also holds,** sealed in its database: private contacts, webhook addresses, identity records, and the names and contacts given in cases. For up to 12 months it keeps events about matches, with caller ids that change every day.

**It does not hold** files, file names, or the IP addresses of people who check. Its hosting and cache providers see network traffic. The privacy notice names them.

Send a request to legal@grantstamp.io. Name the authority, the law it relies on, the exact record, such as a stamp's or an owner's id, the period, and a contact that we can verify. We check every request, and give no more than the law requires. We tell the person concerned when the law allows it.

## Checking the project itself

- The registry shows the version and the commit that it runs at <https://registry.grantstamp.io/healthz>. The code of that commit is in the [repository](https://github.com/grantstamp/grantstamp).
- The [threat model](threat-model.md) states what the design does not protect against. The [security policy](../SECURITY.md) says how to report a problem.
- [How the project is run](../GOVERNANCE.md) says who decides what, which powers the operator has, and that each use of them is logged.
- The [changelog](../CHANGELOG.md) lists what each release changed, its mistakes included.
- The licences are in [NOTICE](../NOTICE): AGPL-3.0 for the server, CC BY 4.0 for the protocol text, Apache-2.0 for the rest. No licence covers the name and the seal. See the [trademark policy](../TRADEMARK.md).

## What we ask of others

- **Owners:** stamp only what you own or may act for. A stamp does not replace a copyright registration, a contract or a court.
- **People who run AI tools:** an answer is what an owner stated, not a ruling. No match is not permission.
- **Developers of AI models:** read what owners state about training. Your duties under copyright law and the AI Act stay yours.
- **Operators of other registries:** publish your own terms, privacy notice and contact for notices. Your country's rules for online services apply to you, and the project cannot take them on for you.
