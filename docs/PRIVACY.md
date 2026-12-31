# Privacy notice

*Effective 9 December 2026, for the hosted registry at registry.grantstamp.io. "We" means the operator of that registry.*

**What we never receive:** your files. All fingerprinting happens on your machine or in your browser.

**When you check a file**, we receive:

- digests (a SHA-256 and sampled 64-bit feature hashes), file sizes and file types
- for a signed executable, the publisher's name that your client read from the file's signature
- the intended use and purpose
- licence tokens you saved, but only for stamps they were issued for
- your IP address
- if your client signs its requests, the key that signed them.

The client does not send the name of the folder you check or the names and paths of its files.

**When you check through maps**, from version 0.7, the registry's token service gets your features blinded, so it cannot read them. It sees how many of each kind you sent. A check against every registry (`grantstamp check --registries`) also sends your own registry, and no other, each image's hash and the features of owners' own procedures. When a check through its map matches one of its stamps, and you hold a licence for that stamp, it sends that licence with the stamp's id, so that registry learns which of its stamps matched. It sends nothing else about your files. That registry could register what it is sent before you do. `--maps-only` sends it nothing.

We store:

- a digest of the query, not the query itself
- for matches only, an event with the band, score, use and decision, the kind of caller (anonymous, agent or owner), a digest of the query, and a caller id. The caller id is different for every owner and changes every day. The key that makes it is deleted after two days, so it cannot be traced back to an address afterwards. Checks that a caller repeats within an hour are counted in one event
- a daily count of checks.

IP addresses are used in memory for rate limiting. They are not written to the database or to request logs.

**When you register an agent** (`grantstamp agent register`, or by sending a `Signature-Agent` header), we store its name, website, contact and public key. The name and website are public.

**When you register as an owner**, we store the name you chose, your private contact, public contact, website, public key, domain verification records (including the date the domain was registered), the version of the Terms you accepted and when, stamps (fingerprints, metadata, policy and any fingerprint procedures you publish) and webhook URL.

**When you register a stamp**, the client sends each file's fingerprints, size and type, and for a signed file its signature, the certificates in it, and any signed manifest. It does not send the folder's name or the files' names and paths. It names each file by its place in the upload instead, such as "#3". From version 0.6.7 we keep no file paths, including those that older clients sent. From version 0.7.9, the client first asks you on your machine which files are yours. Then it asks us who registered one of them first. For that it sends the title and the policy, and each file's SHA-256, size and type, with its marker and its signer. It then sends what a registration sends, but for your signed claim, so that you see every earlier stamp before you sign. We store nothing of these two steps. A file that somebody registered before you is left out after them. Of a file that you say is not yours, the client sends only the SHA-256, and nothing with `--no-shipped-list`. Up to version 0.7.9 it did so too for files that others signed, and for those that it left out without asking you. We keep that list and show how many files it has, not which. From version 0.7.10, the client also sends a random number with each upload, which we do not keep. The digests in your public claim cover it, so nobody can test a guess at your files with them. Version 0.7.10 can ask the owner of another stamp that claims such a file whether it is theirs. Our registry has that turned off for now, and we will say so here before we turn it on. Then we tell them which of their files it is and how many owners list it, and not who. We also tell you which files of your upload others list so. The public log gives the time of each registration, so an answer that changed at once would tell whose list it is. So what we tell of lists changes once a week, for all of them together. The list of a stamp that you withdraw can count until then. In a week with few registrations, somebody can still guess whose list it is. What you answer "mine" to stays on your machine. The report with your answers does too. We get its digest, how many questions you answered, and how many stayed open. We also get how many of each kind you answered with "mine", and how many names in your files you said are yours. Your signed claim holds these, and it is public.

**When you let go of a file.** Version 0.7.10 holds this, and our registry has it turned off for now. Once it is on, the client asks us which of your earlier stamps claim a file that you say is not yours. It asks so too about a file that it left out without asking you, for what you said of others. For that it sends the file's SHA-256, and we store nothing of it. With `--no-shipped-list`, it asks only about files that we have from your earlier stamps already. When you let go of files of a stamp (`grantstamp disclaim`), we get their SHA-256, a random number, and your signed statement that they are not yours. We delete the files' fingerprints and keep the rest. The statement is public. It holds how many files it is about, and a digest of their hashes that only somebody with the random number can check. We show that number and the hashes to you alone. When you withdraw the stamp, we keep the statement and those hashes, and delete the random number. Your later stamps leave those files out, as you said. Others are told as before that one owner says they are not theirs. They count toward the room of your account. Others may ship a file that you claim, and say that it is not theirs. Then we note with your account that file's SHA-256, and when we asked you about it. We delete that when no stamp of yours claims the file any more.

**What we keep sealed:** from version 0.6.7, we encrypt your private contact, your webhook URL, the names, profile links and notes from identity checks, an agent's contact, and the name and contact you give when you open a case. The key comes from the registry's own key, which we keep apart from the database. The identifier an identity check gives us, such as the one LinkedIn gives, we keep only as a keyed hash, since we only ever compare it. So a copy of the database alone does not hold any of them. We can still read them, to run the registry.

**When you put an identity on record:**

- *LinkedIn sign-in.* You are sent to LinkedIn and choose whether to share your name, photo and email address with Grantstamp.

    We read your name, whether LinkedIn has confirmed your email address, and an identifier that LinkedIn creates for Grantstamp only. We keep the name, the identifier and what was checked. Only we see them. Your stamps and the public log show the level, not your name.

    We do not keep your email address, your photo or the access token, and we do not read your connections, posts or anything else. LinkedIn learns that you signed in to Grantstamp.

    A registry may instead use LinkedIn's identity verification, where LinkedIn offers it. Then we also keep your profile link and which checks LinkedIn says you passed (such as identity or workplace), and the sign-in page says so.

- *Check by the registry.* We keep the name and public link you give us and a short note of what was checked. The name is published on your stamps.
- *Publisher certificate.* We keep the organisation named in the certificate, the name of the authority that issued it, and a hash of its public key. The organisation's name is published on your stamps. To check revocation we download the authority's public revocation list.

**When you recover an owner account**, we keep the new public key, how the recovery was proven and when. The request and its outcome are logged.

**When you open a case**, we store your name, contact, reason and links to your proof. The stamp's owner sees them only if we issue a notice. They are not published. The public log records only the case id, the stamp and the outcome.

**What is public:**

- owner names as the accounts chose them, and owners' websites
- identity levels, and names that were checked (a certificate's organisation, or a name we checked)
- public contacts
- verified domains and their registration dates
- stamps, policies and published fingerprint procedures
- the publishers named in the signatures of stamped files

These also appear in the public log as digests. Fingerprints, private contacts and names from LinkedIn are never published.

**Mirrors:** anyone may copy the public log and the public records of listed stamps, and the website and a second mirror do so every 30 minutes. A copy cannot change a record without failing the checks every client runs.

A mirror that keeps an old copy after you change or withdraw a stamp shows an old view, and checks that ask for a recent one refuse it. We cannot make third parties delete copies they made.

Unlisted stamps are not copied, and from version 0.4 the log names them only by a hash of their id.

If the registry publishes a check map, mirrors copy that too. It holds keyed tokens of fingerprints, which cannot be made without asking us. From version 0.7 everything else in it is sealed: each stamp's owner id, status and policy open only for someone who holds enough of a registered file to match it. It holds no names or contacts, and no titles of unlisted stamps. From version 0.7.2 a stamp's record lists the code-signing keys its owner proved, each as the SHA-256 of the public key. Anyone with a file signed with a key can work that out from the file.

**Who can see what:**

- owners see events and alerts about their own stamps, with callers shown only as caller ids
- the public sees stamps, owners and the transparency log
- we see the database.

**Retention:** events and alerts are deleted after 12 months, and those about checks before that when there are very many. Withdrawing a stamp deletes its fingerprints, and it takes no new ones. When a case about the stamp is under way or went against its owner, we keep the SHA-256 of the files that the owner takes out of it, with the owner's account. So that account cannot register them again (0.7.10). Its record (title, policy, owner and signed claims) stays public, marked as withdrawn, and in the transparency log. Cases are kept with the record of the stamp they concern.

**Processors and outside services:**

- a cache in front of the registry: Cloudflare, since 8 December 2026. It sees every request and its IP address, and keeps copies of public files such as the log.
- hosting: Render, whose own network edge is also run by Cloudflare
- the database: Neon
- sign-in: LinkedIn
- domain checks: DNS resolvers (Cloudflare and Google DNS-over-HTTPS), domain registration data services (RDAP and WHOIS), and certificate authorities' revocation servers

**Your rights:** write to privacy@grantstamp.io to get a copy of what we hold about your owner account, to correct your chosen name, website or private contact, or to delete your identity record.

You can change your public contact yourself (`grantstamp owner contact`) and withdraw stamps (`grantstamp withdraw`), which deletes their fingerprints.

If your identity record is deleted, your account can no longer register stamps until it goes on record again, and your live stamps say "Not on record".

Stamp records and transparency-log entries are append-only and are not deleted. They hold digests, and the names that were published. Entries about people carry a random salt. When your identity record is deleted, so are the salts of its entries, and their digests can no longer be checked against a guessed name.

**Children:** the service is not meant for anyone under 18, and owner accounts require that age.
