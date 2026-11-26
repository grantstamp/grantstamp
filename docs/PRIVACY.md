# Privacy notice (draft)

*Draft for the hosted registry. Have counsel review it before relying on it.*

**What we never receive:** your files. All fingerprinting happens on your machine or in your browser.

**When you check a file**, we receive:
- digests (a SHA-256 and sampled 64-bit feature hashes);
- the intended use and purpose;
- any licence tokens you send;
- your IP address.

We store:
- a digest of the query, not the query itself;
- for matches only, an event with the band, use, decision and a salted, non-reversible hash of the caller (IP address for anonymous callers, key ID for signed callers);
- a daily count of checks.

IP addresses are used in memory for rate limiting and are not written to the database.

**When you register as an owner**, we store your name, contact, URL, public key, domain verification records, stamps (fingerprints, metadata and policy) and webhook URL. Owner names, verified domains, stamps and policies are public. Fingerprints are never published.

**Who can see what:**
- owners see events and alerts about their own stamps, with callers shown as salted hashes;
- the public sees stamps, owners and the transparency log;
- the operator sees the database.

**Retention:** events and alerts are kept for 12 months. Registrations are kept until withdrawn; withdrawn stamps stay in the transparency log as digests.

**Processors:** hosting (Render), database (Neon), and the DNS resolvers used for domain checks (Cloudflare and Google DNS-over-HTTPS).

**Your rights:** write to privacy@grantstamp.org to access, correct or delete your owner data. Transparency-log entries are append-only digests and cannot be removed.
