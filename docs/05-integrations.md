# 5. Run a registry

Everything needed to go live is free, except a domain. Paid services are listed separately and are not needed until you charge money or file for a trademark.

The sections on GitHub, PyPI, the MCP Registry, Zenodo, social posts and releasing are the project's own launch checklist. To run another registry you need the domain, the database, the web service, the cache in front, alerts and the operating notes.

## 5.1 What you need

| Service | Why | Cost | When |
| --- | --- | --- | --- |
| **GitHub** (organisation + public repo) | code, issues, CI, website (Pages), Docker images (GHCR), log witness | free | today |
| **Domain**, e.g. `grantstamp.io` | brand ownership, website, registry URL, email, owner verification | about $10 to $20 a year | today |
| **Neon** (Postgres) | registry database that survives restarts | free plan: 1 GB per project, no card | today |
| **Render** (web service) | runs the registry API from the Dockerfile | free plan (sleeps after 15 min idle) | today |
| **PyPI** | `pip install grantstamp` and `pip install grantstamp-server` | free | today |
| **MCP Registry** | makes the MCP server discoverable by AI clients | free | today |
| Cloudflare (DNS, email routing, web analytics) | DNS, `contact@` forwarding, privacy-friendly stats | free | optional |
| UptimeRobot | uptime alerts for `/healthz` | free plan | optional |
| Slack or Discord webhook | your own alerts | free | optional |
| Zenodo + Software Heritage | DOI and public archive per release (dated priority evidence) | free | recommended |
| Bluesky, Mastodon, LinkedIn, dev.to | promotion, partly automated | free | launch day |
| *Later:* USPTO trademark, attorney, company formation | legal protection | paid | when revenue or risk justifies it |

Sources for the free plans: [Render free web services](https://render.com/docs/free) (15-minute idle spin-down, ephemeral disk) and [Neon free plan](https://neon.com/pricing) (no card, permanent free plan).

## 5.2 GitHub (15 minutes)

1. Create an organisation named after the brand (`grantstamp`), or use your personal account. The MCP name in `server.json` and the README is `io.github.<org>/grantstamp`. Run `python scripts/rebrand.py Grantstamp --github-org <yours>` if your org name differs.
2. Create a **public** repository `grantstamp` with no template. Then push:

        unzip grantstamp.zip && cd grantstamp
        git init -b main && git add -A && git commit -m "Grantstamp 0.1.0"
        git remote add origin https://github.com/<org>/grantstamp.git && git push -u origin main

3. Settings > Pages > Source: **GitHub Actions**. Settings > Secrets and variables > Actions > Variables: add `SITE_DOMAIN` = `grantstamp.io` and `REGISTRY_URL` = `https://registry.grantstamp.io`.
4. Settings > Code security > enable **Private vulnerability reporting**. Settings > General > enable **Discussions** for community questions.
5. Settings > Environments > create `pypi` (used by the release workflow).

## 5.3 Domain and DNS (20 minutes plus propagation)

Buy `grantstamp.io` from any registrar (Cloudflare Registrar sells at cost, and Porkbun and Namecheap also work). GitHub Pages and Render handle certificates for you. Then add these records:

| Record | Name | Value | Purpose |
| --- | --- | --- | --- |
| A, four records | `@` | `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153` | website on GitHub Pages |
| AAAA, four records (optional) | `@` | `2606:50c0:8000::153` ... `2606:50c0:8003::153` | IPv6 for Pages |
| CNAME | `www` | `<org>.github.io` | www redirect |
| CNAME | `registry` | `<your-service>.onrender.com` (from Render) | the API |
| TXT | `_grantstamp` | `grantstamp-verify=<owner id>:<key id>` (from `grantstamp owner domain grantstamp.io`) | verify yourself as owner (dogfooding) |

In GitHub, add the custom domain under Settings > Pages *before* you create the DNS records, as [GitHub's documentation](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site) recommends. Then tick "Enforce HTTPS" once the certificate is issued.

**Email:** turn on your registrar's free forwarding (Cloudflare Email Routing, Porkbun or Namecheap) for `contact@`, `security@`, `legal@` and `privacy@`, pointing at your inbox. The Terms, the privacy notice and the case policy name these addresses.

## 5.4 Neon Postgres (5 minutes)

1. Sign up at neon.com with GitHub and create a project named `grantstamp`. Pick the region closest to your Render region (both have US-East options).
2. Copy the connection string. It looks like `postgresql://user:password@ep-xxxx.us-east-2.aws.neon.tech/neondb?sslmode=require`.
3. Keep it secret. It goes into Render as `GRANTSTAMP_DB`.

The registry creates its tables on first start, and adds new columns itself when you upgrade.

Storage is what fills first. It was measured at about 76 KB of database per registered executable ([bench/LOAD.md](../bench/LOAD.md)). Art or data files are estimated at about 16 MB per GB. Neon's free plan gives 1 GB per project, which holds about 12,000 executables or about 60 GB of game assets.

`GET /v1/status` reports the database size, and the fair-use ceilings in 5.12 stop one owner from filling it.

## 5.5 Render web service (10 minutes)

1. Sign up at render.com with GitHub, then choose **New > Blueprint** and pick the repository. `render.yaml` defines a free Docker web service.
2. Set the environment variables:

    - `GRANTSTAMP_DB`: the Neon connection string.
    - `GRANTSTAMP_PUBLIC_URL`: `https://registry.grantstamp.io`.
    - `GRANTSTAMP_REGISTRY_KEY`: a PEM key that keeps receipts verifiable even if the database is reset. From 0.6.7 it also seals private data in the database, so keep it here and never in the database. Generate it locally with `python -c "from grantstamp.crypto import generate_key, private_key_to_pem; print(private_key_to_pem(generate_key()).decode())"`.
    - Optional: `GRANTSTAMP_MAX_COST` and `GRANTSTAMP_MAX_MEMORY`, the most one check or upload may cost, and the most memory, in bytes, that its JSON and what it finds may take. The defaults, 300 million and 128 MB, are about twice what the largest real checks in the lab need (the implementation notes, under Matching and bands). `GRANTSTAMP_PROCESS_MEMORY` is the most memory, in bytes, that the whole process may have, for a container that does not say. The server names it in its first lines.
    - Optional: `GRANTSTAMP_MATCH_WAIT`, the seconds a check or an upload waits for its turn to match when another of its caller's waits or works, 20 by default. Any other waits for its turn. `GRANTSTAMP_BODY_BUDGET` is the bytes the bodies of requests at work may hold at once. Its default is the largest body and 8 MiB more.
    - Optional: `GRANTSTAMP_MAX_BODY`, the largest request the registry takes, in bytes, 64 MiB by default. With the default limits, the largest real requests in the lab brought the registry to about 270 MB of memory, and the most we could make it use was about 370 MB. So it runs on a free instance of 512 MB.
    - `GRANTSTAMP_LINKEDIN_CLIENT_ID` and `GRANTSTAMP_LINKEDIN_CLIENT_SECRET`: from your LinkedIn developer app, with the product "Sign In with LinkedIn using OpenID Connect" added and `https://registry.grantstamp.io/v1/identity/linkedin/callback` listed under Auth > Authorized redirect URLs. Without them, owners are told to write to you to be checked by hand.

    Paste secrets only into Render's environment settings, never into a chat, an issue or the repository.

3. Deploy, then open `https://<service>.onrender.com/healthz` and check that it shows `"ok": true` and the version you expect. `GET /v1/whoami` shows how the registry sees you. The `caller` value must stay the same when you add a made-up `X-Forwarded-For` header. On Render the registry reads `CF-Connecting-IP` for this without any setting.
4. Settings > Custom Domains > add `registry.grantstamp.io`, then create the CNAME from 5.3.

**Free-plan behaviour:** the service sleeps after 15 minutes without traffic and takes about a minute to wake. That is fine for a prototype. An UptimeRobot check every 5 minutes keeps it awake. One service running all month stays within Render's 750 free hours. Neon's free plan counts the database's compute by the hour, and suspends a project that uses up its monthly allowance.

So the registry lets the database sleep when there is no real work. Real work is an API, log or stamp page request. Health checks and the website's pages and files do not touch the database, except a search on the Stamps page. Status and stats read the database only within a minute of real work. Otherwise they answer from the last snapshot, up to 45 minutes old. If there is no healthy snapshot, they read it, and run the sweep.

The registry also keeps to a budget. It counts how long its database has been awake, from the start and the end of each use, and spends the month's allowance evenly over the days left. When today's share is spent, it rests. Then requests are let in only in the 3 minutes after each half hour, when the project's jobs run. A request turned away is turned away before its body is read. One let in must send all of its body first, and is asked again once it has. A request let in may begin to use the database for 30 seconds more, and one that has begun may finish. Every other use is refused at the database itself: a request that waits before its first use, the sweep, and work left running in the background. Other requests are told when it opens again. While it rests, status and stats answer from the last snapshot, however old. A backup run of the project's jobs waits for the next opening, and a job step that finds the registry closed leaves its work to the next one. So a flood of requests like the one in the tests cannot stop the database for the rest of the month. It can still use up a day's share within a few hours of midnight UTC, and then the registry is open only those few minutes each half hour until the next day.

The count is only as good as what the registry can see. Set the Neon compute's autoscaling maximum to `GRANTSTAMP_DB_CU`, because a bigger compute uses CU-hours faster than the registry counts. Neon also wakes the database now and then for its own work, so the budget stays well below the allowance. When the registry first starts with a budget, it cannot know what the month has used, so it assumes an even share so far. If the allowance runs out anyway, upgrading the Neon organization to Launch brings the database back at once. Launch bills by use, with no monthly minimum, and Neon does not collect invoices under $0.50.

For always-on with no cold starts, move to a paid instance (about $7 a month).

**Alternatives:**

- *Free, persistent, your own machine:* `grantstamp serve --host 127.0.0.1 --port 8000` behind a Cloudflare Tunnel. Install `cloudflared`, then:

        cloudflared tunnel login
        cloudflared tunnel create grantstamp
        cloudflared tunnel route dns grantstamp registry.grantstamp.io
        cloudflared tunnel run --url http://localhost:8000 grantstamp

    This needs the domain's DNS on Cloudflare. It is up only while your computer is on.

- *Cheap and always on:* a small VPS (about $4-6 a month). Run `git clone ...`, edit `Caddyfile`, then `docker compose up -d`. Caddy gets HTTPS certificates automatically, and SQLite lives on a Docker volume.

### A cache in front (recommended)

A free host often bills for outbound traffic past a monthly amount, or stops the service. A cache in front of the registry, such as a CDN, carries what is read most, so the host sends each file about once. The registry is ready for it. Tiles, checkpoints and map files say how long a cache may keep them. They refuse a query, so a cache keeps one copy of each. First-map evidence may be kept for a day. Stamp pages, records, proofs and badges may be kept too, so a popular stamp does not keep the database awake.

What to set at the cache, whichever one you use:

- Cache the paths that start with `/log/` or `/map/`, and `/v1/log/first-maps`, for as long as the registry's `Cache-Control` says.
- Cache the paths that start with `/s/` or `/v1/stamps/`, and ignore their query string. These are stamp pages, records, proofs and badges. With a website, a stamp's page is a redirect, which may be kept for a day. The cache keeps the others for as long as their `CDN-Cache-Control` says: a minute, or an hour once the registry can drop copies itself. Anything else under these paths says `no-store`. Browsers get `Cache-Control: no-cache`, so they ask the cache each time.
- Cache nothing else. The rest of the API answers each caller.
- Pass on the caller's address, and set `GRANTSTAMP_IP_HEADER` to the header that holds it. The registry's rate limits count callers by it.
- Do not challenge callers with pages or puzzles. Witnesses, mirrors and agents are programs, and a challenge stops them.
- Keep the registry reachable only through the cache, where your host allows it.

With Cloudflare's free plan, for `registry.grantstamp.io` on Render:

1. Add the custom domain in Render. Keep its DNS record at DNS only until Render issues the certificate.
2. Set SSL/TLS to Full (strict). Turn on Smart Tiered Cache, so each file travels from the registry through one Cloudflare data center.
3. Add a cache rule. When the hostname is the registry's, and the path starts with `/log/` or `/map/` or is `/v1/log/first-maps`, the response is eligible for cache. Its edge and browser TTLs follow the origin.
4. Add a second cache rule, for stamp pages. When the hostname is the registry's, and the path starts with `/s/` or `/v1/stamps/`, the response is eligible for cache. Its edge and browser TTLs follow the origin, and its cache key ignores the query string. The cache then keeps a stamp's page for a minute.
5. To keep it for an hour, let the registry drop it as soon as the stamp changes. In Cloudflare, open My Profile, then API Tokens, and create a custom token. Give it a single permission: Zone, then Cache Purge, then Purge. Limit it to the registry's zone. Set the token as `GRANTSTAMP_CLOUDFLARE_PURGE_TOKEN`, and the zone's ID, from its Overview page, as `GRANTSTAMP_CLOUDFLARE_ZONE`. The registry reads its own log for changes, and asks Cloudflare to drop the copies whose address starts with the stamp's page or record. It uses neither `Cache-Tag` nor `Cloudflare-CDN-Cache-Control`: a host that sits behind Cloudflare itself, as Render does, removes both before your zone sees them. A copy is kept under the name it was asked for. So the registry purges under the host of `GRANTSTAMP_PUBLIC_URL`, and keeps a copy asked for under any other name for a minute. If the cache serves the registry under another name, list every name in `GRANTSTAMP_CLOUDFLARE_HOSTS`. Every name must be in the one zone. A change made through the API drops its copies within seconds. One made with `grantstamp admin` drops them at the registry's next sweep, by the next tick at the latest.
6. Add the plan's one rate limiting rule, for paths that start with `/v1/`. Then 100 requests in 10 seconds from one address block it for 10 seconds.
7. Set the record to Proxied. Render runs on Cloudflare too, so every request for the name passes through your zone first, even one sent straight to Render's own address. Leave `GRANTSTAMP_IP_HEADER` unset. On Render it is `CF-Connecting-IP`, which still holds the caller's address.
8. In Render, under Settings and Custom Domains, set Render Subdomain to Disabled. Then the onrender.com address answers 404, and the cache is the only way in. Do this only when `GRANTSTAMP_PUBLIC_URL` is the custom domain, since the log's name comes from it.
9. Open `https://registry.grantstamp.io/v1/whoami` from two different networks, for example a laptop and a phone on mobile data. The two `caller` values must differ. If they are the same, every visitor shares one rate-limit bucket: set the record back to DNS only and check `GRANTSTAMP_IP_HEADER`.

## 5.6 PyPI (10 minutes)

1. Create an account at pypi.org and turn on two-factor authentication.
2. Account > Publishing > **Add a pending publisher**, twice: once for project `grantstamp` (the Apache-2.0 client) and once for `grantstamp-server` (the AGPL-3.0 registry). Both use your GitHub owner and repository, workflow `release.yml` and environment `pypi`. This is trusted publishing, so no token needs to be stored.
3. Release:

        git tag v0.1.0 && git push origin v0.1.0

    The release workflow builds both packages, publishes them to PyPI, creates a GitHub release, pushes `ghcr.io/<org>/grantstamp` and publishes to the MCP Registry.

4. On GitHub > Packages > grantstamp > Package settings, set the visibility to **Public**.

Publishing to PyPI early also claims both package names.

## 5.7 MCP Registry and directories (10 minutes)

The release workflow runs `mcp-publisher login github-oidc` and `mcp-publisher publish` using `server.json`. Two things must be true:

- the README must contain `mcp-name: io.github.<org>/grantstamp` (it does, in an HTML comment)
- the PyPI version must exist before publishing (the workflow waits 60 seconds).

To validate locally, [install `mcp-publisher`](https://modelcontextprotocol.io/registry/quickstart) and run `mcp-publisher validate`. Then submit the GitHub URL to community directories: Smithery, Glama, PulseMCP and mcp.so (free forms).

## 5.8 Zenodo and Software Heritage (5 minutes, recommended for priority evidence)

- **Zenodo:** log in with GitHub, open the GitHub tab, and switch on the `grantstamp` repository. Every GitHub release is then archived with a DOI and a date stamp. Add the DOI badge to the README.
- **Software Heritage:** submit the repository URL at softwareheritage.org > "Save code now". It archives the history with permanent identifiers (SWHIDs).

## 5.9 Alerts, uptime and witness

- **Your alerts:** create a Slack incoming webhook or a Discord channel webhook, then run `grantstamp owner webhook <url> --format slack` (or `--format discord`).
- **Uptime:** create a free UptimeRobot HTTP monitor on `https://registry.grantstamp.io/healthz` every 5 minutes, with email alerts.
- **Log witness:** `.github/workflows/witness.yml` commits the signed log head daily to `witness/heads.jsonl`, saves a copy under `witness/ots/` and timestamps that copy with OpenTimestamps. It needs the `REGISTRY_URL` variable from 5.2, and you can run it manually once to test. Check it with `grantstamp audit`.
- **Status page:** `status.html` on the website asks the registry, the witness file and PyPI from the visitor's browser. It needs no setup.

<a id="witnesses-and-mirrors"></a>
**Witnesses and mirrors (0.4).** The registry serves its log as tiles at `/log/` and signs checkpoints with its own key. Its origin is the public URL's host and path plus `/log`, unless `GRANTSTAMP_LOG_ORIGIN` says otherwise.

1. **Pin the log key.** After deploying, run `curl -s https://registry.grantstamp.io/v1/log/policy > src/grantstamp/logs/registry.grantstamp.io_log.policy`. On your own machine, with the registry's settings, run `grantstamp admin log-key` and check that it prints the same key as the `log` line. Then commit the file. Every client then trusts that key, and the Pages mirror below switches on.
2. **The GitHub witness.** Follow the setup at the top of `.github/workflows/cosign.yml`. It cosigns from a key the registry's host never sees. Start it with a timer: see [Pick a timer](join.md#pick-a-timer). It saves its state to the `witness-state` branch before it hands a cosignature in, with `grantstamp witness cosign --no-submit`, then `grantstamp witness submit`. Then set `GRANTSTAMP_WITNESS_POLICY` on Render to `witness github <its key>; quorum github`. From then on `/log/checkpoint` serves only checkpoints the witness has cosigned.
3. **Independent witnesses.** Ask operators of [C2SP witnesses](https://c2sp.org/tlog-witness) to witness the log, or ask someone you trust to run `grantstamp witness serve`. Add each one as `witness NAME KEY URL`. The registry pushes new checkpoints to every witness with a URL. Raise the quorum as they join, for example `group two 2 github w1 w2; quorum two`. A witness must never also run a host. A registry on the list of registries (0.7) must require a witness its operator does not run, so that every checkpoint it serves is one that witness cosigned: an order proof counts only those.
4. **Checks through hosts (experimental).** Set `GRANTSTAMP_MAP=1` to publish the check map and run the token service.

    - A new generation is built when stamps change, at most every 10 minutes, and logged. A Bitcoin beacon is no change (0.6.8).
    - The registry logs a new generation some minutes before witnesses cosign it. A copy or a check that finds a host one generation ahead of the log it trusts uses the generation before, which hosts keep (0.6.8).
    - `GRANTSTAMP_MAP_DIR` says where its files go. The default is a temporary folder. After a restart the registry writes the same generation again, without a new log entry, even after a beacon (0.6.9).
    - The token key comes from the registry key and `GRANTSTAMP_TOKEN_KEY_GENERATION` (1 by default). To stop new checks from using older copies, raise that number and restart. A new generation is then built and logged under the new key.
    - The web server builds maps that weigh up to 150,000, which takes some 140 MB of memory beside its other work. A feature weighs 1, a file 5, a stamp 3, and each 150 characters of a policy 1. Up to 0.7.7 the limit was 400,000 features, more than a server of 512 MB can build. `GRANTSTAMP_MAP_LIMIT` sets another limit, for a machine with more memory. For a bigger map still, run `grantstamp admin build-map` on such a machine.
    - A check through hosts accepts a host's map only if it is the current one, or was made in the last 2 hours (`--max-age`).

    See [Mirrors and witnesses](design/0.4-untrusted-nodes.md).

5. **The Pages mirror.** `.github/workflows/pages.yml` copies the log and the listed stamps to `https://grantstamp.io/registry/` each time it runs, checking everything against the pinned key. From 0.7 it copies the Bitcoin headers each beacon logged and each upload's commitment too, to `payloads/<tile>.json`, one file for each tile of 256 entries, each exactly as the log holds it, so an order proof can read them from mirrors. It copies each week's opening data of the check map as well. While the registry rests, they are copied on a later run. List it in `GRANTSTAMP_LOG_MIRRORS` so clients know where else to fetch. When the registry is asleep, the website reads the mirror instead.
6. **Bitcoin anchors (0.6).** The `anchor` job in `.github/workflows/cosign.yml` runs after each cosignature and, once an hour while the log grows, timestamps the newest cosigned checkpoint with OpenTimestamps. It keeps the anchors on the `anchors` branch, which it creates on its first run, and the Pages mirror publishes them at `https://grantstamp.io/registry/anchors`. Set `GRANTSTAMP_ANCHORS_URL` to that address, so the registry's descriptor names it. The job refuses to anchor a checkpoint that does not extend the last anchor, and fails where you can see it. Like the witness and website jobs, it installs only the tools pinned in `.github/tools-requirements.txt`, and runs grantstamp from the checkout. When you change a tool's version, write its new hashes there too.

## 5.10 Social automation (optional)

Add these repository secrets (Settings > Secrets > Actions), and `.github/workflows/announce.yml` posts each release automatically:

- `BLUESKY_HANDLE` and `BLUESKY_APP_PASSWORD` (Bluesky > Settings > Privacy and security > App passwords). Tip: use your domain as your handle (`@grantstamp.io`). Bluesky verifies it with a DNS TXT record.
- `MASTODON_INSTANCE` (e.g. `https://mastodon.social`) and `MASTODON_TOKEN` (Preferences > Development > New application, scope `write:statuses`).

X/Twitter posting through the API is paid, so post there by hand. The same goes for LinkedIn, Hacker News and Reddit, which work best posted by a person anyway.

## 5.11 Agent integrations

See [../integrations/README.md](../integrations/README.md): Claude Code (MCP and enforced hook), Claude Desktop, Cursor, VS Code, plain HTTP, the Python client, and instructions for AI providers.

## 5.12 Operating the registry

The registry gives a server that a caller names, such as an agent's key directory, 10 seconds to answer in full.

Operator commands need the same `GRANTSTAMP_REGISTRY_KEY` as the registry, since they open what it sealed. Run them on your own machine with the registry's settings, because a free web service on Render has no shell. Without it, or with another key, they stop before they change anything. They also stop until the registry has started once with 0.6.7.

| Task | Command |
| --- | --- |
| verify an owner's domain by hand (e.g. after an email check) | `grantstamp admin --db "$GRANTSTAMP_DB" verify-domain own_... example.com --note "emailed legal@"` |
| trust an AI provider's agent (full evidence) | `grantstamp admin --db ... trust-agent agt_...` |
| give a provider's agent its own rate limit | `grantstamp admin --db ... agent-limit agt_... 20000` (requests a minute, and `0` returns it to its class's) |
| let a new key take over an owner account, after checking who asks | `grantstamp admin --db ... approve-recovery rcv_... --note "what you checked"` (takes effect after `GRANTSTAMP_RECOVERY_DAYS`, 7 by default. Owners can also prove it themselves through a domain or LinkedIn) |
| what is waiting for you | `grantstamp admin --db ... queue` (new cases, notices and their dates, answers to read, recent lapses) |
| list and decide cases | `grantstamp admin --db ... disputes`, `grantstamp admin --db ... resolve dsp_... upheld --note "..."` |
| answer an access or deletion request | `grantstamp admin --db ... export-owner own_...`, `grantstamp admin --db ... erase-identity own_... [--provider linkedin]` |
| suspend an abusive owner or stamp | `grantstamp admin --db ... owner-status own_... suspended` stops the owner registering or changing stamps and takes their stamps out of search. Their stamps keep matching until you also run `stamp-status stamp_... suspended` for each. |
| remove the copy of the registry key that a database kept from its first start, once `GRANTSTAMP_REGISTRY_KEY` gives it (the registry's log says when there is one) | `grantstamp admin --db ... drop-stored-key` |
| correct an owner's name, website or private contact | `grantstamp admin --db ... owner-edit own_... --name "..." --url https://... --contact ...` (logged, without the private contact) |
| free the space a junk stamp took | `grantstamp admin --db ... purge-stamp stamp_... --note "..."` (suspends it and deletes its fingerprints<br>a stamp that its owner withdrew stays withdrawn. Its room comes back, and the registry keeps which files it let go of) |
| stats | `grantstamp admin --db ... stats` or `GET /v1/stats` |

Run these from your own machine with the Neon connection string. Each one is written to the transparency log.

**Settings that protect the registry** (environment variables on the server):

| Setting | Default | What it does |
| --- | --- | --- |
| `GRANTSTAMP_IP_HEADER` | `cf-connecting-ip` on Render, otherwise empty | The header your edge sets with the caller's address. Use it behind Cloudflare. |
| `GRANTSTAMP_PROXY_HOPS` | `1` | Without the header above: which entry of `X-Forwarded-For` to trust, counted from the right. Set it to the number of your own proxies. Entries further left come from the caller and are ignored. |
| `GRANTSTAMP_REQUIRE_IDENTITY` | `1` | Owners need an identity on record and a public contact before they can stamp. `0` turns this off, for a private registry. |
| `GRANTSTAMP_LINKEDIN_CLIENT_ID` / `_CLIENT_SECRET` | empty | Credentials of your LinkedIn developer app, for the one-time sign-in. Add `<public URL>/v1/identity/linkedin/callback` as a redirect URL in the app. Without them, owners are told to write to you. |
| `GRANTSTAMP_LINKEDIN_PRODUCT` | `signin` | `signin` uses Sign In with LinkedIn using OpenID Connect, which ties the owner account to a LinkedIn account. LinkedIn does not verify identities with it. `verified` uses Verified on LinkedIn (an identity check), if your app has that product. |
| `GRANTSTAMP_DOMAIN_MIN_AGE_DAYS` | 90 | A proven domain younger than this is shown as new and does not count as verified. |
| `GRANTSTAMP_CODESIGN_ROOTS` | empty | A PEM or DER file of code-signing roots to trust in place of the roots Microsoft trusts. For testing and private registries. |
| `GRANTSTAMP_QUOTA_STAMPS_UNVERIFIED` / `_VERIFIED` | 25 / 5,000 | Stamps one owner may hold. 0 means no ceiling. |
| `GRANTSTAMP_QUOTA_FEATURES_UNVERIFIED` / `_VERIFIED` | 250,000 / 2,000,000 | Fingerprint features one owner may store (about 90 bytes each). A file counts as 5 more, an image's hash as 4 and a stamp as 50 (0.7.8). |
| `GRANTSTAMP_QUOTA_FEATURES_UNVERIFIED_TOTAL` | 1,000,000 | Features all unverified owners may store between them, so throwaway accounts cannot fill the registry. |
| `GRANTSTAMP_QUOTA_FEATURES_TOTAL` | 4,000,000 | Features the whole registry may store. The default stays well inside a 1 GB database. The evidence that check maps keep may take half as much room again as these quotas allow. Once it takes half of that, the oldest goes, when it is two days old, and mirrors keep what they copied (0.7.8). Raise it when you have more room, and `GRANTSTAMP_MAX_COST` and `GRANTSTAMP_MAX_MEMORY` with it. `GET /v1/status` shows how much is used. |
| `GRANTSTAMP_DB_BUDGET_CU_HOURS` | 75 | CU-hours a month the registry lets its Postgres use, well below Neon's free 100. It spends them evenly by day, and rests between the project's jobs when today's share is spent. Set `0` for a database that is not counted by the hour. SQLite never rests. For these four settings, a value that is not a number is reported, and the default is used. |
| `GRANTSTAMP_DB_CU` | 0.25 | The database's compute size, to turn awake time into CU-hours. On Neon, set the compute's autoscaling maximum to the same size. |
| `GRANTSTAMP_TICK_MINUTES` / `_OPEN_MINUTES` | 30 / 3 | The project's jobs run at every tick, counted from midnight UTC, so a tick must divide a day. While resting, the registry lets requests in only for the first few minutes after each tick. |
| `GRANTSTAMP_LIMIT_ANONYMOUS` and the other `LIMIT_*` | 30, 600, 6,000 a minute | Rate limits per caller class. `LIMIT_CHANGE`, 600 a minute, is for an owner's changes of its stamps, tokens and account (0.7.8). `LIMIT_LOG`, 6,000 a minute, is for public reads of the database, by address: one for each, and for a long one another for every 100 entries of the log or 20,000 bytes (0.7.8). |
| `GRANTSTAMP_DB_ROOM` | 900,000,000 | Bytes that the database may take. Past them the registry stores nothing new and answers 507, and goes on answering checks, which then leave no events and alerts. Set it below what your database's plan allows. The default follows the quota above, 225 bytes for each feature and 100 MB at least. `0` means no limit. `GET /v1/status` shows the size, as `database.bytes`, and this limit. Events, and alerts about checks, keep to a fifth and a tenth of it. Postgres uses the room of deleted rows again, and gives it back only after `VACUUM FULL` (0.7.8). |
| `GRANTSTAMP_ACCOUNTS_A_DAY` | 100 | New accounts that one address opens in a day, of owners and agents, and requests to recover one. An IPv6 /64 counts in its /56 and its /48 too, and a /48 opens four times as many. `0` means no limit, for one address and for the 5 MB that new accounts add together. Most limits by the day are kept in memory, so they begin again when the server starts, and each server has its own (0.7.8). |
| `GRANTSTAMP_OPEN_REGISTRATION` | `1` | Set to `0` to stop new owner accounts. |
| `GRANTSTAMP_TERMS_VERSION` | `2026-11-27` | The version of the Terms owners must accept before stamping. Change it when you change the Terms. Owners are then asked to accept again. `none` turns acceptance off. |
| `GRANTSTAMP_SITE_URL` | empty | The website that shows this registry's stamps, such as `https://grantstamp.io`. Its address only, with no path, and not the registry's own. When set, the registry serves no pages of the site. Stamp pages, the case form and every page of the site are on the website, and the registry sends a visitor there, to the same path. Page links in its answers, its QR codes, its alerts and the notices owners embed point there too. The registry keeps its API, its log, its QR images and badges, its `security.txt`, and the pages that act on an account. When empty, the registry serves the site and stamp pages itself, so a registry of your own is complete without a website. A cache in front keeps each redirect of a stamp's page for a day, so a QR code scanned again does not wake the registry. Purge the cache after you change this setting. |
| `GRANTSTAMP_TERMS_URL` / `GRANTSTAMP_PRIVACY_URL` / `GRANTSTAMP_CASE_POLICY_URL` | the site's own pages | Where your Terms, privacy notice and case policy are. The pages that ship with the package are the hosted registry's: on a registry of your own, publish yours and point these at them. Set `GRANTSTAMP_CASE_POLICY_URL` where you run `admin notice` too, so the notice email links it. |
| `GRANTSTAMP_RETENTION_DAYS` | 365 | Events and alerts older than this are deleted, hourly. |
| `GRANTSTAMP_RECOVERY_DAYS` | 7 | Days between proving a lost-key recovery and the new key taking over. The current key can cancel in that time. |
| `GRANTSTAMP_MAX_SIGNATURES` | 500 | Publisher signatures verified per upload. Files beyond this are stored without a verified publisher. |
| `GRANTSTAMP_REVOCATION_BUDGET` | 10 | Seconds one upload may spend fetching revocation lists. After that, revocation is recorded as not checked. A list that could not be fetched is not tried again for 15 minutes. |
| `GRANTSTAMP_ARBITER_KEYS` | empty | The public keys of the arbiters, as a JSON list of JWKs. Each arbiter makes a key with `grantstamp keygen --role arbiter` and sends you the line `grantstamp arbiter key` prints. From then on the registry refuses a notice or decision no arbiter signed, and so do `admin notice` and `admin resolve`. The list is logged whenever it changes. |
| `GRANTSTAMP_APPEAL_DAYS` | 30 | Days the side that lost has to appeal a decision. |
| `GRANTSTAMP_LETTING_GO` | `0` | Set to `1` to let owners take single files out of a stamp for good. Owners are then also asked about files that others ship and say are not theirs ([Letting go of a file](owners.md#letting-go-of-a-file)). It is off until the project has checked every case of it, since reviews still find cases in which a file that an owner let go of comes back. So turn it on only to try it. Turning it off does not undo what owners signed while it was on. Say in your privacy notice what it keeps (0.7.10). |
| `GRANTSTAMP_PEERS` | empty | Registries this one takes moved stamps and identity attestations from: a JSON list of `{"url", "policy", "jwks"}`, with the text each peer serves at `/v1/log/policy` and the `jwks` from its `/.well-known/grantstamp`. Check both against a copy you trust before you list a peer. |
| `GRANTSTAMP_ANCHORS_URL` | empty | Where this log's Bitcoin anchors are published (see 5.9). |
| `GRANTSTAMP_CLOUDFLARE_HOSTS` | the host of `GRANTSTAMP_PUBLIC_URL` | The names the cache serves the registry under, separated by commas. All must be in the zone. The registry purges copies under each, and gives a copy asked for under any other name a minute. |
| `GRANTSTAMP_CLOUDFLARE_ZONE` / `_PURGE_TOKEN` | empty | The Cloudflare zone in front of the registry, and an API token that may only purge its cache. With both, Cloudflare keeps stamp pages, records, proofs and badges for an hour, and the registry drops a stamp's copies when the stamp, its owner or a case about it changes. Without them, the cache keeps them for a minute. It also keeps them a minute after each start until Cloudflare takes a first purge, and whenever purges are refused or keep failing. The registry says so in its service log. |
| `GRANTSTAMP_BITCOIN_SOURCES` | mempool.space and blockstream.info | Where the registry reads Bitcoin's blocks for its beacons: Esplora servers, separated by commas. It checks every header itself, from a block pinned in each release. `off` turns beacons off. |

### Owners and cases

```bash
grantstamp admin queue                         # what is waiting for you
grantstamp admin verify-identity <owner> --name "Name as published" --profile https://... --note "what you checked"
grantstamp admin disputes                      # open cases; --status noticed, answered, lapsed
grantstamp admin notice <case> --days 14 --sent-to legal@owner.example   # only after you judged that it has merit
grantstamp admin resolve <case> upheld --note "only the claimant showed proof"     # suspends the stamp
grantstamp admin resolve <case> rejected --note "the owner showed a dated source history"
```

- `verify-identity` is the route for owners who cannot or will not use LinkedIn. The name you record is published on their stamps.
- `notice` gives the owner 14 days unless you pass `--days`, or set `GRANTSTAMP_NOTICE_DAYS` where you run it.
- `notice` prints the owner's contacts and an email ready to send. Send it to the address you gave as `--sent-to`.
- Once arbiters are listed, an arbiter acts instead, with their own key: `grantstamp --registry URL arbiter notice <case> --days 14 --sent-to ADDRESS`, then `arbiter decide`, `arbiter appeal` and `arbiter decide-appeal`. The notice names only a salted digest of the address. Keep the salt it prints, to show later where the notice went.
- Only a notice with a recorded address can lapse. One that passes its date unanswered suspends the stamp on its own and tells the owner.
- Alerts made by these commands (a notice, a decision) reach the owner's webhook with the registry's next API, log or stamp page request. Health checks and the website's pages do not count, so it can take until the next witness or mirror job, usually within half an hour.
- `resolve ... upheld` needs an answered or lapsed notice first (`--without-notice` when the owner agrees). A decided case changes only with `--reopen`.

The rules are in [Who can stamp, and conflicts](accountability.md) and the [case policy](DISPUTES.md).

### Backups and rolling back

- **Before an upgrade,** take a Neon snapshot or branch of the database (Neon console > Branches > Create branch). New versions add columns and never remove them, so an older version can still run on the upgraded database. 0.6.7 is the exception. At its first start it seals private data and clears file paths, and an older version cannot read what is sealed. So make the branch before you upgrade to 0.6.7, and to roll back past it, restore that branch. The branch holds the plain values that 0.6.7 seals, so delete it once you no longer need to roll back. Neon also keeps the database's history for its restore window.
- **To roll back,** redeploy the previous image or commit on Render. If the new version wrote data the old one cannot read, restore the branch you made.
- **Rolling back from 0.7.8 to 0.7.7** works on the same database, with two gaps. 0.7.7 counts the checks that 0.7.8 added up for an hour as one, in `grantstamp alerts`, until 0.7.8 runs again. And 0.7.7 serves the evidence of maps that 0.7.8 wrote as empty documents, until 0.7.8 runs again. A mirror that copies them meanwhile keeps them empty. So stop its job while 0.7.7 runs, or delete what it copied then from its `first-maps` folder.
- **Keep `GRANTSTAMP_REGISTRY_KEY` somewhere safe** off Render. Without it, receipts and log heads issued so far cannot be verified against a new key, and what the registry sealed cannot be opened.

### Releasing a new version

1. Merge the release branch into `main`. Render redeploys the registry. The image installs only the files pinned in `server/image-requirements.txt`, by hash, and then the two packages from the checkout. After a change to either package's dependencies, run `python scripts/pin_image.py` with CPython 3.13 on x86_64 Linux. A test fails until you do.
2. Wait until `GET https://registry.grantstamp.io/v1/status` reports the new version, and check the stamp page and a check.
3. Then tag it: `git tag -a v0.7.2 -m "Grantstamp 0.7.2" && git push origin v0.7.2`. The release workflow publishes the client and server to PyPI. Tagging last means nobody installs a client that needs a registry feature before the registry has it. It builds both packages with the tools pinned in `.github/build-requirements.txt`, in a job that holds no credential, then publishes them from another job.
4. Once the new version is on PyPI, run `python scripts/pin_kit.py 0.7.2` with CPython 3.13 on x86_64 Linux. Copy `integrations/join/requirements.txt` to the repositories `grantstamp-witness` and `grantstamp-mirror` as `requirements.txt`. Forks keep the version they have until their owners take the new one.
