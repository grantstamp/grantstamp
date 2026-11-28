# 1. The problem

AI coding agents compress the engineering work of reverse engineering and porting from months or years into hours or days. Owners have no machine-readable way to tell those agents "this is mine, and this is what I allow." So the agents either help everyone, pirates included, or fall back on blunt rules that also block the owner's own people.

## What happened with GTA VI (as of November 26, 2026)

Dates and details are as reported by the sources linked in each row. Grantstamp is an independent open-source project. It is not affiliated with, endorsed by or speaking for Take-Two Interactive, Rockstar Games, Anthropic, GitHub or any other company named on this page.

| Date (2026) | Event |
| --- | --- |
| Nov 25 | Surviving forks report menus and world loading at very low frame rates; no verified playable build ([XDA](https://www.xda-developers.com/new-frontrunner-race-to-unofficially-bring-gta6-to-pc-already-hitting-5-7fps/)) |
| Nov 24 | GitHub processes Take-Two's DMCA notice and disables the Leonida project and its network of 3,007 repositories ([MLQ](https://mlq.ai/news/take-twos-dmca-notice-takes-down-gta-vi-pc-port-and-3007-github-repos/)) |
| Nov 23 | The leaked build's main executable appears. Within about three hours an unofficial build reaches the settings and legal screens ([TweakTown](https://www.tweaktown.com/news/114839/gta-6-boots-on-pc-only-3-hours-after-xbox-executable-leaked/index.html)) |
| Nov 21 | The Leonida recompilation repository opens |
| Nov 20 | A leaker posts an Xbox build without its executable. Take-Two's notice later calls these stolen game files ([TweakTown](https://www.tweaktown.com/news/114877/gta-6-pc-port-takedown-confirmed-take-two-cites-rockstars-ban-on-reverse-engineering/index.html)) |
| Nov 19 | GTA VI launches on PS5 and Xbox Series X\|S with no PC date |

PC Gamer described AI coding tools turning static-recompilation work that used to take months or years into hours or days ([PC Gamer](https://www.pcgamer.com/games/grand-theft-auto/gta-6-recomp-explained/)).

Three corrections keep the story honest:

1. **The trigger was a leak of a stolen build.** AI did not break console security; it sped up the engineering after the theft.
2. **Nobody has shown a playable port, and no revenue loss has been measured.**
3. **The owner did respond**, three days after the repository opened, but only after the work was public and forked thousands of times.

## Why speed is the real issue

A study of 86 Denuvo-protected Steam games found about a 20% average revenue loss when protection was cracked very early, and almost none when it held for twelve weeks ([Notebookcheck on Volckmann's study](https://www.notebookcheck.net/Decoding-Denuvo-s-impact-How-DRM-shields-early-game-revenue-by-up-to-20-percent.901313.0.html)). The money is lost in the window before an owner can respond. AI shrinks the attacker's time; nothing has shrunk the owner's.

## Why today's AI safeguards are not enough

In late October 2026 Anthropic added a Claude Code rule steering the model away from recreating specific existing games. Developers then reported refusals on their own and on commissioned work ([Tom's Hardware](https://www.tomshardware.com/tech-industry/artificial-intelligence/anthropic-confirms-new-claude-code-limits-to-prevent-game-cloning-users-report-opus-5-5-is-also-actively-blocking-reverse-engineering-tasks)). A rule that cannot see the owner has two failures at once:

- it blocks licensees, contractors and the owner's own developers;
- it misses renamed or lightly disguised copies.

Providers need precise, owner-supplied data: who owns this, what do they allow, and is this user a licensee?

## The gap

Rights infrastructure exists for media and for AI training. Examples are ISCC (ISO 24138), C2PA content credentials, RSL licensing terms, IETF AI preferences, Liccium's TDM·AI registry and the EU's opt-out registry study. None of it lets an agent ask, at task time and about a user-supplied executable or game build, "may I work on this file?" Grantstamp fills that column:

| Content type | Training | Inference / retrieval | **Agent operating on user-supplied files** | Output |
| --- | --- | --- | --- | --- |
| Text, images, audio, video | served | partly | not served | served |
| Source code | partly | partly | blunt rules only | partly |
| **Executables, game builds, firmware** | not served | not served | **not served (Grantstamp)** | after-the-fact takedowns |

## What Grantstamp does and does not do

Grantstamp is not DRM and not a court. It does not stop leaks or decide what is legal. It does three things:

1. Lets owners publish a signed claim and a per-use policy, without publishing content.
2. Lets cooperating agents check quickly and privately before they act, and lets licensees through.
3. Tells the owner within seconds when their content shows up in an agent's workflow, including someone probing for what no longer matches.

The goal is to give the owner back the response window that AI took away.
