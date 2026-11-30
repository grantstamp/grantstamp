// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
//
// A timer for Grantstamp mirrors and witnesses that run as GitHub workflows. It runs on Cloudflare
// Workers, wakes up on the schedule in wrangler.toml and presses "Run workflow" on GitHub. It holds no
// witness key and copies no data. All it can do is start the workflows named in TARGETS.
//
// TARGETS is a list separated by spaces. Each item is OWNER/REPO:FILE. Two parts may follow it.
//   me/grantstamp-witness:witness.yml              start it on every wake-up
//   me/grantstamp-mirror:mirror.yml,60             start it only on the wake-ups at a multiple of 60 minutes
//   friend/grantstamp-witness:witness.yml@FRIEND   start it with the token in the secret named FRIEND
// GITHUB_TOKEN is a secret: a fine-grained token with "Actions: Read and write" on those repositories.
// A fine-grained token covers the repositories of one account or organisation. A workflow in someone
// else's repository needs their own token, in a secret of its own. Secret names use A to Z, 0 to 9 and _.

export function due(targets, minuteOfDay) {
  const out = [];
  for (const item of String(targets || "").split(/\s+/).filter(Boolean)) {
    const m = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+\.ya?ml)(?:,(\d+))?(?:@([A-Z][A-Z0-9_]*))?$/.exec(item);
    if (!m) throw new Error(`TARGETS: cannot read "${item}". Write OWNER/REPO:FILE, OWNER/REPO:FILE,MINUTES or either one with @SECRET at the end`);
    const every = m[3] ? Number(m[3]) : 5;
    if (every < 5) throw new Error(`TARGETS: "${item}" asks for less than 5 minutes`);
    if (minuteOfDay % every < 5) out.push({ repo: m[1], workflow: m[2], secret: m[4] || "GITHUB_TOKEN" });
  }
  return out;
}

export async function start({ repo, workflow, secret }, env, send = (...a) => fetch(...a)) {   // fetch called plainly, as Workers expects
  const token = env[secret];
  if (typeof token !== "string" || !token) throw new Error(`${repo} ${workflow}: the timer has no secret named ${secret}`);
  const r = await send(`https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "grantstamp-timer",
    },
    body: JSON.stringify({ ref: env.REF || "main" }),
  });
  if (!r.ok) throw new Error(`${repo} ${workflow}: GitHub answered ${r.status}. Is the token in ${secret} valid, and may it start workflows there?`);
  return `${repo} ${workflow}: started`;
}

export default {
  async scheduled(event, env, ctx) {
    const at = new Date(event.scheduledTime);
    const jobs = due(env.TARGETS, at.getUTCHours() * 60 + at.getUTCMinutes());
    const results = await Promise.allSettled(jobs.map((j) => start(j, env)));
    for (const r of results) console.log(r.status === "fulfilled" ? r.value : `FAILED ${r.reason.message}`);
    if (results.some((r) => r.status === "rejected")) throw new Error("some workflows were not started");
  },
};
