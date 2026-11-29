// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
//
// A timer for Grantstamp mirrors and witnesses that run as GitHub workflows. It runs on Cloudflare
// Workers, wakes up every 5 minutes and presses "Run workflow" on GitHub. It holds no witness key and
// copies no data. All it can do is start the workflows named in TARGETS.
//
// TARGETS is a list separated by spaces. Each item is OWNER/REPO:FILE or OWNER/REPO:FILE,MINUTES.
//   me/grantstamp-witness:witness.yml        start it on every wake-up (every 5 minutes)
//   me/grantstamp-mirror:mirror.yml,10       start it every 10 minutes
// GITHUB_TOKEN is a secret: a fine-grained token with "Actions: Read and write" on those repositories.

export function due(targets, minuteOfDay) {
  const out = [];
  for (const item of String(targets || "").split(/\s+/).filter(Boolean)) {
    const m = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+\.ya?ml)(?:,(\d+))?$/.exec(item);
    if (!m) throw new Error(`TARGETS: cannot read "${item}". Write OWNER/REPO:FILE or OWNER/REPO:FILE,MINUTES`);
    const every = m[3] ? Number(m[3]) : 5;
    if (every < 5) throw new Error(`TARGETS: "${item}" asks for less than 5 minutes`);
    if (minuteOfDay % every < 5) out.push({ repo: m[1], workflow: m[2] });
  }
  return out;
}

async function start({ repo, workflow }, env) {
  const r = await fetch(`https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "grantstamp-timer",
    },
    body: JSON.stringify({ ref: env.REF || "main" }),
  });
  if (!r.ok) throw new Error(`${repo} ${workflow}: GitHub answered ${r.status}. Is the token valid, and may it start workflows there?`);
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
