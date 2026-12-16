// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
import { fingerprintFile } from "./grantstamp-check.js?v=3b5a936ad8";

const $ = (s) => document.querySelector(s);
const api = (window.GRANTSTAMP_API || "").replace(/\/$/, "");
const drop = $("#drop");
const input = $("#file");
const statusEl = $("#status");
const out = $("#result");
let chosen = null;

function setFile(f) {
  chosen = f;
  const size = f ? (f.size >= 1048576 ? `${(f.size / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(f.size / 1024))} KB`) : "";
  $("#chosen").textContent = f ? `${f.name} (${size})` : "No file chosen yet";
  $("#go").disabled = !f;
}

drop.addEventListener("click", (e) => { if (e.target !== input) input.click(); });
input.addEventListener("change", () => setFile(input.files[0] || null));
["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0] || null));

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const DECISION_WORDS = { allow: "Allowed", ask: "Ask the owner first", deny: "Not permitted", none: "No decision", "no-claim": "No claim found" };
// 0.7.2: whether the registry tied the file to the owner. Without that, a claim can make tools ask, never refuse.
const ORIGIN_WORDS = {
  key: "Confirmed. The file is signed with a key that the owner proved.",
  arbiter: "Confirmed. An arbiter confirmed that this exact file comes from the owner.",
};
const NO_ORIGIN = "Not confirmed. A claim alone can make AI tools ask the owner first. It cannot make them refuse.";

function render(res, bundle) {
  const v = res.verdict;
  const top = res.matches.find((m) => m.stamp.id === v.stamp) || res.matches[0];
  const f = bundle.files[0];
  const nHashes = (f.strings ? f.strings.h.length : 0) + (f.symbols ? f.symbols.h.length : 0);
  const nProse = f.prose ? f.prose.h.length : 0;   // hashed runs of a plain text's letters (0.7.5)
  const parts = [`${nHashes} string hashes`, ...(nProse ? [`${nProse} hashes of runs of its letters`] : []), "1 SHA-256"];
  const sent = `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
  const seal = top && (v.decision === "deny" || v.decision === "ask" || v.decision === "allow")
    ? `<svg class="seal" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="45" class="stamp-ink" stroke-width="4"/><circle cx="50" cy="50" r="35" class="stamp-ink" stroke-width="1.5"/><text x="50" y="47" text-anchor="middle" class="stamp-text" style="font-size:12px">${esc(v.band)}</text><text x="50" y="63" text-anchor="middle" class="stamp-id" style="font-size:9px">match</text></svg>`
    : "";
  const owner = top ? top.owner : null;
  const level = owner && owner.identity ? owner.identity.label : "Not on record";
  const ownerLine = owner
    ? `${esc(owner.name)} <small>(name chosen by the account)</small> ${owner.verified ? `<span class="badge ok">domain verified: ${esc(owner.verified_domains.join(", "))}</span>` : '<span class="badge none">no verified domain</span>'}<br><small>${esc(level)}</small>`
    : "-";
  const decided = top && (v.decision === "deny" || v.decision === "ask" || v.decision === "allow");
  const originLine = decided ? (ORIGIN_WORDS[(top.decision || {}).origin] || NO_ORIGIN) : "-";
  out.innerHTML = `<div class="sheet">${seal}
    <p class="req">POST ${esc(api || location.origin)}/v1/check, use: ${esc($("#use").value)}</p>
    <dl>
      <dt>Decision</dt><dd><span class="pill ${esc(v.decision)}">${esc(DECISION_WORDS[v.decision] || v.decision)}</span></dd>
      <dt>Match</dt><dd>${top ? `<span class="pill band">${esc(v.band)}</span> <a href="${esc(top.stamp.page)}">${esc(top.stamp.title)} ${esc(top.stamp.version || "")}</a>` : "none"}</dd>
      <dt>Owner</dt><dd>${ownerLine}</dd>
      <dt>Origin</dt><dd>${esc(originLine)}</dd>
      <dt>Guidance</dt><dd>${esc(v.guidance)}</dd>
      <dt>Sent</dt><dd>${esc(sent)} for ${esc(f.path)}. The file and its name stayed in this browser.</dd>
      <dt>Receipt</dt><dd>Signed by the registry, ending <code>...${esc(res.receipt.slice(-16))}</code>
        <button type="button" class="link-btn" data-copy="${esc(res.receipt)}">Copy receipt</button>
        <small><a href="docs/latest/verification.html">How to verify a receipt</a></small></dd>
    </dl></div>`;
  // the answer appears below the form: bring it into view, and move focus to it for keyboard and screen reader users
  const still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  out.scrollIntoView({ behavior: still ? "auto" : "smooth", block: "start" });
  out.focus({ preventScroll: true });
}

$("#go").addEventListener("click", async () => {
  if (!chosen) return;
  out.innerHTML = "";
  if (chosen.size > 256 * 1048576) {
    statusEl.textContent = "That file is over 256 MB. Use the command-line tool for large files: grantstamp check <path>.";
    return;
  }
  $("#go").disabled = true;
  $("#go").textContent = "Checking...";
  try {
    statusEl.textContent = "Fingerprinting in your browser...";
    const bundle = await fingerprintFile(chosen, {
      onProgress: (p) => { statusEl.textContent = `Hashing strings in your browser... ${Math.round(p * 100)}%`; },
    });
    statusEl.textContent = "Asking the registry...";
    // send hashes only: not the file's name, here or as the bundle's root
    const sentBundle = { format: bundle.format, generator: bundle.generator, kind: bundle.kind,
                         files: bundle.files.map((e, i) => ({ ...e, path: `#${i}` })) };
    const body = { bundle: sentBundle, use: $("#use").value };
    const tok = $("#token").value.trim();
    if (tok) body.license_tokens = [tok];
    const r = await fetch(`${api}/v1/check`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : (j.detail && j.detail.error) || `registry answered ${r.status}`);
    statusEl.textContent = "";
    render(j, bundle);
  } catch (err) {
    statusEl.textContent = `Could not check the file: ${err.message}. If the registry is waking up, try again in a minute.`;
  } finally {
    $("#go").disabled = false;
    $("#go").textContent = "Check file";
  }
});
