// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
import { fingerprintFile } from "./grantstamp-check.js";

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

drop.addEventListener("click", () => input.click());
drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
input.addEventListener("change", () => setFile(input.files[0] || null));
["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0] || null));

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const DECISION_WORDS = { allow: "Allowed", ask: "Ask the owner first", deny: "Not permitted", none: "No decision", "no-claim": "No claim found" };

function render(res, bundle) {
  const v = res.verdict;
  const top = res.matches[0];
  const f = bundle.files[0];
  const nHashes = (f.strings ? f.strings.h.length : 0) + (f.symbols ? f.symbols.h.length : 0);
  const sent = `${nHashes} string hashes and 1 SHA-256`;
  const seal = top && (v.decision === "deny" || v.decision === "ask" || v.decision === "allow")
    ? `<svg class="seal" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="45" class="stamp-ink" stroke-width="4"/><circle cx="50" cy="50" r="35" class="stamp-ink" stroke-width="1.5"/><text x="50" y="47" text-anchor="middle" class="stamp-text" style="font-size:12px">${esc(v.band)}</text><text x="50" y="63" text-anchor="middle" class="stamp-id" style="font-size:9px">match</text></svg>`
    : "";
  const owner = top ? top.owner : null;
  const ownerLine = owner
    ? `${esc(owner.name)} ${owner.verified ? `<span class="badge ok">verified ${esc(owner.verified_domains.join(", "))}</span>` : '<span class="badge warn">not verified</span>'}`
    : "—";
  out.innerHTML = `<div class="sheet">${seal}
    <p class="req">POST ${esc(api || location.origin)}/v1/check · use: ${esc($("#use").value)}</p>
    <dl>
      <dt>Decision</dt><dd><span class="pill ${esc(v.decision)}">${esc(DECISION_WORDS[v.decision] || v.decision)}</span></dd>
      <dt>Match</dt><dd>${top ? `<span class="pill band">${esc(v.band)}</span> <a href="${esc(top.stamp.page)}">${esc(top.stamp.title)} ${esc(top.stamp.version || "")}</a>` : "none"}</dd>
      <dt>Owner</dt><dd>${ownerLine}</dd>
      <dt>Guidance</dt><dd>${esc(v.guidance)}</dd>
      <dt>Sent</dt><dd>${esc(sent)} for ${esc(f.path)}; the file stayed in this browser.</dd>
      <dt>Receipt</dt><dd><code>${esc(res.receipt.slice(0, 64))}…</code></dd>
    </dl></div>`;
}

$("#go").addEventListener("click", async () => {
  if (!chosen) return;
  out.innerHTML = "";
  if (chosen.size > 256 * 1048576) {
    statusEl.textContent = "That file is over 256 MB. Use the command-line tool for large files: grantstamp check <path>.";
    return;
  }
  $("#go").disabled = true;
  try {
    statusEl.textContent = "Fingerprinting in your browser…";
    const bundle = await fingerprintFile(chosen, {
      onProgress: (p) => { statusEl.textContent = `Hashing strings in your browser… ${Math.round(p * 100)}%`; },
    });
    statusEl.textContent = "Asking the registry…";
    const body = { bundle, use: $("#use").value };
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
  }
});
