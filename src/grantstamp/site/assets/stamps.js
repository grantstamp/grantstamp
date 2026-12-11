// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Stamp search: draws listed stamps as cards. The first view comes from the website's mirror, so a visit does not
// wake the registry's database. A search, and "More" after one, ask the registry itself.
(function () {
  "use strict";
  var G = window.Grantstamp;
  var form = document.getElementById("search");
  var input = document.getElementById("q");
  var list = document.getElementById("results");
  var count = document.getElementById("count");
  var more = document.getElementById("more");
  var next = null, query = "", shown = 0, timer = null, run = 0, mirrored = null;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  // the Grantstamp seal appears only where something was checked: a verified domain
  function seal(verified) {
    if (!verified) return "";
    return '<svg class="seal-s" viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="21" class="seal-disc"/>' +
      '<circle cx="32" cy="32" r="29" class="stamp-ink" stroke-width="3.5"/><circle cx="32" cy="32" r="21" class="stamp-ink" stroke-width="1.6"/>' +
      '<path d="M40.5 23.5A12 12 0 1 0 44 32H33" class="stamp-ink" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  }
  function card(r) {
    var page = G.root + "s/" + r.id;      // the stamp's page on this site
    return '<li><a class="card" href="' + esc(page) + '">' +
      "<h3>" + esc(r.title) + (r.version ? " <small>" + esc(r.version) + "</small>" : "") + "</h3>" + seal(r.owner.verified) +
      '<span class="by">' + esc(r.owner.name) + (r.owner.verified ? ' <span class="badge ok">domain verified</span>' : ' <span class="badge none">no verified domain</span>') + "</span>" +
      '<span class="meta">' + esc(r.owner.identity ? r.owner.identity.label : "Not on record") + "</span>" +
      '<span class="meta">' + esc(r.kind || "software") + ", " + r.files.toLocaleString("en-GB") + (r.files === 1 ? " file" : " files") +
      ", registered " + G.day(r.created) + "</span>" +
      '<span class="sid">' + esc(r.id) + "</span></a></li>";
  }
  function fromRecord(r) {
    return card({ id: r.id, title: r.title, version: r.version, kind: r.kind, files: r.files || 0, created: r.created,
                  owner: { name: r.owner.name, verified: r.owner.verified, identity: r.owner.identity ? { label: r.owner.identity } : null } });
  }
  function load(reset) {
    var mine = ++run;
    mirrored = null;
    if (reset) { next = null; shown = 0; }
    count.textContent = "Searching";
    var url = G.api + "/v1/stamps?limit=24&q=" + encodeURIComponent(query) + (next ? "&before=" + next : "");
    G.getJSON(url, 60000).then(function (res) {
      if (mine !== run) return;
      if (reset) list.innerHTML = "";
      list.insertAdjacentHTML("beforeend", res.results.map(card).join(""));
      shown += res.results.length;
      next = res.next;
      more.hidden = !next;
      if (!shown) {
        count.textContent = "";
        list.innerHTML = '<li class="empty" style="grid-column:1/-1">' + (query
          ? "No listed stamp matches \"" + esc(query) + "\". Try fewer words, or <a href=\"check.html\">check a file</a> to see whether it is registered."
          : "No stamps are listed yet. <a href=\"docs/latest/owners.html\">Register the first one</a>.") + "</li>";
      } else {
        count.textContent = query ? shown + (next ? " or more" : "") + (shown === 1 ? " stamp matches" : " stamps match")
                                  : "Newest stamps first";
      }
    }).catch(function () {
      if (mine !== run) return;
      fromMirror(mine);
    });
  }
  // The newest listed stamps from the mirror, 24 at a time. When there is no mirror, ask the registry.
  function firstView() {
    var mine = ++run;
    query = "";
    G.getJSON(G.root + "registry/records/index.json", 15000).then(function (idx) {
      if (mine !== run) return;
      mirrored = (idx.stamps || []).filter(function (r) { return r.status === "active"; })
        .sort(function (a, b) { return (b.created || 0) - (a.created || 0); });
      list.innerHTML = "";
      shown = 0;
      showMirrored();
      if (!mirrored.length) {
        list.innerHTML = '<li class="empty" style="grid-column:1/-1">No stamps are listed yet. <a href="docs/latest/owners.html">Register the first one</a>.</li>';
      }
      count.textContent = "Newest stamps first, from the mirror updated " + G.day(idx.updated) + ". A search asks the registry.";
    }).catch(function () {
      if (mine !== run) return;
      load(true);
    });
  }
  function showMirrored() {
    var page = mirrored.slice(shown, shown + 24);
    list.insertAdjacentHTML("beforeend", page.map(fromRecord).join(""));
    shown += page.length;
    more.hidden = shown >= mirrored.length;
  }
  // The registry did not answer a search. Show what the mirror holds, saying so.
  function fromMirror(mine) {
    G.getJSON(G.root + "registry/records/index.json", 15000).then(function (idx) {
      if (mine !== run) return;
      var q = query.toLowerCase();
      var rows = (idx.stamps || []).filter(function (r) {
        return r.status === "active" && (!q || [r.id, r.title, r.version, r.owner && r.owner.name].join(" ").toLowerCase().indexOf(q) >= 0);
      });
      list.innerHTML = rows.slice(0, 48).map(fromRecord).join("") ||
        '<li class="empty" style="grid-column:1/-1">No listed stamp in the mirror matches.</li>';
      more.hidden = true;
      count.textContent = "The registry did not answer. This list comes from the mirror, updated " + G.day(idx.updated) + ".";
    }).catch(function () {
      if (mine !== run) return;
      count.textContent = "";
      list.innerHTML = '<li class="empty" style="grid-column:1/-1">The registry did not answer. It may be waking up. Try again in a minute, or see the <a href="status.html">status page</a>.</li>';
    });
  }

  function go(push) {
    query = input.value.trim();
    if (push) history.replaceState(null, "", query ? "?q=" + encodeURIComponent(query) : location.pathname);
    if (query) load(true); else firstView();
  }
  form.addEventListener("submit", function (e) { e.preventDefault(); clearTimeout(timer); go(true); });
  input.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(function () { go(true); }, 350); });
  more.addEventListener("click", function () { if (mirrored) showMirrored(); else load(false); });
  input.value = new URLSearchParams(location.search).get("q") || "";
  go(false);
})();
