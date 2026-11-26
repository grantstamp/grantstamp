// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Stamp search: asks the registry for listed stamps and draws them as cards.
(function () {
  "use strict";
  var G = window.Grantstamp;
  var form = document.getElementById("search");
  var input = document.getElementById("q");
  var list = document.getElementById("results");
  var count = document.getElementById("count");
  var more = document.getElementById("more");
  var next = null, query = "", shown = 0, timer = null, run = 0;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function seal(verified) {
    return '<svg class="seal-s" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="45" class="stamp-ink" stroke-width="4"/>' +
      '<circle cx="50" cy="50" r="34" class="stamp-ink" stroke-width="1.5"/>' +
      (verified ? '<path d="M34 51l11 11 21-24" class="stamp-ink" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>' : "") + "</svg>";
  }
  function card(r) {
    var page = (G.api || location.origin) + "/s/" + r.id;
    return '<li><a class="card" href="' + esc(page) + '">' +
      "<h3>" + esc(r.title) + (r.version ? " <small>" + esc(r.version) + "</small>" : "") + "</h3>" + seal(r.owner.verified) +
      '<span class="by">' + esc(r.owner.name) + (r.owner.verified ? ' <span class="badge ok">verified</span>' : ' <span class="badge warn">not verified</span>') + "</span>" +
      '<span class="meta">' + esc(r.kind || "software") + ", " + r.files.toLocaleString("en-GB") + (r.files === 1 ? " file" : " files") +
      ", registered " + G.day(r.created) + "</span>" +
      '<span class="sid">' + esc(r.id) + "</span></a></li>";
  }
  function load(reset) {
    var mine = ++run;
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
          ? "No listed stamp matches “" + esc(query) + "”. Try fewer words, or <a href=\"check.html\">check a file</a> to see whether it is registered."
          : "No stamps are listed yet. <a href=\"docs/latest/owners.html\">Register the first one</a>.") + "</li>";
      } else {
        count.textContent = query ? shown + (next ? " or more" : "") + (shown === 1 ? " stamp matches" : " stamps match")
                                  : "Newest stamps first";
      }
    }).catch(function () {
      if (mine !== run) return;
      count.textContent = "";
      list.innerHTML = '<li class="empty" style="grid-column:1/-1">The registry did not answer. It may be waking up; try again in a minute, or see the <a href="status.html">status page</a>.</li>';
    });
  }
  function go(push) {
    query = input.value.trim();
    if (push) history.replaceState(null, "", query ? "?q=" + encodeURIComponent(query) : location.pathname);
    load(true);
  }
  form.addEventListener("submit", function (e) { e.preventDefault(); clearTimeout(timer); go(true); });
  input.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(function () { go(true); }, 350); });
  more.addEventListener("click", function () { load(false); });
  input.value = new URLSearchParams(location.search).get("q") || "";
  go(false);
})();
