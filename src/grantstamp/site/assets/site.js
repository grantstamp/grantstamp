// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Shared behaviour for every page: live registry facts, tabs, copy buttons, footer build line.
(function () {
  "use strict";
  var api = (window.GRANTSTAMP_API || "").replace(/\/$/, "");
  var WITNESS = "https://raw.githubusercontent.com/grantstamp/grantstamp/main/witness/heads.jsonl";
  var root = (document.currentScript && document.currentScript.src || "").replace(/assets\/site\.js.*$/, "");
  document.documentElement.classList.remove("js-off");

  function getJSON(url, ms) {
    var ctl = new AbortController();
    var timer = setTimeout(function () { ctl.abort(); }, ms || 20000);
    return fetch(url, { signal: ctl.signal }).then(function (r) {
      clearTimeout(timer);
      if (!r.ok) throw new Error(r.status);
      return r.json();
    });
  }
  function day(ts) {
    return new Date(ts * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  }
  function set(name, text, title) {
    document.querySelectorAll('[data-live="' + name + '"]').forEach(function (el) {
      el.textContent = text;
      if (title) el.title = title;
    });
  }
  window.Grantstamp = { api: api, getJSON: getJSON, day: day, witnessUrl: WITNESS };

  // ---- live facts (home page title block, footer line)
  var wantsLive = document.querySelector("[data-live], [data-build]");
  if (wantsLive) {
    var status = getJSON(api + "/v1/status");
    status.then(function (s) {
      document.querySelectorAll('[data-live="state"]').forEach(function (el) {
        el.innerHTML = '<span class="dot ' + (s.ok ? "up" : "down") + '"></span>' + (s.ok ? "Operational" : "Database trouble");
      });
      set("version", s.version, s.commit ? "Build " + s.commit.slice(0, 7) : "");
      if (s.log) set("log", "#" + s.log.seq + " " + s.log.hash.slice(0, 10) + "…", "Entry " + s.log.seq + ", hash " + s.log.hash);
    }).catch(function () {
      document.querySelectorAll('[data-live="state"]').forEach(function (el) {
        el.innerHTML = '<span class="dot warn"></span>Not reachable from here';
      });
    });
    if (document.querySelector('[data-live="stamps"]')) {
      getJSON(api + "/v1/stats").then(function (s) {
        set("stamps", s.stamps.toLocaleString("en-GB"));
        set("owners", s.verified_owners.toLocaleString("en-GB") + " of " + s.owners.toLocaleString("en-GB"));
      }).catch(function () {});
    }
    if (document.querySelector('[data-live="witness"]')) {
      fetch(WITNESS).then(function (r) { return r.text(); }).then(function (t) {
        var lines = t.trim().split("\n").filter(Boolean);
        var last = JSON.parse(lines[lines.length - 1]);
        set("witness", day(last.at), lines.length + " heads saved; the newest covers entry " + last.seq);
      }).catch(function () {});
    }
    var line = document.querySelector("[data-build]");
    if (line) {
      Promise.allSettled([status, getJSON(root + "assets/build.json", 8000)]).then(function (res) {
        var parts = [];
        if (res[0].status === "fulfilled") {
          var s = res[0].value;
          parts.push("Registry " + s.version + (s.commit ? ", build " + s.commit.slice(0, 7) : "") + ".");
        }
        if (res[1].status === "fulfilled" && res[1].value.commit) {
          var b = res[1].value;
          parts.push("Site built " + day(Date.parse(b.built) / 1000) + " from " + b.commit.slice(0, 7) + ".");
        }
        line.textContent = parts.join(" ");
      });
    }
  }

  // ---- tabs: <div data-tabs> with [role=tab] buttons and [role=tabpanel] panels in the same order
  document.querySelectorAll("[data-tabs]").forEach(function (box, n) {
    var tabs = Array.prototype.slice.call(box.querySelectorAll("[role=tab]"));
    var panels = Array.prototype.slice.call(box.querySelectorAll("[role=tabpanel]"));
    function show(i, focus) {
      tabs.forEach(function (t, k) {
        t.setAttribute("aria-selected", k === i ? "true" : "false");
        t.tabIndex = k === i ? 0 : -1;
        panels[k].hidden = k !== i;
      });
      if (focus) tabs[i].focus();
    }
    tabs.forEach(function (t, i) {
      t.id = t.id || "tab-" + n + "-" + i;
      panels[i].setAttribute("aria-labelledby", t.id);
      t.addEventListener("click", function () { show(i); });
      t.addEventListener("keydown", function (e) {
        var d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (d) { e.preventDefault(); show((i + d + tabs.length) % tabs.length, true); }
        if (e.key === "Home") { e.preventDefault(); show(0, true); }
        if (e.key === "End") { e.preventDefault(); show(tabs.length - 1, true); }
      });
    });
    var want = tabs.findIndex(function (t) { return location.hash && t.dataset.hash === location.hash.slice(1); });
    show(want >= 0 ? want : 0);
  });

  // ---- copy buttons: <button data-copy="text">
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy]");
    if (!b || !navigator.clipboard) return;
    navigator.clipboard.writeText(b.dataset.copy).then(function () {
      var old = b.textContent;
      b.textContent = "Copied";
      setTimeout(function () { b.textContent = old; }, 1600);
    });
  });
})();
