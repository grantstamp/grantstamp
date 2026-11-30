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
  window.Grantstamp = { api: api, getJSON: getJSON, day: day, witnessUrl: WITNESS, root: root };

  // ---- parallax: the hero rosette's three inks drift at different speeds as the page scrolls (style.css)
  var hero = document.querySelector(".hero-sec");
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (hero && !still) {
    var ticking = false;
    var paint = function () {
      ticking = false;
      hero.style.setProperty("--py", Math.min(window.scrollY, 1600).toFixed(1));
    };
    window.addEventListener("scroll", function () {
      if (!ticking) { ticking = true; window.requestAnimationFrame(paint); }
    }, { passive: true });
    paint();
  }

  // ---- live facts (home page title block, footer line)
  var wantsLive = document.querySelector("[data-live], [data-build]");
  if (wantsLive) {
    // The hosted registry sleeps when nobody has called it for a while and can take up to a minute to wake,
    // so wait that long, say so while waiting, and never leave a cell blank.
    var state = function (dot, words) {
      document.querySelectorAll('[data-live="state"]').forEach(function (el) {
        el.innerHTML = '<span class="dot ' + dot + '"></span>' + words;
      });
    };
    var waking = setTimeout(function () { state("warn", "Waking up"); }, 4000);
    var status = getJSON(api + "/v1/status", 70000);
    status.then(function (s) {
      clearTimeout(waking);
      if (s.resting) state("warn", "Resting until " + new Date(s.resting.until * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }));
      else state(s.ok ? "up" : "down", s.ok ? "Operational" : "Database trouble");
      set("version", s.version, s.commit ? "Build " + s.commit.slice(0, 7) : "");
      if (s.log) set("log", "#" + s.log.seq + " " + s.log.hash.slice(0, 10) + "...", "Entry " + s.log.seq + ", hash " + s.log.hash);
      else set("log", "empty");
    }).catch(function () {
      clearTimeout(waking);
      state("warn", "Not answering");
      // the mirror still has a signed checkpoint: show its size rather than nothing
      fetch(root + "registry/checkpoint").then(function (r) { if (!r.ok) throw r; return r.text(); }).then(function (cp) {
        var lines = cp.split("\n");
        set("log", "#" + lines[1] + " (mirror)", "From the mirror, refreshed every 30 minutes. The registry did not answer.");
      }).catch(function () { set("log", "not available"); });
    });
    if (document.querySelector('[data-live="stamps"]')) {
      getJSON(api + "/v1/stats", 70000).then(function (s) {
        set("stamps", s.stamps.toLocaleString("en-GB"));
        set("owners", s.verified_owners.toLocaleString("en-GB") + " of " + s.owners.toLocaleString("en-GB") + " owners");
      }).catch(function () { set("stamps", "-"); set("owners", "-"); });
    }
    if (document.querySelector('[data-live="witness"]')) {
      fetch(WITNESS).then(function (r) { return r.text(); }).then(function (t) {
        var lines = t.trim().split("\n").filter(Boolean);
        var last = JSON.parse(lines[lines.length - 1]);
        set("witness", day(last.at), lines.length + (lines.length === 1 ? " head" : " heads") + " saved. The newest covers entry " + last.seq);
      }).catch(function () { set("witness", "-"); });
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

  // ---- the phone menu closes when a link in it is used (in-page links do not reload), on Escape,
  // when keyboard focus moves out of it, and on a click elsewhere, so it never covers what has focus
  document.querySelectorAll("details.menu").forEach(function (m) {
    m.addEventListener("click", function (e) { if (e.target.closest("a")) m.open = false; });
    m.addEventListener("focusout", function (e) { if (m.open && e.relatedTarget && !m.contains(e.relatedTarget)) m.open = false; });
    document.addEventListener("click", function (e) { if (m.open && !m.contains(e.target)) m.open = false; });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && m.open) { m.open = false; m.querySelector("summary").focus(); }
    });
  });

  // ---- copy buttons: <button data-copy="text">
  var said = document.createElement("p");
  said.className = "vh"; said.setAttribute("role", "status");
  document.body.appendChild(said);
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy]");
    if (!b || !navigator.clipboard) return;
    navigator.clipboard.writeText(b.dataset.copy).then(function () {
      var old = b.textContent;
      b.textContent = "Copied";
      said.textContent = "Copied to the clipboard";
      setTimeout(function () { b.textContent = old; said.textContent = ""; }, 1600);
    });
  });
})();
