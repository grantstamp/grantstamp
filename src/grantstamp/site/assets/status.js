// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Status page: asks the registry, the witness file and PyPI directly from the visitor's browser.
(function () {
  "use strict";
  var G = window.Grantstamp;
  var results = {};
  // the project's mirrors: each copy's checkpoint, read where the copy is served
  var MIRRORS = [["grantstamp.io/registry", "https://grantstamp.io/registry/checkpoint"],
                 ["grantstamp.github.io/grantstamp-mirror", "https://grantstamp.github.io/grantstamp-mirror/checkpoint"]];
  var BEHIND = 6 * 3600;   // witnesses cosign every 30 minutes: a copy that keeps up is never this old

  function row(name, state, word, detail) {
    results[name] = state;
    var li = document.querySelector('[data-check="' + name + '"]');
    li.querySelector(".state").className = "state " + state;
    li.querySelector(".state").textContent = word;
    if (detail) li.querySelector(".detail").textContent = detail;
    overall();
  }
  function text(id, value) { var el = document.getElementById(id); if (el) el.textContent = value; }
  // a figure: the number in display type, anything wordier as a note under it
  function fig(id, value, note) {
    var el = document.getElementById(id);
    if (!el) return;
    el.textContent = value == null ? "" : value;
    if (note) { var s = document.createElement("small"); s.textContent = note; el.appendChild(s); }
  }
  function ago(seconds) {
    if (seconds < 60) return "just now";
    if (seconds < 90) return "a minute ago";
    if (seconds < 5400) return Math.round(seconds / 60) + " minutes ago";
    if (seconds < 129600) return Math.round(seconds / 3600) + " hours ago";
    return Math.round(seconds / 86400) + " days ago";
  }
  function bytes(n) {
    if (n == null) return "not reported";
    return n >= 1073741824 ? (n / 1073741824).toFixed(2) + " GB" : Math.round(n / 1048576) + " MB";
  }
  function overall() {
    var states = ["api", "db", "log", "witness"].map(function (k) { return results[k]; });
    if (states.indexOf(undefined) >= 0) return;
    var box = document.getElementById("overall");
    var worst = states.indexOf("down") >= 0 ? "down" : states.indexOf("warn") >= 0 ? "warn" : "up";
    box.querySelector(".dot").className = "dot " + worst;
    box.lastElementChild.textContent = { up: "All systems operational", warn: "Working, with something to look at", down: "The registry is having trouble" }[worst];
    text("checked", "Last checked at " + new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) + ".");
  }

  function check() {
    results = {};
    var t0 = performance.now();
    G.getJSON(G.api + "/healthz", 70000).then(function (h) {
      var ms = Math.round(performance.now() - t0);
      row("api", ms > 5000 ? "warn" : "up", ms > 5000 ? "Slow" : "Operational", "Answered in " + ms.toLocaleString("en-GB") + " ms from your browser");
      return G.getJSON(G.api + "/v1/status", 30000);
    }).then(function (s) {
      // the registry's last look at its database: it looks while the database is awake for other work
      var looked = s.database.checked ? ", " + ago(s.now - s.database.checked) : "";
      if (s.resting) {   // today's share of the database's free plan is spent: it opens when the jobs run
        row("db", "warn", "Resting", "Resting to stay within its free plan. It opens at " +
            new Date(s.resting.until * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) +
            " for a few minutes, while the project's jobs run." +
            (s.database.checked ? " It last answered " + ago(s.now - s.database.checked) + "." : ""));
      } else if (s.database.ok && s.database.bytes_limit && s.database.bytes >= s.database.bytes_limit) {   // 0.7.8
        row("db", "warn", "Full", "Checks go on, and nothing new is stored until the operator makes room" + looked);
      } else {
        row("db", s.database.ok ? "up" : "down", s.database.ok ? "Operational" : "Not answering",
            (s.database.ok ? "Answered the registry in " + s.database.ms + " ms" : "The registry could not read its database") + looked);
      }
      if (s.log) row("log", "up", "Operational", "Head is entry " + s.log.seq + ", " + s.log.hash.slice(0, 16) + "..., added " + ago(s.now - s.log.ts));
      else if (s.database.ok === null) row("log", "warn", "Unknown", "Not read while the registry rests");
      else row("log", "up", "Empty", "No entries yet");
      text("v-registry", s.version + (s.commit ? ", build " + s.commit.slice(0, 7) : ""));
      text("v-registry-since", "up since " + G.day(s.started));
      text("v-protocol", s.protocol);
      if (s.database.bytes == null) fig("n-db", null, s.database.ok === null ? "Not read while the registry rests" : "Not reported by this registry");
      else fig("n-db", bytes(s.database.bytes));
      if (s.database.features != null) {
        var lim = s.database.features_limit;
        if (lim) fig("n-store", (100 * s.database.features / lim).toFixed(s.database.features / lim < 0.1 ? 1 : 0) + "%", "of this registry's ceiling");
        else fig("n-store", s.database.features.toLocaleString("en-GB"), "fingerprint features stored");
      }
      witness(s);
      pypi("grantstamp", "v-client", s.version);
      pypi("grantstamp-server", "v-server");
    }).catch(function () {
      row("api", "down", "Not reachable", "No answer from registry.grantstamp.io");
      row("db", "warn", "Unknown", "Needs the API");
      row("log", "warn", "Unknown", "Needs the API");
      witness(null);
    });
    G.getJSON(G.api + "/v1/stats", 70000).then(function (s) {
      text("n-stamps", s.stamps.toLocaleString("en-GB"));
      fig("n-owners", s.owners.toLocaleString("en-GB"), s.verified_owners.toLocaleString("en-GB") + " verified a domain");
      text("n-files", s.files.toLocaleString("en-GB"));
      text("n-checks", s.checks_7d.toLocaleString("en-GB"));
      text("n-log", s.log_entries.toLocaleString("en-GB"));
    }).catch(function () {});
  }
  function witness(s) {
    fetch(G.witnessUrl, { cache: "no-store" }).then(function (r) { return r.text(); }).then(function (t) {
      var lines = t.trim().split("\n").filter(Boolean);
      var last = JSON.parse(lines[lines.length - 1]);
      var age = Date.now() / 1000 - last.at;
      var detail = lines.length + (lines.length === 1 ? " head" : " heads") + " saved. The newest is from " + G.day(last.at) + " and covers entry " + last.seq;
      // the log head can be a snapshot: compare only with a witness head saved before the registry last looked
      var looked = s && s.database && s.database.checked ? s.database.checked : Infinity;
      if (s && s.log && last.seq > s.log.seq && last.at <= looked) row("witness", "down", "Mismatch", "The witness is ahead of the log: entries were removed");
      else row("witness", age > 129600 ? "warn" : "up", age > 129600 ? "Stale" : "Operational", detail);
    }).catch(function () { row("witness", "warn", "Unknown", "Could not read the witness file from GitHub"); });
  }
  // A checkpoint's size, and the time of its newest cosignature. A cosignature holds a key hash, a time and a
  // signature: 76 bytes. The registry's own signature has no time. Nothing here is checked: an audit does that.
  function readCheckpoint(t) {
    var parts = t.split("\n\n");
    var newest = 0;
    (parts[1] || "").split("\n").forEach(function (line) {
      if (line.indexOf("\u2014 ") !== 0) return;
      var raw;
      try { raw = atob(line.slice(line.lastIndexOf(" ") + 1)); } catch (e) { return; }
      if (raw.length !== 76) return;
      var at = 0;
      for (var i = 4; i < 12; i++) at = at * 256 + raw.charCodeAt(i);
      newest = Math.max(newest, at);
    });
    return { size: parseInt(parts[0].split("\n")[1], 10), newest: newest };
  }
  function getText(url, ms) {
    var ctl = new AbortController();
    var timer = setTimeout(function () { ctl.abort(); }, ms);
    return fetch(url, { cache: "no-store", signal: ctl.signal }).then(function (r) {
      clearTimeout(timer);
      if (!r.ok) throw new Error(r.status);
      return r.text();
    });
  }
  function mirrors() {
    Promise.all(MIRRORS.map(function (m) {
      return getText(m[1], 20000).then(readCheckpoint).catch(function () { return null; });
    })).then(function (got) {
      var now = Date.now() / 1000, behind = 0;
      var notes = got.map(function (cp, i) {
        if (!cp || !cp.newest) { behind++; return MIRRORS[i][0] + " could not be read"; }
        if (now - cp.newest > BEHIND) behind++;
        return MIRRORS[i][0] + " holds " + cp.size + " entries, cosigned " + ago(now - cp.newest);
      });
      row("mirrors", behind ? "warn" : "up", behind ? "Behind" : "Operational", notes.join(". ") + ".");
    });
  }
  function pypi(name, id, running) {
    G.getJSON("https://pypi.org/pypi/" + name + "/json", 20000).then(function (j) {
      text(id, j.info.version);
      if (running && document.getElementById(id + "-state")) {
        text(id + "-state", j.info.version === running ? "same as the registry" : "registry runs " + running);
      }
    }).catch(function () { text(id, "could not ask PyPI"); });
  }
  G.getJSON("assets/build.json", 8000).then(function (b) {
    text("v-site", b.commit ? "Built " + G.day(Date.parse(b.built) / 1000) + " from " + b.commit.slice(0, 7) : "Local build");
  }).catch(function () { text("v-site", "Build details not published"); });

  check();
  mirrors();
  setInterval(check, 60000);
  setInterval(mirrors, 300000);
})();
