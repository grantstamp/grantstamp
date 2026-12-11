// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Opening a case about a stamp: case.html?stamp=<stamp id>. The form names the stamp, from the website's mirror
// or the registry, and sends the case to the registry, which answers with a reference.
(function () {
  "use strict";
  var G = window.Grantstamp;
  var form = document.getElementById("f");
  var out = document.getElementById("out");
  var aboutEl = document.getElementById("about");
  var sid = new URLSearchParams(location.search).get("stamp") || "";
  if (!/^[a-z]{3,5}_[0-9a-z]{16}$/.test(sid)) {
    document.getElementById("none").hidden = false;
    return;
  }
  form.hidden = false;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function name(stamp) {
    var link = '<a href="' + esc(G.root + "s/" + sid) + '">';
    var what = [stamp && stamp.title, stamp && stamp.version].filter(Boolean).join(" ");
    if (what && stamp.owner && stamp.owner.name) what += ", registered by " + stamp.owner.name;
    aboutEl.innerHTML = "Use this if the content of " + (what
      ? link + esc(what) + "</a> (stamp <code>" + esc(sid) + "</code>)"
      : "stamp " + link + "<code>" + esc(sid) + "</code></a>") + " is yours, or if its claim blocks lawful use.";
  }
  name(null);
  G.getJSON(G.root + "registry/records/" + sid + ".json", 15000).then(function (rec) { return rec.stamp; })
    .catch(function () { return G.getJSON(G.api + "/v1/stamps/" + sid, 60000); })
    .then(function (stamp) { if (stamp && stamp.id === sid) name(stamp); })
    .catch(function () { /* the form works without the title */ });

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var fd = new FormData(form);
    var body = {
      stamp_id: sid, claimant: fd.get("claimant"), contact: fd.get("contact"), reason: fd.get("reason"),
      evidence: String(fd.get("evidence") || "").split("\n").map(function (s) { return s.trim(); }).filter(Boolean)
    };
    var button = form.querySelector("button");
    button.disabled = true;
    out.className = "";
    out.textContent = "Sending the case to the registry.";
    fetch(G.api + "/v1/disputes", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.ok) {
          out.className = "sent";
          out.textContent = "Received. Your reference is " + j.id + ". Keep it. You can check its status at " +
            j.status_url + ".";
          out.focus();
          return;
        }
        button.disabled = false;
        out.className = "error";
        var d = j.detail;
        var msg = typeof d === "string" ? d : (d && (d.detail || d.error)) || ("the registry answered " + r.status);
        out.textContent = (r.status === 429 ? "Too many cases from this connection just now. Your text is still here. " +
          "Try again in a minute. " : "Not sent: ") + msg;
        out.focus();
      });
    }).catch(function () {
      button.disabled = false;
      out.className = "error";
      out.textContent = "Not sent: the registry could not be reached. It may be waking up. Your text is still here. " +
        "Try again in a minute.";
      out.focus();
    });
  });
})();
