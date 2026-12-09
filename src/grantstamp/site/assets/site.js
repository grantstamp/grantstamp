// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Shared behaviour for every page: the theme switch, the menus, live registry facts, tabs, copy buttons,
// drawings that engrave themselves into view, and the footer's build line.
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

  // ---- the rosette: after its opening it turns and beats without end (style.css). It rests while it is off
  // screen, so a reader who lands further down sees the opening when they come up. Its button pauses it.
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var rosette = document.querySelector(".rosette");
  if (rosette && !still) {
    var held = false, away = false;
    var hold = document.querySelector("[data-motion]");
    var rest = function () { rosette.classList.toggle("rest", held || away); };
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        away = !entries[entries.length - 1].isIntersecting;
        rest();
      }).observe(rosette);
    }
    if (hold) {
      hold.addEventListener("click", function () {
        held = !held;
        var label = held ? "Play the animation" : "Pause the animation";
        hold.classList.toggle("held", held);
        hold.setAttribute("aria-label", label);
        hold.title = label;
        rest();
      });
    }
  }

  // ---- the security page's tally: each kind of attack, with a mark for every defence, in place or planned.
  // It is built from the cards below it, so the two always agree.
  var WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
  document.querySelectorAll("[data-tally]").forEach(function (list) {
    var live = 0, planned = 0, kinds = 0;
    document.querySelectorAll(".threat[id]").forEach(function (card) {
      var l = card.querySelectorAll(".defences > li.live").length, p = card.querySelectorAll(".defences > li.planned").length;
      var marks = "";
      for (var i = 0; i < l + p; i++) marks += "<i" + (i >= l ? ' class="p"' : "") + ' style="--i:' + i + '"></i>';
      var li = document.createElement("li");
      li.innerHTML = '<a href="#' + card.id + '"><span class="ty-name"></span><span class="ty-bar" aria-hidden="true">' + marks +
                     '</span><span class="ty-n">' + l + " in place" + (p ? ", " + p + " planned" : "") + "</span></a>";
      li.querySelector(".ty-name").textContent = card.querySelector("h4, h3").textContent;
      list.appendChild(li);
      live += l; planned += p; kinds += 1;
    });
    var sum = document.querySelector("[data-tally-sum]");
    if (sum && kinds) {
      sum.textContent = (live + planned) + " defences against " + (WORDS[kinds] || kinds) + " kinds of attack: " +
                        live + " in place, " + planned + " planned.";
    }
  });

  // ---- a button that opens, or closes, every expandable part inside its target, such as every defence
  document.querySelectorAll("[data-open-all]").forEach(function (b) {
    var box = document.querySelector(b.getAttribute("data-open-all"));
    if (!box) return;
    var opening = b.textContent, closing = opening.replace(/^Open/, "Close");
    var shut = function () {
      return Array.prototype.some.call(box.querySelectorAll("details"), function (d) { return !d.open; });
    };
    var label = function () { b.textContent = shut() ? opening : closing; };
    b.addEventListener("click", function () {
      var open = shut();
      box.querySelectorAll("details").forEach(function (d) { d.open = open; });
      label();
    });
    box.addEventListener("toggle", label, true);
  });

  // ---- the header's height, kept in --bar-h: the home page's first screen fills the window under it, and a jump
  // to a chapter lands right under it. It changes when the header wraps or the text is zoomed.
  var bar = document.querySelector(".bar");
  if (bar && "ResizeObserver" in window) {
    new ResizeObserver(function () {
      document.documentElement.style.setProperty("--bar-h", bar.getBoundingClientRect().height + "px");
    }).observe(bar);
  }

  // ---- theme: light by default, dark when the reader picks it (config.js applies the choice before paint).
  // The new theme spreads from the switch like ink, where the browser can show it and motion is welcome.
  var THEME = "grantstamp-theme";
  var doc = document.documentElement;
  function theme() { return doc.getAttribute("data-theme") === "dark" ? "dark" : "light"; }
  function showTheme(t) {
    document.querySelectorAll('meta[name="theme-color"]').forEach(function (m) {
      m.setAttribute("content", t === "dark" ? "#1a1c21" : "#f3f3ef");   // the header's colour
    });
    document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
      b.setAttribute("aria-label", t === "dark" ? "Use the light theme" : "Use the dark theme");
      b.title = t === "dark" ? "Light theme" : "Dark theme";
    });
  }
  function setTheme(t) {
    doc.setAttribute("data-theme", t);
    try { localStorage.setItem(THEME, t); } catch (e) { /* kept for this page only */ }
    showTheme(t);
  }
  showTheme(theme());
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-theme-toggle]");
    if (!b) return;
    var next = theme() === "dark" ? "light" : "dark";
    if (still || !document.startViewTransition) { setTheme(next); return; }
    var r = b.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    doc.style.setProperty("--ink-x", x + "px");
    doc.style.setProperty("--ink-y", y + "px");
    doc.style.setProperty("--ink-r", Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)) + "px");
    doc.classList.add("inking");
    document.startViewTransition(function () { setTheme(next); }).finished.finally(function () {
      doc.classList.remove("inking");
    });
  });
  window.addEventListener("storage", function (e) {   // a choice made in another tab follows here
    if (e.key === THEME && (e.newValue === "dark" || e.newValue === "light")) setTheme(e.newValue);
  });

  // ---- the header lifts off the page once the page moves under it
  var bar = document.querySelector(".bar");
  if (bar) {
    var lift = function () { bar.classList.toggle("lifted", window.scrollY > 8); };
    window.addEventListener("scroll", lift, { passive: true });
    lift();
  }

  // ---- engraving: lines and drawings marked [data-draw], and the footer's guilloche, draw themselves
  // once they come into view. With reduced motion, or no observer, they are simply there.
  document.querySelectorAll("[data-draw] svg path").forEach(function (p) {
    var cls = p.getAttribute("class") || "";
    if (/\bln-dash\b/.test(cls) || p.getAttribute("stroke-dasharray")) return;
    p.setAttribute("pathLength", "1");
    p.classList.add("drw");
  });
  var drawn = document.querySelectorAll(".engrave, [data-draw]");
  if (still || !("IntersectionObserver" in window)) {
    drawn.forEach(function (el) { el.classList.add("drawn"); });
  } else {
    var reveal = function (entries, io) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        (en.target.gsDraws || [en.target]).forEach(function (el) { el.classList.add("drawn"); });
        io.unobserve(en.target);
      });
    };
    var figures = new IntersectionObserver(reveal, { rootMargin: "0px 0px -15% 0px" });   // tall drawings too, at any zoom
    // a line that is still clipped away has no area to see, so its box is watched instead
    var edges = new IntersectionObserver(reveal, { rootMargin: "0px 0px -40px 0px" });
    drawn.forEach(function (el) {
      if (!el.classList.contains("engrave")) { figures.observe(el); return; }
      var box = el.parentElement;
      box.gsDraws = (box.gsDraws || []).concat(el);
      edges.observe(box);
    });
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

  // ---- menus: the header's Docs menu, and the phone menu. One is open at a time. Each closes when a
  // link in it is used (in-page links do not reload), on Escape, when keyboard focus moves out of it, and on a
  // click elsewhere, so it never covers what has focus.
  var menus = Array.prototype.slice.call(document.querySelectorAll("details.menu, details.pop"));
  menus.forEach(function (m) {
    m.addEventListener("toggle", function () {
      if (m.open) menus.forEach(function (o) { if (o !== m) o.open = false; });
    });
    m.addEventListener("click", function (e) { if (e.target.closest("a")) m.open = false; });
    m.addEventListener("focusout", function (e) { if (m.open && e.relatedTarget && !m.contains(e.relatedTarget)) m.open = false; });
  });
  document.addEventListener("click", function (e) {
    menus.forEach(function (m) { if (m.open && !m.contains(e.target)) m.open = false; });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    menus.forEach(function (m) { if (m.open) { m.open = false; m.querySelector("summary").focus(); } });
  });

  // ---- copying. Every code box gets a copy button, shown on hover or focus and always on touch screens.
  // <button data-copy="text"> copies the text it names.
  var said = document.createElement("p");
  said.className = "vh"; said.setAttribute("role", "status");
  document.body.appendChild(said);
  var ICON = '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8.5" rx="1.6"/>' +
             '<path d="M10.5 5.5V3.6c0-.9-.7-1.6-1.6-1.6H4.1c-.9 0-1.6.7-1.6 1.6v5.3c0 .9.7 1.6 1.6 1.6h1.4"/></svg>' +
             '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7"/></svg>';
  document.querySelectorAll("pre").forEach(function (pre) {
    if (pre.closest(".code, .no-copy")) return;
    var box = document.createElement("div");
    box.className = "code";
    pre.parentNode.insertBefore(box, pre);
    box.appendChild(pre);
    // a box's own width and spacing move to its wrapper, so the button sits inside the box, at its corner
    ["maxWidth", "width", "marginTop", "marginBottom", "marginLeft", "marginRight"].forEach(function (k) {
      if (pre.style[k]) { box.style[k] = pre.style[k]; pre.style[k] = ""; }
    });
    var b = document.createElement("button");
    b.type = "button";
    b.className = "copy-code";
    b.setAttribute("aria-label", "Copy this code");
    b.innerHTML = ICON + '<span aria-hidden="true">Copy</span>';
    box.appendChild(b);
  });
  function copied(b, restore) {
    said.textContent = "Copied to the clipboard";
    setTimeout(function () { restore(); said.textContent = ""; }, 1600);
  }
  document.addEventListener("click", function (e) {
    if (!navigator.clipboard) return;
    var c = e.target.closest(".copy-code");
    if (c) {
      navigator.clipboard.writeText(c.parentNode.querySelector("pre").innerText.replace(/\n+$/, "")).then(function () {
        var label = c.querySelector("span");
        c.classList.add("done");
        label.textContent = "Copied";
        copied(c, function () { c.classList.remove("done"); label.textContent = "Copy"; });
      });
      return;
    }
    var b = e.target.closest("[data-copy]");
    if (!b) return;
    navigator.clipboard.writeText(b.dataset.copy).then(function () {
      var old = b.textContent;
      b.textContent = "Copied";
      copied(b, function () { b.textContent = old; });
    });
  });
})();
