// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Documentation pages: the menus fold on small screens, "On this page" follows the reader, and a thin line
// under the header shows how far down the page they are. (Version links are written in at build time.)
(function () {
  "use strict";
  var wide = window.matchMedia("(min-width: 1240px)");
  var narrow = window.matchMedia("(max-width: 860px)");
  var menu = document.querySelector(".docs-nav details");
  if (menu && narrow.matches) menu.open = false;
  var main = document.querySelector("main.prose");
  var docs = document.querySelector(".docs");
  if (!main || !docs) return;

  var heads = Array.prototype.slice.call(main.querySelectorAll("h2[id], h3[id]"));
  var h2s = heads.filter(function (h) { return h.tagName === "H2"; });
  function words(h) {
    var c = h.cloneNode(true);
    c.querySelectorAll(".anchor").forEach(function (a) { a.remove(); });
    return c.textContent.trim();
  }
  function link(h) {
    var a = document.createElement("a");
    a.href = "#" + h.id;
    a.textContent = words(h);
    return a;
  }

  // Pages built before 0.7.1 have no "On this page" list and no sections in the menu: they get them here.
  var toc = document.querySelector(".toc");
  if (!toc && h2s.length > 1) {
    toc = document.createElement("details");
    toc.className = "toc";
    toc.open = true;
    var sum = document.createElement("summary");
    sum.textContent = "On this page";
    var nav = document.createElement("nav");
    nav.setAttribute("aria-label", "On this page");
    var list = document.createElement("ol"), item = null;
    heads.forEach(function (h) {
      var li = document.createElement("li");
      li.appendChild(link(h));
      if (h.tagName === "H2" || !item) {
        list.appendChild(li);
        item = li;
      } else {
        var sub = item.querySelector("ol") || item.appendChild(document.createElement("ol"));
        sub.appendChild(li);
      }
    });
    nav.appendChild(list);
    toc.appendChild(sum);
    toc.appendChild(nav);
    docs.insertBefore(toc, main);
  }
  var here = document.querySelector('.docs-nav a[data-slug][aria-current="page"]');
  if (here && !here.parentNode.querySelector(".sections") && h2s.length > 1) {
    var secs = document.createElement("ul");
    secs.className = "sections";
    h2s.forEach(function (h) {
      var li = document.createElement("li");
      li.appendChild(link(h));
      secs.appendChild(li);
    });
    here.parentNode.appendChild(secs);
  }

  // The list opens beside the page on wide screens and folds above it on narrower ones.
  function fit() { if (toc) toc.open = wide.matches; }
  fit();
  if (wide.addEventListener) wide.addEventListener("change", fit);

  // Follow the reader: the section in view is marked in both lists, and a marker slides beside the list.
  var links = Array.prototype.slice.call(document.querySelectorAll('.toc a[href^="#"], .docs-nav .sections a[href^="#"]'));
  var tocNav = toc && toc.querySelector("nav");
  var mark = null;
  if (tocNav) {
    mark = document.createElement("span");
    mark.className = "mark";
    mark.setAttribute("aria-hidden", "true");
    tocNav.appendChild(mark);
  }
  var last = "";
  function spy() {
    var line = 120, cur = null;
    for (var i = 0; i < heads.length; i++) {
      if (heads[i].getBoundingClientRect().top - line <= 0) cur = heads[i]; else break;
    }
    var id = cur ? cur.id : "";
    if (id === last) return;
    last = id;
    var parent = "";   // an h3 in view also marks the section it belongs to
    if (cur && cur.tagName === "H3") {
      for (var k = heads.indexOf(cur); k >= 0; k--) if (heads[k].tagName === "H2") { parent = heads[k].id; break; }
    }
    var active = null;
    links.forEach(function (a) {
      var target = a.getAttribute("href").slice(1);
      var on = target === id || (target === parent && !a.closest(".toc"));
      a.classList.toggle("on", on);
      a.classList.toggle("in", target === parent && !!a.closest(".toc"));
      if (target === id && a.closest(".toc")) active = a;
    });
    if (mark) {
      if (active && toc.open) {
        mark.style.top = active.offsetTop + "px";
        mark.style.height = active.offsetHeight + "px";
        mark.style.opacity = "1";
        var box = toc;   // keep the marked line in view when the list scrolls on its own
        if (box.scrollHeight > box.clientHeight) {
          var top = active.offsetTop + tocNav.offsetTop;
          if (top < box.scrollTop + 40 || top > box.scrollTop + box.clientHeight - 60) box.scrollTop = top - box.clientHeight / 3;
        }
      } else {
        mark.style.opacity = "0";
      }
    }
  }

  // How far down the page: a thin line along the foot of the header.
  var bar = document.querySelector(".bar");
  var reading = null;
  if (bar) {
    reading = document.createElement("span");
    reading.className = "reading";
    reading.setAttribute("aria-hidden", "true");
    bar.appendChild(reading);
  }
  function progress() {
    var total = document.documentElement.scrollHeight - window.innerHeight;
    var done = total > 0 ? Math.min(1, Math.max(0, window.scrollY / total)) : 0;
    reading.style.transform = "scaleX(" + done.toFixed(4) + ")";
  }

  var ticking = false;
  function update() {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(function () {
      ticking = false;
      spy();
      if (reading) progress();
    });
  }
  window.addEventListener("scroll", update, { passive: true });
  window.addEventListener("resize", function () { last = ""; update(); });
  if (toc) toc.addEventListener("toggle", function () { last = ""; update(); });
  update();
})();
