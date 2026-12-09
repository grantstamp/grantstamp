// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Where the website sends checks. Served by the registry itself: same origin.
// Served from GitHub Pages or the marketing domain: the public registry.
window.GRANTSTAMP_API = window.GRANTSTAMP_API || (
  /(\.github\.io|(^|\.)grantstamp\.io)$/.test(location.hostname) ? "https://registry.grantstamp.io" : ""
);

// Scripts run: lets the stylesheet start the hero's entrance before the first paint, not after it.
document.documentElement.classList.add("js");

// The theme: light, unless the reader picked dark on this site. It is set here, in the head, before the
// first paint, so a dark page never flashes light. The switch is in site.js. The choice stays on this device.
(function () {
  var picked = null;
  try { picked = localStorage.getItem("grantstamp-theme"); } catch (e) { /* storage is off: light */ }
  document.documentElement.setAttribute("data-theme", picked === "dark" ? "dark" : "light");
})();
