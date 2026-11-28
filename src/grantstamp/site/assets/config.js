// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Where the website sends checks. Served by the registry itself: same origin.
// Served from GitHub Pages or the marketing domain: the public registry.
window.GRANTSTAMP_API = window.GRANTSTAMP_API || (
  /(\.github\.io|(^|\.)grantstamp\.io)$/.test(location.hostname) ? "https://registry.grantstamp.io" : ""
);

// Scripts run: lets the stylesheet start the hero's entrance before the first paint, not after it.
document.documentElement.classList.add("js");
