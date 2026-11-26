// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Where the website sends checks. Served by the registry itself: same origin.
// Served from GitHub Pages or the marketing domain: the public registry.
window.GRANTSTAMP_API = window.GRANTSTAMP_API || (
  /(\.github\.io|(^|\.)grantstamp\.(org|com|dev))$/.test(location.hostname) ? "https://registry.grantstamp.org" : ""
);
