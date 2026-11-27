// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Documentation pages: a collapsed menu on small screens. (Version links are written in at build time.)
(function () {
  "use strict";
  var menu = document.querySelector(".docs-nav details");
  if (menu && window.matchMedia("(max-width: 860px)").matches) menu.open = false;
})();
