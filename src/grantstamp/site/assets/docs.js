// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Documentation pages: the version menu, and a collapsed menu on small screens.
(function () {
  "use strict";
  var sel = document.getElementById("docs-version");
  if (sel) {
    sel.addEventListener("change", function () {
      var page = location.pathname.split("/").pop() || "index.html";
      var target = "../" + sel.value + "/" + page;
      // Not every page exists in every version; fall back to that version's first page.
      fetch(target, { method: "HEAD" }).then(function (r) {
        location.href = r.ok ? target + location.hash : "../" + sel.value + "/index.html";
      }).catch(function () { location.href = "../" + sel.value + "/index.html"; });
    });
  }
  var menu = document.querySelector(".docs-nav details");
  if (menu && window.matchMedia("(max-width: 860px)").matches) menu.open = false;
})();
