// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Populates `blocked.html` with block metadata via textContent (XSS-safe).

import { enginesIn } from "./engines.js";
import { helpFor } from "./help.js";
import { describeReason } from "./reason.js";

const params = new URLSearchParams(window.location.search);
const hostEl = document.getElementById("blocked-host");
const reasonEl = document.getElementById("blocked-reason");
const detailEl = document.getElementById("blocked-detail");
const helpEl = document.getElementById("blocked-help");
const helpListEl = document.getElementById("blocked-help-places");
const enginesEl = document.getElementById("blocked-engines");
const engineListEl = document.getElementById("blocked-engines-list");
const backBtn = document.getElementById("go-back");

if (hostEl) {
  hostEl.textContent = params.get("host") || "unknown";
}
if (reasonEl) {
  reasonEl.textContent = describeReason(params.get("reason"));
}
if (detailEl) {
  detailEl.textContent = params.get("detail") || "blocked";
}

function linkTo({ name, url }: { name: string; url: string }): HTMLAnchorElement {
  const link = document.createElement("a");
  link.href = url;
  link.textContent = name;
  // The block page may be in an embedded frame, where such a site may refuse to open.
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  return link;
}

/** Shows `section` with `items` in its list, if there are any. */
function showList(section: HTMLElement | null, list: HTMLElement | null, items: (string | Node)[][]): void {
  if (!section || !list || items.length === 0) {
    return;
  }
  for (const parts of items) {
    const item = document.createElement("li");
    item.append(...parts);
    list.append(item);
  }
  section.hidden = false;
}

const places = helpFor(params.get("reason"), params.get("detail"));
showList(
  helpEl,
  helpListEl,
  places.map((place) => [linkTo(place), `: ${place.about}`]),
);
showList(
  enginesEl,
  engineListEl,
  enginesIn(params.get("engines")).map((engine) => [linkTo(engine)]),
);
if (backBtn) {
  backBtn.addEventListener("click", () => {
    window.history.back();
  });
}
