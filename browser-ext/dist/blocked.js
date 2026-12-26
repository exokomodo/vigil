// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Populates `blocked.html` with block metadata via textContent (XSS-safe).
import { helpFor } from "./help.js";
import { describeReason } from "./reason.js";
const params = new URLSearchParams(window.location.search);
const hostEl = document.getElementById("blocked-host");
const reasonEl = document.getElementById("blocked-reason");
const detailEl = document.getElementById("blocked-detail");
const helpEl = document.getElementById("blocked-help");
const helpListEl = document.getElementById("blocked-help-places");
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
const places = helpFor(params.get("reason"), params.get("detail"));
if (helpEl && helpListEl && places.length > 0) {
    for (const { name, about, url } of places) {
        const link = document.createElement("a");
        link.href = url;
        link.textContent = name;
        // The block page may be in an embedded frame, where such a site may refuse to open.
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        const item = document.createElement("li");
        item.append(link, `: ${about}`);
        helpListEl.append(item);
    }
    helpEl.hidden = false;
}
if (backBtn) {
    backBtn.addEventListener("click", () => {
        window.history.back();
    });
}
