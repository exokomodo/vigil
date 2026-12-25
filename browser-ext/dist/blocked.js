"use strict";
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Populates `blocked.html` with block metadata via textContent (XSS-safe).
const params = new URLSearchParams(window.location.search);
const hostEl = document.getElementById("blocked-host");
const reasonEl = document.getElementById("blocked-reason");
const detailEl = document.getElementById("blocked-detail");
const backBtn = document.getElementById("go-back");
if (hostEl) {
    hostEl.textContent = params.get("host") || "unknown";
}
if (reasonEl) {
    reasonEl.textContent = params.get("reason") || "policy_rule";
}
if (detailEl) {
    detailEl.textContent = params.get("detail") || "blocked";
}
if (params.get("reason") === "policy_unreadable") {
    document.getElementById("rule-matched")?.setAttribute("hidden", "");
    document.getElementById("rule-exception")?.setAttribute("hidden", "");
    document.getElementById("settings-unreadable")?.removeAttribute("hidden");
}
if (backBtn) {
    backBtn.addEventListener("click", () => {
        window.history.back();
    });
}
