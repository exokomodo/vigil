// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. Zero page content or screenshots are ever captured.
import { collectSafeModeSelectors, evaluateUrl } from "./filter.js";
import { DEFAULT_POLICY, readPolicy } from "./policy.js";
/** The policy in force, or null when it cannot be read. Null blocks every page. */
function loadPolicy() {
    const managed = chrome.storage.managed;
    if (!managed) {
        return Promise.resolve({ ...DEFAULT_POLICY });
    }
    return new Promise((resolve) => {
        managed.get(null, (items) => {
            const error = chrome.runtime.lastError;
            if (error) {
                // Firefox answers like this when nobody manages the extension. Chrome returns no settings.
                const isUnmanaged = /managed storage manifest not found/i.test(error.message ?? "");
                resolve(isUnmanaged ? { ...DEFAULT_POLICY } : null);
                return;
            }
            resolve(readPolicy(items ?? {}));
        });
    });
}
// The browser stops an idle worker and starts it again for the next event. Everything that decides
// waits for this, so the first navigation after a start is judged by the managed policy too.
let policy = loadPolicy();
/** The address of the page to show in place of `url`, or null when `url` is allowed. */
async function blockedUrlFor(url) {
    if (!/^https?:\/\//i.test(url)) {
        return null;
    }
    const current = await policy;
    // The extension has no way to verify a grant, so it accepts none.
    const decision = current
        ? evaluateUrl(url, current)
        : {
            allowed: false,
            host: new URL(url).hostname,
            reason: "policy_unreadable",
            detail: "managed settings",
        };
    if (decision.allowed) {
        return null;
    }
    const blockedUrl = new URL(chrome.runtime.getURL("blocked.html"));
    blockedUrl.searchParams.set("host", decision.host);
    blockedUrl.searchParams.set("reason", decision.reason);
    blockedUrl.searchParams.set("detail", decision.detail);
    return blockedUrl.toString();
}
/** The address each tab is being judged for. A tab may go elsewhere before the policy is loaded. */
const judging = new Map();
async function blockTab({ tabId, frameId, url }) {
    // Each document also asks for itself, through content.ts, before it shows anything. For an embedded
    // frame that is enough.
    if (frameId !== 0) {
        return;
    }
    judging.set(tabId, url);
    const blockedUrl = await blockedUrlFor(url);
    if (judging.get(tabId) !== url) {
        return;
    }
    judging.delete(tabId);
    if (blockedUrl) {
        chrome.tabs.update(tabId, { url: blockedUrl });
    }
}
/** A page changed its own address without loading a new document. */
async function blockRouteChange(details) {
    if (details.frameId === 0) {
        return blockTab(details);
    }
    const blockedUrl = await blockedUrlFor(details.url);
    if (blockedUrl) {
        chrome.tabs.sendMessage(details.tabId, { type: "vigil:block_frame", blockedUrl }, { frameId: details.frameId }, 
        // Reading the error marks it as handled. The frame is gone when there is one.
        () => void chrome.runtime.lastError);
    }
}
chrome.storage.onChanged.addListener(() => {
    policy = loadPolicy();
});
chrome.webNavigation.onBeforeNavigate.addListener((details) => void blockTab(details));
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => void blockRouteChange(details));
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    switch (message?.type) {
        case "vigil:check_document":
            void blockedUrlFor(sender.url ?? "").then((blockedUrl) => sendResponse({ blockedUrl }));
            return true;
        case "vigil:get_safe_mode_selectors":
            void policy.then((current) => {
                const selectors = collectSafeModeSelectors(current ?? DEFAULT_POLICY, [], message.host ?? "");
                sendResponse({ selectors });
            });
            return true;
        default:
            return false;
    }
});
