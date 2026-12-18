// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. Zero page content or screenshots are ever captured.

import {
  collectSafeModeSelectors,
  evaluateUrl,
  type ExtensionPolicy,
  type UnlockGrant,
} from "./filter.js";

declare const chrome: {
  runtime: {
    getURL(path: string): string;
    onInstalled: { addListener(cb: () => void): void };
    onMessage: {
      addListener(
        cb: (
          message: { type?: string; host?: string },
          sender: unknown,
          sendResponse: (resp: unknown) => void,
        ) => boolean | void,
      ): void;
    };
  };
  storage: {
    managed?: { get(keys: null, cb: (items: Record<string, unknown>) => void): void };
    local: { get(keys: string[], cb: (items: Record<string, unknown>) => void): void };
    onChanged: { addListener(cb: () => void): void };
  };
  tabs: {
    update(tabId: number, props: { url: string }): void;
  };
  webNavigation: {
    onBeforeNavigate: {
      addListener(
        cb: (details: { tabId: number; frameId: number; url: string }) => void,
      ): void;
    };
  };
};

let activePolicy: ExtensionPolicy = {
  fail_closed_on_clock_tamper: true,
  url_path_deny: ["/r/nsfw", "/adult/"],
  search_query_deny_lists: ["cc0-explicit-terms-v1"],
};
let activeGrants: UnlockGrant[] = [];
let clockTampered = false;

function loadPolicyFromStorage(): void {
  if (chrome.storage.managed) {
    chrome.storage.managed.get(null, (managed) => {
      if (managed && Object.keys(managed).length > 0) {
        activePolicy = {
          ...activePolicy,
          ...(managed as ExtensionPolicy),
        };
      }
    });
  }
  chrome.storage.local.get(["vigil_grants", "vigil_clock_tampered"], (local) => {
    if (Array.isArray(local.vigil_grants)) {
      activeGrants = local.vigil_grants as UnlockGrant[];
    }
    clockTampered = Boolean(local.vigil_clock_tampered);
  });
}

function handleNavigation(tabId: number, url: string): void {
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    return;
  }
  const decision = evaluateUrl(url, activePolicy, activeGrants, {
    trustedNow: Math.floor(Date.now() / 1000),
    clockTampered,
  });
  if (!decision.allowed) {
    const blockedUrl = new URL(chrome.runtime.getURL("blocked.html"));
    blockedUrl.searchParams.set("host", decision.host);
    blockedUrl.searchParams.set("reason", decision.reason);
    blockedUrl.searchParams.set("detail", decision.detail);
    chrome.tabs.update(tabId, { url: blockedUrl.toString() });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  loadPolicyFromStorage();
});

chrome.storage.onChanged.addListener(() => {
  loadPolicyFromStorage();
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  handleNavigation(details.tabId, details.url);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "vigil:get_safe_mode_selectors") {
    const selectors = collectSafeModeSelectors(
      activePolicy,
      activeGrants,
      message.host ?? "",
      { trustedNow: Math.floor(Date.now() / 1000), clockTampered },
    );
    sendResponse({ selectors });
    return true;
  }
  return false;
});

loadPolicyFromStorage();
