// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. It also keeps active-tab time per registrable domain (`usage.ts`).
// Zero page content or screenshots are ever captured.

import { collectSafeModeSelectors, evaluateUrl, type ExtensionPolicy } from "./filter.js";
import { DEFAULT_POLICY, readPolicy } from "./policy.js";
import { readUsageState, subjectOf, switchTo, type UsageAttributes } from "./usage.js";

interface NavigationDetails {
  tabId: number;
  frameId: number;
  url: string;
}

interface NavigationEvent {
  addListener(cb: (details: NavigationDetails) => void): void;
}

interface BrowserEvent {
  addListener(cb: () => void): void;
}

declare const chrome: {
  runtime: {
    lastError?: { message?: string };
    getURL(path: string): string;
    onMessage: {
      addListener(
        cb: (
          message: { type?: string; host?: string },
          sender: { url?: string },
          sendResponse: (resp: unknown) => void,
        ) => boolean | void,
      ): void;
    };
  };
  management: { getSelf(cb: (self?: { installType: string }) => void): void };
  storage: {
    managed?: { get(keys: null, cb: (items?: Record<string, unknown>) => void): void };
    local: {
      get(key: string): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    };
    onChanged: { addListener(cb: (changes: unknown, area: string) => void): void };
  };
  alarms: {
    get(name: string): Promise<unknown>;
    create(name: string, info: { periodInMinutes: number }): void;
    onAlarm: { addListener(cb: (alarm: { name: string }) => void): void };
  };
  idle: {
    setDetectionInterval(seconds: number): void;
    queryState(seconds: number): Promise<string>;
    onStateChanged: BrowserEvent;
  };
  windows: {
    getLastFocused(info: { populate: true }): Promise<{ focused: boolean; tabs?: { active: boolean; url?: string }[] }>;
    onFocusChanged: BrowserEvent;
  };
  tabs: {
    onActivated: BrowserEvent;
    onUpdated: { addListener(cb: (tabId: number, change: { url?: string }) => void): void };
    update(tabId: number, props: { url: string }): void;
    sendMessage(
      tabId: number,
      message: { type: string; blockedUrl: string },
      options: { frameId: number },
      cb: () => void,
    ): void;
  };
  webNavigation: {
    onBeforeNavigate: NavigationEvent;
    onHistoryStateUpdated: NavigationEvent;
  };
};

/** The managed settings, empty when there are none, or null when they cannot be read. */
function readManagedSettings(): Promise<Record<string, unknown> | null> {
  const managed = chrome.storage.managed;
  if (!managed) {
    return Promise.resolve({});
  }
  return new Promise((resolve) => {
    managed.get(null, (items) => {
      const error = chrome.runtime.lastError;
      if (error) {
        // Firefox answers like this when nobody manages the extension. Chrome returns no settings.
        const isUnmanaged = /managed storage manifest not found/i.test(error.message ?? "");
        resolve(isUnmanaged ? {} : null);
        return;
      }
      resolve(items ?? {});
    });
  });
}

/** Whether a policy installed the extension. An unknown answer counts as yes, because that blocks. */
function isInstalledByAdministrator(): Promise<boolean> {
  return new Promise((resolve) => {
    chrome.management.getSelf((self) => {
      resolve(chrome.runtime.lastError !== undefined || self?.installType === "admin");
    });
  });
}

const SETTINGS_POLL_MS = 250;
/** Chromium can take over five seconds after a start to hand over the settings, and says "none" until then. */
const SETTINGS_WAIT_MS = 10_000;

/** The policy in force, or null when it cannot be read. Null blocks every page. */
async function loadPolicy(): Promise<ExtensionPolicy | null> {
  for (let waited = 0; ; waited += SETTINGS_POLL_MS) {
    const settings = await readManagedSettings();
    if (!settings) return null;
    if (Object.keys(settings).length > 0) return readPolicy(settings);
    // An administrator who installs the extension also sets it up, so its settings are missing. Chromium drops a
    // setting of the wrong type before the extension can see it, so they may also be damaged.
    if (!(await isInstalledByAdministrator())) return { ...DEFAULT_POLICY };
    if (waited >= SETTINGS_WAIT_MS) return null;
    await new Promise((resolve) => setTimeout(resolve, SETTINGS_POLL_MS));
  }
}

// The browser stops an idle worker and starts it again for the next event. Everything that decides
// waits for this, so the first navigation after a start is judged by the managed policy too.
let policy = loadPolicy();

/** The address of the page to show in place of `url`, or null when `url` is allowed. */
async function blockedUrlFor(url: string): Promise<string | null> {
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
const judging = new Map<number, string>();

async function blockTab({ tabId, frameId, url }: NavigationDetails): Promise<void> {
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
async function blockRouteChange(details: NavigationDetails): Promise<void> {
  if (details.frameId === 0) {
    return blockTab(details);
  }
  const blockedUrl = await blockedUrlFor(details.url);
  if (blockedUrl) {
    chrome.tabs.sendMessage(
      details.tabId,
      { type: "vigil:block_frame", blockedUrl },
      { frameId: details.frameId },
      // Reading the error marks it as handled. The frame is gone when there is one.
      () => void chrome.runtime.lastError,
    );
  }
}

chrome.storage.onChanged.addListener((_changes, area) => {
  if (area === "managed") policy = loadPolicy();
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

const USAGE_KEY = "vigil_usage";
const USAGE_ALARM = "vigil:usage";
/** Seconds without input after which the user counts as away. */
const IDLE_SECS = 60;

/** What has the user's attention: the active tab of a focused window, unless the user is away. */
async function currentSubject(): Promise<UsageAttributes | null> {
  if ((await chrome.idle.queryState(IDLE_SECS)) !== "active") {
    return null;
  }
  const window = await chrome.windows.getLastFocused({ populate: true });
  const tab = window.focused ? window.tabs?.find((candidate) => candidate.active) : undefined;
  // The browser hides the address of its own pages. Their time still counts, for the browser.
  return tab ? subjectOf(tab.url ?? "") : null;
}

let usageUpdates = Promise.resolve();

/** Credit the time since the last checkpoint, one update at a time. */
function recordUsage(): void {
  usageUpdates = usageUpdates
    .then(async () => {
      const subject = await currentSubject();
      const stored = await chrome.storage.local.get(USAGE_KEY);
      const next = switchTo(readUsageState(stored[USAGE_KEY]), subject, Date.now());
      await chrome.storage.local.set({ [USAGE_KEY]: next });
    })
    // Fail loud: the time is lost, and the console says so.
    .catch((error: unknown) => console.error("vigil: usage not recorded", error));
}

chrome.idle.setDetectionInterval(IDLE_SECS);
// The alarm wakes the worker for a checkpoint each minute. A longer gap was not watched and counts for
// nothing, so a closed browser or a sleeping computer adds no time.
void chrome.alarms.get(USAGE_ALARM).then((alarm) => {
  if (!alarm) chrome.alarms.create(USAGE_ALARM, { periodInMinutes: 1 });
});
chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name === USAGE_ALARM) recordUsage();
});
chrome.idle.onStateChanged.addListener(recordUsage);
chrome.windows.onFocusChanged.addListener(recordUsage);
chrome.tabs.onActivated.addListener(recordUsage);
chrome.tabs.onUpdated.addListener((_tabId, change) => {
  if (change.url !== undefined) recordUsage();
});
recordUsage();
