// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. It also keeps active-tab time per registrable domain (`usage.ts`).
// Zero page content or screenshots are ever captured.

import { collectSafeModeSelectors, evaluateUrl, parseUrlComponents, type ExtensionPolicy } from "./filter.js";
import { hidesPictures, judgeMediaSearch } from "./media-search.js";
import { DEFAULT_POLICY, readPolicy } from "./policy.js";
import { readUsageState, subjectOf, switchTo, type UsageAttributes } from "./usage.js";

/** What content.ts of one frame is told. */
type FrameMessage =
  | { type: "vigil:block_frame"; blockedUrl: string }
  | { type: "vigil:hide_pictures"; hidePictures: boolean };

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
  storage: {
    managed?: { get(keys: null, cb: (items?: Record<string, unknown>) => void): void };
    local: {
      get(key: string): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    };
    onChanged: { addListener(cb: () => void): void };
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
      message: FrameMessage,
      options: { frameId: number },
      cb: () => void,
    ): void;
  };
  webNavigation: {
    onBeforeNavigate: NavigationEvent;
    onHistoryStateUpdated: NavigationEvent;
  };
};

/** The policy in force, or null when it cannot be read. Null blocks every page. */
function loadPolicy(): Promise<ExtensionPolicy | null> {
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
async function blockedUrlFor(url: string): Promise<string | null> {
  if (!/^https?:\/\//i.test(url)) {
    return null;
  }
  const current = await policy;
  // The extension has no way to verify a grant, so it accepts none.
  if (!current) {
    return blockPage(new URL(url).hostname, "policy_unreadable", "managed settings");
  }
  const decision = evaluateUrl(url, current);
  if (!decision.allowed) {
    return blockPage(decision.host, decision.reason, decision.detail);
  }
  const mediaSearch = judgeMediaSearch(parseUrlComponents(url), current);
  return mediaSearch && blockPage(decision.host, mediaSearch.reason, mediaSearch.detail);
}

function blockPage(host: string, reason: string, detail: string): string {
  const blockedUrl = new URL(chrome.runtime.getURL("blocked.html"));
  blockedUrl.searchParams.set("host", host);
  blockedUrl.searchParams.set("reason", reason);
  blockedUrl.searchParams.set("detail", detail);
  return blockedUrl.toString();
}

/** What a document that asks for itself is told: the page to show in its place, or how to show it. */
async function checkDocument(url: string): Promise<{ blockedUrl: string | null; hidePictures: boolean }> {
  const blockedUrl = await blockedUrlFor(url);
  const current = await policy;
  return { blockedUrl, hidePictures: current !== null && hidesPictures(parseUrlComponents(url), current) };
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
    tellFrame(details, { type: "vigil:block_frame", blockedUrl });
  }
}

/** Such a page may have become one of search results, or stopped being one. */
async function updatePictures(details: NavigationDetails): Promise<void> {
  const current = await policy;
  if (current?.block_image_search) {
    const hidePictures = hidesPictures(parseUrlComponents(details.url), current);
    tellFrame(details, { type: "vigil:hide_pictures", hidePictures });
  }
}

function tellFrame({ tabId, frameId }: NavigationDetails, message: FrameMessage): void {
  // Reading the error marks it as handled. The frame is gone when there is one.
  chrome.tabs.sendMessage(tabId, message, { frameId }, () => void chrome.runtime.lastError);
}

chrome.storage.onChanged.addListener(() => {
  policy = loadPolicy();
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => void blockTab(details));
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  void blockRouteChange(details);
  void updatePictures(details);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message?.type) {
    case "vigil:check_document":
      void checkDocument(sender.url ?? "").then(sendResponse);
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
