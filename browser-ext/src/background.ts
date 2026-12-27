// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. It also keeps active-tab time per registrable domain (`usage.ts`).
// Zero page content or screenshots are ever captured.

import { isBlockedForLabel } from "./adult-label.js";
import { DaemonLink, type Exceptions, type LinkHost, type NativePort, type PageHost } from "./daemon-link.js";
import { usableEngines } from "./engines.js";
import {
  collectSafeModeSelectors,
  evaluateUrl,
  findDeniedTerm,
  parseUrlComponents,
  type ExtensionPolicy,
} from "./filter.js";
import { areImageResults, areVideoResults, type PagePictures } from "./media-results.js";
import { hidesPictures, isSearchEngine, judgeMediaSearch, type MediaSearchPolicy } from "./media-search.js";
import { pageAddress } from "./page-address.js";
import { DEFAULT_POLICY, readPolicy } from "./policy.js";
import type { UnlistedReason } from "./reason.js";
import { type SiteCategory, categoryOfSite } from "./site-categories.js";
import { StepTabs } from "./step-tabs.js";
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
    connectNative(name: string): NativePort;
    onMessage: {
      addListener(
        cb: (
          message: { type?: string; embedded?: boolean; host?: string; searches?: string[]; page?: PagePictures },
          sender: { url?: string; tab?: { id?: number; url?: string } },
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
    session: {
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
    onRemoved: { addListener(cb: (tabId: number) => void): void };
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
    onCommitted: NavigationEvent;
    onCreatedNavigationTarget: { addListener(cb: (details: { sourceTabId: number; tabId: number }) => void): void };
    onHistoryStateUpdated: NavigationEvent;
    onReferenceFragmentUpdated: NavigationEvent;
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

const TIME_KEY = "vigil_time";
const USES_KEY = "vigil_grant_uses";
const RULES_KEY = "vigil_signed_rules";
const linkHost: LinkHost = {
  connect: (name) => chrome.runtime.connectNative(name),
  // Reading the error marks it as handled. There is one whenever the daemon does not run.
  handleDisconnect: () => void chrome.runtime.lastError,
  loadTime: async () => (await chrome.storage.local.get(TIME_KEY))[TIME_KEY],
  saveTime: (time) => chrome.storage.local.set({ [TIME_KEY]: time }),
  loadUses: async () => (await chrome.storage.local.get(USES_KEY))[USES_KEY],
  saveUses: (uses) => chrome.storage.local.set({ [USES_KEY]: uses }),
  loadRules: async () => (await chrome.storage.local.get(RULES_KEY))[RULES_KEY],
  saveRules: (rules) => chrome.storage.local.set({ [RULES_KEY]: rules }),
};
let link: DaemonLink | null = null;
/** The category of the page that the user looks at, or null if they do not look at this browser. */
let front: SiteCategory | null = null;

function setFront(now: SiteCategory | null): void {
  front = now;
  link?.tellFront(front);
}

/** Keeps the connection that has the keys of `current`, and opens one if there is none. */
function linkFor(current: ExtensionPolicy | null): DaemonLink | null {
  if (!link?.isFor(current)) {
    link?.close();
    link = DaemonLink.forPolicy(current, linkHost);
    link?.tellFront(front);
  }
  link?.connect();
  return link;
}

function connectDaemon(): void {
  void policy.then(linkFor);
}

/**
 * What an ally allows now. Right after a start the daemon needs a moment to say so. Only something that stays
 * hidden meanwhile may `wait` for it.
 */
async function exceptions(wait: boolean): Promise<Exceptions | null> {
  return (await linkFor(await policy)?.exceptions(wait)) ?? null;
}

function isOpenedBy(
  grants: Exceptions["grants"],
  url: string,
  current: ExtensionPolicy,
  clock: Exceptions["clock"],
): boolean {
  return evaluateUrl(url, current, grants, clock).reason === "active_grant";
}

/**
 * Whether an ally allows `url`, which is blocked otherwise. This begins the use of a single-use grant if no other
 * allows it.
 */
async function isExcepted(url: string, current: ExtensionPolicy, wait: boolean): Promise<boolean> {
  const allowed = await exceptions(wait);
  if (!allowed) {
    return false;
  }
  if (isOpenedBy(allowed.grants, url, current, allowed.clock)) {
    return true;
  }
  const unused = allowed.unused.find((grant) => isOpenedBy([grant], url, current, allowed.clock));
  return unused !== undefined && allowed.begin(unused);
}

/**
 * Which searches are off on the page at `url`. Only the pages of search engines need this before they are shown, so
 * others need not wait. For `wait`, see `exceptions`.
 */
async function mediaSearchRules(url: string, current: ExtensionPolicy, wait: boolean): Promise<MediaSearchPolicy> {
  return isSearchEngine(parseUrlComponents(url).host) ? searchSwitches(current, wait) : {};
}

/** The searches that the managed settings turn off, and those that the ally signed. */
async function searchSwitches(current: ExtensionPolicy, wait: boolean): Promise<MediaSearchPolicy> {
  const signed = await linkFor(current)?.signedRules(wait);
  return {
    block_image_search: current.block_image_search === true || signed?.block_image_search === true,
    block_video_search: current.block_video_search === true || signed?.block_video_search === true,
  };
}

const STEP_TABS_KEY = "vigil_step_tabs";
const stepTabs = new StepTabs({
  load: async () => (await chrome.storage.session.get(STEP_TABS_KEY))[STEP_TABS_KEY],
  save: (tabs) => chrome.storage.session.set({ [STEP_TABS_KEY]: tabs }),
});

const UNLISTED_REASONS: Readonly<Record<Exclude<PageHost, "site">, UnlistedReason>> = {
  step: "page_step",
  part: "page_part",
  denied: "signed_policy_deny",
  not_listed: "not_listed",
  list_missing: "list_missing",
};

/** Stands for a page outside of tabs, such as one in a side panel. No step opens there. */
const NO_TAB = -1;

/** Whether the ally signed that only sites open that somebody listed or approved. */
async function blocksUnlisted(current: ExtensionPolicy): Promise<boolean> {
  return (await linkFor(current)?.signedRules(true))?.block_unlisted_sites === true;
}

/**
 * Why `url` may not be the page of the tab `tabId`, under a policy that blocks unlisted sites, or null if it may.
 * Without an answer of the daemon it may not. What a page embeds is not asked about: the DNS filter decides that.
 */
async function judgeHost(
  url: string,
  tabId: number,
  current: ExtensionPolicy,
): Promise<{ reason: UnlistedReason; detail: string } | null> {
  if (!(await blocksUnlisted(current))) {
    return null;
  }
  const page = (await linkFor(current)?.pageHost(new URL(url).hostname)) ?? null;
  if (page === "site" || (page === "step" && (await stepTabs.allows(tabId)))) {
    return null;
  }
  return { reason: page ? UNLISTED_REASONS[page] : "daemon_silent", detail: "unlisted_sites" };
}

/** The same as `blockedUrlFor`, for a page that opens in the tab `tabId`. It remembers whether a step may follow. */
async function blockedUrlForPage(url: string, tabId: number): Promise<string | null> {
  const blockedUrl = await blockedUrlFor(url, true, tabId);
  const current = await policy;
  if (tabId !== NO_TAB && current && (await blocksUnlisted(current))) {
    await stepTabs.show(tabId, blockedUrl === null && pageAddress(url) !== null);
  }
  return blockedUrl;
}

/**
 * The address of the page to show in place of `shown`, or null when that is allowed. For `wait`, see `exceptions`.
 * `tabId` is the tab in which it opens as a page, and is left out for a frame and for a page that is open already.
 */
async function blockedUrlFor(shown: string, wait: boolean, tabId?: number): Promise<string | null> {
  const url = pageAddress(shown);
  if (url === null) {
    return null;
  }
  const current = await policy;
  if (!current) {
    return blockPage(new URL(url).hostname, "policy_unreadable", "managed settings");
  }
  const decision = evaluateUrl(url, current);
  let blocked: { reason: string; detail: string } | null = decision.allowed
    ? judgeMediaSearch(parseUrlComponents(url), await mediaSearchRules(url, current, wait))
    : decision;
  if (!blocked && tabId !== undefined) {
    blocked = await judgeHost(url, tabId, current);
  }
  if (!blocked || (await isExcepted(url, current, wait))) {
    return null;
  }
  const page = new URL(blockPage(decision.host, blocked.reason, blocked.detail));
  if (blocked.reason === "domain_deny" && isSearchEngine(decision.host)) {
    page.searchParams.set("engines", usableEngines((engine) => evaluateUrl(engine, current).allowed));
  }
  return page.toString();
}

/**
 * The page to show in place of the one at `url`, in which somebody searches for `searches`, or null when that is
 * allowed. The searches are judged here and then forgotten.
 */
async function blockedUrlForSearch(url: string, searches: readonly string[]): Promise<string | null> {
  const { host } = parseUrlComponents(url);
  const current = await policy;
  if (!current) {
    return blockPage(host, "policy_unreadable", "managed settings");
  }
  const denied = findDeniedTerm(searches, current);
  if (!denied || (await isExcepted(url, current, true))) {
    return null;
  }
  return blockPage(host, "search_query_keyword_deny", `${denied.list}:form:${denied.term}`);
}

/** The page to show in place of the one at `url`, which labels itself as adult, or null when it may stay. */
async function blockedUrlForLabel(url: string): Promise<string | null> {
  const { host } = parseUrlComponents(url);
  const current = await policy;
  if (!current) {
    return blockPage(host, "policy_unreadable", "managed settings");
  }
  if (!isBlockedForLabel(host, current) || (await isExcepted(url, current, true))) {
    return null;
  }
  return blockPage(host, "adult_label", "the label of the page");
}

async function mustHidePictures(url: string, wait: boolean): Promise<boolean> {
  const current = await policy;
  if (!current || !hidesPictures(parseUrlComponents(url), await mediaSearchRules(url, current, wait))) {
    return false;
  }
  return !(await isAlreadyOpened(url, current, wait));
}

/** Whether an ally allows everything at `url` now. The page itself is open, so this begins no use of a grant. */
async function isAlreadyOpened(url: string, current: ExtensionPolicy, wait: boolean): Promise<boolean> {
  const allowed = await exceptions(wait);
  return allowed !== null && isOpenedBy(allowed.grants, url, current, allowed.clock);
}

/**
 * The searches that are off, if nothing but the page at `url` itself can tell whether it is one. None for a search
 * engine whose addresses are known.
 */
async function switchesForPage(url: string): Promise<MediaSearchPolicy> {
  const current = await policy;
  return !current || isSearchEngine(parseUrlComponents(url).host) ? {} : searchSwitches(current, true);
}

/** Whether the page at `url` has to say what its pictures are. */
async function mustWatchPictures(url: string): Promise<boolean> {
  const { block_image_search, block_video_search } = await switchesForPage(url);
  return block_image_search === true || block_video_search === true;
}

/** What to hide of `page`, which is the document at `url`. */
async function judgePictures(
  url: string,
  page: PagePictures,
): Promise<{ hidePictures: boolean; hidePlayers: boolean }> {
  const { block_image_search, block_video_search } = await switchesForPage(url);
  const current = await policy;
  const isFound =
    (block_image_search === true && areImageResults(page)) || (block_video_search === true && areVideoResults(page));
  const hidePictures = isFound && current !== null && !(await isAlreadyOpened(url, current, true));
  // Its next search, in place, may be one for videos.
  return { hidePictures, hidePlayers: hidePictures && block_video_search === true };
}

function blockPage(host: string, reason: string, detail: string): string {
  const blockedUrl = new URL(chrome.runtime.getURL("blocked.html"));
  blockedUrl.searchParams.set("host", host);
  blockedUrl.searchParams.set("reason", reason);
  blockedUrl.searchParams.set("detail", detail);
  return blockedUrl.toString();
}

/** What a document that asks for itself is told: the page to show in its place, or how to show it. */
async function checkDocument(
  url: string,
  isEmbedded: boolean,
  tabId = NO_TAB,
): Promise<{ blockedUrl: string | null; hidePictures: boolean }> {
  const blockedUrl = await (isEmbedded ? blockedUrlFor(url, true) : blockedUrlForPage(url, tabId));
  return { blockedUrl, hidePictures: await mustHidePictures(url, true) };
}

/** The address each tab is being judged for. A tab may go elsewhere before the policy is loaded. */
const judging = new Map<number, string>();

async function blockTab({ tabId, frameId, url }: NavigationDetails, wait: boolean): Promise<void> {
  // Each document also asks for itself, through content.ts, before it shows anything. For an embedded
  // frame that is enough.
  if (frameId !== 0) {
    return;
  }
  judging.set(tabId, url);
  // A page that changes its own address stays on its host.
  const blockedUrl = await (wait ? blockedUrlForPage(url, tabId) : blockedUrlFor(url, false));
  if (judging.get(tabId) !== url) {
    return;
  }
  judging.delete(tabId);
  if (blockedUrl) {
    chrome.tabs.update(tabId, { url: blockedUrl });
  }
}

/** The address at which each tab began to load a document. */
const begun = new Map<number, string>();

function beginNavigation(details: NavigationDetails): void {
  if (details.frameId === 0) {
    begun.set(details.tabId, details.url);
  }
  void blockTab(details, true);
}

/**
 * The document of a tab has its final address. After a redirect that is not the one that was judged. A web page asks
 * for itself, but no content script runs in the browser's own views of one.
 */
function commitNavigation(details: NavigationDetails): void {
  if (details.frameId !== 0) {
    return;
  }
  const judged = begun.get(details.tabId);
  begun.delete(details.tabId);
  if (details.url !== judged) {
    void blockTab(details, true);
  }
}

/** A page changed its own address without loading a new document, and is on the screen. */
async function blockRouteChange(details: NavigationDetails): Promise<void> {
  if (details.frameId === 0) {
    return blockTab(details, false);
  }
  const blockedUrl = await blockedUrlFor(details.url, false);
  if (blockedUrl) {
    tellFrame(details, { type: "vigil:block_frame", blockedUrl });
  }
}

/** Such a page may have become one of search results, or stopped being one. */
async function updatePictures(details: NavigationDetails): Promise<void> {
  const current = await policy;
  if (current && isSearchEngine(parseUrlComponents(details.url).host)) {
    const hidePictures = await mustHidePictures(details.url, false);
    tellFrame(details, { type: "vigil:hide_pictures", hidePictures });
  }
}

/**
 * Whether a document is part of a web page. A frame in anything else, such as a file on this computer, counts as a page
 * of its own, because nothing decided about the page around it.
 */
function isEmbedded(message: { embedded?: boolean }, tab: { url?: string } | undefined): boolean {
  return message.embedded === true && pageAddress(tab?.url ?? "") !== null;
}

function tellFrame({ tabId, frameId }: NavigationDetails, message: FrameMessage): void {
  // Reading the error marks it as handled. The frame is gone when there is one.
  chrome.tabs.sendMessage(tabId, message, { frameId }, () => void chrome.runtime.lastError);
}

chrome.storage.onChanged.addListener((_changes, area) => {
  if (area !== "managed") return;
  policy = loadPolicy();
  connectDaemon();
});
connectDaemon();

chrome.webNavigation.onBeforeNavigate.addListener(beginNavigation);
chrome.webNavigation.onCommitted.addListener(commitNavigation);
chrome.webNavigation.onCreatedNavigationTarget.addListener(({ sourceTabId, tabId }) => {
  void stepTabs.follow(sourceTabId, tabId);
});
chrome.tabs.onRemoved.addListener((tabId) => void stepTabs.close(tabId));
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  void blockRouteChange(details);
  void updatePictures(details);
});
// Some pages keep a search after the `#` of their address.
chrome.webNavigation.onReferenceFragmentUpdated.addListener((details) => void blockRouteChange(details));

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message?.type) {
    case "vigil:check_document":
      void checkDocument(sender.url ?? "", isEmbedded(message, sender.tab), sender.tab?.id).then(sendResponse);
      return true;
    case "vigil:check_search":
      void blockedUrlForSearch(sender.url ?? "", message.searches ?? []).then((blockedUrl) => {
        sendResponse({ blockedUrl });
      });
      return true;
    case "vigil:check_label":
      void blockedUrlForLabel(sender.url ?? "").then((blockedUrl) => sendResponse({ blockedUrl }));
      return true;
    case "vigil:must_watch_pictures":
      void mustWatchPictures(sender.url ?? "").then((watchPictures) => sendResponse({ watchPictures }));
      return true;
    case "vigil:check_pictures":
      if (!message.page) return false;
      void judgePictures(sender.url ?? "", message.page).then(sendResponse);
      return true;
    case "vigil:get_safe_mode_selectors":
      void Promise.all([policy, exceptions(false)]).then(([current, allowed]) => {
        const applied = current ?? DEFAULT_POLICY;
        const selectors = collectSafeModeSelectors(applied, allowed?.grants, message.host ?? "", allowed?.clock);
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
      setFront(subject && categoryOfSite(subject["url.registered_domain"]));
      const stored = await chrome.storage.local.get(USAGE_KEY);
      const next = switchTo(readUsageState(stored[USAGE_KEY]), subject, Date.now());
      await chrome.storage.local.set({ [USAGE_KEY]: next });
    })
    // Fail loud: the time is lost, and the console says so.
    .catch((error: unknown) => {
      console.error("vigil: usage not recorded", error);
      setFront(null);
    });
}

chrome.idle.setDetectionInterval(IDLE_SECS);
// The alarm wakes the worker for a checkpoint each minute. A longer gap was not watched and counts for
// nothing, so a closed browser or a sleeping computer adds no time.
void chrome.alarms.get(USAGE_ALARM).then((alarm) => {
  if (!alarm) chrome.alarms.create(USAGE_ALARM, { periodInMinutes: 1 });
});
chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name !== USAGE_ALARM) return;
  recordUsage();
  void link?.saveTime();
  // The daemon may have started since.
  connectDaemon();
});
chrome.idle.onStateChanged.addListener(recordUsage);
chrome.windows.onFocusChanged.addListener(recordUsage);
chrome.tabs.onActivated.addListener(recordUsage);
chrome.tabs.onUpdated.addListener((_tabId, change) => {
  if (change.url !== undefined) recordUsage();
});
recordUsage();
