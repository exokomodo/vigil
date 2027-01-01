// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// MV3 background service worker / script loading Moderator-managed policy storage,
// evaluating Layer 3 URL-path & search-query keyword rules, and redirecting blocked
// navigations to `blocked.html`. It also keeps active-tab time per registrable domain (`usage.ts`).
// Zero page content or screenshots are ever captured.

import { blocksLabelledPages, isBlockedForLabel } from "./adult-label.js";
import type { AllyQuestion, AllyReply } from "./ask-ally.js";
import { isApproved, usableReason, type SiteReply } from "./ask-site.js";
import { asksForFindings, DaemonLink, type Exceptions, type LinkHost, type NativePort, type PageHost } from "./daemon-link.js";
import { usableEngines } from "./engines.js";
import {
  collectSafeModeSelectors,
  domainMatchesPattern,
  evaluateUrl,
  findDeniedTerm,
  parseUrlComponents,
  type ExtensionPolicy,
} from "./filter.js";
import { HeldFindings, recognisedIn } from "./findings.js";
import { isHostName } from "./grants.js";
import { helpFor } from "./help.js";
import { LateRedirects } from "./late-redirects.js";
import { areImageResults, areVideoResults, type PagePictures } from "./media-results.js";
import { hidesPictures, isSearchEngine, judgeMediaSearch, type MediaSearchPolicy } from "./media-search.js";
import { DEFAULT_INTERRUPTS, type Interrupts } from "./interrupts.js";
import { Moments } from "./moments.js";
import { pageAddress } from "./page-address.js";
import { judgePage, type PageVerdict } from "./page-exclusions.js";
import { DEFAULT_POLICY, hasListsOf, readPolicy, withSigned } from "./policy.js";
import { describeHiddenPictures, type PicturesNotice, type UnlistedReason } from "./reason.js";
import { type SiteCategory, categoryOfSite } from "./site-categories.js";
import { StepTabs } from "./step-tabs.js";
import { isHelpSite, readUsageState, subjectOf, switchTo, type UsageAttributes } from "./usage.js";

/** What content.ts of one frame is told. */
type FrameMessage =
  | { type: "vigil:block_frame"; blockedUrl: string }
  | { type: "vigil:hide_pictures"; hidePictures: boolean };

/** Who sent a message to this script. */
interface Sender {
  url?: string;
  origin?: string;
  frameId?: number;
  tab?: { id?: number; index?: number; url?: string };
}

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

interface RequestEvent {
  addListener(
    cb: (details: { tabId: number; requestId: string; url: string; method: string }) => void,
    filter: { urls: string[]; types: string[] },
  ): void;
}

declare const chrome: {
  runtime: {
    /** Firefox has null here when nothing went wrong. */
    lastError?: { message?: string } | null;
    getURL(path: string): string;
    connectNative(name: string): NativePort;
    /** Only for a background page, as Firefox has one. Chromium has a service worker, which is not told. */
    onSuspend?: BrowserEvent;
    onSuspendCanceled?: BrowserEvent;
    onMessage: {
      addListener(
        cb: (
          message: {
            type?: string;
            embedded?: boolean;
            host?: string;
            searches?: string[];
            page?: PagePictures;
            question?: string;
            reason?: unknown;
          },
          sender: Sender,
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
    session: {
      get(key: string): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(key: string): Promise<void>;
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
    create(props: { index?: number }): Promise<unknown>;
    remove(tabId: number): Promise<void>;
    update(tabId: number, props: { url: string }): void;
    sendMessage(
      tabId: number,
      message: FrameMessage,
      options: { frameId: number },
      cb: () => void,
    ): void;
  };
  webNavigation: {
    getFrame(details: { tabId: number; frameId: number }): Promise<{ url: string; parentFrameId: number } | null>;
    onBeforeNavigate: NavigationEvent;
    onCommitted: NavigationEvent;
    onCreatedNavigationTarget: { addListener(cb: (details: { sourceTabId: number; tabId: number }) => void): void };
    onHistoryStateUpdated: NavigationEvent;
    onReferenceFragmentUpdated: NavigationEvent;
  };
  webRequest: Record<"onBeforeRequest" | "onCompleted" | "onErrorOccurred", RequestEvent>;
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
      resolve(Boolean(chrome.runtime.lastError) || !self || self.installType === "admin");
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
void watchForSettings();

const LATE_SETTINGS_POLL_MS = 1_000;

/**
 * While the policy cannot be read, look for settings that can. The event for changed settings
 * is not enough: settings that are the same as at the last run may arrive after the wait without one.
 */
async function watchForSettings(): Promise<void> {
  const watched = policy;
  if (await watched) return;
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, LATE_SETTINGS_POLL_MS));
    const settings = await readManagedSettings();
    if (policy !== watched) return;
    const late = settings && Object.keys(settings).length > 0 ? readPolicy(settings) : null;
    if (late) {
      policy = Promise.resolve(late);
      connectDaemon();
      return;
    }
  }
}

/**
 * What judges the page at `url`: the policy in force, or null to block it. Places to get help stay open when the policy
 * cannot be read, under the built-in rules.
 */
async function policyFor(url: string): Promise<ExtensionPolicy | null> {
  return (await policy) ?? (isHelpSite(parseUrlComponents(url).host) ? { ...DEFAULT_POLICY } : null);
}

/**
 * The same with the search words and addresses that the ally signed as well. For `wait`, see `exceptions`: every page
 * needs these rules, and the daemon is waited for only until it has sent some for the first time.
 */
async function rulesFor(url: string, wait: boolean): Promise<ExtensionPolicy | null> {
  const managed = await policyFor(url);
  return managed && withSigned(managed, await linkFor(managed)?.signedRules(wait));
}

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
  handleFindings: () => {
    lossToldAt ??= held.isLossy ? Date.now() : null;
    void deliverFindings();
  },
};
const FINDINGS_KEY = "vigil_findings";
const held = new HeldFindings({
  load: async () => (await chrome.storage.local.get(FINDINGS_KEY))[FINDINGS_KEY],
  save: (findings) => chrome.storage.local.set({ [FINDINGS_KEY]: findings }),
});
/** Since when the daemon hears that findings were lost. It takes two minutes until that counts there. */
let lossToldAt: number | null = null;
const LOSS_TOLD_MS = 5 * 60_000;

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
  if (current) void announceFindings();
  return link;
}

/** The daemon hears that this browser reports findings only if it recognises them all, and none was lost. */
async function announceFindings(): Promise<void> {
  const asked = link;
  const managed = await policy;
  await held.ready();
  asked?.setCanReport(
    (rules) => managed !== null && blocksLabelledPages(withSigned(managed, rules)) && hasListsOf(rules) && !held.isLossy,
  );
}

function deliverFindings(): Promise<void> {
  return held.deliver((finding) => link?.report(finding) === true);
}

/**
 * Page verdicts for which even label-only findings from explicit blocks or adult labels stay private:
 * crisis/help sites, medical/health, banking/finance, password managers, internal browser pages,
 * home/LAN addresses, and unclassifiable URLs.
 *
 * Ally-excluded sites (`excluded_by_ally`), messaging routes (`messaging`), and pages with private
 * fields (`private_field`) only opt out of page-text analysis; explicit blocked-search and
 * adult-label findings still report labels only (never URLs, queries, domains, or page text).
 */
const PRIVATE_FINDING_VERDICTS: ReadonlySet<PageVerdict> = new Set([
  "unknown",
  "browser_page",
  "home_network",
  "finance",
  "health",
  "password_manager",
  "help",
]);

/**
 * Reports what the block with `reason` and `detail` was about, if the signed rules ask for it. `isBlocked` is false for a
 * page that opened although it is blocked otherwise. A pause does not stop the report, and the approval of a site does.
 * Only what fills a tab may come here. A page can embed another one where nobody sees it.
 *
 * Findings are labels only (`category`, `surface`, `action`, `at`) and stay private on help, health, finance,
 * password-manager, home-network, and internal browser pages; they are not dropped on ally-excluded or messaging sites.
 */
async function noteFinding(url: string, reason: string, detail: string, isBlocked: boolean): Promise<void> {
  const recognised = recognisedIn(reason, detail);
  const at = Date.now();
  const current = recognised && (await policy);
  if (!current) {
    return;
  }
  const rules = (await linkFor(current)?.signedRules(true)) ?? null;
  if (!asksForFindings(rules)) {
    return;
  }
  if (PRIVATE_FINDING_VERDICTS.has(judgePage({ url, fields: [], frames: [] }, rules?.excluded_sites ?? null))) {
    return;
  }
  if (!isBlocked) {
    const allowed = await exceptions(true);
    const approvals = allowed?.grants.filter(({ scope }) => scope.type === "allow_domain") ?? [];
    if (allowed && isOpenedBy(approvals, url, current, allowed.clock)) {
      return;
    }
  }
  await held.add({ ...recognised, action: isBlocked ? "block" : "none", at });
  await deliverFindings();
  await announceFindings();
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

const MOMENTS_KEY = "vigil_blocked_searches";
const moments = new Moments({
  load: async () => (await chrome.storage.local.get(MOMENTS_KEY))[MOMENTS_KEY],
  save: (times) => chrome.storage.local.set({ [MOMENTS_KEY]: times }),
});

/** The prompts of the block page: those that the ally signed, or the ones that everybody else has. */
async function interrupts(): Promise<Interrupts> {
  // What was stored is enough. A search was judged before this, and that waits for the daemon.
  return (await linkFor(await policy)?.signedRules(false))?.interrupts ?? DEFAULT_INTERRUPTS;
}

/**
 * `page` with the words that the ally chose and the prompt that is next, if the search in `detail` is one that people get
 * help for. A page that labels itself as adult has a prompt only where the ally signed that.
 */
async function withPrompt(page: string, reason: string, detail: string): Promise<string> {
  if (helpFor(reason, detail).length === 0) {
    return page;
  }
  const url = new URL(page);
  const { prompts, window_minutes, delay_seconds, words, adult_pages } = await interrupts();
  if (words !== "kind") url.searchParams.set("words", words);
  if (reason === "adult_label" && !adult_pages) {
    return url.toString();
  }
  const prompt = prompts[(await moments.count(window_minutes)) - 1] ?? "block";
  url.searchParams.set("prompt", prompt);
  if (prompt === "delay") url.searchParams.set("wait", String(delay_seconds));
  return url.toString();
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

/** Whether only sites open that somebody listed or approved. The managed settings can say so, and the ally can sign it. */
async function blocksUnlisted(current: ExtensionPolicy): Promise<boolean> {
  return current.block_unlisted_sites === true || (await linkFor(current)?.signedRules(true))?.block_unlisted_sites === true;
}

/**
 * Why `url` may not be the page of the tab `tabId`, under a policy that blocks unlisted sites, or null if it may.
 * Without an answer of the daemon it may not. What a page embeds is asked about only if its host is made of numbers. The
 * DNS filter decides about names.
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

const lateRedirects = new LateRedirects();

/**
 * Sends the tab on from the block page to the step that it stands for, if an open site redirected to the step. Judges the
 * pages in the order in which the browser should have told of them.
 */
async function leaveBlockPage(tabId: number): Promise<void> {
  const redirected = lateRedirects.redirected(tabId);
  if (!redirected) {
    return;
  }
  const { step, origins } = redirected;
  for (const url of [...origins, step.url]) {
    if ((await judgeTabPage(url, tabId, true)) !== null) {
      return;
    }
  }
  if (lateRedirects.leaveBlock(tabId, step)) {
    chrome.tabs.update(tabId, { url: step.url });
  }
}

/**
 * The same as `blockedUrlFor`, for a page that opens in the tab `tabId`. It remembers whether a step may follow.
 */
async function judgeTabPage(url: string, tabId: number, isSeen: boolean): Promise<string | null> {
  const blockedUrl = await blockedUrlFor(url, true, isSeen, tabId);
  const current = await policy;
  if (tabId !== NO_TAB && current && (await blocksUnlisted(current))) {
    await stepTabs.show(tabId, blockedUrl === null && pageAddress(url) !== null);
  }
  return blockedUrl;
}

/** The same as `judgeTabPage`. It also remembers a step that is blocked, because a site may turn out to have led to it. */
async function blockedUrlForPage(url: string, tabId: number, isSeen = true): Promise<string | null> {
  const blockedUrl = await judgeTabPage(url, tabId, isSeen);
  if (blockedUrl !== null && new URL(blockedUrl).searchParams.get("reason") === UNLISTED_REASONS.step) {
    lateRedirects.block(tabId, url, blockedUrl);
    void leaveBlockPage(tabId);
  }
  return blockedUrl;
}

/**
 * The address of the page to show in place of `shown`, or null when that is allowed. For `wait`, see `exceptions`.
 * `isSeen` is whether it fills a tab, so that the ally may hear of it. `tabId` is the tab in which it opens as a page, and
 * is left out for a frame and for a page that is open already.
 */
async function blockedUrlFor(shown: string, wait: boolean, isSeen: boolean, tabId?: number): Promise<string | null> {
  const url = pageAddress(shown);
  if (url === null) {
    return null;
  }
  const current = await rulesFor(url, wait);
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
  if (!blocked) {
    return null;
  }
  const isOpen = await isExcepted(url, current, wait);
  if (isSeen) void noteFinding(url, blocked.reason, blocked.detail, !isOpen);
  if (isOpen) {
    return null;
  }
  const page = new URL(blockPage(decision.host, blocked.reason, blocked.detail));
  if (blocked.reason === "domain_deny" && isSearchEngine(decision.host)) {
    page.searchParams.set("engines", usableEngines((engine) => evaluateUrl(engine, current).allowed));
  }
  return withPrompt(page.toString(), blocked.reason, blocked.detail);
}

/**
 * The page to show in place of the one at `url`, in which somebody searches for `searches`, or null when that is
 * allowed. The searches are judged here and then forgotten.
 */
async function blockedUrlForSearch(url: string, searches: readonly string[], isSeen: boolean): Promise<string | null> {
  const { host } = parseUrlComponents(url);
  const current = await rulesFor(url, true);
  if (!current) {
    return blockPage(host, "policy_unreadable", "managed settings");
  }
  const denied = findDeniedTerm(searches, current);
  if (!denied) {
    return null;
  }
  const isOpen = await isExcepted(url, current, true);
  if (isSeen) void noteFinding(url, ...blockForSearch(denied), !isOpen);
  return isOpen ? null : blockPageForSearch(host, denied);
}

/** The reason and the detail of a block for a search in a form. */
function blockForSearch({ list, term }: { list: string; term: string }): [reason: string, detail: string] {
  return ["search_query_keyword_deny", `${list}:form:${term}`];
}

function blockPageForSearch(host: string, denied: { list: string; term: string }): Promise<string> {
  const [reason, detail] = blockForSearch(denied);
  return withPrompt(blockPage(host, reason, detail), reason, detail);
}

/**
 * Whether searches are judged on the page at `url` before somebody sends them: on the search engines that Vigil knows,
 * unless the page is one that is never looked at.
 */
async function judgesTyping(url: string): Promise<boolean> {
  const current = await policy;
  if (!current || !isSearchEngine(parseUrlComponents(url).host)) {
    return false;
  }
  const daemon = linkFor(current);
  // Without a daemon to bring them, there are no sites that an ally excluded. With one, they may only be unknown.
  const excluded = daemon ? ((await daemon.signedRules(true))?.excluded_sites ?? null) : [];
  return judgePage({ url, fields: [], frames: [] }, excluded) === "may_analyse";
}

/**
 * The same as `blockedUrlForSearch`, for what somebody has typed and not sent. An approval that covers the page keeps it
 * open, and one for a single use does not begin here. Only what is blocked is reported. The rest was not sent yet.
 */
async function blockedUrlForTyped(url: string, searches: readonly string[], isSeen: boolean): Promise<string | null> {
  const current = await rulesFor(url, true);
  const denied = current && findDeniedTerm(searches, current);
  if (!denied || !(await judgesTyping(url))) {
    return null;
  }
  const allowed = await exceptions(true);
  if (allowed && isOpenedBy([...allowed.grants, ...allowed.unused], url, current, allowed.clock)) {
    return null;
  }
  if (isSeen) void noteFinding(url, ...blockForSearch(denied), true);
  return blockPageForSearch(parseUrlComponents(url).host, denied);
}

/** The page to show in place of the one at `url`, which labels itself as adult, or null when it may stay. */
async function blockedUrlForLabel(url: string, isSeen: boolean): Promise<string | null> {
  const { host } = parseUrlComponents(url);
  const current = await rulesFor(url, true);
  if (!current) {
    return blockPage(host, "policy_unreadable", "managed settings");
  }
  if (!isBlockedForLabel(host, current)) {
    return null;
  }
  const [reason, detail] = ["adult_label", "the label of the page"];
  const isOpen = await isExcepted(url, current, true);
  if (isSeen) void noteFinding(url, reason, detail, !isOpen);
  if (isOpen) {
    return null;
  }
  // A page can embed such a part without the reader opening it, so only a page that fills the tab counts.
  return isSeen ? withPrompt(blockPage(host, reason, detail), reason, detail) : blockPage(host, reason, detail);
}

async function mustHidePictures(url: string, wait: boolean): Promise<boolean> {
  const current = await policy;
  if (!current || !hidesPictures(parseUrlComponents(url), await mediaSearchRules(url, current, wait))) {
    return false;
  }
  return !(await isAlreadyOpened(url, current, wait));
}

/**
 * What the document at `url` says about its pictures, which are hidden because its host is neither known nor approved, or
 * null if they stay. Without an answer of the daemon they are hidden, except on what the ally approved by name and on
 * places to get help. A page can begin the use of a single-use grant, and a frame cannot.
 */
async function judgeUnknownSite(url: string, isEmbedded: boolean): Promise<PicturesNotice | null> {
  const current = await policy;
  const daemon = linkFor(current);
  const rules = await daemon?.signedRules(true);
  if (!current || (current.hide_unknown_site_images !== true && rules?.hide_unknown_site_images !== true)) {
    return null;
  }
  const host = URL.canParse(url) ? new URL(url).hostname : "";
  const found = (await daemon?.picturesAt(host)) ?? null;
  const staysWithoutAnswer = (): boolean =>
    isHelpSite(host) || (rules?.approved_sites ?? []).some((site) => domainMatchesPattern(host, site));
  if (found === "known" || found === "approved" || (found === null && staysWithoutAnswer())) {
    return null;
  }
  const isOpened = await (isEmbedded ? isAlreadyOpened(url, current, true) : isExcepted(url, current, true));
  return isOpened ? null : describeHiddenPictures(host || "this website", found ?? "daemon_silent");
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

/** Whether the host of `url` is an IP address. A browser needs no DNS for one. */
function hasNumericHost(url: string): boolean {
  // Browsers write every spelling of an IPv4 address as four decimal numbers.
  return /^(?:\[.*\]|[\d.]+)$/.test(new URL(url).hostname);
}

/** What a document that asks for itself is told: the page to show in its place, or how to show it. */
async function checkDocument(
  url: string,
  isEmbedded: boolean,
  isSeen: boolean,
  tabId = NO_TAB,
): Promise<{ blockedUrl: string | null; hidePictures: boolean; unknownSite: PicturesNotice | null }> {
  const blockedUrl = await (isEmbedded
    ? blockedUrlFor(url, true, false, hasNumericHost(url) ? tabId : undefined)
    : blockedUrlForPage(url, tabId, isSeen));
  const unknownSite = blockedUrl === null ? await judgeUnknownSite(url, isEmbedded) : null;
  return { blockedUrl, hidePictures: await mustHidePictures(url, true), unknownSite };
}

/** The address each tab is being judged for. A tab may go elsewhere before the policy is loaded. */
const judging = new Map<number, string>();

/** Whether the tab may show the page. False also if it went elsewhere in the meantime. */
async function blockTab({ tabId, frameId, url }: NavigationDetails, wait: boolean): Promise<boolean> {
  // Each document also asks for itself, through content.ts, before it shows anything. For an embedded
  // frame that is enough.
  if (frameId !== 0) {
    return false;
  }
  judging.set(tabId, url);
  // A page that changes its own address stays on its host.
  const blockedUrl = await (wait ? blockedUrlForPage(url, tabId) : blockedUrlFor(url, false, true));
  if (judging.get(tabId) !== url) {
    return false;
  }
  judging.delete(tabId);
  if (blockedUrl) {
    chrome.tabs.update(tabId, { url: blockedUrl });
    await forgetOpenPage(tabId, url, blockedUrl);
  }
  return blockedUrl === null;
}

/** An address, or `null` for what is no web page, such as a new tab. Missing if it is not known. */
interface OpenPages {
  page?: string | null;
  /** What the tab showed before `page`. */
  before?: string | null;
  /** Whether a search that people get help for was blocked in the tab, and nothing opened in it since. */
  mayAskAlly?: boolean;
  /** `digestOf` the block page, if it stands for a site that nobody listed and nothing opened in the tab since. */
  unlisted?: string;
}

/** Where the addresses of the last two pages in a tab are kept, in memory only, for "Go back" on the block page. */
function openPageKey(tabId: number): string {
  return `vigil_open_page_${tabId}`;
}

let openPageUpdates = Promise.resolve();

/** Changes what is known of a tab, one update at a time. `change` returns null to forget all of it. */
function updateOpenPages(
  tabId: number,
  change: (pages: OpenPages) => OpenPages | null | Promise<OpenPages>,
): Promise<void> {
  const key = openPageKey(tabId);
  openPageUpdates = openPageUpdates
    .then(async () => {
      const pages: OpenPages = (await chrome.storage.session.get(key))[key] ?? {};
      const changed = await change(pages);
      await (changed ? chrome.storage.session.set({ [key]: changed }) : chrome.storage.session.remove(key));
    })
    .catch((error: unknown) => console.error("vigil: page for Go back not remembered", error));
  return openPageUpdates;
}

/** The address that was last blocked in each tab, until the tab goes on. The browser may report its document after that. */
const lastBlocked = new Map<number, string>();

/** The tab shows `url`, which is allowed. */
async function rememberOpenPage(tabId: number, url: string): Promise<void> {
  if (url.startsWith(chrome.runtime.getURL("")) || lastBlocked.get(tabId) === url) {
    return;
  }
  const page = pageAddress(url);
  await updateOpenPages(tabId, (pages) => ({ page, before: pages.page === page ? pages.before : pages.page }));
}

/**
 * Whether `blockedUrl` is the block page for a search that people get help for, or for a page that labels itself as adult
 * where the ally signed that such a page goes through the prompts. See `withPrompt`.
 */
function hasPrompt(blockedUrl: string): boolean {
  return new URL(blockedUrl).searchParams.has("prompt");
}

/** The digest of an address, so that no website is written down. */
async function digestOf(address: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(address));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The origin of the page that each tab had blocked last for being unlisted, so that the site opens as it was asked for once
 * the ally approved it. It is kept only in memory, and only until the tab closes.
 */
const unlistedOrigins = new Map<number, string>();

/** `url` is blocked with `blockedUrl`, maybe only after it had begun to open. "Go back" must not lead to it. */
async function forgetOpenPage(tabId: number, url: string, blockedUrl: string): Promise<void> {
  lastBlocked.set(tabId, url);
  const blocked = pageAddress(url);
  const isUnlisted = new URL(blockedUrl).searchParams.get("reason") === UNLISTED_REASONS.not_listed;
  if (isUnlisted) {
    unlistedOrigins.set(tabId, new URL(url).origin);
  } else {
    unlistedOrigins.delete(tabId);
  }
  await updateOpenPages(tabId, async ({ page, before }) => {
    const known = before === blocked ? undefined : before;
    const mayAsk = {
      mayAskAlly: hasPrompt(blockedUrl) || undefined,
      unlisted: isUnlisted ? await digestOf(blockedUrl) : undefined,
    };
    return page === blocked ? { page: known, ...mayAsk } : { page, before: known, ...mayAsk };
  });
}

/**
 * Opens what `tab` showed before a page was blocked, or a new tab in its place if that was no web page. Returns false
 * if that is not known.
 */
async function goBack({ id, index }: { id?: number; index?: number }): Promise<boolean> {
  if (id === undefined) {
    return false;
  }
  const key = openPageKey(id);
  await openPageUpdates;
  const url = ((await chrome.storage.session.get(key))[key] as OpenPages | undefined)?.page;
  if (typeof url === "string") {
    chrome.tabs.update(id, { url });
    return true;
  }
  if (url !== null) {
    return false;
  }
  await chrome.tabs.create({ index });
  await chrome.tabs.remove(id);
  return true;
}

/** The page in `tab` stays the last one that opened, and what somebody searched for on it is blocked with `blockedUrl`. */
async function noteBlockedSearch({ frameId, tab }: Sender, blockedUrl: string | null): Promise<void> {
  if (frameId === 0 && tab?.id !== undefined && blockedUrl !== null && hasPrompt(blockedUrl)) {
    await updateOpenPages(tab.id, (pages) => ({ ...pages, mayAskAlly: true }));
  }
}

/**
 * Passes a question of the block page for the ally on to the daemon. Only the page that fills a tab may ask, and only
 * where a search was blocked, because a website can open the block page too. Nothing of the search is passed on.
 */
async function askAlly(question: string | undefined, sender: Sender): Promise<AllyReply> {
  const pages = isAllyQuestion(question) ? await pagesBehindBlock(sender) : null;
  return pages?.mayAskAlly === true ? ((await linkFor(await policy)?.askAlly(question as AllyQuestion)) ?? null) : null;
}

/** What is known of the tab that a block page fills, or null if `sender` is anything else. */
async function pagesBehindBlock({ url, frameId, tab }: Sender): Promise<OpenPages | null> {
  const isBlockPage = url?.startsWith(`${chrome.runtime.getURL("blocked.html")}?`) === true;
  if (!isBlockPage || frameId !== 0 || tab?.id === undefined) {
    return null;
  }
  const key = openPageKey(tab.id);
  await openPageUpdates;
  return ((await chrome.storage.session.get(key))[key] as OpenPages | undefined) ?? null;
}

/**
 * Asks the ally for the site that the block page stands for, or without a `reason` what became of the last request. The
 * page does not say which site: it is the one that was blocked last in its tab, because a website can open the block page
 * with any address. Nothing but the host and the reason is passed on.
 */
async function askSite(reason: unknown, sender: Sender): Promise<SiteReply> {
  const words = reason === undefined ? null : usableReason(reason);
  if (reason !== undefined && words === null) {
    return { state: "bad_reason", site: null, asked_at: null, is_new: false };
  }
  const address = sender.url ?? "";
  const unlisted = (await pagesBehindBlock(sender))?.unlisted;
  if (unlisted === undefined || unlisted !== (await digestOf(address))) {
    return null;
  }
  const host = new URL(address).searchParams.get("host") ?? "";
  return (await linkFor(await policy)?.askSite(host, words)) ?? null;
}

/**
 * Opens the site that the block page in the tab of `sender` stands for, once the ally approved it. The daemon has to say
 * that it verified their grant, and this extension has to have verified a grant that opens the host now as well, because
 * somebody can take the place of the daemon. Then the tab goes to the start page of the site, because the rest of the
 * address that was blocked is not kept. Returns whether it did.
 */
async function openSite(sender: Sender): Promise<boolean> {
  const reply = await askSite(undefined, sender);
  const tabId = sender.tab?.id;
  if (tabId === undefined || !isApproved(reply, new Date())) {
    return false;
  }
  const host = new URL(sender.url ?? "").searchParams.get("host") ?? "";
  if (!grantOpens(host, await exceptions(false))) {
    return false;
  }
  const origin = unlistedOrigins.get(tabId);
  const isSame = origin !== undefined && new URL(origin).hostname === host;
  chrome.tabs.update(tabId, { url: isSame ? `${origin}/` : `https://${host}/` });
  return true;
}

/** Whether a grant that this extension verified opens `host` now. A single-use grant begins its use when the page opens. */
function grantOpens(host: string, allowed: Exceptions | null): boolean {
  if (!allowed || allowed.clock.clockTampered === true || !isHostName(host)) {
    return false;
  }
  const now = allowed.clock.trustedNow;
  return [...allowed.grants, ...allowed.unused].some(
    ({ scope, not_before, expires_at }) =>
      scope.type === "allow_domain" &&
      typeof scope.value === "string" &&
      domainMatchesPattern(host, scope.value) &&
      not_before <= now &&
      now <= expires_at,
  );
}

function isAllyQuestion(question: string | undefined): question is AllyQuestion {
  return question === "ask" || question === "status";
}

/** The address at which each tab began to load a document, and whether that is allowed. */
const begun = new Map<number, { url: string; isAllowed: Promise<boolean> }>();

function beginNavigation(details: NavigationDetails): void {
  const isAllowed = blockTab(details, true);
  if (details.frameId === 0) {
    lateRedirects.begin(details.tabId, details.url);
    begun.set(details.tabId, { url: details.url, isAllowed });
    lastBlocked.delete(details.tabId);
  }
}

/**
 * The document of a tab has its final address. After a redirect that is not the one that was judged. A web page asks
 * for itself, but no content script runs in the browser's own views of one.
 */
async function commitNavigation(details: NavigationDetails): Promise<void> {
  if (details.frameId !== 0) {
    return;
  }
  lateRedirects.show(details.tabId, details.url);
  void leaveBlockPage(details.tabId);
  const judged = begun.get(details.tabId);
  begun.delete(details.tabId);
  if (await (details.url === judged?.url ? judged.isAllowed : blockTab(details, true))) {
    await rememberOpenPage(details.tabId, details.url);
  }
}

/** A page changed its own address without loading a new document, and is on the screen. */
async function blockRouteChange(details: NavigationDetails): Promise<void> {
  if (details.frameId === 0) {
    if (await blockTab(details, false)) {
      await rememberOpenPage(details.tabId, details.url);
    }
    return;
  }
  const blockedUrl = await blockedUrlFor(details.url, false, false);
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

/** Whether `sender` is what a tab shows. A frame is not, and neither is a page that the browser loads in advance. */
function fillsTab({ frameId }: Sender): boolean {
  return frameId === 0;
}

/** The address of the page that `sender` is a part of. It has none of its own on the web. Empty if nobody knows it. */
async function pageAround(sender: { origin?: string; frameId?: number; tab?: { id?: number } }): Promise<string> {
  const tabId = sender.tab?.id;
  let frameId = sender.frameId ?? 0;
  while (tabId !== undefined && frameId > 0) {
    frameId = (await chrome.webNavigation.getFrame({ tabId, frameId }))?.parentFrameId ?? 0;
    const around = await chrome.webNavigation.getFrame({ tabId, frameId });
    if (around && pageAddress(around.url) !== null) return around.url;
  }
  // A window that a script of a page opened and writes.
  return pageAddress(`${sender.origin ?? ""}/`) ?? "";
}

function tellFrame({ tabId, frameId }: NavigationDetails, message: FrameMessage): void {
  // Reading the error marks it as handled. The frame is gone when there is one.
  chrome.tabs.sendMessage(tabId, message, { frameId }, () => void chrome.runtime.lastError);
}

chrome.storage.onChanged.addListener((_changes, area) => {
  if (area !== "managed") return;
  policy = loadPolicy();
  void watchForSettings();
  connectDaemon();
});
connectDaemon();

chrome.webNavigation.onBeforeNavigate.addListener(beginNavigation);
// Only Firefox tells of redirects in the wrong order, or not of all of them.
if (chrome.runtime.getURL("").startsWith("moz-extension:")) {
  const wholePages = { urls: ["<all_urls>"], types: ["main_frame"] };
  chrome.webRequest.onBeforeRequest.addListener((details) => {
    lateRedirects.request(details);
    void leaveBlockPage(details.tabId);
  }, wholePages);
  chrome.webRequest.onCompleted.addListener((details) => lateRedirects.requestEnded(details), wholePages);
  chrome.webRequest.onErrorOccurred.addListener((details) => lateRedirects.requestEnded(details), wholePages);
}
chrome.webNavigation.onCommitted.addListener((details) => void commitNavigation(details));
chrome.webNavigation.onCreatedNavigationTarget.addListener(({ sourceTabId, tabId }) => {
  void stepTabs.follow(sourceTabId, tabId);
});
chrome.tabs.onRemoved.addListener((tabId) => {
  void stepTabs.close(tabId);
  lateRedirects.close(tabId);
  lastBlocked.delete(tabId);
  unlistedOrigins.delete(tabId);
  void updateOpenPages(tabId, () => null);
});
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  void blockRouteChange(details);
  void updatePictures(details);
});
// Some pages keep a search after the `#` of their address.
chrome.webNavigation.onReferenceFragmentUpdated.addListener((details) => void blockRouteChange(details));

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message?.type) {
    case "vigil:check_document":
      void checkDocument(sender.url ?? "", isEmbedded(message, sender.tab), fillsTab(sender), sender.tab?.id).then((answer) => {
        sendResponse(answer);
        // `commitNavigation` does not hear of the tabs that the browser opens as it starts.
        if (sender.frameId === 0 && sender.tab?.id !== undefined) {
          const [tabId, url] = [sender.tab.id, sender.url ?? ""];
          void (answer.blockedUrl === null
            ? rememberOpenPage(tabId, url)
            : forgetOpenPage(tabId, url, answer.blockedUrl));
        }
      });
      return true;
    case "vigil:check_inner_document":
      void pageAround(sender)
        .then((url) => judgeUnknownSite(url, true))
        .then((unknownSite) => sendResponse({ unknownSite }));
      return true;
    case "vigil:check_search":
      void blockedUrlForSearch(sender.url ?? "", message.searches ?? [], fillsTab(sender)).then((blockedUrl) => {
        void noteBlockedSearch(sender, blockedUrl);
        sendResponse({ blockedUrl });
      });
      return true;
    case "vigil:judges_typing":
      void judgesTyping(sender.url ?? "").then((judges) => sendResponse({ judgesTyping: judges }));
      return true;
    case "vigil:check_typed":
      void blockedUrlForTyped(sender.url ?? "", message.searches ?? [], fillsTab(sender)).then((blockedUrl) => {
        void noteBlockedSearch(sender, blockedUrl);
        sendResponse({ blockedUrl });
      });
      return true;
    case "vigil:check_label":
      void blockedUrlForLabel(sender.url ?? "", fillsTab(sender)).then(async (blockedUrl) => {
        if (blockedUrl !== null && sender.frameId === 0 && sender.tab?.id !== undefined) {
          await forgetOpenPage(sender.tab.id, sender.url ?? "", blockedUrl);
        }
        sendResponse({ blockedUrl });
      });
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
    case "vigil:tells_ally":
      // If this fails, nobody knows it.
      void policy
        .then((current) => linkFor(current)?.tellsAlly() ?? false)
        .catch(() => null)
        .then(sendResponse);
      return true;
    case "vigil:ally":
      // If this fails, nobody knows whether the daemon was reached.
      void askAlly(message.question, sender)
        .catch((): AllyReply => "unknown")
        .then(sendResponse);
      return true;
    case "vigil:site":
      void askSite(message.reason, sender)
        .catch((): SiteReply => "unknown")
        .then(sendResponse);
      return true;
    case "vigil:open_site":
      void openSite(sender)
        .catch(() => false)
        .then(sendResponse);
      return true;
    case "vigil:go_back":
      if (sender.frameId !== 0) return false;
      void goBack(sender.tab ?? {})
        .catch(() => false)
        .then(sendResponse);
      return true;
    default:
      return false;
  }
});

const USAGE_KEY = "vigil_usage";
const USAGE_ALARM = "vigil:usage";
/** Seconds without input after which the user counts as away. */
const IDLE_SECS = 60;
/** 20 days. In milliseconds it has to fit into 31 bits. */
const NEVER_IDLE_SECS = 1_728_000;

/** Whether the user was away when that was last looked at. */
let isAway = false;

/** What has the user's attention: the active tab of a focused window, unless the user is away. */
async function currentSubject(): Promise<UsageAttributes | null> {
  isAway = (await chrome.idle.queryState(IDLE_SECS)) !== "active";
  if (isAway) {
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
  void interrupts().then(({ window_minutes }) => moments.forget(window_minutes));
  void link?.saveTime();
  if (lossToldAt !== null && Date.now() - lossToldAt >= LOSS_TOLD_MS) {
    lossToldAt = null;
    void held.noteLossTold();
  }
  // The daemon may have started since.
  connectDaemon();
});
chrome.idle.onStateChanged.addListener(recordUsage);
// Firefox goes on listening for a script that it stops, also after removeListener, and hears at once that the user is
// away. That would start the script again after every stop until the user is back. The alarm finds that out too.
chrome.runtime.onSuspend?.addListener(() => {
  if (isAway) chrome.idle.setDetectionInterval(NEVER_IDLE_SECS);
});
chrome.runtime.onSuspendCanceled?.addListener(() => chrome.idle.setDetectionInterval(IDLE_SECS));
chrome.windows.onFocusChanged.addListener(recordUsage);
chrome.tabs.onActivated.addListener(recordUsage);
chrome.tabs.onUpdated.addListener((_tabId, change) => {
  if (change.url !== undefined) recordUsage();
});
recordUsage();
