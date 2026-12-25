// Unit tests for the extension's background and content scripts, with a stand-in for the browser.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const settled = () => new Promise((resolve) => setImmediate(resolve));

const event = () => {
  const listeners = [];
  return { addListener: (cb) => listeners.push(cb), fire: (...args) => listeners.map((cb) => cb(...args)) };
};

let starts = 0;

/**
 * Start the background script as the browser does. `answer` replies to its read of managed storage.
 * Only the one started last works, because the scripts share the global `chrome`.
 */
async function startBackground({ unsupported = false, installType = "development" } = {}) {
  const reads = [];
  const local = {};
  const browserState = { idle: "active", window: { focused: true, tabs: [{ active: true, url: "about:blank" }] } };
  const redirects = [];
  const frameMessages = [];
  const chrome = {
    runtime: { getURL: (path) => `chrome-extension://vigil/${path}`, onMessage: event() },
    management: { getSelf: (cb) => cb({ installType }) },
    storage: {
      managed: unsupported ? undefined : { get: (_keys, cb) => reads.push(cb) },
      onChanged: event(),
      local: {
        get: async (key) => ({ [key]: structuredClone(local[key]) }),
        set: async (items) => void Object.assign(local, structuredClone(items)),
      },
    },
    alarms: { get: async () => undefined, create: () => {}, onAlarm: event() },
    idle: { setDetectionInterval: () => {}, queryState: async () => browserState.idle, onStateChanged: event() },
    windows: { getLastFocused: async () => structuredClone(browserState.window), onFocusChanged: event() },
    tabs: {
      onActivated: event(),
      onUpdated: event(),
      update: (tabId, { url }) => redirects.push({ tabId, url: new URL(url) }),
      sendMessage: (tabId, message, { frameId }) => frameMessages.push({ tabId, frameId, message }),
    },
    webNavigation: { onBeforeNavigate: event(), onHistoryStateUpdated: event() },
  };
  globalThis.chrome = chrome;
  starts += 1;
  await import(`../dist/background.js?start=${starts}`);

  return {
    chrome,
    local,
    stored: () => local.vigil_usage,
    browserState,
    redirects,
    frameMessages,
    async answer(items, error) {
      chrome.runtime.lastError = error ? { message: error } : undefined;
      reads.shift()(items);
      chrome.runtime.lastError = undefined;
      await settled();
    },
    async navigate(url, frameId = 0) {
      chrome.webNavigation.onBeforeNavigate.fire({ tabId: 7, frameId, url });
      await settled();
    },
    async changeRoute(url, frameId = 0) {
      chrome.webNavigation.onHistoryStateUpdated.fire({ tabId: 7, frameId, url });
      await settled();
    },
    ask: (message, sender = {}) =>
      new Promise((resolve) => {
        const [staysOpen] = chrome.runtime.onMessage.fire(message, sender, resolve);
        assert.equal(staysOpen, true);
      }),
  };
}

const reasons = (browser) => browser.redirects.map(({ url }) => url.searchParams.get("reason"));

test("the navigation that wakes the worker waits for the managed policy", async () => {
  const browser = await startBackground();
  await browser.navigate("https://managed.example.test/");
  assert.deepEqual(browser.redirects, []);

  await browser.answer({ domains_deny: ["managed.example.test"] });
  assert.deepEqual(reasons(browser), ["domain_deny"]);
  assert.equal(browser.redirects[0].tabId, 7);
});

test("a redirect does not follow a tab that has moved on", async () => {
  const browser = await startBackground();
  await browser.navigate("https://social.example.test/r/nsfw");
  await browser.navigate("https://docs.rs/");
  await browser.answer({});
  assert.deepEqual(browser.redirects, []);
});

test("a page that changes its own address is checked", async () => {
  const browser = await startBackground();
  await browser.answer({});
  await browser.navigate("https://social.example.test/");
  await browser.changeRoute("https://social.example.test/r/rust");
  assert.deepEqual(browser.redirects, []);

  await browser.changeRoute("https://social.example.test/r/nsfw");
  assert.deepEqual(reasons(browser), ["url_path_deny"]);
});

test("an embedded frame is blocked on its own and leaves the tab alone", async () => {
  const browser = await startBackground();
  await browser.answer({});
  const check = (url) => browser.ask({ type: "vigil:check_document" }, { url });

  assert.deepEqual(await check("https://embed.example.test/video"), { blockedUrl: null });
  const { blockedUrl } = await check("https://embed.example.test/adult/video");
  assert.equal(new URL(blockedUrl).searchParams.get("reason"), "url_path_deny");

  await browser.changeRoute("https://embed.example.test/adult/next", 3);
  assert.equal(browser.frameMessages.length, 1);
  assert.equal(browser.frameMessages[0].frameId, 3);
  assert.equal(browser.frameMessages[0].message.type, "vigil:block_frame");

  await browser.navigate("https://embed.example.test/adult/video", 3);
  assert.deepEqual(browser.redirects, []);
});

const SETTINGS_WAIT_MS = 10_000;

test("settings that arrive late are waited for when an administrator installed the extension", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const browser = await startBackground({ installType: "admin" });
  await browser.navigate("https://managed.example.test/");
  await browser.answer({});
  t.mock.timers.tick(250);
  await settled();
  assert.deepEqual(browser.redirects, []);

  await browser.answer({ domains_deny: ["managed.example.test"] });
  assert.deepEqual(reasons(browser), ["domain_deny"]);
});

test("every page is blocked when an administrator installed the extension and no settings arrive", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const answer of [[{}], [undefined, "Managed storage manifest not found"]]) {
    const browser = await startBackground({ installType: "admin" });
    await browser.navigate("https://docs.rs/");
    for (let waited = 0; waited < SETTINGS_WAIT_MS; waited += 250) {
      await browser.answer(...answer);
      assert.deepEqual(browser.redirects, []);
      t.mock.timers.tick(250);
      await settled();
    }
    await browser.answer(...answer);
    assert.deepEqual(reasons(browser), ["policy_unreadable"]);

    browser.chrome.storage.onChanged.fire({}, "managed");
    await browser.answer({ domains_deny: ["managed.example.test"] });
    browser.redirects.length = 0;
    await browser.navigate("https://docs.rs/");
    assert.deepEqual(browser.redirects, []);
  }
});

test("the policy is not read again when the extension stores its own data", async () => {
  const browser = await startBackground();
  await browser.answer({ domains_deny: ["managed.example.test"] });
  browser.chrome.storage.onChanged.fire({}, "local");
  await browser.navigate("https://managed.example.test/");
  assert.deepEqual(reasons(browser), ["domain_deny"]);
});

test("unmanaged browsers get the built-in rules", async () => {
  for (const unsupported of [false, true]) {
    const browser = await startBackground({ unsupported });
    if (!unsupported) {
      await browser.answer(undefined, "Managed storage manifest not found");
    }
    await browser.navigate("https://docs.rs/");
    assert.deepEqual(browser.redirects, []);
    await browser.navigate("https://social.example.test/r/nsfw");
    assert.deepEqual(reasons(browser), ["url_path_deny"]);
  }
});

test("every page is blocked when the managed policy cannot be read", async () => {
  for (const answer of [
    [undefined, "storage is corrupted"],
    [{ domains_deny: "blocked.example.test" }],
  ]) {
    const browser = await startBackground();
    await browser.answer(...answer);
    await browser.navigate("https://docs.rs/");
    assert.deepEqual(reasons(browser), ["policy_unreadable"]);
    const { blockedUrl } = await browser.ask({ type: "vigil:check_document" }, { url: "https://docs.rs/" });
    assert.ok(blockedUrl);
    const { selectors } = await browser.ask({ type: "vigil:get_safe_mode_selectors", host: "docs.rs" });
    assert.ok(selectors.length > 0);

    browser.chrome.storage.onChanged.fire({}, "managed");
    await browser.answer({});
    browser.redirects.length = 0;
    await browser.navigate("https://docs.rs/");
    assert.deepEqual(browser.redirects, []);
  }
});

test("a stored grant that nobody verified opens nothing", async () => {
  const browser = await startBackground();
  // Local storage holds only usage. A grant stored there is never read.
  await browser.answer({ device_id: "dev_1" });
  await browser.navigate("https://social.example.test/r/nsfw");
  assert.deepEqual(reasons(browser), ["url_path_deny"]);
});

/** Run the content script in an embedded frame, or in a tab when `isTop` is set. */
function startDocument({ isTop = false } = {}) {
  const style = new Map();
  class HTMLElement {
    style = {
      setProperty: (name, value) => style.set(name, value),
      removeProperty: (name) => style.delete(name),
    };
  }
  const frame = { style, sent: [], replacedBy: null, onMessage: event(), runtime: {} };
  const window = {
    stop() {},
    location: { replace: (url) => (frame.replacedBy = url) },
  };
  window.top = isTop ? window : {};
  Object.assign(frame.runtime, {
    sendMessage: (message, cb) => frame.sent.push({ message, cb }),
    onMessage: frame.onMessage,
  });
  vm.runInNewContext(fs.readFileSync(new URL("../dist/content.js", import.meta.url), "utf8"), {
    window,
    document: { documentElement: new HTMLElement(), readyState: "loading", addEventListener() {} },
    HTMLElement,
    chrome: { runtime: frame.runtime },
  });
  return frame;
}

for (const isTop of [false, true]) test(`a document stays hidden until its address is allowed (tab: ${isTop})`, () => {
  const allowed = startDocument({ isTop });
  assert.equal(allowed.sent[0].message.type, "vigil:check_document");
  assert.equal(allowed.style.get("visibility"), "hidden");
  allowed.sent[0].cb({ blockedUrl: null });
  assert.equal(allowed.style.has("visibility"), false);

  allowed.onMessage.fire({ type: "vigil:block_frame", blockedUrl: "blocked" });
  assert.equal(allowed.style.get("visibility"), "hidden");
  assert.equal(allowed.replacedBy, "blocked");

  const blocked = startDocument({ isTop });
  blocked.sent[0].cb({ blockedUrl: "blocked" });
  assert.equal(blocked.style.get("visibility"), "hidden");
  assert.equal(blocked.replacedBy, "blocked");

  const unanswered = startDocument({ isTop });
  unanswered.sent[0].cb(undefined);
  assert.equal(unanswered.style.get("visibility"), "hidden");
});

test("active-tab time is kept per domain, and stops while idle or unfocused", async () => {
  const realNow = Date.now;
  let now = 1_797_753_600_000;
  Date.now = () => now;
  try {
    const browser = await startBackground();
    const { chrome, browserState } = browser;
    const wait = () => new Promise((resolve) => setTimeout(resolve, 10));
    const visit = async (url) => {
      browserState.window.tabs = [{ active: false, url: "https://other.example.com/" }, { active: true, url }];
      chrome.tabs.onActivated.fire({ tabId: 1 });
      await wait();
    };
    const domains = () =>
      Object.fromEntries(
        browser.stored().records.map((r) => [
          r.attributes["url.registered_domain"] ?? r.attributes["vigil.app.category"],
          r.foreground_ms,
        ]),
      );

    await visit("https://www.example.com/private/page?q=term");
    now += 60_000;
    chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
    await wait();
    now += 30_000;
    await visit("https://www.chase.com/accounts");
    now += 10_000;
    browserState.idle = "idle";
    chrome.idle.onStateChanged.fire("idle");
    await wait();
    now += 600_000;
    browserState.idle = "active";
    chrome.idle.onStateChanged.fire("active");
    await wait();
    now += 20_000;
    browserState.window.focused = false;
    chrome.windows.onFocusChanged.fire(-1);
    await wait();
    now += 600_000;
    chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
    await wait();

    assert.deepEqual(domains(), { "example.com": 90_000, finance: 30_000 });
    assert.doesNotMatch(JSON.stringify(browser.local), /chase|private|term/);
    assert.equal(browser.stored().active, null);
  } finally {
    Date.now = realNow;
  }
});
