// Unit tests for the extension's background and content scripts, with a stand-in for the browser.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import { LateRedirects } from "../dist/late-redirects.js";
import { grantText, newSigner } from "./signing.mjs";

/** Lets everything run that waits for nothing outside of JavaScript. The browser's stand-in answers at once. */
const settled = () => new Promise((resolve) => setImmediate(resolve));

/** How many calls of WebCrypto are under way. They run on other threads, which may get no processor for a while. */
let cryptoCalls = 0;
for (const name of ["importKey", "verify", "digest"]) {
  const call = crypto.subtle[name];
  crypto.subtle[name] = async (...args) => {
    cryptoCalls += 1;
    try {
      return await call.apply(crypto.subtle, args);
    } finally {
      cryptoCalls -= 1;
    }
  };
}

/** Waits until the extension has checked every signature, and has done what follows from that. */
async function checked() {
  do {
    await settled();
  } while (cryptoCalls > 0);
}

const event = () => {
  const listeners = [];
  return { addListener: (cb) => listeners.push(cb), fire: (...args) => listeners.map((cb) => cb(...args)) };
};

let starts = 0;

/**
 * Start the background script as the browser does. `answer` replies to its read of managed storage.
 * Only the one started last works, because the scripts share the global `chrome`.
 * `noError` is `chrome.runtime.lastError` when nothing went wrong: undefined in Chromium and null in Firefox.
 */
async function startBackground(options = {}) {
  // The script of the test before may still wait for a digest, and would then write into the storage of this one.
  await checked();
  const { unsupported = false, isFirefox = false, installType = "development", noError } = options;
  const { local = {}, session = {} } = options;
  const reads = [];
  const browserState = { idle: "active", window: { focused: true, tabs: [{ active: true, url: "about:blank" }] } };
  const redirects = [];
  const newTabs = [];
  const frameMessages = [];
  /** The address and the parent of each frame of a tab, by its number. */
  const frames = {};
  const ports = [];
  const timers = [];
  // The extension gives the daemon a limited time to answer. Here it is over when a test says so, however slow the
  // computer is.
  globalThis.setTimeout = (cb) => void timers.push(cb);
  const chrome = {
    runtime: {
      getURL: (path) => `${isFirefox ? "moz" : "chrome"}-extension://vigil/${path}`,
      onMessage: event(),
      onSuspend: event(),
      onSuspendCanceled: event(),
      connectNative: (name) => {
        assert.equal(name, "org.exokomodo.vigil");
        const port = {
          onMessage: event(),
          onDisconnect: event(),
          disconnect: () => (port.closed = true),
          sent: [],
          postMessage: (message) => port.sent.push(structuredClone(message)),
        };
        ports.push(port);
        return port;
      },
    },
    management: { getSelf: (cb) => cb({ installType }) },
    storage: {
      managed: unsupported ? undefined : { get: (_keys, cb) => reads.push(cb) },
      onChanged: event(),
      local: {
        get: async (key) => ({ [key]: structuredClone(local[key]) }),
        set: async (items) => void Object.assign(local, structuredClone(items)),
      },
      session: {
        get: async (key) => ({ [key]: structuredClone(session[key]) }),
        set: async (items) => void Object.assign(session, structuredClone(items)),
        remove: async (key) => void delete session[key],
      },
    },
    alarms: { get: async () => undefined, create: () => {}, onAlarm: event() },
    idle: {
      setDetectionInterval: (seconds) => (browserState.idleSecs = seconds),
      queryState: async () => browserState.idle,
      onStateChanged: event(),
    },
    windows: { getLastFocused: async () => structuredClone(browserState.window), onFocusChanged: event() },
    tabs: {
      onActivated: event(),
      onRemoved: event(),
      onUpdated: event(),
      create: async (tab) => void newTabs.push(tab),
      remove: async (tabId) => chrome.tabs.onRemoved.fire(tabId),
      update: (tabId, { url }) => redirects.push({ tabId, url: new URL(url) }),
      sendMessage: (tabId, message, { frameId }) => frameMessages.push({ tabId, frameId, message }),
    },
    webNavigation: {
      getFrame: async ({ frameId }) => frames[frameId] ?? null,
      onBeforeNavigate: event(),
      onCommitted: event(),
      onCreatedNavigationTarget: event(),
      onHistoryStateUpdated: event(),
      onReferenceFragmentUpdated: event(),
    },
    webRequest: { onBeforeRequest: event(), onCompleted: event(), onErrorOccurred: event() },
  };
  globalThis.chrome = chrome;
  starts += 1;
  await import(`../dist/background.js?start=${starts}`);

  return {
    chrome,
    local,
    session,
    newTabs,
    stored: () => local.vigil_usage,
    browserState,
    redirects,
    frameMessages,
    frames,
    ports,
    /** Ends the time that the daemon has to answer. */
    endWait: () => timers.splice(0).forEach((cb) => cb()),
    async answer(items, error) {
      chrome.runtime.lastError = error ? { message: error } : noError;
      reads.shift()(items);
      chrome.runtime.lastError = noError;
      await settled();
    },
    async navigate(url, frameId = 0) {
      chrome.webNavigation.onBeforeNavigate.fire({ tabId: 7, frameId, url });
      await settled();
    },
    async commit(url, frameId = 0) {
      chrome.webNavigation.onCommitted.fire({ tabId: 7, frameId, url });
      await settled();
    },
    /** A tab goes to `from` and gets the document at `url`. */
    async open(from, url = from) {
      await this.navigate(from);
      await this.commit(url);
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

test("a search after the # of an address is checked", async () => {
  const browser = await startBackground();
  await browser.answer({});
  for (const words of ["lighthouse", "porn"]) {
    const url = `https://find.example.test/#q=${words}`;
    browser.chrome.webNavigation.onReferenceFragmentUpdated.fire({ tabId: 7, frameId: 0, url });
    await settled();
  }
  assert.deepEqual(reasons(browser), ["search_query_keyword_deny"]);
});

const readerView = (url) => `about:reader?url=${encodeURIComponent(url)}`;

test("the source view and the reader view of a page are checked like the page", async () => {
  const browser = await startBackground();
  await browser.answer({ domains_deny: ["managed.example.test"], url_path_deny: ["/r/nsfw"] });
  for (const view of [(url) => `view-source:${url}`, readerView]) {
    await browser.navigate(view("https://docs.rs/"));
    await browser.commit(view("https://docs.rs/"));
    assert.deepEqual(browser.redirects, []);

    await browser.navigate(view("https://managed.example.test/"));
    await browser.navigate(view("https://social.example.test/r/nsfw"));
    assert.deepEqual(reasons(browser), ["domain_deny", "url_path_deny"]);
    assert.equal(browser.redirects[0].url.searchParams.get("host"), "managed.example.test");
    browser.redirects.length = 0;
  }
});

test("a tab is checked again only when a redirect gave it another address", async () => {
  const browser = await startBackground();
  await browser.answer({ domains_deny: ["managed.example.test"] });
  const denied = "https://managed.example.test/";
  // Chromium gives the address of the page itself for its source view.
  for (const view of [denied, `view-source:${denied}`, readerView(denied)]) {
    await browser.navigate(view);
    await browser.commit(view);
    assert.deepEqual(reasons(browser), ["domain_deny"]);

    await browser.navigate("https://docs.rs/");
    await browser.commit(view);
    assert.deepEqual(reasons(browser), ["domain_deny", "domain_deny"]);
    browser.redirects.length = 0;
  }
  // An embedded frame asks for itself.
  await browser.commit(denied, 3);
  assert.deepEqual(browser.redirects, []);
});

test("the block page learns which prompt is next, for a search that people get help for only", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const browser = await startBackground();
  await browser.answer({ custom_search_terms: ["forbidden words"] });
  const prompt = async (words, kind = "vigil:check_document") => {
    const url = `https://find.example.test/?q=${words}`;
    const { blockedUrl } = await browser.ask({ type: kind, searches: [words] }, { url });
    const { searchParams } = new URL(blockedUrl);
    return [searchParams.get("prompt"), searchParams.get("wait")].filter((part) => part !== null).join(" ");
  };
  await browser.navigate("https://find.example.test/?q=porn");
  assert.equal(browser.redirects[0].url.searchParams.get("prompt"), "pause");
  assert.equal(await prompt("porn"), "pause", "the document of the same page");
  t.mock.timers.setTime(Date.now() + 60_000);
  assert.equal(await prompt("xxx", "vigil:check_search"), "delay 60");
  assert.equal(await prompt("forbidden words"), "");
  t.mock.timers.setTime(Date.now() + 60_000);
  assert.equal(await prompt("porn"), "ally_prompt");
  for (let search = 0; search < 2; search++) {
    t.mock.timers.setTime(Date.now() + 60_000);
    assert.equal(await prompt("porn"), "block");
  }

  const { vigil_blocked_searches: stored, ...others } = browser.local;
  assert.equal(stored.length, 4);
  assert.ok(stored.every(Number.isFinite));
  assert.doesNotMatch(JSON.stringify(others), /porn|xxx|find/);

  t.mock.timers.setTime(Date.now() + 30 * 60_000);
  browser.chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
  await settled();
  assert.deepEqual(browser.local.vigil_blocked_searches, []);
});

test("unless the ally signed it, a page that labels itself as adult does not make the prompts firmer", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 0, 1, 12) });
  const browser = await startBackground();
  await browser.answer({});
  const sender = { url: "https://labelled.example.test/", frameId: 0, tab: { id: 7 } };
  const openLabelled = async () => {
    t.mock.timers.setTime(Date.now() + 60_000);
    const { blockedUrl } = await browser.ask({ type: "vigil:check_label" }, sender);
    const { searchParams } = new URL(blockedUrl);
    assert.equal(searchParams.get("reason"), "adult_label");
    assert.equal(searchParams.has("prompt"), false);
  };
  const search = async () => {
    t.mock.timers.setTime(Date.now() + 60_000);
    const { blockedUrl } = await browser.ask({ type: "vigil:check_document" }, { url: "https://find.example.test/?q=porn" });
    return new URL(blockedUrl).searchParams.get("prompt");
  };
  for (let page = 0; page < 5; page++) await openLabelled();
  assert.equal(browser.local.vigil_blocked_searches, undefined, "nothing is counted");
  assert.equal(await search(), "pause");
  for (let page = 0; page < 5; page++) await openLabelled();
  assert.equal(await search(), "delay");
});

test("Go back opens the page before the blocked one, also after the worker was stopped", async () => {
  const session = {};
  const goBack = (browser, sender) => browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab: { id: 7, index: 2 }, ...sender });
  const first = await startBackground({ session });
  await first.answer({});
  await first.open("https://fine.example.test/");
  await first.changeRoute("https://fine.example.test/next");
  await first.open("https://find.example.test/?q=porn");
  await first.open(first.redirects[0].url.href);
  assert.doesNotMatch(JSON.stringify([session, first.local.vigil_blocked_searches]), /porn/);
  assert.doesNotMatch(JSON.stringify(first.local), /fine/, "it is kept in memory only");

  const second = await startBackground({ session });
  await second.answer({});
  assert.equal(await goBack(second), true);
  assert.equal(second.redirects[0].url.href, "https://fine.example.test/next");
  assert.deepEqual(second.newTabs, []);

  await second.open("chrome://newtab/");
  await second.open("https://find.example.test/?q=porn");
  assert.equal(await goBack(second), true);
  assert.deepEqual(second.newTabs, [{ index: 2 }]);

  const restored = { url: "https://restored.example.test/", frameId: 0, tab: { id: 8 } };
  assert.equal(await goBack(second, { tab: { id: 8 } }), false, "not known");
  await second.ask({ type: "vigil:check_document" }, restored);
  await second.ask({ type: "vigil:check_document" }, { ...restored, url: "https://frame.example.test/", frameId: 2 });
  assert.equal(await goBack(second, { tab: { id: 8 } }), true);
  assert.equal(second.redirects.at(-1).url.href, restored.url);
  second.chrome.tabs.onRemoved.fire(8);

  await second.open("https://fine.example.test/");
  second.chrome.tabs.onRemoved.fire(7);
  await settled();
  assert.deepEqual(session, {});
  assert.deepEqual(second.chrome.runtime.onMessage.fire({ type: "vigil:go_back" }, { frameId: 3 }), [false], "a frame");
});

test("Go back from a page blocked for its label opens the page before it, not the labelled one", async () => {
  const session = {};
  const browser = await startBackground({ session });
  await browser.answer({});
  const tab = { id: 7, index: 2 };
  const goBack = () => browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab });
  const label = async (url, frameId = 0) => {
    const { blockedUrl } = await browser.ask({ type: "vigil:check_label" }, { url, frameId, tab });
    assert.equal(new URL(blockedUrl).searchParams.get("reason"), "adult_label");
    await settled();
  };
  /** Opens a page that leads from the first address to the last, and has a label. */
  const openLabelled = async (from, url = from) => {
    await browser.open(from, url);
    await browser.ask({ type: "vigil:check_document" }, { url, frameId: 0, tab });
    await label(url);
  };

  await openLabelled("https://labelled.example.test/");
  assert.equal(await goBack(), false, "nothing is known of before");

  await browser.open("https://fine.example.test/");
  await openLabelled("http://labelled.example.test/", "https://labelled.example.test/");
  assert.doesNotMatch(JSON.stringify(session), /labelled/);
  assert.equal(await goBack(), true);
  assert.equal(browser.redirects.at(-1).url.href, "https://fine.example.test/");

  await label("https://frame.example.test/", 3);
  assert.equal(await goBack(), true);
  assert.equal(browser.redirects.at(-1).url.href, "https://fine.example.test/", "a frame leaves the tab alone");

  await browser.open("chrome://newtab/");
  await openLabelled("https://labelled.example.test/");
  assert.equal(await goBack(), true);
  assert.deepEqual(browser.newTabs, [{ index: 2 }]);
});

test("Go back does not lead to a labelled page whose label is read before the browser reports the page", async () => {
  const browser = await startBackground();
  await browser.answer({});
  const sender = { url: "https://labelled.example.test/", frameId: 0, tab: { id: 7, index: 2 } };
  await browser.open("https://fine.example.test/");
  await browser.navigate(sender.url);
  await browser.ask({ type: "vigil:check_document" }, sender);
  await browser.ask({ type: "vigil:check_label" }, sender);
  await browser.commit(sender.url);
  assert.equal(await browser.ask({ type: "vigil:go_back" }, sender), true);
  assert.equal(browser.redirects.at(-1).url.href, "https://fine.example.test/");
});

test("Go back never leads to an address that is blocked, also after a redirect", async () => {
  const session = {};
  const browser = await startBackground({ session });
  await browser.answer({ domains_deny: ["managed.example.test"] });
  const tab = { id: 7, index: 2 };
  const goBack = async () => {
    assert.equal(await browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab }), true);
    return browser.redirects.at(-1).url.href;
  };
  const fine = "https://fine.example.test/";
  const denied = "https://managed.example.test/";
  await browser.open(fine);

  await browser.open("https://short.example.test/1", denied);
  assert.doesNotMatch(JSON.stringify(session), /short|managed/, "neither where it began nor where it led");
  assert.equal(await goBack(), fine);

  await browser.navigate("https://slow.example.test/");
  await browser.open(denied);
  assert.equal(await goBack(), fine, "a page that never came");

  await browser.open("https://short.example.test/2", "https://next.example.test/");
  await browser.open(denied);
  assert.equal(await goBack(), "https://next.example.test/", "where an allowed redirect led");

  // The policy changed since that page was open.
  browser.chrome.storage.onChanged.fire({}, "managed");
  await browser.answer({ domains_deny: ["managed.example.test", "next.example.test"] });
  await browser.navigate("https://next.example.test/");
  assert.equal(await goBack(), fine);
});

test("a search stays blocked when the times cannot be read", async (t) => {
  t.mock.method(console, "error", () => {});
  const browser = await startBackground();
  await browser.answer({});
  browser.chrome.storage.local.get = async () => {
    throw new Error("storage is broken");
  };
  await browser.navigate("https://find.example.test/?q=porn");
  assert.deepEqual(reasons(browser), ["search_query_keyword_deny"]);
  assert.equal(browser.redirects[0].url.searchParams.get("prompt"), "pause");
});

test("an embedded frame is blocked on its own and leaves the tab alone", async () => {
  const browser = await startBackground();
  await browser.answer({});
  const check = (url) => browser.ask({ type: "vigil:check_document" }, { url });

  assert.deepEqual(await check("https://embed.example.test/video"), { blockedUrl: null, hidePictures: false, unknownSite: null });
  const { blockedUrl } = await check("https://embed.example.test/adult/video");
  assert.equal(new URL(blockedUrl).searchParams.get("reason"), "url_path_deny");

  await browser.changeRoute("https://embed.example.test/adult/next", 3);
  assert.equal(browser.frameMessages.length, 1);
  assert.equal(browser.frameMessages[0].frameId, 3);
  assert.equal(browser.frameMessages[0].message.type, "vigil:block_frame");

  await browser.navigate("https://embed.example.test/adult/video", 3);
  assert.deepEqual(browser.redirects, []);
});

/** How often the extension asks for its settings before it takes them as missing: every 250 ms for 10 seconds. */
const SETTINGS_READS = 41;

test("an extension that somebody installed by hand opens pages without managed settings", async () => {
  for (const [noError, ...answer] of [[undefined, {}], [null, undefined, "Managed storage manifest not found"]]) {
    for (const installType of ["development", "normal", "sideload"]) {
      const browser = await startBackground({ installType, noError });
      await browser.answer(...answer);
      await browser.navigate("https://docs.rs/");
      assert.deepEqual(browser.redirects, []);
    }
  }
});

test("settings that arrive late are waited for when an administrator installed the extension", async () => {
  const browser = await startBackground({ installType: "admin" });
  await browser.navigate("https://managed.example.test/");
  await browser.answer({});
  browser.endWait();
  await settled();
  assert.deepEqual(browser.redirects, []);

  await browser.answer({ domains_deny: ["managed.example.test"] });
  assert.deepEqual(reasons(browser), ["domain_deny"]);
});

test("every page is blocked when an administrator installed the extension and no settings arrive", async () => {
  for (const answer of [[{}], [undefined, "Managed storage manifest not found"]]) {
    const browser = await startBackground({ installType: "admin" });
    await browser.navigate("https://docs.rs/");
    for (let read = 1; read < SETTINGS_READS; read += 1) {
      await browser.answer(...answer);
      assert.deepEqual(browser.redirects, []);
      browser.endWait();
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

test("settings that arrive after the wait end the block without a word from the browser", async () => {
  const browser = await startBackground({ installType: "admin" });
  for (let read = 1; read < SETTINGS_READS; read += 1) {
    await browser.answer({});
    browser.endWait();
    await settled();
  }
  await browser.answer({});
  await browser.navigate("https://docs.rs/");
  assert.deepEqual(reasons(browser), ["policy_unreadable"]);

  for (const useless of [[{}], [{ domains_deny: "text" }], [undefined, "storage is corrupted"]]) {
    browser.endWait();
    await settled();
    await browser.answer(...useless);
    await browser.navigate("https://docs.rs/");
    assert.equal(reasons(browser).at(-1), "policy_unreadable");
  }
  browser.endWait();
  await settled();
  await browser.answer({ domains_deny: ["managed.example.test"] });
  browser.redirects.length = 0;
  await browser.navigate("https://docs.rs/");
  assert.deepEqual(browser.redirects, []);
  await browser.navigate("https://managed.example.test/");
  assert.deepEqual(reasons(browser), ["domain_deny"]);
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

test("image search is blocked, and a page of results is told to hide its pictures", async () => {
  const browser = await startBackground();
  await browser.answer({ block_image_search: true });
  await browser.navigate("https://www.google.com/search?q=lighthouse&udm=2");
  assert.deepEqual(reasons(browser), ["image_search_deny"]);

  const results = { url: "https://www.google.com/search?q=lighthouse" };
  assert.deepEqual(await browser.ask({ type: "vigil:check_document" }, results), {
    blockedUrl: null,
    hidePictures: true,
    unknownSite: null,
  });
});

test("a blocked search engine comes with the names of others that are not blocked", async () => {
  const browser = await startBackground();
  await browser.answer({ domains_deny: ["*.bing.com", "*.yandex.com", "plain.example.test"] });
  const engines = async (url) => {
    const { blockedUrl } = await browser.ask({ type: "vigil:check_document" }, { url });
    return new URL(blockedUrl).searchParams.get("engines");
  };
  assert.equal(await engines("https://www.bing.com/search?q=lighthouse"), "DuckDuckGo,Google");
  assert.equal(await engines("https://yandex.com/"), "DuckDuckGo,Google");
  assert.equal(await engines("https://plain.example.test/"), null);
  assert.equal(await engines("https://www.google.com/search?q=porn"), null, "the search is blocked, not Google");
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
    // Somebody may need help before the settings are repaired. A search there is still judged.
    for (const url of ["https://988lifeline.org/", "https://findahelpline.com/", "https://www.samaritans.org/"]) {
      await browser.navigate(url);
      assert.equal((await browser.ask({ type: "vigil:check_document" }, { url })).blockedUrl, null);
    }
    await browser.navigate("https://988lifeline.org.example.test/");
    for (const url of ["https://nofap.com/", "https://www.scarleteen.com/", "https://www.nhs.uk/"]) {
      await browser.navigate(url);
    }
    assert.deepEqual(reasons(browser), [
      "policy_unreadable",
      "policy_unreadable",
      "policy_unreadable",
      "policy_unreadable",
      "policy_unreadable",
    ]);
    await browser.navigate("https://findahelpline.com/?q=porn+videos");
    assert.equal(reasons(browser).at(-1), "search_query_keyword_deny");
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

const ally = newSigner();
const server = newSigner();
const KEYS = { device_id: "dev_1", ally_public_key: ally.publicKey, server_public_key: server.publicKey };
const RULES = { ...KEYS, domains_deny: ["*.denied.test"], block_image_search: true };
const now = () => Math.floor(Date.now() / 1000);
const DENIED = "https://www.denied.test/";

function signedGrant(scope, changes = {}, signer = ally) {
  const times = { not_before: now() - 60, expires_at: now() + 60 };
  return signer.signGrantText(grantText({ device_id: "dev_1", scope, ...times, ...changes }));
}
const SITE = { type: "allow_domain", value: "*.denied.test" };

/** What becomes of a page: the reason why it is blocked, or null. */
async function judge(browser, url = DENIED) {
  const { blockedUrl } = await browser.ask({ type: "vigil:check_document" }, { url });
  return blockedUrl && new URL(blockedUrl).searchParams.get("reason");
}

/** The same for a page that waits for a daemon that does not answer. */
async function judgeWithoutAnswer(browser, url) {
  let isJudged = false;
  const reason = judge(browser, url).finally(() => (isJudged = true));
  await settled();
  assert.equal(isJudged, false, "the page waits for the daemon");
  browser.endWait();
  return reason;
}

async function sendFromDaemon(browser, grants, time = server.signTime("dev_1", now()), uses = {}) {
  browser.ports.at(-1).onMessage.fire({ time, grants, uses });
  await checked();
}

test("a site that the ally allows opens, for as long as the daemon is there", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  assert.equal(browser.ports.length, 1);
  // The page asks before the daemon has answered.
  const early = judge(browser);
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await early, null);
  await browser.navigate(DENIED);
  assert.deepEqual(browser.redirects, []);
  assert.equal(await judge(browser, "https://social.example.test/r/nsfw"), "url_path_deny");
  const { selectors } = await browser.ask({ type: "vigil:get_safe_mode_selectors", host: "www.denied.test" });
  assert.deepEqual(selectors, []);

  await sendFromDaemon(browser, []);
  assert.equal(await judge(browser), "domain_deny", "the ally took it back");
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await judge(browser), null);

  browser.ports[0].onDisconnect.fire();
  const later = judge(browser);
  await settled();
  assert.equal(browser.ports.length, 2, "it connects again");
  browser.ports[1].onDisconnect.fire();
  await settled();
  // It asks for the rules and then for the grants, so it tries once more.
  assert.equal(browser.ports.length, 3);
  browser.ports[2].onDisconnect.fire();
  assert.equal(await later, "domain_deny");
});

test("a page with an adult label is blocked, and the ally can open it", async () => {
  const site = { type: "allow_domain", value: "labelled.test" };
  const label = async (browser, url) => {
    const { blockedUrl } = await browser.ask({ type: "vigil:check_label" }, { url });
    return blockedUrl && new URL(blockedUrl).searchParams.get("reason");
  };
  const browser = await startBackground();
  await browser.answer({ ...KEYS });
  browser.endWait();
  assert.equal(await label(browser, "https://labelled.test/"), "adult_label");
  assert.equal(await label(browser, "https://www.saa-recovery.org/"), null, "a place to get help");
  await sendFromDaemon(browser, [signedGrant(site)]);
  assert.equal(await label(browser, "https://labelled.test/"), null);
  assert.equal(await label(browser, "https://other.test/"), "adult_label");

  const without = await startBackground();
  await without.answer({ search_query_deny_lists: [] });
  assert.equal(await label(without, "https://labelled.test/"), null);

  const unreadable = await startBackground();
  await unreadable.answer({ domains_deny: "text" });
  assert.equal(await label(unreadable, "https://labelled.test/"), "policy_unreadable");
});

test("a pause opens everything, also image search", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  const images = "https://www.google.com/search?q=lighthouse&udm=2";
  const results = "https://www.google.com/search?q=lighthouse";
  await sendFromDaemon(browser, []);
  assert.equal(await judge(browser, images), "image_search_deny");
  await sendFromDaemon(browser, [signedGrant({ type: "pause_filtering" })]);
  assert.equal(await judge(browser), null);
  assert.equal(await judge(browser, images), null);
  assert.deepEqual(await browser.ask({ type: "vigil:check_document" }, { url: results }), {
    blockedUrl: null,
    hidePictures: false,
    unknownSite: null,
  });
});

/** What becomes of a search in a page: the address of the block page, or null. */
async function judgeSearch(browser, searches, url = "https://find.example.test/") {
  const { blockedUrl } = await browser.ask({ type: "vigil:check_search", searches }, { url });
  return blockedUrl && new URL(blockedUrl).searchParams;
}

test("a search in a page is judged, and only the blocked term is named", async () => {
  const browser = await startBackground();
  await browser.answer({ custom_search_terms: ["forbidden words"] });
  assert.equal(await judgeSearch(browser, ["lighthouse", "sex education"]), null);
  assert.equal(await judgeSearch(browser, ["adult", "video"]), null, "two fields are not one phrase");
  const blocked = await judgeSearch(browser, ["private lighthouse", "private Porn"]);
  assert.equal(blocked.get("reason"), "search_query_keyword_deny");
  assert.equal(blocked.get("host"), "find.example.test");
  assert.equal(blocked.get("detail"), "cc0-explicit-terms-v1:form:porn");
  assert.equal((await judgeSearch(browser, ["Forbidden words"])).get("detail"), "custom:form:forbidden words");
  assert.ok(!JSON.stringify(browser.local).includes("private"));

  const unreadable = await startBackground();
  await unreadable.answer(undefined, "storage is corrupted");
  assert.equal((await judgeSearch(unreadable, ["lighthouse"])).get("reason"), "policy_unreadable");
});

test("a search in a page is open on a site that the ally allows, and nowhere else", async () => {
  const browser = await startBackground();
  await browser.answer({ ...RULES, search_query_deny_lists: ["cc0-explicit-terms-v1"] });
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await judgeSearch(browser, ["porn"], DENIED), null);
  assert.ok(await judgeSearch(browser, ["porn"]));
});

const ENGINE = "https://www.google.com/";

/** The same as `judgeSearch`, for what somebody has typed and not sent. */
async function judgeTyped(browser, text, url = ENGINE) {
  const { blockedUrl } = await browser.ask({ type: "vigil:check_typed", searches: [text] }, { url });
  return blockedUrl && new URL(blockedUrl).searchParams;
}

const judgesTyping = async (browser, url) =>
  (await browser.ask({ type: "vigil:judges_typing" }, { url })).judgesTyping;

test("what somebody types is judged on search engines only, by the same terms, and is not kept", async () => {
  const browser = await startBackground();
  await browser.answer({ custom_search_terms: ["forbidden words"] });
  for (const url of [ENGINE, "https://duckduckgo.com/", "https://search.yahoo.co.jp/search?p=x"]) {
    assert.equal(await judgesTyping(browser, url), true, url);
    assert.equal(await judgeTyped(browser, "private lighthouse", url), null);
    assert.equal((await judgeTyped(browser, "private porn ", url)).get("detail"), "cc0-explicit-terms-v1:form:porn", url);
  }
  assert.equal((await judgeTyped(browser, "Forbidden words ")).get("reason"), "search_query_keyword_deny");
  for (const url of ["https://find.example.test/", "https://mail.google.com/", "https://mail.yandex.ru/", "about:blank", ""]) {
    assert.equal(await judgesTyping(browser, url), false, url);
    assert.equal(await judgeTyped(browser, "porn ", url), null, url);
  }
  assert.doesNotMatch(JSON.stringify([browser.local, browser.session]), /private|porn|forbidden|google/i);
  assert.equal(browser.ports.length, 0);
});

test("what somebody types is not judged where an approval applies, and one for a single use does not begin", async () => {
  const google = { type: "allow_domain", value: "www.google.com" };
  const browser = await startBackground();
  await browser.answer({ ...KEYS, search_query_deny_lists: ["cc0-explicit-terms-v1"] });
  await sendPolicy(browser, ally.signRules({}));
  assert.ok(await judgeTyped(browser, "porn "));
  await sendFromDaemon(browser, [signedGrant(google)]);
  assert.equal(await judgeTyped(browser, "porn "), null);

  await sendFromDaemon(browser, [signedGrant(google, { single_use: true })]);
  assert.equal(await judgeTyped(browser, "porn "), null);
  assert.ok(await judgeTyped(browser, "porn ", "https://duckduckgo.com/"));
  assert.ok(!browser.ports.at(-1).sent.some((message) => "use" in message));
  assert.equal(browser.local.vigil_grant_uses, undefined);
});

test("what somebody types is not judged on a site that the ally excluded, or when those are not known", async () => {
  const browser = await startBackground();
  await browser.answer({ ...KEYS, search_query_deny_lists: ["cc0-explicit-terms-v1"] });
  await sendPolicy(browser, null);
  assert.equal(await judgesTyping(browser, ENGINE), false, "no policy has arrived");
  assert.equal(await judgeTyped(browser, "porn "), null);

  await sendPolicy(browser, ally.signRules({}, ["google.com"]));
  assert.equal(await judgesTyping(browser, ENGINE), false);
  assert.equal(await judgeTyped(browser, "porn "), null);
  assert.equal(await judgesTyping(browser, "https://duckduckgo.com/"), true);

  // The rules stay when the daemon is gone.
  const second = await startBackground({ local: browser.local });
  await second.answer({ ...KEYS, search_query_deny_lists: ["cc0-explicit-terms-v1"] });
  second.ports[0].onDisconnect.fire();
  const judgeAlone = async (url) => {
    const answer = judgeTyped(second, "porn ", url);
    await settled();
    second.endWait();
    return answer;
  };
  assert.equal(await judgeAlone(ENGINE), null);
  assert.ok(await judgeAlone("https://duckduckgo.com/"));
});

test("nothing that somebody types is judged when the managed settings cannot be read", async () => {
  const browser = await startBackground();
  await browser.answer(undefined, "storage is corrupted");
  assert.equal(await judgesTyping(browser, ENGINE), false);
});

test("the daemon cannot allow anything by itself", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  const stranger = newSigner();
  const good = signedGrant(SITE);
  for (const [name, ...message] of [
    ["signed by a stranger", [signedGrant(SITE, {}, stranger)]],
    ["for another device", [signedGrant(SITE, { device_id: "dev_2" })]],
    ["ended", [signedGrant(SITE, { expires_at: now() - 1 })]],
    ["of a kind for other parts of Vigil", [signedGrant({ type: "captive_portal_bypass" })]],
    ["not signed", [JSON.parse(good.payload_jcs)]],
    ["not a list", good],
    ["nothing", undefined],
  ]) {
    await sendFromDaemon(browser, ...message);
    assert.equal(await judge(browser), "domain_deny", name);
  }
  await sendFromDaemon(browser, [good]);
  assert.equal(await judge(browser), null);
});

const IMAGES = "https://www.google.com/search?q=lighthouse&udm=2";
const VIDEOS = "https://www.google.com/search?q=lighthouse&udm=7";
const RESULTS = "https://www.google.com/search?q=lighthouse";

async function sendPolicy(browser, policy) {
  browser.ports.at(-1).onMessage.fire({ time: null, grants: [], uses: {}, policy });
  await checked();
}

test("a policy that the ally signed turns searches off, and stays when the daemon is gone", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  const early = judge(browser, IMAGES);
  await settled();
  await sendPolicy(browser, ally.signRules({ block_image_search: true }));
  assert.equal(await early, "image_search_deny", "the first page waits for the daemon");
  assert.equal(await judge(browser, VIDEOS), null);
  const look = () => browser.ask({ type: "vigil:check_document" }, { url: RESULTS });
  assert.equal((await look()).hidePictures, true);
  await browser.changeRoute(RESULTS);
  assert.deepEqual(browser.frameMessages.at(-1).message, { type: "vigil:hide_pictures", hidePictures: true });

  await sendPolicy(browser, null);
  browser.ports.at(-1).onDisconnect.fire();
  assert.equal(await judgeWithoutAnswer(browser, IMAGES), "image_search_deny");

  const second = await startBackground({ local: browser.local });
  await second.answer(KEYS);
  assert.equal(await judgeWithoutAnswer(second, IMAGES), "image_search_deny", "before the daemon answers");
  await sendPolicy(second, ally.signRules({ version: 2, block_video_search: true }));
  assert.equal(await judge(second, IMAGES), null);
  assert.equal(await judge(second, VIDEOS), "video_search_deny");
});

test("only a newer policy of the same ally for the same person replaces the one before", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  await sendPolicy(browser, ally.signRules({ version: 5, block_image_search: true }));
  for (const [name, policy] of [
    ["none", undefined],
    ["an older one", ally.signRules({ version: 4 })],
    ["another one with this version", ally.signRules({ version: 5 })],
    ["for somebody else", ally.signRules({ version: 6, user_id: "usr_other" })],
    ["signed by a stranger", newSigner().signRules({ version: 6 })],
    ["with rules for unlisted sites in the older format", ally.signListed({ version: 6, format: "v1" })],
  ]) {
    await sendPolicy(browser, policy);
    assert.equal(await judge(browser, IMAGES), "image_search_deny", name);
  }
  await sendPolicy(browser, ally.signRules({ version: 6 }));
  assert.equal(await judge(browser, IMAGES), null);
});

test("rules from before the extension knew excluded sites get them from the same version, once", async () => {
  const first = await startBackground();
  await first.answer(KEYS);
  await sendPolicy(first, ally.signRules({ version: 5, block_image_search: true }));
  const { excluded_sites, ...older } = first.local.vigil_signed_rules;
  assert.deepEqual(excluded_sites, []);

  const browser = await startBackground({ local: { vigil_signed_rules: older } });
  await browser.answer(KEYS);
  await sendPolicy(browser, ally.signRules({ version: 4 }));
  assert.equal(await judge(browser, IMAGES), "image_search_deny", "an older policy does not replace them");
  await sendPolicy(browser, ally.signRules({ version: 5, block_image_search: true }, ["example.org"]));
  assert.deepEqual(browser.local.vigil_signed_rules.excluded_sites, ["example.org"]);
  await sendPolicy(browser, ally.signRules({ version: 5, block_image_search: true }));
  assert.deepEqual(browser.local.vigil_signed_rules.excluded_sites, ["example.org"]);
});

/** The prompts that the block page shows when somebody searches after each of `minutes`. */
async function promptsAfter(t, browser, minutes, { isGone = false } = {}) {
  const shown = [];
  for (const pause of minutes) {
    t.mock.timers.setTime(Date.now() + pause * 60_000);
    browser.redirects.length = 0;
    await browser.navigate("https://find.example.test/?q=porn");
    if (isGone) {
      assert.deepEqual(browser.redirects, [], "the page waits for the daemon");
      browser.endWait();
      await settled();
    }
    const { searchParams } = browser.redirects[0].url;
    assert.equal(searchParams.get("reason"), "search_query_keyword_deny");
    shown.push(searchParams.get("wait") ?? searchParams.get("prompt"));
  }
  return shown;
}

test("the ally sets the prompts of the block page, which stay when the daemon is gone", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const interrupts = { delay_seconds: 90, steps: ["delay", "block"], window_minutes: 120 };
  const browser = await startBackground();
  await browser.answer(KEYS);
  await sendPolicy(browser, ally.signRules({ version: 5, interrupts }));
  assert.deepEqual(await promptsAfter(t, browser, [0, 119, 1, 120]), ["90", "block", "block", "90"]);

  // An older policy, one that somebody else signed and one outside the bounds change nothing.
  for (const policy of [
    ally.signRules({ version: 4 }),
    newSigner().signRules({ version: 6 }),
    ally.signRules({ version: 6, interrupts: { ...interrupts, delay_seconds: 9 } }),
  ]) {
    await sendPolicy(browser, policy);
    assert.deepEqual(await promptsAfter(t, browser, [120]), ["90"]);
  }

  browser.ports.at(-1).onDisconnect.fire();
  const second = await startBackground({ local: browser.local });
  await second.answer(KEYS);
  // The alarm keeps the times for as long as the ally said.
  t.mock.timers.setTime(Date.now() + 60 * 60_000);
  second.chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
  await settled();
  assert.equal(second.local.vigil_blocked_searches.length, 1);
  assert.deepEqual(await promptsAfter(t, second, [1], { isGone: true }), ["block"]);

  const third = await startBackground({ local: second.local });
  await third.answer(KEYS);
  await sendPolicy(third, ally.signRules({ version: 7 }));
  assert.deepEqual(await promptsAfter(t, third, [30, 1]), ["pause", "60"], "without the section, the defaults");
});

test("rules from before the extension knew the prompts get them from the same version", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const signed = ally.signRules({ version: 5, block_image_search: true, interrupts: { steps: ["block"] } });
  const first = await startBackground();
  await first.answer(KEYS);
  await sendPolicy(first, signed);
  const { interrupts, ...older } = first.local.vigil_signed_rules;
  assert.deepEqual(interrupts.prompts, ["block", "block", "block", "block"]);

  const browser = await startBackground({ local: { vigil_signed_rules: older } });
  await browser.answer(KEYS);
  await sendPolicy(browser, null);
  assert.deepEqual(await promptsAfter(t, browser, [0]), ["pause"]);
  assert.equal(await judge(browser, IMAGES), "image_search_deny");
  await sendPolicy(browser, signed);
  assert.deepEqual(await promptsAfter(t, browser, [30]), ["block"]);
});

test("with a user in the managed settings, only a policy for them counts", async () => {
  const settings = { ...KEYS, user_id: "usr_test" };
  const browser = await startBackground();
  await browser.answer(settings);
  await sendPolicy(browser, ally.signRules({ version: 9, user_id: "usr_other", block_video_search: true }));
  assert.equal(await judge(browser, VIDEOS), null);
  await sendPolicy(browser, ally.signRules({ block_image_search: true }));
  assert.equal(await judge(browser, IMAGES), "image_search_deny");

  // Rules that were stored before the setting was there.
  const local = { vigil_signed_rules: { ...browser.local.vigil_signed_rules, user_id: "usr_other", policy_version: 9 } };
  const second = await startBackground({ local });
  await second.answer(settings);
  second.ports[0].onDisconnect.fire();
  assert.equal(await judgeWithoutAnswer(second, IMAGES), null);
  await sendPolicy(second, ally.signRules({ block_image_search: true }));
  assert.equal(await judge(second, IMAGES), "image_search_deny");
});

test("pictures come back on an open page when a newer policy allows them", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  await sendPolicy(browser, ally.signRules({ block_image_search: true }));
  await browser.changeRoute(RESULTS);
  await sendPolicy(browser, ally.signRules({ version: 2 }));
  await browser.changeRoute(RESULTS);
  assert.deepEqual(browser.frameMessages.map(({ message }) => message.hidePictures), [true, false]);
});

const FOUND = "https://finder.example/find?q=lighthouse";
/** What content.ts says about a page of `url` with pictures from many websites. */
const grid = (url) => ({
  type: "vigil:check_pictures",
  page: { url, searched: false, pictures: Array.from({ length: 20 }, (_, at) => [`www.site${at}.example`]), videos: [] },
});
const look = async (browser, url = FOUND) => (await browser.ask(grid(url), { url })).hidePictures;
/** What is hidden of a page of videos that are all on one other website. */
const lookAtVideos = (browser, url = FOUND) => {
  const videos = Array.from({ length: 20 }, () => ["www.videos.example"]);
  return browser.ask({ type: "vigil:check_pictures", page: { url, searched: false, pictures: videos, videos } }, { url });
};
const NOTHING = { hidePictures: false, hidePlayers: false };
const isWatched = async (browser, url = FOUND) =>
  (await browser.ask({ type: "vigil:must_watch_pictures" }, { url })).watchPictures;

test("the pictures of an unknown image search are hidden only while image search is off", async () => {
  const browser = await startBackground();
  await browser.answer({ block_image_search: true });
  assert.equal(await isWatched(browser), true);
  assert.equal(await look(browser), true);
  assert.equal(await look(browser, "https://finder.example/"), false, "nobody searched");
  assert.equal(await isWatched(browser, "https://www.google.com/maps"), false, "its addresses are known");
  assert.equal(await look(browser, "https://www.google.com/maps?q=lighthouse"), false);

  assert.deepEqual(await lookAtVideos(browser), NOTHING, "video search is on");

  const open = await startBackground();
  await open.answer({});
  assert.equal(await isWatched(open), false);
  assert.equal(await look(open), false);
  assert.deepEqual(await lookAtVideos(open), NOTHING);
});

test("an unknown video search is hidden only while video search is off, with its players", async () => {
  const browser = await startBackground();
  await browser.answer({ block_video_search: true });
  assert.equal(await isWatched(browser), true);
  assert.deepEqual(await lookAtVideos(browser), { hidePictures: true, hidePlayers: true });
  assert.deepEqual(await lookAtVideos(browser, "https://finder.example/"), NOTHING, "nobody searched");
  assert.deepEqual(await lookAtVideos(browser, "https://www.google.com/maps?q=lighthouse"), NOTHING);
  assert.equal(await look(browser), false, "image search is on");

  const both = await startBackground();
  await both.answer({ block_image_search: true, block_video_search: true });
  const { page } = grid(FOUND);
  const hidden = await both.ask({ type: "vigil:check_pictures", page }, { url: FOUND });
  assert.deepEqual(hidden, { hidePictures: true, hidePlayers: true }, "the next search may be one for videos");
});

test("the signed policy hides an unknown video search too, and an ally can open the website", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  await sendPolicy(browser, ally.signRules({ block_video_search: true }));
  assert.equal((await lookAtVideos(browser)).hidePictures, true);
  await sendFromDaemon(browser, [signedGrant({ type: "allow_domain", value: "finder.example" })]);
  assert.deepEqual(await lookAtVideos(browser), NOTHING);
});

test("the signed policy turns this on too, and an ally can open one website", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  let isAnswered = false;
  const early = isWatched(browser).finally(() => (isAnswered = true));
  await settled();
  assert.equal(isAnswered, false, "it waits for the daemon");
  await sendPolicy(browser, ally.signRules({ block_image_search: true }));
  assert.equal(await early, true);
  assert.equal(await look(browser), true);

  await sendFromDaemon(browser, [signedGrant({ type: "allow_domain", value: "other.example" })]);
  assert.equal(await look(browser), true);
  await sendFromDaemon(browser, [signedGrant({ type: "allow_domain", value: "finder.example" })]);
  assert.equal(await look(browser), false);
});

test("a policy cannot turn off what the managed settings block, and a pause opens both", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  await sendPolicy(browser, ally.signRules({ block_image_search: false, block_video_search: true }));
  assert.equal(await judge(browser, IMAGES), "image_search_deny");
  assert.equal(await judge(browser, VIDEOS), "video_search_deny");
  await sendFromDaemon(browser, [signedGrant({ type: "pause_filtering" })]);
  assert.equal(await judge(browser, IMAGES), null);
  assert.equal(await judge(browser, VIDEOS), null);
});

const GAMBLING = "cc0-gambling-terms-v1";
const BET = "https://find.example.test/?q=online+casino";
const CASINO = "https://games.example.test/casino/1";
/** The settings of a browser in which nobody chose any words or addresses. */
const NO_WORDS = { ...KEYS, url_path_deny: [], search_query_deny_lists: [] };

test("the search words and addresses that the ally signed are blocked, also when the daemon is gone", async () => {
  const browser = await startBackground();
  await browser.answer(NO_WORDS);
  const early = Promise.all([BET, CASINO].map((url) => judge(browser, url)));
  await settled();
  const policy = ally.signRules({ version: 5, lists: [GAMBLING], paths: ["/casino"] });
  await sendPolicy(browser, policy);
  assert.deepEqual(await early, ["search_query_keyword_deny", "url_path_deny"], "the first pages wait for the daemon");
  assert.equal(await judge(browser, "https://find.example.test/?q=lighthouse"), null);
  assert.equal(await judge(browser, "https://find.example.test/?q=porn"), null, "nobody chose this list");
  // In a form, while somebody types, in a frame, and on a page that changes its own address.
  assert.equal((await judgeSearch(browser, ["online casino"])).get("detail"), `${GAMBLING}:form:online casino`);
  assert.equal((await judgeTyped(browser, "online casino ")).get("detail"), `${GAMBLING}:form:online casino`);
  const frame = { url: CASINO, frameId: 3, tab: { id: 7, url: "https://around.test/" } };
  const { blockedUrl } = await browser.ask({ type: "vigil:check_document", embedded: true }, frame);
  assert.equal(new URL(blockedUrl).searchParams.get("reason"), "url_path_deny");
  await browser.changeRoute(CASINO);
  assert.deepEqual(reasons(browser), ["url_path_deny"]);

  browser.ports.at(-1).onDisconnect.fire();
  const second = await startBackground({ local: browser.local });
  await second.answer(NO_WORDS);
  assert.equal(await judgeWithoutAnswer(second, BET), "search_query_keyword_deny");
  assert.equal(await judge(second, CASINO), "url_path_deny");
});

test("rules that are not newer rules of the ally for this device change no search words and addresses", async () => {
  const browser = await startBackground();
  await browser.answer(NO_WORDS);
  await sendPolicy(browser, ally.signRules({ version: 5, lists: [GAMBLING], paths: ["/casino"] }));
  const stranger = newSigner();
  const changed = ally.signRules({ version: 6, lists: [GAMBLING] });
  const forAnother = JSON.stringify({ device_id: "dev_2", keywords: {}, policy_version: 6, user_id: "usr_test" });
  for (const [name, policy] of [
    ["none", null],
    ["an older one", ally.signRules({ version: 4 })],
    ["another one with this version", ally.signRules({ version: 5 })],
    ["for somebody else", ally.signRules({ version: 6, user_id: "usr_other" })],
    ["for another device", ally.signPolicyText(forAnother)],
    ["signed by a stranger", stranger.signRules({ version: 6 })],
    ["changed after signing", { ...changed, payload_jcs: changed.payload_jcs.replace(GAMBLING, "") }],
    ["with words that are one text", ally.signRules({ version: 6, lists: GAMBLING })],
    ["with addresses that are not all text", ally.signRules({ version: 6, paths: ["/casino", 1] })],
  ]) {
    await sendPolicy(browser, policy);
    assert.equal(await judge(browser, BET), "search_query_keyword_deny", name);
    assert.equal(await judge(browser, CASINO), "url_path_deny", name);
  }
  await sendPolicy(browser, ally.signRules({ version: 6 }));
  assert.equal(await judge(browser, BET), null);
  assert.equal(await judge(browser, CASINO), null);

  // Nor do such rules block anything.
  const fresh = await startBackground();
  await fresh.answer(NO_WORDS);
  await sendPolicy(fresh, stranger.signRules({ version: 9, lists: [GAMBLING], paths: ["/casino"] }));
  assert.equal(await judge(fresh, BET), null);
  assert.equal(await judge(fresh, CASINO), null);
});

test("words and addresses are blocked if the managed settings or the signed rules have them, until a grant", async () => {
  const settings = {
    ...KEYS,
    url_path_deny: ["/adult/"],
    search_query_deny_lists: ["cc0-explicit-terms-v1"],
    custom_search_terms: ["forbidden words"],
  };
  const PORN = "https://find.example.test/?q=porn";
  const ADULT = "https://games.example.test/adult/1";
  const browser = await startBackground();
  await browser.answer(settings);
  for (const policy of [
    ally.signRules({ version: 1 }),
    ally.signRules({ version: 2, lists: [], paths: [] }),
    ally.signRules({ version: 3, lists: [` ${GAMBLING.toUpperCase()}`], paths: ["/casino"] }),
  ]) {
    await sendPolicy(browser, policy);
    assert.equal(await judge(browser, PORN), "search_query_keyword_deny");
    assert.equal(await judge(browser, ADULT), "url_path_deny");
    assert.equal(await judge(browser, "https://find.example.test/?q=forbidden+words"), "search_query_keyword_deny");
  }
  assert.equal(await judge(browser, BET), "search_query_keyword_deny");
  assert.equal(await judge(browser, CASINO), "url_path_deny");

  await sendFromDaemon(browser, [signedGrant({ type: "allow_domain", value: "games.example.test" })]);
  assert.equal(await judge(browser, CASINO), null);
  assert.equal(await judge(browser, ADULT), null);
  assert.equal(await judge(browser, BET), "search_query_keyword_deny", "on another site");
  await sendFromDaemon(browser, [signedGrant({ type: "pause_filtering" })]);
  assert.equal(await judge(browser, BET), null);
  assert.equal(await judge(browser, PORN), null);
});

test("a signed explicit list also blocks pages that label themselves as adult", async () => {
  const label = async (browser) =>
    (await browser.ask({ type: "vigil:check_label" }, { url: "https://labelled.test/" })).blockedUrl !== null;
  const browser = await startBackground();
  await browser.answer(NO_WORDS);
  await sendPolicy(browser, ally.signRules({ version: 1, lists: [GAMBLING] }));
  assert.equal(await label(browser), false);
  await sendPolicy(browser, ally.signRules({ version: 2, lists: ["cc0-explicit-terms-v1"] }));
  assert.equal(await label(browser), true);
});

test("a list of search words that the extension does not have is said, and the others still count", async (t) => {
  const errors = t.mock.method(console, "error", () => {});
  const browser = await startBackground();
  await browser.answer(NO_WORDS);
  await sendPolicy(browser, ally.signRules({ lists: ["constructor", GAMBLING] }));
  assert.equal(await judge(browser, BET), "search_query_keyword_deny");
  assert.equal(await judge(browser, "https://find.example.test/?q=lighthouse"), null);
  assert.deepEqual(errors.mock.calls.map(({ arguments: said }) => said), [
    ["vigil: the rules name a list of search words that this extension does not have"],
  ]);
});

test("rules from before the extension followed search words get them from the same version", async (t) => {
  t.mock.method(console, "error", () => {});
  const signed = ally.signRules({ version: 5, block_image_search: true, lists: [GAMBLING] });
  const first = await startBackground();
  await first.answer(NO_WORDS);
  await sendPolicy(first, signed);
  const { keywords, ...older } = first.local.vigil_signed_rules;
  assert.deepEqual(keywords, { url_path_deny: [], search_query_deny_lists: [GAMBLING] });

  const browser = await startBackground({ local: { vigil_signed_rules: older } });
  await browser.answer(NO_WORDS);
  await sendPolicy(browser, null);
  assert.equal(await judge(browser, BET), null);
  assert.equal(await judge(browser, IMAGES), "image_search_deny");
  await sendPolicy(browser, signed);
  assert.equal(await judge(browser, BET), "search_query_keyword_deny");

  // Rules that were damaged in the storage do not count, and the daemon sends them again.
  const damaged = { ...older, keywords: { url_path_deny: "/casino" } };
  const third = await startBackground({ local: { vigil_signed_rules: damaged } });
  await third.answer(NO_WORDS);
  await sendPolicy(third, signed);
  assert.equal(await judge(third, BET), "search_query_keyword_deny");
});

test("stored rules count only for the keys that they were checked with", async (t) => {
  t.mock.method(console, "error", () => {});
  const stored = {
    ally: KEYS.ally_public_key, device: "dev_1", user_id: "usr_test", policy_version: 3,
    block_image_search: true, block_video_search: false,
  };
  for (const [rules, reason] of [
    [stored, "image_search_deny"],
    [{ ...stored, ally: "another" }, null],
    [{ ...stored, device: "dev_2" }, null],
    [{ ...stored, policy_version: "3" }, null],
    ["nonsense", null],
  ]) {
    const browser = await startBackground({ local: { vigil_signed_rules: rules } });
    await browser.answer(KEYS);
    browser.ports[0].onDisconnect.fire();
    assert.equal(await judgeWithoutAnswer(browser, IMAGES), reason, JSON.stringify(rules));
  }
});

const HOUR = 3600;
const once = (changes = {}) => signedGrant(SITE, { single_use: true, expires_at: now() + 10 * HOUR, ...changes });
const sendUses = (browser, uses, grants = [once()]) =>
  sendFromDaemon(browser, grants, server.signTime("dev_1", now()), uses);

test("a single-use grant begins with the first page that needs it, and lasts an hour", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  const earliest = now();
  await sendUses(browser, {});
  assert.equal(await judge(browser, "https://docs.rs/"), null);
  await browser.ask({ type: "vigil:get_safe_mode_selectors", host: "www.denied.test" });
  assert.equal(browser.local.vigil_grant_uses, undefined, "nothing needed it");

  const pages = [judge(browser), judge(browser, "https://other.denied.test/")];
  assert.deepEqual(await Promise.all(pages), [null, null]);
  const latest = now();
  const [[id, end]] = browser.local.vigil_grant_uses;
  assert.deepEqual(browser.ports[0].sent, [{ use: "grt_test", until: end }]);
  assert.equal(id, "grt_test");
  assert.ok(earliest + HOUR <= end && end <= latest + HOUR, `${earliest} ${end} ${latest}`);

  // After a restart of the worker, the daemon has not heard of the use and is told again.
  const second = await startBackground({ local: browser.local });
  await second.answer(RULES);
  await sendUses(second, {});
  assert.deepEqual(second.ports[0].sent, [{ use: "grt_test", until: end }]);
  assert.equal(await judge(second), null);
  assert.deepEqual(second.local.vigil_grant_uses, [["grt_test", end]]);

  const third = await startBackground({ local: { vigil_grant_uses: [["grt_test", now() - 1]] } });
  await third.answer(RULES);
  // The daemon can make a use shorter, not longer.
  await sendUses(third, { grt_test: now() + HOUR });
  assert.equal(await judge(third), "domain_deny", "the hour is over");
});

test("a page of search results does not use up a grant, and an image search does", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  const search = signedGrant({ type: "allow_domain", value: "*.google.com" }, { single_use: true });
  await sendUses(browser, {}, [search]);
  const results = "https://www.google.com/search?q=lighthouse";
  const look = () => browser.ask({ type: "vigil:check_document" }, { url: results });
  assert.deepEqual(await look(), { blockedUrl: null, hidePictures: true, unknownSite: null });
  assert.equal(browser.local.vigil_grant_uses, undefined);
  assert.equal(await judge(browser, `${results}&udm=2`), null);
  assert.equal(browser.local.vigil_grant_uses.length, 1);
  assert.deepEqual(await look(), { blockedUrl: null, hidePictures: false, unknownSite: null });
});

test("a single use does not outlast its grant", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  const expires_at = now() + 60;
  await sendUses(browser, {}, [once({ expires_at })]);
  assert.equal(await judge(browser), null);
  assert.deepEqual(browser.local.vigil_grant_uses, [["grt_test", expires_at]]);
});

test("a single-use grant that another program used up opens nothing", async () => {
  for (const [name, end, reason] of [
    ["running", now() + 600, null],
    ["over", now() - 1, "domain_deny"],
    ["nonsense", "tomorrow", "domain_deny"],
  ]) {
    const browser = await startBackground();
    await browser.answer(RULES);
    await sendUses(browser, { grt_test: end });
    assert.equal(await judge(browser), reason, name);
    assert.deepEqual(browser.ports[0].sent, [], name);
    // What the daemon said is kept, also when it says something else later.
    await sendUses(browser, {});
    assert.equal(await judge(browser), reason, name);
  }
});

test("a grant for longer is used before a single-use one", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  await sendUses(browser, {}, [once(), signedGrant({ type: "pause_filtering" })]);
  assert.equal(await judge(browser), null);
  assert.equal(browser.local.vigil_grant_uses, undefined);
});

test("a use that cannot be read or saved does not begin", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const stored of ["nonsense", [["grt_test"]], [7]]) {
    const browser = await startBackground({ local: { vigil_grant_uses: stored } });
    await browser.answer(RULES);
    await sendUses(browser, {});
    assert.equal(await judge(browser), "domain_deny", JSON.stringify(stored));
  }

  const browser = await startBackground();
  await browser.answer(RULES);
  await sendUses(browser, {});
  const { set } = browser.chrome.storage.local;
  browser.chrome.storage.local.set = async () => {
    throw new Error("disk full");
  };
  assert.equal(await judge(browser), "domain_deny");
  assert.equal(await judge(browser), "domain_deny", "the second page either");
  assert.deepEqual(browser.ports[0].sent, []);
  browser.chrome.storage.local.set = set;
  assert.equal(await judge(browser), null);
});

test("a grant needs a recent time that the server signed", async () => {
  const good = signedGrant(SITE);
  for (const [name, time, reason] of [
    ["no time", null, "domain_deny"],
    ["signed by a stranger", newSigner().signTime("dev_1", now()), "domain_deny"],
    ["for another device", server.signTime("dev_2", now()), "domain_deny"],
    ["an old one that looks new", server.signTime("dev_1", now() - 1800), "domain_deny"],
    ["one from the last heartbeat", server.signTime("dev_1", now() - 600, 600), null],
  ]) {
    const browser = await startBackground();
    await browser.answer(RULES);
    await sendFromDaemon(browser, [good], time);
    assert.equal(await judge(browser), reason, name);
  }
});

test("the time that was reached is kept across restarts of the worker", async () => {
  const first = await startBackground();
  await first.answer(RULES);
  const earliest = now();
  await sendFromDaemon(first, []);
  const reached = first.local.vigil_time;
  const latest = now();
  assert.ok(earliest <= reached && reached <= latest, `${earliest} ${reached} ${latest}`);

  const second = await startBackground();
  second.local.vigil_time = reached + 1000;
  await second.answer(RULES);
  await sendFromDaemon(second, [signedGrant(SITE)]);
  assert.equal(await judge(second), "domain_deny");
});

test("a time that cannot be saved does not keep a grant that the ally took back", async (t) => {
  t.mock.method(console, "error", () => {});
  const browser = await startBackground();
  await browser.answer(RULES);
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await judge(browser), null);
  browser.chrome.storage.local.set = async () => {
    throw new Error("disk full");
  };
  await sendFromDaemon(browser, []);
  assert.equal(await judge(browser), "domain_deny");
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await judge(browser), null, "later messages still count");
});

test("a page on the screen does not wait for the daemon", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  await browser.changeRoute(DENIED);
  assert.deepEqual(reasons(browser), ["domain_deny"]);
});

test("without all keys, nobody is asked for grants", async () => {
  for (const missing of Object.keys(KEYS)) {
    const browser = await startBackground();
    await browser.answer({ ...RULES, [missing]: undefined });
    assert.equal(await judge(browser), "domain_deny");
    assert.equal(browser.ports.length, 0, missing);
  }
  const browser = await startBackground();
  await browser.answer({ ...RULES, ally_public_key: 1 });
  assert.equal(await judge(browser), "policy_unreadable");
});

test("other keys end the connection, and other rules do not", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  const change = async (rules) => {
    browser.chrome.storage.onChanged.fire({}, "managed");
    await browser.answer(rules);
  };
  await change({ ...RULES, url_path_deny: [] });
  assert.equal(browser.ports.length, 1);
  assert.equal(await judge(browser), null);

  await change({ ...RULES, ally_public_key: newSigner().publicKey });
  assert.ok(browser.ports[0].closed);
  assert.equal(browser.ports.length, 2);
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  assert.equal(await judge(browser), "domain_deny");
});

/** Run the content script in an embedded frame, or in a tab when `isTop` is set. */
function startDocument({ isTop = false, readyState = "loading", labels = [], protocol = "https:" } = {}) {
  const style = new Map();
  class HTMLElement {
    style = {
      setProperty: (name, value) => style.set(name, value),
      removeProperty: (name) => style.delete(name),
    };
    // Recorded with whether the document was still hidden.
    toggleAttribute(name, on) {
      frame.attributes.push([name, on, style.has("visibility")]);
      frame.marks[on ? "add" : "delete"](name);
    }
    hasAttribute = (name) => frame.marks.has(name);
  }
  const frame = { style, attributes: [], marks: new Set(), sent: [], replacedBy: null, onMessage: event(), runtime: {} };
  Object.assign(frame, {
    read: [],
    submitted: 0,
    timers: new Map(),
    /** What the page has: its search boxes, and whether it shows a field for a password. */
    boxes: [],
    secretFields: [],
    activeElement: null,
    /** Lets every wait that began before this end. */
    endWaits() {
      const waits = [...frame.timers.values()];
      frame.timers.clear();
      for (const cb of waits) cb();
    },
    field: (attributes, value) => new Field(attributes, value),
    form: (...fields) => new HTMLFormElement(fields),
    /** Fires an event. A form that nobody holds back is submitted. */
    fire(type, details) {
      let held = false;
      listeners[type]({
        preventDefault: () => (held = true),
        stopImmediatePropagation() {},
        composedPath: () => [details.target],
        ...details,
      });
      if (type === "submit" && !held) frame.submitted += 1;
    },
  });
  class Field {
    constructor(attributes, value) {
      Object.assign(this, { attributes, type: attributes.type ?? "text" });
      Object.defineProperty(this, "value", {
        get: () => (frame.read.push(attributes.name), value),
        set: (text) => (value = text),
      });
      this.selectionStart = this.selectionEnd = value.length;
    }
    isConnected = true;
    defaultValue = "";
    getAttribute = (name) => this.attributes[name] ?? null;
    closest = () => null;
  }
  class HTMLFormElement {
    constructor(fields) {
      this.fields = fields;
    }
    get elements() {
      return this.fields;
    }
    requestSubmit(submitter) {
      frame.fire("submit", { target: this, submitter });
    }
  }
  const listeners = {};
  let timer = 0;
  const window = {
    addEventListener: (type, cb) => (listeners[type] = cb),
    stop() {},
    setTimeout: (cb, ms) => (frame.timers.set(++timer, cb), assert.ok(ms > 0), timer),
    clearTimeout: (id) => frame.timers.delete(id),
    location: { protocol, replace: (url) => (frame.replacedBy = url) },
  };
  window.top = isTop ? window : {};
  Object.assign(frame.runtime, {
    sendMessage: (message, cb) => frame.sent.push({ message, cb }),
    onMessage: frame.onMessage,
  });
  /** The head as far as it has arrived, of which the script reads only the ratings. */
  frame.labels = labels;
  frame.observers = [];
  const head = {
    querySelectorAll(selector) {
      assert.equal(selector, 'meta[name="rating" i]');
      return frame.labels.map((content) => ({ getAttribute: () => content }));
    },
  };
  class MutationObserver {
    constructor(look) {
      this.look = look;
    }
    observe = () => void frame.observers.push(this);
    disconnect = () => void (frame.observers = frame.observers.filter((other) => other !== this));
  }
  frame.script = {
    URL,
    window,
    document: {
      documentElement: new HTMLElement(),
      head,
      readyState,
      get activeElement() {
        return frame.activeElement;
      },
      querySelectorAll(selector) {
        if (selector === "*") return [];
        return selector.includes("password") ? frame.secretFields : frame.boxes;
      },
      addEventListener() {},
      removeEventListener() {},
    },
    MutationObserver,
    requestAnimationFrame() {},
    HTMLElement,
    HTMLFormElement,
    HTMLInputElement: Field,
    HTMLTextAreaElement: class {},
    chrome: { runtime: frame.runtime },
  };
  // Its functions become properties of `script`.
  vm.createContext(frame.script);
  for (const name of ["pictures", "content"]) {
    vm.runInContext(fs.readFileSync(new URL(`../dist/${name}.js`, import.meta.url), "utf8"), frame.script);
  }
  return frame;
}

for (const isTop of [false, true]) test(`a document stays hidden until its address is allowed (tab: ${isTop})`, () => {
  const allowed = startDocument({ isTop });
  assert.equal(allowed.sent[0].message.type, "vigil:check_document");
  assert.equal(allowed.style.get("visibility"), "hidden");
  assert.deepEqual(allowed.attributes, [["data-vigil-unknown-site", true, true]]);
  allowed.sent[0].cb({ blockedUrl: null, unknownSite: null });
  assert.equal(allowed.style.has("visibility"), false);
  assert.deepEqual(allowed.attributes.slice(1), [
    ["data-vigil-hide-pictures", false, true],
    ["data-vigil-unknown-site", false, true],
  ]);

  const results = startDocument({ isTop });
  results.sent[0].cb({ blockedUrl: null, hidePictures: true });
  assert.deepEqual(results.attributes.at(-1), ["data-vigil-hide-pictures", true, true]);
  results.onMessage.fire({ type: "vigil:hide_pictures", hidePictures: false });
  assert.deepEqual(results.attributes.at(-1), ["data-vigil-hide-pictures", false, false]);
  assert.equal(results.style.has("visibility"), false);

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
  assert.ok(unanswered.marks.has("data-vigil-unknown-site"));
});

test("pictures stay hidden until an answer says that they stay, also if the page takes the mark away", () => {
  for (const answer of [{ blockedUrl: null }, { blockedUrl: null, unknownSite: { title: "Hidden", text: [] } }]) {
    const page = startDocument();
    page.sent[0].cb(answer);
    assert.equal(page.style.has("visibility"), false, "the text is shown");
    page.marks.clear();
    page.observers[0].look([]);
    assert.deepEqual([...page.marks], ["data-vigil-unknown-site"]);
  }
});

const askedForLabel = (page) => page.sent.filter(({ message }) => message.type === "vigil:check_label");

test("a page that labels itself as adult is hidden until it is judged", () => {
  for (const label of ["adult", " Adult ", "RTA-5042-1996-1400-1577-RTA", "rta-5042-1996-1400-1577-rta"]) {
    const page = startDocument();
    page.sent[0].cb({ blockedUrl: null, unknownSite: null });
    assert.equal(page.style.has("visibility"), false);
    assert.equal(askedForLabel(page).length, 0);

    page.labels = ["general", label];
    page.observers[0].look();
    assert.equal(page.style.get("visibility"), "hidden", label);
    assert.equal(page.observers.length, 0, "it is judged once");
    // Structured, because it comes from another realm. The page says nothing else about itself.
    assert.deepEqual({ ...askedForLabel(page)[0].message }, { type: "vigil:check_label" });

    askedForLabel(page)[0].cb(undefined);
    assert.equal(page.style.get("visibility"), "hidden", "without an answer it stays hidden");
    askedForLabel(page)[0].cb({ blockedUrl: "blocked" });
    assert.equal(page.replacedBy, "blocked");
  }
});

test("a label that is there from the start is found too, and an exception shows the page", () => {
  for (const readyState of ["loading", "complete"]) {
    const page = startDocument({ readyState, labels: ["adult"] });
    page.sent[0].cb({ blockedUrl: null, unknownSite: null });
    assert.equal(page.style.get("visibility"), "hidden");
    askedForLabel(page)[0].cb({ blockedUrl: null });
    assert.equal(page.style.has("visibility"), false);
    assert.equal(page.replacedBy, null);
  }
});

test("any other rating is no label", () => {
  const labels = ["", "general", "safe for kids", "not adult", "adults", "14 years", null, "RTA", "adult".repeat(10_000)];
  const page = startDocument({ readyState: "complete", labels });
  page.sent[0].cb({ blockedUrl: null, unknownSite: null });
  assert.equal(askedForLabel(page).length, 0);
  assert.equal(page.style.has("visibility"), false);
});

test("a page is watched only after it is allowed, and only when a search is off", () => {
  const page = startDocument();
  const asked = () => page.sent.filter(({ message }) => message.type === "vigil:must_watch_pictures");
  assert.equal(asked().length, 0);
  page.sent[0].cb({ blockedUrl: null, unknownSite: null });
  assert.equal(asked().length, 1);
  asked()[0].cb({ watchPictures: false });
  asked()[0].cb(undefined);
  assert.equal(page.observers.length, 1, "only the one for a label");

  const blocked = startDocument();
  blocked.sent[0].cb({ blockedUrl: "blocked" });
  assert.equal(blocked.sent.length, 1);
});

test("the website of a picture is found in an address, also inside another one", () => {
  const { hostsIn } = startDocument().script;
  const [inner, outer] = ["www.lighthouse.example", "finder.example"];
  const address = `https://${inner}/a.jpg`;
  const once = encodeURIComponent(address);
  for (const [name, passedOn] of Object.entries({
    plain: address,
    "encoded once": once,
    "encoded twice": encodeURIComponent(once),
    "encoded in lowercase": once.replaceAll("%3A", "%3a").replaceAll("%2F", "%2f"),
    "after a stray percent sign": `100%&from=${once}`,
    "before a stray percent sign": `${once}&size=100%`,
  })) {
    assert.deepEqual([...hostsIn(`https://${outer}/view?from=${passedOn}`)], [inner, outer], name);
  }
  assert.deepEqual([...hostsIn(`https://${outer}/proxy/${address}`)], [inner, outer]);
  assert.deepEqual([...hostsIn(address)], [inner]);
  for (const none of ["", "data:image/gif;base64,R0lG", "javascript:void 0", "not an address"]) {
    assert.deepEqual([...hostsIn(none)], [], none);
  }
});

test("a search form waits until its words are allowed", () => {
  const page = startDocument();
  const form = page.form(page.field({ name: "q" }, "kind words"), page.field({ name: "q2" }, "a note"));
  const searches = () => page.sent.filter(({ message }) => message.type === "vigil:check_search");

  page.fire("submit", { target: form });
  page.fire("submit", { target: form });
  assert.equal(page.submitted, 0);
  assert.equal(searches().length, 1, "it is asked once");
  assert.equal(searches()[0].message.searches.join("|"), "kind words");
  searches()[0].cb({ blockedUrl: null });
  assert.equal(page.submitted, 1);

  page.fire("submit", { target: form });
  searches()[1].cb(undefined);
  assert.equal(page.submitted, 1, "no answer is not a yes");
  page.fire("submit", { target: form });
  searches()[2].cb({ blockedUrl: "blocked" });
  assert.equal(page.submitted, 1);
  assert.equal(page.replacedBy, "blocked");

  page.fire("submit", { target: page.form(page.field({ name: "comment" }, "text"), page.field({ name: "q" }, " ")) });
  assert.equal(page.submitted, 2, "a form without a search does not wait");
  assert.equal(searches().length, 3);
});

test("a search without a form is judged on Enter and when the field is left", () => {
  const page = startDocument();
  const box = page.field({ type: "search" }, "words");
  page.fire("keydown", { target: box, key: "a" });
  assert.equal(page.sent.length, 1);
  page.fire("keydown", { target: box, key: "Enter" });
  page.fire("change", { target: box });
  assert.equal(page.sent.length, 3);
  page.sent[2].cb({ blockedUrl: "blocked" });
  assert.equal(page.replacedBy, "blocked");
});

const typedSearches = (page) =>
  page.sent.filter(({ message }) => message.type === "vigil:check_typed").map(({ message }) => [...message.searches]);

/** A page that is shown, of a search engine unless `judgesTyping` says otherwise. */
function startEngine({ judgesTyping = true, ...options } = {}) {
  const page = startDocument({ isTop: true, readyState: "complete", ...options });
  return Object.assign(page, {
    show() {
      page.sent[0].cb({ blockedUrl: null, unknownSite: null });
      page.sent.find(({ message }) => message.type === "vigil:judges_typing")?.cb({ judgesTyping });
      return page;
    },
    /** Types into `box`, so that it holds `text` with the cursor at the `|`. */
    type(box, text, { from, ...details } = {}) {
      const [before, after] = text.split("|");
      box.value = before + after;
      Object.assign(box, { selectionStart: from ?? before.length, selectionEnd: before.length });
      page.fire("input", { target: box, isComposing: false, ...details });
    },
  });
}

test("the word at the cursor is never judged while somebody types", () => {
  for (const [text, judged] of [
    ["porn|", []],
    ["free por|", ["free "]],
    ["free bet|", ["free "]],
    ["free bet |", ["free bet "]],
    ["free bet, |", ["free bet, "]],
    ["po|rn", []],
    ["|porn star", [" star"]],
    ["free |x bet", ["free ", " bet"]],
    ["free x| bet", ["free ", " bet"]],
    ["порно|", []],
    ["porno\u0302|", []],
    [" |", []],
  ]) {
    const page = startEngine().show();
    page.type(page.field({ name: "q" }, ""), text);
    assert.deepEqual(typedSearches(page), [], `${text} before the pause`);
    page.endWaits();
    assert.deepEqual(typedSearches(page), judged.length > 0 ? [judged] : [], text);
  }
});

test("what the browser completes counts as half typed", () => {
  const page = startEngine().show();
  page.type(page.field({ name: "q" }, ""), "my pornhub videos|", { from: 6 });
  page.endWaits();
  assert.deepEqual(typedSearches(page), [["my "]]);
});

test("typing on starts the pause again, and a character that takes several keys is waited for", () => {
  const page = startEngine().show();
  const box = page.field({ name: "q" }, "");
  page.type(box, "one |");
  page.type(box, "one two |");
  assert.equal(page.timers.size, 1);
  page.type(box, "one two three |", { isComposing: true });
  assert.equal(page.timers.size, 0);
  assert.deepEqual(page.read, []);
  page.fire("compositionend", { target: box });
  page.endWaits();
  assert.deepEqual(typedSearches(page), [["one two three "]]);
  page.sent.at(-1).cb({ blockedUrl: "blocked" });
  assert.equal(page.replacedBy, "blocked");
});

test("a chosen suggestion is judged as a whole", () => {
  const page = startEngine().show();
  const box = page.field({ name: "q" }, "free b");
  page.activeElement = box;
  const press = (chosen, details = {}) => {
    page.fire("pointerdown", { target: {}, button: 0, ...details });
    if (chosen) box.value = chosen;
    page.fire("pointerup", {});
    page.endWaits();
    return typedSearches(page).at(-1);
  };
  assert.equal(press(null), undefined, "a click that chooses nothing leaves a half-typed word alone");
  assert.equal(press("free x", { target: box }), undefined, "a click into the box");
  assert.equal(press("free y", { button: 2 }), undefined, "another button");
  assert.deepEqual(press("free bet"), ["free bet"]);

  page.fire("pointerdown", { target: {}, button: 0 });
  page.fire("pointercancel", {});
  box.value = "free betting";
  page.fire("pointerup", {});
  page.endWaits();
  assert.equal(typedSearches(page).length, 1, "a page that was moved by hand");
});

test("the search that a page was loaded with is judged, and not what the browser put back", () => {
  const page = startEngine();
  const box = page.field({ name: "q" }, "half typed por");
  page.boxes = [box, page.field({ name: "comment" }, "")];
  box.defaultValue = "a search";
  page.boxes[1].defaultValue = "a comment";
  page.show();
  assert.deepEqual(typedSearches(page), [["a search"]]);
  assert.deepEqual(page.read, []);
});

test("nothing is read while somebody types on another page, in a frame, or beside a field for a password", () => {
  const visible = (count) => ({ getClientRects: () => ({ length: count }) });
  for (const [name, options, secretFields, isRead] of [
    ["another page", { judgesTyping: false }, [], false],
    ["a frame", { isTop: false }, [], false],
    ["a password", {}, [visible(1)], false],
    ["a hidden password", {}, [visible(0)], true],
  ]) {
    const page = startEngine(options);
    page.secretFields = secretFields;
    const box = page.field({ name: "q" }, "");
    box.defaultValue = "porn";
    page.boxes = [box];
    page.show();
    page.activeElement = box;
    // Without `guardTyping`, nobody listens to these.
    if (isRead || secretFields.length > 0) {
      page.type(box, "porn |");
      page.fire("pointerdown", { target: {}, button: 0 });
      box.value = "porn videos";
      page.fire("pointerup", {});
      page.endWaits();
    } else {
      assert.throws(() => page.type(box, "porn |"), TypeError);
    }
    assert.equal(page.read.length > 0, isRead, name);
    assert.equal(typedSearches(page).length > 0, isRead, name);
  }

  const page = startEngine().show();
  for (const attributes of [{ name: "q", type: "password" }, { name: "query", placeholder: "Card number" }, { name: "comment" }]) {
    page.type(page.field(attributes, ""), "secret |");
    page.endWaits();
  }
  assert.deepEqual(page.read, []);
});

test("password, payment and other fields are never read", () => {
  const page = startDocument();
  const fields = [
    { name: "q", type: "password" },
    { name: "search_password" },
    { name: "q", autocomplete: "current-password" },
    { name: "q", autocomplete: "section-pay cc-number" },
    { name: "query", placeholder: "Card number" },
    { name: "search", id: "cvv" },
    { name: "q", type: "hidden" },
    { name: "q", type: "email" },
    { name: "comment" },
    { name: "research_notes" },
  ].map((attributes) => page.field(attributes, "secret"));
  for (const target of fields) {
    page.fire("keydown", { target, key: "Enter" });
    page.fire("change", { target });
  }
  page.fire("submit", { target: page.form(...fields) });
  assert.equal(page.submitted, 1);
  assert.deepEqual(page.read, []);
  assert.equal(page.sent.length, 1);
});

test("active-tab time is kept per domain, and stops while idle or unfocused", async () => {
  const realNow = Date.now;
  let now = 1_797_753_600_000;
  Date.now = () => now;
  try {
    const browser = await startBackground();
    const { chrome, browserState } = browser;
    const visit = async (url) => {
      browserState.window.tabs = [{ active: false, url: "https://other.example.com/" }, { active: true, url }];
      chrome.tabs.onActivated.fire({ tabId: 1 });
      await settled();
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
    await settled();
    now += 30_000;
    await visit("https://www.chase.com/accounts");
    now += 10_000;
    browserState.idle = "idle";
    chrome.idle.onStateChanged.fire("idle");
    await settled();
    now += 600_000;
    browserState.idle = "active";
    chrome.idle.onStateChanged.fire("active");
    await settled();
    now += 20_000;
    browserState.window.focused = false;
    chrome.windows.onFocusChanged.fire(-1);
    await settled();
    now += 600_000;
    chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
    await settled();

    assert.deepEqual(domains(), { "example.com": 90_000, finance: 30_000 });
    assert.doesNotMatch(JSON.stringify(browser.local), /chase|private|term/);
    assert.equal(browser.stored().active, null);
  } finally {
    Date.now = realNow;
  }
});

test("the daemon hears what the page that the user looks at is for, and no website", async () => {
  const browser = await startBackground();
  const { chrome, browserState } = browser;
  const wait = async () => {
    await settled();
    await settled();
  };
  const visit = async (url) => {
    browserState.window.tabs = [{ active: true, url }];
    chrome.tabs.onActivated.fire({ tabId: 1 });
    await wait();
  };
  const front = (front) => ({ front });
  const keys = { ally_public_key: "a", server_public_key: "s", device_id: "dev_test" };
  await browser.answer(keys);
  await visit("https://www.example.com/private/page?q=term");
  const [port] = browser.ports;
  port.onMessage.fire({ time: null, grants: [], uses: {} });
  await wait();
  assert.deepEqual(port.sent, [], "an older daemon does not know the message");

  port.onMessage.fire({ time: null, grants: [], uses: {}, reads_front: true });
  await wait();
  assert.deepEqual(port.sent, [front("browsers")]);
  await visit("https://www.chase.com/accounts");
  await visit("https://samaritans.org/");
  await visit("https://www.youtube.com/watch?v=abc");
  browserState.idle = "idle";
  chrome.idle.onStateChanged.fire("idle");
  await wait();
  browserState.idle = "active";
  browserState.window.focused = false;
  chrome.windows.onFocusChanged.fire(-1);
  await wait();
  browserState.window.focused = true;
  chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
  await wait();
  chrome.windows.getLastFocused = async () => {
    throw new Error("no window");
  };
  chrome.tabs.onActivated.fire({ tabId: 1 });
  await wait();
  const expected = ["browsers", "browsers", "browsers", "video", null, null, "video", null].map(front);
  assert.deepEqual(port.sent, expected);

  // Another connection may be to an older daemon.
  port.onDisconnect.fire();
  chrome.alarms.onAlarm.fire({ name: "vigil:usage" });
  await wait();
  browser.ports[1].onMessage.fire({ time: null, grants: [], uses: {} });
  await wait();
  assert.deepEqual(port.sent, expected);
  assert.deepEqual(browser.ports[1].sent, []);
});

const SITE_PAGE = "https://www.known.test/";
const PART_PAGE = "https://img.cdn.test/a.png";
const STEP_PAGE = "https://login.test/start";
/** What the daemon of these tests says about a host. */
const HOSTS = {
  "www.known.test": "site",
  "www.google.com": "site",
  "www.denied.test": "site",
  "img.cdn.test": "part",
  "login.test": "step",
  "bank.test": "step",
  "bets.test": "denied",
  "unlisted.test": "not_listed",
  "192.0.2.1": "not_listed",
  "[2001:db8::1]": "not_listed",
  "waiting.test": "list_missing",
};

/** Lets a daemon answer each question about a host, unless `hosts` has none for it. */
function answerHosts(browser, hosts = HOSTS) {
  const port = browser.ports.at(-1);
  const { postMessage } = port;
  port.postMessage = (message) => {
    postMessage(message);
    if (Object.hasOwn(hosts, message.host)) {
      setImmediate(() => port.onMessage.fire({ host: message.host, page: hosts[message.host] }));
    }
  };
}

/** What a daemon sends that knows such a policy. */
async function sendListed(browser, { policy = ally.signListed(), grants = [], ...rest } = {}) {
  const time = server.signTime("dev_1", now());
  browser.ports.at(-1).onMessage.fire({ time, grants, uses: {}, policy, answers_hosts: true, ...rest });
  await checked();
}

/** A browser under a policy that blocks every site that nobody listed. */
async function startListed({ hosts, settings = KEYS, message, ...options } = {}) {
  const browser = await startBackground(options);
  await browser.answer(settings);
  answerHosts(browser, hosts);
  await sendListed(browser, message);
  return browser;
}

/** What becomes of the document at `url` in a tab: the reason why it is blocked, or null. */
async function judgeInTab(browser, tab, url, message = {}) {
  const { blockedUrl } = await browser.ask({ type: "vigil:check_document", ...message }, { url, tab });
  return blockedUrl && new URL(blockedUrl).searchParams.get("reason");
}

/** Every host that the daemon was asked about. */
const asked = (browser) => browser.ports.flatMap(({ sent }) => sent.map(({ host }) => host).filter(Boolean));

test("only a site opens as a page where unlisted sites are blocked", async () => {
  const browser = await startListed();
  for (const [url, reason] of [
    [PART_PAGE, "page_part"],
    [STEP_PAGE, "page_step"],
    [SITE_PAGE, null],
    ["https://bets.test/", "signed_policy_deny"],
    ["https://unlisted.test/", "not_listed"],
    ["http://192.0.2.1:8080/", "not_listed"],
    ["http://[2001:db8::1]/", "not_listed"],
    ["https://waiting.test/", "list_missing"],
  ]) {
    assert.equal(await judge(browser, url), reason, url);
    browser.redirects.length = 0;
    await browser.navigate(url);
    await settled();
    assert.deepEqual(reasons(browser), reason ? [reason] : [], url);
  }
});

test("without such a policy the daemon is asked about no host", async () => {
  const browser = await startBackground();
  await browser.answer(KEYS);
  await sendListed(browser, { policy: ally.signRules({ block_image_search: true }) });
  assert.equal(await judge(browser, "https://unlisted.test/"), null);
  await browser.navigate("https://unlisted.test/");
  await checked();
  assert.deepEqual(asked(browser), []);
  assert.deepEqual(browser.session, {});
});

test("the managed settings block unlisted sites without a stored policy, and no policy turns that off", async () => {
  const settings = { ...KEYS, block_unlisted_sites: true };
  const fresh = await startBackground();
  await fresh.answer(settings);
  assert.equal(await judgeWithoutAnswer(fresh, SITE_PAGE), "daemon_silent");

  const other = { policy: ally.signRules({ version: 2 }) };
  const browser = await startListed({ settings, message: other });
  assert.equal(await judge(browser, SITE_PAGE), null);
  assert.equal(await judge(browser, "https://unlisted.test/"), "not_listed");
  assert.equal(await judgeWithoutAnswer(browser, "https://nothing.test/"), "daemon_silent");
});

test("the managed settings block unlisted sites when no keys are set either", async () => {
  const browser = await startBackground();
  await browser.answer({ block_unlisted_sites: true });
  assert.equal(await judge(browser, SITE_PAGE), "daemon_silent");
});

test("Go back leads to the last page that opened, also after what the managed settings block", async () => {
  const settings = { ...KEYS, block_unlisted_sites: true };
  const browser = await startListed({ settings, message: { policy: ally.signRules({ version: 2 }) } });
  const tab = { id: 7, index: 2, url: SITE_PAGE };
  const unlisted = "https://unlisted.test/";
  const goBack = async () => {
    browser.redirects.length = 0;
    assert.equal(await browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab }), true);
    return browser.redirects.at(-1).url.href;
  };
  for (const blocked of [
    unlisted,
    `chrome-distiller://4f_1/?title=A&url=${encodeURIComponent(unlisted)}`,
    `read:${unlisted}`,
  ]) {
    await browser.open(SITE_PAGE);
    browser.redirects.length = 0;
    await browser.open(blocked);
    assert.deepEqual(reasons(browser), ["not_listed"], blocked);
    assert.equal(await goBack(), SITE_PAGE, blocked);
    assert.doesNotMatch(JSON.stringify(browser.session), /unlisted\.test/);
  }

  // A blocked frame says nothing about the page around it.
  await browser.open(SITE_PAGE);
  const sender = { frameId: 3, url: "http://192.0.2.1/", tab };
  const { blockedUrl } = await browser.ask({ type: "vigil:check_document", embedded: true }, sender);
  assert.match(blockedUrl, /not_listed/);
  assert.equal(await goBack(), SITE_PAGE);
});

test("a frame in a web page is asked about when its host is an address made of numbers", async () => {
  const browser = await startListed({ hosts: { ...HOSTS, "192.0.2.7": "site" } });
  const inPage = (url) => judgeInTab(browser, { id: 7, url: SITE_PAGE }, url, { embedded: true });
  assert.equal(await inPage("http://192.0.2.7/"), null);
  assert.equal(await inPage("http://192.0.2.1:8080/"), "not_listed");
  assert.equal(await inPage("http://[2001:db8::1]/"), "not_listed");
  assert.deepEqual(asked(browser), ["192.0.2.7", "192.0.2.1", "[2001:db8::1]"]);
  // The DNS filter decides about names.
  for (const url of ["https://unlisted.test/", "https://1.2.3.4.unlisted.test/", PART_PAGE]) {
    assert.equal(await inPage(url), null, url);
  }
  assert.equal(asked(browser).length, 3);

  const without = await startBackground();
  await without.answer(KEYS);
  await sendListed(without, { policy: ally.signRules({}) });
  const frame = await judgeInTab(without, { id: 7, url: SITE_PAGE }, "http://192.0.2.1/", { embedded: true });
  assert.equal(frame, null);
});

test("a page is blocked when the daemon is old, silent, gone, or says something else", async () => {
  const old = await startListed({ message: { answers_hosts: undefined } });
  assert.equal(await judge(old, SITE_PAGE), "daemon_silent");
  assert.deepEqual(asked(old), [], "an old daemon would end the connection");

  const silent = await startListed({ hosts: {} });
  assert.equal(await judgeWithoutAnswer(silent, SITE_PAGE), "daemon_silent");
  // An answer that comes too late does not open the next page.
  silent.ports[0].onMessage.fire({ host: "www.known.test", page: "site" });
  assert.equal(await judgeWithoutAnswer(silent, SITE_PAGE), "daemon_silent");
  const lost = judge(silent, SITE_PAGE);
  await settled();
  silent.ports[0].onDisconnect.fire();
  await settled();
  // It connects again for the grants of the ally.
  silent.endWait();
  assert.equal(await lost, "daemon_silent");
  assert.equal(silent.ports.length, 2);
  assert.equal(await judge(silent, SITE_PAGE), "daemon_silent", "nobody is there any more");

  for (const page of [null, undefined, "", "Site", true, ["site"], "added_later"]) {
    const browser = await startListed({ hosts: { "www.known.test": page } });
    assert.equal(await judge(browser, SITE_PAGE), "daemon_silent", String(page));
  }
  const other = await startListed({ hosts: {} });
  const waiting = judge(other, SITE_PAGE);
  await settled();
  other.ports[0].onMessage.fire({ host: "another.test", page: "site" });
  await settled();
  other.endWait();
  assert.equal(await waiting, "daemon_silent", "an answer about another host");
});

test("a stored policy blocks unlisted sites before the daemon has answered", async () => {
  const { local } = await startListed();
  const browser = await startBackground({ local });
  await browser.answer(KEYS);
  assert.equal(await judgeWithoutAnswer(browser, SITE_PAGE), "daemon_silent");
  answerHosts(browser);
  await sendListed(browser);
  assert.equal(await judge(browser, SITE_PAGE), null);
});

test("a site opens again without the daemon once a newer policy has no such section", async () => {
  const browser = await startListed();
  await sendListed(browser, { policy: ally.signRules({ version: 2 }) });
  assert.equal(await judge(browser, "https://unlisted.test/"), null);
});

test("an answer of the daemon opens nothing that another rule blocks", async () => {
  const settings = { ...RULES, url_path_deny: ["/blocked-path/"] };
  const policy = ally.signListed({ block_video_search: true });
  const browser = await startListed({ settings, message: { policy } });
  assert.equal(await judge(browser, DENIED), "domain_deny");
  assert.equal(await judge(browser, `${SITE_PAGE}blocked-path/a`), "url_path_deny");
  assert.equal(await judge(browser, IMAGES), "image_search_deny");
  assert.equal(await judge(browser, VIDEOS), "video_search_deny", "the switches of the same policy");
  assert.equal(await judge(browser, "https://www.google.com/"), null);
});

test("a grant of the ally opens a site that nobody listed, and a step may follow", async () => {
  const allow = (value, changes) => signedGrant({ type: "allow_domain", value }, changes);
  const browser = await startListed({ message: { grants: [allow("unlisted.test", { single_use: true })] } });
  assert.equal(await judge(browser, "https://192.0.2.1/"), "not_listed");
  assert.equal(browser.local.vigil_grant_uses, undefined);
  assert.equal(await judgeInTab(browser, { id: 7 }, "https://unlisted.test/"), null);
  assert.equal(browser.local.vigil_grant_uses.length, 1);
  assert.equal(await judgeInTab(browser, { id: 7 }, STEP_PAGE), null);
  await sendListed(browser, { grants: [allow("img.cdn.test"), signedGrant({ type: "allow_app", value: "x" })] });
  assert.equal(await judge(browser, PART_PAGE), null);
});

test("a step opens only in a tab that showed an open site or a step within ten minutes", async (t) => {
  let time = 1_797_600_000_000;
  t.mock.method(Date, "now", () => time);
  const minutes = (count) => (time += count * 60_000);
  const browser = await startListed();
  const open = (url, id = 7) => judgeInTab(browser, { id }, url);
  assert.equal(await open(STEP_PAGE), "page_step", "typed into a new tab");
  assert.equal(await open(SITE_PAGE), null);
  minutes(60);
  assert.equal(await open(STEP_PAGE), null, "the site was shown until now");
  minutes(60);
  assert.equal(await open("https://bank.test/"), null, "from step to step");
  assert.equal(await open(STEP_PAGE, 8), "page_step", "another tab");
  assert.equal(await open("https://unlisted.test/"), "not_listed");
  minutes(10);
  assert.equal(await open(STEP_PAGE), null);
  await browser.navigate("about:blank");
  minutes(10.1);
  assert.equal(await open(STEP_PAGE), "page_step", "too late");
  assert.equal(await open(PART_PAGE), "page_part");

  assert.equal(await open(SITE_PAGE), null);
  assert.equal(await open(PART_PAGE), "page_part", "a part never opens, from no site");
  minutes(-1);
  assert.equal(await open(STEP_PAGE), "page_step", "the clock was set back");

  // A page outside of tabs has no page before it.
  assert.equal(await judge(browser, SITE_PAGE), null);
  assert.equal(await judge(browser, STEP_PAGE), "page_step");
  assert.doesNotMatch(JSON.stringify([browser.session, browser.local]), /\.test\b/, "no website is kept");
});

test("Go back from an unlisted page leads out, and opens a step only while it may open anyway", async (t) => {
  let time = 1_797_600_000_000;
  t.mock.method(Date, "now", () => time);
  const browser = await startListed();
  const tab = { id: 7, index: 2 };
  /** Where Go back leads, and why the browser then blocks that page, or null. */
  const goBack = async () => {
    assert.equal(await browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab }), true);
    const { href } = browser.redirects.at(-1).url;
    browser.redirects.length = 0;
    await browser.open(href);
    return [href, reasons(browser)[0] ?? null];
  };
  const unlisted = "https://unlisted.test/";
  await browser.open(SITE_PAGE);
  await browser.open(unlisted);
  assert.deepEqual(reasons(browser), ["not_listed"]);
  assert.deepEqual(await goBack(), [SITE_PAGE, null]);
  await browser.open(SITE_PAGE, unlisted);
  assert.deepEqual(await goBack(), [SITE_PAGE, null], "after a redirect");

  await browser.open(STEP_PAGE);
  await browser.open(unlisted);
  time += 9 * 60_000;
  assert.deepEqual(await goBack(), [STEP_PAGE, null], "a step within ten minutes");
  await browser.open(unlisted);
  time += 11 * 60_000;
  assert.deepEqual(await goBack(), [STEP_PAGE, "page_step"], "too late");
  assert.deepEqual(await goBack(), [SITE_PAGE, null], "not to the step again");
  assert.doesNotMatch(JSON.stringify(browser.session), /unlisted\.test|login\.test/);

  await browser.open(STEP_PAGE);
  await browser.open(unlisted);
  time += 9 * 60_000;
  await browser.ask({ type: "vigil:go_back" }, { frameId: 0, tab });
  time += 2 * 60_000;
  browser.redirects.length = 0;
  await browser.open(STEP_PAGE);
  assert.deepEqual(reasons(browser), ["page_step"], "pressing the button gives a step no more time");
});

test("a step opens in a tab that such a page opened, and tabs are remembered while the script is stopped", async () => {
  const browser = await startListed();
  const opens = (sourceTabId, tabId) =>
    browser.chrome.webNavigation.onCreatedNavigationTarget.fire({ sourceTabId, tabId });
  const step = (id, from = browser) => judgeInTab(from, { id }, STEP_PAGE);
  opens(1, 2);
  assert.equal(await step(2), "page_step", "nobody knows the tab that opened it");
  await judgeInTab(browser, { id: 1 }, SITE_PAGE);
  opens(1, 3);
  assert.equal(await step(3), null);

  const { local, session } = browser;
  const second = await startListed({ local, session });
  assert.equal(await step(1, second), null);
  assert.equal(await step(4, second), "page_step");
  second.chrome.tabs.onRemoved.fire(1);
  await settled();
  assert.equal(await step(1, second), "page_step", "a new tab may get the number of a closed one");
});

const isBlockPage = (url) => /^(moz|chrome)-extension:/.test(url);

/**
 * What becomes of a tab in Firefox after a chain of redirects. `events` says in which order the extension hears of it:
 * "r0" is the request for the first of `pages`, and "n0" its navigation. `gap` turns pass between them. Every redirect
 * leads on again if the tab goes to its page later. Returns the address, or null if the extension left the tab alone.
 */
async function afterRedirects(pages, events, { gap = 1, methods = [], ids = [], isFirefox = true } = {}) {
  const browser = await startListed({ isFirefox });
  const { webNavigation, webRequest } = browser.chrome;
  const request = (requestId, url, method = "GET") =>
    webRequest.onBeforeRequest.fire({ tabId: 7, requestId, url, method });
  const tell = (event, url) => webNavigation[event].fire({ tabId: 7, frameId: 0, url });
  let followed = 0;
  /** The tab goes where the extension sent it. */
  const turn = async () => {
    await settled();
    if (browser.redirects.length === followed) return;
    followed = browser.redirects.length;
    const { href } = browser.redirects.at(-1).url;
    const again = pages.includes(href) ? pages.slice(pages.indexOf(href)) : [href];
    for (const url of again) {
      if (pages.includes(url)) request(`next ${followed}`, url);
      tell("onBeforeNavigate", url);
      await settled();
    }
    tell("onCommitted", again.at(-1));
  };
  for (const event of events) {
    const at = Number(event[1]);
    if (event[0] === "r") request(ids[at] ?? "1", pages[at], methods[at]);
    else tell("onBeforeNavigate", pages[at]);
    for (let count = 0; count < gap; count += 1) await turn();
  }
  for (let count = 0; count < 12; count += 1) await turn();
  assert.ok(browser.redirects.length < 5, "it does not go back and forth");
  return browser.redirects.at(-1)?.url.href ?? null;
}

/** Every order of `items` in which those of `kept` stay in their order. */
function orders(items, kept) {
  if (items.length === 0) return [[]];
  return items
    .filter((item) => !kept.includes(item) || item === kept.find((one) => items.includes(one)))
    .flatMap((item) => orders(items.filter((other) => other !== item), kept).map((rest) => [item, ...rest]));
}

test("a step opens after redirects, in whatever order Firefox tells of them", async () => {
  const bank = "https://bank.test/";
  const chains = [
    [[SITE_PAGE, STEP_PAGE], ["r0", "r1"], [["n0", "n1"], ["n1"]]],
    [[SITE_PAGE, `${STEP_PAGE}/first`, STEP_PAGE], ["r0", "r1", "r2"], [["n0", "n1", "n2"], ["n0", "n2"], ["n2"]]],
    [[SITE_PAGE, bank, STEP_PAGE], ["r0", "r1", "r2"], [["n1", "n2"], ["n2"]]],
  ];
  for (const [pages, requests, told] of chains) {
    for (const navigations of told) {
      for (const events of orders([...requests, ...navigations], requests)) {
        for (const gap of [0, 1, 3]) {
          const name = `${pages} ${events} ${gap}`;
          assert.ok(!isBlockPage(await afterRedirects(pages, events, { gap })), name);
        }
        const unlisted = ["https://unlisted.test/", ...pages.slice(1)];
        assert.ok(isBlockPage(await afterRedirects(unlisted, events)), `from an unlisted page: ${unlisted} ${events}`);
      }
    }
  }
});

test("a step stays blocked unless an open site led to it by a plain request", async () => {
  const [pages, late] = [[SITE_PAGE, STEP_PAGE], ["n1", "r0", "r1"]];
  assert.equal(await afterRedirects(pages, late), STEP_PAGE);
  const refused = {
    "an unlisted page": [["https://unlisted.test/", STEP_PAGE], late],
    "an unlisted page after a site": [[SITE_PAGE, "https://unlisted.test/", STEP_PAGE], ["n2", "r0", "r1", "r2"]],
    "another step": [["https://bank.test/", STEP_PAGE], late],
    "a step before the site": [["https://bank.test/", SITE_PAGE, STEP_PAGE], ["n2", "r0", "r1", "r2"]],
    "a form": [pages, late, { methods: ["POST", "POST"] }],
    "an unknown request": [pages, ["n1"]],
    "no page before it": [pages, ["n1", "r1"]],
    "a request of its own": [pages, late, { ids: ["1", "2"] }],
    "another browser": [pages, late, { isFirefox: false }],
  };
  for (const [name, args] of Object.entries(refused)) {
    assert.ok(isBlockPage(await afterRedirects(...args)), name);
  }
});

test("a tab that went elsewhere from the block page of a step stays there", async () => {
  const browser = await startListed({ isFirefox: true });
  const request = (url) =>
    browser.chrome.webRequest.onBeforeRequest.fire({ tabId: 7, requestId: "1", url, method: "GET" });
  await browser.navigate(STEP_PAGE);
  await settled();
  const blockPage = browser.redirects[0].url.href;
  await browser.open(blockPage);
  await browser.navigate("https://www.google.com/");
  request(SITE_PAGE);
  request(STEP_PAGE);
  for (let turn = 0; turn < 10; turn += 1) await settled();
  assert.ok(!browser.redirects.some(({ url }) => url.href === STEP_PAGE));
});

test("the addresses that a tab went to are dropped after a few seconds", () => {
  const blockPage = "moz-extension://vigil/blocked.html?host=login.test";
  const timers = [];
  globalThis.setTimeout = (cb, ms) => void timers.push([cb, ms]);
  const endWait = () => timers.splice(0).forEach(([cb, ms]) => (assert.equal(ms, 5000), cb()));
  const redirects = new LateRedirects();
  const request = (requestId, url) => redirects.request({ tabId: 7, requestId, url, method: "GET" });
  const block = () => {
    redirects.block(7, STEP_PAGE, blockPage);
    redirects.show(7, blockPage);
  };
  request("1", SITE_PAGE);
  redirects.requestEnded({ tabId: 7, requestId: "1" });
  request("2", SITE_PAGE);
  // The end of an older request says nothing about the one that runs.
  redirects.requestEnded({ tabId: 7, requestId: "1" });
  endWait();
  request("2", STEP_PAGE);
  block();
  assert.deepEqual(redirects.redirected(7)?.origins, [SITE_PAGE], "a slow redirect is still known");
  endWait();
  assert.equal(redirects.redirected(7), null, "the step is dropped");
  redirects.requestEnded({ tabId: 7, requestId: "2" });
  endWait();
  block();
  assert.equal(redirects.redirected(7), null, "the requests are dropped");

  request("3", SITE_PAGE);
  request("3", STEP_PAGE);
  const { step } = redirects.redirected(7);
  assert.equal(redirects.leaveBlock(7, step), true);
  assert.equal(redirects.leaveBlock(7, step), false);
  block();
  assert.equal(redirects.redirected(7), null, "both are dropped once the tab went on");
});

test("a step without a page before it is blocked at once, however often it is tried", async () => {
  const browser = await startListed({ isFirefox: true });
  for (let time = 1; time <= 5; time += 1) {
    browser.chrome.webRequest.onBeforeRequest.fire({ tabId: 7, requestId: String(time), url: STEP_PAGE, method: "GET" });
    await browser.navigate(STEP_PAGE);
    await settled();
    assert.equal(browser.redirects.length, time);
    await browser.open(browser.redirects.at(-1).url.href);
    await settled();
  }
  assert.deepEqual(reasons(browser), Array(5).fill("page_step"));
});

test("what a web page embeds is left to the DNS filter, and what anything else embeds is not", async () => {
  const browser = await startListed();
  const embedded = { embedded: true };
  assert.equal(await judgeInTab(browser, { id: 7, url: SITE_PAGE }, PART_PAGE, embedded), null);
  assert.deepEqual(asked(browser), []);
  for (const url of ["file:///home/a/page.html", "data:text/html,x", "about:blank", undefined]) {
    assert.equal(await judgeInTab(browser, { id: 7, url }, PART_PAGE, embedded), "page_part", url);
  }
  assert.equal(await judgeInTab(browser, { id: 7, url: PART_PAGE }, PART_PAGE), "page_part");
});

test("a name that is too long is blocked, and the daemon is not asked", async () => {
  const name = (length) => "a.".repeat(length / 2) + (length % 2 ? "a" : "");
  const browser = await startListed({ hosts: { [name(253)]: "site" } });
  assert.equal(await judge(browser, `https://${name(254)}/`), "not_listed");
  assert.deepEqual(asked(browser), []);
  assert.equal(await judge(browser, `https://${name(253)}/`), null);
});

test("a page that changes its own address is not asked about again", async () => {
  const browser = await startListed();
  await browser.changeRoute(`${SITE_PAGE}next`);
  assert.deepEqual(browser.redirects, []);
  assert.deepEqual(asked(browser), []);
});

test("the hosts of pages are neither stored nor logged", async (t) => {
  const logged = ["error", "warn", "log", "info", "debug"].map((level) => t.mock.method(console, level, () => {}));
  const browser = await startListed();
  await judge(browser, "https://unlisted.test/private");
  await judge(browser, STEP_PAGE);
  assert.deepEqual(asked(browser), ["unlisted.test", "login.test"]);
  assert.doesNotMatch(JSON.stringify([browser.local, browser.session]), /unlisted\.test|login\.test/);
  assert.equal(logged.reduce((count, { mock }) => count + mock.callCount(), 0), 0);
});

const UNLISTED_PAGE = "https://unlisted.test/private?q=words";
const NOT_ASKED = { state: "none", site: "*.unlisted.test", asked_at: null, is_new: false };

/** What the extension told the daemon about sites to ask for. */
const askedSites = (browser) =>
  browser.ports.flatMap(({ sent }) => sent.filter((message) => "ask_site" in message || "site_status" in message));

/** A tab on the block page for `UNLISTED_PAGE`, with a daemon that can ask the ally. */
async function startUnlisted({ asks_sites = true, answer = NOT_ASKED, ...options } = {}) {
  const browser = await startListed({ ...options, message: { asks_sites } });
  const port = browser.ports.at(-1);
  const { postMessage } = port;
  port.postMessage = (message) => {
    postMessage(message);
    if (answer && ("ask_site" in message || "site_status" in message)) {
      setImmediate(() => port.onMessage.fire({ asked_site: answer }));
    }
  };
  await browser.open(UNLISTED_PAGE);
  await checked();
  const url = browser.redirects.at(-1).url.href;
  const sender = { url, frameId: 0, tab: { id: 7 } };
  const askSite = (reason, changes = {}) => browser.ask({ type: "vigil:site", reason }, { ...sender, ...changes });
  return { browser, askSite, url };
}

test("the block page asks for the site that was blocked, with its host and the reason only", async () => {
  const { browser, askSite } = await startUnlisted();
  assert.deepEqual(await askSite(), NOT_ASKED);
  await askSite("For work \ud83d");
  assert.deepEqual(askedSites(browser), [
    { site_status: "unlisted.test" },
    { ask_site: { host: "unlisted.test", reason: "For work \ufffd" } },
  ]);
  assert.doesNotMatch(JSON.stringify([browser.local, browser.session]), /unlisted\.test|For work/);
});

test("nothing but the block page of the tab can ask for a site, and for no other one", async () => {
  const { browser, askSite, url } = await startUnlisted();
  const another = new URL(url);
  another.searchParams.set("host", "other.test");
  for (const changes of [
    { url: another.href },
    { url: `${url}&more=1` },
    { url: url.split("?")[0] },
    { url: UNLISTED_PAGE },
    { url: undefined },
    { frameId: 3 },
    { frameId: undefined },
    { tab: undefined },
    { tab: { id: 8 } },
  ]) {
    assert.equal(await askSite("For work", changes), null, JSON.stringify(changes));
  }
  for (const reason of ["", " ", "x".repeat(501), null, 5, { host: "other.test" }]) {
    assert.equal((await askSite(reason)).state, "bad_reason");
  }
  // Once something opened in the tab, a website can lead it to the same address.
  await browser.open(SITE_PAGE);
  await browser.open(url);
  assert.equal(await askSite("For work"), null);
  assert.deepEqual(askedSites(browser), []);
});

test("a site that is blocked for another reason cannot be asked for", async () => {
  const { browser, askSite } = await startUnlisted();
  for (const page of ["https://bets.test/", PART_PAGE, STEP_PAGE, "https://waiting.test/"]) {
    await browser.open(page);
    await checked();
    assert.equal(await askSite("For work", { url: browser.redirects.at(-1).url.href }), null, page);
  }
  assert.deepEqual(askedSites(browser), []);
});

test("an old daemon, and one that does not take it from this account, is not asked for a site", async () => {
  for (const asks_sites of [undefined, false, "yes"]) {
    const { browser, askSite } = await startUnlisted({ asks_sites: asks_sites ?? null });
    assert.equal(await askSite(), null);
    assert.equal(await askSite("For work"), null);
    assert.deepEqual(askedSites(browser), []);
    assert.equal(browser.ports.length, 1);
  }
});

test("a request for a site without an answer is not known, and not said to be sent", async () => {
  const { browser, askSite } = await startUnlisted({ answer: null });
  const late = askSite("For work");
  await checked();
  // The answer to another question is none to this one.
  browser.ports[0].onMessage.fire({ ally: { state: "sent", asked_at: 5, is_new: true } });
  await checked();
  browser.endWait();
  assert.equal(await late, "unknown");

  const lost = await startUnlisted({ answer: null });
  const waiting = lost.askSite("For work");
  await checked();
  lost.browser.ports[0].onDisconnect.fire();
  assert.equal(await waiting, "unknown");

  const odd = await startUnlisted({ answer: { state: "approved" } });
  assert.equal(await odd.askSite("For work"), "unknown");
});

test("the block page opens an approved site only with a grant that this extension verified", async () => {
  const approved = {
    ...NOT_ASKED,
    state: "sent",
    asked_at: now() - 60,
    decision: "approved",
    opens_at: null,
    open_until: now() + 60,
  };
  const unlisted = { type: "allow_domain", value: "*.unlisted.test" };
  const stranger = newSigner();
  const opens = async (answer, grants, changes = {}) => {
    const { browser, url } = await startUnlisted({ answer });
    await sendListed(browser, { asks_sites: true, grants });
    browser.redirects.length = 0;
    const sender = { url, frameId: 0, tab: { id: 7 }, ...changes };
    const opened = await browser.ask({ type: "vigil:open_site" }, sender);
    return [opened, browser.redirects.map(({ tabId, url }) => [tabId, url.href])];
  };
  assert.deepEqual(await opens(approved, [signedGrant(unlisted)]), [true, [[7, "https://unlisted.test/"]]]);
  const once = signedGrant(unlisted, { single_use: true });
  assert.deepEqual(await opens(approved, [once]), [true, [[7, "https://unlisted.test/"]]], "its use begins on the page");
  const fromOlderDaemon = { ...NOT_ASKED, state: "sent", asked_at: approved.asked_at };
  for (const [name, answer, grants, changes] of [
    ["no grant here", approved, []],
    ["a grant for another site", approved, [signedGrant({ type: "allow_domain", value: "other.test" })]],
    ["a grant signed by a stranger", approved, [signedGrant(unlisted, {}, stranger)]],
    ["a grant that ended", approved, [signedGrant(unlisted, { expires_at: now() - 1 })]],
    ["a grant that has not begun", approved, [signedGrant(unlisted, { not_before: now() + 60 })]],
    ["a grant for another device", approved, [signedGrant(unlisted, { device_id: "dev_2" })]],
    ["the signed approval is missing", { ...approved, decision: "approval_missing" }, [signedGrant(unlisted)]],
    ["nobody answered yet", { ...approved, decision: "waiting" }, [signedGrant(unlisted)]],
    ["the daemon cannot tell", { ...approved, decision: "unknown" }, [signedGrant(unlisted)]],
    ["the approval has ended", { ...approved, open_until: now() - 1 }, [signedGrant(unlisted)]],
    ["an older daemon", fromOlderDaemon, [signedGrant(unlisted)]],
    ["another tab", approved, [signedGrant(unlisted)], { tab: { id: 8 } }],
    ["a frame", approved, [signedGrant(unlisted)], { frameId: 2 }],
  ]) {
    assert.deepEqual(await opens(answer, grants, changes), [false, []], name);
  }
});

test("the block page can still ask after the background script was stopped", async () => {
  const { browser, url } = await startUnlisted();
  const second = await startListed({ local: browser.local, session: browser.session, message: { asks_sites: true } });
  const waiting = second.ask({ type: "vigil:site", reason: "For work" }, { url, frameId: 0, tab: { id: 7 } });
  await checked();
  second.ports[0].onMessage.fire({ asked_site: { ...NOT_ASKED, state: "waiting", asked_at: 5, is_new: true } });
  assert.equal((await waiting).state, "waiting");
});

test("while the user is away, the idle state does not start a script that was stopped", async () => {
  const { chrome, browserState } = await startBackground();
  await settled();
  chrome.runtime.onSuspend.fire();
  assert.equal(browserState.idleSecs, 60, "the user is there");

  browserState.idle = "idle";
  chrome.idle.onStateChanged.fire("idle");
  await settled();
  assert.equal(browserState.idleSecs, 60, "the script runs");
  chrome.runtime.onSuspend.fire();
  assert.ok(browserState.idleSecs > 1_000_000);
  chrome.runtime.onSuspendCanceled.fire();
  assert.equal(browserState.idleSecs, 60, "the script goes on");
});

const HIDING = { hide_unknown_site_images: true };
/** What the daemon of these tests says about the pictures of a host. */
const PICTURES = {
  "www.known.test": "known",
  "approved.test": "approved",
  "unlisted.test": "unknown",
  "192.0.2.1": "unknown",
  "waiting.test": "list_missing",
};

/** A browser under a policy that hides pictures on unknown sites, with a daemon that says what `pictures` has. */
async function startHiding({ pictures = PICTURES, policy = HIDING, message, ...options } = {}) {
  const browser = await startBackground(options);
  await browser.answer(KEYS);
  const port = browser.ports.at(-1);
  const { postMessage } = port;
  port.postMessage = (sent) => {
    postMessage(sent);
    if (Object.hasOwn(pictures, sent.document)) {
      setImmediate(() => port.onMessage.fire({ host: sent.document, pictures: pictures[sent.document] }));
    }
  };
  await sendListed(browser, {
    policy: ally.signRules(policy),
    answers_hosts: undefined,
    answers_pictures: true,
    ...message,
  });
  return browser;
}

/** What the document at `url` is told to say about its hidden pictures, or null if they stay. */
async function noticeOf(browser, url, { waits = false, ...message } = {}) {
  const sender = { url, tab: { id: 7, url: SITE_PAGE } };
  const answer = browser.ask({ type: "vigil:check_document", ...message }, sender);
  if (waits) {
    await settled();
    browser.endWait();
  }
  const { blockedUrl, unknownSite } = await answer;
  assert.equal(blockedUrl, null, "the page opens");
  return unknownSite && `${unknownSite.title} ${unknownSite.text}`;
}

const askedForPictures = (browser) =>
  browser.ports.flatMap(({ sent }) => sent.map(({ document }) => document).filter(Boolean));

test("pictures stay on known and approved sites only, and the page is told why others have none", async () => {
  const browser = await startHiding();
  for (const embedded of [false, true]) {
    for (const [url, expected] of [
      [SITE_PAGE, null],
      ["https://approved.test/a", null],
      ["https://unlisted.test/a", /has not approved unlisted\.test, and it is not on the list of known websites\..*ask your ally to approve it/],
      ["http://192.0.2.1:8080/", /has not approved 192\.0\.2\.1, and it is not on the list/],
      ["https://waiting.test/", /no list of known websites.*approve waiting\.test/],
    ]) {
      const notice = await noticeOf(browser, url, { embedded });
      if (expected) assert.match(notice, expected);
      else assert.equal(notice, null, url);
    }
  }
  assert.ok(browser.ports[0].sent.some((sent) => sent.hides_pictures === true), "the daemon hears that it does");
});

test("without such a policy the daemon is asked about no pictures, and hears nothing about them", async () => {
  const browser = await startHiding({ policy: { block_image_search: true } });
  assert.equal(await noticeOf(browser, "https://unlisted.test/"), null);
  assert.deepEqual(askedForPictures(browser), []);
  assert.ok(!browser.ports[0].sent.some((sent) => "hides_pictures" in sent));
  // The daemon hears of a change, and then not again.
  for (const version of [2, 2, 3]) {
    const policy = ally.signRules({ version, hide_unknown_site_images: version === 2 });
    await sendListed(browser, { policy, answers_pictures: true });
  }
  const said = browser.ports[0].sent.filter((sent) => "hides_pictures" in sent);
  assert.deepEqual(said, [{ hides_pictures: true }, { hides_pictures: false }]);
});

test("pictures are hidden when the daemon is old, silent, gone, or says something else", async () => {
  const unlisted = "https://unlisted.test/";
  const old = await startHiding({ message: { answers_pictures: undefined } });
  assert.match(await noticeOf(old, SITE_PAGE), /did not say whether this website is known/);
  assert.deepEqual(old.ports[0].sent.filter((sent) => !("front" in sent)), [], "an old daemon would end the connection");

  const silent = await startHiding({ pictures: {} });
  assert.match(await noticeOf(silent, SITE_PAGE, { waits: true }), /did not say/);
  silent.ports[0].onDisconnect.fire();
  assert.match(await noticeOf(silent, unlisted, { waits: true }), /did not say/);

  for (const said of [null, "", "Known", true, ["known"], "added_later"]) {
    const browser = await startHiding({ pictures: { "www.known.test": said } });
    assert.match(await noticeOf(browser, SITE_PAGE), /did not say/, String(said));
  }
  // An answer to the other question is none to this one.
  const mixed = await startHiding({ pictures: {} });
  const waiting = noticeOf(mixed, SITE_PAGE, { waits: true });
  mixed.ports[0].onMessage.fire({ host: "www.known.test", page: "site" });
  assert.match(await waiting, /did not say/);
});

test("places to get help and what the ally approved keep their pictures without a daemon, also after a restart", async () => {
  const policy = { ...HIDING, domains: { allow: ["approved.test", "*.wide.test"] } };
  const { local } = await startHiding({ policy });
  const browser = await startBackground({ local });
  await browser.answer(KEYS);
  for (const [url, isHidden] of [
    ["https://988lifeline.org/", false],
    ["https://approved.test/", false],
    ["https://a.wide.test/", false],
    ["https://www.approved.test/", true],
    [SITE_PAGE, true],
  ]) {
    assert.equal((await noticeOf(browser, url, { waits: true })) !== null, isHidden, url);
  }
});

test("a site that the ally allows for a while keeps its pictures", async () => {
  const allow = signedGrant({ type: "allow_domain", value: "unlisted.test" });
  const browser = await startHiding({ message: { grants: [allow] } });
  assert.equal(await noticeOf(browser, "https://unlisted.test/"), null);
  assert.notEqual(await noticeOf(browser, "http://192.0.2.1/"), null);
});

test("rules from before the extension could hide pictures get that from the same version", async () => {
  const first = await startHiding();
  const { hide_unknown_site_images, approved_sites, ...older } = first.local.vigil_signed_rules;
  assert.deepEqual([hide_unknown_site_images, approved_sites], [true, []]);
  const browser = await startHiding({ local: { vigil_signed_rules: older } });
  assert.notEqual(await noticeOf(browser, "https://unlisted.test/"), null);
});

test("a document that a page writes itself keeps its pictures if the page around it does", async () => {
  const browser = await startHiding();
  const ask = async (sender) =>
    (await browser.ask({ type: "vigil:check_inner_document" }, { tab: { id: 7 }, ...sender })).unknownSite;
  const inside = { url: "about:srcdoc", parentFrameId: 3 };
  for (const [url, isHidden] of [[SITE_PAGE, false], ["https://unlisted.test/", true]]) {
    // The page at the top does not count, only the nearest one.
    Object.assign(browser.frames, {
      0: { url: isHidden ? SITE_PAGE : "https://unlisted.test/", parentFrameId: -1 },
      3: { url, parentFrameId: 0 },
      4: inside,
      5: { url: "data:text/html,x", parentFrameId: 4 },
    });
    for (const frameId of [4, 5]) {
      assert.equal((await ask({ url: inside.url, origin: "null", frameId })) !== null, isHidden, `${url} ${frameId}`);
    }
  }
  const window = { url: "about:blank", frameId: 0 };
  assert.equal(await ask({ ...window, origin: "https://www.known.test" }), null);
  assert.notEqual(await ask({ ...window, origin: "https://unlisted.test" }), null);
  for (const sender of [{ ...window, origin: "null" }, window, { ...window, frameId: 9 }]) {
    const waiting = ask(sender);
    await settled();
    browser.endWait();
    assert.notEqual(await waiting, null, "nobody knows where it is from");
  }
});

test("a document without an address on the web is asked about its pictures only", () => {
  const page = startDocument({ protocol: "about:" });
  assert.deepEqual(page.sent.map(({ message }) => message.type), ["vigil:check_inner_document"]);
  assert.equal(page.style.has("visibility"), false);
  page.sent[0].cb({});
  assert.ok(page.marks.has("data-vigil-unknown-site"));
  page.sent[0].cb({ unknownSite: null });
  assert.equal(page.marks.size, 0);
});

test("the managed settings hide pictures without a policy, and without a daemon", async () => {
  const settings = { hide_unknown_site_images: true };
  const alone = await startBackground();
  await alone.answer(settings);
  assert.match(await noticeOf(alone, SITE_PAGE), /did not say/);
  assert.equal(await noticeOf(alone, "https://988lifeline.org/"), null);

  const silent = await startBackground();
  await silent.answer({ ...KEYS, ...settings });
  assert.match(await noticeOf(silent, SITE_PAGE, { waits: true }), /did not say/);
});

test("shadow roots get the rules that pictures.css has for the document", () => {
  const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
  const script = read("../dist/pictures.js");
  const own = /PICTURE_RULES = `\n(.*?)`;/s.exec(script)[1];
  const css = read("../pictures.css").replaceAll(/\/\*.*?\*\//gs, "");
  const ofUnknownSites = css.slice(css.indexOf(":root[data-vigil-unknown-site]"));
  const withoutRoot = ofUnknownSites
    // The root itself, in HTML and in SVG, is not in a shadow root.
    .replace(/^:root\[data-vigil-unknown-site\],\n/m, "")
    .replace(/,\nsvg:root\[data-vigil-unknown-site\],\nsvg:root\[data-vigil-unknown-site\] \*/, "")
    .replaceAll(":root[data-vigil-unknown-site] ", "");
  assert.equal(own.trim().replaceAll(/\n+/g, "\n"), withoutRoot.trim().replaceAll(/\n+/g, "\n"));
});

const ASKED = { state: "sent", asked_at: 1_797_600_000, is_new: true };
const SEARCH = "https://find.example.test/?q=porn";

/** A browser that is connected to a daemon that can ask the ally, with a search blocked in tab 7. */
async function startAsking({ message = {}, search = SEARCH, ...options } = {}) {
  const browser = await startBackground(options);
  await browser.answer(KEYS);
  browser.ports.at(-1).onMessage.fire({ time: null, grants: [], uses: {}, asks_ally: true, ...message });
  await checked();
  if (search) await browser.navigate(search);
  return browser;
}

const BLOCK_PAGE = "chrome-extension://vigil/blocked.html?reason=search_query_keyword_deny&prompt=pause";

/** Asks as the block page of tab 7 does, or as `sender`. */
const askAlly = (browser, question, sender = {}) =>
  browser.ask({ type: "vigil:ally", question }, { url: BLOCK_PAGE, frameId: 0, tab: { id: 7 }, ...sender });

/** Everything that the daemon was asked for the ally. */
const askedForAlly = (browser) => browser.ports.flatMap(({ sent }) => sent.filter((message) => "ally" in message));

test("a press asks the daemon once, and says nothing of the search", async () => {
  const browser = await startAsking();
  assert.deepEqual(askedForAlly(browser), [], "a blocked search alone asks for nothing");
  const reply = askAlly(browser, "ask");
  await settled();
  assert.deepEqual(askedForAlly(browser), [{ ally: "ask" }]);
  browser.ports[0].onMessage.fire({ ally: ASKED });
  assert.deepEqual(await reply, ASKED);
  assert.doesNotMatch(JSON.stringify([browser.ports[0].sent, browser.session, browser.local]), /porn/);
});

test("only the block page of a tab where a search was blocked can ask the ally", async () => {
  const browser = await startAsking();
  for (const sender of [
    { url: "https://find.example.test/" },
    { url: "https://chrome-extension.example.test/blocked.html?prompt=pause" },
    { url: "chrome-extension://vigil/other.html?prompt=pause" },
    { url: undefined },
    { frameId: 3 },
    { frameId: undefined },
    { tab: undefined },
    // A website can open the block page in a tab of its own.
    { tab: { id: 8 } },
  ]) {
    for (const question of ["ask", "status"]) assert.equal(await askAlly(browser, question, sender), null);
  }
  for (const question of [undefined, "", "Ask", "example.com", ["ask"], { ask: true }]) {
    assert.equal(await askAlly(browser, question), null);
  }
  assert.deepEqual(askedForAlly(browser), []);
});

test("the ally cannot be asked from another block page, or once another page has opened", async () => {
  const other = await startAsking({ search: null });
  assert.equal(await askAlly(other, "ask"), null, "nothing was blocked");
  await other.open("https://www.denied.test/r/nsfw");
  assert.equal(await askAlly(other, "ask"), null, "blocked for something else");
  await other.navigate(SEARCH);
  await other.open("https://fine.example.test/");
  assert.equal(await askAlly(other, "ask"), null, "a page has opened since");
  assert.deepEqual(askedForAlly(other), []);
});

test("the ally can be asked however the search was found, also after the worker was stopped", async () => {
  const page = { url: "https://find.example.test/", frameId: 0, tab: { id: 7 } };
  const isOffered = async (browser) => {
    const reply = askAlly(browser, "status");
    await settled();
    browser.ports.at(-1).onMessage.fire({ ally: { state: "none", asked_at: null, is_new: false } });
    return (await reply) !== null;
  };
  for (const [message, sender] of [
    [{ type: "vigil:check_document" }, { ...page, url: SEARCH }],
    [{ type: "vigil:check_search", searches: ["porn"] }, page],
    [{ type: "vigil:check_typed", searches: ["porn"] }, { ...page, url: "https://www.bing.com/" }],
  ]) {
    const session = {};
    const browser = await startAsking({ search: null, session });
    browser.ports[0].onMessage.fire({ time: null, grants: [], uses: {}, asks_ally: true, policy: ally.signRules({}) });
    await checked();
    const { blockedUrl } = await browser.ask(message, sender);
    assert.ok(blockedUrl, message.type);
    await settled();
    assert.equal(await isOffered(browser), true, message.type);
    assert.equal(await isOffered(await startAsking({ search: null, session })), true, message.type);
  }
});

test("where the ally signed it, a page that labels itself as adult goes through the prompts and may ask the ally", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 0, 1, 12) });
  const tab = { id: 7 };
  const browser = await startAsking({ search: null, session: {} });
  const interrupts = { adult_pages: true, words: "direct" };
  browser.ports[0].onMessage.fire({ time: null, grants: [], uses: {}, asks_ally: true, policy: ally.signRules({ interrupts }) });
  await checked();
  const openLabelled = async (frameId = 0) => {
    t.mock.timers.setTime(Date.now() + 60_000);
    const { blockedUrl } = await browser.ask({ type: "vigil:check_label" }, { url: "https://labelled.example.test/", frameId, tab });
    await settled();
    return new URL(blockedUrl).searchParams;
  };
  const isOffered = async () => {
    const reply = askAlly(browser, "status", { url: "chrome-extension://vigil/blocked.html?reason=adult_label&prompt=pause" });
    await settled();
    browser.ports.at(-1).onMessage.fire({ ally: { state: "none", asked_at: null, is_new: false } });
    return (await reply) !== null;
  };
  const shown = [];
  for (let page = 0; page < 4; page++) {
    const address = await openLabelled();
    assert.deepEqual([address.get("reason"), address.get("words")], ["adult_label", "direct"]);
    shown.push(address.get("wait") ?? address.get("prompt"));
    assert.equal(await isOffered(), true);
  }
  assert.deepEqual(shown, ["pause", "60", "ally_prompt", "block"]);
  // A page can embed such a part without the reader opening it.
  const part = await openLabelled(3);
  assert.equal(part.has("prompt"), false);
  assert.equal(browser.local.vigil_blocked_searches.length, 4);
  // Searches and such pages count together.
  const { blockedUrl } = await browser.ask({ type: "vigil:check_document" }, { url: SEARCH });
  assert.equal(new URL(blockedUrl).searchParams.get("prompt"), "block");
});

test("a daemon that does not say that it can ask the ally is not asked", async () => {
  for (const asks_ally of [undefined, false, "true", null]) {
    const browser = await startAsking({ message: { asks_ally } });
    for (const question of ["status", "ask"]) assert.equal(await askAlly(browser, question), null);
    assert.deepEqual(askedForAlly(browser), [], "an old daemon would end the connection");
  }
  const unlinked = await startBackground();
  await unlinked.answer({});
  await unlinked.navigate(SEARCH);
  assert.equal(await askAlly(unlinked, "ask"), null);
});

test("without an answer to a press nobody knows whether it worked", async () => {
  const late = await startAsking();
  const waiting = askAlly(late, "ask");
  await settled();
  late.endWait();
  assert.equal(await waiting, "unknown");
  // The next question waits for that answer, and does not take it for its own.
  const next = askAlly(late, "status");
  await settled();
  assert.deepEqual(askedForAlly(late), [{ ally: "ask" }]);
  late.ports[0].onMessage.fire({ ally: ASKED });
  await settled();
  assert.deepEqual(askedForAlly(late), [{ ally: "ask" }, { ally: "status" }]);
  late.ports[0].onMessage.fire({ ally: { ...ASKED, is_new: false } });
  assert.deepEqual(await next, { ...ASKED, is_new: false });

  const gone = await startAsking();
  const lost = askAlly(gone, "ask");
  await settled();
  gone.ports[0].onDisconnect.fire();
  assert.equal(await lost, "unknown");

  for (const wrong of [null, "sent", { state: "read" }, { ...ASKED, asked_at: null }]) {
    const browser = await startAsking();
    const reply = askAlly(browser, "ask");
    await settled();
    browser.ports[0].onMessage.fire({ ally: wrong });
    assert.equal(await reply, "unknown");
  }
});

test("a press that could not be passed on in time is not passed on later", async () => {
  const browser = await startAsking();
  void askAlly(browser, "status");
  await settled();
  const press = askAlly(browser, "ask");
  await settled();
  browser.endWait();
  assert.equal(await press, null, "nothing was sent");
  browser.ports[0].onMessage.fire({ ally: { ...ASKED, is_new: false } });
  await settled();
  assert.deepEqual(askedForAlly(browser), [{ ally: "status" }]);
});

test("an answer about the ally does not end the grants", async () => {
  const browser = await startBackground();
  await browser.answer(RULES);
  await sendFromDaemon(browser, [signedGrant(SITE)]);
  browser.ports[0].onMessage.fire({ ally: ASKED });
  await checked();
  assert.equal(await judge(browser), null);
});

const REPORTING = { version: 1, enabled: true };
const SEEN = { frameId: 0, tab: { id: 7 } };
const SECRET = "https://find.secret.test/?q=private+porn";

/** A daemon that reads findings, with a policy that asks for them unless `policy` says something else. */
async function sendReporting(browser, { policy = ally.signRules(REPORTING), grants = [], ...rest } = {}) {
  const time = server.signTime("dev_1", now());
  browser.ports.at(-1).onMessage.fire({ time, grants, uses: {}, policy, reads_findings: true, ...rest });
  await checked();
}

async function startReporting({ settings, local, ...message } = {}) {
  const browser = await startBackground({ local });
  await browser.answer({ ...KEYS, ...settings });
  await sendReporting(browser, message);
  return browser;
}

const messagesWith = (browser, field) => browser.ports.flatMap(({ sent }) => sent.filter((message) => field in message));
/** What the daemon was told of, such as "adult search block". */
const reported = (browser) =>
  messagesWith(browser, "finding").map(({ finding }) => `${finding.category} ${finding.surface} ${finding.action}`);
const checkLabel = (browser, url, sender = SEEN) => browser.ask({ type: "vigil:check_label" }, { url, ...sender });

test("a blocked search and a labelled page are reported once each, without the site or the words", async () => {
  const lists = ["cc0-explicit-terms-v1", "cc0-bypass-terms-v1"];
  const browser = await startReporting({ settings: { search_query_deny_lists: lists } });
  await browser.open(SECRET);
  await browser.ask({ type: "vigil:check_document" }, { url: SECRET, ...SEEN });
  await browser.ask({ type: "vigil:check_search", searches: ["private porn"] }, { url: "https://find.secret.test/", ...SEEN });
  await browser.ask({ type: "vigil:check_typed", searches: ["private porn"] }, { url: ENGINE, ...SEEN });
  await checkLabel(browser, "https://labelled.secret.test/");
  await browser.open("https://find.secret.test/?q=free+web+proxy");
  await checked();
  const finding = { category: "adult", confidence_percent: 100, surface: "search", action: "block", age_secs: 0 };
  assert.deepEqual(messagesWith(browser, "finding"), [
    { finding },
    { finding: { ...finding, surface: "page" } },
    { finding: { ...finding, category: "proxy-bypass" } },
  ]);
  assert.deepEqual(messagesWith(browser, "reports_findings"), [{ reports_findings: true }]);
  assert.deepEqual(browser.local.vigil_findings, { findings: [], isLossy: false });
  assert.doesNotMatch(JSON.stringify([browser.local.vigil_findings, browser.ports[0].sent]), /secret|private|porn/);
});

test("what somebody types, and what a page asks for in place, is reported too", async () => {
  for (const block of [
    (browser) => browser.ask({ type: "vigil:check_typed", searches: ["porn"] }, { url: ENGINE, ...SEEN }),
    (browser) => browser.ask({ type: "vigil:check_search", searches: ["porn"] }, { url: ENGINE, ...SEEN }),
    (browser) => browser.changeRoute(SECRET),
  ]) {
    const browser = await startReporting();
    await block(browser);
    await checked();
    assert.deepEqual(reported(browser), ["adult search block"]);
  }
});

test("nothing is reported or held unless rules that the ally signed ask for it", async () => {
  const stranger = newSigner();
  for (const [name, policy] of [
    ["none", null],
    ["not asked for", ally.signRules({ enabled: false })],
    ["not said", ally.signRules({})],
    ["signed by a stranger", stranger.signRules(REPORTING)],
    ["no switch", ally.signRules({ enabled: "true" })],
    ["a list of sites that cannot be read", ally.signRules(REPORTING, ["not a site"])],
  ]) {
    const browser = await startReporting({ policy });
    await browser.open(SECRET);
    await checkLabel(browser, "https://labelled.test/");
    await checked();
    assert.deepEqual(reported(browser), [], name);
    assert.equal(browser.local.vigil_findings, undefined, name);
    assert.deepEqual(messagesWith(browser, "reports_findings"), [], name);
    assert.equal(await browser.ask({ type: "vigil:tells_ally" }), false, name);
  }
});

test("a frame, another kind of block and a sensitive or help site are not reported", async () => {
  const settings = {
    search_query_deny_lists: ["cc0-explicit-terms-v1", "cc0-gambling-terms-v1"],
    custom_search_terms: ["forbidden words"],
    domains_deny: ["*.denied.test"],
    block_image_search: true,
  };
  const browser = await startReporting({ settings, policy: ally.signRules(REPORTING, ["excluded.test"]) });
  const frame = { frameId: 3, tab: { id: 7, url: "https://around.test/" } };
  await browser.ask({ type: "vigil:check_document", embedded: true }, { url: SECRET, ...frame });
  await browser.ask({ type: "vigil:check_search", searches: ["porn"] }, { url: ENGINE, ...frame });
  await browser.changeRoute(SECRET, 3);
  await checkLabel(browser, "https://labelled.test/", frame);
  for (const url of [
    DENIED,
    IMAGES,
    "https://find.test/?q=forbidden+words",
    "https://find.test/?q=online+casino",
    "https://www.samaritans.org/?q=porn",
    "https://www.mayoclinic.org/?q=porn",
    "https://chase.com/?q=porn",
    "https://vault.bitwarden.com/?q=porn",
    "http://192.168.1.1/?q=porn",
  ]) {
    await browser.open(url);
  }
  assert.ok(browser.redirects.length >= 9, "they are all blocked");
  await checked();
  assert.deepEqual(reported(browser), []);
});

test("blocked searches and adult-labelled pages still report labels on ally-excluded and messaging domains", async () => {
  const browser = await startReporting({ policy: ally.signRules(REPORTING, ["excluded.test"]) });
  await browser.open("https://www.excluded.test/?q=porn");
  await checkLabel(browser, "https://labelled.excluded.test/");
  await checked();
  assert.deepEqual(reported(browser), ["adult search block", "adult page block"]);
  assert.doesNotMatch(JSON.stringify(browser.ports[0].sent), /excluded|porn/);

  const messaging = await startReporting({ policy: ally.signRules(REPORTING) });
  await messaging.open("https://mail.google.com/?q=porn");
  await checkLabel(messaging, "https://discord.com/channels/@me");
  await checked();
  assert.deepEqual(reported(messaging), ["adult search block", "adult page block"]);
  assert.doesNotMatch(JSON.stringify(messaging.ports[0].sent), /google|discord|porn/);
});

test("a pause does not stop the reports, and the approval of a site does", async () => {
  const pause = signedGrant({ type: "pause_filtering" });
  const site = { type: "allow_domain", value: "*.secret.test" };
  for (const [grants, expected] of [
    [[pause], ["adult search none", "adult page none"]],
    [[signedGrant(site)], []],
    [[signedGrant(site, { single_use: true })], []],
    [[signedGrant(site), pause], []],
  ]) {
    const browser = await startReporting({ grants });
    await browser.open(SECRET);
    await checkLabel(browser, "https://labelled.secret.test/");
    await checked();
    assert.deepEqual(browser.redirects, []);
    assert.deepEqual(reported(browser), expected);
  }
});

test("a finding waits for a daemon that can take it, also after a restart, with its age", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const browser = await startReporting({ reads_findings: undefined });
  await browser.open(SECRET);
  await checked();
  assert.deepEqual(browser.ports[0].sent.filter((sent) => "finding" in sent || "reports_findings" in sent), []);
  assert.equal(browser.local.vigil_findings.findings.length, 1);
  assert.equal(await browser.ask({ type: "vigil:tells_ally" }), false, "an older daemon tells nobody");

  t.mock.timers.setTime(Date.now() + 90_000);
  const second = await startBackground({ local: browser.local });
  await second.answer(KEYS);
  await sendReporting(second);
  assert.deepEqual(messagesWith(second, "finding").map(({ finding }) => finding.age_secs), [90]);
  assert.deepEqual(second.local.vigil_findings.findings, []);
  assert.equal(await second.ask({ type: "vigil:tells_ally" }), true);
});

test("the daemon hears it when this browser no longer recognises or holds everything", async (t) => {
  t.mock.method(console, "error", () => {});
  const said = (browser) => messagesWith(browser, "reports_findings").map((message) => message.reports_findings);
  const browser = await startReporting();
  browser.chrome.storage.onChanged.fire({}, "managed");
  await browser.answer({ ...KEYS, search_query_deny_lists: [] });
  await checked();
  assert.deepEqual(said(browser), [true, false]);

  await sendReporting(browser, { policy: ally.signRules({ version: 2, enabled: false }) });
  assert.deepEqual(said(browser), [true, false]);

  const without = await startReporting({ settings: { search_query_deny_lists: [] } });
  assert.deepEqual(said(without), []);
  // The signed rules can have the list instead. With another one that the extension lacks, it does not recognise all.
  const explicit = "cc0-explicit-terms-v1";
  await sendReporting(without, { policy: ally.signRules({ ...REPORTING, version: 2, lists: [explicit] }) });
  assert.deepEqual(said(without), [true]);
  await sendReporting(without, { policy: ally.signRules({ ...REPORTING, version: 3, lists: [explicit, "from-later"] }) });
  assert.deepEqual(said(without), [true, false]);

  const broken = await startReporting();
  broken.chrome.storage.local.set = async () => {
    throw new Error("storage is broken");
  };
  await broken.open(SECRET);
  await checked();
  assert.deepEqual(reported(broken), ["adult search block"]);
  assert.deepEqual(said(broken), [true, false]);
});

test("rules from before the extension could report get that from the same version", async () => {
  const first = await startReporting();
  const { report_findings, ...older } = first.local.vigil_signed_rules;
  assert.equal(report_findings, true);
  const browser = await startReporting({ local: { vigil_signed_rules: older } });
  assert.equal(browser.local.vigil_signed_rules.report_findings, true);
});
