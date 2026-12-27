// Unit tests for the extension's background and content scripts, with a stand-in for the browser.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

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
 */
async function startBackground({ unsupported = false, local = {} } = {}) {
  const reads = [];
  const browserState = { idle: "active", window: { focused: true, tabs: [{ active: true, url: "about:blank" }] } };
  const redirects = [];
  const frameMessages = [];
  const ports = [];
  const timers = [];
  // The extension gives the daemon a limited time to answer. Here it is over when a test says so, however slow the
  // computer is.
  globalThis.setTimeout = (cb) => void timers.push(cb);
  const chrome = {
    runtime: {
      getURL: (path) => `chrome-extension://vigil/${path}`,
      onMessage: event(),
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
    webNavigation: {
      onBeforeNavigate: event(),
      onCommitted: event(),
      onHistoryStateUpdated: event(),
      onReferenceFragmentUpdated: event(),
    },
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
    ports,
    /** Ends the time that the daemon has to answer. */
    endWait: () => timers.splice(0).forEach((cb) => cb()),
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
    async commit(url, frameId = 0) {
      chrome.webNavigation.onCommitted.fire({ tabId: 7, frameId, url });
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

test("an embedded frame is blocked on its own and leaves the tab alone", async () => {
  const browser = await startBackground();
  await browser.answer({});
  const check = (url) => browser.ask({ type: "vigil:check_document" }, { url });

  assert.deepEqual(await check("https://embed.example.test/video"), { blockedUrl: null, hidePictures: false });
  const { blockedUrl } = await check("https://embed.example.test/adult/video");
  assert.equal(new URL(blockedUrl).searchParams.get("reason"), "url_path_deny");

  await browser.changeRoute("https://embed.example.test/adult/next", 3);
  assert.equal(browser.frameMessages.length, 1);
  assert.equal(browser.frameMessages[0].frameId, 3);
  assert.equal(browser.frameMessages[0].message.type, "vigil:block_frame");

  await browser.navigate("https://embed.example.test/adult/video", 3);
  assert.deepEqual(browser.redirects, []);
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
    ["with rules for unlisted sites", ally.signListed("v2")],
    ["with such rules in the older format", ally.signListed("v1")],
  ]) {
    await sendPolicy(browser, policy);
    assert.equal(await judge(browser, IMAGES), "image_search_deny", name);
  }
  await sendPolicy(browser, ally.signRules({ version: 6 }));
  assert.equal(await judge(browser, IMAGES), null);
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
  assert.deepEqual(await look(), { blockedUrl: null, hidePictures: true });
  assert.equal(browser.local.vigil_grant_uses, undefined);
  assert.equal(await judge(browser, `${results}&udm=2`), null);
  assert.equal(browser.local.vigil_grant_uses.length, 1);
  assert.deepEqual(await look(), { blockedUrl: null, hidePictures: false });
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
function startDocument({ isTop = false, readyState = "loading", labels = [] } = {}) {
  const style = new Map();
  class HTMLElement {
    style = {
      setProperty: (name, value) => style.set(name, value),
      removeProperty: (name) => style.delete(name),
    };
    // Recorded with whether the document was still hidden.
    toggleAttribute(name, on) {
      frame.attributes.push([name, on, style.has("visibility")]);
    }
  }
  const frame = { style, attributes: [], sent: [], replacedBy: null, onMessage: event(), runtime: {} };
  Object.assign(frame, {
    read: [],
    submitted: 0,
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
      Object.defineProperty(this, "value", { get: () => (frame.read.push(attributes.name), value) });
    }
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
  const window = {
    addEventListener: (type, cb) => (listeners[type] = cb),
    stop() {},
    location: { replace: (url) => (frame.replacedBy = url) },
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
    document: { documentElement: new HTMLElement(), head, readyState, addEventListener() {}, removeEventListener() {} },
    MutationObserver,
    HTMLElement,
    HTMLFormElement,
    HTMLInputElement: Field,
    HTMLTextAreaElement: class {},
    chrome: { runtime: frame.runtime },
  };
  // Its functions become properties of `script`.
  vm.runInNewContext(fs.readFileSync(new URL("../dist/content.js", import.meta.url), "utf8"), frame.script);
  return frame;
}

for (const isTop of [false, true]) test(`a document stays hidden until its address is allowed (tab: ${isTop})`, () => {
  const allowed = startDocument({ isTop });
  assert.equal(allowed.sent[0].message.type, "vigil:check_document");
  assert.equal(allowed.style.get("visibility"), "hidden");
  allowed.sent[0].cb({ blockedUrl: null });
  assert.equal(allowed.style.has("visibility"), false);
  assert.deepEqual(allowed.attributes, [["data-vigil-hide-pictures", false, true]]);

  const results = startDocument({ isTop });
  results.sent[0].cb({ blockedUrl: null, hidePictures: true });
  assert.deepEqual(results.attributes, [["data-vigil-hide-pictures", true, true]]);
  results.onMessage.fire({ type: "vigil:hide_pictures", hidePictures: false });
  assert.deepEqual(results.attributes[1], ["data-vigil-hide-pictures", false, false]);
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
});

const askedForLabel = (page) => page.sent.filter(({ message }) => message.type === "vigil:check_label");

test("a page that labels itself as adult is hidden until it is judged", () => {
  for (const label of ["adult", " Adult ", "RTA-5042-1996-1400-1577-RTA", "rta-5042-1996-1400-1577-rta"]) {
    const page = startDocument();
    page.sent[0].cb({ blockedUrl: null });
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
    page.sent[0].cb({ blockedUrl: null });
    assert.equal(page.style.get("visibility"), "hidden");
    askedForLabel(page)[0].cb({ blockedUrl: null });
    assert.equal(page.style.has("visibility"), false);
    assert.equal(page.replacedBy, null);
  }
});

test("any other rating is no label", () => {
  const labels = ["", "general", "safe for kids", "not adult", "adults", "14 years", null, "RTA", "adult".repeat(10_000)];
  const page = startDocument({ readyState: "complete", labels });
  page.sent[0].cb({ blockedUrl: null });
  assert.equal(askedForLabel(page).length, 0);
  assert.equal(page.style.has("visibility"), false);
});

test("a page is watched only after it is allowed, and only when a search is off", () => {
  const page = startDocument();
  const asked = () => page.sent.filter(({ message }) => message.type === "vigil:must_watch_pictures");
  assert.equal(asked().length, 0);
  page.sent[0].cb({ blockedUrl: null });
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
