// Runs the extension in a real browser with managed settings: Chromium, or Firefox if DRIVER says so.
// extension.bash starts this inside a mount namespace where SETTINGS_DIR is what the browser reads as the settings
// of this machine.
//
// Every name leads to the web server in this file, so no page comes from the network.

import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { grantText, newSigner } from "../../browser-ext/tests/signing.mjs";
import { until } from "./extension.shared.mjs";

const { DRIVER, WORK } = process.env;
const { Browser, OWN_CHECKS = {}, POLICY_RUNS = [], answerInstall } = await import(`./extension.${DRIVER}.mjs`);
const REQUESTS = join(WORK, "requests");

const DEVICE = "dev_e2e";
/** Every search that people get help for has the short wait, however many there were before it. */
const SIGNED_PROMPTS = { delay_seconds: 10, steps: ["delay"] };
const [ally, timekeeper, stranger] = [newSigner(), newSigner(), newSigner()];

/** Stands in for `vigil-browser-helper` and the daemon behind it: sends one message, and writes down what the
 * extension says. Returns what the browser has to know about it. */
async function writeHelper() {
  const now = Math.floor(Date.now() / 1000);
  const grant = (site, { signer = ally, expires_at = now + 600, single_use = false } = {}) =>
    signer.signGrantText(
      grantText({
        device_id: DEVICE,
        scope: { type: "allow_domain", value: site },
        not_before: now - 600,
        expires_at,
        single_use,
      }),
    );
  const grants = [
    grant("allowed-again.denied.test"),
    grant("forged.denied.test", { signer: stranger }),
    grant("ended.denied.test", { expires_at: now - 1 }),
    grant("once.denied.test", { single_use: true }),
  ];
  const policy = ally.signRules({ block_video_search: true, interrupts: SIGNED_PROMPTS, enabled: true });
  const time = timekeeper.signTime(DEVICE, now);
  const text = JSON.stringify({ time, grants, policy, reads_front: true, reads_findings: true });
  const json = Buffer.from(text);
  const length = Buffer.alloc(4);
  // Browsers use the byte order of the machine.
  new Uint32Array(length.buffer, length.byteOffset, 1)[0] = json.length;
  const [helper, message] = [join(WORK, "helper"), join(WORK, "message")];
  await writeFile(message, Buffer.concat([length, json]));
  await writeFile(helper, `#!/bin/sh\ncat '${message}'\ncat >>'${REQUESTS}'\n`, { mode: 0o755 });
  return { name: "org.exokomodo.vigil", description: "Test", path: helper, type: "stdio" };
}

/** The same under a policy that blocks every site that nobody listed. It says what each host is. */
function writeListedHelper(name = "listed", { asks_sites, sites } = {}) {
  const time = timekeeper.signTime(DEVICE, Math.floor(Date.now() / 1000));
  const message = { time, grants: [], policy: ally.signListed({ block_video_search: true }), answers_hosts: true, asks_sites };
  const hosts = {
    "known.test": "site",
    "search.yahoo.co.jp": "site",
    "denied.test": "site",
    "img.cdn.test": "part",
    "login.test": "step",
    "unlisted.test": "not_listed",
    "192.0.2.1": "not_listed",
    "192.0.2.7": "site",
  };
  return writeAnsweringHelper(name, { message, hosts, sites });
}

/** The same for a daemon that can ask the ally for a site. */
function writeSiteHelper() {
  const none = { state: "none", site: "*.unlisted.test", asked_at: null, is_new: false };
  const sites = { status: none, ask: { ...none, state: "sent", asked_at: ASKED_AT, is_new: true } };
  return writeListedHelper("sites", { asks_sites: true, sites });
}

/** The same for a policy that hides pictures on unknown sites. */
function writePicturesHelper() {
  const time = timekeeper.signTime(DEVICE, Math.floor(Date.now() / 1000));
  const policy = ally.signRules({ hide_unknown_site_images: true, domains: { allow: ["approved.test"] } });
  const pictures = {
    "known.test": "known",
    "slow.test": "known",
    "approved.test": "approved",
    "unlisted.test": "unknown",
    "waiting.test": "list_missing",
    "later.test": "added_later",
  };
  const message = { time, grants: [], policy, answers_pictures: true };
  return writeAnsweringHelper("pictures", { message, pictures, slow: ["slow.test"] });
}

/** When the person asked, by the stand-in for the daemon. */
const ASKED_AT = Math.floor(Date.now() / 1000);

/** The same for a daemon that can ask the ally to get in touch, and for one that cannot. */
function writeAskingHelper(name, asks_ally) {
  const time = timekeeper.signTime(DEVICE, ASKED_AT);
  const policy = ally.signRules({ interrupts: { steps: ["pause"] } });
  const answers = {
    status: { state: "none", asked_at: null, is_new: false },
    ask: { state: "sent", asked_at: ASKED_AT, is_new: true },
  };
  return writeAnsweringHelper(name, { message: { time, grants: [], policy, asks_ally }, ally: answers });
}

/** What the daemon was asked for the ally so far. */
async function askedForAlly(name) {
  const lines = await readFile(join(WORK, `${name}.ally`), "utf8").catch(() => "");
  return lines.split("\n").filter(Boolean).map((line) => JSON.parse(line));
}

async function writeAnsweringHelper(name, answers) {
  const [helper, file] = [join(WORK, `${name}-helper`), join(WORK, name)];
  await writeFile(file, JSON.stringify(answers));
  const script = fileURLToPath(new URL("extension.helper.mjs", import.meta.url));
  await writeFile(helper, `#!/bin/sh\nexec '${process.execPath}' '${script}' '${file}'\n`, { mode: 0o755 });
  return { name: "org.exokomodo.vigil", description: "Test", path: helper, type: "stdio" };
}

/** What the extension has said so far. */
async function requests() {
  const bytes = await readFile(REQUESTS).catch(() => Buffer.alloc(0));
  const found = [];
  for (let at = 0; at + 4 <= bytes.length; ) {
    const end = at + 4 + new Uint32Array(Uint8Array.from(bytes.subarray(at, at + 4)).buffer)[0];
    if (end > bytes.length) break;
    found.push(JSON.parse(bytes.subarray(at + 4, end)));
    at = end;
  }
  return found;
}

const SETTINGS = {
  device_id: DEVICE,
  ally_public_key: ally.publicKey,
  server_public_key: timekeeper.publicKey,
  domains_deny: ["denied.test", "*.denied.test", "yandex.com"],
  url_path_deny: ["/blocked-path/"],
  custom_search_terms: ["forbidden words"],
  search_query_deny_lists: ["cc0-gambling-terms-v1", "cc0-explicit-terms-v1"],
  block_image_search: true,
};

/** Presses the button of the block page, once the script that names the website there has also set up the button. */
async function pressGoBack(tab) {
  const isReady = `document.getElementById("blocked-host")?.textContent === new URLSearchParams(location.search).get("host")`;
  await until("the block page is ready", () => tab.eval(isReady));
  await tab.eval("void document.getElementById('go-back').click()");
}

const CHECKS = {
  async "a page that no rule names is shown"(browser) {
    await (await browser.open("http://fine.test/")).assertShown("http://fine.test/");
  },

  async "a denied website is blocked"(browser) {
    for (const url of ["http://denied.test/", "http://www.denied.test/some/page"]) {
      await (await browser.open(url)).assertBlocked("domain_deny");
    }
  },

  async "a denied website opens when the ally allowed it, and only then"(browser) {
    const allowed = "http://allowed-again.denied.test/";
    await (await browser.open(allowed)).assertShown(allowed);
    for (const name of ["forged", "ended"]) {
      await (await browser.open(`http://${name}.denied.test/`)).assertBlocked("domain_deny");
    }
  },

  async "a single-use exception opens its website, and the daemon hears of it"(browser) {
    const site = "http://once.denied.test/";
    await (await browser.open(site)).assertShown(site);
    const request = await until("the extension says so", async () => (await requests()).find(({ use }) => use));
    assert.deepEqual(Object.keys(request).sort(), ["until", "use"]);
    assert.equal(request.use, "grt_test");
    await (await browser.open(site)).assertShown(site);
  },

  async "the daemon hears that somebody looks at the browser, and not at which website"(browser) {
    await (await browser.open("http://fine.test/")).assertShown("http://fine.test/");
    const said = await until("the extension says so", async () => {
      const fronts = (await requests()).filter((message) => "front" in message);
      return fronts.some(({ front }) => front !== null) && fronts;
    });
    for (const message of said) {
      assert.deepEqual(Object.keys(message), ["front"]);
      assert.ok(message.front === null || message.front === "browsers", message.front);
    }
  },

  async "a denied path is blocked, and the rest of the website is not"(browser) {
    await (await browser.open("http://fine.test/blocked-path/page")).assertBlocked("url_path_deny");
    await (await browser.open("http://fine.test/other")).assertShown("http://fine.test/other");
  },

  async "a page that labels itself as adult is blocked, unless the ally allowed it"(browser) {
    for (const path of ["/labelled", "/labelled-late"]) {
      await (await browser.open(`http://fine.test${path}`)).assertBlocked("adult_label");
    }
    // A label in the body can be somebody else's text.
    for (const url of ["http://allowed-again.denied.test/labelled", "http://fine.test/labelled-in-body"]) {
      await (await browser.open(url)).assertShown(url);
    }
  },

  async "a blocked search and a labelled page are reported, without the words and the website"(browser) {
    const tab = await browser.open("http://search.test/find?q=porn");
    await tab.assertBlocked("search_query_keyword_deny");
    const words = await until("the page says who hears of it", async () => {
      const said = await tab.eval("document.getElementById('blocked-report').textContent");
      return said?.startsWith("Finding out") ? null : said;
    });
    assert.match(words, /^Your rules ask Vigil to report this\. .*They do not see what you searched for/);
    await (await browser.open("http://fine.test/labelled")).assertBlocked("adult_label");
    await (await browser.open("http://search.test/find?q=free+bet")).assertBlocked("search_query_keyword_deny");
    const said = await until("both are reported", async () => {
      const findings = (await requests()).filter((message) => "finding" in message);
      return new Set(findings.map(({ finding }) => finding.surface)).size === 2 && findings;
    });
    for (const message of said) {
      const { surface, age_secs, ...rest } = message.finding;
      assert.deepEqual(Object.keys(message), ["finding"]);
      assert.ok(["search", "page"].includes(surface));
      assert.ok(Number.isInteger(age_secs) && age_secs >= 0);
      assert.deepEqual(rest, { category: "adult", confidence_percent: 100, action: "block" });
    }
    const reports = (await requests()).filter((message) => "reports_findings" in message);
    assert.deepEqual(reports[0], { reports_findings: true });
  },

  // Nothing in the extension calls this module yet, so the test runs it in the page.
  async "the fields and frames of a page are found, and whether they are on the screen"(browser) {
    const module = await readFile(new URL("../../browser-ext/dist/page-reader.js", import.meta.url), "utf8");
    const code = module.replaceAll(/^export /gm, "");
    const tab = await browser.open("http://page.test/with-fields");
    await tab.assertShown("http://page.test/with-fields");
    const described = await until("the page is described", () =>
      tab.eval(`(() => { ${code}\nreturn JSON.stringify(describePage(document)); })()`));
    const field = (kind, name, shown, autocomplete = "") => ({ kind, autocomplete, name, shown });
    const { url, fields, frames } = JSON.parse(described);
    assert.equal(url, "http://page.test/with-fields");
    assert.deepEqual(fields, [
      field("password", "seen", true),
      field("password", "left-out", false),
      field("text", "invisible", true),
      field("hidden", "token", false),
      field("text", "code", true, "one-time-code"),
      field("password", "in-left-out-frame", false),
      field("password", "in-shadow", true),
    ]);
    assert.deepEqual(frames, [
      { url: "about:srcdoc", shown: true },
      { url: "about:srcdoc", shown: false },
      { url: "http://fine.test/", shown: true },
    ]);
  },

  async "the source view and the reader view of a page are judged like the page"(browser) {
    const views = [(url) => `view-source:${url}`];
    if (DRIVER === "firefox") views.push((url) => `about:reader?url=${encodeURIComponent(url)}`);
    else views.push(distilled);
    for (const view of views) {
      await (await browser.open(view("http://denied.test/"))).assertBlocked("domain_deny");
      await (await browser.open(view("http://fine.test/blocked-path/page"))).assertBlocked("url_path_deny");
      // The reading mode of Chromium shows nothing after a redirect.
      if (view !== distilled) {
        await (await browser.open(view("http://fine.test/to-denied-article"))).assertBlocked("domain_deny");
      }
      const page = "http://fine.test/article";
      const allowed = view(page);
      const tab = await browser.open(allowed);
      // Nothing says that a view was judged and left alone. One that is opened after it is judged after it.
      await (await browser.open(view("http://denied.test/"))).assertBlocked("domain_deny");
      // In its source view, Chromium gives the address of the page itself.
      assert.ok([page, allowed].includes(await tab.eval("location.href")));
    }
  },

  async "a denied search is blocked, and another is not"(browser) {
    const search = "http://search.test/find?q=";
    await (await browser.open(`${search}Forbidden+words`)).assertBlocked("search_query_keyword_deny");
    await (await browser.open(`${search}kind+words`)).assertShown(`${search}kind+words`);
  },

  async "a search that stays out of the address is judged before the website gets it"(browser) {
    const page = "http://search.test/with-search-form";
    const search = async (words, how) => {
      const tab = await browser.open(page);
      await tab.assertShown(page);
      await tab.eval(`document.forms[0].elements.q.value = ${JSON.stringify(words)}`);
      await tab.eval(`void ${how}`);
      return tab;
    };
    const click = "document.forms[0].elements.go.click()";
    await (await search("kind words", click)).assertShown("http://search.test/found");
    assert.deepEqual(posted, ["q=kind+words&go=1"], "with the button that was clicked");
    await (await search("forbidden words", click)).assertBlocked("search_query_keyword_deny");
    assert.equal(posted.length, 1);

    const enter = `document.forms[0].elements.q.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true }))`;
    await (await search("forbidden words", enter)).assertBlocked("search_query_keyword_deny");
  },

  async "a finished term is judged while somebody types on a search engine, and the word at the cursor is not"(browser) {
    const engine = "http://search.yahoo.co.jp/with-suggestions";
    const open = async (page) => {
      const tab = await browser.open(page);
      await tab.assertShown(page);
      await tab.eval("void document.querySelector('[name=p]').focus()");
      return tab;
    };
    // The browser treats this as typing.
    const type = (tab, text) => tab.eval(`document.execCommand("insertText", false, ${JSON.stringify(text)})`);
    const tab = await open(engine);
    await type(tab, "forbidden words");
    await sleep(2000);
    await tab.assertShown(engine);
    await type(tab, " ");
    await tab.assertBlocked("search_query_keyword_deny");

    const other = await open("http://search.test/with-suggestions");
    await type(other, "forbidden words ");
    await sleep(2000);
    await other.assertShown("http://search.test/with-suggestions");
  },

  async "a chosen suggestion is judged on a search engine, and so is the search that a page was loaded with"(browser) {
    const engine = "http://search.yahoo.co.jp/with-suggestions";
    const tab = await browser.open(engine);
    await tab.assertShown(engine);
    const press = `for (const type of ["pointerdown", "pointerup"]) {
      document.getElementById("suggestion").dispatchEvent(new PointerEvent(type, { bubbles: true, composed: true }));
    }`;
    // The script of the page takes the suggestion on the press, without an event for it.
    await tab.eval(`(() => { document.querySelector("[name=p]").focus(); ${press} })()`);
    await tab.assertBlocked("search_query_keyword_deny");

    await (await browser.open("http://search.yahoo.co.jp/with-results")).assertBlocked("search_query_keyword_deny");
  },

  async "a search after the # of an address is judged"(browser) {
    const tab = await browser.open("http://search.test/");
    await tab.assertShown("http://search.test/");
    await tab.eval("void (location.hash = 'q=forbidden+words')");
    await tab.assertBlocked("search_query_keyword_deny");
  },

  async "the block page shows where to get help, when the block is about something there is help for"(browser) {
    const shownPlaces = `[...document.querySelectorAll("#blocked-help a")]
      .filter((link) => link.checkVisibility()).map((link) => link.href).join(" ")`;
    const gambling = await browser.open("http://search.test/find?q=online+casino+addiction");
    await gambling.assertBlocked("search_query_keyword_deny");
    await until("places to get help", async () =>
      (await gambling.eval(shownPlaces))?.split(" ")[0] === "https://gamblersanonymous.org/");

    const other = await browser.open("http://search.test/find?q=forbidden+words");
    await other.assertBlocked("search_query_keyword_deny");
    await until("the block page has run its script", () => other.eval("document.readyState === 'complete'"));
    assert.equal(await other.eval(shownPlaces), "");
  },

  async "a search that people get help for gets a kind page, with the rule behind Details"(browser) {
    const text = (selector) => `document.querySelector("${selector}").innerText`;
    const visible = (selector) => `document.querySelector("${selector}").checkVisibility()`;
    const tab = await browser.open("http://search.test/find?q=free+bet");
    await tab.assertBlocked("search_query_keyword_deny");
    await until("the kind words", async () => (await tab.eval("document.body.className")) === "kind");
    assert.doesNotMatch(await tab.eval("document.title + document.body.innerText"), /free bet|Page Blocked|cc0-/);
    for (const id of ["#blocked-reason", "#blocked-rule", "#blocked-detail"]) {
      assert.equal(await tab.eval(visible(id)), false, id);
    }
    await tab.eval("void document.querySelector('summary').click()");
    await until("the details", () => tab.eval(visible("#blocked-detail")));
    assert.match(await tab.eval(text("#blocked-detail")), /free bet/);
    // Whether the browser lets the script copy without a click is its own affair. The page has to say which it was.
    await tab.eval("void document.getElementById('copy-message').click()");
    await until("what became of the message", async () => /[Cc]opied|selected/.test(await tab.eval(text("#copy-status"))));

    const address = new URL(await tab.eval("location.href"));
    const isBefore = `!!(document.getElementById("blocked-message").compareDocumentPosition(
      document.getElementById("go-back")) & Node.DOCUMENT_POSITION_FOLLOWING)`;
    for (const [prompt, messageFirst] of [["pause", false], ["delay", false], ["ally_prompt", true], ["block", false]]) {
      address.searchParams.set("prompt", prompt);
      const page = await browser.open(address.href);
      await until("the kind words", async () => (await page.eval("document.body.className")) === "kind");
      assert.equal(await page.eval(isBefore), messageFirst, prompt);
      assert.equal(await page.eval(visible("#wait-left")), prompt === "delay", prompt);
      for (const element of ["#go-back", "#copy-message", "#blocked-help a"]) {
        assert.equal(await page.eval(visible(element)), true, prompt);
      }
    }
    // With direct words, the page is like every other block page, and the prompt does the same.
    address.searchParams.set("words", "direct");
    for (const [prompt, messageFirst] of [["pause", false], ["delay", false], ["ally_prompt", true], ["block", false]]) {
      address.searchParams.set("prompt", prompt);
      const page = await browser.open(address.href);
      await until("the rule", async () => /free bet/.test(await page.eval(text("#blocked-detail"))));
      assert.equal(await page.eval("document.body.className"), "", prompt);
      assert.equal(await page.eval(text("h1")), "Page Blocked by Vigil", prompt);
      assert.equal(await page.eval(visible("#blocked-reason")), true, prompt);
      assert.equal(await page.eval(isBefore), messageFirst, prompt);
      assert.equal(await page.eval(visible("#wait-left")), prompt === "delay", prompt);
      for (const element of ["#go-back", "#copy-message", "#blocked-help a"]) {
        assert.equal(await page.eval(visible(element)), true, prompt);
      }
    }

    const other = await browser.open("http://search.test/find?q=forbidden+words");
    await other.assertBlocked("search_query_keyword_deny");
    await until("the rule", async () => /forbidden words/.test(await other.eval(text("#blocked-detail"))));
    assert.equal(await other.eval(text("h1")), "Page Blocked by Vigil");
    assert.equal(await other.eval(visible("#blocked-message")), false);
    const shown = await other.eval("document.body.innerText");
    const places = ["Page Blocked", "contains a word or phrase", "Go back", "ask your ally for an exception", "phrase: forbidden words"]
      .map((words) => shown.indexOf(words));
    assert.deepEqual(places, places.filter((place) => place >= 0).sort((a, b) => a - b), "why, and then what to do");
  },

  async "a page that labels itself as adult gets a kind page, which says what the ally hears"(browser) {
    const text = (selector) => `document.querySelector("${selector}").innerText`;
    const tab = await browser.open("http://fine.test/labelled");
    await tab.assertBlocked("adult_label");
    await until("the kind words", async () => (await tab.eval("document.body.className")) === "kind");
    await until("who hears of it", async () => !/^(?:Finding out|$)/.test(await tab.eval(text("#blocked-report"))));
    assert.match(await tab.eval(text("#blocked-report")), /Your ally sees that a page that labels itself as adult was blocked/);
    const shown = await tab.eval("document.title + document.body.innerText");
    assert.match(shown, /This page .* stays closed/);
    assert.doesNotMatch(shown, /Page Blocked|[Tt]his search|has not told/);
    for (const [element, isVisible] of [
      ["#go-back", true], ["#copy-message", true], ["#blocked-help a", true],
      ["#blocked-wait", false], ["#blocked-ask", false], ["#blocked-rule", false],
    ]) {
      assert.equal(await tab.eval(isShown(element)), isVisible, element);
    }
  },

  async "the block page waits as long as the ally signed, and opens nothing after it"(browser) {
    const text = (selector) => `document.querySelector("${selector}").textContent`;
    const tab = await browser.open("http://search.test/find?q=free+bet");
    await tab.assertBlocked("search_query_keyword_deny");
    await until("the wait", async () => /^Left to wait: 0:\d\d$/.test(await tab.eval(text("#wait-left"))));
    assert.equal(await tab.eval("new URLSearchParams(location.search).get('wait')"), "10");
    assert.equal(await tab.eval(text("#wait-status")), "");
    await until("the end of the wait", async () => /is over/.test(await tab.eval(text("#wait-status"))));
    assert.equal(await tab.eval("document.getElementById('wait-left').checkVisibility()"), false);
    await tab.assertBlocked("search_query_keyword_deny");
  },

  async "Go back leads out of the block page, to the page before the search"(browser) {
    const tab = await browser.open("http://fine.test/");
    await tab.assertShown("http://fine.test/");
    await tab.eval("void document.body.insertAdjacentHTML('beforeend', '<a href=\"http://search.test/find?q=free+bet\">x</a>')");
    await tab.eval("void document.querySelector('a').click()");
    await tab.assertBlocked("search_query_keyword_deny");
    await until("the kind words", async () => (await tab.eval("document.body.className")) === "kind");
    await pressGoBack(tab);
    await tab.assertShown("http://fine.test/");
  },

  async "Go back leads out of a page that was blocked only after it began to open"(browser) {
    for (const [path, reason] of [
      ["/labelled", "adult_label"],
      ["/to-denied-article", "domain_deny"],
    ]) {
      const tab = await browser.open("http://fine.test/");
      await tab.assertShown("http://fine.test/");
      await tab.eval(`void document.body.insertAdjacentHTML('beforeend', '<a href="${path}">x</a>')`);
      await tab.eval("void document.querySelector('a').click()");
      await tab.assertBlocked(reason);
      await pressGoBack(tab);
      await tab.assertShown("http://fine.test/");
    }
  },

  async "a blocked search engine comes with others to use"(browser) {
    const tab = await browser.open("http://yandex.com/search?text=lighthouse");
    await tab.assertBlocked("domain_deny");
    const shown = `[...document.querySelectorAll("#blocked-engines a")]
      .filter((link) => link.checkVisibility()).map((link) => link.textContent).join(" ")`;
    await until("the names of engines", async () => (await tab.eval(shown)) === "DuckDuckGo Google Bing");
  },

  async "image search is blocked, and pictures among other results are hidden"(browser) {
    // Browsers insist on HTTPS for most of the other search engines.
    const engine = "http://search.yahoo.co.jp";
    await (await browser.open(`${engine}/image/search?p=lighthouse`)).assertBlocked("image_search_deny");
    const visibility = `getComputedStyle(document.querySelector("img")).visibility`;
    const page = `${engine}/search?p=lighthouse`;
    const results = await browser.open(page);
    await results.assertShown(page);
    assert.equal(await results.eval(visibility), "hidden");

    // Yandex hides pictures only below /search, and a page can go there without loading a new document.
    const home = await browser.open("http://yandex.ru/");
    await home.assertShown("http://yandex.ru/");
    assert.equal(await home.eval(visibility), "visible");
    await home.eval("history.pushState(null, '', '/search/')");
    await until("the pictures are hidden", async () => (await home.eval(visibility)) === "hidden");

    const other = await browser.open("http://fine.test/");
    await other.assertShown("http://fine.test/");
    assert.equal(await other.eval(visibility), "visible");
  },

  async "an image search on an unknown website is recognised, and its pictures are hidden"(browser) {
    const shown = `[...document.querySelectorAll(".tile img")]
      .map((picture) => getComputedStyle(picture).visibility).join(" ")`;
    const state = (visibility) => Array(12).fill(visibility).join(" ");
    const open = async (page) => {
      const tab = await browser.open(page);
      await tab.assertShown(page);
      return tab;
    };
    const assertRecognised = async (kind) => {
      const tab = await open(`http://finder.test/${kind}?q=lighthouse`);
      await until(`the pictures of ${kind} are hidden`, async () => (await tab.eval(shown)) === state("hidden"));
    };
    for (const kind of ["linked", "passed-on", "named"]) await assertRecognised(kind);
    // The search is only in the box, and the pictures come later.
    const late = await open("http://finder.test/empty");
    await late.eval("document.querySelector('[type=search]').value = 'lighthouse'");
    await late.eval(`void document.body.insertAdjacentHTML("beforeend", ${JSON.stringify(tiles("linked"))})`);
    await until("the late pictures are hidden", async () => (await late.eval(shown)) === state("hidden"));

    // Nothing says that a page was judged and left alone. A page that is opened after it is judged after it.
    const others = ["linked", "shop?q=lighthouse", "files?q=lighthouse", "icons?q=lighthouse"];
    const tabs = [];
    for (const path of others) tabs.push(await open(`http://finder.test/${path}`));
    await assertRecognised("linked");
    for (const [at, tab] of tabs.entries()) assert.equal(await tab.eval(shown), state("visible"), others[at]);
  },

  async "a video search on an unknown website is recognised, and its pictures and players are hidden"(browser) {
    const visibility = (selector) =>
      `[...document.querySelectorAll("${selector}")].map((part) => getComputedStyle(part).visibility).join(" ")`;
    const open = async (path) => {
      const tab = await browser.open(`http://finder.test/${path}`);
      await tab.assertShown(`http://finder.test/${path}`);
      return tab;
    };
    const assertRecognised = async () => {
      const tab = await open("videos?q=lighthouse");
      const pictures = Array(12).fill("hidden").join(" ");
      await until("the videos are hidden", async () => (await tab.eval(visibility(".tile img"))) === pictures);
      return tab;
    };
    const results = await assertRecognised();
    assert.equal(await results.eval(visibility("iframe")), "hidden visible", "the player, and not the other frame");

    const others = ["videos", "own-videos?q=lighthouse", "clock?q=lighthouse"];
    const tabs = [];
    for (const path of others) tabs.push(await open(path));
    // As above.
    await assertRecognised();
    for (const [at, tab] of tabs.entries()) {
      assert.doesNotMatch(await tab.eval(visibility(".tile img, iframe")), /hidden/, others[at]);
    }
  },

  async "video search is blocked, because a policy that the ally signed says so"(browser) {
    const engine = "http://search.yahoo.co.jp";
    await (await browser.open(`${engine}/video/search?p=lighthouse`)).assertBlocked("video_search_deny");
  },

  async "an address that a page gives itself is judged"(browser) {
    const tab = await browser.open("http://fine.test/");
    await tab.assertShown("http://fine.test/");
    await tab.eval("history.pushState(null, '', '/next')");
    await tab.assertShown("http://fine.test/next");
    await tab.eval("history.pushState(null, '', '/blocked-path/')");
    await tab.assertBlocked("url_path_deny");
  },

  async "a denied frame is blocked inside a page that stays"(browser) {
    for (const path of ["/with-denied-frame", "/with-sandboxed-frame"]) {
      const page = `http://fine.test${path}`;
      const tab = await browser.open(page);
      const frame = await until(`the frame in ${path} shows the block page`, () => tab.frame(tab.blockPage));
      // Written by the script of the block page, which a sandboxed frame loads as a stranger to the extension.
      await until(`the block page in ${path} names the website`, async () =>
        (await frame.eval("document.querySelector('main').innerText"))?.includes("Website: denied.test"));
      const shown = await frame.eval("document.querySelector('main').innerText");
      assert.match(shown, /^Vigil blocked this part of the page\s+This website is blocked\./);
      // It would take the tab away from the page around the frame.
      assert.equal(await frame.eval("document.getElementById('go-back').checkVisibility()"), false);
      await tab.assertShown(page);
      await tab.eval("document.querySelector('iframe').remove()");
      await until("the frame is gone", async () => !(await tab.frame(tab.blockPage)));
    }
  },

  async "an address that a frame gives itself is judged"(browser) {
    const page = "http://fine.test/with-other-frame";
    const tab = await browser.open(page);
    const frame = await until("the frame loads", () => tab.frame("http://route.test/"));
    await frame.assertShown("http://route.test/");
    await frame.eval("history.pushState(null, '', '/blocked-path/')");
    await until("the frame is no longer shown", async () => !(await tab.frame("http://route.test/")));
    await tab.assertShown(page);
  },

  async "the first page after the background script has stopped is judged"(browser) {
    for (const check of [
      async () => (await browser.open("http://denied.test/")).assertBlocked("domain_deny"),
      async () => (await browser.open("http://fine.test/")).assertShown("http://fine.test/"),
    ]) {
      await browser.stopBackground();
      await check();
      assert.ok(await browser.backgroundRuns(), "the page started the background script again");
    }
  },
};

/** The address of the reading mode of Chromium for `url`. */
function distilled(url) {
  const hash = createHash("sha256").update(url).digest("hex");
  return `chrome-distiller://${randomUUID()}_${hash}/?title=page&url=${encodeURIComponent(url)}`;
}

const LISTED_CHECKS = {
  async "where unlisted sites are blocked, only a known site opens"(browser) {
    await (await browser.open("http://known.test/")).assertShown("http://known.test/");
    for (const [host, reason] of [
      ["unlisted.test", "not_listed"],
      ["192.0.2.1", "not_listed"],
      ["img.cdn.test", "page_part"],
      ["login.test", "page_step"],
      ["silent.test", "daemon_silent"],
      ["denied.test", "domain_deny"],
    ]) {
      const tab = await browser.open(`http://${host}/`);
      await tab.assertBlocked(reason);
      await until("the block page has run", () => tab.eval("document.readyState === 'complete'"));
      // An exception helps with neither, and none arrives while the daemon is silent.
      const shown = await tab.eval("document.body.innerText");
      assert.equal(/for an exception/.test(shown), !["page_part", "page_step", "daemon_silent"].includes(reason), reason);
      assert.equal(/Open the website again in a minute/.test(shown), reason === "daemon_silent", reason);
    }
  },

  async "the switches of such a policy count too"(browser) {
    await (await browser.open("http://search.yahoo.co.jp/video/search?p=lighthouse")).assertBlocked("video_search_deny");
  },

  async "a part is shown in a known site, and does not open from it"(browser) {
    const page = "http://known.test/with-part";
    const tab = await browser.open(page);
    await tab.assertShown(page);
    const frame = await until("the part loads", () => tab.frame("http://img.cdn.test/"));
    await frame.assertShown("http://img.cdn.test/");
    await tab.eval("void (location.href = 'http://img.cdn.test/')");
    await tab.assertBlocked("page_part");
    // Only the document at the new address can tell that the first one led there.
    await (await browser.open("http://known.test/to-part")).assertBlocked("page_part");
  },

  async "Go back leads from an unlisted page to the known site before it"(browser) {
    const tab = await browser.open("http://known.test/");
    await tab.assertShown("http://known.test/");
    for (const [path, reason] of [
      ["http://unlisted.test/", "not_listed"],
      // Only the document at the new address can tell that the first one led there.
      ["/to-part", "page_part"],
    ]) {
      await tab.eval(`void (location.href = '${path}')`);
      await tab.assertBlocked(reason);
      await pressGoBack(tab);
      await tab.assertShown("http://known.test/");
    }
  },

  async "a frame at an address made of numbers is judged like a page"(browser) {
    const open = async (page) => {
      const tab = await browser.open(page);
      await tab.assertShown(page);
      return tab;
    };
    const allowed = await open("http://known.test/with-known-numbers");
    const frame = await until("the frame loads", () => allowed.frame("http://192.0.2.7/"));
    await frame.assertShown("http://192.0.2.7/");
    const page = "http://known.test/with-unlisted-numbers";
    const tab = await open(page);
    await until("the frame shows the block page", () => tab.frame(tab.blockPage));
    await tab.assertShown(page);
  },

  async "a step opens from a known site, in its tab, in a new one and by a redirect"(browser) {
    const step = "http://login.test/";
    const open = async () => {
      const tab = await browser.open("http://known.test/");
      await tab.assertShown("http://known.test/");
      return tab;
    };
    const tab = await open();
    await tab.eval(`void (location.href = '${step}')`);
    await tab.assertShown(step);
    await (await browser.open("http://known.test/to-step")).assertShown(step);
    for (const features of ["", "noopener"]) {
      const site = await open();
      const opened = await browser.openedBy(() => site.eval(`void window.open('${step}', '_blank', '${features}')`));
      await opened.assertShown(step);
    }
    await (await browser.open(step)).assertBlocked("page_step");
  },

  async "a step opens after several redirects in a row"(browser) {
    await (await browser.open("http://known.test/to-to-step")).assertShown("http://login.test/");
    await (await browser.open("http://known.test/to-steps")).assertShown("http://login.test/");
  },

  async "a form that a known site passes on to a step is sent once at most"(browser) {
    const page = "http://known.test/with-step-form";
    const tab = await browser.open(page);
    await tab.assertShown(page);
    await tab.eval("void document.forms[0].submit()");
    const step = "http://login.test/form";
    // Firefox may tell of the known site too late. The step then stays blocked.
    const shown = await until("the step or the block page", async () => {
      const url = await tab.eval("location.href");
      return (url === step || url?.startsWith(tab.blockPage)) && url;
    });
    if (shown === step) await tab.assertShown(step);
    else await tab.assertBlocked("page_step");
    await sleep(500);
    assert.equal(await tab.eval("location.href"), shown);
    assert.ok(formMethods.length <= 1 && formMethods.every((method) => method === "POST"), formMethods.join(" "));
  },

  async "the tab of a known site is remembered while the background script is stopped"(browser) {
    const tab = await browser.open("http://known.test/");
    await tab.assertShown("http://known.test/");
    await until("the background script runs", () => browser.backgroundRuns());
    await browser.stopBackground();
    await tab.eval("void (location.href = 'http://login.test/')");
    await tab.assertShown("http://login.test/");
  },
};

const PAINTED = "/painted";
/** For each picture of the page: whether it can be seen where it belongs. */
const SEEN = `(() => {
  const isMoved = (style) => parseInt(style.objectPosition, 10) < -10000 && style.objectFit === "none" && style.overflow === "clip";
  const seen = [...document.querySelectorAll("img, video, canvas, input[type=image]")].map((part) => !isMoved(getComputedStyle(part)));
  seen.push(getComputedStyle(document.querySelector("svg image")).opacity !== "0");
  seen.push(getComputedStyle(document.getElementById("background")).backgroundImage !== "none");
  seen.push(getComputedStyle(document.getElementById("background"), "::before").backgroundImage !== "none");
  return [...new Set(seen)].join(" ");
})()`;
const HAS_NOTICE = `document.querySelector("vigil-notice")?.checkVisibility() === true`;

async function openPainted(browser, host) {
  const page = `http://${host}${PAINTED}`;
  const tab = await browser.open(page);
  await tab.assertShown(page);
  return tab;
}

/** How many red pixels `tab` shows. The page itself counts them in the screenshot. */
const redPixels = (tab) => countPixels(tab, 0);
const bluePixels = (tab) => countPixels(tab, 2);

/** How many pixels have only the color at `channel` of red, green and blue. */
async function countPixels(tab, channel) {
  const source = JSON.stringify(`data:image/png;base64,${await tab.screenshot()}`);
  return tab.eval(`(async () => {
    const picture = new Image();
    picture.src = ${source};
    await picture.decode();
    const { width, height } = picture;
    const paint = Object.assign(document.createElement("canvas"), { width, height }).getContext("2d");
    paint.drawImage(picture, 0, 0);
    const { data } = paint.getImageData(0, 0, width, height);
    let count = 0;
    for (let at = 0; at < data.length; at += 4) {
      count += [0, 1, 2].every((other) => (other === ${channel} ? data[at + other] > 200 : data[at + other] < 60));
    }
    return count;
  })()`);
}

const PICTURE_CHECKS = {
  async "pictures stay on known and approved websites"(browser) {
    for (const host of ["known.test", "approved.test"]) {
      const tab = await openPainted(browser, host);
      assert.equal(await tab.eval(SEEN), "true", host);
      assert.equal(await tab.eval(HAS_NOTICE), false, host);
    }
  },

  async "pictures are hidden on every other website, which says so"(browser) {
    // The daemon never answers about the last one.
    for (const host of ["unlisted.test", "waiting.test", "later.test", "silent.test"]) {
      const tab = await openPainted(browser, host);
      assert.equal(await tab.eval(SEEN), "false", host);
      await until(`the notice at ${host}`, () => tab.eval(HAS_NOTICE));
    }
  },

  async "the notice leaves most of the window free, and Escape closes it only from inside"(browser) {
    const tab = await openPainted(browser, "unlisted.test");
    await until("the notice", () => tab.eval(HAS_NOTICE));
    const height = "document.querySelector('vigil-notice').getBoundingClientRect().height / innerHeight";
    assert.ok((await tab.eval(height)) < 0.5);
    await tab.eval("void document.querySelector('[name=q]').focus()");
    await tab.pressKey("Escape");
    await sleep(500);
    assert.equal(await tab.eval(HAS_NOTICE), true, "the key was for the page");
    await until("the focus is in the notice", async () => {
      await tab.pressKey("Tab");
      return tab.eval("document.activeElement.localName === 'vigil-notice'");
    });
    await tab.pressKey("Escape");
    await until("the notice is gone", () => tab.eval("document.querySelector('vigil-notice') === null"));
    assert.equal(await tab.eval(SEEN), "false");
  },

  async "nothing of the pictures is on the screen"(browser) {
    const known = await openPainted(browser, "known.test");
    await until("the pictures are drawn", async () => (await redPixels(known)) > 5 * 80 * 40);
    const unlisted = await openPainted(browser, "unlisted.test");
    await until("the notice", () => unlisted.eval(HAS_NOTICE));
    await sleep(500);
    assert.equal(await redPixels(unlisted), 0);
  },

  async "pictures are hidden in every part of a page, as soon as it has them"(browser) {
    for (const path of ["/parts", "/strict-parts"]) {
      const open = async (host) => {
        const tab = await browser.open(`http://${host}${path}`);
        await tab.assertShown(`http://${host}${path}`);
        await until("the last part", () => tab.eval("window.isDone === true"));
        return tab;
      };
      const known = await open("known.test");
      // Each part has one picture.
      await until(`the parts of ${path}`, async () => (await redPixels(known)) >= PARTS * 40 * 20 * 0.95);
      assert.ok((await known.eval("window.drawn")) > 0, "the page counts what it draws");
      const unlisted = await open("unlisted.test");
      await until("the notice", () => unlisted.eval(HAS_NOTICE));
      await sleep(500);
      assert.equal(await redPixels(unlisted), 0, path);
      assert.ok((await bluePixels(unlisted)) >= FRAMES * 20 * 20 * 0.95, `the rest of each frame in ${path}`);
      assert.equal(await unlisted.eval("window.drawn"), 0, "pictures that were drawn before they were hidden");
    }
  },

  async "a page shows no picture before the answer comes"(browser) {
    const tab = await openPainted(browser, "slow.test");
    assert.equal(await tab.eval(SEEN), "true");
    const [first, ...rest] = JSON.parse(await tab.eval("JSON.stringify(window.states)"));
    assert.equal(first, "false", "the page was drawn before the answer");
    assert.ok(rest.every((state, at) => state === "true" || rest.slice(0, at).every((before) => before === "false")));
  },

  async "text, links, forms and the texts of pictures stay on such a page"(browser) {
    const tab = await openPainted(browser, "unlisted.test");
    const isUsable = (selector) => `(() => {
      const part = document.querySelector("${selector}");
      const { visibility, opacity, display } = getComputedStyle(part);
      const { width, height } = part.getBoundingClientRect();
      return visibility === "visible" && opacity === "1" && display !== "none" && width > 0 && height > 0;
    })()`;
    for (const selector of ["#page", "a", "a img", "form [name=q]", "input[type=image]"]) {
      assert.equal(await tab.eval(isUsable(selector)), true, selector);
    }
    assert.equal(await tab.eval("document.querySelector('a img').alt"), "A lighthouse");
    await tab.eval("void document.querySelector('input[type=image]').click()");
    await until("the form is sent", async () => /^http:\/\/unlisted\.test\/other\?/.test(await tab.eval("location.href")));
  },

  async "pictures stay hidden when the page changes, and in a frame of an unknown website"(browser) {
    const tab = await openPainted(browser, "unlisted.test");
    await tab.eval("void document.body.insertAdjacentHTML('beforeend', '<img alt=late>')");
    assert.equal(await tab.eval(SEEN), "false");
    await tab.eval("void [...document.documentElement.attributes].forEach(({ name }) => document.documentElement.removeAttribute(name))");
    await until("the pictures are hidden again", async () => (await tab.eval(SEEN)) === "false");

    const page = "http://known.test/with-unlisted-frame";
    const known = await browser.open(page);
    await known.assertShown(page);
    const frame = await until("the frame loads", () => known.frame(`http://unlisted.test${PAINTED}`));
    await until("the frame is judged", async () => (await frame.eval("getComputedStyle(document.documentElement).visibility")) === "visible");
    assert.equal(await frame.eval(SEEN), "false");
    assert.equal(await frame.eval("document.querySelector('vigil-notice') === null"), true);
  },
};

const isShown = (selector) => `document.querySelector("${selector}").checkVisibility()`;

/** A tab with the kind block page. */
async function openKindBlock(browser) {
  const tab = await browser.open("http://search.test/find?q=free+bet");
  await tab.assertBlocked("search_query_keyword_deny");
  await until("the kind words", async () => (await tab.eval("document.body.className")) === "kind");
  return tab;
}

/** With a daemon that can ask the ally to get in touch. */
const ASKING_CHECKS = {
  async "a press on the block page asks the ally once, and nothing else does"(browser) {
    const tab = await openKindBlock(browser);
    await until("the button", () => tab.eval(isShown("#ask-ally")));
    await sleep(600);
    await tab.eval("void document.getElementById('ask-ally').click()");
    await sleep(500);
    assert.equal(await tab.eval("document.getElementById('ask-lead').textContent"), "", "a script pressed it");
    assert.deepEqual(new Set(await askedForAlly("asking")), new Set(["status"]));

    await tab.press("#ask-ally");
    await until("the answer", async () =>
      (await tab.eval("document.getElementById('ask-lead').textContent")) === "Your request was sent.");
    assert.equal(await tab.eval(isShown("#ask-ally")), false);
    assert.equal(await tab.eval("document.activeElement.id"), "ask-status");
    assert.equal((await askedForAlly("asking")).filter((question) => question === "ask").length, 1);
  },

  async "the block page has no such button in a tab where no search was blocked, or in a frame"(browser) {
    const address = await (await openKindBlock(browser)).eval("location.href");
    const before = await askedForAlly("asking");
    const copy = await browser.open(address);
    const page = await browser.open("http://fine.test/with-searching-frame");
    const frame = await until("the block page in the frame", () => page.frame(address.split("?")[0]));
    for (const [place, isTab] of [[copy, true], [frame, false]]) {
      await until("the kind words", async () => (await place.eval("document.body.className")) === "kind");
      await sleep(500);
      assert.equal(await place.eval(isShown("#blocked-ask")), false);
      assert.equal(await place.eval(isShown("#copy-message")), true);
      assert.equal(await place.eval(isShown("#go-back")), isTab);
    }
    assert.deepEqual(await askedForAlly("asking"), before);
  },
};

/** With a daemon that cannot, or that is older. */
const NOT_ASKING_CHECKS = {
  async "without a daemon that can ask the ally, the block page is as it was"(browser) {
    const tab = await openKindBlock(browser);
    await sleep(1000);
    assert.equal(await tab.eval(isShown("#blocked-ask")), false);
    assert.equal(await tab.eval(isShown("#copy-message")), true);
    assert.deepEqual(await askedForAlly("not-asking"), []);
  },
};

/** The block page of a site that nobody listed. */
async function openUnlisted(browser) {
  const tab = await browser.open("http://unlisted.test/private?q=words");
  await tab.assertBlocked("not_listed");
  return tab;
}

/** With a daemon that can ask the ally for a site. */
const SITE_CHECKS = {
  async "a press on the block page asks for the site with a reason, and nothing else does"(browser) {
    const tab = await openUnlisted(browser);
    await until("the button", () => tab.eval(isShown("#ask-site")));
    assert.equal(await tab.eval("document.getElementById('site-name').textContent"), "unlisted.test and everything under it");
    assert.equal(await tab.eval(isShown("#blocked-exception")), false);
    await sleep(600);
    await tab.press("#ask-site");
    const lead = "document.getElementById('site-lead').textContent";
    await until("the objection", async () => (await tab.eval(lead)) === "Write why you need it.");
    await tab.eval("void (document.getElementById('site-reason').value = 'For work')");
    await tab.eval("void document.getElementById('ask-site').click()");
    await sleep(500);
    assert.ok((await askedForAlly("sites")).every((request) => "site_status" in request), "a script pressed it");

    await tab.press("#ask-site");
    await until("the answer", async () => (await tab.eval(lead)) === "Your request was sent.");
    assert.equal(await tab.eval(isShown("#ask-site")), false);
    assert.equal(await tab.eval("document.activeElement.id"), "site-status");
    const sent = (await askedForAlly("sites")).filter((request) => "ask_site" in request);
    assert.deepEqual(sent, [{ ask_site: { host: "unlisted.test", reason: "For work" } }]);
  },

  async "the block page has no such button for another reason, or where nothing was blocked"(browser) {
    const address = await (await openUnlisted(browser)).eval("location.href");
    await sleep(500);
    const before = await askedForAlly("sites");
    const denied = await browser.open("http://denied.test/");
    await denied.assertBlocked("domain_deny");
    for (const place of [denied, await browser.open(address)]) {
      await until("the block page has run", () => place.eval("document.readyState === 'complete'"));
      await sleep(500);
      assert.equal(await place.eval(isShown("#blocked-site")), false);
      assert.equal(await place.eval(isShown("#blocked-exception")), true);
    }
    assert.deepEqual(await askedForAlly("sites"), before);
  },
};

/** With a daemon from before that. */
const NO_SITE_CHECKS = {
  async "without a daemon that can ask for a site, the block page is as it was"(browser) {
    const tab = await openUnlisted(browser);
    await sleep(1000);
    assert.equal(await tab.eval(isShown("#blocked-site")), false);
    assert.equal(await tab.eval(isShown("#blocked-exception")), true);
    assert.deepEqual(await askedForAlly("listed"), []);
  },
};

/** With the managed setting, and without a daemon or a policy. */
const MANAGED_CHECKS = {
  async "the managed settings hide pictures too, without an answer"(browser) {
    const tab = await browser.open("http://unlisted.test/parts");
    await until("the last part", () => tab.eval("window.isDone === true"));
    await until("the notice", () => tab.eval(HAS_NOTICE));
    assert.equal(await redPixels(tab), 0);
  },
};

const SILENT_CHECKS = {
  async "no page opens without an answer when the managed settings block unlisted sites"(browser) {
    for (const host of ["known.test", "192.0.2.7"]) {
      await (await browser.open(`http://${host}/`)).assertBlocked("daemon_silent");
    }
  },
};

/** Twelve pictures as different websites show them. */
function tiles(kind) {
  const picture = (size) =>
    `<img alt="" width="${size}" height="${size}" src="${DOT}">`;
  const onPicture = (text) => `<span style="position: relative; left: -50px; top: -10px">${text}</span>`;
  const tile = {
    // Where an image search says that a picture comes from: its link, an address in its link, or its caption.
    linked: (at) => `<a href="http://www.site${at}.test/page">${picture(100)}</a>`,
    "passed-on": (at) => `<a href="/view?from=http%3A%2F%2Fwww.site${at}.test%2Fa.jpg&size=100%">${picture(100)}</a>`,
    named: (at) => `<a href="/view/${at}">${picture(100)}</a><p><span>A lighthouse</span> <span>site${at}.test</span></p>`,
    videos: (at) => `<a href="http://www.videos.test/${at}">${picture(100)}${onPicture("3:05")}</a>`,
    // Pages that are neither an image search nor a video search.
    "own-videos": (at) => `<a href="/watch/${at}">${picture(100)}${onPicture("1:02:45")}</a>`,
    clock: (at) => `<a href="http://www.news.test/${at}">${picture(100)}</a><p>12:${10 + at}</p>`,
    shop: (at) => `<a href="/lamp/${at}">${picture(100)}</a><p>Lamp ${at}</p>`,
    files: (at) => `<a href="/file/${at}">${picture(100)}</a><p>lighthouse${at}.jpg</p>`,
    icons: (at) => `<a href="http://www.site${at}.test/page">${picture(16)} A result</a>`,
  }[kind];
  return Array.from({ length: 12 }, (_, at) => `<div class="tile">${tile(at)}</div>`).join("");
}

const DOT = "data:image/gif;base64,R0lGODlhAQABAAAAACwAAAAAAQABAAA=";

/** Easy to find in a screenshot. */
const RED = `data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="40"><path fill="#f00" d="M0 0h80v40H0z"/></svg>')}`;

const PLAYER = '<iframe allow="autoplay; fullscreen"></iframe><iframe title="notice"></iframe>';

const LABEL = '<meta name="rating" content="RTA-5042-1996-1400-1577-RTA">';

/** How many pictures `partsOfPage` has. */
const PARTS = 13;
/** How many of them are in frames, each beside a blue box of 20 by 20 that is not a picture. */
const FRAMES = 5;

/** Pictures in shadow roots, and in frames that the page writes itself. */
function partsOfPage() {
  const picture = `<img alt="" width="40" height="20" src="${RED}">`;
  const box = '<table bgcolor="#0000ff" width="20" height="20" align="right"><tr><td></table>';
  // Not as a style, which /strict-parts does not allow itself.
  const size = 'width="100" height="40" frameborder="0"';
  return `<span id="open"></span> <span id="closed"></span> <span id="nested"></span> <span id="rewritten"></span>
    <div><template shadowrootmode="closed">${picture}</template></div>
    <late-part></late-part> <span id="late"></span> <span id="own-style"></span>
    ${["srcdoc", "written", "blob", "data"].map((id) => `<iframe id="${id}" ${size}></iframe>`).join("")}
    <iframe id="sandboxed" ${size} sandbox></iframe>
    <script>
      const picture = ${JSON.stringify(picture)};
      const byId = (id) => document.getElementById(id);
      const fill = (host, html = picture, mode = "closed") => {
        const root = host.attachShadow({ mode });
        root.innerHTML = html;
        return root;
      };
      // After each frame is drawn, counts the pictures in it that are where they belong.
      window.drawn = 0;
      const drawn = (root) => {
        const look = () => {
          const picture = root.querySelector("img");
          if (picture && !(parseInt(getComputedStyle(picture).objectPosition, 10) < -10000)) window.drawn += 1;
        };
        const next = () => requestAnimationFrame(() => {
          const { port1, port2 } = new MessageChannel();
          port1.onmessage = look;
          port2.postMessage(null);
          next();
        });
        next();
      };
      fill(byId("open"), picture, "open");
      drawn(fill(byId("closed")));
      fill(fill(byId("nested"), "<div></div>").firstChild);
      const rewritten = fill(byId("rewritten"));
      drawn(rewritten);
      fill(byId("own-style")).adoptedStyleSheets = [new CSSStyleSheet()];
      const inFrame = ${JSON.stringify(box + picture)};
      byId("srcdoc").srcdoc = byId("sandboxed").srcdoc = inFrame;
      byId("written").contentDocument.write(inFrame);
      byId("written").contentDocument.close();
      byId("blob").src = URL.createObjectURL(new Blob([inFrame], { type: "text/html" }));
      byId("data").src = "data:text/html," + encodeURIComponent(inFrame);
      setTimeout(() => {
        rewritten.innerHTML = picture;
        fill(byId("late"));
        customElements.define("late-part", class extends HTMLElement {
          constructor() {
            super();
            drawn(fill(this));
          }
        });
        setTimeout(() => (window.isDone = true), 500);
      }, 1000);
    </script>`;
}

/** What the head of a page has besides. */
const HEADS = new Map([["/labelled", LABEL]]);

/** What each page has besides. Every other path is a plain page. */
const CONTENTS = new Map([
  [
    "/with-search-form",
    '<form method="post" action="/found"><input name="q"><button name="go" value="1">Go</button></form>',
  ],
  [
    "/with-suggestions",
    `<input name="p" type="search"><p id="suggestion">forbidden words</p>
     <script>suggestion.onpointerdown = () => (document.querySelector("[name=p]").value = suggestion.textContent);</script>`,
  ],
  ["/with-step-form", '<form method="post" action="/form-to-step"><input name="q" value="words"></form>'],
  ["/with-results", '<input name="p" type="search" value="forbidden words">'],
  [
    "/with-fields",
    `<input type="password" id="seen"><div style="display:none"><input type="password" name="left-out"></div>
     <input name="invisible" style="visibility:hidden"><input type="hidden" name="token">
     <iframe srcdoc="<input name=code autocomplete=one-time-code>"></iframe>
     <iframe style="display:none" srcdoc="<input type=password name=in-left-out-frame>"></iframe>
     <iframe src="http://fine.test/"></iframe><div id="box"></div>
     <script>box.attachShadow({ mode: "open" }).innerHTML = '<input type="password" name="in-shadow">';</script>`,
  ],
  ["/with-searching-frame", '<iframe src="http://search.test/find?q=free+bet"></iframe>'],
  ["/with-denied-frame", '<iframe src="http://denied.test/"></iframe>'],
  ["/with-sandboxed-frame", '<iframe sandbox="allow-scripts" src="http://denied.test/"></iframe>'],
  ...["linked", "passed-on", "named", "shop", "files", "icons"].map((kind) => [`/${kind}`, tiles(kind)]),
  ...["videos", "own-videos", "clock"].map((kind) => [`/${kind}`, `${tiles(kind)}${PLAYER}`]),
  // The reader view of Firefox needs enough text.
  ["/article", `<article>${"<p>A sentence about lighthouses, which is long enough to be read.</p>".repeat(20)}</article>`],
  ["/empty", '<input type="search">'],
  ["/labelled-in-body", LABEL],
  ["/with-known-numbers", '<iframe src="http://192.0.2.7/"></iframe>'],
  ["/with-unlisted-numbers", '<iframe src="http://192.0.2.1/"></iframe>'],
  ["/with-part", '<iframe src="http://img.cdn.test/"></iframe>'],
  [
    PAINTED,
    `<script>
       window.states = [];
       const look = () => {
         if (document.getElementById("background")) window.states.push(${SEEN});
         if (window.states.length < 200) requestAnimationFrame(look);
       };
       look();
     </script>
     <style>#background, #background::before { content: ""; background-image: url(${RED}); }</style>
     <a href="/other"><img alt="A lighthouse" width="80" height="40" src="${RED}"></a>
     <video width="80" height="40" poster="${RED}"></video><canvas width="80" height="40"></canvas>
     <object width="80" height="40" type="image/svg+xml" data="${RED}"></object>
     <svg width="80" height="40"><image href="${RED}" width="80" height="40" /></svg><div id="background">text</div>
     <form action="/other"><input name="q"><input type="image" alt="Search" width="40" height="40" src="${RED}"></form>
     <script>
       const paint = document.querySelector("canvas").getContext("2d");
       paint.fillStyle = "#f00";
       paint.fillRect(0, 0, 80, 40);
     </script>`,
  ],
  ...["/parts", "/strict-parts"].map((path) => [path, partsOfPage()]),
  ["/with-unlisted-frame", `<iframe src="http://unlisted.test${PAINTED}"></iframe>`],
  ["/with-other-frame", '<iframe src="http://route.test/"></iframe>'],
]);

/** What the search form sent. The browser posts requests of its own too. */
const posted = [];

/** How a step was asked for the page that a form leads to. */
const formMethods = [];

const REDIRECTS = new Map([
  ["/to-part", "http://img.cdn.test/"],
  ["/to-step", "http://login.test/"],
  ["/to-to-step", "http://known.test/to-step"],
  ["/to-steps", "http://login.test/to-step"],
]);

const server = createServer(async (request, response) => {
  const install = answerInstall?.(request);
  if (install) {
    response.setHeader("content-type", install.type);
    response.end(install.body);
    return;
  }
  // Firefox gives the whole address, because the server is its proxy.
  const { pathname } = new URL(request.url, "http://page.test");
  if (pathname === "/to-denied-article") {
    response.writeHead(302, { location: "http://denied.test/article" }).end();
    return;
  }
  // The page allows itself only the scripts and pictures of the test, and no style beside those of the page.
  if (pathname === "/strict-parts") {
    response.setHeader("content-security-policy", "default-src 'none'; script-src 'unsafe-inline'; img-src data:; frame-src blob: data:");
  }
  if (pathname === "/form") formMethods.push(request.method);
  if (pathname === "/form-to-step") {
    // The browser sends the form again to the new address.
    response.writeHead(307, { location: "http://login.test/form" }).end();
    return;
  }
  if (pathname === "/found") posted.push((await request.toArray()).join(""));
  if (REDIRECTS.has(pathname)) response.writeHead(302, { location: REDIRECTS.get(pathname) });
  else response.setHeader("content-type", "text/html");
  response.write(`<!doctype html><title>page</title>${HEADS.get(pathname) ?? ""}`);
  if (pathname === "/labelled-late") {
    await sleep(300);
    response.write(LABEL);
  }
  response.end(`<p id="page">page</p><img alt="">${CONTENTS.get(pathname) ?? ""}`);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const UNMANAGED_CHECKS = {
  async "an extension that somebody installed by hand opens pages without managed settings"(browser) {
    await (await browser.open("http://fine.test/")).assertShown("http://fine.test/");
    await (await browser.open("http://fine.test/adult/page")).assertBlocked("url_path_deny");
  },
};

async function run(checks, helper, settings = SETTINGS, options = {}) {
  const browser = await Browser.start(settings, helper, server.address().port, options);
  try {
    for (const [name, check] of Object.entries(checks)) {
      await check(browser).catch((error) => {
        throw new Error(`NOT OK: ${name}\n${browser.log}`, { cause: error });
      });
      console.log(`ok: ${name}`);
    }
  } finally {
    await browser.stop();
  }
}

try {
  await run({ ...CHECKS, ...OWN_CHECKS }, await writeHelper());
  const listed = await writeListedHelper();
  await run(LISTED_CHECKS, listed);
  await run(PICTURE_CHECKS, await writePicturesHelper());
  await run(MANAGED_CHECKS, { ...listed, path: "/bin/false" }, { ...SETTINGS, hide_unknown_site_images: true });
  await run(ASKING_CHECKS, await writeAskingHelper("asking", true));
  await run(NOT_ASKING_CHECKS, await writeAskingHelper("not-asking", undefined));
  await run(SITE_CHECKS, await writeSiteHelper());
  await run(NO_SITE_CHECKS, listed);
  await run(SILENT_CHECKS, { ...listed, path: "/bin/false" }, { ...SETTINGS, block_unlisted_sites: true });
  await run(UNMANAGED_CHECKS, listed, null);
  for (const [checks, settings] of POLICY_RUNS) await run(checks, listed, settings, { byPolicy: true });
} finally {
  server.closeAllConnections();
  server.close();
}
