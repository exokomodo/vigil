// What a person does in a real browser with the extension, connected to the real daemon. browser-daemon.bash starts it.
//
//   browser-daemon.mjs websites <address> <file>    be every website, and write the host of each page to <file>
//   browser-daemon.mjs <part>                       start a browser and go through this part
//
// A part writes orders to standard output, one in a line, for what an ally or an administrator does. The script answers
// each with a line of JSON.

import assert from "node:assert/strict";
import { appendFileSync } from "node:fs";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

import { until } from "./extension.shared.mjs";

const [part, ...args] = process.argv.slice(2);

function beWebsites(address, file) {
  createServer(({ headers }, response) => {
    appendFileSync(file, `${headers.host}\n`);
    response.setHeader("content-type", "text/html");
    response.end('<!doctype html><title>page</title><p id="page">page</p>');
  }).listen(80, address);
}

const answers = part === "websites" ? undefined : createInterface({ input: process.stdin })[Symbol.asyncIterator]();

/** Has `order` done by the script, and returns its answer. */
async function tell(order, argument = "") {
  process.stdout.write(`${order} ${argument}\n`);
  const { value, done } = await answers.next();
  assert.ok(!done, `no answer to ${order}`);
  return JSON.parse(value);
}

const text = (selector) => `document.querySelector("${selector}").textContent`;
const isShown = (selector) => `document.querySelector("${selector}").checkVisibility()`;
const LEAD = text("#site-lead");
/** Longer than the block page takes no press after the button has appeared. */
const NEW_BUTTON_MS = 600;

async function assertReason(tab, reason, sentence) {
  await tab.assertBlocked(reason);
  await until("the reason", async () => sentence.test(await tab.eval(text("#blocked-reason"))));
}

/** The block page of a site that nobody listed. The rest of the address is nobody's business. */
async function openUnlisted(browser, host) {
  const tab = await browser.open(`http://${host}/a-private-path?from=a-private-path`);
  await assertReason(tab, "not_listed", /^Nobody has approved this website yet\.$/);
  return tab;
}

/** Fails unless the block page offers no button for the site, once it knows what the daemon says about that. */
async function assertNoButton(tab) {
  await until("the block page has run", () => tab.eval("document.readyState === 'complete'"));
  // The answers come in the order of the questions, so the page has its own before this one.
  const answer = "chrome.runtime.sendMessage({ type: 'vigil:site' }).then((reply) => JSON.stringify(reply))";
  assert.equal(await tab.eval(answer), "null");
  assert.equal(await tab.eval(isShown("#blocked-site")), false);
  assert.equal(await tab.eval(isShown("#blocked-exception")), true);
}

/** Asks for the site of the block page in `tab`, as a person does, and waits for `lead`. */
async function ask(tab, reason, lead) {
  await until("the button", () => tab.eval(isShown("#ask-site")));
  await sleep(NEW_BUTTON_MS);
  await tab.eval(`void (document.getElementById("site-reason").value = ${JSON.stringify(reason)})`);
  await tab.press("#ask-site");
  await until(`"${lead}"`, async () => (await tab.eval(LEAD)) === lead);
}

/** Opens `url` again and again, as a person does who waits for it. */
async function openWhenAllowed(browser, url, timeout) {
  await until(
    `${url} opens`,
    async () => {
      const tab = await browser.open(url);
      // The extension keeps a page hidden until it has decided. Any other address is the block page or an error page.
      // Firefox shows its error page at the address that was asked for, and never calls it complete. A tab ends up
      // there if the daemon refused the name just before the approval came, and the extension judged it just after.
      const state = `document.documentURI.startsWith("about:neterror") ? "other"
        : document.readyState !== "complete" || location.href === "about:blank" ? null
        : location.href !== ${JSON.stringify(url)} ? "other"
        : document.querySelector("#page")?.checkVisibility({ visibilityProperty: true }) ? "open" : null`;
      return (await until("a page or the block page", () => tab.eval(state))) === "open";
    },
    timeout,
  );
}

/** Opens `url` again and again, until the block page shows in its place for `reason`. */
async function openWhenBlocked(browser, url, reason, timeout) {
  await until(
    `${url} is blocked`,
    async () => {
      const tab = await browser.open(url);
      const state = `document.readyState !== "complete" || location.href === "about:blank" ? null
        : new URLSearchParams(location.search).get("reason") ?? "open"`;
      return (await until("a page or the block page", () => tab.eval(state))) === reason;
    },
    timeout,
  );
}

const BET = "http://search.test/find?q=online+casino";
const CASINO = "http://known.test/casino/1";

/** How long the daemon, which sends a heartbeat every 2 seconds, may take on a busy machine. */
const DAEMON_MS = 60_000;

const requestsFor = async (site) =>
  (await tell("requests")).filter(({ requested_scope }) => requested_scope === `domain:*.${site}`);

const PARTS = {
  async person(browser) {
    await openWhenAllowed(browser, "http://known.test/", DAEMON_MS);
    await tell("ok", "a listed site opens");
    await (await browser.open("http://search.yahoo.co.jp/video/search?p=boats")).assertBlocked("video_search_deny");
    await tell("ok", "the extension follows a rule that only the signed policy has");

    for (const url of [BET, CASINO]) await (await browser.open(url)).assertShown(url);
    await tell("sign_words", "some");
    await openWhenBlocked(browser, BET, "search_query_keyword_deny", 2 * DAEMON_MS);
    await openWhenBlocked(browser, CASINO, "url_path_deny", DAEMON_MS);
    await tell("ok", "a search and an address are blocked once the ally has signed rules with them");
    await tell("sign_words", "no");
    await openWhenAllowed(browser, BET, 2 * DAEMON_MS);
    await openWhenAllowed(browser, CASINO, DAEMON_MS);
    // Not a search for adult content, which would be reported. A later step looks at the first report.
    await (await browser.open("http://known.test/adult/1")).assertBlocked("url_path_deny");
    await tell("ok", "both open again without them, and what the browser's own settings block stays blocked");

    const denied = await browser.open("http://denied.test/");
    await assertReason(denied, "signed_policy_deny", /^The rules that your ally signed block this website\.$/);
    await assertNoButton(denied);
    await tell("ok", "a denied site is blocked with its own reason, and nobody can ask for it");

    const unlisted = await openUnlisted(browser, "asked.test");
    await ask(unlisted, "", "Write why you need it.");
    assert.deepEqual(await tell("requests"), []);
    await tell("ok", "an unlisted site is blocked, and nothing is sent without a reason");
    const askedAt = Date.now() / 1000;
    await ask(unlisted, "For my exam", "Your request was sent.");
    const [request, ...others] = await tell("requests");
    assert.deepEqual(others, []);
    const { id, device_id, user_id, created_at, ...rest } = request;
    assert.ok([id, device_id, user_id].every((name) => /^[a-z]+_[0-9a-f]+$/.test(name)));
    assert.deepEqual(rest, {
      requested_scope: "domain:*.asked.test",
      requested_ttl_s: 30 * 86_400,
      user_reason: "For my exam",
      // What became of it, which the server adds.
      status: "pending",
      resolved_by: null,
      grant_id: null,
      resolved_at: null,
    });
    assert.ok(Math.abs(created_at - askedAt) < 60);
    await tell("ok", "a press sends the site, the reason, the time and the device, and nothing else");
    await until("the page says that nobody answered", async () => /has not answered yet\.$/.test(await unlisted.eval(LEAD)));
    assert.equal(await unlisted.eval(isShown("#open-site")), false);
    await tell("ok", "the block page hears from the server that the ally has not answered yet");
    await openUnlisted(browser, "asked.test");
    const visited = await tell("visits");
    assert.ok(visited.includes("known.test"));
    assert.deepEqual(visited.filter((host) => ["asked.test", "denied.test"].includes(host)), []);
    await tell("ok", "asking opens nothing, and neither site got a request from the browser");
    await tell("approve", request.id);
    const approvedAt = Date.now();
    // The block page looks again by itself, every 30 seconds.
    await until("the block page offers to open the site", () => unlisted.eval(isShown("#open-site")), 2 * DAEMON_MS);
    assert.equal(await unlisted.eval(LEAD), "Your ally approved it.");
    await sleep(NEW_BUTTON_MS);
    await unlisted.press("#open-site");
    await unlisted.assertShown("http://asked.test/");
    await tell("ok", `the block page opens the approved site, ${Math.round((Date.now() - approvedAt) / 1000)} s after the ally signed`);
    await openWhenAllowed(browser, "http://asked.test/", DAEMON_MS);
    await tell("ok", "the approved site opens in another tab too");
    await openUnlisted(browser, "later.test");
    await tell("ok", "and no other");

    const search = await browser.open("http://search.test/find?q=porn+lighthouse");
    await search.assertBlocked("search_query_keyword_deny");
    const [finding] = await until("the report", async () => {
      const findings = await tell("findings");
      return findings.length > 0 && findings;
    }, DAEMON_MS);
    const { found_at, ...said } = JSON.parse(finding.metadata_json);
    assert.ok(Math.abs(found_at - Date.now() / 1000) < 120);
    assert.deepEqual(said, { category: "adult", confidence_percent: 100, surface: "search", platform: "linux", action: "block" });
    await tell("ok", "a blocked search is reported, without the words and the site");

    await tell("stop_daemon");
    await assertReason(await browser.open("http://known.test/"), "daemon_silent", /did not say whether this website may open/);
    await tell("ok", "without the daemon a listed site is blocked, and the page says that Vigil did not answer");
    await tell("start_daemon");
    await openWhenAllowed(browser, "http://known.test/", 2 * DAEMON_MS);
    await openWhenAllowed(browser, "http://asked.test/", 2 * DAEMON_MS);
    await tell("ok", "with the daemon the listed site and the approved one open again");

    const later = await openUnlisted(browser, "later.test");
    await tell("stop_server");
    await ask(later, "For a friend", "Vigil will send this later.");
    await tell("ok", "without the server the page says that the request waits");
    await tell("start_server");
    await until("the request arrives", async () => (await requestsFor("later.test")).length > 0, DAEMON_MS);
    // Whether it stays the only one is looked at in the end.
    await tell("note_heartbeat");
    assert.deepEqual((await requestsFor("later.test")).map(({ user_reason }) => user_reason), ["For a friend"]);
    await until("the page says so", async () =>
      /^You asked .*\.$/.test(await (await openUnlisted(browser, "later.test")).eval(LEAD)));
    await tell("ok", "the request arrived later");
  },

  async "another-account"(browser) {
    await openWhenAllowed(browser, "http://known.test/", DAEMON_MS);
    await assertNoButton(await openUnlisted(browser, "other.test"));
    await tell("ok", "an account that was not named is connected, and cannot ask for a site");
  },

  async "another-key"(browser) {
    // Only the daemon can say that this is a listed site, so the extension has its message with the policy.
    await openWhenAllowed(browser, "http://known.test/", DAEMON_MS);
    const url = "http://search.yahoo.co.jp/video/search?p=boats";
    for (const page of [url, BET, CASINO]) await (await browser.open(page)).assertShown(page);
    await tell("ok", "the extension does not take over a policy that another key than its own signed");
  },
};

if (part === "websites") {
  beWebsites(...args);
} else {
  const { Browser } = await import(`./extension.${process.env.DRIVER}.mjs`);
  const browser = await Browser.start();
  try {
    await PARTS[part](browser);
  } catch (error) {
    throw new Error(`NOT OK\n${browser.log}`, { cause: error });
  } finally {
    await browser.stop();
  }
  process.exit(0);
}
