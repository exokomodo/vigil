// Runs the extension in a real Chromium with managed settings. extension.bash starts this inside a mount
// namespace where POLICIES is what the browser reads as its machine policies.
//
// Every name resolves to the web server in this file, so no page comes from the network.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { grantText, newSigner } from "../../browser-ext/tests/signing.mjs";

const { CHROMIUM, EXTENSION, NATIVE_HOSTS, POLICIES, WORK } = process.env;
const REQUESTS = join(WORK, "requests");
const TIMEOUT_MS = 20_000;
// The first start on a fresh CI machine reads the whole browser from a slow disk, which took up to 19 seconds.
const START_TIMEOUT_MS = 60_000;

// Chromium derives the ID of an unpacked extension from its path, in hexadecimal with the digits a to p.
const extensionId = createHash("sha256")
  .update(EXTENSION)
  .digest("hex")
  .slice(0, 32)
  .replace(/./g, (digit) => String.fromCharCode(97 + Number.parseInt(digit, 16)));
const BLOCK_PAGE = `chrome-extension://${extensionId}/blocked.html`;

/** Calls `probe` until it returns something, and fails with `what` when it never does. */
async function until(what, probe, timeout = TIMEOUT_MS) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const found = await probe();
    if (found) return found;
    await sleep(100);
  }
  throw new Error(`timed out: ${what}`);
}

/** A browser whose extension has `settings` as its managed settings. */
class Browser {
  static async start(settings, port) {
    await writeFile(
      join(POLICIES, "vigil.json"),
      JSON.stringify({ "3rdparty": { extensions: { [extensionId]: settings } } }),
    );
    const browser = new Browser();
    browser.profile = await mkdtemp(join(WORK, "profile-"));
    browser.log = "";
    browser.process = spawn(
      CHROMIUM,
      [
        "--headless=new",
        // The browser runs in a namespace of the test, where its own sandbox cannot start.
        "--no-sandbox",
        "--no-first-run",
        "--disable-gpu",
        "--disable-background-networking",
        // The web server of this test has no certificates.
        "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
        "--remote-debugging-port=0",
        `--user-data-dir=${browser.profile}`,
        `--host-resolver-rules=MAP * 127.0.0.1:${port}`,
        `--load-extension=${EXTENSION}`,
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    browser.exited = new Promise((resolve) => browser.process.once("close", resolve));
    browser.process.stderr.on("data", (chunk) => (browser.log += chunk));
    const devTools = async () => {
      if (browser.process.exitCode) throw new Error("it has ended");
      const file = await readFile(join(browser.profile, "DevToolsActivePort"), "utf8").catch(() => "");
      return file.includes("\n") && file.split("\n");
    };
    const [debugPort, path] = await until("the browser starts", devTools, START_TIMEOUT_MS).catch((error) => {
      const exit = browser.process.exitCode ?? browser.process.signalCode ?? "still running";
      browser.process.kill("SIGKILL");
      throw new Error(`the browser did not start (${exit})\n${browser.log}`, { cause: error });
    });
    browser.socket = new WebSocket(`ws://127.0.0.1:${debugPort}${path}`);
    browser.calls = new Map();
    await new Promise((resolve, reject) => {
      browser.socket.onopen = resolve;
      browser.socket.onerror = reject;
    });
    browser.socket.onmessage = ({ data }) => {
      const { id, result, error } = JSON.parse(data);
      const call = browser.calls.get(id);
      browser.calls.delete(id);
      if (error) call?.reject(new Error(error.message));
      else call?.resolve(result);
    };
    return browser;
  }

  send(method, params = {}, sessionId = undefined) {
    const id = (this.nextId = (this.nextId ?? 0) + 1);
    this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.calls.set(id, { resolve, reject }));
  }

  async target(type, urlPrefix) {
    const { targetInfos } = await this.send("Target.getTargets");
    return targetInfos.find((target) => target.type === type && target.url.startsWith(urlPrefix));
  }

  worker() {
    return this.target("service_worker", `chrome-extension://${extensionId}/`);
  }

  async open(url) {
    const { targetId } = await this.send("Target.createTarget", { url });
    const { sessionId } = await this.send("Target.attachToTarget", { targetId, flatten: true });
    return new Tab(this, sessionId);
  }

  async stop() {
    this.socket.close();
    this.process.kill();
    await this.exited;
    await rm(this.profile, { recursive: true, force: true });
  }
}

class Tab {
  constructor(browser, sessionId) {
    Object.assign(this, { browser, sessionId });
  }

  /** The value of an expression in the page, or undefined while the page is being replaced. */
  async eval(expression) {
    const answer = await this.browser
      .send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, this.sessionId)
      .catch(() => undefined);
    return answer?.result.value;
  }

  /** Fails unless the tab ends up on the block page for `reason`. */
  async assertBlocked(reason) {
    const url = await until(`the block page for ${reason}`, async () => {
      const current = await this.eval("location.href");
      return current?.startsWith(BLOCK_PAGE) && current;
    });
    assert.equal(new URL(url).searchParams.get("reason"), reason);
  }

  /** Fails unless the page at `url` is shown, and still is a moment later. */
  async assertShown(url) {
    const state = () =>
      this.eval("[location.href, getComputedStyle(document.getElementById('page')).visibility].join(' ')");
    await until(`${url} is shown`, async () => (await state()) === `${url} visible`);
    await sleep(500);
    assert.equal(await state(), `${url} visible`);
  }
}

const DEVICE = "dev_e2e";
const [ally, timekeeper, stranger] = [newSigner(), newSigner(), newSigner()];

/** Stands in for `vigil-browser-helper` and the daemon behind it: sends one message, and writes down what the
 * extension says. */
async function installHelper() {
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
  const json = Buffer.from(JSON.stringify({ time: timekeeper.signTime(DEVICE, now), grants }));
  const length = Buffer.alloc(4);
  // Browsers use the byte order of the machine.
  new Uint32Array(length.buffer, length.byteOffset, 1)[0] = json.length;
  const [helper, message] = [join(WORK, "helper"), join(WORK, "message")];
  await writeFile(message, Buffer.concat([length, json]));
  await writeFile(helper, `#!/bin/sh\ncat '${message}'\ncat >>'${REQUESTS}'\n`, { mode: 0o755 });
  await mkdir(NATIVE_HOSTS, { recursive: true });
  await writeFile(
    join(NATIVE_HOSTS, "org.exokomodo.vigil.json"),
    JSON.stringify({
      name: "org.exokomodo.vigil",
      description: "Test",
      path: helper,
      type: "stdio",
      allowed_origins: [`chrome-extension://${extensionId}/`],
    }),
  );
}

const SETTINGS = {
  device_id: DEVICE,
  ally_public_key: ally.publicKey,
  server_public_key: timekeeper.publicKey,
  domains_deny: ["denied.test", "*.denied.test", "yandex.com"],
  url_path_deny: ["/blocked-path/"],
  custom_search_terms: ["forbidden words"],
  search_query_deny_lists: ["cc0-gambling-terms-v1"],
  block_image_search: true,
};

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
    // Its length, in four bytes, comes first.
    const request = await until("the extension says so", async () =>
      (await readFile(REQUESTS).catch(() => Buffer.alloc(0))).subarray(4).toString(),
    );
    assert.match(request, /^{"until":\d+,"use":"grt_test"}$|^{"use":"grt_test","until":\d+}$/);
    await (await browser.open(site)).assertShown(site);
  },

  async "a denied path is blocked, and the rest of the website is not"(browser) {
    await (await browser.open("http://fine.test/blocked-path/page")).assertBlocked("url_path_deny");
    await (await browser.open("http://fine.test/other")).assertShown("http://fine.test/other");
  },

  async "a denied search is blocked, and another is not"(browser) {
    const search = "http://search.test/find?q=";
    await (await browser.open(`${search}Forbidden+words`)).assertBlocked("search_query_keyword_deny");
    await (await browser.open(`${search}kind+words`)).assertShown(`${search}kind+words`);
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
      const { targetId } = await until(`the frame in ${path} shows the block page`, () =>
        browser.target("iframe", BLOCK_PAGE));
      const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
      const frame = new Tab(browser, sessionId);
      // Written by the script of the block page, which a sandboxed frame loads as a stranger to the extension.
      await until(`the block page in ${path} names the website`, async () =>
        (await frame.eval("document.getElementById('blocked-host').textContent")) === "denied.test");
      await tab.assertShown(page);
      await tab.eval("document.querySelector('iframe').remove()");
      await until("the frame is gone", async () => !(await browser.target("iframe", BLOCK_PAGE)));
    }
  },

  async "an address that a frame gives itself is judged"(browser) {
    // A frame from another website, which is a target of its own.
    const page = "http://fine.test/with-other-frame";
    const tab = await browser.open(page);
    const { targetId } = await until("the frame loads", () => browser.target("iframe", "http://route.test/"));
    const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
    const frame = new Tab(browser, sessionId);
    await frame.assertShown("http://route.test/");
    await frame.eval("history.pushState(null, '', '/blocked-path/')");
    await until("the frame is no longer shown", () =>
      browser.target("iframe", "http://route.test/").then((target) => !target),
    );
    await tab.assertShown(page);
  },

  async "the first page after the service worker has stopped is judged"(browser) {
    for (const check of [
      async () => (await browser.open("http://denied.test/")).assertBlocked("domain_deny"),
      async () => (await browser.open("http://fine.test/")).assertShown("http://fine.test/"),
    ]) {
      await until("the service worker runs", () => browser.worker());
      // A late event of the page before starts it again, so it may have to be stopped more than once.
      await until("the service worker has stopped", async () => {
        const worker = await browser.worker();
        if (worker) await browser.send("Target.closeTarget", { targetId: worker.targetId });
        return !worker;
      });
      await check();
      assert.ok(await browser.worker(), "the page started the service worker again");
    }
  },
};

/** What each page embeds. Every other path is a page without a frame. */
const FRAMES = new Map([
  ["/with-denied-frame", '<iframe src="http://denied.test/"></iframe>'],
  ["/with-sandboxed-frame", '<iframe sandbox="allow-scripts" src="http://denied.test/"></iframe>'],
  ["/with-other-frame", '<iframe src="http://route.test/"></iframe>'],
]);

const server = createServer((request, response) => {
  response.setHeader("content-type", "text/html");
  response.end(`<!doctype html><title>page</title><p id="page">page</p><img alt="">${FRAMES.get(request.url) ?? ""}`);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

await installHelper();
const browser = await Browser.start(SETTINGS, server.address().port);
try {
  for (const [name, check] of Object.entries(CHECKS)) {
    await check(browser).catch((error) => {
      throw new Error(`NOT OK: ${name}\n${browser.log}`, { cause: error });
    });
    console.log(`ok: ${name}`);
  }
} finally {
  await browser.stop();
  server.closeAllConnections();
  server.close();
}
