// Runs the extension in a real Chromium with managed settings. extension.bash starts this inside a mount
// namespace where POLICIES is what the browser reads as its machine policies.
//
// A policy installs the extension from a package, as an administrator would. Every name resolves to the web server
// in this file, so neither the package nor any page comes from the network.

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, createPublicKey } from "node:crypto";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";

const { CHROMIUM, EXTENSION, POLICIES, WORK } = process.env;
const TIMEOUT_MS = 20_000;

/** The package that Chromium makes of the extension, and the key it made to sign it. */
async function pack() {
  const copy = join(WORK, "extension");
  for (const name of ["manifest.json", "managed_schema.json", "blocked.html", "dist"]) {
    await cp(join(EXTENSION, name), join(copy, name), { recursive: true });
  }
  await promisify(execFile)(CHROMIUM, [
    "--headless=new",
    "--no-sandbox",
    `--user-data-dir=${join(WORK, "pack")}`,
    `--pack-extension=${copy}`,
  ]);
  return { crx: await readFile(`${copy}.crx`), key: await readFile(`${copy}.pem`) };
}

const { crx, key } = await pack();
const { version } = JSON.parse(await readFile(join(EXTENSION, "manifest.json"), "utf8"));

// Chromium derives the ID of a package from its public key, in hexadecimal with the digits a to p.
const extensionId = createHash("sha256")
  .update(createPublicKey(key).export({ type: "spki", format: "der" }))
  .digest("hex")
  .slice(0, 32)
  .replace(/./g, (digit) => String.fromCharCode(97 + Number.parseInt(digit, 16)));
const BLOCK_PAGE = `chrome-extension://${extensionId}/blocked.html`;

/** Calls `probe` until it returns something, and fails with `what` when it never does. */
async function until(what, probe) {
  const deadline = Date.now() + TIMEOUT_MS;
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
      JSON.stringify({
        ExtensionInstallForcelist: [`${extensionId};http://update.test/update.xml`],
        // By default the browser keeps DevTools away from the pages of an extension that a policy installed.
        DeveloperToolsAvailability: 1,
        "3rdparty": { extensions: { [extensionId]: settings } },
      }),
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
        "--disable-features=HttpsUpgrades",
        "--remote-debugging-port=0",
        `--user-data-dir=${browser.profile}`,
        `--host-resolver-rules=MAP * 127.0.0.1:${port}`,
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    browser.exited = new Promise((resolve) => browser.process.once("close", resolve));
    browser.process.stderr.on("data", (chunk) => (browser.log += chunk));
    const [debugPort, path] = await until("the browser starts", async () => {
      const file = await readFile(join(browser.profile, "DevToolsActivePort"), "utf8").catch(() => "");
      return file.includes("\n") && file.split("\n");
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
    await until("the extension is installed", () => browser.worker());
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

const SETTINGS = {
  domains_deny: ["denied.test", "*.denied.test"],
  url_path_deny: ["/blocked-path/"],
  custom_search_terms: ["forbidden words"],
};

const CHECKS = {
  // This one comes first, because the browser hands over the settings only seconds after it starts.
  async "the first page after the browser starts is judged by the managed settings"(browser) {
    await (await browser.open("http://denied.test/")).assertBlocked("domain_deny");
  },

  async "a page that no rule names is shown"(browser) {
    await (await browser.open("http://fine.test/")).assertShown("http://fine.test/");
  },

  async "a denied website is blocked"(browser) {
    for (const url of ["http://denied.test/", "http://www.denied.test/some/page"]) {
      await (await browser.open(url)).assertBlocked("domain_deny");
    }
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

  async "an address that a page gives itself is judged"(browser) {
    const tab = await browser.open("http://fine.test/");
    await tab.assertShown("http://fine.test/");
    await tab.eval("history.pushState(null, '', '/next')");
    await tab.assertShown("http://fine.test/next");
    await tab.eval("history.pushState(null, '', '/blocked-path/')");
    await tab.assertBlocked("url_path_deny");
  },

  async "a denied frame is blocked inside a page that stays"(browser) {
    const page = "http://fine.test/with-denied-frame";
    const tab = await browser.open(page);
    await until("the frame shows the block page", () => browser.target("iframe", BLOCK_PAGE));
    await tab.assertShown(page);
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
      const { targetId } = await until("the service worker runs", () => browser.worker());
      await browser.send("Target.closeTarget", { targetId });
      await until("the service worker has stopped", async () => !(await browser.worker()));
      await check();
      assert.ok(await browser.worker(), "the page started the service worker again");
    }
  },
};

/** The browser leaves out a setting of the wrong type, and here nothing remains. */
const MISTYPED_SETTINGS = { domains_deny: "denied.test" };

const MISTYPED_CHECKS = {
  async "every page is blocked when no setting has the right type, and the block page says why"(browser) {
    for (const url of ["http://denied.test/", "http://fine.test/"]) {
      const tab = await browser.open(url);
      await tab.assertBlocked("policy_unreadable");
      await until("the block page names the settings", async () =>
        (await tab.eval("document.body.innerText"))?.includes("missing or damaged"),
      );
    }
  },
};

/** What each page embeds. Every other path is a page without a frame. */
const FRAMES = new Map([
  ["/with-denied-frame", '<iframe src="http://denied.test/"></iframe>'],
  ["/with-other-frame", '<iframe src="http://route.test/"></iframe>'],
]);

const UPDATE_MANIFEST = `<?xml version="1.0" encoding="UTF-8"?>
<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">
  <app appid="${extensionId}">
    <updatecheck codebase="http://update.test/vigil.crx" version="${version}"/>
  </app>
</gupdate>`;

const server = createServer((request, response) => {
  // The browser adds a query to the address of the update manifest.
  if (request.headers.host === "update.test") {
    const isPackage = request.url === "/vigil.crx";
    response.setHeader("content-type", isPackage ? "application/x-chrome-extension" : "text/xml");
    response.end(isPackage ? crx : UPDATE_MANIFEST);
    return;
  }
  response.setHeader("content-type", "text/html");
  response.end(`<!doctype html><title>page</title><p id="page">page</p>${FRAMES.get(request.url) ?? ""}`);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

try {
  for (const [settings, checks] of [
    [SETTINGS, CHECKS],
    [MISTYPED_SETTINGS, MISTYPED_CHECKS],
  ]) {
    const browser = await Browser.start(settings, server.address().port);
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
} finally {
  server.closeAllConnections();
  server.close();
}
