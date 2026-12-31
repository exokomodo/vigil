// Drives Chromium through its DevTools protocol.

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, createPublicKey } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { Page, until, untilStarted } from "./extension.shared.mjs";

const { BROWSER, EXTENSION, SETTINGS_DIR, WORK } = process.env;
const NATIVE_HOSTS = join(SETTINGS_DIR, "native-messaging-hosts");
const POLICIES = join(SETTINGS_DIR, "policies/managed");

/** The ID that Chromium derives from `source`, in hexadecimal with the digits a to p. */
function idFrom(source) {
  const digits = createHash("sha256").update(source).digest("hex").slice(0, 32);
  return digits.replace(/./g, (digit) => String.fromCharCode(97 + Number.parseInt(digit, 16)));
}

/** The package that Chromium makes of the extension, and its ID, which comes from the key that Chromium makes. */
async function pack() {
  const copy = join(WORK, "packed");
  for (const name of ["manifest.json", "managed_schema.json", "blocked.html", "pictures.css", "dist"]) {
    await cp(join(EXTENSION, name), join(copy, name), { recursive: true });
  }
  const profile = `--user-data-dir=${join(WORK, "pack")}`;
  await promisify(execFile)(BROWSER, ["--headless=new", "--no-sandbox", profile, `--pack-extension=${copy}`]);
  const key = createPublicKey(await readFile(`${copy}.pem`));
  return { crx: await readFile(`${copy}.crx`), id: idFrom(key.export({ type: "spki", format: "der" })) };
}

const packed = await pack();
const { version } = JSON.parse(await readFile(join(EXTENSION, "manifest.json"), "utf8"));

/** Where a policy tells the browser to get the extension. */
const UPDATE_HOST = "update.test";
const UPDATE_MANIFEST = `<?xml version="1.0" encoding="UTF-8"?>
<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">
  <app appid="${packed.id}">
    <updatecheck codebase="http://${UPDATE_HOST}/vigil.crx" version="${version}"/>
  </app>
</gupdate>`;

/** What the web server of the test answers to the browser when that installs the extension. */
export function answerInstall({ headers, url }) {
  if (headers.host !== UPDATE_HOST) return undefined;
  return url === "/vigil.crx"
    ? { type: "application/x-chrome-extension", body: packed.crx }
    : { type: "text/xml", body: UPDATE_MANIFEST };
}

/** The result of `call`, or undefined if its target has ended since the browser listed it. */
function unlessGone(call) {
  return call.catch((error) => {
    if (error.message !== "No target with given id found") throw error;
  });
}

/**
 * A browser whose extension has `settings` as its managed settings, if any, and may start `helper`. The extension
 * is loaded from its directory, as somebody does by hand, or a policy installs it from a package. Without a `helper`,
 * the files for both are there already. Every name leads to `port`, or without one to where the system finds it.
 */
export class Browser {
  static async start(settings, helper, port, { byPolicy = false } = {}) {
    const extensionId = byPolicy ? packed.id : idFrom(EXTENSION);
    const install = {
      ExtensionInstallForcelist: [`${extensionId};http://${UPDATE_HOST}/update.xml`],
      // By default the browser keeps DevTools away from the pages of an extension that a policy installed.
      DeveloperToolsAvailability: 1,
    };
    if (helper) {
      await mkdir(POLICIES, { recursive: true });
      await writeFile(
        join(POLICIES, "vigil.json"),
        JSON.stringify({
          ...(byPolicy && install),
          ...(settings && { "3rdparty": { extensions: { [extensionId]: settings } } }),
        }),
      );
      await mkdir(NATIVE_HOSTS, { recursive: true });
      await writeFile(
        join(NATIVE_HOSTS, `${helper.name}.json`),
        JSON.stringify({ ...helper, allowed_origins: [`chrome-extension://${extensionId}/`] }),
      );
    }
    const browser = new Browser();
    browser.extensionId = extensionId;
    browser.profile = await mkdtemp(join(WORK, "profile-"));
    browser.log = "";
    browser.process = spawn(
      BROWSER,
      [
        "--headless=new",
        // The browser runs in a namespace of the test, where its own sandbox cannot start.
        "--no-sandbox",
        "--no-first-run",
        // The reading mode, which some browsers built on Chromium have without this.
        "--enable-dom-distiller",
        "--disable-gpu",
        // Nobody clicks in this test.
        "--disable-popup-blocking",
        // The web server of this test has no certificates.
        "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
        "--remote-debugging-port=0",
        `--user-data-dir=${browser.profile}`,
        ...(port ? [`--host-resolver-rules=MAP * 127.0.0.1:${port}`] : []),
        // The browser gets the package in the background.
        ...(byPolicy ? [] : ["--disable-background-networking", `--load-extension=${EXTENSION}`]),
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    browser.exited = new Promise((resolve) => browser.process.once("close", resolve));
    browser.process.stderr.on("data", (chunk) => (browser.log += chunk));
    const [debugPort, path] = await untilStarted(browser, async () => {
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
    if (byPolicy) await until("the extension is installed", () => browser.worker());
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
    return this.target("service_worker", `chrome-extension://${this.extensionId}/`);
  }

  async backgroundRuns() {
    return (await this.worker()) !== undefined;
  }

  /** Stops the background script, as the browser does when it is idle. */
  async stopBackground() {
    // A late event of the page before starts it again, so it may have to be stopped more than once.
    await until("the service worker has stopped", async () => {
      const worker = await this.worker();
      // It takes a moment to end, and is listed until then. Whether it has ended is for the next list to say.
      if (worker) await unlessGone(this.send("Target.closeTarget", { targetId: worker.targetId }));
      return !worker;
    });
  }

  async attach(targetId) {
    const { sessionId } = await this.send("Target.attachToTarget", { targetId, flatten: true });
    return new ChromiumPage(this, sessionId);
  }

  async open(url) {
    const { targetId } = await this.send("Target.createTarget", { url });
    return this.attach(targetId);
  }

  /** The tab that `action` opens. */
  async openedBy(action) {
    const tabs = async () =>
      (await this.send("Target.getTargets")).targetInfos.filter(({ type }) => type === "page").map((tab) => tab.targetId);
    const before = await tabs();
    await action();
    return this.attach(await until("a new tab", async () => (await tabs()).find((id) => !before.includes(id))));
  }

  async stop() {
    this.socket.close();
    this.process.kill();
    await this.exited;
    await rm(this.profile, { recursive: true, force: true });
  }
}

class ChromiumPage extends Page {
  constructor(browser, sessionId) {
    super();
    const blockPage = `chrome-extension://${browser.extensionId}/blocked.html`;
    Object.assign(this, { browser, sessionId, blockPage });
  }

  /** The value of an expression in the page, or undefined while the page is being replaced. */
  async eval(expression) {
    const answer = await this.browser
      .send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, this.sessionId)
      .catch(() => undefined);
    return answer?.result.value;
  }

  /** What the page looks like, as a PNG in Base64. */
  async screenshot() {
    return (await this.browser.send("Page.captureScreenshot", { format: "png" }, this.sessionId)).data;
  }

  /** Presses the element as a person does, and not as a script. */
  async press(selector) {
    const place = await this.eval(`(() => {
      const element = document.querySelector(${JSON.stringify(selector)});
      element.scrollIntoView({ block: "center" });
      const { x, y, width, height } = element.getBoundingClientRect();
      return { x: x + width / 2, y: y + height / 2 };
    })()`);
    for (const type of ["mousePressed", "mouseReleased"]) {
      await this.browser.send("Input.dispatchMouseEvent", { type, ...place, button: "left", clickCount: 1 }, this.sessionId);
    }
  }

  /** Presses "Tab" or "Escape" as a person does. */
  async pressKey(key) {
    const windowsVirtualKeyCode = { Tab: 9, Escape: 27 }[key];
    for (const type of ["keyDown", "keyUp"]) {
      await this.browser.send("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode }, this.sessionId);
    }
  }

  /** The frame that shows an address beginning with `urlPrefix`, if there is one. It is from another website. */
  async frame(urlPrefix) {
    const target = await this.browser.target("iframe", urlPrefix);
    return target && unlessGone(this.browser.attach(target.targetId));
  }
}

/** The browser leaves out a setting of the wrong type, and here nothing remains. */
const MISTYPED_SETTINGS = { domains_deny: "denied.test" };

const FIRST_PAGE_CHECKS = {
  // The browser hands over the settings only seconds after it starts.
  async "the first page after the browser starts is judged by the managed settings"(browser) {
    await (await browser.open("http://denied.test/")).assertBlocked("domain_deny");
    await (await browser.open("http://fine.test/")).assertShown("http://fine.test/");
  },
};

const MISTYPED_CHECKS = {
  async "every page is blocked when no setting has the right type, and the block page says why"(browser) {
    for (const url of ["http://denied.test/", "http://fine.test/"]) {
      const tab = await browser.open(url);
      await tab.assertBlocked("policy_unreadable");
      await until("the block page names the settings", async () => {
        const words = (await tab.eval("document.body.innerText")) ?? "";
        return /settings in this browser are missing or damaged.*to repair them/.test(words) && /managed settings/.test(words);
      });
      const [link] = await tab.eval("[...document.querySelectorAll('#blocked-help a')].map((place) => place.href)");
      assert.equal(new URL(link).hostname, "findahelpline.com");
    }
    // The web server of the test has no certificates, and Chromium opens some places only with one.
    const help = "http://988lifeline.org/";
    await (await browser.open(help)).assertShown(help);
  },
};

/** Checks with an extension that a policy installed, and its settings. */
export const POLICY_RUNS = [
  [FIRST_PAGE_CHECKS, { domains_deny: ["denied.test"] }],
  [MISTYPED_CHECKS, MISTYPED_SETTINGS],
];
