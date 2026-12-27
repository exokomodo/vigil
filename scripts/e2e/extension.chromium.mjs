// Drives Chromium through its DevTools protocol.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { Page, until, untilStarted } from "./extension.shared.mjs";

const { BROWSER, EXTENSION, SETTINGS_DIR, WORK } = process.env;
const NATIVE_HOSTS = join(SETTINGS_DIR, "native-messaging-hosts");
const POLICIES = join(SETTINGS_DIR, "policies/managed");

// Chromium derives the ID of an unpacked extension from its path, in hexadecimal with the digits a to p.
const extensionId = createHash("sha256")
  .update(EXTENSION)
  .digest("hex")
  .slice(0, 32)
  .replace(/./g, (digit) => String.fromCharCode(97 + Number.parseInt(digit, 16)));
const BLOCK_PAGE = `chrome-extension://${extensionId}/blocked.html`;

/** The result of `call`, or undefined if its target has ended since the browser listed it. */
function unlessGone(call) {
  return call.catch((error) => {
    if (error.message !== "No target with given id found") throw error;
  });
}

/** A browser whose extension has `settings` as its managed settings, and may start `helper`. */
export class Browser {
  static async start(settings, helper, port) {
    await mkdir(POLICIES, { recursive: true });
    await writeFile(
      join(POLICIES, "vigil.json"),
      JSON.stringify({ "3rdparty": { extensions: { [extensionId]: settings } } }),
    );
    await mkdir(NATIVE_HOSTS, { recursive: true });
    await writeFile(
      join(NATIVE_HOSTS, `${helper.name}.json`),
      JSON.stringify({ ...helper, allowed_origins: [`chrome-extension://${extensionId}/`] }),
    );
    const browser = new Browser();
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
        "--disable-background-networking",
        // Nobody clicks in this test.
        "--disable-popup-blocking",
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
  blockPage = BLOCK_PAGE;

  constructor(browser, sessionId) {
    super();
    Object.assign(this, { browser, sessionId });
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

  /** The frame that shows an address beginning with `urlPrefix`, if there is one. It is from another website. */
  async frame(urlPrefix) {
    const target = await this.browser.target("iframe", urlPrefix);
    return target && unlessGone(this.browser.attach(target.targetId));
  }
}
