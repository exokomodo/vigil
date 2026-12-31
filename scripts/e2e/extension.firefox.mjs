// Drives Firefox through Marionette, its own protocol for tests: JSON after its length, over TCP.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { connect } from "node:net";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { Page, until, untilStarted } from "./extension.shared.mjs";

const { BROWSER, EXTENSION, SETTINGS_DIR, WORK } = process.env;
const { id: EXTENSION_ID } = JSON.parse(await readFile(join(EXTENSION, "manifest.json"), "utf8"))
  .browser_specific_settings.gecko;
// Firefox gives an extension another address in each profile, unless the profile has one already.
const EXTENSION_UUID = "5d0a4a1e-3f0c-4d53-9d55-6c1c7e0b1f00";
const BLOCK_PAGE = `moz-extension://${EXTENSION_UUID}/blocked.html`;

async function writeSettings(settings, helper) {
  await mkdir(join(SETTINGS_DIR, "managed-storage"), { recursive: true });
  const settingsFile = join(SETTINGS_DIR, "managed-storage", `${EXTENSION_ID}.json`);
  if (settings) {
    const manifest = { name: EXTENSION_ID, description: "Test", type: "storage", data: settings };
    await writeFile(settingsFile, JSON.stringify(manifest));
  } else {
    await rm(settingsFile, { force: true });
  }
  await mkdir(join(SETTINGS_DIR, "native-messaging-hosts"), { recursive: true });
  await writeFile(
    join(SETTINGS_DIR, "native-messaging-hosts", `${helper.name}.json`),
    JSON.stringify({ ...helper, allowed_extensions: [EXTENSION_ID] }),
  );
}

/**
 * A browser whose extension has `settings` as its managed settings, if any, and may start `helper`. Without a `helper`,
 * the files for both are there already. Every name leads to `port`, or without one to where the system finds it.
 */
export class Browser {
  static async start(settings, helper, port) {
    if (helper) await writeSettings(settings, helper);
    const browser = new Browser();
    browser.profile = await mkdtemp(join(WORK, "profile-"));
    const prefs = {
      "marionette.port": 0,
      "extensions.webextensions.uuids": JSON.stringify({ [EXTENSION_ID]: EXTENSION_UUID }),
      ...(port && { "network.proxy.type": 1, "network.proxy.http": "127.0.0.1", "network.proxy.http_port": port }),
      // The web server of the test has no certificates.
      "dom.security.https_first": false,
      // Nobody clicks in this test.
      "dom.disable_open_during_load": false,
    };
    const lines = Object.entries(prefs).map((pref) => `user_pref(${pref.map((part) => JSON.stringify(part))});\n`);
    await writeFile(join(browser.profile, "user.js"), lines.join(""));
    browser.log = "";
    browser.process = spawn(
      BROWSER,
      ["--headless", "--no-remote", "--profile", browser.profile, "--marionette", "--remote-allow-system-access"],
      {
        stdio: ["ignore", "ignore", "pipe"],
        // This and the last option, for older versions, let the test stop the background script.
        env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
      },
    );
    browser.exited = new Promise((resolve) => browser.process.once("close", resolve));
    browser.process.stderr.on("data", (chunk) => (browser.log += chunk));
    browser.socket = await untilStarted(browser, async () => {
      const text = await readFile(join(browser.profile, "MarionetteActivePort"), "utf8").catch(() => "");
      return text !== "" && connectTo(Number(text));
    });
    browser.listen();
    // Pages that are blocked never finish loading, so opening one does not wait for that.
    await browser.send("WebDriver:NewSession", { capabilities: { alwaysMatch: { pageLoadStrategy: "none" } } });
    await browser.send("Addon:Install", { path: EXTENSION, temporary: true });
    await until("the extension runs", () => browser.backgroundRuns());
    return browser;
  }

  listen() {
    this.calls = new Map();
    let received = Buffer.alloc(0);
    this.socket.on("data", (chunk) => {
      received = Buffer.concat([received, chunk]);
      for (;;) {
        const colon = received.indexOf(":");
        const end = colon + 1 + Number(received.subarray(0, colon));
        if (colon < 0 || received.length < end) return;
        const message = JSON.parse(received.subarray(colon + 1, end));
        received = received.subarray(end);
        // The first one says which version it speaks.
        if (!Array.isArray(message)) continue;
        const [, id, error, result] = message;
        const call = this.calls.get(id);
        this.calls.delete(id);
        if (error) call?.reject(new Error(`${error.error}: ${error.message}`));
        else call?.resolve(result);
      }
    });
  }

  send(command, params = {}) {
    const id = (this.nextId = (this.nextId ?? 0) + 1);
    const message = JSON.stringify([0, id, command, params]);
    this.socket.write(`${Buffer.byteLength(message)}:${message}`);
    return new Promise((resolve, reject) => this.calls.set(id, { resolve, reject }));
  }

  /** Runs `script` in the browser itself, with the `extension`. */
  async inBrowser(script) {
    await this.send("Marionette:SetContext", { value: "chrome" });
    try {
      const { value } = await this.send("WebDriver:ExecuteScript", {
        script: `const { extension } = WebExtensionPolicy.getByID(arguments[0]); ${script}`,
        args: [EXTENSION_ID],
      });
      return value;
    } finally {
      await this.send("Marionette:SetContext", { value: "content" });
    }
  }

  backgroundState() {
    return this.inBrowser("return extension.backgroundState;");
  }

  async backgroundRuns() {
    return (await this.backgroundState()) === "running";
  }

  /** Stops the background script, as the browser does when it is idle. */
  async stopBackground() {
    // Firefox does not count it as idle while the extension is connected to its helper. This stops it even so.
    const options = "{ disableResetIdleForTest: true }";
    // A late event of the page before starts it again, so it may have to be stopped more than once.
    await until("the background script has stopped", async () => {
      const state = await this.backgroundState();
      if (state === "running") {
        await this.inBrowser(`return extension.terminateBackground(${options}).then(() => true);`);
      }
      // It can also be starting.
      return state === "stopped";
    });
  }

  async open(url) {
    const { handle } = await this.send("WebDriver:NewWindow", { type: "tab", focus: true });
    await this.send("WebDriver:SwitchToWindow", { handle });
    await this.send("WebDriver:Navigate", { url }).catch((error) => {
      // The daemon can refuse the name before the extension puts the block page there. What the tab shows in the end is
      // for the check to say.
      if (!error.message.includes("about:neterror?e=dnsNotFound")) throw error;
    });
    return new FirefoxPage(this, handle);
  }

  /** The tab that `action` opens. */
  async openedBy(action) {
    const tabs = () => this.send("WebDriver:GetWindowHandles");
    const before = await tabs();
    await action();
    const handle = await until("a new tab", async () => (await tabs()).find((tab) => !before.includes(tab)));
    return new FirefoxPage(this, handle);
  }

  async stop() {
    this.socket.destroy();
    this.process.kill();
    await this.exited;
    await rm(this.profile, { recursive: true, force: true });
  }
}

export const OWN_CHECKS = {
  async "the background script stays stopped while nobody uses the computer"(browser) {
    const seconds = `Cc["@mozilla.org/widget/useridleservice;1"].getService(Ci.nsIUserIdleService).idleTime / 1000`;
    // The extension counts the user as away after a minute. Nobody types in this test, so most of it is over.
    await until("the user is away", async () => (await browser.inBrowser(`return ${seconds};`)) > 61, 70_000);
    await browser.stopBackground();
    await browser.inBrowser(`
      extension.startsInTest = 0;
      extension.on("background-script-started", () => (extension.startsInTest += 1));
      return true;`);
    const end = Date.now() + 5_000;
    while (Date.now() < end) {
      await browser.stopBackground();
      await sleep(100);
    }
    // The alarm of each minute may start it, and once more if it was stopped before it knew that the user is away.
    const starts = await browser.inBrowser("return extension.startsInTest;");
    assert.ok(starts <= 2, `it was started ${starts} times in 5 seconds`);
  },
};

function connectTo(port) {
  return new Promise((resolve) => {
    const socket = connect(port, "127.0.0.1", () => resolve(socket));
    socket.on("error", () => resolve(null));
  });
}

class FirefoxPage extends Page {
  blockPage = BLOCK_PAGE;

  constructor(browser, handle, isFrame = false) {
    super();
    Object.assign(this, { browser, handle, isFrame });
  }

  /** The value of an expression in the page, or undefined while the page is being replaced. */
  async eval(expression) {
    const { browser, handle } = this;
    try {
      await browser.send("WebDriver:SwitchToWindow", { handle });
      await browser.send("WebDriver:SwitchToFrame", { id: null });
      if (this.isFrame) {
        const { value } = await browser.send("WebDriver:FindElement", { using: "css selector", value: "iframe" });
        await browser.send("WebDriver:SwitchToFrame", { element: Object.values(value)[0] });
      }
      const script = `return (${expression});`;
      return (await browser.send("WebDriver:ExecuteScript", { script, args: [] })).value;
    } catch {
      return undefined;
    }
  }

  /** What the page looks like, as a PNG in Base64. */
  async screenshot() {
    await this.browser.send("WebDriver:SwitchToWindow", { handle: this.handle });
    return (await this.browser.send("WebDriver:TakeScreenshot", { full: false })).value;
  }

  /** Presses the element as a person does, and not as a script. */
  async press(selector) {
    await this.browser.send("WebDriver:SwitchToWindow", { handle: this.handle });
    const { value } = await this.browser.send("WebDriver:FindElement", { using: "css selector", value: selector });
    await this.browser.send("WebDriver:ElementClick", { id: Object.values(value)[0] });
  }

  /** Presses "Tab" or "Escape" as a person does. */
  async pressKey(key) {
    await this.browser.send("WebDriver:SwitchToWindow", { handle: this.handle });
    // How WebDriver writes these keys.
    const value = { Tab: "\uE004", Escape: "\uE00C" }[key];
    const actions = ["keyDown", "keyUp"].map((type) => ({ type, value }));
    await this.browser.send("WebDriver:PerformActions", { actions: [{ type: "key", id: "keys", actions }] });
  }

  /** The frame of this page, if it shows an address beginning with `urlPrefix`. */
  async frame(urlPrefix) {
    const frame = new FirefoxPage(this.browser, this.handle, true);
    return (await frame.eval("location.href"))?.startsWith(urlPrefix) ? frame : undefined;
  }
}
