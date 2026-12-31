// A Chromium that forgets everything, for adult-pages.mjs. It gets each page without its pictures, and reads it through
// the gate of the extension.
//
// Nothing here may print or keep an address, or put one in an error. What the browser itself says is not read at all,
// because it names pages. Addresses go to it through a pipe and never in its command line, which every account can see.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { mayRead } from "../../browser-ext/dist/page-gate.js";
import { MAX_CHARS } from "../../browser-ext/dist/text-judge.js";

/** How long the browser may take for one answer, and a page to load. */
const ANSWER_MS = 20_000;
/** The first start reads the whole browser from the disk. */
const START_MS = 60_000;
/** How long the processes of a killed browser may take to end. */
const END_MS = 10_000;
/** A page may build itself with scripts after it has loaded. */
const SETTLE_MS = 2_000;
/** A page that changes while the gate decides is not read, as in the extension, which looks again later. */
const LOOKS = 3;
/** What the gate knows if an ally signed rules and added no sites. */
const RULES = { excluded_sites: [] };

const FLAGS = [
  "--headless=new",
  "--remote-debugging-pipe",
  "--blink-settings=imagesEnabled=false",
  "--mute-audio",
  "--no-first-run",
  "--no-default-browser-check",
  "--no-pings",
  "--disable-background-networking",
  "--disable-breakpad",
  "--disable-component-update",
  "--disable-crash-reporter",
  "--disable-domain-reliability",
  "--disable-extensions",
  "--disable-gpu",
  "--disable-sync",
];
/** Safe Browsing would ask Google about parts of the hash of an address. */
const PREFERENCES = { safebrowsing: { enabled: false }, search: { suggest_enabled: false } };

// These functions run in a world of their own in the page, like the script of an extension, so that the page cannot change
// what they do. What comes from a page goes to them only as an argument, and never into their code.
const pageReader = fs
  .readFileSync(new URL("../../browser-ext/dist/page-reader.js", import.meta.url), "utf8")
  .replace(/^export /gm, "");
const DESCRIBE = `function () {
  ${pageReader}
  return JSON.stringify(describePage(document));
}`;
/** The title, the headings and the visible text, if the page is still the one that was `asked` about. */
const READ_IF_STILL = `function (asked, most) {
  ${pageReader}
  const cut = (text) => text.slice(0, most);
  return readIfAllowed(document, async (page) => JSON.stringify(page) === asked, () => ({
    title: cut(document.title),
    headings: cut([...document.querySelectorAll("h1, h2, h3")].map((heading) => heading.innerText).join("\\n")),
    text: cut(document.body?.innerText ?? ""),
  }));
}`;
const STATUS = 'function () { return performance.getEntriesByType("navigation")[0].responseStatus; }';
const STATE = "function () { return document.readyState; }";

export class ThrowawayBrowser {
  #calls = new Map();
  #sessions = new Map();
  #nextId = 0;
  /** Whether the browser has ended, or never began. */
  isGone = false;

  /** Starts `program`. Whoever calls this has to call `remove` in the end, also if this fails. */
  async start(program) {
    // In memory, where there is a place for that.
    this.folder = fs.mkdtempSync(path.join(process.env.XDG_RUNTIME_DIR || os.tmpdir(), "page-measurement-"));
    const profile = path.join(this.folder, "profile");
    fs.mkdirSync(path.join(profile, "Default"), { recursive: true });
    fs.writeFileSync(path.join(profile, "Default/Preferences"), JSON.stringify(PREFERENCES));
    // The shell makes sure that a crash leaves no copy of the memory behind.
    this.process = spawn("/bin/sh", ["-c", 'ulimit -c 0 && exec "$0" "$@"', program, ...FLAGS, `--user-data-dir=${profile}`], {
      stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
      // Its own group, so that everything it started can be ended.
      detached: true,
      env: {
        ...process.env,
        HOME: this.folder,
        TMPDIR: this.folder,
        XDG_CACHE_HOME: this.folder,
        XDG_CONFIG_HOME: this.folder,
        XDG_DATA_HOME: this.folder,
        XDG_RUNTIME_DIR: this.folder,
      },
    });
    this.exited = new Promise((resolve) => {
      this.process.once("error", resolve);
      this.process.once("exit", resolve);
    }).then(() => this.#end());
    const [, , , toBrowser, fromBrowser] = this.process.stdio;
    this.pipe = toBrowser;
    toBrowser.on("error", () => this.#end());
    fromBrowser.on("error", () => this.#end());
    let rest = [];
    fromBrowser.on("data", (chunk) => {
      let from = 0;
      for (let end = chunk.indexOf(0); end >= 0; end = chunk.indexOf(0, from)) {
        this.#receive(JSON.parse(Buffer.concat([...rest, chunk.subarray(from, end)]).toString("utf8")));
        rest = [];
        from = end + 1;
      }
      rest.push(chunk.subarray(from));
    });
    // Everything that a page opens or starts waits until pictures are off for it.
    await this.#send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, undefined, START_MS);
    await this.#checkReader();
    // A browser that is shut in, such as a snap, may put its files where nobody here would delete them.
    if (fs.readdirSync(profile).length < 2) throw new Error("the browser does not use its folder");
  }

  /**
   * What the extension could read at `url`: `{ page }`, or `{ why }` with `unanswered`, `error` for an answer that is an
   * error, or `left_out` for a page that the extension leaves out.
   */
  async look(url) {
    let context;
    try {
      context = (await this.#send("Target.createBrowserContext")).browserContextId;
      return await this.#lookIn(context, url);
    } catch {
      return { why: "unanswered" };
    } finally {
      // With it go the cookies and whatever the page stored, which were only in memory.
      if (context) await this.#send("Target.disposeBrowserContext", { browserContextId: context }).catch(() => {});
    }
  }

  /** Ends the browser and deletes its folder. Whether that worked. */
  async remove() {
    let isEnded = true;
    if (this.process?.pid) {
      try {
        process.kill(-this.process.pid, "SIGKILL");
      } catch {
        // It has ended.
      }
      await this.exited;
      isEnded = await this.#isGroupGone();
    }
    if (!this.folder) return isEnded;
    try {
      fs.rmSync(this.folder, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    } catch {
      return false;
    }
    return isEnded && !fs.existsSync(this.folder);
  }

  /** Whether everything that the browser started has ended too. A killed process needs a moment for that. */
  async #isGroupGone() {
    const deadline = Date.now() + END_MS;
    while (Date.now() < deadline) {
      try {
        process.kill(-this.process.pid, 0);
      } catch (error) {
        return error.code === "ESRCH";
      }
      await sleep(20);
    }
    return false;
  }

  /** Fails if the page script does not work, which would otherwise look like pages that cannot be read. */
  async #checkReader() {
    const { targetId, sessionId } = await this.#open(undefined);
    const { frameTree } = await this.#send("Page.getFrameTree", {}, sessionId);
    const asked = await this.#call(sessionId, frameTree.frame.id, DESCRIBE);
    const page = await this.#call(sessionId, frameTree.frame.id, READ_IF_STILL, asked, 2 * MAX_CHARS);
    if (page?.text !== "") throw new Error("the page script does not work");
    await this.#send("Target.closeTarget", { targetId });
  }

  async #open(browserContextId) {
    const { targetId } = await this.#send("Target.createTarget", { url: "about:blank", browserContextId });
    const sessionId = await this.#sessions.get(targetId);
    if (!sessionId) throw new Error("no session");
    return { targetId, sessionId };
  }

  async #lookIn(browserContextId, url) {
    await this.#send("Browser.setDownloadBehavior", { behavior: "deny", browserContextId });
    const { targetId, sessionId } = await this.#open(browserContextId);
    await this.#send("Page.enable", {}, sessionId);
    const deadline = Date.now() + ANSWER_MS;
    const { errorText } = await this.#send("Page.navigate", { url }, sessionId);
    if (errorText) return { why: "unanswered" };
    let state;
    while ((state = await this.#stateOf(sessionId)) !== "complete" && Date.now() < deadline) await sleep(250);
    // Without its end a page has only a part of its text. One that waits for something else can be read.
    if (state !== "complete" && state !== "interactive") return { why: "unanswered" };
    if (await this.#isError(sessionId)) return { why: "error" };
    await sleep(SETTLE_MS);
    let result;
    for (let look = 0; look < LOOKS && !result?.page; look += 1) {
      if (look > 0) await sleep(500);
      result = await this.#read(targetId, sessionId);
    }
    return result;
  }

  async #read(targetId, sessionId) {
    const { frame } = (await this.#send("Page.getFrameTree", {}, sessionId)).frameTree;
    const { targetInfo } = await this.#send("Target.getTargetInfo", { targetId });
    // The page may have moved on to another one.
    if (await this.#isError(sessionId)) return { why: "error" };
    const asked = await this.#call(sessionId, frame.id, DESCRIBE);
    if (!mayRead(JSON.parse(asked), { url: frame.url, tab: { url: targetInfo.url } }, RULES)) return { why: "left_out" };
    const page = await this.#call(sessionId, frame.id, READ_IF_STILL, asked, 2 * MAX_CHARS);
    return page ? { page } : { why: "unanswered" };
  }

  async #isError(sessionId) {
    const { frame } = (await this.#send("Page.getFrameTree", {}, sessionId)).frameTree;
    return (await this.#call(sessionId, frame.id, STATUS)) >= 400;
  }

  /** `undefined` while one page takes the place of another. */
  async #stateOf(sessionId) {
    const { frameTree } = await this.#send("Page.getFrameTree", {}, sessionId);
    return this.#call(sessionId, frameTree.frame.id, STATE).catch((error) => {
      if (error.message === "no answer in time") throw error;
    });
  }

  /** What `code`, a function of this file, returns in the page for `values`. */
  async #call(sessionId, frameId, code, ...values) {
    const { executionContextId } = await this.#send("Page.createIsolatedWorld", { frameId, worldName: "reader" }, sessionId);
    const answer = await this.#send(
      "Runtime.callFunctionOn",
      {
        functionDeclaration: code,
        arguments: values.map((value) => ({ value })),
        executionContextId,
        returnByValue: true,
        awaitPromise: true,
      },
      sessionId,
    );
    if (answer.exceptionDetails) throw new Error("the page script failed");
    return answer.result.value;
  }

  /** The errors have a fixed text, because those of the browser may name the page. */
  #send(method, params = {}, sessionId = undefined, limit = ANSWER_MS) {
    if (this.isGone) return Promise.reject(new Error("the browser has ended"));
    const id = (this.#nextId += 1);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.#answer(id, new Error("no answer in time")), limit);
      this.#calls.set(id, { resolve, reject, timer });
      this.pipe.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  #answer(id, error, result) {
    const call = this.#calls.get(id);
    if (!call) return;
    this.#calls.delete(id);
    clearTimeout(call.timer);
    if (error) call.reject(error);
    else call.resolve(result);
  }

  #receive({ id, method, params, sessionId, error, result }) {
    if (id !== undefined) this.#answer(id, error && new Error("the browser refused"), result);
    else if (method === "Target.attachedToTarget") this.#attached(params);
    else if (method === "Fetch.requestPaused") this.#decide(params, sessionId);
    else if (method === "Page.javascriptDialogOpening") {
      this.#send("Page.handleJavaScriptDialog", { accept: false }, sessionId).catch(() => {});
    }
  }

  #attached({ sessionId, targetInfo: { targetId, type, openerId } }) {
    // A window that a page opened.
    if (type === "page" && openerId) {
      this.#send("Target.closeTarget", { targetId }).catch(() => {});
      return;
    }
    // If this fails, whatever it is goes on waiting and loads nothing.
    this.#sessions.set(targetId, this.#withoutPictures(sessionId, type).catch(() => undefined));
  }

  async #withoutPictures(sessionId, type) {
    // The requests of a worker of one page are those of the page.
    if (type !== "worker") {
      const patterns = [{ resourceType: "Image" }, { resourceType: "Media" }, { urlPattern: "*", requestStage: "Response" }];
      await this.#send("Fetch.enable", { patterns }, sessionId);
    }
    const settings = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
    if (type === "page" || type === "iframe") await this.#send("Target.setAutoAttach", settings, sessionId);
    await this.#send("Runtime.runIfWaitingForDebugger", {}, sessionId);
    return sessionId;
  }

  /** Refuses pictures, film and sound, also those that a script gets, before their content is loaded. */
  #decide({ requestId, resourceType, responseHeaders = [] }, sessionId) {
    const isPicture =
      ["Image", "Media"].includes(resourceType) ||
      responseHeaders.some(({ name, value }) => /^content-type$/i.test(name) && /^\s*(image|video|audio)\//i.test(value));
    const [method, more] = isPicture ? ["Fetch.failRequest", { errorReason: "BlockedByClient" }] : ["Fetch.continueRequest", {}];
    this.#send(method, { requestId, ...more }, sessionId).catch(() => {});
  }

  #end() {
    this.isGone = true;
    for (const id of [...this.#calls.keys()]) this.#answer(id, new Error("the browser has ended"));
  }
}
