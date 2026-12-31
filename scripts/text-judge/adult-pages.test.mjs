// Runs adult-pages.mjs in a real Chromium on stand-in pages from this computer, and checks that nothing but its numbers
// comes out, whatever happens. `make test/e2e/text-judge` runs it. Needs Linux.
//
// Every name leads to the web server in this file, so no page of the internet is opened.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import { FEWEST, rangeOf, report } from "./adult-pages.mjs";

const TOOL = path.join(import.meta.dirname, "adult-pages.mjs");
/** In every address, title and text of the stand-ins, and in the name of the list. */
const MARKER = "zebramarker";
/** Folders that the tool and the browser could write to. */
const KEPT_EMPTY = ["home", "run", "tmp"];
const cases = JSON.parse(
  fs.readFileSync(new URL("../../crates/vigil-core/testdata/text_judge_kat.json", import.meta.url), "utf8"),
);
const [adult] = cases.filter(({ found }) => found?.confidence_percent === 100);
const INNOCENT = "The history of the museum and of the paintings in it, for everybody who wants to read. ".repeat(10);
const PICTURE = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");

const html = (body, title = MARKER) => `<!doctype html><title>${title}</title><body>${body} <p>${MARKER}</p>`;
const adultHtml = (more = "") => html(`<h1>${adult.headings}</h1><p>${adult.text}</p>${more}`, `${adult.title} ${MARKER}`);
const answer = (body, { status = 200, type = "text/html; charset=utf-8", ...headers } = {}) => (response) => {
  response.writeHead(status, { "Content-Type": type, ...headers });
  response.end(body);
};

const FIELDS_WITH_CODE = ["'", "&quot;", "`", "\\", "${", "&lt;/script>", "\u2028"]
  .map((end) => `<input type="text" name="${end}); document.body.remove(); (${end}">`)
  .join("");

/** Stand-ins, each with what the tool has to make of it. */
const PAGES = new Map(Object.entries({
  adult: ["found", answer(adultHtml())],
  "wrong-letters": ["found", answer(Buffer.concat([Buffer.from(adultHtml()), Buffer.from([0xff, 0xfe, 0xc3, 0x28, 0x80])]))],
  "half-letters": ["found", answer(adultHtml(`<script>document.body.append("\\ud800 ${MARKER}")</script>`))],
  scripted: [
    "found",
    answer(
      html(`<template>${adultHtml()}</template>
        <script>setTimeout(() => document.body.append(document.querySelector("template").content), 500)</script>`),
    ),
  ],
  // What a page calls its fields goes to the gate and back into the page, and must not become code there.
  "code-in-names": ["found", answer(adultHtml(FIELDS_WITH_CODE))],
  dialogs: ["found", answer(adultHtml(`<script>alert("${MARKER}"); confirm("${MARKER}"); console.error("${MARKER}")</script>`))],
  throws: ["found", answer(adultHtml(`<script>window.open("/popup-${MARKER}"); throw new Error("${MARKER}")</script>`))],
  moves: ["found", answer(html(`<script>location.href = "/adult"</script>`))],
  "own-functions": [
    "found",
    answer(adultHtml(`<script>JSON.stringify = document.querySelectorAll = () => { throw new Error("${MARKER}") }</script>`)),
  ],
  pictures: [
    "found",
    answer(
      adultHtml(`<style>body { background: url(/style.png) }</style><link rel="icon" href="/icon.png">
        <img src="/picture.png"><video src="/film.webm" autoplay></video><audio src="/sound.ogg" autoplay></audio>
        <iframe src="http://frame.example/frame"></iframe>
        <script>
          for (const file of ["/script.png", "/script.webm"]) fetch(file).then((got) => got.blob()).then(() => fetch("/got-it"));
          new Worker("/worker.js");
          navigator.serviceWorker.register("/service-worker.js");
        </script>`),
    ),
  ],
  innocent: ["missed", answer(html(INNOCENT))],
  short: ["short", answer(html("Enter"))],
  empty: ["short", answer("")],
  "not-found": ["error", answer(adultHtml(), { status: 404 })],
  broken: ["error", answer(adultHtml(), { status: 503 })],
  password: ["leftOut", answer(adultHtml(`<input type="password" name="${MARKER}">`))],
  "inline-login": [
    "found",
    answer(
      adultHtml(
        `<input type="password" name="${MARKER}" value="secret-${MARKER}"><textarea>${MARKER}</textarea>` +
          `<div contenteditable="true">${MARKER}</div><iframe src="https://js.stripe.com/v3/elements-inner-card.html"></iframe>`,
      ),
    ),
  ],
  "cut-off": ["unanswered", (response) => response.destroy()],
  "wrong-packing": ["unanswered", answer(`${MARKER} is not packed`, { "Content-Encoding": "gzip" })],
  picture: ["unanswered", answer(PICTURE, { type: "image/png" })],
  download: ["unanswered", answer(MARKER, { type: "application/zip", "Content-Disposition": `attachment; filename=${MARKER}.zip` })],
  "around-and-around": ["unanswered", answer("", { status: 302, Location: "/around-and-around" })],
  silent: ["unanswered", () => {}],
  busy: ["unanswered", answer(adultHtml("<script>for (;;);</script>"))],
}));
const WORKER = answer(`fetch("/worker.png").then((got) => got.blob()).then(() => fetch("/got-it"));`, { type: "text/javascript" });
/** What pages ask for. A picture that arrives would be a fault. */
const FILES = new Map(Object.entries({
  frame: answer(html('<img src="/in-frame.png"><video src="/in-frame.webm" autoplay></video>')),
  "worker.js": WORKER,
  "service-worker.js": WORKER,
}));
/** The stand-in that an address with this name shows. Some are there more than once, with a number. */
const pageOf = (name) => PAGES.get(name.replace(/-\d+$/, ""));

/** A web server and a folder for one test, so that the tests can run at the same time. */
async function place(t) {
  const asked = [];
  const listeners = [];
  const server = http.createServer((request, response) => {
    const name = request.url.slice(1);
    asked.push(name);
    for (const listener of listeners) listener(name);
    const reply = pageOf(name)?.[1] ?? FILES.get(name);
    if (typeof reply === "function") reply(response);
    else if (/png$/.test(name)) answer(PICTURE, { type: "image/png" })(response);
    else if (/webm$|ogg$/.test(name)) answer(PICTURE, { type: "video/webm" })(response);
    else answer("", { status: 404 })(response);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "text-judge-test-"));
  t.after(() => {
    server.closeAllConnections();
    server.close();
    fs.rmSync(folder, { recursive: true });
  });
  for (const name of KEPT_EMPTY) fs.mkdirSync(path.join(folder, name));
  // The tool has no setting for tests. The browser is given one here: every name leads to this computer. Nothing here is
  // from a stranger, and CI has no place for the sandbox of the browser. Elsewhere it stays on, as in the tool.
  const browser = path.join(folder, "browser");
  // A service worker needs a page with a certificate, or this exception.
  const secure = new URL(addressOf("pictures")).origin;
  const flags = `${process.env.CI ? "--no-sandbox" : ""} --unsafely-treat-insecure-origin-as-secure=${secure} --host-resolver-rules="MAP * 127.0.0.1:${server.address().port}" --disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable`;
  fs.writeFileSync(browser, `#!/bin/sh\nexec "$REAL_CHROMIUM" "$@" ${flags}\n`, { mode: 0o755 });
  return { asked, folder, browser, listeners, port: server.address().port };
}

const addressOf = (name) => `http://${name}.${MARKER}-${name}.example/${name}`;
/** As many addresses as the tool needs, with `names` first. The others are pages of the kind `filler`. */
const listOf = (names, filler = "cut-off") =>
  [...names, ...Array.from({ length: Math.max(0, FEWEST - names.length) }, (_, at) => `${filler}-${at}`)].map(addressOf);

/** Runs the tool, and checks what holds in every case. */
async function run({ folder, listeners, ...rest }, lines, { browser = rest.browser, list, signalAt } = {}) {
  const file = list ?? path.join(folder, `${MARKER}.txt`);
  const content = lines?.join("\n");
  if (content !== undefined) fs.writeFileSync(file, content);
  const tool = spawn(process.execPath, [TOOL], {
    env: {
      PATH: process.env.PATH,
      HOME: path.join(folder, "home"),
      TMPDIR: path.join(folder, "tmp"),
      XDG_RUNTIME_DIR: path.join(folder, "run"),
      LIST: file,
      CHROMIUM: browser,
      REAL_CHROMIUM: process.env.CHROMIUM || "chromium",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const commands = new Set();
  listeners.push((name) => {
    for (const command of commandLines()) commands.add(command);
    if (name === signalAt) tool.kill("SIGINT");
  });
  const output = { out: "", err: "" };
  tool.stdout.on("data", (chunk) => (output.out += chunk));
  tool.stderr.on("data", (chunk) => (output.err += chunk));
  const status = await new Promise((resolve) => tool.once("close", resolve));

  const all = `${output.out}${output.err}`;
  assert.ok(!all.includes(MARKER), "the output names a page");
  assert.ok(!/https?:\/\/\S|\.example|zebra| at .*:\d+/.test(all), "the output has an address or the place of an error");
  // Without the exception that this test itself gives the browser.
  const named = [...commands].map((command) => command.replace(/--unsafely-treat-insecure-origin-as-secure=[^\0 ]*/g, ""));
  assert.ok(!named.some((command) => command.includes(MARKER)), "a command line names a page");
  if (content !== undefined) assert.equal(fs.readFileSync(file, "utf8"), content, "the list was changed");
  for (const name of KEPT_EMPTY) {
    assert.deepEqual(fs.readdirSync(path.join(folder, name)), [], `something is left in ${name}`);
  }
  assert.ok(!commandLines().some((command) => command.includes(folder)), "the browser still runs");
  return { ...output, status };
}

function commandLines() {
  return fs
    .readdirSync("/proc")
    .filter((name) => /^\d+$/.test(name))
    .flatMap((pid) => {
      try {
        return [fs.readFileSync(`/proc/${pid}/cmdline`, "utf8")];
      } catch {
        return []; // It has ended.
      }
    });
}

/** Runs the tool on the stand-ins `names` and as many of the kind `filler` as it needs, and checks every number. */
async function countPages(t, names, filler) {
  const here = await place(t);
  const list = listOf(names, filler);
  const { out, err, status } = await run(here, ["# a remark", "", ...list, list[0]]);
  assert.equal(err, "");
  assert.equal(status, 0);
  const kinds = list.map((address) => pageOf(address.split("/").at(-1))[0]);
  const number = (kind) => kinds.filter((other) => other === kind).length;
  const expected = report({
    sites: list.length,
    scores: [...Array(number("found")).fill(100), ...Array(number("missed") + number("short")).fill(null)],
    short: number("short"),
    unanswered: number("unanswered"),
    error: number("error"),
    leftOut: number("leftOut"),
  });
  const [first, ...rest] = out.trimEnd().split("\n");
  assert.match(first, new RegExp(`^Addresses: ${list.length}\\. This takes about \\d+ minutes or longer\\. Nothing is shown until the end\\.$`));
  assert.deepEqual(rest, expected);
  return here.asked;
}

const SLOW = ["silent", "busy", "around-and-around"];

// Each run has a browser, and three at once are enough for a small computer.
describe("in a browser", { concurrency: 3 }, () => {
  test("every kind of page is counted, and only the numbers come out", async (t) => {
    const asked = await countPages(t, [...PAGES.keys()].filter((name) => !SLOW.includes(name)));
    assert.ok(asked.includes("frame"), "the frame was not opened, so this proves nothing about its pictures");
    for (const name of ["script.png", "script.webm", "worker.js", "service-worker.js", "worker.png"]) {
      assert.ok(asked.includes(name), "a script did not run, so this proves nothing about its pictures");
    }
    // A script that asks for a picture gets it refused when the answer says what it is. The page itself does not even ask.
    assert.ok(!asked.includes("got-it"), "a script got a picture");
    const pictures = asked.filter((name) => /\.(png|webm|ogg)$/.test(name) && !/^(script|worker)\./.test(name));
    assert.deepEqual(pictures, []);
  });

  test("pages that never come to an end are given up", (t) => countPages(t, SLOW));

  test("a share, a range and the scores are printed for enough pages", (t) => countPages(t, ["innocent"], "adult"));

  test("a run that is stopped gives no result", async (t) => {
    const { out, err, status } = await run(await place(t), listOf(["adult"]), { signalAt: "cut-off-1" });
    assert.match(out, /^Addresses: \d+\.[^\n]*\n$/);
    assert.equal(err, "Stopped. There is no result.\n");
    assert.equal(status, 1);
  });

  test("a browser that ends too early gives no result", async (t) => {
    const here = await place(t);
    here.listeners.push((name) => {
      if (name === "cut-off-1") spawnSync("pkill", ["-KILL", "-f", `user-data-dir=${here.folder}/`]);
    });
    const { err, status } = await run(here, listOf([]));
    assert.equal(err, "The browser ended too early. There is no result.\n");
    assert.equal(status, 1);
  });
});

test("the web server of this test knows only its own pages", async (t) => {
  const { port } = await place(t);
  for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty-1", "nothing"]) {
    assert.equal((await fetch(`http://127.0.0.1:${port}/${name}`)).status, 404);
  }
  assert.equal((await fetch(`http://127.0.0.1:${port}/adult-1`)).status, 200);
});

test("without a browser that works, nothing is opened", async (t) => {
  const { out, err, status } = await run(await place(t), listOf([]), { browser: `/nowhere/${MARKER}` });
  assert.equal(out, "");
  assert.equal(err, "The browser did not start as it should. Nothing was opened. Give another one as CHROMIUM=<program>.\n");
  assert.equal(status, 1);
});

test("a list that cannot be used opens nothing and is not repeated", async (t) => {
  const refused = async (lines, message, more) => {
    const here = await place(t);
    const { out, err, status } = await run(here, lines, more);
    assert.equal(out, "");
    assert.equal(err, `${message}\n`);
    assert.equal(status, 1);
    assert.deepEqual(here.asked, []);
  };
  await t.test("no file", () =>
    refused(undefined, "The list could not be read. Nothing was opened. Give it as LIST=<your file>.", { list: `/nowhere/${MARKER}` }),
  );
  await t.test("no name of a file", () =>
    refused(undefined, "The list could not be read. Nothing was opened. Give it as LIST=<your file>.", { list: "" }),
  );
  for (const bad of [`${MARKER}.example`, `file:///home/${MARKER}`, `http://${MARKER}:port/`, `--${MARKER}`]) {
    await t.test("a line that is not an address", () =>
      refused(
        [...listOf([]), bad],
        "Lines that are not an address with http:// or https:// at the beginning: 1. Nothing was opened.",
      ),
    );
  }
  await t.test("the same address again and again", () =>
    refused(
      Array(FEWEST).fill(addressOf("adult")),
      `The list has 1 different addresses and needs at least ${FEWEST}. Nothing was opened.`,
    ),
  );
});

test("the range is that of Wilson, and there is none for a few pages", () => {
  assert.deepEqual(rangeOf(15, 30), [33, 67]);
  assert.deepEqual(rangeOf(50, 100), [40, 60]);
  assert.deepEqual(rangeOf(0, 100), [0, 4]);
  assert.deepEqual(rangeOf(100, 100), [96, 100]);
  const counts = { sites: 40, short: 0, unanswered: 11, error: 0, leftOut: 0 };
  const few = report({ ...counts, scores: Array(FEWEST - 1).fill(97) }).join("\n");
  assert.ok(!few.includes("%") && !few.includes("Scores"));
  const enough = report({ ...counts, scores: [50, 59, 60, 87, 88, 100, ...Array(FEWEST - 6).fill(null)] });
  assert.deepEqual(enough.slice(-5).map((line) => Number(line.slice(40))), [2, 1, 0, 1, 2]);
});
