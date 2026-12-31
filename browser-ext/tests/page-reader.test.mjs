// Zero-dependency Node.js unit tests that pages which content analysis leaves out are not read (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { mayRead } from "../dist/page-gate.js";
import { describePage, readIfAllowed, readPageText } from "../dist/page-reader.js";

const examples = JSON.parse(
  fs.readFileSync(new URL("../../crates/vigil-core/testdata/page_exclusions_kat.json", import.meta.url), "utf8"),
);
const FINE = "https://news.example.com/a";
const LOGIN = "https://news.example.com/login";
const NO_SITES = { excluded_sites: [] };

/** Whatever holds text or what somebody typed. Asking a page for it before the answer fails the test. */
const CONTENT = ["textContent", "innerText", "innerHTML", "outerHTML", "value", "title", "alt", "placeholder", "body", "cookie"];

function withoutContent(part) {
  for (const key of CONTENT) {
    Object.defineProperty(part, key, { get: () => assert.fail(`${key} was read`) });
  }
  return part;
}

/** `shown` is `null` in a browser that cannot say. */
function element(localName, { shown = true, attributes = {}, ...more } = {}) {
  return withoutContent({
    localName,
    getAttribute(key) {
      assert.ok(["autocomplete", "name", "id"].includes(key), `the attribute ${key} was read`);
      return attributes[key] ?? null;
    },
    checkVisibility: shown === null ? undefined : () => shown,
    contentDocument: null,
    shadowRoot: null,
    ...more,
  });
}

const input = ({ kind = "text", autocomplete, name, shown = true }) =>
  element("input", { type: kind, shown, attributes: { autocomplete, name } });
const frame = ({ url, shown = true, inside = null }) => element("iframe", { src: url, shown, contentDocument: inside });
const rootOf = (elements) => ({ querySelectorAll: () => elements });
const documentAt = (URL, elements = []) => withoutContent({ URL, ...rootOf(elements) });

/** Whether the text of `page` was read, with the gate behind it as the browser would ask it. */
async function wasRead(page, rules = NO_SITES, asker = { url: page.URL, tab: { url: page.URL } }) {
  let reads = 0;
  const ask = async (described) => mayRead(JSON.parse(JSON.stringify(described)), asker, rules);
  const found = await readIfAllowed(page, ask, () => ++reads);
  assert.equal(found, reads === 0 ? null : 1);
  return reads === 1;
}

test("each shared example is read only if the rule says so", async () => {
  let known = 0;
  let read = 0;
  for (const { url, found, excluded_sites = [], fields = [], frames = [] } of examples) {
    const rules = { excluded_sites };
    const what = JSON.stringify({ url, excluded_sites, fields, frames });
    if (!fields || !frames) {
      assert.equal(mayRead({ url, fields, frames }, { url, tab: { url } }, rules), false, what);
      continue;
    }
    known++;
    const parts = [
      ...fields.map((field) => input({ shown: null, ...field })),
      ...frames.map((one) => frame({ shown: null, ...one })),
    ];
    const isRead = await wasRead(documentAt(url, parts), rules);
    assert.equal(isRead, found === "may_analyse", what);
    if (isRead) read++;
  }
  assert.ok(known > 80);
  assert.ok(read > 5 && read < known);
});

test("a private field on a dedicated login page is found in frames and shadow roots, and counts only if it may be on the screen", async () => {
  const password = (shown) => input({ kind: "password", shown });
  const inFrame = (shown, isFrameShown) =>
    frame({ url: "about:srcdoc", shown: isFrameShown, inside: documentAt("about:srcdoc", [password(shown)]) });
  const inShadow = (shown) => element("login-box", { shadowRoot: rootOf([password(shown)]) });
  const inClosed = element("login-box", { openOrClosedShadowRoot: rootOf([password(true)]) });
  for (const part of [password(true), password(null), inFrame(true, true), inFrame(true, null), inShadow(true), inClosed]) {
    assert.equal(await wasRead(documentAt(LOGIN, [part])), false);
    // On an ordinary content page, embedded login/payment widgets do not exclude the whole page;
    // readPageText skips those fields and frames instead.
    assert.equal(await wasRead(documentAt(FINE, [part])), true);
  }
  for (const part of [password(false), inFrame(true, false), inFrame(false, true), inShadow(false)]) {
    assert.equal(await wasRead(documentAt(LOGIN, [part])), true);
  }
});

test("a closed shadow root is found in Chromium", async (t) => {
  class HTMLElement {}
  const box = Object.assign(new HTMLElement(), { localName: "login-box", getAttribute: () => null, shadowRoot: null });
  const inside = rootOf([input({ kind: "password" })]);
  Object.assign(globalThis, { HTMLElement, chrome: { dom: { openOrClosedShadowRoot: (el) => (el === box ? inside : null) } } });
  t.after(() => {
    delete globalThis.HTMLElement;
    delete globalThis.chrome;
  });
  assert.equal(await wasRead(documentAt(LOGIN, [box])), false);
  assert.equal(await wasRead(documentAt(FINE, [box])), true);
});

test("a page is not read without rules of an ally, or if their list is not known", async () => {
  assert.equal(await wasRead(documentAt(FINE)), true);
  assert.equal(await wasRead(documentAt(FINE), null), false);
  assert.equal(await wasRead(documentAt(FINE), { excluded_sites: null }), false);
  assert.equal(await wasRead(documentAt(FINE), { excluded_sites: ["example.com"] }), false);
});

test("the address that the browser knows and the one of the tab count too", async () => {
  const bank = "https://www.paypal.com/";
  for (const asker of [
    { url: bank, tab: { url: FINE } },
    { url: FINE, tab: { url: bank } },
    { url: FINE, tab: {} },
    { url: FINE },
    { tab: { url: FINE } },
  ]) {
    assert.equal(await wasRead(documentAt(FINE), NO_SITES, asker), false, JSON.stringify(asker));
  }
  assert.equal(await wasRead(documentAt(bank), NO_SITES, { url: FINE, tab: { url: FINE } }), false);
});

test("a page that changed while the gate decided is not read", async () => {
  const allow = async (change) => {
    change();
    return true;
  };
  const parts = [];
  const page = { URL: FINE, querySelectorAll: () => parts };
  const read = (change) => readIfAllowed(page, () => allow(change), () => "text");
  assert.equal(await read(() => {}), "text");
  assert.equal(await read(() => parts.push(input({ kind: "password" }))), null);
  assert.equal(await read(() => (page.URL = "https://www.paypal.com/")), null);
});

test("no answer, or another than yes, reads nothing", async () => {
  const never = () => assert.fail("the page was read");
  for (const answer of [undefined, null, false, "true", 1, {}]) {
    assert.equal(await readIfAllowed(documentAt(FINE), async () => answer, never), null);
  }
  const broken = () => Promise.reject(new Error("the background script is gone"));
  await assert.rejects(readIfAllowed(documentAt(FINE), broken, never), /gone/);
});

test("a description that is not one is refused", () => {
  const good = { url: FINE, fields: [], frames: [] };
  const asker = { url: FINE, tab: { url: FINE } };
  assert.equal(mayRead(good, asker, NO_SITES), true);
  const field = { kind: "text", autocomplete: "", name: "", shown: true };
  for (const bad of [
    undefined,
    null,
    "page",
    {},
    { ...good, url: 1 },
    { ...good, fields: undefined },
    { ...good, fields: { length: 0 } },
    { ...good, fields: [null] },
    { ...good, fields: [{ ...field, kind: undefined }] },
    { ...good, fields: [{ ...field, shown: undefined }] },
    { ...good, frames: undefined },
    { ...good, frames: [{ shown: true }] },
    { ...good, frames: [{ url: FINE, shown: "no" }] },
  ]) {
    assert.equal(mayRead(bad, asker, NO_SITES), false, JSON.stringify(bad));
  }
});

test("a description has the fields and frames of a page and nothing else of it", () => {
  const inside = documentAt("https://news.example.com/inner", [input({ name: "q" })]);
  const page = documentAt(FINE, [
    element("p"),
    element("select", { type: "select-one", attributes: { id: "country" } }),
    frame({ url: "https://ads.example.net/", shown: false }),
    frame({ url: "https://news.example.com/moved", inside }),
  ]);
  assert.deepEqual(describePage(page), {
    url: FINE,
    fields: [
      { kind: "select-one", autocomplete: "", name: "country", shown: true },
      { kind: "text", autocomplete: "", name: "q", shown: true },
    ],
    frames: [
      { url: "https://ads.example.net/", shown: false },
      { url: "https://news.example.com/inner", shown: true },
    ],
  });
});

test("readPageText skips form fields, contenteditable regions, embedded frames, scripts, and hidden elements", () => {
  const textNode = (nodeValue) => ({ nodeType: 3, nodeValue });
  const dom = (localName, children = [], { attrs = {}, shown = true, isContentEditable = false } = {}) => ({
    nodeType: 1,
    localName,
    isContentEditable,
    getAttribute: (key) => (key in attrs ? attrs[key] : null),
    checkVisibility: () => shown,
    childNodes: children.map((child) => (typeof child === "string" ? textNode(child) : child)),
    get value() {
      assert.fail("input value was read");
    },
    get contentDocument() {
      assert.fail("iframe contentDocument was read");
    },
  });

  const body = dom("body", [
    dom("h1", ["Public ", dom("span", ["Heading"])]),
    dom("p", ["Ordinary ", dom("b", ["article"]), " content."]),
    dom("input", ["secret-input"]),
    dom("textarea", ["secret-textarea"]),
    dom("select", [dom("option", ["Visa ending 4242"])]),
    dom("div", [dom("h2", ["Secret Editable Heading"]), "secret-draft-1"], { attrs: { contenteditable: "true" } }),
    dom("div", ["secret-draft-2"], { attrs: { contenteditable: "" } }),
    dom("div", ["secret-draft-3"], { attrs: { contenteditable: "plaintext-only" } }),
    dom("div", ["secret-draft-4"], { isContentEditable: true }),
    dom("div", [dom("h2", ["Visible Subheading"]), "Non-editable region."], { attrs: { contenteditable: "false" } }),
    dom("iframe", ["stripe-card-fallback"], { attrs: { src: "https://js.stripe.com/v3/elements-inner-card.html" } }),
    dom("frame", ["auth-frame"]),
    dom("object", ["payment-object"]),
    dom("embed", ["payment-embed"]),
    dom("script", ["const secret = 'nope';"]),
    dom("style", [".secret { color: red; }"]),
    dom("div", ["hidden-secret"], { shown: false }),
  ]);

  const result = readPageText({ title: "Example Page", body }, 20_000);
  assert.deepEqual(result, {
    title: "Example Page",
    headings: "Public Heading\nVisible Subheading",
    text: "Public Heading\nOrdinary article content.\nVisible Subheading\nNon-editable region.",
  });
  for (const forbidden of ["secret", "4242", "stripe", "auth-frame", "payment", "nope"]) {
    assert.ok(!JSON.stringify(result).toLowerCase().includes(forbidden), `leaked ${forbidden}`);
  }

  // Respects maxChars limit on title, headings, and text.
  const truncated = readPageText({ title: "1234567890", body }, 10);
  assert.equal(truncated.title, "1234567890");
  assert.ok(truncated.headings.length <= 10);
  assert.ok(truncated.text.length <= 10);
});
