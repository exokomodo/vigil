import test from "node:test";
import assert from "node:assert/strict";

import { COPY_REFUSED, copyText } from "../dist/copy-text.js";

function browser(t, writeText) {
  const selected = [];
  const replace = (name, value) => {
    const before = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => (before ? Object.defineProperty(globalThis, name, before) : delete globalThis[name]));
  };
  replace("navigator", { clipboard: writeText && { writeText } });
  replace("getSelection", () => ({ selectAllChildren: (el) => selected.push(el) }));
  return selected;
}

const source = { textContent: "mod_kim" };

test("the text is copied, and the page says so", async (t) => {
  const copied = [];
  const said = [];
  const selected = browser(t, async (text) => void copied.push(text));
  assert.equal(await copyText(source, "Copied the ID.", (...words) => said.push(words)), true);
  assert.deepEqual(copied, ["mod_kim"]);
  assert.deepEqual(said, [["Copied the ID."]]);
  assert.deepEqual(selected, []);
});

test("a browser that refuses, or has no clipboard, leaves the text selected and an error", async (t) => {
  for (const writeText of [() => Promise.reject(new Error("refused")), undefined]) {
    const said = [];
    const selected = browser(t, writeText);
    assert.equal(await copyText(source, "Copied the ID.", (...words) => said.push(words)), false);
    assert.deepEqual(said, [[COPY_REFUSED, true]]);
    assert.deepEqual(selected, [source]);
  }
});
