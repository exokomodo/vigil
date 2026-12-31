import test from "node:test";
import assert from "node:assert/strict";

import { COPY_REFUSED } from "../dist/copy-text.js";
import { offerSigned } from "../dist/signing-page.js";

const SIGNED = { payload_jcs: "{}", signature_ed25519: "x" };

/** As much of a browser as the part that offers a signed text uses. */
function offer(t, writeText) {
  const replace = (name, value) => {
    const before = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => (before ? Object.defineProperty(globalThis, name, before) : delete globalThis[name]));
  };
  const made = [];
  replace("document", {
    createElement: (tag) => {
      const el = {
        tag,
        append() {},
        setAttribute() {},
        getAttribute: () => null,
        removeAttribute() {},
        addEventListener: (_, listener) => (el.click = listener),
      };
      made.push(el);
      return el;
    },
  });
  const selected = [];
  replace("navigator", { clipboard: { writeText } });
  replace("getSelection", () => ({ selectAllChildren: (el) => selected.push(el) }));
  offerSigned({ replaceChildren() {} }, "Save", "signed.json", SIGNED);
  const find = (tag) => made.find((el) => el.tag === tag);
  return { selected, text: find("pre"), link: find("a"), shown: find("details"), said: find("p"), copy: find("button") };
}

test("the copied text is the one in the file, and the page says beside the button that it was copied", async (t) => {
  const copied = [];
  const { copy, link, said, shown } = offer(t, async (text) => void copied.push(text));
  copy.click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(copied, [JSON.stringify(SIGNED)]);
  assert.equal(link.href, `data:application/json,${encodeURIComponent(copied[0])}`);
  assert.match(said.textContent, /^Copied\./);
  assert.ok(!shown.open);
});

test("if the browser refuses, the text is shown and selected", async (t) => {
  const { copy, said, selected, shown, text } = offer(t, () => Promise.reject(new Error("refused")));
  copy.click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(said.textContent, COPY_REFUSED);
  assert.deepEqual(selected, [text]);
  assert.equal(shown.open, true);
});
