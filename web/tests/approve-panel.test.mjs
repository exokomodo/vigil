import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import { approvePanel, pauseToSign, takeFile } from "../dist/approve-panel.js";

/** As much of an element as the panel uses. */
class StandInElement {
  children = [];
  listeners = new Map();
  attributes = new Map();
  value = "";
  own = "";
  constructor(tag) {
    this.tag = tag;
  }
  get textContent() {
    return this.own + this.children.map((child) => (typeof child === "string" ? child : child.textContent)).join("");
  }
  set textContent(text) {
    this.own = text;
    this.children = [];
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.own = "";
    this.children = children;
  }
  setAttribute(name, value) {
    this.attributes.set(name, value);
  }
  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }
  removeAttribute(name) {
    this.attributes.delete(name);
  }
  addEventListener(name, listener) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), listener]);
  }
  fire(name) {
    for (const listener of this.listeners.get(name) ?? []) listener({});
  }
  all(tag) {
    const inside = this.children.filter((child) => typeof child !== "string").flatMap((child) => child.all(tag));
    return this.tag === tag ? [this, ...inside] : inside;
  }
}

const KEY_ID = "modkey_0123456789abcdef";
const PAUSE = {
  id: "req_1",
  device_id: "dev_laptop",
  requested_scope: "pause_filtering",
  requested_ttl_s: 900,
  user_reason: "The printer",
};
const settled = () => new Promise((resolve) => setImmediate(resolve));

async function panelFor(t, asked, { keyId } = { keyId: KEY_ID }) {
  globalThis.document = { createElement: (tag) => new StandInElement(tag) };
  t.after(() => delete globalThis.document);
  const calls = [];
  const page = {
    confirm: () => true,
    request: async (path, init) => calls.push(["request", path, init]),
    setStatus: (message, isError) => calls.push(["status", message, isError]),
    reload: async (notice) => calls.push(["reload", notice]),
  };
  const panel = approvePanel(asked, "mod_1", page, () => {}, Promise.resolve(keyId));
  await settled();
  const [file] = panel.all("input");
  const choose = async (text) => {
    file.files = [{ size: text.length, text: async () => text }];
    file.fire("change");
    await settled();
  };
  const approve = async () => {
    panel.all("button").find((button) => button.textContent === "Approve With This Grant").fire("click");
    await settled();
  };
  return { panel, calls, choose, approve, grant: panel.all("textarea")[0] };
}

function signedPause(device_id = PAUSE.device_id) {
  return {
    payload_jcs: JSON.stringify({
      grant_id: "grt_1",
      device_id,
      scope: { type: "pause_filtering" },
      expires_at: Math.floor(Date.now() / 1000) + 600,
    }),
    moderator_key_id: KEY_ID,
    signature_ed25519: randomBytes(64).toString("base64url"),
  };
}

test("only a pause of a length that the page can sign leads to that page", () => {
  assert.equal(pauseToSign(PAUSE), 900);
  assert.equal(pauseToSign({ ...PAUSE, requested_ttl_s: 1200 }), null);
  assert.equal(pauseToSign({ ...PAUSE, requested_scope: "allow_domain:forum.example.com" }), null);
});

test("a pause can be signed on the page, and the command stays below", async (t) => {
  const { panel } = await panelFor(t, PAUSE);
  const [link] = panel.all("a");
  assert.equal(link.href, `/pause-sign#dev_laptop/900/mod_1/${KEY_ID}`);
  assert.equal(link.rel, "noopener");
  const [own] = panel.all("details");
  assert.ok(!own.open);
  assert.match(own.textContent, /Whoever runs this server controls the page.*vigilctl sign-grant/);
  assert.match(panel.textContent, /Never paste the key here/);
});

test("without the ID of the key there is no link, and the command is open", async (t) => {
  for (const keyId of [null, undefined]) {
    const { panel } = await panelFor(t, PAUSE, { keyId });
    assert.equal(panel.all("a").length, 0);
    assert.equal(panel.all("details")[0].open, true);
    assert.match(panel.textContent, /could not be looked up/);
  }
});

test("a site has the command only", async (t) => {
  const { panel } = await panelFor(t, { ...PAUSE, requested_scope: "allow_domain:forum.example.com" });
  assert.equal(panel.all("a").length + panel.all("input").length + panel.all("details").length, 0);
  assert.match(panel.textContent, /vigilctl sign-grant/);
  assert.equal(panel.getAttribute("aria-label"), "Approve forum.example.com");
});

test("a chosen file approves the request", async (t) => {
  const { calls, choose, approve } = await panelFor(t, PAUSE);
  const envelope = signedPause();
  await choose(JSON.stringify(envelope));
  await approve();
  assert.equal(calls[0][1], "/api/v1/mod/requests/req_1/resolve");
  assert.deepEqual(JSON.parse(calls[0][2].body), { approve: true, grant_envelope: envelope });
  assert.match(calls[1][1], /^Approved the request for pause filtering until /);
});

test("a file that does not fit is refused, and one with a key is dropped without repeating it", async (t) => {
  const { calls, choose, approve, grant } = await panelFor(t, PAUSE);
  await approve();
  await choose(JSON.stringify(signedPause("dev_other")));
  await approve();
  await choose("  ");
  const key = randomBytes(32).toString("base64url");
  await choose(key);
  assert.equal(grant.value, "");
  assert.deepEqual(calls.map(([name]) => name), ["status", "status", "status", "status"]);
  assert.match(calls[0][1], /Choose the file with the signed pause/);
  assert.match(calls[1][1], /another device/);
  assert.match(calls[2][1], /not a signed pause/);
  assert.match(calls[3][1], /private key/);
  assert.ok(!calls.some(([, message]) => message.includes(key)));
});

test("a pasted pause approves the request too, and its box is not folded away", async (t) => {
  const { panel, calls, approve, grant } = await panelFor(t, PAUSE);
  assert.equal(panel.all("details")[0].all("textarea").length, 0);
  assert.match(panel.textContent, /What is in this box counts/);
  const envelope = signedPause();
  grant.value = JSON.stringify(envelope);
  grant.fire("input");
  await approve();
  assert.deepEqual(JSON.parse(calls[0][2].body), { approve: true, grant_envelope: envelope });
});

test("of a file and a pasted text the later one counts, and the other is gone", async () => {
  const file = new StandInElement("input");
  const box = new StandInElement("textarea");
  const said = [];
  const words = { unreadable: "unreadable", private_key: "a private key" };
  const taken = takeFile(file, box, words, { setStatus: (...message) => said.push(message) });
  const choose = (text) => {
    file.value = "chosen.json";
    file.files = [{ size: text.length, text: async () => text }];
    file.fire("change");
  };
  const paste = (text) => {
    box.value = text;
    box.fire("input");
  };
  paste("{pasted}");
  choose("{chosen}");
  await taken.ready();
  assert.equal(box.value, "{chosen}");
  paste("{pasted again}");
  assert.deepEqual([box.value, file.value], ["{pasted again}", ""]);
  // A file that is still being read does not replace what came after it.
  choose("{slow}");
  paste("{newest}");
  await taken.ready();
  assert.equal(box.value, "{newest}");
  assert.deepEqual(said, []);

  const key = randomBytes(32).toString("base64url");
  paste(key);
  assert.deepEqual([box.value, file.value], ["", ""]);
  choose(key);
  await taken.ready();
  assert.deepEqual([box.value, file.value], ["", ""]);
  assert.deepEqual(said, [["a private key", true], ["a private key", true]]);
});
