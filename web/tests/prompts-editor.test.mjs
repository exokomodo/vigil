import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { canonical } from "../dist/limit-rules.js";
import {
  PROMPTS,
  USUAL,
  hasUnknownWords,
  isSame,
  neverGentler,
  promptText,
  readPrompts,
  readTypedPrompts,
  typedPrompts,
  unknownPrompts,
  withPrompts,
} from "../dist/prompt-rules.js";
import { setupPromptsEditor } from "../dist/prompts-editor.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const CASES = JSON.parse(read("../../crates/vigil-core/testdata/interrupts_kat.json"));
const PAGE = read("../dist/index.html");
const IN_AN_HOUR = Math.floor(Date.now() / 1000) + 3600;
const POLICY = {
  policy_id: "pol_old",
  policy_version: 7,
  user_id: "usr_sam",
  not_before: 0,
  expires_at: IN_AN_HOUR,
  later: { nested: [1.5, null] },
};
const OWN = { steps: ["pause", "delay"], window_minutes: 45, delay_seconds: 90 };

test("the section is read and refused as vigil-core does", () => {
  for (const [name, { section, prompts, window_minutes, delay_seconds, words, adult_pages }] of Object.entries(CASES.accepted)) {
    const said = readPrompts(section);
    assert.notEqual(said, undefined, name);
    if (section === null) assert.equal(said, null);
    const { steps, windowMinutes, delaySeconds, adultPages } = said ?? USUAL;
    assert.deepEqual([windowMinutes, delaySeconds, adultPages], [window_minutes, delay_seconds, adult_pages], name);
    // A device uses the kind words for those that it does not know, and this page shows them as they are.
    if (!hasUnknownWords(said ?? USUAL)) assert.equal((said ?? USUAL).words, words, name);
    else assert.equal(words, "kind", name);
    if (unknownPrompts({ steps }).length === 0) assert.deepEqual(typedPrompts(said ?? USUAL).steps, prompts, name);
  }
  for (const [name, section] of Object.entries(CASES.refused)) assert.equal(readPrompts(section), undefined, name);
});

test("the words name each prompt, and one that is not known as such", () => {
  assert.match(promptText(USUAL), /: pause, then delay, then reach your ally, then block\. After 30 minutes .* waits 60 seconds\. Words/);
  const few = promptText({ ...USUAL, steps: ["pause", "constructor"], windowMinutes: 5, delaySeconds: 10 });
  assert.match(few, /: pause, then "constructor", which this version of Vigil does not know\. The last one stays/);
  assert.doesNotMatch(few, /A delay waits/);
  assert.match(promptText(USUAL), /Words on the page: kind\. Pages that label themselves as adult always have the first words/);
  assert.match(promptText(USUAL), /only for searches on the explicit, gambling and alcohol lists\. What/);
  const adult = promptText({ ...USUAL, words: "direct", adultPages: true });
  assert.match(adult, /Words on the page: direct\. Pages that label themselves as adult go through these prompts too, and offer to ask/);
  assert.match(adult, /alcohol lists, and for pages that label themselves as adult\. What is blocked stays blocked\.$/);
  assert.match(promptText({ ...USUAL, words: "gentle" }), /Words on the page: "gentle", which this version of Vigil does not know\./);
});

test("a value outside the bounds and an order that gets gentler are refused", () => {
  const typed = typedPrompts(USUAL);
  const field = (changes) => readTypedPrompts({ ...typed, ...changes }).field;
  assert.deepEqual(readTypedPrompts(typed), { prompts: USUAL });
  for (const windowMinutes of ["", "4", "1441", "30.5", "-30", "1e2", "0x20"]) assert.equal(field({ windowMinutes }), "windowMinutes");
  for (const delaySeconds of ["", "9", "301", "a minute"]) assert.equal(field({ delaySeconds }), "delaySeconds");
  for (const steps of [["block", "pause", "block", "block"], ["pause"], ["pause", "pause", "pause", "breathe"]]) {
    assert.equal(field({ steps }), "steps");
  }
  for (const words of ["", "gentle", "Direct"]) assert.equal(field({ words }), "words");
  for (const adultPages of ["on", undefined]) assert.equal(field({ adultPages }), "adultPages");
  assert.deepEqual(readTypedPrompts({ ...typed, words: "direct", adultPages: true }), {
    prompts: { ...USUAL, words: "direct", adultPages: true },
  });
  assert.deepEqual(neverGentler(["delay", "pause", "block", "ally_prompt"]), ["delay", "delay", "block", "block"]);
});

test("only the prompts change, and as usual takes the section out", () => {
  const policy = { ...POLICY, interrupts: { ...OWN, later: true } };
  assert.deepEqual(withPrompts(policy, null), POLICY);
  assert.deepEqual(withPrompts(policy, USUAL), {
    ...POLICY,
    interrupts: { steps: [...PROMPTS], window_minutes: 30, delay_seconds: 60, later: true },
  });
  assert.deepEqual(withPrompts({ ...POLICY, interrupts: null }, USUAL).interrupts, withPrompts(POLICY, USUAL).interrupts);
  assert.ok(isSame(readPrompts({ steps: ["pause"] }), readPrompts({ steps: ["pause", "pause"] })));
  assert.ok(!isSame(readPrompts({}), readPrompts({ delay_seconds: 61 })));
  assert.ok(isSame(readPrompts({}), readPrompts({ words: "kind", adult_pages: false })));
  assert.ok(!isSame(readPrompts({}), readPrompts({ words: "direct" })));
  assert.ok(!isSame(readPrompts({}), readPrompts({ adult_pages: true })));
});

test("the words and adult pages are written only where they are not as usual", () => {
  const usual = { steps: [...PROMPTS], window_minutes: 30, delay_seconds: 60, later: true };
  const policy = { ...POLICY, interrupts: { ...OWN, later: true, words: "direct", adult_pages: true } };
  assert.deepEqual(withPrompts(policy, USUAL).interrupts, usual);
  assert.deepEqual(withPrompts(policy, { ...USUAL, words: "direct", adultPages: true }).interrupts, {
    ...usual,
    words: "direct",
    adult_pages: true,
  });
  assert.deepEqual(readPrompts({ words: null, adult_pages: null }), USUAL);
  for (const section of [{ words: 1 }, { words: ["direct"] }, { adult_pages: "true" }]) {
    assert.equal(readPrompts(section), undefined, JSON.stringify(section));
  }
});

/** As much of an element as the form uses. */
class StandInElement {
  textContent = "";
  value = "";
  hidden = false;
  disabled = false;
  children = [];
  options = PROMPTS.map((value) => ({ value, disabled: false }));
  listeners = {};
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  attributes = {};
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  focus() {
    StandInElement.focused = this;
  }
  shown() {
    return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
}

function editor(t) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandInElement());
    return elements.get(id);
  };
  globalThis.document = { getElementById: byId, createElement: () => new StandInElement() };
  t.after(() => delete globalThis.document);
  const sent = [];
  const request = async (path, { body }) => {
    sent.push([path, JSON.parse(body).policy]);
    const comparison = { device_ids: [], not_in_use_device_ids: [], version: 7, is_outdated: false, changes: [], not_compared: [] };
    return { comparisons: [comparison], other_key_device_ids: [] };
  };
  const form = setupPromptsEditor({ request, setStatus: () => {} });
  form.show("mod_1", [{ id: "usr_sam", display_name: "Sam", role: "primary" }], []);
  const open = async (interrupts) => {
    const text = JSON.stringify({
      payload_jcs: canonical(interrupts === undefined ? POLICY : { ...POLICY, interrupts }),
      moderator_key_id: `modkey_${"a".repeat(16)}`,
      signature_ed25519: "b".repeat(86),
    });
    byId("prompts-file").files = [{ name: "rules.json", size: text.length, text: async () => text }];
    byId("prompts-file").listeners.change();
    await new Promise((done) => setTimeout(done, 5));
  };
  return { byId, form, open, sent };
}

test("a prompt that this page does not know is shown and never replaced", async (t) => {
  const { byId, form, open, sent } = editor(t);
  await open({ steps: ["pause", "breathe"] });
  assert.match(byId("prompts-now").shown(), /"breathe", which this version of Vigil does not know[^]*cannot be edited here/);
  assert.equal(byId("prompts-form").hidden, true);
  await open({ steps: ["block", "pause"] });
  assert.match(byId("prompts-now").shown(), /not ones that Vigil accepts[^]*cannot be edited here/);
  assert.equal(byId("prompts-form").hidden, true);
  await form.submit();
  assert.deepEqual(sent, []);
});

test("words that this page does not know are shown and never replaced", async (t) => {
  const { byId, form, open, sent } = editor(t);
  await open({ words: "gentle" });
  assert.match(byId("prompts-now").shown(), /"gentle", which this version of Vigil does not know[^]*kind ones instead[^]*cannot be edited here/);
  assert.equal(byId("prompts-form").hidden, true);
  await form.submit();
  assert.deepEqual(sent, []);
});

test("the form sets the words and whether adult pages go through the prompts", async (t) => {
  const { byId, form, open, sent } = editor(t);
  await open(OWN);
  assert.deepEqual([byId("prompts-words").value, byId("prompts-adult").checked], ["kind", false]);
  byId("prompts-words").value = "direct";
  byId("prompts-adult").checked = true;
  byId("prompts-form").listeners.input();
  await form.submit();
  assert.deepEqual(sent[0][1].interrupts, {
    ...OWN,
    steps: ["pause", "delay", "delay", "delay"],
    words: "direct",
    adult_pages: true,
  });
  await open({ ...OWN, words: "direct", adult_pages: true });
  assert.deepEqual([byId("prompts-words").value, byId("prompts-adult").checked], ["direct", true]);
  assert.match(byId("prompts-now").shown(), /Words on the page: direct\. Pages that label themselves as adult go through/);
});

test("the form changes the file and only offers what is as firm as the time before", async (t) => {
  const { byId, form, open, sent } = editor(t);
  const problem = () => byId("prompts-problem").textContent;
  await open(undefined);
  assert.match(byId("prompts-now").shown(), /as usual/);
  assert.equal(byId("prompts-own").hidden, true);
  await form.submit();
  assert.match(problem(), /nothing to sign/);

  byId("prompts-how").value = "own";
  byId("prompts-first").value = "ally_prompt";
  byId("prompts-form").listeners.input();
  assert.equal(problem(), "");
  assert.equal(byId("prompts-own").hidden, false);
  assert.equal(byId("prompts-second").value, "ally_prompt");
  assert.deepEqual(byId("prompts-second").options.map(({ disabled }) => disabled), [true, true, false, false]);
  assert.ok(byId("prompts-first").options.every(({ disabled }) => !disabled));

  byId("prompts-delay").value = "5";
  await form.submit();
  assert.match(problem(), /from 10 to 300/);
  assert.equal(StandInElement.focused, byId("prompts-delay"));
  assert.equal(byId("prompts-delay").attributes["aria-invalid"], "true");
  assert.deepEqual(sent, []);

  byId("prompts-delay").value = "20";
  await form.submit();
  const [[path, policy]] = sent;
  assert.equal(path, "/api/v1/mod/policies/compare");
  assert.deepEqual(policy, {
    ...POLICY,
    policy_id: policy.policy_id,
    policy_version: 8,
    interrupts: { steps: ["ally_prompt", "ally_prompt", "ally_prompt", "block"], window_minutes: 30, delay_seconds: 20 },
  });
  assert.match(byId("prompts-result").shown(), /Sign the New Rules/);
  byId("prompts-form").listeners.input();
  assert.equal(byId("prompts-result").shown().trim(), "");
});

test("as usual takes the section out of a file that has one", async (t) => {
  const { byId, form, open, sent } = editor(t);
  await open(OWN);
  assert.equal(byId("prompts-how").value, "own");
  assert.equal(byId("prompts-later").value, "delay");
  assert.equal(byId("prompts-window").value, "45");
  await form.submit();
  assert.match(byId("prompts-problem").textContent, /nothing to sign/);
  byId("prompts-how").value = "usual";
  await form.submit();
  assert.ok(!("interrupts" in sent[0][1]));
  form.clear();
  assert.equal(byId("prompts-form").hidden, true);
  assert.equal(byId("prompts-now").shown().trim(), "");
});

test("the form says who follows the prompts, and has each of them for each time", () => {
  const card = PAGE.split("<h2>Prompts for Blocked Searches</h2>")[1].split('<div class="card">')[0];
  assert.match(card, /What is blocked stays blocked, whatever you choose\.<\/strong> Only Vigil's browser extension .* connected to Vigil on Linux, .* explicit, gambling and alcohol lists, and for pages that label themselves as adult if you choose that/);
  for (const prompt of PROMPTS) assert.equal(card.split(`<option value="${prompt}">`).length, 5);
  for (const words of ["kind", "direct"]) assert.equal(card.split(`<option value="${words}">`).length, 2);
  assert.match(card, /<label>Pages that label themselves as adult go through these prompts too[^<]*<input id="prompts-adult"[^>]*type="checkbox">/);
  assert.match(card, /Both block the same, and you hear of the same/);
});
