import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  USUAL_DAYS,
  exitWaitText,
  readExitWait,
  readSoloExit,
  readTypedDays,
  soloExitText,
  withExitWait,
  withSoloExit,
} from "../dist/exit-wait.js";
import { setupExitWaitEditor } from "../dist/exit-wait-editor.js";
import { canonical } from "../dist/limit-rules.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const PAGE = read("../dist/index.html");
const POLICY = {
  policy_id: "pol_old",
  policy_version: 7,
  user_id: "usr_sam",
  not_before: 0,
  expires_at: Math.floor(Date.now() / 1000) + 3600,
  later: { nested: [1.5, null] },
};

test("the limits are those of vigil-core", () => {
  const source = read("../../crates/vigil-core/src/solo_exit.rs");
  const limit = (name) => Number(source.match(new RegExp(`const ${name}_EXIT_WAIT_DAYS: u64 = (\\d+);`))[1]);
  const [least, most] = [limit("MIN"), limit("MAX")];
  assert.equal(USUAL_DAYS, least);
  assert.deepEqual([least - 1, least, most, most + 1].map(readExitWait), [undefined, least, most, undefined]);
});

test("only whole days within the limits are read, and nothing means not set", () => {
  for (const none of [undefined, null]) assert.equal(readExitWait(none), null);
  for (const wrong of [0, -14, 14.5, NaN, Infinity, "14", true, [], {}]) assert.equal(readExitWait(wrong), undefined);
  assert.equal(readTypedDays(" 21 "), 21);
  assert.equal(readTypedDays("365"), 365);
  for (const typed of ["", "0", "13", "366", "-14", "14.5", "2e1", "0x14", "never"]) {
    assert.equal(readTypedDays(typed), undefined, typed);
  }
});

test("solo-exit config validates combinations and refuses contradictions", () => {
  assert.equal(readSoloExit({}), null);
  assert.deepEqual(readSoloExit({ solo_exit_enabled: false }), {
    enabled: false,
    days: 14,
    withoutServer: false,
  });
  assert.deepEqual(readSoloExit({ exit_wait_days: 90, solo_exit_without_server: true }), {
    enabled: true,
    days: 90,
    withoutServer: true,
  });
  assert.equal(readSoloExit({ solo_exit_enabled: false, solo_exit_without_server: true }), undefined);
  assert.equal(readSoloExit({ solo_exit_enabled: "no" }), undefined);
  assert.equal(readSoloExit({ solo_exit_without_server: 1 }), undefined);
});

test("every text says that it has no effect yet, or that the value is refused", () => {
  assert.equal(exitWaitText(undefined), null);
  assert.match(exitWaitText(14), /: 14 days\. This has no effect yet, because nobody can leave/);
  assert.match(exitWaitText(0), /never counts fewer than 14 days/);
  assert.match(soloExitText({ solo_exit_enabled: false }), /disabled \(two-key release only\)\. This has no effect yet/);
  assert.match(
    soloExitText({ exit_wait_days: 90, solo_exit_without_server: true }),
    /: 90 days\. Leaving without the server after 30 days offline is allowed\. This has no effect yet/
  );
  assert.match(
    soloExitText({ solo_exit_enabled: false, solo_exit_without_server: true }),
    /cannot be enabled when leaving alone is disabled/
  );
});

test("only the solo-exit settings change, and defaults take the settings out", () => {
  assert.deepEqual(withExitWait(POLICY, 30), { ...POLICY, exit_wait_days: 30 });
  assert.deepEqual(withExitWait({ ...POLICY, exit_wait_days: 30 }, 14), POLICY);
  assert.deepEqual(withSoloExit(POLICY, { enabled: false, days: 90, withoutServer: false }), {
    ...POLICY,
    solo_exit_enabled: false,
  });
  assert.deepEqual(withSoloExit(POLICY, { enabled: true, days: 90, withoutServer: true }), {
    ...POLICY,
    exit_wait_days: 90,
    solo_exit_without_server: true,
  });
  assert.deepEqual(
    withSoloExit(
      { ...POLICY, exit_wait_days: 90, solo_exit_enabled: false, solo_exit_without_server: true },
      { enabled: true, days: 14, withoutServer: false }
    ),
    POLICY
  );
});

/** As much of an element as the form uses. */
class StandInElement {
  textContent = "";
  value = "";
  checked = false;
  hidden = false;
  disabled = false;
  children = [];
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
  const form = setupExitWaitEditor({ request, setStatus: () => {} });
  form.show("mod_1", [{ id: "usr_sam", display_name: "Sam", role: "primary" }], []);
  const open = async (more) => {
    const text = JSON.stringify({
      payload_jcs: canonical({ ...POLICY, ...more }),
      moderator_key_id: `modkey_${"a".repeat(16)}`,
      signature_ed25519: "b".repeat(86),
    });
    byId("exit-wait-file").files = [{ name: "rules.json", size: text.length, text: async () => text }];
    byId("exit-wait-file").listeners.change();
    await new Promise((done) => setTimeout(done, 5));
  };
  return { byId, form, open, sent };
}

test("the form changes solo-exit wait from 14 to 365 days, disabling, and without-server opt-in", async (t) => {
  const { byId, form, open, sent } = editor(t);
  const problem = () => byId("exit-wait-problem").textContent;
  await open({});
  assert.match(byId("exit-wait-now").shown(), /the usual 14 days/);
  assert.equal(byId("exit-wait-enabled").checked, true);
  assert.equal(byId("exit-wait-days").value, "14");
  assert.equal(byId("exit-wait-without-server").checked, false);
  await form.submit();
  assert.match(problem(), /nothing to sign/);
  for (const days of ["0", "13", "366", ""]) {
    byId("exit-wait-days").value = days;
    byId("exit-wait-form").listeners.input();
    assert.equal(problem(), "");
    await form.submit();
    assert.match(problem(), /from 14 to 365/);
    assert.equal(StandInElement.focused, byId("exit-wait-days"));
    assert.equal(byId("exit-wait-days").attributes["aria-invalid"], "true");
  }
  assert.deepEqual(sent, []);

  byId("exit-wait-days").value = "90";
  byId("exit-wait-without-server").checked = true;
  await form.submit();
  const [[path, policy]] = sent;
  assert.equal(path, "/api/v1/mod/policies/compare");
  assert.deepEqual(policy, {
    ...POLICY,
    policy_id: policy.policy_id,
    policy_version: 8,
    exit_wait_days: 90,
    solo_exit_without_server: true,
  });
  assert.match(byId("exit-wait-result").shown(), /Sign the New Rules/);
  byId("exit-wait-form").listeners.input();
  assert.equal(byId("exit-wait-result").shown().trim(), "");

  // Disabling solo exit disables the other inputs and clears without-server.
  byId("exit-wait-enabled").checked = false;
  byId("exit-wait-enabled").listeners.change();
  assert.equal(byId("exit-wait-days").disabled, true);
  assert.equal(byId("exit-wait-without-server").disabled, true);
  assert.equal(byId("exit-wait-without-server").checked, false);
  await form.submit();
  assert.deepEqual(sent[1][1], {
    ...POLICY,
    policy_id: sent[1][1].policy_id,
    policy_version: 8,
    solo_exit_enabled: false,
  });
});

test("the usual settings take fields out, and invalid settings keep the form closed", async (t) => {
  const { byId, form, open, sent } = editor(t);
  await open({ exit_wait_days: 21 });
  assert.match(byId("exit-wait-now").shown(), /21 days\. This has no effect yet/);
  assert.equal(byId("exit-wait-form").hidden, false);
  byId("exit-wait-days").value = "14";
  await form.submit();
  assert.ok(!("exit_wait_days" in sent[0][1]));

  await open({ exit_wait_days: 13 });
  assert.match(byId("exit-wait-now").shown(), /cannot be edited here/);
  assert.equal(byId("exit-wait-form").hidden, true);
  await form.submit();
  assert.equal(sent.length, 1);

  await open({ solo_exit_enabled: false, solo_exit_without_server: true });
  assert.match(byId("exit-wait-now").shown(), /cannot be edited here/);
  assert.equal(byId("exit-wait-form").hidden, true);
});

test("the form says that nobody can leave alone yet", () => {
  const card = PAGE.split("<h2>Wait Before Leaving Alone</h2>")[1].split('<div class="card">')[0];
  assert.match(card, /<strong>This has no effect yet\.<\/strong> Nobody can leave Vigil alone so far/);
});
