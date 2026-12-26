import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { answerKeyCheck, holdersHtml, proofHtml, proveKeyCommand, startKeyCheck } from "../dist/key-checks.js";

const T0 = 1_797_600_000;
const SIGNATURE = "A".repeat(86);
const PROVEN = { key_id: "modkey_a", state: "proven", last_proven_at: T0, due_at: T0 + 90 * 86_400 };

function page(answer) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    request: async (path, init) => {
      calls.push([init?.method ?? "GET", path, init?.body && JSON.parse(init.body)]);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message, isError = false) => said.push([message, isError]),
  };
}

test("only a recent proof looks healthy", () => {
  const good = (proof) => proofHtml({ ...PROVEN, ...proof }).includes("badge-ok");
  assert.ok(good({}));
  assert.ok(!good({ state: "overdue" }));
  assert.ok(!good({ state: "never_checked", last_proven_at: null, due_at: null }));
  assert.ok(!good({ last_proven_at: null }), "proven without a time");
  assert.ok(!good({ state: "something new" }));
  assert.match(proofHtml({ ...PROVEN, state: "overdue" }), /Check-up overdue.*Last proven/);
  assert.match(proofHtml({ ...PROVEN, state: "never_checked", last_proven_at: null }), /Never checked/);
});

test("the list names holders and devices, and says what is not known", () => {
  const label = (id) => `<${id}>`;
  const holder = { ...PROVEN, display_name: "<b>Kim", device_ids: ["dev_1"] };
  const outsider = { ...PROVEN, state: "never_checked", last_proven_at: null, display_name: null, device_ids: [] };
  const html = holdersHtml({ holders: [holder, outsider], unknown_device_ids: ["dev_2"], requests: [] }, label);
  assert.ok(!html.includes("<b>") && !html.includes("<dev_"));
  assert.match(html, /&lt;b&gt;Kim[\s\S]*Helps to release: &lt;dev_1&gt;/);
  assert.match(html, /not one of the allies/);
  assert.match(html, /holders may be missing here: &lt;dev_2&gt;/);
  assert.match(holdersHtml({ holders: [], unknown_device_ids: [], requests: [] }, label), /No keys are known/);
});

test("a request is shown first, with what became of it", () => {
  const change = { device_id: "dev_1", asked_by: "<b>Kim", asked_at: T0, expires_at: T0 + 86_400 };
  const show = (state, action = "change_key_holders") =>
    holdersHtml(
      { holders: [{ ...PROVEN, display_name: "Lee", device_ids: [] }], unknown_device_ids: [], requests: [{ ...change, action, state }] },
      (id) => `<${id}>`
    );
  const waiting = show("waiting");
  assert.match(waiting, /^<p><span class="badge badge-warn">Change requested.*&lt;b&gt;Kim asked on.*&lt;dev_1&gt;.*until.*Lee/);
  assert.ok(!waiting.includes("<b>") && !waiting.includes("<dev_"));
  assert.match(show("signed"), /Change signed.*for the device to accept it/);
  assert.match(show("not_signed"), /Not enough people signed it in time/);
  assert.match(show("something new"), /badge-bad">Unknown/);

  assert.match(show("waiting", "unenroll"), /badge-warn">Release requested.*to release &lt;dev_1&gt;, so that.*until/);
  assert.match(show("signed", "unenroll"), /Release signed.*for the device to accept it/);
  assert.match(show("not_signed", "unenroll"), /Release not signed.*nothing changed/);
  assert.match(show("released", "unenroll"), />Released<.*was released/);
  assert.match(show("lapsed", "unenroll"), /Release lapsed.*was not released/);
  assert.match(show("waiting", "something new"), /that this page does not know/);
});

test("only a plain challenge goes into a command", async () => {
  const challenge = "vigil_key_check_v1_abc-_9";
  assert.equal(
    proveKeyCommand(challenge),
    `vigilctl prove-key --challenge="${challenge}" --key="PATH-TO-YOUR-KEY-FILE"`
  );
  for (const bad of ["", "vigil_key_check_v1_", `${challenge}"; rm x`, `${challenge}$(x)`, `${challenge}\n`, "abc"]) {
    assert.equal(proveKeyCommand(bad), null, bad);
  }
  const strange = page({ challenge: "$(x)" });
  assert.equal(await startKeyCheck(strange), null);
  assert.equal(strange.said[0][1], true);
  const failing = page(new HttpError(429, ""));
  assert.equal(await startKeyCheck(failing), null);
  assert.match(failing.said[0][0], /too many/);
});

test("only a signature is sent, and never a key", async () => {
  const sent = page({});
  assert.equal(await answerKeyCheck(` ${SIGNATURE}\n`, sent), "proven");
  assert.deepEqual(sent.calls, [["POST", "/api/v1/mod/key-checks/answer", { signature: SIGNATURE }]]);

  const key = `vigil_mod_v1_${"0".repeat(58)}`;
  for (const [text, result] of [
    [key, "private_key"],
    [`{"secret_key_b64":"${"A".repeat(43)}"}`, "private_key"],
    ["", "refused"],
    ["vigil_key_check_v1_abc", "refused"],
  ]) {
    const kept = page({});
    assert.equal(await answerKeyCheck(text, kept), result, text);
    assert.equal(kept.calls.length, 0);
    assert.equal(kept.said[0][1], true);
    assert.ok(text === "" || !kept.said[0][0].includes(text));
  }
});

test("a refusal by the server is not a proof", async () => {
  for (const status of [400, 409, 500]) {
    const refused = page(new HttpError(status, "text of the server"));
    assert.equal(await answerKeyCheck(SIGNATURE, refused), "failed");
    assert.match(refused.said[0][0], /^Your key was not proven\./);
    assert.equal(refused.said[0][1], true);
  }
});
