import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import * as dist from "../dist/password.js";
import * as distChanges from "../dist/sign-in-changes.js";

const random = (bytes) => randomBytes(bytes).toString("base64url");

test("a signature and a recovery code are told apart", () => {
  const signature = random(64);
  const code = `mrc_${random(32)}`;
  assert.deepEqual(dist.readProof(` ${signature}\n`), { kind: "signature", text: signature });
  assert.deepEqual(dist.readProof(code), { kind: "code", text: code });
});

test("a signing key in any form is never taken for a proof", () => {
  for (const text of [
    "",
    random(32),
    `vigil_mod_v1_${"A".repeat(58)}`,
    `{"secret_key_b64":"${random(32)}"}`,
    `vigil_recovery_v1_${random(120)}`,
  ]) {
    assert.deepEqual(dist.readProof(text), { kind: "neither" }, text);
  }
});

test("a new password has to be long, repeated and not a key", () => {
  const password = random(16);
  assert.equal(dist.newPasswordProblem(password, password), null);
  assert.match(dist.newPasswordProblem(password, `${password}x`), /not the same/);
  assert.match(dist.newPasswordProblem("é".repeat(14), "é".repeat(14)), /15 characters/);
  assert.equal(dist.newPasswordProblem("é".repeat(15), "é".repeat(15)), null);
  const key = `vigil_mod_v1_${"A".repeat(58)}`;
  assert.match(dist.newPasswordProblem(key, key), /signing key/);
});

test("the command holds a challenge and nothing a shell could act on", () => {
  const challenge = `vigil_recovery_v1_${random(90)}`;
  assert.ok(dist.signRecoveryCommand(challenge).includes(`--challenge="${challenge}"`));
  for (const text of ["", "vigil_recovery_v1_", `${challenge}"; ls`, `${challenge}\n`, "$(ls)"]) {
    assert.equal(dist.signRecoveryCommand(text), null, text);
  }
});

test("every change has words, and an unknown one stands out", () => {
  const { describeSignInChange } = distChanges;
  const unknown = describeSignInChange("something_new");
  assert.equal(unknown.badge, "badge-bad");
  assert.deepEqual(describeSignInChange("toString"), unknown);
  for (const kind of [
    "password_changed",
    "recovered_with_key",
    "recovery_code_created",
    "recovered_with_code",
    "turned_off",
    "turned_on",
  ]) {
    assert.notDeepEqual(describeSignInChange(kind), unknown, kind);
  }
  assert.equal(describeSignInChange("recovered_with_code").badge, "badge-bad");
  const ending = ["password_changed", "recovered_with_key", "recovered_with_code", "turned_off"];
  for (const kind of ending) assert.match(describeSignInChange(kind).text, /nobody used no longer work/);
  for (const kind of ["recovery_code_created", "turned_on"]) {
    assert.doesNotMatch(describeSignInChange(kind).text, /nobody used/);
  }
});

/** The forms with stand-in inputs, and a server that takes everything. */
function page(t) {
  const inputs = {
    "password-form": ["password-account", "password-current", "password-new", "password-repeat"],
    "recover-start-form": ["recover-email"],
    "recover-form": ["recover-account", "recover-proof", "recover-new", "recover-repeat"],
  };
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) {
      const listeners = {};
      elements.set(id, {
        value: "",
        hidden: false,
        open: false,
        replaceChildren() {},
        addEventListener: (type, listener) => (listeners[type] = listener),
        type(text) {
          this.value = text;
          listeners.input();
        },
        reset: () => inputs[id].forEach((input) => (byId(input).value = "")),
      });
    }
    return elements.get(id);
  };
  globalThis.document = { getElementById: byId };
  t.after(() => delete globalThis.document);
  const sent = [];
  const request = async (path, init) => {
    sent.push([path, JSON.parse(init.body)]);
    return { sessions_ended: 0 };
  };
  const said = [];
  const say = (message) => void said.push(message);
  const forms = dist.setupPasswords({
    request,
    publicRequest: request,
    setStatus: say,
    reload: async (notice) => say(notice),
  });
  return { byId, sent, said, forms };
}

test("the form for a change names the account, never sends it, and forgets it at sign-out", async (t) => {
  const { byId, sent, said, forms } = page(t);
  const account = byId("password-account");
  forms.showFor(true);
  assert.equal(account.value, "");
  forms.showAccount("ally@example.org");
  assert.equal(account.value, "ally@example.org");
  byId("password-new").value = byId("password-repeat").value = random(16);
  await forms.change();
  assert.deepEqual(Object.keys(sent[0][1]).sort(), ["current_password", "new_password"]);
  assert.match(said.at(-1), /was changed\..*nobody used no longer work/);
  assert.equal(byId("password-new").value, "");
  assert.equal(account.value, "ally@example.org");
  forms.showFor(false);
  assert.equal(account.value, "");
});

test("the form for a forgotten password names the account that was typed above it", async (t) => {
  const { byId, sent, said, forms } = page(t);
  byId("recover-email").type(" ally@example.org ");
  assert.equal(byId("recover-account").value, "ally@example.org");
  byId("recover-proof").value = `mrc_${random(32)}`;
  byId("recover-new").value = byId("recover-repeat").value = random(16);
  await forms.recover();
  assert.deepEqual(Object.keys(sent[0][1]).sort(), ["code", "email", "new_password"]);
  assert.match(said.at(-1), /is set.*nobody used no longer work/);
  assert.equal(byId("recover-account").value, "");
});
