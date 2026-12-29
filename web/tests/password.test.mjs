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
});
