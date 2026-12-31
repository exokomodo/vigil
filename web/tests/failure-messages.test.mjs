import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import * as compiled from "../dist/failure-messages.js";
import * as source from "../src/failure-messages.ts";

const STATUSES = [400, 401, 403, 404, 405, 409, 413, 422, 429, 500, 502, 503];
const SECRET_ACTIONS = ["create_operator", "accept_invitation", "invite_moderator", "invite_ally", "invite_own_ally", "sign_in", "operator_sign_in", "add_organization", "user_sign_in", "create_sign_in_code", "offline_code", "add_alerts", "add_device", "send_email_code", "confirm_email", "user_set_hold", "user_private_hold", "change_password", "ask_account_deletion", "recover_with_key", "recover_with_code"];

for (const [label, failures] of [
  ["dist/failure-messages.js", compiled],
  ["src/failure-messages.ts", source],
]) {
  const { ACTIONS, HttpError, NoAnswerError, failureMessage, failureDetail } = failures;

  test(`[${label}] no failure shows a status, JSON or the server's text`, () => {
    const marker = randomBytes(8).toString("hex");
    const failed = [
      ...STATUSES.map((status) => new HttpError(status, `{"error":"${marker}"}`)),
      new NoAnswerError(marker),
      new TypeError(marker),
    ];
    for (const action of ACTIONS) {
      for (const err of failed) {
        const message = failureMessage(action, err);
        assert.ok(!message.includes(marker), message);
        assert.doesNotMatch(message, /HTTP|Error|[{}]|\b[45]\d\d\b|undefined/, message);
        assert.match(message, /^[A-Z].*\.$/, message);
        assert.ok(message.length <= 220, message);
      }
    }
  });

  test(`[${label}] the message fits what the person was doing`, () => {
    const say = (action, status) => failureMessage(action, new HttpError(status, ""));
    assert.equal(say("sign_in", 401), "That email or password is not right.");
    assert.match(say("sign_in", 429), /Too many failed sign-ins/);
    assert.match(say("user_sign_in", 401), /expired or was already used/);
    assert.match(say("load_dashboard", 401), /^Sign in to load/);
    assert.match(say("offline_code", 400), /challenge does not fit this device/);
    assert.match(say("offline_code", 404), /does not know a device with that ID/);
    assert.match(say("user_summary", 403), /not your user ID/);
    assert.match(say("user_summary", 401), /Sign in with a code from your ally/);
    assert.match(say("deny_request", 401), /session has ended\. Sign in again\./);
    assert.match(say("deny_request", 409), /already answered/);
    assert.match(say("load_dashboard", 500), /server had a problem/);
  });

  test(`[${label}] a change without an answer is reported as unknown, not as failed`, () => {
    for (const action of ["send_ally_note", "save_check_in", "ask_access", "ask_app_time", "deny_request", "approve_request", "change_held_passcode"]) {
      const message = failureMessage(action, new NoAnswerError());
      assert.match(message, /it is not known whether/);
      assert.doesNotMatch(message, /was not/);
    }
    assert.match(failureMessage("sign_in", new NoAnswerError()), /^Could not sign in\. .*did not answer/);
  });

  test(`[${label}] the browser console gets the detail but no password, code or token`, () => {
    const secret = randomBytes(32).toString("base64url");
    const typed = randomBytes(4).toString("hex");
    for (const action of ACTIONS) {
      const detail = failureDetail(action, new HttpError(400, `reason ${typed} ${secret}`));
      assert.match(detail, /^HTTP 400/);
      assert.ok(!detail.includes(secret), detail);
      assert.equal(detail.includes(typed), !SECRET_ACTIONS.includes(action), action);
    }
  });
}
