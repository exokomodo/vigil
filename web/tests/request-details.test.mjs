import test from "node:test";
import assert from "node:assert/strict";

import * as compiled from "../dist/request-details.js";
import { approveRequest, denyRequest } from "../dist/answer-request.js";
import { HttpError, failureMessage } from "../dist/failure-messages.js";

const { answerLines, askedFor, requestIdFromPath } = compiled;
const NOW = 1_797_600_000;

function opened({ request = {}, ...changes } = {}) {
  return {
    request: {
      id: "req_1",
      device_id: "dev_laptop",
      requested_scope: "domain:*.example.com",
      requested_ttl_s: 3600,
      user_reason: "Need the parts list",
      status: "pending",
      resolved_by: null,
      created_at: NOW - 60,
      resolved_at: null,
      ...request,
    },
    user_name: "Sam",
    device_name: "Work laptop",
    moderator_id: "mod_1",
    device_last_seen: NOW - 300,
    may_answer: true,
    granted: null,
    ...changes,
  };
}

const said = (changes) => answerLines(opened(changes), NOW).join(" ");

test("the address gives an ID and nothing that could change the path of a request", () => {
  assert.equal(requestIdFromPath("/request/req_1a"), "req_1a");
  assert.equal(requestIdFromPath("/request/req_1a/"), "req_1a");
  for (const path of ["/", "/request/", "/request/a/b", "/request/..%2Fdashboard", "/request/<b>"]) {
    assert.equal(requestIdFromPath(path), null, path);
  }
});

test("a whole site and a single name look different", () => {
  const whole = askedFor("domain:*.example.com");
  const single = askedFor("domain:example.com");
  assert.equal(whole.name, single.name);
  for (const field of ["reach", "label", "tone"]) assert.notEqual(whole[field], single[field]);
  assert.match(whole.reach, /every address under it/);
  assert.match(single.reach, /Only this exact name/);
});

test("other requests are named, and one that Vigil does not know is shown as it came", () => {
  assert.equal(askedFor("allow_app:com.example.chat").name, "com.example.chat");
  assert.equal(askedFor("pause_all").name, "Pause filtering");
  assert.match(askedFor("pause_filtering").reach, /whole device/);
  const unknown = askedFor("<img src=x>");
  assert.equal(unknown.name, "<img src=x>");
  assert.equal(unknown.label, "Unknown");
});

test("a sentence names what was asked for, and keeps how far it reaches", () => {
  const { askedName } = compiled;
  assert.equal(askedName("allow_domain:forum.example.com"), "forum.example.com");
  assert.equal(askedName("allow_domain:*.example.com"), "example.com and everything under it");
  assert.equal(askedName("allow_app:com.example.chat"), "the app com.example.chat");
  assert.equal(askedName("pause_filtering"), "pause filtering");
  assert.equal(askedName("<img src=x>"), "<img src=x>");
});

test("a length of time is written out", () => {
  const { durationWords } = compiled;
  for (const [seconds, words] of [
    [900, "15 minutes"],
    [3600, "1 hour"],
    [5400, "1 hour 30 minutes"],
    [86400, "1 day"],
    [90061, "1 day 1 hour"],
    [61, "1 minute 1 second"],
    [0, "0 seconds"],
  ]) {
    assert.equal(durationWords(seconds), words);
  }
});

test("an open request says who can answer", () => {
  assert.match(said(), /Nobody has answered yet/);
  assert.match(said({ may_answer: false }), /Another ally has to do that/);
});

test("an answered request says what was allowed, and that the device has it only if it was seen to fetch it", () => {
  const approved = { status: "approved", resolved_by: "mod_1", resolved_at: NOW - 10 };
  const scope = { type: "allow_domain", value: "example.com" };
  const none = { one_use: false, fetched_at: null, refused_at: null };
  const now = said({ request: approved, granted: { scope, expires_at: NOW + 60, ...none } });
  assert.match(now, /^Approved until .*Allowed: example\.com\. Only this exact name/);
  assert.match(now, /has not fetched it yet/);
  const fetched = { scope, expires_at: NOW + 60, fetched_at: NOW - 5, refused_at: null };
  assert.match(said({ request: approved, granted: fetched }), /The device fetched it on/);
  const refused = said({ request: approved, granted: { ...fetched, refused_at: NOW } });
  assert.match(refused, /The device refused this approval/);
  assert.doesNotMatch(refused, /fetched/);
  assert.match(now, /You answered/);
  assert.match(said({ request: approved, granted: { scope, expires_at: NOW } }), /That time is over/);
  assert.match(said({ request: { ...approved, resolved_by: "mod_2" } }), /unknown for how long.*Another ally answered/);
  assert.match(said({ request: approved, granted: { scope: null, expires_at: NOW + 60 } }), /unknown what was allowed/);
  assert.doesNotMatch(now, /one use/);
  assert.match(said({ request: approved, granted: { scope, expires_at: NOW + 60, ...none, one_use: true } }), /^Approved until .*\. For one use\. It begins/);
  assert.match(said({ request: approved, granted: { scope, expires_at: NOW + 60, ...none, one_use: null } }), /unknown whether this is for one use/);
  const pause = { type: "pause_filtering" };
  assert.match(said({ request: approved, granted: { scope: pause, expires_at: NOW + 60 } }), /Allowed: Pause filtering\./);
});

test("a denied request and an unknown state are not mixed up", () => {
  assert.match(said({ request: { status: "denied", resolved_by: "mod_2", resolved_at: NOW } }), /^Denied\. Another ally/);
  const odd = said({ request: { status: "expired" } });
  assert.match(odd, /does not know the state "expired"/);
  assert.match(odd, /unknown who answered, at an unknown time/);
});

test("a page can word a failed answer itself", async () => {
  const shown = [];
  const page = {
    request: async () => {
      throw new HttpError(409, "");
    },
    confirm: () => true,
    setStatus: (message, isError) => shown.push([message, isError]),
    reload: async () => assert.fail("nothing was answered"),
    explain: (action, err) => `${action} ${err.status}`,
  };
  await denyRequest(opened().request, page);
  await approveRequest(opened().request, "", page);
  assert.deepEqual(shown, [["deny_request 409", true], ["Paste the signed grant first.", true]]);
});

test("the messages of the page do not send anybody to a button that it does not have", () => {
  for (const action of ["load_request", "deny_opened_request", "approve_opened_request"]) {
    for (const status of [400, 401, 403, 404, 409, 429, 500]) {
      assert.doesNotMatch(failureMessage(action, new HttpError(status, "")), /Refresh Dashboard/);
    }
  }
});
