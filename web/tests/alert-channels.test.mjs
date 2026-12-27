import test from "node:test";
import assert from "node:assert/strict";

import {
  addPhoneAlerts,
  channelsHtml,
  confirmEmail,
  createTopic,
  emailNote,
  finishReplacement,
  readServer,
  replacementHtml,
  sendEmailCode,
  subscriptionHtml,
  switchChannel,
  testChannel,
} from "../dist/alert-channels.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";

const PHONE = {
  id: "chn_1",
  kind: "ntfy",
  min_severity: "WARN",
  enabled: true,
  destination: "https://ntfy.sh",
  status: "ready",
};

const list = (channels) => channelsHtml(channels, new Set());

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

test("the page warns unless a channel is on and can be used", () => {
  const warns = (channels, failed = []) => channelsHtml(channels, new Set(failed)).includes("No alerts reach you");
  assert.ok(warns([]));
  assert.ok(warns([{ ...PHONE, enabled: false }]));
  assert.ok(warns([{ ...PHONE, status: "unusable", destination: null }]));
  assert.ok(warns([{ ...PHONE, status: "something new" }]));
  assert.ok(!warns([{ ...PHONE, enabled: false }, PHONE]));
  assert.ok(warns([PHONE], ["chn_1"]), "its last test failed");
  assert.ok(!warns([PHONE, { ...PHONE, id: "chn_2" }], ["chn_1"]));
  assert.match(list([PHONE]), /not that they arrive/);
  assert.ok(!list([PHONE]).includes("last test"));
  assert.match(channelsHtml([PHONE], new Set(["chn_1"])), /last test did not arrive/);
});

test("only a channel that is on and can be used has a test button, and all can be switched", () => {
  assert.match(list([PHONE]), /data-test-channel="chn_1"[\s\S]*Turn Off/);
  const off = list([{ ...PHONE, enabled: false }]);
  assert.ok(!off.includes("data-test-channel"));
  assert.match(off, /data-switch-channel="chn_1">Turn On/);
  const broken = list([{ ...PHONE, status: "unusable", destination: null }]);
  assert.ok(!broken.includes("data-test-channel"));
  assert.match(broken, /Cannot be used/);
  const strange = list([{ ...PHONE, id: '"><b>', kind: "<b>x", min_severity: "<b>y" }]);
  assert.ok(!strange.includes("<b>"));
});

test("only an https address without anything extra is a server", () => {
  assert.equal(readServer(" https://ntfy.sh/ "), "https://ntfy.sh");
  assert.equal(readServer("https://example.test/ntfy/"), "https://example.test/ntfy");
  for (const text of ["", "ntfy.sh", "http://ntfy.sh", "https://me:pw@ntfy.sh", "https://ntfy.sh/?a=b", "https://ntfy.sh/#x"]) {
    assert.equal(readServer(text), null, text);
  }
});

test("a new topic is random and one that ntfy accepts", () => {
  const topics = new Set(Array.from({ length: 50 }, createTopic));
  assert.equal(topics.size, 50);
  for (const topic of topics) assert.match(topic, /^vigil-[0-9a-f]{32}$/);
});

test("the topic that was saved is the one to subscribe to, and no message holds it", async () => {
  const seen = page(PHONE);
  const added = await addPhoneAlerts("https://ntfy.sh/", "INFO", seen);
  const [method, path, body] = seen.calls[0];
  assert.deepEqual([method, path], ["PUT", "/api/v1/mod/alerts/channels"]);
  assert.deepEqual(body, {
    kind: "ntfy",
    min_severity: "INFO",
    config: { base_url: "https://ntfy.sh", topic: added.topic },
  });
  assert.ok(subscriptionHtml(added).includes(added.topic));
  assert.ok(!subscriptionHtml(added).includes("another server"));
  assert.ok(!JSON.stringify(seen.said).includes(added.topic));
  assert.match(subscriptionHtml({ server: "https://example.test", topic: "t" }), /example\.test/);
});

test("nothing is shown to subscribe to when the server refused", async (t) => {
  const logged = t.mock.method(console, "error", () => {});
  const wrong = page();
  assert.equal(await addPhoneAlerts("ntfy.sh", "WARN", wrong), null);
  assert.equal(wrong.calls.length, 0);
  const refused = page(new HttpError(400, "topic vigil-secret"));
  assert.equal(await addPhoneAlerts("https://ntfy.sh", "WARN", refused), null);
  assert.match(refused.said.at(-1)[0], /cannot send to that address/);
  assert.equal(refused.said.at(-1)[1], true);
  assert.ok(!JSON.stringify(logged.mock.calls.map((call) => call.arguments)).includes("vigil-secret"));
});

test("the topic is kept when it is not known whether the server saved it", async (t) => {
  t.mock.method(console, "error", () => {});
  const seen = page(new NoAnswerError());
  const added = await addPhoneAlerts("https://ntfy.sh", "WARN", seen);
  assert.equal(added.topic, seen.calls[0][2].config.topic);
  assert.match(seen.said.at(-1)[0], /may not be set up.*do not reload the page/);
  assert.equal(seen.said.at(-1)[1], true);
});

test("a test counts as sent only if the server says so", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [answer, says, isError, result] of [
    [{ delivered: true }, /was sent.*Check that it reached you/, false, true],
    [{ delivered: false }, /did not arrive/, true, false],
    [{}, /did not arrive/, true, false],
    [new HttpError(429, ""), /too many in the last hour/, true, null],
  ]) {
    const seen = page(answer);
    assert.equal(await testChannel(PHONE, seen), result);
    assert.deepEqual(seen.calls[0].slice(0, 2), ["POST", "/api/v1/mod/alerts/channels/chn_1/test"]);
    assert.match(seen.said.at(-1)[0], says);
    assert.equal(seen.said.at(-1)[1], isError);
  }
});

test("a channel is switched without its settings", async () => {
  const seen = page(PHONE);
  await switchChannel(PHONE, seen);
  assert.deepEqual(seen.calls, [["PATCH", "/api/v1/mod/alerts/channels/chn_1", { enabled: false }]]);
  assert.match(seen.said[0][0], /^Turned off/);
});

test("an address gets a code, and only the right code starts the alerts", async () => {
  const sending = page({ sent: true });
  assert.equal(await sendEmailCode(" ally@example.test ", "INFO", sending), true);
  assert.deepEqual(sending.calls, [
    ["POST", "/api/v1/mod/alerts/email", { address: "ally@example.test", min_severity: "INFO" }],
  ]);
  const refused = page({ sent: false });
  assert.equal(await sendEmailCode("ally@example.test", "WARN", refused), false);
  assert.match(refused.said.at(-1)[0], /could not be sent/);
  assert.equal(await sendEmailCode("ally@example.test", "WARN", page(new HttpError(429, "x"))), false);
  assert.equal(await sendEmailCode("ally@example.test", "WARN", page(new NoAnswerError())), true);

  const confirming = page({});
  assert.equal(await confirmEmail("1234 5678", confirming), true);
  assert.deepEqual(confirming.calls, [["POST", "/api/v1/mod/alerts/email/confirm", { code: "1234 5678" }]]);
  const wrong = page(new HttpError(400, "x"));
  assert.equal(await confirmEmail("1", wrong), false);
  assert.match(wrong.said[0][0], /code is not right/);
});

test("a signing key is not sent as the code from the email", async () => {
  const pasted = page({});
  assert.equal(await confirmEmail("vigil_mod_v1_0123456789", pasted), false);
  assert.deepEqual(pasted.calls, []);
  assert.match(pasted.said[0][0], /signing key.*not sent/);
});

test("the page says whether the server can send email, and never guesses", async () => {
  assert.equal(await emailNote(page({ available: true })), null);
  assert.match(await emailNote(page({ available: false })), /not set up to send email/);
  assert.match(await emailNote(page({})), /not set up to send email/);
  assert.match(await emailNote(page(new HttpError(500, "x"))), /not known/);
});

test("a channel of the server's mail account does not name the mail server", () => {
  const email = { ...PHONE, kind: "server_email", destination: "smtps://mail.example.test" };
  assert.ok(!list([email]).includes("mail.example.test"));
  assert.match(list([{ ...email, status: "unusable" }]), /cannot send this email now/);
});

test("a channel that is on can be replaced", () => {
  assert.match(list([PHONE]), /data-replace-channel="chn_1"/);
  assert.ok(!list([{ ...PHONE, enabled: false }]).includes("data-replace-channel"));
  assert.match(replacementHtml({ old: PHONE, before: new Set() }), /stays on until a test/);
});

test("the old channel is turned off only after a test of a new one", async () => {
  const other = { ...PHONE, id: "chn_2" };
  const replacement = { old: PHONE, before: new Set(["chn_1", "chn_2"]) };
  for (const tested of [PHONE, other]) {
    const p = page({});
    assert.ok(!(await finishReplacement(replacement, tested, p)));
    assert.deepEqual(p.calls, []);
  }
  const p = page({});
  assert.ok(await finishReplacement(replacement, { ...PHONE, id: "chn_3" }, p));
  assert.equal(p.calls.length, 1);
  assert.match(p.calls[0][1], /chn_1/);
  assert.equal(p.calls[0][2].enabled, false);
});

test("a replacement goes on if the old channel could not be turned off", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page(new HttpError(500, ""));
  assert.ok(!(await finishReplacement({ old: PHONE, before: new Set() }, { ...PHONE, id: "chn_3" }, p)));
  assert.ok(p.said[0][1]);
});
