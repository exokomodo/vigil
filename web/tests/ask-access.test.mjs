import test from "node:test";
import assert from "node:assert/strict";

import {
  askForAccess,
  deviceOptionsHtml,
  readDomain,
  requestsHtml,
  usableDevices,
} from "../dist/ask-access.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";

const LAPTOP = { id: "dev_1", name: "Laptop", platform: "linux", deadman_state: "missing" };
const OLD_PHONE = { id: "dev_2", name: "Old phone", platform: "ios", deadman_state: "unenrolled" };
const ASK = {
  deviceId: "dev_1",
  site: "https://user:pw@Forum.Example.com:8443/private?q=words#part",
  seconds: 3600,
  reason: "  Parts list ",
};
const REQUEST = {
  id: "req_1",
  device_id: "dev_1",
  requested_scope: "domain:forum.example.com",
  requested_ttl_s: 3600,
  user_reason: "Parts list",
  status: "pending",
  created_at: 1_797_600_000,
  resolved_at: null,
};

function page(failure) {
  const calls = [];
  return {
    calls,
    request: async (path, init) => {
      calls.push(["request", path, init.method, JSON.parse(init.body)]);
      if (failure) throw failure;
    },
    setStatus: (message, isError) => calls.push(["status", message, isError]),
    reload: async () => calls.push(["reload"]),
  };
}

test("a domain is read from what people type or paste", () => {
  for (const [typed, domain] of [
    ["example.com", "example.com"],
    ["  WWW.Example.com.  ", "www.example.com"],
    ["http://example.com/a?b=c", "example.com"],
    ["example.com:8080/a", "example.com"],
    ["bücher.example", "xn--bcher-kva.example"],
  ]) {
    assert.equal(readDomain(typed), domain, typed);
  }
  for (const typed of ["", "example", "two words.com", "192.0.2.1", "http://[::1]/", "*.example.com", "a..example.com", "javascript:alert(1)"]) {
    assert.equal(readDomain(typed), null, typed);
  }
});

test("only the host name, device, time and reason are sent, to the user's own route", async () => {
  const sent = page();
  const result = await askForAccess("usr_1/../2", ASK, sent);
  assert.equal(result.sent, true);
  assert.match(result.text, /forum\.example\.com/);
  assert.deepEqual(sent.calls, [
    [
      "request",
      "/api/v1/user/usr_1%2F..%2F2/access-requests",
      "POST",
      {
        device_id: "dev_1",
        domain: "forum.example.com",
        requested_ttl_s: 3600,
        user_reason: "Parts list",
      },
    ],
  ]);
});

test("an incomplete request is explained and not sent", async () => {
  for (const [change, expected] of [
    [{ deviceId: "" }, /Choose the device/],
    [{ site: "not a site" }, /not the address of a website/],
    [{ reason: "  " }, /Write why you need it/],
  ]) {
    const refused = page();
    const result = await askForAccess("usr_1", { ...ASK, ...change }, refused);
    assert.equal(result.sent, false);
    assert.match(result.text, expected);
    assert.deepEqual(refused.calls, [["status", result.text, true]]);
  }
});

test("a failed request is not reported as sent, and one without an answer as unknown", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [failure, expected] of [
    [new HttpError(429, ""), /not sent.*too many in the last hour/],
    [new HttpError(409, ""), /not sent.*released/],
    [new HttpError(404, ""), /not sent.*not one of yours/],
    [new NoAnswerError(), /not known whether your request was sent/],
  ]) {
    const failed = page(failure);
    const result = await askForAccess("usr_1", ASK, failed);
    assert.equal(result.sent, false);
    assert.match(result.text, expected);
    assert.deepEqual(failed.calls.slice(1), [["status", result.text, true]]);
  }
});

test("a released device cannot be chosen, and one that is missing can", () => {
  assert.deepEqual(usableDevices([LAPTOP, OLD_PHONE]), [LAPTOP]);
});

test("each request shows its state in words", () => {
  const show = (change) => requestsHtml([{ ...REQUEST, ...change }], [LAPTOP]);
  assert.match(show({}), /badge-info">Waiting for an answer</);
  assert.doesNotMatch(show({}), /Answered/);
  assert.match(show({}), /Allow forum\.example\.com[^]*for 1h on[^]*Laptop/);
  const answered = { resolved_at: 1_797_600_060 };
  assert.match(show({ status: "approved", ...answered }), /Answered <time[^]*badge-ok">Approved</);
  assert.match(show({ status: "denied", ...answered }), /badge-bad">Denied</);
  assert.match(show({ status: "constructor" }), /badge-bad">constructor</);
  assert.match(requestsHtml([], [LAPTOP]), /not asked for anything yet/);
});

test("codes appear only in the details of a request", () => {
  const [before, details] = requestsHtml([REQUEST], [LAPTOP]).split("<details");
  assert.doesNotMatch(before, /dev_1|domain:/);
  assert.match(details, /domain:forum\.example\.com[^]*dev_1/);
  assert.match(requestsHtml([REQUEST], []).split("<details")[0], /<strong>Device 1</);
});

test("devices with the same name can be told apart in the form", () => {
  const twin = { ...LAPTOP, id: "dev_2" };
  assert.match(deviceOptionsHtml([LAPTOP, twin]), /Laptop \(1\) \(linux\)[^]*Laptop \(2\) \(linux\)/);
});

test("text from a person or a device cannot become markup", () => {
  const markup = `"><img src=x onerror=alert(1)>`;
  const request = {
    ...REQUEST,
    device_id: markup,
    requested_scope: `domain:${markup}`,
    user_reason: markup,
    status: markup,
  };
  const device = { ...LAPTOP, id: markup, name: markup, platform: markup };
  for (const html of [
    requestsHtml([request], []),
    requestsHtml([request], [device]),
    deviceOptionsHtml([device]),
  ]) {
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /&lt;img/);
  }
});
