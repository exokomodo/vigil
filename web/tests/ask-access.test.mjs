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

const LAPTOP = { id: "dev_1", name: "Laptop", platform: "linux", deadman_state: "missing", setup_unfinished: false, setup_closed: null, last_heartbeat_at: 1_797_599_940 };
const OLD_PHONE = { id: "dev_2", name: "Old phone", platform: "ios", deadman_state: "unenrolled", setup_unfinished: false, setup_closed: null, last_heartbeat_at: 1_797_599_940 };
const ASK = {
  deviceId: "dev_1",
  site: "https://user:pw@Forum.Example.com:8443/private?q=words#part",
  wholeSite: false,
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
  granted: null,
  use_ends_at: null,
};
const NOW = 1_797_600_120;

function page(failure) {
  const calls = [];
  return {
    calls,
    request: async (path, init) => {
      calls.push(["request", path, init.method, JSON.parse(init.body)]);
      if (failure) throw failure;
      return REQUEST;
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
        include_subdomains: false,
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

test("the choice between a name and the whole site is sent, and the answer says what was asked for", async () => {
  const sent = page();
  const wide = { ...REQUEST, requested_scope: "domain:*.forum.example.com" };
  const request = async (...args) => (await sent.request(...args), wide);
  const result = await askForAccess("usr_1", { ...ASK, wholeSite: true }, { ...sent, request });
  assert.equal(sent.calls[0][3].include_subdomains, true);
  assert.match(result.text, /Allow forum\.example\.com and everything under it$/);
  const exact = await askForAccess("usr_1", ASK, page());
  assert.match(exact.text, /Allow forum\.example\.com \(only this name\)$/);
});

test("when the whole site is refused, the exact name is offered", async (t) => {
  t.mock.method(console, "error", () => {});
  const refused = await askForAccess("usr_1", { ...ASK, wholeSite: true }, page(new HttpError(422, "")));
  assert.equal(refused.sent, false);
  assert.equal(refused.exactOnly, true);
  assert.match(refused.text, /not sent.*only this exact name/);
  const other = await askForAccess("usr_1", ASK, page(new HttpError(400, "")));
  assert.equal(other.exactOnly, false);
});

test("a released device cannot be chosen, and one that is missing can", () => {
  assert.deepEqual(usableDevices([LAPTOP, OLD_PHONE]), [LAPTOP]);
});

test("each request shows its state in words", () => {
  const show = (change) => requestsHtml([{ ...REQUEST, ...change }], [LAPTOP], NOW);
  assert.match(show({}), /badge-info">Waiting for an answer</);
  assert.doesNotMatch(show({}), /Answered/);
  assert.match(show({}), /Allow forum\.example\.com[^]*for 1h on[^]*Laptop/);
  const answered = { resolved_at: 1_797_600_060 };
  assert.match(show({ status: "approved", ...answered }), /Answered <time[^]*badge-ok">Approved</);
  assert.match(show({ status: "denied", ...answered }), /badge-bad">Denied</);
  assert.match(show({ status: "constructor" }), /badge-bad">constructor</);
  assert.match(requestsHtml([], [LAPTOP], NOW, { access_requests: { before: null } }), /not asked for anything yet/);
  const ended = requestsHtml([], [LAPTOP], NOW, { access_requests: { before: NOW } });
  assert.doesNotMatch(ended, /not asked for anything/);
  assert.match(ended, /Requests from before .* are no longer shown/);
  assert.match(requestsHtml([], [LAPTOP], NOW), /unknown/);
});

test("an approval says whether the device has it, in words for the user", () => {
  const granted = { scope: { type: "allow_domain", value: "forum.example.com" }, not_before: NOW - 3000, expires_at: NOW + 600, one_use: false, fetched_at: null, refused_at: null };
  const show = (changes, devices = [LAPTOP], request = {}) =>
    requestsHtml([{ ...REQUEST, status: "approved", granted: changes && { ...granted, ...changes }, ...request }], devices, NOW);
  assert.match(show({}), /badge-info">Not picked up yet<[^]*Approved until <time[^]*Your device has not picked this up yet, as far as Vigil knows[^]*keep it switched on[^]*Your device last checked in on/);
  assert.match(show({}, [{ ...LAPTOP, last_heartbeat_at: null }]), /Your device has never checked in/);
  assert.match(show({}, []), /unknown when your device last checked in/);
  assert.match(show({ expires_at: NOW }), /badge-warn">Pick-up unknown<[^]*This approval ended <time[^]*no record that your device ever picked this up/);
  assert.match(show({ fetched_at: NOW - 5 }), /badge-ok">Picked up<[^]*no report that it refused it/);
  assert.match(show({ fetched_at: NOW - 5, refused_at: NOW }), /badge-bad">Refused by your device<[^]*Tell your ally/);
  assert.match(show({ one_use: true }), /Approved until <time[^]*For one use\. It begins/);
  assert.match(show({ one_use: null }), /unknown whether this is for one use/);
  assert.match(show({ one_use: true, use_state: "begun", use_ends_day: 0 }, [LAPTOP], { use_ends_at: NOW + 60 }), /It is in use and ends on[^]*Your allies see/);
  assert.doesNotMatch(show({}), /one use/);
  assert.match(show(null), /unknown how long this holds and whether your device has it/);
  for (const html of [show({}), show({ fetched_at: undefined }), show({ expires_at: NOW }), show(null)]) {
    assert.doesNotMatch(html, /">Picked up</);
  }
  for (const status of ["pending", "denied"]) {
    assert.doesNotMatch(show(null, [LAPTOP], { status }), /your device/i);
  }
});

test("the user sees what was approved when it is not what they asked for", () => {
  const show = (asked, scope, seconds = 3600) => {
    const granted = { scope, not_before: NOW, expires_at: NOW + seconds, fetched_at: null, refused_at: null };
    return requestsHtml([{ ...REQUEST, requested_scope: asked, status: "approved", granted }], [LAPTOP], NOW);
  };
  const domain = (value) => ({ type: "allow_domain", value });
  const differs = /Your ally approved|unknown what your ally|cannot tell/;
  const site = "domain:*.example.com";
  for (const [asked, scope] of [
    [site, domain("*.example.com")],
    ["domain:example.com", domain("Example.com")],
    ["allow_app:com.example.chat", { type: "allow_app", value: "com.example.chat" }],
    ["pause_all", { type: "pause_filtering" }],
  ]) {
    assert.doesNotMatch(show(asked, scope), differs, asked);
    assert.doesNotMatch(show(asked, scope, 7200), differs, asked);
  }
  assert.match(show(site, domain("example.com")), /less than you asked for: <strong>Allow example\.com \(only this name\)</);
  assert.match(show(site, domain("*.forum.example.com")), /less than you asked for: <strong>Allow forum\.example\.com and everything under it</);
  for (const [asked, scope] of [
    ["domain:example.com", domain("*.example.com")],
    [site, domain("notexample.com")],
    ["pause_filtering", domain("example.com")],
  ]) {
    assert.match(show(asked, scope), /something other than what you asked for: <strong>Allow /, asked);
  }
  assert.match(show("mystery", domain("example.com")), /cannot tell whether this is what you asked for[^]*Allow example\.com/);
  assert.match(show(site, null), /unknown what your ally approved/);
  const shorter = show(site, domain("*.example.com"), 1800);
  assert.match(shorter, /shorter time than you asked for: <strong>30m</);
  assert.doesNotMatch(shorter, /less than you asked|something else/);
  assert.match(show(site, domain("example.com"), 1800), /less than[^]*shorter time/);
  assert.doesNotMatch(show(site, domain("<img src=x>")), /<img/);
});

test("codes appear only in the details of a request", () => {
  const [before, details] = requestsHtml([REQUEST], [LAPTOP], NOW).split("<details");
  assert.doesNotMatch(before, /dev_1|domain:/);
  assert.match(details, /domain:forum\.example\.com[^]*dev_1/);
  assert.match(requestsHtml([REQUEST], [], NOW).split("<details")[0], /<strong>Device 1</);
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
    requestsHtml([request], [], NOW),
    requestsHtml([request], [device], NOW),
    deviceOptionsHtml([device]),
  ]) {
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /&lt;img/);
  }
});
