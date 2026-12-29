import test from "node:test";
import assert from "node:assert/strict";

import { needsAttention, soloExitsHtml } from "../dist/solo-exits.js";
import {
  deviceStateHtml,
  eventKindHtml,
  hasLeftAlone,
  leftAloneHtml,
} from "../dist/readable.js";
import { readinessHtml } from "../dist/readiness.js";
import { releaseKeysHtml } from "../dist/release-keys.js";

const NOW = 1_797_600_000;
const DAY = 86_400;
const EVIL = "<img src=x onerror=alert(1)>";

const DEVICE = { id: "dev_1", name: "Laptop", deadman_state: "healthy", last_heartbeat_at: NOW - 60, left_alone: null };
const EXIT = {
  exit_id: "exit_1",
  state: "waiting",
  wait_secs: 14 * DAY,
  ends_at: NOW + 10 * DAY,
  refused_at: null,
  steps: [{ step: "declared", received_at: NOW - 4 * DAY, allies_told: 2 }],
  seen_by: [],
};
const ENTRY = {
  device_id: "dev_1",
  exits: [EXIT],
  exits_not_shown: 0,
  comparison: { result: "agrees", difference: null, without_server_since: null },
  refused_notices: [],
  refused_notices_not_shown: 0,
};
const ALLIES = [
  { moderator_id: "mod_me", display_name: "Me Myself" },
  { moderator_id: "mod_kim", display_name: "Kim" },
];

const page = (entry = {}, device = {}, person = "Sam") =>
  soloExitsHtml(
    [{ allies: ALLIES, devices: [{ ...ENTRY, ...entry }] }],
    () => ({ allies: ALLIES, ownId: "mod_me", person, device: device && { ...DEVICE, ...device } }),
    NOW
  );
const withExit = (changes, device) => page({ exits: [{ ...EXIT, ...changes }] }, device);

test("a running exit says when it ends, what an ally can do and who has seen it", () => {
  const html = page();
  assert.match(html, /What you can do is talk to the person/);
  assert.match(html, /No ally, no rule and no server can stop this or change the wait/);
  assert.match(html, /ends on <time[^>]*datetime="[^"]+"[^>]*>.*at the earliest/);
  assert.match(html, /Started:<\/strong> <time.*Sent to 2 allies/);
  assert.match(html, /nobody has said so. Not said so: you, Kim/);
  assert.match(html, /data-seen-exit="exit_1".*It changes nothing about the wait/s);
  const seen = withExit({ seen_by: [{ moderator_id: "mod_me", display_name: "Me Myself", seen_at: NOW }] });
  assert.match(seen, /Seen by:<\/strong> you \(<time.*Not said so: Kim/);
  assert.ok(!seen.includes("data-seen-exit"));
});

test("what is not known is said to be unknown and never looks fine", () => {
  for (const state of ["last_day_not_reported", "end_not_reported", "unknown", "brand_new_state", "toString"]) {
    const html = withExit({ state });
    assert.match(html, /badge-bad">Unknown</, state);
    assert.match(html, /data-seen-exit|does not know/, state);
  }
  const silent = page({ comparison: { ...ENTRY.comparison, result: "unknown" } }, { deadman_state: "missing" });
  assert.match(silent, /badge-warn">Unknown<.*silent now, so it is unknown/);
  assert.ok(!silent.includes("badge-ok"));
  const newWord = page({ comparison: { ...ENTRY.comparison, result: "differs", difference: "__proto__" } });
  assert.match(newWord, /in a way that this page does not know/);
  assert.match(page({}, null), /dev_1, Sam/);
});

test("a difference and a missing answer are shown", () => {
  const html = page({ comparison: { result: "differs", difference: "receipt_missing", without_server_since: NOW - DAY } });
  assert.match(html, /Do not agree<.*did not get the receipt/);
  assert.match(html, /lacked an answer of this server since <time.*After 30 days/);
  const hidden = page({ exits: [], comparison: { ...ENTRY.comparison, result: "differs", difference: "no_notice" } });
  assert.match(hidden, /No notice<.*Its protection may be off/s);
});

test("a device that somebody left alone never reads as an ordinary release", () => {
  for (const [state, way, tone] of [
    ["left_after_the_wait", "after_the_wait", "badge-warn"],
    ["left_without_server", "without_server", "badge-bad"],
    ["brand_new_state", "brand_new_way", "badge-bad"],
  ]) {
    const device = { ...DEVICE, deadman_state: "unenrolled", left_alone: { way, refused_at: null } };
    for (const html of [
      withExit({ state }, device),
      leftAloneHtml(device),
      deviceStateHtml({ ...device, setup_unfinished: false, setup_closed: null }),
    ]) {
      assert.ok(html.includes(tone), way);
      assert.doesNotMatch(html, />Released</);
      assert.doesNotMatch(html, /badge-ok|badge-info/);
    }
    assert.ok(hasLeftAlone(device));
    assert.doesNotMatch(eventKindHtml("CLEAN_UNENROLL", { mechanism: "solo_exit", way }), /[Rr]eleased/);
  }
  assert.match(releaseKeysHtml(undefined, true, true), /Not released by key holders/);
  assert.match(withExit({ state: "left_without_server" }), /has not confirmed it yet, so it still counts as enrolled/);
  const ordinary = { ...DEVICE, deadman_state: "unenrolled", setup_unfinished: false, setup_closed: null };
  assert.match(deviceStateHtml(ordinary), />Released</);
  assert.equal(leftAloneHtml(ordinary), "");
  assert.equal(
    eventKindHtml("CLEAN_UNENROLL", { mechanism: "cosigned_release" }),
    eventKindHtml("CLEAN_UNENROLL")
  );
});

test("an exit that the server refused is not shown as finished", () => {
  const html = withExit({ state: "refused", refused_at: NOW - DAY });
  assert.match(html, /Not accepted<.*recorded as an attempt to remove Vigil/s);
  assert.match(html, /Said to be finished, not accepted:<\/strong> <time/);
  const device = { ...DEVICE, left_alone: { way: null, refused_at: NOW }, setup_unfinished: false, setup_closed: null };
  assert.ok(!hasLeftAlone(device));
  assert.match(deviceStateHtml(device), /Healthy<.*Leaving not accepted</s);
  const notice = { exit_id: "exit_x", step: "finished", reason: "unknown_exit", refused_at: NOW };
  const unknown = page({ refused_notices: [notice], refused_notices_not_shown: 2 });
  assert.match(unknown, /exit was finished which this server does not know/);
  assert.match(unknown, /did not accept \(3\).*has no notice that this exit was started.*2 older ones/s);
  const odd = page({ refused_notices: [{ ...notice, step: "leap", reason: "constructor" }] });
  assert.match(odd, /A step that this page does not know.*for a reason that this page does not know/);
});

test("readiness does not call a device protected that somebody left", () => {
  const ready = { device_id: "dev_1", heartbeat_received: true, policy: "active", dns_answering: true, deadman_state: "healthy", ready: true };
  const known = {
    devices: [{ ...DEVICE, platform: "linux", left_alone: { way: "without_server", refused_at: null } }],
    running: { pauses: [], unreadable_device_ids: [] },
  };
  const html = readinessHtml([ready], (id) => id, known);
  assert.doesNotMatch(html, /protection is working/);
  assert.match(html, /somebody left alone, so protection may be off/);
});

test("earlier exits are kept apart, and an old departure moves there", () => {
  const past = { ...EXIT, exit_id: "exit_0", state: "cancelled" };
  const both = page({ exits: [EXIT, past], exits_not_shown: 3 });
  assert.match(both, /Leaving<.*<summary>Earlier exits<\/summary>.*Cancelled<.*3 older exits are not shown/s);
  const over = page({ exits: [past] });
  assert.match(over, /No exit is running that this server knows of/);
  assert.doesNotMatch(over, /data-seen-exit|What you can do/);
  assert.equal(soloExitsHtml([{ allies: ALLIES, devices: [] }], () => ({}), NOW), "");

  const left = (at) => ({ ...ENTRY, exits: [{ ...EXIT, state: "left_without_server", steps: [{ step: "finished", received_at: at, allies_told: 1 }] }] });
  const gone = { ...DEVICE, deadman_state: "unenrolled" };
  assert.ok(needsAttention(left(NOW - 29 * DAY), gone, NOW));
  assert.ok(!needsAttention(left(NOW - 31 * DAY), gone, NOW));
  // While the device has not confirmed it, it stays.
  assert.ok(needsAttention(left(NOW - 31 * DAY), DEVICE, NOW));
});

test("names and IDs cannot add markup", () => {
  const exit = { ...EXIT, exit_id: EVIL, seen_by: [{ moderator_id: "mod_x", display_name: EVIL, seen_at: NOW }] };
  const notice = { exit_id: EVIL, step: EVIL, reason: EVIL, refused_at: NOW };
  const html = page(
    { device_id: EVIL, exits: [exit, { ...exit, state: EVIL }], refused_notices: [notice], comparison: { result: "differs", difference: EVIL, without_server_since: null } },
    { name: EVIL },
    EVIL
  );
  assert.ok(!html.includes("<img"));
  assert.ok(html.includes("&lt;img"));
});
