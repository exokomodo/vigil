import test from "node:test";
import assert from "node:assert/strict";

import { localTime } from "../dist/readable.js";
import { runningPausesHtml } from "../dist/running-pauses.js";

const SOON = 1_797_600_900;
const LATE = 1_797_603_600;
const laptop = { id: "dev_laptop", platform: "linux", deadman_state: "healthy", last_heartbeat_at: 1_797_600_000 };
const given = {
  by_name: "Alex",
  issuer_may_act: true,
  answered_request: false,
  fetched_at: 1_797_600_100,
  refused_at: null,
};

const pause = (change = {}, until = SOON) => ({
  device_id: laptop.id,
  kind: "pause",
  until,
  given: { ...given, ...change },
});
const travel = (change, until = LATE) => ({ ...pause(change, until), kind: "travel_window" });

const text = (html) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const show = (pauses, { device = laptop, reader, unreadable = [] } = {}) =>
  text(runningPausesHtml(device, { pauses, unreadable_device_ids: unreadable }, reader));

test("a pause that the device fetched says until when, who gave it and that reporting goes on", () => {
  const shown = show([pause()]);
  assert.ok(shown.startsWith(`Paused until ${localTime(SOON)} Blocking paused`));
  assert.match(shown, /Reporting goes on\. Given by Alex, without a request\. The device fetched it on /);
  assert.match(show([pause({ answered_request: true })]), /Given by Alex, in answer to a request\./);
});

test("a signed pause that the device did not fetch is not a paused device", () => {
  const shown = show([pause({ fetched_at: null })]);
  assert.ok(shown.startsWith(`Pause until ${localTime(SOON)} Not fetched yet`));
  assert.doesNotMatch(shown, /Paused|Blocking paused/);
  assert.match(show([pause({ fetched_at: null })], { reader: "user" }), /Your device has not picked this up yet/);
});

test("it is unknown whether a device has a pause if it cannot tell", () => {
  for (const platform of ["ios", "macos", "windows", "other"]) {
    const device = { ...laptop, platform };
    const shown = show([pause({ fetched_at: null })], { device });
    assert.match(shown, /^Pause until .* Unknown if it applies .* unknown whether the device has it/);
    assert.doesNotMatch(shown, /Paused|Blocking paused|not fetched/);
    assert.match(show([pause()], { device }), /^Paused until/);
  }
  assert.match(show([pause({ fetched_at: null })], { device: { ...laptop, platform: "android" } }), /Not fetched yet/);
});

test("a refused pause is not a running one", () => {
  const shown = show([pause({ refused_at: 1_797_600_200 })]);
  assert.match(shown, /^Pause until .* Refused by the device .*it does not apply there/);
  assert.doesNotMatch(shown, /Paused|Blocking paused/);
  const both = show([pause({ refused_at: 1_797_600_200 }, SOON), pause({}, LATE)]);
  assert.ok(both.startsWith(`Paused until ${localTime(LATE)}`));
  assert.doesNotMatch(both, /Refused/);
});

test("a pause that is not handed out any more is not promised", () => {
  const withdrawn = show([pause({ issuer_may_act: false, fetched_at: null })]);
  assert.match(withdrawn, /^Pause until .* Not handed out .*does not give it to the device any more/);
  assert.match(show([pause({ issuer_may_act: false })]), /^Paused until/);
});

test("of two pauses the later end counts, but only of what the device has", () => {
  const both = show([pause({}, LATE), pause({}, SOON)]);
  assert.ok(both.startsWith(`Paused until ${localTime(LATE)}`));
  assert.ok(!both.includes(localTime(SOON)));
  const waiting = show([pause({ fetched_at: null }, LATE), pause({}, SOON)]);
  assert.ok(waiting.startsWith(`Paused until ${localTime(SOON)}`));
  assert.ok(waiting.includes(`Pause until ${localTime(LATE)} Not fetched yet`));
});

test("a travel window has its own words", () => {
  const shown = show([travel()]);
  assert.ok(shown.startsWith(`Travel window until ${localTime(LATE)} Does not pause blocking`));
  assert.match(shown, /Reporting goes on\./);
  assert.doesNotMatch(shown, /Paused|Blocking paused/);
  assert.match(show([travel({ refused_at: 1 })]), /The device refused it, but Vigil still waits longer/);
  assert.match(show([travel({ issuer_may_act: false })]), /Does not count .*Vigil does not go by it/);
});

test("a pause and a travel window together are both shown, each with its end", () => {
  const shown = show([travel(), pause()]);
  assert.ok(shown.startsWith(`Paused until ${localTime(SOON)}`));
  assert.ok(shown.includes(`Travel window until ${localTime(LATE)}`));
  assert.match(shown, /The pause above is separate and has its own end/);
});

test("a pause by offline code does not claim who gave it", () => {
  const shown = show([{ ...pause(), given: null }]);
  assert.match(shown, /^Paused until .*an offline code was used\. Vigil does not know who gave the code/);
});

test("nothing is shown only if the server says that nothing runs", () => {
  assert.equal(show([]), "");
  assert.equal(show([{ ...pause(), device_id: "dev_other" }]), "");
  for (const reader of ["ally", "user"]) {
    assert.match(runningPausesHtml(laptop, undefined, reader), /unknown whether blocking is paused .*could not be loaded/);
  }
  assert.match(show([], { unreadable: [laptop.id] }), /^It is unknown whether blocking is paused .*cannot read/);
  assert.match(show([pause()], { unreadable: [laptop.id] }), /Something else may run here too/);
  assert.equal(show([], { unreadable: ["dev_other"] }), "");
  assert.equal(runningPausesHtml({ ...laptop, deadman_state: "unenrolled" }, undefined), "");
});

test("a name cannot add markup", () => {
  assert.ok(!runningPausesHtml(laptop, { pauses: [pause({ by_name: "<img>" })], unreadable_device_ids: [] }).includes("<img>"));
});
