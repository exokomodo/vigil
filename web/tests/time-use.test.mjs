import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/time-use.js";
import * as source from "../src/time-use.ts";

const seconds = (secs) => `${secs}s`;
const escape = (text) => text.replaceAll("<", "&lt;");
const label = (id) => id;

function week(overrides = {}) {
  return {
    user_id: "usr_sam",
    from: "2026-12-14",
    to: "2026-12-15",
    utc_offset_min: 0,
    generated_at: 0,
    days: [
      { date: "2026-12-14", weekday: "Monday", categories: { social: 120, video: 30 }, unread_seconds: 0, unread_not_stated: false, browser_reported_seconds: null, incomplete: false },
      { date: "2026-12-15", weekday: "Tuesday", categories: null, unread_seconds: 0, unread_not_stated: false, browser_reported_seconds: null, incomplete: true },
    ],
    baseline_days: 3,
    usual: null,
    outliers: [],
    uncategorized_apps: [],
    uncategorized_apps_not_shown: 0,
    signed_limits: [],
    limits_reached: null,
    limits_overridden: null,
    devices: [{ device_id: "dev_laptop", last_report_at: 10, refused_items: 0 }],
    silence: { gap_count: 1, open_gap_count: 0, sequence_gap_count: 0, silent_sec: 90, server_down_sec: 0 },
    pauses: { paused_sec: 60, travel_sec: 0, unreadable_count: 0 },
    ...overrides,
  };
}

for (const [name, { timeUseTableHtml, timeUseNotesHtml, signedLimitsHtml, limitText }] of Object.entries({ dist, source })) {
  test(`${name}: a day without reports is unknown, not zero, and a reported day shows zero`, () => {
    const html = timeUseTableHtml(week(), seconds, escape);
    assert.match(html, /<th scope="row">social<\/th><td>120s<\/td><td>unknown<\/td>/);
    assert.match(html, /<th scope="row">video<\/th><td>30s<\/td><td>unknown<\/td>/);
    assert.match(html, /Tuesday<br>2026-12-15<br><span class="muted">incomplete<\/span>/);
  });

  test(`${name}: a category is shown as zero on another reported day`, () => {
    const days = [
      { date: "2026-12-14", weekday: "Monday", categories: { social: 120 }, unread_seconds: 0, unread_not_stated: false, browser_reported_seconds: null, incomplete: false },
      { date: "2026-12-15", weekday: "Tuesday", categories: { video: 5 }, unread_seconds: 0, unread_not_stated: false, browser_reported_seconds: null, incomplete: false },
    ];
    const html = timeUseTableHtml(week({ days }), seconds, escape);
    assert.match(html, /<th scope="row">social<\/th><td>120s<\/td><td>0s<\/td>/);
  });

  test(`${name}: a day says how much of it was not measured`, () => {
    const [monday, tuesday] = week().days;
    const marks = (day) => timeUseTableHtml(week({ days: [day] }), seconds, escape);
    assert.match(marks({ ...monday, unread_seconds: 60 }), /2026-12-14<br><span class="muted">60s not measured<\/span>/);
    assert.match(marks({ ...tuesday, unread_seconds: 90 }), /90s not measured<\/span><br><span class="muted">incomplete/);
    for (const unread_seconds of [0, 59, null]) {
      assert.doesNotMatch(marks({ ...monday, unread_seconds }), /not measured/);
    }
    const notes = (days) => timeUseNotesHtml(week({ days }), seconds, escape, label);
    assert.doesNotMatch(notes([monday, tuesday]), /did not say/);
    assert.match(notes([{ ...monday, unread_not_stated: true }]), /did not say how much time it could not measure/);
  });

  test(`${name}: a day says how much of it only a browser reported`, () => {
    const [monday] = week().days;
    const both = (browser_reported_seconds) => {
      const shown = week({ days: [{ ...monday, browser_reported_seconds, unread_seconds: 90 }] });
      return timeUseTableHtml(shown, seconds, escape) + timeUseNotesHtml(shown, seconds, escape, label);
    };
    assert.match(both(60), /60s reported<br>by the browser<\/span><br><span class="muted">90s not measured/);
    assert.match(both(60), /It was not measured by the device\./);
    assert.match(both(60), /A limit that names one browser does not count time that only the browser reported\./);
    for (const too_little of [null, 0, 59]) {
      assert.doesNotMatch(both(too_little), /browser/);
    }
  });

  test(`${name}: with nothing reported the table says so`, () => {
    const days = week().days.map((day) => ({ ...day, categories: null }));
    const html = timeUseTableHtml(week({ days }), seconds, escape);
    assert.match(html, /No device reported time use in this week/);
  });

  test(`${name}: the notes say what is unknown and what was too little to compare`, () => {
    const html = timeUseNotesHtml(week(), seconds, escape, label);
    assert.match(html, /Not enough earlier usage to compare with yet: 3 days with usage/);
    assert.match(html, /Limits reached: unknown\. Overrides used: unknown\./);
    assert.match(html, /: 1 silent period, 90s silent, 0s while the server was down/);
    assert.match(html, /60s under a pause of filtering, 0s in a travel window/);
  });

  test(`${name}: apps without a category are listed and escaped, and unknown is not shown as none`, () => {
    const uncategorized_apps = [
      { app_id: "org.example.<b>", foreground_seconds: 90 },
      { app_id: "code", foreground_seconds: 5 },
    ];
    const html = timeUseNotesHtml(week({ uncategorized_apps, uncategorized_apps_not_shown: 3 }), seconds, escape);
    assert.match(html, /<li>org\.example\.&lt;b>: 90s<\/li><li>code: 5s<\/li>/);
    assert.match(html, /3 more with less time are not shown/);
    assert.match(timeUseNotesHtml(week(), seconds, escape), /Category<\/h3><p>None in the time that was reported/);
    const days = week().days.map((day) => ({ ...day, categories: null }));
    assert.match(timeUseNotesHtml(week({ days }), seconds, escape), /Category<\/h3><p>Unknown, because no device/);
  });

  test(`${name}: outliers are listed and escaped`, () => {
    const html = timeUseNotesHtml(
      week({ usual: {}, outliers: ["Monday: <b>2h</b> social"], limits_reached: 2 }),
      seconds,
      escape
    );
    assert.match(html, /<li>Monday: &lt;b>2h&lt;\/b> social<\/li>/);
    assert.match(html, /Limits reached: 2\./);
    assert.match(timeUseNotesHtml(week({ usual: {} }), seconds, escape, label), /No day stood out/);
  });

  test(`${name}: a limit reads as a sentence with every rule in it`, () => {
    const limit = {
      id: "social",
      apps: ["category:social", "category:video", "org.example.App"],
      daily_budget_minutes: 90,
      max_opens_per_day: 1,
      cool_down_minutes: 10,
      blocked_schedules: [
        { days: ["mon", "tue", "wed"], block_start_local: "21:00", block_end_local: "07:00" },
        { days: ["sun"], block_start_local: "00:00", block_end_local: "00:00" },
      ],
      mode: "strict",
    };
    assert.equal(
      limitText(limit),
      "social and video apps and org.example.App: at most 90 minutes a day; opened at most 1 time a day; " +
        "10 minutes of waiting after each use; not from 21:00 to 07:00 on Monday, Tuesday and Wednesday; " +
        "not at all on Sunday. Meant to block until it resets or a moderator allows more."
    );
    const withWebsites = { id: "a", apps: ["category:video"], daily_budget_minutes: 60, include_websites: true, mode: "soft" };
    assert.match(limitText(withWebsites), /video apps: at most 60 minutes a day, together with websites of the same kind\./);
    assert.match(limitText({ id: "a", apps: ["x"], mode: "soft" }), /no rule this page knows\. A warning only\./);
    assert.match(limitText({ id: "a", apps: ["x"], mode: "later" }), /Mode: later\./);
  });

  test(`${name}: limits are grouped by device, and an unknown is not shown as none`, () => {
    const limits = [{ id: "a", apps: ["<b>"], daily_budget_minutes: 5, mode: "soft" }];
    const device = (device_name, rest) => ({ device_id: device_name, device_name, policy_version: 1, ...rest });
    const html = signedLimitsHtml(
      [
        device("laptop", { limits }),
        device("phone", { limits }),
        device("tablet", { limits: null }),
        device("desktop", { limits: null, policy_version: null }),
        device("<i>tv", { limits: [] }),
      ],
      escape,
      label
    );
    assert.match(html, /laptop, phone: <\/p><ul><li>&lt;b>: at most 5 minutes a day/);
    assert.match(html, /tablet: unknown, because/);
    assert.match(html, /desktop: no policy is signed yet/);
    assert.match(html, /&lt;i>tv: the policy sets no app limits/);
    assert.match(signedLimitsHtml([], escape, label), /no device is enrolled/);
  });

  test(`${name}: two devices with one name stay apart`, () => {
    const devices = ["dev_1", "dev_2"].map((device_id) => ({
      device_id,
      device_name: "linux-workstation",
      policy_version: 1,
      limits: [],
    }));
    const html = signedLimitsHtml(devices, escape, (id) => `linux-workstation (${id})`);
    assert.match(html, /linux-workstation \(dev_1\), linux-workstation \(dev_2\): the policy sets no app limits/);
  });
}
