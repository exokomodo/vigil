import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/time-use.js";
import * as source from "../src/time-use.ts";

const seconds = (secs) => `${secs}s`;
const escape = (text) => text.replaceAll("<", "&lt;");

function week(overrides = {}) {
  return {
    user_id: "usr_sam",
    from: "2026-12-14",
    to: "2026-12-15",
    utc_offset_min: 0,
    generated_at: 0,
    days: [
      { date: "2026-12-14", weekday: "Monday", categories: { social: 120, video: 30 }, incomplete: false },
      { date: "2026-12-15", weekday: "Tuesday", categories: null, incomplete: true },
    ],
    baseline_days: 3,
    usual: null,
    outliers: [],
    limits_reached: null,
    limits_overridden: null,
    devices: [{ device_id: "dev_laptop", last_report_at: 10, refused_items: 0 }],
    silence: { gap_count: 1, open_gap_count: 0, sequence_gap_count: 0, silent_sec: 90, server_down_sec: 0 },
    pauses: { paused_sec: 60, travel_sec: 0, unreadable_count: 0 },
    ...overrides,
  };
}

for (const [name, { timeUseTableHtml, timeUseNotesHtml }] of Object.entries({ dist, source })) {
  test(`${name}: a day without reports is unknown, not zero, and a reported day shows zero`, () => {
    const html = timeUseTableHtml(week(), seconds, escape);
    assert.match(html, /<th scope="row">social<\/th><td>120s<\/td><td>unknown<\/td>/);
    assert.match(html, /<th scope="row">video<\/th><td>30s<\/td><td>unknown<\/td>/);
    assert.match(html, /Tuesday<br>2026-12-15<br><span class="muted">incomplete<\/span>/);
  });

  test(`${name}: a category is shown as zero on another reported day`, () => {
    const days = [
      { date: "2026-12-14", weekday: "Monday", categories: { social: 120 }, incomplete: false },
      { date: "2026-12-15", weekday: "Tuesday", categories: { video: 5 }, incomplete: false },
    ];
    const html = timeUseTableHtml(week({ days }), seconds, escape);
    assert.match(html, /<th scope="row">social<\/th><td>120s<\/td><td>0s<\/td>/);
  });

  test(`${name}: with nothing reported the table says so`, () => {
    const days = week().days.map((day) => ({ ...day, categories: null }));
    const html = timeUseTableHtml(week({ days }), seconds, escape);
    assert.match(html, /No device reported time use in this week/);
  });

  test(`${name}: the notes say what is unknown and what was too little to compare`, () => {
    const html = timeUseNotesHtml(week(), seconds, escape);
    assert.match(html, /Not enough earlier usage to compare with yet: 3 days with usage/);
    assert.match(html, /Limits reached: unknown\. Overrides used: unknown\./);
    assert.match(html, /1 silent periods, 90s silent, 0s while the server was down/);
    assert.match(html, /60s under a pause of filtering, 0s in a travel window/);
  });

  test(`${name}: outliers are listed and escaped`, () => {
    const html = timeUseNotesHtml(
      week({ usual: {}, outliers: ["Monday: <b>2h</b> social"], limits_reached: 2 }),
      seconds,
      escape
    );
    assert.match(html, /<li>Monday: &lt;b>2h&lt;\/b> social<\/li>/);
    assert.match(html, /Limits reached: 2\./);
    assert.match(timeUseNotesHtml(week({ usual: {} }), seconds, escape), /No day stood out/);
  });
}
