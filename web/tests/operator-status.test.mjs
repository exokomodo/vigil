import test from "node:test";
import assert from "node:assert/strict";

import { statusLines } from "../dist/operator-status.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const NOW = 1_797_600_000;

function status(overrides = {}) {
  return {
    version: "0.2.0",
    server_unix_ts: NOW,
    started_at: NOW - 7200,
    checks: { database: "ok", server_keys: "ok", deadman_sweep: "ok", alert_delivery: "ok" },
    last_sweep_at: NOW - 60,
    deletions: "ok",
    deletion_list: "complete",
    database_bytes: 25_400_000,
    alerts: { delivered: 3, failed: 0, dropped: 0, waiting: 1 },
    last_backup: { state: "recent", made_at: NOW - 3600 },
    list_sources: [{ id: "bets", fetched_at: NOW - 3600, problem: null, next_try_at: null }],
    list_made_at: NOW - 3000,
    list_remake_failed: false,
    apple_push: {
      configured: true,
      certificate: "valid",
      certificate_expires_at: NOW + 200 * 86_400,
      topic: "com.apple.mgmt.External.test",
      pushes_accepted: 4,
      pushes_failed: 1,
      pushes_rejected: 0,
    },
    ...overrides,
  };
}

const line = (label, overrides) => statusLines(status(overrides), format).find((entry) => entry.label === label);

test("a healthy server has no warning", () => {
  const lines = statusLines(status(), format);
  assert.equal(new Set(lines.map((entry) => entry.label)).size, lines.length);
  assert.ok(lines.every(({ badge }) => badge === undefined || badge.tone === "ok"));
  assert.equal(line("Size of the database").text, "25 MB");
  assert.equal(line("Alerts since the server started").text, "3 delivered, 0 not delivered, 1 waiting");
});

test("what is not known is never shown as working", () => {
  for (const state of ["unknown", "a state from a later server"]) {
    const { badge } = line("Watching for silent devices", { checks: { deadman_sweep: state } });
    assert.deepEqual(badge, { tone: "warn", word: "Unknown" });
  }
  assert.equal(line("Database", { checks: { database: "failing" } }).badge.tone, "bad");
  assert.equal(line("a_new_check", { checks: { a_new_check: "ok" } }).badge.tone, "ok");
  assert.equal(line("Last look for silent devices", { last_sweep_at: null }).text, "None since the server started");
  for (const state of ["not_set_up", "none_found", "unreadable", "recent"]) {
    const { badge, text } = line("Last backup", { last_backup: { state } });
    assert.equal(badge.tone, "warn", state);
    assert.ok(text.endsWith("."), state);
  }
});

test("each check that fails says what to do", () => {
  const failing = Object.fromEntries(Object.keys(status().checks).map((check) => [check, "failing"]));
  const lines = statusLines(status({ checks: failing }), format).slice(0, 4);
  assert.ok(lines.every(({ badge }) => badge.tone === "bad"));
  assert.match(lines[0].text, /restart the server/);
  assert.match(lines[1].text, /belongs to other keys.*or it does not say to which\. Restore the last backup/);
  assert.match(lines[2].text, /nobody may be told about a silent device.*restart the server/);
  assert.match(lines[3].text, /not sent\. Restart the server/);
  assert.ok(statusLines(status(), format).slice(0, 4).every(({ text }) => text === ""));
});

test("a deletion that failed stands out, and an unknown one is not shown as working", () => {
  const failing = line("Deleting old records", { deletions: "failing" });
  assert.equal(failing.badge.tone, "bad");
  assert.match(failing.text, /holds could not be read/);
  for (const deletions of ["unknown", undefined, "a later word"]) {
    const { badge, text } = line("Deleting old records", { deletions });
    assert.equal(badge.word, "Unknown");
    assert.match(text, /Not known/);
  }
});

test("a list of deletions that is lost, old or unknown is never shown as saved", () => {
  const list = (deletion_list) => line("List of deleted records and accounts", { deletion_list });
  assert.equal(list("complete").badge.tone, "ok");
  assert.match(list("incomplete").text, /deleted records and accounts may be back/);
  for (const state of ["not_saved", "incomplete", "not_repeated", "damaged"]) {
    assert.equal(list(state).badge.tone, "bad", state);
  }
  for (const state of ["only_beside_database", "not_in_backup_folder"]) {
    assert.equal(list(state).badge.tone, "warn", state);
  }
  for (const state of ["unknown", undefined, "a later word"]) {
    assert.equal(list(state).badge.word, "Unknown");
    assert.match(list(state).text, /did not say whether this list is saved/);
  }
});

test("lost alerts and an old backup stand out", () => {
  const lost = line("Alerts since the server started", {
    alerts: { delivered: 0, failed: 2, dropped: 1, waiting: 0 },
  });
  assert.equal(lost.text, "0 delivered, 3 not delivered, 0 waiting");
  assert.equal(lost.badge.tone, "warn");
  assert.equal(line("Last backup", { last_backup: { state: "old", made_at: 1 } }).badge.word, "Old");
});

test("a list that is old, missing or not fetched is said", () => {
  const lists = (list_sources) => line("Lists of sites", { list_sources });
  assert.match(lists(null).text, /does not fetch them\. It was started with --fetch-lists false\. Start it without that/);
  assert.doesNotMatch(line("Lists of sites", { list_sources: null, list_made_at: null }).text, /stays in use/);
  const turnedOff = line("Lists of sites", { list_sources: null, list_made_at: NOW - 86_400 });
  assert.match(turnedOff.text, /The one from 17 Dec 2026.* stays in use and gets old/);
  const good = { id: "bets", fetched_at: NOW, problem: null };
  const old = { id: "adult", fetched_at: NOW - 86_400, problem: "unreachable", next_try_at: NOW + 300 };
  const never = { id: "social", fetched_at: null, problem: null };
  assert.equal(lists([good]).badge, undefined);
  const { text, badge } = lists([good, old, never]);
  assert.equal(badge.tone, "warn");
  assert.match(text, /17 Dec 2026/);
  assert.match(text, /Never fetched: social\. adult was not renewed: it did not answer\. The server tries again after 18 Dec 2026/);
  const failed = lists([{ ...never, problem: "unreachable", next_try_at: null }]);
  assert.equal(failed.badge.word, "None fetched");
  assert.match(failed.text, /None yet\. social was not renewed: it did not answer/);
  assert.match(failed.text, /When the server tries again is unknown\./);
  assert.match(lists([{ ...old, next_try_at: NOW }]).text, /tries again soon\./);
  assert.equal(lists([never]).text, "None yet.");
  assert.deepEqual(lists([never]).badge, { tone: "warn", word: "Unknown" });
  assert.match(lists([{ ...old, problem: "a later word" }]).text, /the reason is unknown/);
});

test("a list that could not be made again is said, with the age of the one in use", () => {
  const failed = (list_made_at) => line("Lists of sites", { list_remake_failed: true, list_made_at });
  assert.equal(failed(NOW - 86_400).badge.word, "Not renewed");
  assert.match(failed(NOW - 86_400).text, /could not be made again.*Devices keep the one from 17 Dec 2026/);
  assert.match(failed(null).text, /There is none yet/);
});

test("sizes are short", () => {
  const size = (database_bytes) => line("Size of the database", { database_bytes }).text;
  assert.deepEqual([4096, 1_000_000, 2_340_000_000].map(size), ["less than 1 MB", "1 MB", "2.3 GB"]);
});

test("the push certificate is shown with its end, and an unknown or missing one stands out", () => {
  const push = status().apple_push;
  assert.equal(line("Waking Apple devices").badge, undefined);
  assert.match(line("Waking Apple devices").text, /ends .*2027.* 4 taken by Apple, 1 failed and tried again, 0 to devices/);
  const off = line("Waking Apple devices", { apple_push: { ...push, configured: false, certificate: "not_configured" } });
  assert.deepEqual(off.badge, { tone: "warn", word: "Off" });
  assert.match(off.text, /--apns-cert and --apns-key/);
  const soon = line("Waking Apple devices", { apple_push: { ...push, certificate: "expires_soon" } });
  assert.deepEqual(soon.badge, { tone: "warn", word: "Ends soon" });
  assert.match(soon.text, /Renew it with Apple/);
  assert.equal(line("Waking Apple devices", { apple_push: { ...push, certificate: "expired" } }).badge.tone, "bad");
  assert.deepEqual(line("Waking Apple devices", { apple_push: { ...push, certificate: "later" } }).badge, { tone: "warn", word: "Unknown" });
  assert.deepEqual(line("Waking Apple devices", { apple_push: undefined }).badge, { tone: "warn", word: "Unknown" });
});
