import test from "node:test";
import assert from "node:assert/strict";

import { lastBackupHtml } from "../dist/last-backup.js";

const at = (iso) => Date.parse(iso) / 1000;
const NOW = at("2026-12-18T07:00:00Z");
const words = (html) => html.replace(/<[^>]*>/g, "");

const text = (state, made, timeZone = "UTC") =>
  words(
    lastBackupHtml(
      { state, made_at: made && at(made), server_unix_ts: NOW },
      { locale: "en-US", timeZone }
    )
  );

test("a recent copy is named by the reader's day", () => {
  assert.equal(text("recent", "2026-12-18T00:00:00Z"), "Last backup: today.");
  assert.equal(text("recent", "2026-12-17T23:59:00Z"), "Last backup: yesterday.");
  assert.equal(text("recent", "2026-12-16T08:00:00Z"), "Last backup: 2 days ago.");
  assert.equal(text("recent", "2026-12-18T00:00:00Z", "America/New_York"), "Last backup: yesterday.");
  // The clock of whoever made it may be a little ahead.
  assert.equal(text("recent", "2026-12-18T07:04:00Z"), "Last backup: today.");
});

test("an old copy is a warning with its age", () => {
  assert.equal(
    text("old", "2026-12-09T06:00:00Z"),
    "Old The last backup is 9 days old. Tell whoever runs the server."
  );
  assert.equal(
    text("old", "2026-12-16T06:59:00Z"),
    "Old The last backup is 2 days old. Tell whoever runs the server."
  );
});

test("without a known copy it says so, whatever else the answer holds", () => {
  for (const state of ["not_set_up", "none_found"]) {
    assert.equal(
      text(state),
      "Unknown Vigil does not know of a backup. Ask whoever runs the server."
    );
  }
  const unknown =
    "Unknown Vigil cannot tell when the last backup was made. Tell whoever runs the server.";
  assert.equal(text("unreadable"), unknown);
  assert.equal(text("recent"), unknown);
  assert.equal(text("a_newer_state", "2026-12-18T00:00:00Z"), unknown);
});

test("the exact time is there for whoever looks", () => {
  const html = lastBackupHtml(
    { state: "recent", made_at: at("2026-12-18T00:00:00Z"), server_unix_ts: NOW },
    { locale: "en-US", timeZone: "UTC" }
  );
  assert.match(html, /datetime="2026-12-18T00:00:00Z"/);
  assert.match(html, /title="Dec 18, 2026, .*2026-12-18T00:00:00Z \(UTC\)"/);
});
