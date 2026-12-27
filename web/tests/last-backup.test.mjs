import test from "node:test";
import assert from "node:assert/strict";

import { lastBackupHtml } from "../dist/last-backup.js";

const at = (iso) => Date.parse(iso) / 1000;
const NOW = at("2026-12-18T07:00:00Z");

const show = (state, made, timeZone = "UTC") =>
  lastBackupHtml(
    { state, made_at: made && at(made), server_unix_ts: NOW },
    { locale: "en-US", timeZone }
  );

test("a recent copy is named by the reader's day", () => {
  const today = /^Last backup: <time [^>]*>today<\/time>\.$/;
  const yesterday = /^Last backup: <time [^>]*>yesterday<\/time>\.$/;
  assert.match(show("recent", "2026-12-18T00:00:00Z"), today);
  assert.match(show("recent", "2026-12-17T23:59:00Z"), yesterday);
  assert.match(
    show("recent", "2026-12-16T08:00:00Z"),
    /^Last backup: <time [^>]*>2 days ago<\/time>\.$/
  );
  assert.match(show("recent", "2026-12-18T00:00:00Z", "America/New_York"), yesterday);
  // The clock of whoever made it may be a little ahead.
  assert.match(show("recent", "2026-12-18T07:04:00Z"), today);
});

test("an old copy is a warning with its age", () => {
  assert.match(
    show("old", "2026-12-09T06:00:00Z"),
    /^<span class="badge badge-warn">Old<\/span> The last backup is <time [^>]*>9 days<\/time> old\. Tell whoever runs the server\.$/
  );
  assert.match(show("old", "2026-12-16T06:59:00Z"), /badge-warn">Old<[^]*>2 days<\/time> old\./);
});

test("without a known copy it says so, whatever else the answer holds", () => {
  const badge = `<span class="badge badge-warn">Unknown</span>`;
  for (const state of ["not_set_up", "none_found"]) {
    assert.equal(
      show(state),
      `${badge} Vigil does not know of a backup. Ask whoever runs the server.`
    );
  }
  const unknown = `${badge} Vigil cannot tell when the last backup was made. Tell whoever runs the server.`;
  assert.equal(show("unreadable"), unknown);
  assert.equal(show("recent"), unknown);
  assert.equal(show("a_newer_state", "2026-12-18T00:00:00Z"), unknown);
});

test("the exact time is there for whoever looks", () => {
  const html = show("recent", "2026-12-18T00:00:00Z");
  assert.match(html, /datetime="2026-12-18T00:00:00Z"/);
  assert.match(html, /title="Dec 18, 2026, .*2026-12-18T00:00:00Z \(UTC\)"/);
});
