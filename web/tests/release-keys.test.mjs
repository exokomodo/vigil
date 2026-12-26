import test from "node:test";
import assert from "node:assert/strict";

import { releaseKeysHtml } from "../dist/release-keys.js";

const keys = (holders, threshold, notBefore = 0) => ({
  device_id: "dev_1",
  reported_at: 1,
  version: 1,
  threshold,
  holders: Array.from({ length: holders }, (_, i) => `modkey_${i}`),
  release_not_before: notBefore,
});

test("a device that one lost key would lock is not shown as healthy", () => {
  for (const [holders, threshold] of [[2, 2], [3, 3]]) {
    const html = releaseKeysHtml(keys(holders, threshold), false);
    assert.ok(!html.includes("badge-ok"));
    assert.match(html, new RegExp(`needs ${threshold} of ${holders} .*nobody can ever release.*One more key holder`));
  }
  const spare = releaseKeysHtml(keys(3, 2), false);
  assert.match(spare, /badge-ok.*needs 2 of 3/);
  assert.ok(!spare.includes("loses their key"));
});

test("a device that waits after a change says until when, and still warns", () => {
  const later = Math.floor(Date.now() / 1000) + 86_400;
  const html = releaseKeysHtml(keys(2, 2, later), false);
  assert.match(html, /badge-warn.*, from <time.*loses their key/);
  assert.ok(!releaseKeysHtml(keys(3, 2, later), false).includes("badge-ok"));
});

test("one holder, no report and a released device each say so", () => {
  assert.match(releaseKeysHtml(keys(1, 2), false), /badge-bad.*only one key holder/);
  assert.match(releaseKeysHtml(undefined, false), /badge-warn.*not reported/);
  assert.match(releaseKeysHtml(keys(0, 2), false), /not reported/);
  assert.match(releaseKeysHtml(keys(2, 2), true), /^<span class="badge badge-info">Released<\/span>$/);
});
