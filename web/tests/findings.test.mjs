import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/findings.js";
import * as source from "../src/findings.ts";

const finding = (rule, confidence) => ({
  id: 1,
  device_id: "dev_laptop",
  gap_id: null,
  rule,
  rules_version: 2,
  confidence,
  started_at: 0,
  ended_at: 3600,
  detected_at: 3600,
});

for (const [name, { findingText }] of Object.entries({ dist, source })) {
  test(`${name}: each rule is described in plain words with its confidence`, () => {
    for (const rule of [
      "use_without_lookups",
      "use_during_silence",
      "gateway_saw_silent_device",
      "analysis_off_during_browsing",
    ]) {
      const text = findingText(finding(rule, "high"));
      assert.doesNotMatch(text, /disagree/, rule);
      assert.match(text, /\(high confidence, rules version 2\)\.$/, rule);
    }
    assert.match(findingText(finding("use_without_lookups", "medium")), /bypassed \(medium confidence/);
  });

  test(`${name}: a rule or confidence it does not know is named, not hidden`, () => {
    assert.equal(
      findingText(finding("battery_drop", "sure")),
      'Signals of the device disagree (rule "battery_drop") (unknown confidence, rules version 2).'
    );
  });
}
