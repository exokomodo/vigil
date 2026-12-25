import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/findings.js";
import * as source from "../src/findings.ts";

const finding = (fields) => ({
  id: 1,
  device_id: "dev_laptop",
  gap_id: null,
  rule: "use_without_lookups",
  rules_version: 2,
  confidence: "medium",
  started_at: 0,
  ended_at: 3600,
  detected_at: 3600,
  summary: "The filter may have been bypassed.",
  confidence_label: "medium confidence",
  evidence: [
    { signal: "Usage", said: "In use for 45m. The rule looks for at least 30m." },
    { signal: "DNS lookups", said: "4 heartbeats counted 0 lookups together. The rule allows at most 5." },
  ],
  unavailable: ["Battery level", "Screen lock and unlock"],
  ...fields,
});

for (const [name, { findingText, evidenceLines, unavailableText }] of Object.entries({ dist, source })) {
  test(`${name}: the summary comes first, with the confidence and rules version`, () => {
    assert.equal(
      findingText(finding({})),
      "The filter may have been bypassed. (medium confidence, rules version 2)"
    );
  });

  test(`${name}: each signal is listed with what it said`, () => {
    assert.deepEqual(evidenceLines(finding({})), [
      "Usage: In use for 45m. The rule looks for at least 30m.",
      "DNS lookups: 4 heartbeats counted 0 lookups together. The rule allows at most 5.",
    ]);
    assert.equal(unavailableText(finding({})), "Not available on this device: Battery level, Screen lock and unlock.");
  });

  test(`${name}: missing evidence is said to be missing, never shown as nothing`, () => {
    const old = finding({ evidence: null, unavailable: null });
    assert.deepEqual(evidenceLines(old), [
      "The evidence for this finding was not recorded, because it was found before Vigil kept evidence.",
    ]);
    assert.equal(unavailableText(old), "Which signals were not available is unknown.");
    assert.equal(unavailableText(finding({ unavailable: [] })), null);
  });
}
