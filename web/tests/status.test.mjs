import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/status.js";
import * as source from "../src/status.ts";

function fakeBanner() {
  const regions = {
    '[role="status"]': { textContent: "Ready" },
    '[role="alert"]': { textContent: "" },
  };
  return { className: "banner banner-info", querySelector: (role) => regions[role], regions };
}

const shown = ({ className, regions }) => [
  className,
  ...Object.values(regions).map((region) => region.textContent),
];

for (const [name, { showStatus }] of Object.entries({ dist, source })) {
  test(`${name}: news and errors go to their own region and replace each other`, () => {
    const banner = fakeBanner();
    showStatus(banner, "Sign-in failed", true);
    assert.deepEqual(shown(banner), ["banner banner-error", "", "Sign-in failed"]);
    showStatus(banner, "Signed in", false);
    assert.deepEqual(shown(banner), ["banner banner-ok", "Signed in", ""]);
  });
}
