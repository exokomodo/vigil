import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/tab-url.js";
import * as source from "../src/tab-url.ts";

function visit(recordTab, search, tab) {
  const pushed = [];
  globalThis.window = {
    location: { search },
    history: { pushState: (_state, _title, url) => pushed.push(url) },
  };
  try {
    recordTab(tab);
  } finally {
    delete globalThis.window;
  }
  return pushed;
}

for (const [name, { recordTab, tabFromSearch }] of Object.entries({ dist, source })) {
  test(`${name}: the address names the tab`, () => {
    assert.equal(tabFromSearch(""), "mod");
    assert.equal(tabFromSearch("?tab=mod"), "mod");
    assert.equal(tabFromSearch("?tab=other"), "mod");
    assert.equal(tabFromSearch("?user_id="), "mod");
    assert.equal(tabFromSearch("?tab=user"), "user");
    assert.equal(tabFromSearch("?user_id=usr_1"), "user");
  });

  test(`${name}: only a change of tab adds a history entry`, () => {
    assert.deepEqual(visit(recordTab, "", "mod"), []);
    assert.deepEqual(visit(recordTab, "?user_id=usr_1", "user"), []);
    assert.deepEqual(visit(recordTab, "", "user"), ["/?tab=user"]);
    assert.deepEqual(visit(recordTab, "?tab=user", "mod"), ["/?tab=mod"]);
  });

  test(`${name}: a user ID in the address is not carried over`, () => {
    assert.deepEqual(visit(recordTab, "?user_id=usr_1", "mod"), ["/?tab=mod"]);
  });
}
