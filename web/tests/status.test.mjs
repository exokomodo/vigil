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

// A window of `height` with one banner at its top, and a focused control from `top` to `bottom`.
function fakePage(t, { height, bannerHeight, top, bottom }) {
  const classes = new Set();
  const padding = {};
  const scrolled = [];
  const banner = {
    classList: {
      contains: (name) => classes.has(name),
      toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
    },
    contains: () => false,
    getBoundingClientRect: () => ({ top: 0, bottom: bannerHeight, height: bannerHeight }),
    scrollIntoView: () => scrolled.push("banner"),
  };
  const focused = {
    contains: () => false,
    getBoundingClientRect: () => ({ top, bottom }),
    scrollIntoView: () => scrolled.push("focused"),
  };
  const fakes = {
    window: { innerHeight: height, addEventListener: () => undefined },
    document: {
      activeElement: focused,
      documentElement: { style: { setProperty: (name, value) => (padding[name] = value) } },
    },
    ResizeObserver: class {
      observe() {}
    },
  };
  for (const [name, value] of Object.entries(fakes)) {
    const before = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
    t.after(() => (before ? Object.defineProperty(globalThis, name, before) : delete globalThis[name]));
  }
  return { banner, scrolled, stays: () => classes.has("banner-stays"), padding: () => padding["--banner-height"] };
}

for (const [name, { showStatus, staysInView, keepResultsInView }] of Object.entries({ dist, source })) {
  test(`${name}: news and errors go to their own region and replace each other`, () => {
    const banner = fakeBanner();
    showStatus(banner, "Sign-in failed", true);
    assert.deepEqual(shown(banner), ["banner banner-error", "", "Sign-in failed"]);
    showStatus(banner, "Signed in", false);
    assert.deepEqual(shown(banner), ["banner banner-ok", "Signed in", ""]);
  });

  test(`${name}: a banner stays only while it leaves most of the window free`, () => {
    assert.equal(staysInView(126, 844), true);
    assert.equal(staysInView(102, 390), true);
    assert.equal(staysInView(126, 390), false);
    assert.equal(staysInView(0, 844), false);
  });

  test(`${name}: a result stays in view and never covers what has the focus`, (t) => {
    const page = fakePage(t, { height: 844, bannerHeight: 100, top: 40, bottom: 80 });
    keepResultsInView([page.banner])(page.banner, true);
    assert.equal(page.stays(), true);
    assert.equal(page.padding(), "100px");
    assert.deepEqual(page.scrolled, ["focused"]);
  });

  test(`${name}: a result moves nothing when the focus is clear of it`, (t) => {
    const page = fakePage(t, { height: 844, bannerHeight: 100, top: 300, bottom: 340 });
    keepResultsInView([page.banner])(page.banner, true);
    assert.deepEqual(page.scrolled, []);
  });

  test(`${name}: a result that is too tall to stay is scrolled to`, (t) => {
    const page = fakePage(t, { height: 256, bannerHeight: 100, top: 40, bottom: 80 });
    keepResultsInView([page.banner])(page.banner, true);
    assert.equal(page.stays(), false);
    assert.equal(page.padding(), "0px");
    assert.deepEqual(page.scrolled, ["banner"]);
  });

  test(`${name}: news that is not a result lets go of the window`, (t) => {
    const page = fakePage(t, { height: 844, bannerHeight: 100, top: 40, bottom: 80 });
    const keep = keepResultsInView([page.banner]);
    keep(page.banner, true);
    keep(page.banner, false);
    assert.equal(page.stays(), false);
    assert.equal(page.padding(), "0px");
  });
}
