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

/** An element with what `showProblem` uses. `log` has what happens to the page, in order. */
function fakeElement(log, id) {
  const attributes = {};
  const listeners = [];
  return {
    id,
    attributes,
    offsetParent: {},
    closest: () => null,
    after: (el) => log.push(["after", id, el.textContent]),
    before: (el) => log.push(["before", id, el.textContent]),
    remove: () => log.push(["removed"]),
    focus: () => log.push(["focus", id, { ...attributes }]),
    scrollIntoView() {
      log.push(["seen", this.id]);
    },
    setAttribute: (key, value) => (attributes[key] = value),
    removeAttribute: (key) => delete attributes[key],
    addEventListener: (type, listener) => listeners.push([type, listener]),
    fire: (type) => listeners.filter(([of]) => of === type).forEach(([, listener]) => listener()),
  };
}

function fakeForm(t) {
  const log = [];
  const [field, submit] = [fakeElement(log, "field"), fakeElement(log, "submit")];
  const form = Object.assign(fakeElement(log, "form"), { querySelector: () => submit });
  const before = globalThis.document;
  globalThis.document = { activeElement: submit, createElement: () => fakeElement(log) };
  t.after(() => (globalThis.document = before));
  return { log, field, form };
}

for (const [name, { showStatus, showProblem }] of Object.entries({ dist, source })) {
  test(`${name}: news and errors go to their own region and replace each other`, () => {
    const banner = fakeBanner();
    showStatus(banner, "Sign-in failed", true);
    assert.deepEqual(shown(banner), ["banner banner-error", "", "Sign-in failed"]);
    showStatus(banner, "Signed in", false);
    assert.deepEqual(shown(banner), ["banner banner-ok", "Signed in", ""]);
  });

  test(`${name}: a problem goes beside its field, which gets the focus and says it once`, (t) => {
    const banner = fakeBanner();
    const { log, field, form } = fakeForm(t);
    showProblem(banner, form, "Too short", field);
    const marks = { "aria-invalid": "true", "aria-describedby": "form-problem" };
    assert.deepEqual(log, [["after", "field", "Too short"], ["focus", "field", marks], ["seen", "form-problem"]]);
    // The description of the field is read out with the focus.
    assert.deepEqual(shown(banner), ["visually-hidden", "", ""]);

    field.fire("input");
    assert.deepEqual(field.attributes, {});
    assert.deepEqual(log.at(-1), ["removed"]);
  });

  test(`${name}: a field that has the focus already is not read out again, so the live region says it`, (t) => {
    const banner = fakeBanner();
    const { field, form } = fakeForm(t);
    document.activeElement = field;
    showProblem(banner, form, "Too short", field);
    assert.deepEqual(shown(banner), ["visually-hidden", "", "Too short"]);
    form.fire("submit");
    assert.deepEqual(shown(banner), ["visually-hidden", "", ""]);
  });

  test(`${name}: a problem without a field goes above the button, and the live region says it`, (t) => {
    const banner = fakeBanner();
    const { log, form } = fakeForm(t);
    showProblem(banner, form, "No answer");
    assert.deepEqual(log, [["before", "submit", "No answer"], ["seen", "form-problem"]]);
    assert.deepEqual(shown(banner), ["visually-hidden", "", "No answer"]);
    showStatus(banner, "Done", false);
    assert.deepEqual(log.at(-1), ["removed"]);
    assert.deepEqual(shown(banner), ["banner banner-ok", "Done", ""]);
  });

  test(`${name}: what cleared the last problem leaves the next one alone`, (t) => {
    const { log, field, form } = fakeForm(t);
    showProblem(fakeBanner(), form, "First");
    showProblem(fakeBanner(), form, "Second", field);
    const steps = log.length;
    form.fire("input");
    assert.equal(log.length, steps);
    assert.equal(field.attributes["aria-invalid"], "true");
  });

  test(`${name}: a problem of a form that went away is in the banner`, (t) => {
    const { log, form } = fakeForm(t);
    form.offsetParent = null;
    const banner = Object.assign(fakeBanner(), { scrollIntoView: () => log.push(["seen", "banner"]) });
    showProblem(banner, form, "Your session has ended");
    assert.deepEqual(shown(banner), ["banner banner-error", "", "Your session has ended"]);
    assert.deepEqual(log, [["seen", "banner"]]);
  });
}
