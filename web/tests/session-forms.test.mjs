import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/session-forms.js";
import * as source from "../src/session-forms.ts";

function fakeModeratorControls(email = "ally@example.org", password = "correct horse battery") {
  const passwordInput = { value: password };
  const emailInput = { value: email };
  const events = [];
  const form = {
    isConnected: true,
    remove() {
      events.push(["remove", passwordInput.value]);
      this.isConnected = false;
    },
    reset() {
      events.push(["reset"]);
      emailInput.value = "";
      passwordInput.value = "";
    },
  };
  const session = {
    hidden: true,
    inserted: null,
    before(node) {
      events.push(["before"]);
      this.inserted = node;
      node.isConnected = true;
    },
  };
  return { controls: { form, password: passwordInput, session }, emailInput, passwordInput, events };
}

function fakeUserControls(code = "ulc_12345") {
  const codeInput = { value: code };
  const form = {
    hidden: false,
    reset() {
      codeInput.value = "";
    },
  };
  const idBox = { hidden: false, open: true };
  const session = { hidden: true };
  return { controls: { form, code: codeInput, idBox, session }, codeInput, form, idBox, session };
}

for (const [name, { syncModeratorSession, syncUserSession }] of Object.entries({ dist, source })) {
  test(`${name}: signing in removes the moderator form first and then clears the detached password`, () => {
    const { controls, emailInput, passwordInput, events } = fakeModeratorControls();
    syncModeratorSession(controls, controls.form, true);

    assert.equal(controls.form.isConnected, false);
    assert.equal(controls.session.hidden, false);
    assert.equal(passwordInput.value, "");
    assert.deepEqual(events, [["remove", "correct horse battery"]]);

    // A later refresh while still signed in does not remove or reinsert again.
    syncModeratorSession(controls, controls.form, true);
    assert.deepEqual(events, [["remove", "correct horse battery"]]);

    // An expired session resets the form and puts it back before the session controls.
    syncModeratorSession(controls, controls.form, false);
    assert.equal(controls.form.isConnected, true);
    assert.equal(controls.session.hidden, true);
    assert.equal(emailInput.value, "");
    assert.equal(passwordInput.value, "");
    assert.deepEqual(events.slice(1), [["reset"], ["before"]]);
  });

  test(`${name}: the moderator form returns to its place, before what stood after it`, () => {
    const { controls, events } = fakeModeratorControls();
    const next = { before: (node) => events.push(["before next", node]) };
    syncModeratorSession({ ...controls, next }, controls.form, true);
    syncModeratorSession({ ...controls, next }, controls.form, false);
    assert.deepEqual(events.slice(1), [["reset"], ["before next", controls.form]]);
    assert.equal(controls.session.inserted, null);
  });

  test(`${name}: signing in hides the user code form and manual ID box and clears the code`, () => {
    const { controls, codeInput, form, idBox, session } = fakeUserControls();
    syncUserSession(controls, true);

    assert.equal(session.hidden, false);
    assert.equal(form.hidden, true);
    assert.equal(idBox.hidden, true);
    assert.equal(idBox.open, false);
    assert.equal(codeInput.value, "");

    syncUserSession(controls, false);
    assert.equal(session.hidden, true);
    assert.equal(form.hidden, false);
    assert.equal(idBox.hidden, false);
  });
}
