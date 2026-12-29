import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { setupOrganization } from "../dist/organization.js";

const DEFAULT = { id: "org_default", display_name: null };
const RIVERSIDE = { id: "org_1", display_name: "<b>Riverside" };

function page(...answers) {
  const calls = [];
  const said = [];
  const controls = {
    box: { hidden: true },
    text: { textContent: "" },
    note: { textContent: "" },
    change: { hidden: false, open: false },
    input: { value: "" },
    request: async (init) => {
      calls.push(init);
      const answer = await answers.shift();
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message, isError = false) => said.push([message, isError]),
  };
  return { ...controls, calls, said, section: setupOrganization(controls) };
}

test("a server with one organization that nobody named shows nothing", async () => {
  const { box, said, section } = page(DEFAULT);
  await section.show();
  assert.equal(box.hidden, true);
  assert.deepEqual(said, []);
});

test("a named organization is shown as text until signing out", async () => {
  const { box, text, section } = page(RIVERSIDE);
  await section.show();
  assert.equal(box.hidden, false);
  assert.equal(text.textContent, "Organization: <b>Riverside");
  section.clear();
  assert.equal(box.hidden, true);
  assert.equal(text.textContent, "");
});

test("the ID that an invitation needs is shown, but not for the default organization", async () => {
  const { note, section } = page(RIVERSIDE, { ...DEFAULT, display_name: "Hillside" }, RIVERSIDE);
  await section.show();
  assert.match(note.textContent, /org_1/);
  await section.show();
  assert.equal(note.textContent, "");
  await section.show();
  section.clear();
  assert.equal(note.textContent, "");
});

test("an organization that could not be loaded is unknown, and cannot be renamed", async () => {
  const { box, text, change, section } = page(RIVERSIDE, new HttpError(500, ""), RIVERSIDE);
  await section.show();
  await section.show();
  assert.equal(box.hidden, false);
  assert.match(text.textContent, /not known which organization/);
  assert.equal(change.hidden, true);
  await section.show();
  assert.equal(change.hidden, false);
});

test("a new name is sent, shown and said", async () => {
  const { text, change, input, calls, said, section } = page({ ...RIVERSIDE, display_name: "Hillside" });
  input.value = " Hillside ";
  change.open = true;
  await section.submit();
  assert.deepEqual(calls, [{ method: "PATCH", body: JSON.stringify({ display_name: "Hillside" }) }]);
  assert.equal(text.textContent, "Organization: Hillside");
  assert.deepEqual(said, [["Your organization is now called Hillside", false]]);
  assert.equal(change.open, false);
  assert.equal(input.value, "");
});

test("a refused name stays in the form", async () => {
  const { text, input, said, section } = page(RIVERSIDE, new HttpError(400, ""));
  await section.show();
  input.value = "x";
  await section.submit();
  assert.equal(text.textContent, "Organization: <b>Riverside");
  assert.equal(input.value, "x");
  assert.match(said[0][0], /was not changed/);
  assert.equal(said[0][1], true);
});

test("an answer that comes after signing out is dropped", async () => {
  let answer;
  const { box, section } = page(new Promise((resolve) => (answer = resolve)));
  const loading = section.show();
  section.clear();
  answer(RIVERSIDE);
  await loading;
  assert.equal(box.hidden, true);
});
