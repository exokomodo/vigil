import test from "node:test";
import assert from "node:assert/strict";

import { keepWork } from "../dist/kept-work.js";

const GRANT = JSON.stringify({ payload_jcs: "{}", signature_ed25519: "x".repeat(86) });

function field(drawnWith = "", folded = null) {
  return {
    value: drawnWith,
    defaultValue: drawnWith,
    events: [],
    closest: () => folded,
    dispatchEvent(event) {
      this.events.push(event.type);
    },
  };
}

/** A box as a page draws it, with the button that opens it. */
function box(id, fields = [field()], hidden = true) {
  const toggle = { expanded: "false", setAttribute: (name, value) => name === "aria-expanded" && (toggle.expanded = value) };
  return { dataset: { work: id }, hidden, fields, toggle, querySelectorAll: () => fields, parentElement: { querySelector: () => toggle } };
}

function listOf(...boxes) {
  return {
    boxes,
    querySelectorAll() {
      return this.boxes;
    },
  };
}

test("a pasted grant and its open panel stay with their request", () => {
  const list = listOf(box("req_1"), box("req_2"));
  const work = keepWork(list);
  list.boxes[1].hidden = false;
  list.boxes[1].fields[0].value = GRANT;
  work.take();
  // A newer request moved the others down.
  list.boxes = [box("req_3"), box("req_1"), box("req_2")];
  work.putBack();
  assert.deepEqual(list.boxes.map(({ fields }) => fields[0].value), ["", "", GRANT]);
  assert.deepEqual(list.boxes.map(({ hidden }) => hidden), [true, true, false]);
  assert.deepEqual(list.boxes.map(({ toggle }) => toggle.expanded), ["false", "false", "true"]);
  assert.deepEqual(list.boxes[2].fields[0].events, ["input"], "the note about the grant is shown again");
});

test("work outlasts a load that failed, and goes with its request or the session", () => {
  const pasted = () => {
    const list = listOf(box("req_1"));
    const work = keepWork(list);
    list.boxes[0].fields[0].value = GRANT;
    work.take();
    list.boxes = [];
    return { list, work };
  };
  const later = ({ list, work }) => {
    work.take();
    list.boxes = [box("req_1")];
    work.putBack();
    return list.boxes[0].fields[0].value;
  };
  const failed = pasted();
  assert.equal(later(failed), GRANT);
  const partly = pasted();
  partly.work.putBack(false);
  assert.equal(later(partly), GRANT);
  const answered = pasted();
  answered.work.putBack();
  assert.equal(later(answered), "");
  const ended = pasted();
  ended.work.clear();
  assert.equal(later(ended), "");
});

test("only what somebody typed comes back, and no private key", () => {
  const list = listOf(box("dev_1", [field("Laptop")]), box("dev_2", [field("Phone")]), box("dev_3"));
  const work = keepWork(list);
  list.boxes[1].fields[0].value = " Sam's phone ";
  list.boxes[2].fields[0].value = "k".repeat(43);
  work.take();
  const folded = { open: false };
  // Another ally renamed the first, and the name of the second was saved.
  list.boxes = [box("dev_1", [field("Old laptop")]), box("dev_2", [field("Sam's phone", folded)]), box("dev_3")];
  work.putBack();
  assert.deepEqual(list.boxes.map(({ fields }) => fields[0].value), ["Old laptop", "Sam's phone", ""]);
  assert.equal(folded.open, false);

  list.boxes[1].fields[0].value = "Sam's old phone";
  work.take();
  list.boxes = [box("dev_2", [field("Sam's phone", folded)])];
  work.putBack();
  assert.equal(list.boxes[0].fields[0].value, "Sam's old phone");
  assert.equal(folded.open, true);
});
