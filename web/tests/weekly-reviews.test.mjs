import test from "node:test";
import assert from "node:assert/strict";

import { askText, byWeek, knownText, reviewText, weekText } from "../dist/weekly-reviews.js";

const EN = "en-GB";

function review(state, more = {}) {
  return { from: "2026-12-14", to: "2026-12-20", state, reviewed_on: null, days_with_usage: null, ...more };
}

function page(may_review, reviews = []) {
  return { may_review, week: { from: "2026-12-14", to: "2026-12-20" }, reviews };
}

test("a review has its day and a missed one says so", () => {
  const made = review("reviewed", { reviewed_on: "2026-12-22", days_with_usage: 7 });
  assert.deepEqual(reviewText(made, "Pat", EN), [
    "Reviewed",
    "badge-ok",
    "Pat reviewed this week on 22 December 2026. Time use was reported on all 7 days.",
  ]);
  assert.deepEqual(reviewText(review("missed"), "Pat", EN), ["Missed", "badge-warn", "Pat did not review this week."]);
  assert.equal(reviewText(review("open"), "Pat", EN)[2], "Pat has not reviewed this week yet.");
  assert.equal(reviewText(review("open"), null, EN)[2], "You have not reviewed this week yet.");
  assert.equal(reviewText(review("a_later_state"), "Pat", EN)[0], "Unknown");
  assert.match(reviewText(review("reviewed"), null, EN)[2], /^You reviewed this week on an unknown day\./);
});

test("a week without data is unknown and never a good one", () => {
  for (const days of [null, 0, 3]) assert.match(knownText(days), /unknown/);
  assert.match(knownText(3), /3 of the 7 days/);
  for (const days of [null, 0, 3, 7]) assert.doesNotMatch(knownText(days), /fine|good|well|nothing happened/i);
});

test("the page says why there is nothing to review", () => {
  assert.match(askText(page(true), true, EN), /^The week from 14 December 2026 to 20 December 2026 waits for your review\. You have until the end of 27 December 2026\.$/);
  assert.match(askText(page(false, [{ review: review("reviewed"), note: null }]), true, EN), /is reviewed/);
  assert.match(askText(page(false), false, EN), /can only read/);
  assert.match(askText(page(false), true, EN), /No review .* is expected from you/);
});

test("the user's list has one entry for each week", () => {
  const older = { from: "2026-12-07", to: "2026-12-13" };
  const entries = [
    { moderator: "Pat", review: review("open") },
    { moderator: "Kim", review: review("reviewed") },
    { moderator: "Pat", review: review("missed", older) },
  ];
  assert.deepEqual(byWeek(entries), [[entries[0], entries[1]], [entries[2]]]);
  assert.deepEqual(byWeek([]), []);
});

test("a date that cannot be read is shown as it is", () => {
  assert.equal(weekText({ from: "2026-12-14", to: "soon" }, EN), "14 December 2026 to soon");
});

// The parts of the page that the card uses.
class FakeElement {
  constructor() {
    this.children = [];
    this.listeners = {};
    this.text = "";
    this.value = "";
    this.hidden = false;
    this.disabled = false;
  }
  set textContent(text) {
    this.text = text;
    this.children = [];
  }
  get textContent() {
    return this.text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.text = "";
    this.children = children;
  }
  addEventListener(name, listener) {
    this.listeners[name] = listener;
  }
  focus() {}
}

async function card(t, answer) {
  const { setupModeratorReviews } = await import("../dist/weekly-reviews.js");
  const elements = {};
  for (const part of ["ask", "form", "note", "submit", "list"]) elements[part] = new FakeElement();
  globalThis.document = {
    getElementById: (id) => elements[id.replace("mod-review-", "")] ?? null,
    createElement: () => new FakeElement(),
  };
  t.after(() => delete globalThis.document);
  t.mock.method(console, "error", () => {});
  const calls = [];
  const said = [];
  const reviews = setupModeratorReviews({
    request: async (path, init) => {
      calls.push([init?.method ?? "GET", path, init?.body && JSON.parse(init.body)]);
      return answer(init);
    },
    setStatus: (text, isError = false) => said.push([text, isError]),
    showWeek: () => {},
  });
  const press = async () => {
    elements.form.listeners.submit({ preventDefault() {} });
    await new Promise((done) => setImmediate(done));
  };
  return { reviews, elements, calls, said, press };
}

const OPEN = page(true, [{ review: review("open"), note: null }]);

test("only the button sends a review, with the week that was shown", async (t) => {
  const { reviews, elements, calls, press } = await card(t, (init) =>
    init ? page(false, [{ review: review("reviewed"), note: "call on Friday" }]) : OPEN
  );
  await press();
  assert.deepEqual(calls, [], "nothing is loaded, so nothing can be reviewed");
  await reviews.show("usr_sam", true);
  await reviews.show("usr_sam", true);
  assert.deepEqual(calls.map(([method]) => method), ["GET", "GET"]);
  elements.note.value = " call on Friday ";
  await press();
  assert.deepEqual(calls.at(-1), [
    "POST",
    "/api/v1/mod/users/usr_sam/weekly-reviews",
    { to: "2026-12-20", note: "call on Friday" },
  ]);
  assert.equal(elements.note.value, "");
  assert.equal(elements.form.hidden, true);
  assert.match(elements.list.textContent, /Your private note: call on Friday/);
  await press();
  assert.equal(calls.length, 3);
});

test("a note is not carried over to another person, and a reload keeps it", async (t) => {
  const { reviews, elements } = await card(t, () => OPEN);
  await reviews.show("usr_sam", true);
  elements.note.value = "about Sam";
  await reviews.show("usr_sam", true);
  assert.equal(elements.note.value, "about Sam");
  await reviews.show("usr_alex", true);
  assert.equal(elements.note.value, "");
});

test("a refused review keeps the note and can be sent again", async (t) => {
  const { reviews, elements, said, press } = await card(t, (init) => {
    if (init) throw new Error("no");
    return OPEN;
  });
  await reviews.show("usr_sam", true);
  elements.note.value = "about Sam";
  await press();
  assert.equal(elements.note.value, "about Sam");
  assert.equal(elements.submit.disabled, false);
  assert.match(said[0][0], /^Your review was not saved\./);
  assert.equal(said[0][1], true);
});

test("a week that could not be loaded cannot be reviewed", async (t) => {
  const { reviews, elements, calls, press } = await card(t, () => {
    throw new Error("no");
  });
  await reviews.show("usr_sam", true);
  assert.match(elements.ask.textContent, /unknown/);
  assert.equal(elements.form.hidden, true);
  await press();
  assert.equal(calls.length, 1);
});
