import test from "node:test";
import assert from "node:assert/strict";

import {
  blockChoicesHtml,
  categoryNames,
  inPlainWords,
  rememberChoices,
} from "../dist/block-choices.js";

const CHOICES = [
  {
    id: "adult",
    name: "Adult content",
    categories: ["adult", "explicit-video"],
    covers: "Websites",
    leaves_open: "Apps",
    has_list: true,
  },
  {
    id: "late",
    name: "<b>Late</b>",
    categories: ["late"],
    covers: "Films",
    leaves_open: "Apps",
    has_list: false,
  },
];

test("a category is shown in plain words, and as written without them", () => {
  assert.deepEqual(categoryNames(["adult", "explicit-video"]), ["adult", "explicit-video"]);
  rememberChoices(CHOICES);
  assert.deepEqual(categoryNames(["adult", "my-own", "explicit-video"]), ["Adult content", "my-own"]);
  assert.deepEqual(categoryNames([]), []);
});

test("a part of a choice is not shown as all of it", () => {
  assert.deepEqual(categoryNames(["explicit-video"]), ["Adult content (only explicit-video)"]);
});

test("a report keeps everything but the names", () => {
  const report = { policy_version: 2, list: "in_use", not_blocked: ["late"] };
  const coverage = { device_id: "dev_1", reported_at: 1, report, list_uploaded_at: 3 };
  const shown = inPlainWords(coverage);
  assert.deepEqual(shown, { ...coverage, report: { ...report, not_blocked: ["<b>Late</b>"] } });
  const lacking = inPlainWords({ ...coverage, report: { ...report, incomplete: ["late"] } });
  assert.deepEqual(lacking.report.incomplete, ["<b>Late</b>"]);
  assert.deepEqual(inPlainWords({ ...coverage, report: null }).report, null);
});

test("a choice without a list says that nothing blocks it", () => {
  const [adult, late] = blockChoicesHtml(CHOICES).split("</article>");
  assert.match(adult, /List available/);
  assert.match(adult, /adult, explicit-video/);
  assert.match(late, /No list yet.*Nothing blocks this/);
  assert.ok(!late.includes("<b>"));
});

test("a choice that is a switch needs no list and names its setting", () => {
  const images = { ...CHOICES[0], id: "image-search", categories: [], switch: "block_image_search", has_list: false };
  const html = blockChoicesHtml([images]);
  assert.match(html, /No list needed.*extension/);
  assert.match(html, /safesearch\.block_image_search/);
  assert.ok(!html.includes("No list yet"));
});

test("a choice about apps needs no list of sites and does not look like one about websites", () => {
  const apps = { ...CHOICES[0], id: "gambling-apps", categories: [], app_category: "gambling", has_list: false };
  const html = blockChoicesHtml([apps]);
  assert.match(html, /No list needed.*has to be named/);
  assert.match(html, /<code>category:gambling<\/code>/);
  assert.doesNotMatch(html, /No list yet|extension/);
});

test("a question to settle first is shown and escaped, and only where there is one", () => {
  const asking = { ...CHOICES[0], ask_first: "Is <b>one</b> needed?" };
  const [first, second] = blockChoicesHtml([asking, CHOICES[1]]).split("</article>");
  assert.match(first, /Ask first:.*Is &lt;b&gt;one&lt;\/b&gt; needed\?/);
  assert.ok(!second.includes("Ask first"));
});
