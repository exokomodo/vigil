import test from "node:test";
import assert from "node:assert/strict";

import { rememberChoices } from "../dist/block-choices.js";
import {
  answerSuggestion,
  changeStep,
  choiceOptionsHtml,
  newRulesCommand,
  ownSuggestionsHtml,
  publishSteps,
  suggestBlock,
} from "../dist/block-suggestions.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";

const BYPASS = {
  id: "filter-bypass",
  name: "Ways around the filter",
  categories: ["proxy-bypass", "anonymizer"],
  covers: "Proxies",
  leaves_open: "Others",
  has_list: true,
};
const IMAGES = {
  id: "image-search",
  name: "Image search",
  categories: [],
  switch: "block_image_search",
  covers: "Images",
  leaves_open: "Others",
  has_list: false,
};
const SUGGESTION = {
  id: "bsg_1",
  user_id: "usr_1",
  choice_id: "filter-bypass",
  note: null,
  status: "open",
  answered_by: null,
  answer_reason: null,
  created_at: 1_797_600_000,
  answered_at: null,
};
rememberChoices([BYPASS, IMAGES]);

function page(failure) {
  const calls = [];
  return {
    calls,
    request: async (path, init) => {
      calls.push(["request", path, init.method, JSON.parse(init.body)]);
      if (failure) throw failure;
      return SUGGESTION;
    },
    setStatus: (message, isError) => calls.push(["status", message, isError]),
  };
}

test("a suggestion sends the choice and the note to the user's own route", async () => {
  const sent = page();
  const result = await suggestBlock("usr_1/../2", "filter-bypass", "  please ", sent);
  assert.equal(result.sent, true);
  assert.match(result.text, /Ways around the filter/);
  assert.deepEqual(sent.calls[0], [
    "request",
    "/api/v1/user/usr_1%2F..%2F2/block-suggestions",
    "POST",
    { choice_id: "filter-bypass", note: "please" },
  ]);
  const none = page();
  assert.equal((await suggestBlock("usr_1", "", "", none)).sent, false);
  assert.deepEqual(none.calls.map(([kind]) => kind), ["status"]);
});

test("a suggestion that failed is not reported as sent, and one without an answer as unknown", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [failure, expected] of [
    [new HttpError(409, ""), /not sent.*waits for an answer/],
    [new HttpError(429, ""), /not sent.*too many/],
    [new HttpError(400, ""), /not sent.*few sentences/],
    [new NoAnswerError(), /not known whether your suggestion was sent/],
  ]) {
    const failed = page(failure);
    const result = await suggestBlock("usr_1", "filter-bypass", "", failed);
    assert.equal(result.sent, false);
    assert.match(result.text, expected);
    assert.deepEqual(failed.calls.slice(1), [["status", result.text, true]]);
  }
});

test("an ally marks a suggestion as done, or declines it with a reason", async (t) => {
  t.mock.method(console, "error", () => {});
  const path = "/api/v1/mod/users/usr_1/block-suggestions/bsg_1/answer";
  const done = page();
  assert.equal(await answerSuggestion(SUGGESTION, null, done), true);
  assert.deepEqual(done.calls[0], ["request", path, "POST", { status: "done" }]);
  const declined = page();
  assert.equal(await answerSuggestion(SUGGESTION, " Later ", declined), true);
  assert.deepEqual(declined.calls[0], ["request", path, "POST", { status: "declined", reason: "Later" }]);

  const silent = page();
  assert.equal(await answerSuggestion(SUGGESTION, "  ", silent), false);
  assert.match(silent.calls[0][1], /why.*Nothing was sent/);
  assert.equal(silent.calls.length, 1);
  const late = page(new HttpError(409, ""));
  assert.equal(await answerSuggestion(SUGGESTION, null, late), false);
  assert.match(late.calls[1][1], /already answered/);
});

test("the steps name exactly what to change in the rules", () => {
  assert.equal(changeStep(BYPASS).code, '"proxy-bypass", "anonymizer"');
  assert.match(changeStep(BYPASS).text, /categories.*deny/);
  assert.match(changeStep(BYPASS).text, /policy_id that you never used before/);
  assert.match(publishSteps(BYPASS)[0].text, /skip this step, keep the policy_id/);
  assert.equal(changeStep(IMAGES).code, "block_image_search");
  assert.match(changeStep(IMAGES).text, /safesearch.*true/);
  assert.equal(
    newRulesCommand(BYPASS, "usr_1"),
    'vigilctl init-policy --user-id="usr_1" --block filter-bypass --out policy.toml'
  );
  assert.equal(newRulesCommand(BYPASS, 'usr_1"; rm -rf ~; "'), null);
  assert.equal(newRulesCommand({ ...BYPASS, id: "a b" }, "usr_1"), null);
});

test("a choice without a list says that nothing blocks it yet", () => {
  const text = (choice) => publishSteps(choice)[0].text;
  assert.match(text({ ...BYPASS, has_list: false }), /nothing blocks it/);
  assert.doesNotMatch(text(BYPASS), /nothing blocks it/);
  assert.doesNotMatch(text(IMAGES), /nothing blocks it/);
});

test("the user sees the state and the reason, and text cannot add markup", () => {
  const show = (change) => ownSuggestionsHtml([{ ...SUGGESTION, ...change }]);
  assert.match(show({}), /Ways around the filter[^]*badge-info">Waiting for an answer</);
  assert.doesNotMatch(show({}), /Answered/);
  const answered = { answered_at: 1_797_600_060, answered_by: "<i>Pat</i>" };
  const declined = show({ ...answered, status: "declined", answer_reason: "<b>No</b>", note: "<u>" });
  assert.match(declined, /&lt;b&gt;No[^]*Answered <time[^]*&lt;i&gt;Pat[^]*badge-warn">Declined</);
  assert.doesNotMatch(declined, /<b>|<i>|<u>/);
  assert.match(show({ ...answered, status: "done" }), /badge-ok">Marked as added</);
  assert.match(show({ status: "constructor" }), /badge-bad">constructor</);
  assert.match(show({ choice_id: "<gone>" }), /&lt;gone&gt;/);
  assert.match(ownSuggestionsHtml([]), /not suggested anything yet/);
  assert.match(choiceOptionsHtml([IMAGES]), /<option value="image-search">Image search</);
});
