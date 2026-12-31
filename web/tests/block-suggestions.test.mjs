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
  setupOwnSuggestions,
  setupSuggestionAnswers,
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
const TRADING = {
  id: "trading",
  name: "Trading",
  categories: ["trading"],
  covers: "Exchanges",
  leaves_open: "Others",
  ask_first: "Is <b>money</b> left there?",
  has_list: true,
};
const QUESTION = /Ask first:.*Is &lt;b&gt;money&lt;\/b&gt; left there\?/;
rememberChoices([BYPASS, IMAGES, TRADING]);

/** As much of an element as the forms and lists here use. */
class StandInElement {
  innerHTML = "";
  textContent = "";
  value = "";
  children = [];
  listeners = {};
  dataset = {};
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  setAttribute() {}
  querySelectorAll() {
    return [];
  }
  /** Everything written in it, in the order in which it is shown. */
  shown() {
    return [this.innerHTML || this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
}

/** Put a document in place for one test. Elements are made when they are first looked up. */
function standInDocument(t) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandInElement());
    return elements.get(id);
  };
  globalThis.document = { getElementById: byId, createElement: () => new StandInElement() };
  t.after(() => delete globalThis.document);
  return byId;
}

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

test("the steps for apps run one command and go on with the file that it writes", () => {
  const apps = { ...BYPASS, id: "gambling-apps", categories: [], app_category: "gambling", has_list: false };
  const change = changeStep(apps);
  assert.equal(change.code, "vigilctl block gambling-apps --policy policy.toml --out policy-apps.toml");
  assert.match(change.text, /--app com\.example\.bets/);
  const [fetch, sign] = publishSteps(apps);
  assert.match(fetch.code, /--policy policy-apps\.toml --policy-out policy-next\.json/);
  assert.match(fetch.text, /sign policy-apps\.toml without/);
  assert.doesNotMatch(fetch.text, /nothing blocks it|raise policy_version by one yourself/);
  assert.match(sign.code, /--policy policy-next\.json/);
  assert.match(newRulesCommand(apps, "usr_1"), /--block gambling-apps --out policy-apps\.toml$/);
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
  assert.match(ownSuggestionsHtml([], { suggestions: { before: null } }), /not suggested anything yet/);
  assert.doesNotMatch(ownSuggestionsHtml([], { suggestions: { before: 1 } }), /not suggested anything/);
  assert.match(ownSuggestionsHtml([]), /unknown/);
  assert.match(choiceOptionsHtml([IMAGES]), /<option value="image-search">Image search</);
});

test("the user reads what to ask first only while such a choice is picked", async (t) => {
  const byId = standInDocument(t);
  const choice = byId("user-suggest-choice");
  byId("user-suggest-form").reset = () => (choice.value = "");
  const own = setupOwnSuggestions({ request: async () => [], setStatus() {} });
  const pick = (id) => {
    choice.value = id;
    choice.listeners.change();
    return byId("user-suggest-ask-first").innerHTML;
  };
  assert.match(pick("trading"), QUESTION);
  assert.equal(pick("filter-bypass"), "");
  assert.match(pick("trading"), QUESTION);
  await own.show("usr_1");
  assert.match(byId("user-suggest-ask-first").innerHTML, QUESTION, "the choice is still picked");
  assert.equal(pick(""), "");

  pick("trading");
  await own.submit();
  assert.equal(byId("user-suggest-ask-first").innerHTML, "", "after it was sent");
  pick("trading");
  own.clear();
  assert.equal(byId("user-suggest-ask-first").innerHTML, "", "after signing out");
});

test("the ally reads what to ask first before the steps", async (t) => {
  const byId = standInDocument(t);
  const shownFor = async (choiceId, role) => {
    const request = async () => [{ ...SUGGESTION, choice_id: choiceId }];
    const answers = setupSuggestionAnswers({ request, setStatus() {} });
    await answers.show([{ id: "usr_1", display_name: "Sam", role }]);
    return byId("suggestions-list").shown();
  };
  const asking = await shownFor("trading", "primary");
  assert.match(asking, QUESTION);
  assert.ok(asking.search(QUESTION) < asking.indexOf("Only you can add this"));
  assert.ok(asking.search(QUESTION) < asking.indexOf("vigilctl"));
  const other = await shownFor("filter-bypass", "primary");
  assert.match(other, /vigilctl/);
  assert.doesNotMatch(other, /Ask first/);
});
