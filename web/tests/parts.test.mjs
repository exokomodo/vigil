import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

import { channelsHtml } from "../dist/alert-channels.js";
import { keptTimesHtml } from "../dist/end-dates.js";
import { failureMessage } from "../dist/failure-messages.js";
import { holdersHtml, proofHtml } from "../dist/key-checks.js";
import { lastBackupHtml } from "../dist/last-backup.js";
import { moderatorsHtml, ownAlliesHtml } from "../dist/moderators.js";
import { marksIn, setupParts } from "../dist/parts.js";
import { severityBadgeHtml, stateBadgeHtml, tierBadgeHtml } from "../dist/readable.js";
import { describeSignInChange } from "../dist/sign-in-changes.js";
import { TinyElement, parse } from "./tiny-dom.mjs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const PAGE = read("../dist/index.html");
const NOW = 1_800_000_000;

/** One view of the real page, and what tells its parts that a section changed. */
function open(view, { isShown = true } = {}) {
  const body = parse(PAGE.slice(PAGE.indexOf("<body"), PAGE.indexOf("</main>")));
  const find = (id) => {
    const el = body.querySelectorAll("[id]").find((found) => found.id === id);
    assert.ok(el, `#${id} is on the page`);
    return el;
  };
  // Both stand there once somebody is signed in.
  find(`${view}-session`).hidden = false;
  let changed;
  globalThis.Element = TinyElement;
  globalThis.document = { getElementById: find };
  globalThis.MutationObserver = class {
    constructor(update) {
      changed = update;
    }
    observe() {}
  };
  const parts = setupParts(find(`panel-${view}`));
  if (isShown) parts.show();
  const draw = (id, html) => {
    find(id).innerHTML = html;
    changed();
  };
  const partOf = (id) => find(id).closest(".part");
  const says = (part) => part.querySelector(".part-marks").textContent;
  return { parts, find, draw, partOf, says };
}

const banner = (text) => `<p class="banner banner-error">${text}</p>`;
const muted = (text) => `<p class="muted">${text}</p>`;
const badge = (tone, text) => `<span class="badge ${tone}">${text}</span>`;
const signIn = (kind) => badge(describeSignInChange(kind).badge, describeSignInChange(kind).label);
const holder = (state) => ({ key_id: "key_1", display_name: "Riley", device_ids: [], state, last_proven_at: NOW, due_at: null });
const keys = (state) => holdersHtml({ holders: [holder(state)], unknown_device_ids: [], requests: [] }, String);
const waits = { moderator_id: "mod_1", display_name: "Riley", role: "viewer", awaits_approval: true };

const WARNINGS = [
  ["mod", "devices-tbody", tierBadgeHtml("TIER_1_STANDARD"), "Enrolled Devices: Standard"],
  ["mod", "devices-tbody", stateBadgeHtml("tamper_suspected"), "Enrolled Devices: Tamper suspected"],
  ["mod", "held-list", badge("badge-warn", "CHECK DUE"), "Passcodes You Hold for Someone: CHECK DUE"],
  ["mod", "key-check-own", proofHtml(holder("overdue")), "Signing Key: Check-up overdue"],
  ["mod", "mod-key-holders", keys("overdue"), "Who Still Has Their Key: Check-up overdue"],
  ["mod", "release-list", badge("badge-warn", "Waiting for others"), "Release a Device: Waiting for others"],
  ["mod", "release-list", badge("badge-bad", "Unknown"), "Release a Device: Unknown"],
  ["mod", "holders-list", badge("badge-bad", "Unknown"), "Change Who Can Release a Device: Unknown"],
  ["mod", "role-list", moderatorsHtml([waits]), "Other Moderators: Waits for approval"],
  ["mod", "mod-sign-in-changes", signIn("recovered_with_code"), "Changes to Moderator Sign-In: Account recovered with a code"],
  ["mod", "mod-leaving-allies", banner("The account of Dr. Riley is deleted on Jan 1, 2027, 6:00:00 AM at the earliest. It was asked for."), "Allies Who Leave: The account of Dr. Riley is deleted on Jan 1, 2027, 6:00:00 AM at the earliest"],
  ["mod", "mod-deletion", banner("Somebody asked for the deletion of this record. Until then you can read it."), "Deletion of a Record: Somebody asked for the deletion of this record"],
  ["mod", "last-backup", lastBackupHtml({ state: "old", made_at: NOW - 9 * 86400, server_unix_ts: NOW }), "Backup of the Server: Old"],
  ["mod", "alerts-list", channelsHtml([], new Set()), "How Alerts Reach You: No alerts reach you"],
  ["mod", "account-deletion", banner("Your account is deleted on Monday at the earliest."), "Your Account: Your account is deleted on Monday at the earliest"],
  ["user", "user-allies", ownAlliesHtml([{ ...waits, since_at: NOW }], []), "Who Helps You: Waits for approval"],
  ["user", "user-key-holders", keys("overdue"), "Who Still Has Their Key: Check-up overdue"],
  ["user", "user-sign-in-changes", signIn("turned_off"), "Changes to Your Allies' Sign-In: Sign-in turned off"],
  ["user", "user-leaving-allies", banner("The account of Riley is deleted soon."), "Allies Who Leave: The account of Riley is deleted soon"],
  ["user", "user-deletion", banner("Your record is deleted on Monday at the earliest."), "Delete Your Record: Your record is deleted on Monday at the earliest"],
];

for (const [view, id, html, expected] of WARNINGS) {
  test(`a warning in a closed part stands in its line and opens it: ${expected}`, () => {
    const page = open(view);
    const part = page.partOf(id);
    assert.equal(part.open, false);
    page.draw(id, html);
    assert.ok(page.says(part).includes(expected), page.says(part));
    assert.equal(part.open, true);
  });
}

const PAST = [
  ["mod", "events-tbody", `<tr><td>${severityBadgeHtml("HIGH_TAMPER")}</td></tr>`, "Recent Telemetry & Tamper Events: High tamper"],
  ["mod", "mod-rule-changes", badge("badge-warn", "Loosened"), "What Changed in the Rules: Loosened"],
  ["user", "user-rule-changes", badge("badge-warn", "Loosened"), "What Changed in Your Rules: Loosened"],
  ["user", "user-suggestions-list", badge("badge-warn", "Declined"), "Your Suggestions: Declined"],
];

test("what is only a list of the past stands in the line, and does not keep the part open for ever", () => {
  for (const [view, id, html, expected] of PAST) {
    const page = open(view);
    const part = page.partOf(id);
    page.draw(id, html);
    assert.ok(page.says(part).includes(expected), page.says(part));
    assert.equal(part.open, false, expected);
  }
});

/** The sections in closed parts that load something, and what fails there. */
const LOADED = {
  mod: {
    "devices-tbody": [], "approvals-list": [], "held-list": [], "events-tbody": [],
    "mod-finding-reports": ["mod_excluded_sites"], "mod-excluded-sites": ["mod_excluded_sites"],
    "mod-rule-changes": ["mod_rule_changes", "mod_older_rule_changes"], "mod-block-choices": ["load_block_choices"],
    "profiles-grid": ["load_profiles"], "key-check-own": ["load_key_check"], "mod-key-holders": [], "release-list": [],
    "holders-list": [], "role-list": ["load_moderators"], "ally-invitations": ["load_ally_invitations"],
    "mod-sign-in-changes": [], "mod-leaving-allies": ["mod_leaving_allies"], "mod-holds": ["mod_holds"],
    "mod-deletion": ["mod_deletion"], "mod-deleted-records": ["mod_deleted_records"], "mod-log-checkpoint": [],
    "last-backup": ["load_last_backup"], "alerts-list": ["load_alerts"], "mod-kept-times": [], "account-deletion": [],
  },
  user: {
    "user-suggestions-list": ["load_own_suggestions"], "user-trends-charts": ["user_trends"], "user-goals-list": ["user_trends"],
    "user-closed-apps": [], "user-rule-changes": ["user_rule_changes", "user_older_rule_changes"],
    "user-block-choices": ["load_block_choices"], "user-finding-reports": ["user_excluded_sites"],
    "user-excluded-sites": ["user_excluded_sites"], "user-allies": [], "user-moderator-views": [],
    "user-reviews-list": ["user_weekly_reviews"], "user-key-holders": [], "user-sign-in-changes": [],
    "user-leaving-allies": ["user_leaving_allies"], "user-holds": ["user_holds"], "user-deletion": ["user_deletion"],
    "user-kept-times": [], "user-log-checkpoint": [],
  },
};

test("a section that did not load says Unknown in the line of its closed part", () => {
  for (const view of ["mod", "user"]) {
    for (const [id, actions] of Object.entries(LOADED[view])) {
      const texts = ["Not loaded, so it is unknown.", ...actions.map((action) => failureMessage(action, new Error("x")))];
      for (const text of texts) {
        const page = open(view);
        const part = page.partOf(id);
        page.draw(id, id.endsWith("tbody") ? `<tr><td class="muted">${text}</td></tr>` : muted(text));
        const name = page.find(id).closest(".card").querySelector("h2").textContent;
        assert.ok(page.says(part).includes(`${name}: Unknown`), `${id}: ${text}`);
        assert.equal(part.open, false, "what is only unknown does not open it");
      }
    }
  }
  assert.equal(marksIn(parse(keptTimesHtml(undefined)))[0].text, "Unknown");
  assert.equal(marksIn(parse(ownAlliesHtml(undefined, undefined)))[0].text, "Unknown");
});

test("every wording of a failed load in the scripts counts as unknown", () => {
  const found = readdirSync(new URL("../src/", import.meta.url)).flatMap((file) =>
    Array.from(read(`../src/${file}`).matchAll(/"([^"\n]*(?:[Nn]ot loaded|not be loaded|Could not load)[^"\n]*)"/g), ([, text]) => text)
  );
  assert.ok(found.length > 60, "the texts were found");
  for (const text of found) assert.equal(marksIn(parse(muted(text)))[0]?.text, "Unknown", text);
});

test("each section with a warning of its own is in a part, and names of the sections stand in its line", () => {
  for (const view of ["mod", "user"]) {
    const page = open(view);
    // The page says until the first answer that it does not know.
    if (view === "mod") page.draw("account-deletion", "");
    for (const part of page.find(`panel-${view}`).querySelectorAll("details.part")) {
      const names = part.querySelectorAll(".card").map((card) => card.querySelector("h2").textContent);
      assert.ok(names.length > 1 && names.every(Boolean), part.id);
      assert.equal(part.querySelector(".part-names").textContent, names.join(" · "));
      assert.equal(page.says(part), "", "an explanation is not a warning");
    }
  }
});

test("a part with a warning does not close by itself, and one that the reader closed stays closed", () => {
  const page = open("mod");
  const part = page.partOf("alerts-list");
  const none = channelsHtml([], new Set());
  page.draw("alerts-list", none);
  page.draw("alerts-list", muted("Loading…"));
  assert.equal(part.open, true, "a refresh closes nothing");
  part.querySelector("summary").fire("click");
  part.open = false;
  page.draw("alerts-list", muted("Loading…"));
  page.draw("alerts-list", none);
  assert.equal(part.open, false);
  assert.match(page.says(part), /No alerts reach you/);
  part.querySelector("summary").fire("click");
  part.open = true;
  page.draw("alerts-list", muted("All is well."));
  assert.equal(part.open, true, "one that the reader opened stays open");
});

test("nothing of a session stays in the lines when it ends", () => {
  const page = open("mod");
  const part = page.partOf("mod-leaving-allies");
  page.draw("mod-leaving-allies", banner("The account of Riley is deleted soon."));
  part.querySelector("summary").fire("click");
  page.parts.clear();
  assert.equal(page.says(part), "");
  assert.equal(part.open, false);
  page.draw("mod-leaving-allies", banner("The account of Riley is deleted soon."));
  assert.equal(page.says(part), "", "also if an answer comes late");
  page.parts.show();
  assert.equal(part.open, true, "the next session starts anew");
  const app = read("../src/app.ts");
  const bodyOf = (name) => app.match(new RegExp(`\\nfunction ${name}\\(.*?\\n}\\n`, "s"))[0];
  // After the sections, which say that nothing is loaded.
  assert.match(bodyOf("forgetModeratorSession"), /renderModeratorUnavailable\(\);.*parts\.mod\.clear\(\);/s);
  assert.match(bodyOf("forgetUserSession"), /renderUserUnavailable\(\);.*parts\.user\.clear\(\);/s);
});

test("a failed action opens the part that it was started in, and a result opens nothing", () => {
  const page = open("mod");
  const part = page.partOf("offline-form");
  const failsAfter = (type, id) => {
    page.find(id).fire(type);
    part.open = false;
    page.parts.result(true);
    return part.open;
  };
  assert.equal(failsAfter("submit", "offline-form"), true);
  assert.equal(failsAfter("click", "offline-submit-btn"), true);
  part.open = false;
  page.parts.result(true);
  assert.equal(part.open, false, "a failure that nobody caused opens nothing");
  page.find("offline-form").fire("submit");
  page.parts.result(false);
  assert.equal(part.open, false);
});

test("a link opens the part that it leads into, and the choice of a person can be reached from every section about one", () => {
  const page = open("mod");
  const links = page.find("panel-mod").querySelectorAll(".for-person").map((line) => line.querySelector("a"));
  assert.equal(links.length, 5);
  assert.equal(links[0].fire("click").prevented, true);
  assert.equal(page.find("mod-checkin-user").focused, true);
  links[0].attributes.href = "#alerts-list";
  links[0].fire("click");
  assert.equal(page.partOf("alerts-list").open, true);
});

test("what is hidden, the raw data and an explanation say nothing", () => {
  assert.deepEqual(marksIn(parse(`<div hidden>${banner("Gone")}</div><pre class="json-box">"unknown"</pre><p>All is well.</p>`)), []);
});
