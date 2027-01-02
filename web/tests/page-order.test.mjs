import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const page = read("../dist/index.html");
const views = page.split("<section ").slice(1);
const headings = (view) => Array.from(view.matchAll(/<h2(?: id="[\w-]+" tabindex="-1")?>([^<]+)<\/h2>/g), ([, name]) => name.replaceAll("&amp;", "&"));

function assertOrder(view, expected) {
  assert.deepEqual(headings(view).filter((name) => expected.includes(name)), expected);
}

test("an ally finds first who needs them, then whether it works, then how the week was", () => {
  assertOrder(views[0], [
    "Leaving Vigil Alone",
    "Pending Temporary Access Requests",
    "Suggestions to Block Something",
    "Is Protection Working?",
    "Plain-English Triage & Action Items",
    "Daily Ally Check-In & Encouragement",
    "Weekly Review",
    "Week of Time Use",
    "Silent Periods",
    "Enrolled Devices",
  ]);
});

test("a person finds first their requests and notes, then their devices and their week", () => {
  assertOrder(views[1], [
    "Your Requests",
    "Mutual Check-Ins & Ally Notes",
    "Post Daily Check-In",
    "Device Health & Triage",
    "Week of Time Use",
    "Silent Periods",
    "Ask for Access",
  ]);
});

test("a section that a text names is on the page, whatever stands above or below", () => {
  const names = [
    "Publish Signed Rules",
    "Publish Rules",
    "Give Someone a Role",
    "Holds: Stop Deleting a Record",
    "Ask for Time in an App",
    "Suggest Something to Block",
    "Enrolled Devices",
    "Other Moderators",
    "Who Helps You",
    "Releases",
    "Changes",
  ];
  for (const name of names) assert.match(page, new RegExp(`<h[23][^>]*>${name}</h[23]>`), name);
  const scripts = readdirSync(new URL("../src/", import.meta.url)).map((file) => read(`../src/${file}`));
  for (const text of [page, ...scripts]) assert.doesNotMatch(text, /Sign in above|publish (them )?below/);
});

test("each closed part has the sections that belong to its question, and the rest is always open", () => {
  const parts = (view) =>
    Array.from(view.matchAll(/<details id="[\w-]+" class="part">(.*?)\n {6}<\/details>/gs), ([, part]) => headings(part));
  assert.deepEqual(parts(views[0]), [
    [
      "Devices",
      "Add a Person or a Device",
      "Enrolled Devices",
      "Running Approvals",
      "Pause a Device",
      "Offline Break-Glass Code",
      "Passcodes You Hold for Someone",
      "Secret DNS Address of a Device",
      "Recent Telemetry & Tamper Events",
    ],
    [
      "Rules",
      "Publish Signed Rules",
      "Time Limits for Apps",
      "Prompts for Blocked Searches",
      "Wait Before Leaving Alone",
      "Reports About Searches and Pages",
      "What Changed in the Rules",
      "What Can Be Blocked",
      "Starter Accountability Profiles",
    ],
    ["Keys and release", "Signing Key", "Who Still Has Their Key", "Release a Device", "Change Who Can Release a Device"],
    ["Allies", "Other Moderators", "Changes to Moderator Sign-In", "Allies Who Leave"],
    [
      "The record",
      "Holds: Stop Deleting a Record",
      "Deletion of a Record",
      "How Long Data Is Kept",
      "Server Log Checkpoint",
      "Backup of the Server",
    ],
    ["Your account", "Your Account", "How Alerts Reach You"],
  ]);
  assert.deepEqual(parts(views[1]), [
    ["Ask your ally", "Ask for Access", "Ask for Time in an App", "Suggest Something to Block", "Your Suggestions"],
    ["Your time", "Your Time by Day and Week", "Your Goals"],
    [
      "Your rules",
      "Apps That Vigil Closes",
      "What Changed in Your Rules",
      "What Can Be Blocked",
      "Reports About Searches and Pages",
    ],
    [
      "Your allies",
      "Who Helps You",
      "Who Opened Your Record",
      "Who Reviewed Your Week",
      "Who Still Has Their Key",
      "Changes to Your Allies' Sign-In",
      "Allies Who Leave",
    ],
    [
      "Your record",
      "Holds: Stop Deleting Your Record",
      "How Long Data Is Kept",
      "Server Log Checkpoint",
      "A Copy of Your Record",
      "Delete Your Record",
      "Your Session",
      "Raw Data",
    ],
  ]);
});
