import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const page = read("../dist/index.html");
const styles = read("../dist/styles.css");
const app = read("../src/app.ts");
const views = page.split("<section ").slice(1);
const names = ["mod", "user"];

test("a page that nobody signed in to shows its messages and its sign-in card, and nothing else", () => {
  assert.ok(styles.includes('[data-signed-out] > :not([id$="-status"], [id$="-sign-in"]) { display: none !important; }'));
  for (const [at, name] of names.entries()) {
    assert.match(views[at], /^[^>]* data-signed-out[ >]/, `${name} starts signed out`);
    const top = Array.from(views[at].matchAll(/^ {6}<\w+[^>]*?\bid="([\w-]+)"/gm), ([, id]) => id);
    const shown = top.filter((id) => /-(status|sign-in)$/.test(id));
    assert.deepEqual(shown, [`${name}-status`, `${name}-sign-in`]);
  }
});

test("the sign-in cards have everything that somebody without a session needs", () => {
  const card = (at) => views[at].match(/<div id="\w+-sign-in" class="card">.*?\n {6}<\/div>/s)[0];
  for (const what of ['id="login-form"', 'id="no-account"', 'href="/operator"', 'id="recover-start-form"', 'id="recover-form"']) {
    assert.ok(card(0).includes(what), what);
  }
  for (const what of ['id="user-login-form"', 'id="user-portal-form"']) assert.ok(card(1).includes(what), what);
});

test("only the end of a session hides the sections again, and a failed load does not", () => {
  const bodies = app.split(/\n(?=(?:async )?function )/);
  const hiding = bodies.filter((body) => /showSections\("\w+", false\)/.test(body)).map((body) => body.match(/function (\w+)/)[1]);
  assert.deepEqual(hiding, ["forgetUserSession", "forgetModeratorSession"]);
});

test("Refresh and Sign Out stand once in each view, at the top and not in a closed part", () => {
  for (const [at, name] of names.entries()) {
    const line = views[at].match(new RegExp(`<div id="${name}-session-line" class="actions session-line" hidden>.*?</div>`, "s"));
    assert.ok(line, `${name} has the line`);
    assert.ok(line.index < views[at].indexOf("-kpi-strip"), "it is above the numbers");
    assert.match(line[0], />Refresh \w+<.*>Sign Out</s);
    assert.equal(views[at].match(/>Refresh (Dashboard|Summary)</g).length, 1);
    assert.equal(views[at].match(/>Sign Out</g).length, 1);
    assert.equal(views[at].match(/>Sign Out Everywhere</g).length, 1);
  }
});

test("a number at the top leads to the heading of its section, which can have the focus", () => {
  const links = Array.from(page.matchAll(/<a class="kpi-card" href="#([\w-]+)">\s*<span class="kpi-label">([^<]+)</g), ([, id, label]) => {
    const heading = page.match(new RegExp(`<h2 id="${id}" tabindex="-1">([^<]+)</h2>`));
    assert.ok(heading, id);
    return [label, heading[1]];
  });
  assert.deepEqual(links, [
    ["Healthy Devices", "Is Protection Working?"],
    ["Pending Requests", "Pending Temporary Access Requests"],
    ["Healthy Devices", "Device Health &amp; Triage"],
    ["Active Policy", "What Changed in Your Rules"],
  ]);
});

test("a field that a refusal names is on the page", () => {
  const sources = readdirSync(new URL("../src/", import.meta.url)).map((file) => read(`../src/${file}`));
  const forms = page + read("../src/device-names.ts");
  // The pages of their own name a key of what was typed, and not a field.
  const own = ["accept-invitation.ts", "operator-setup.ts"].map((file) => read(`../src/${file}`));
  const named = sources
    .filter((source) => !own.includes(source))
    .flatMap((source) => Array.from(source.matchAll(/etStatus\([^;]*?\btrue,\s*([^;]*?)\s*\);/gs), ([, field]) => field))
    .flatMap((field) => Array.from(field.matchAll(/"([\w-]+)"/g), ([, name]) => name));
  assert.ok(named.length > 15, "the names were found");
  for (const name of named) assert.ok(forms.includes(` name="${name}"`), name);
});
