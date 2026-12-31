import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import * as dist from "../dist/session-forms.js";
import * as source from "../src/session-forms.ts";
import { LateAnswerError, failureMessage } from "../dist/failure-messages.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const app = read("../src/app.ts");
const page = read("../dist/index.html");

function bodyOf(name) {
  const body = app.match(new RegExp(`\\nfunction ${name}\\(.*?\\n}\\n`, "s"));
  assert.ok(body, `${name} is in app.ts`);
  return body[0];
}

const ends = {
  mod: bodyOf("forgetModeratorSession") + bodyOf("renderModeratorUnavailable"),
  user: bodyOf("forgetUserSession") + bodyOf("renderUserUnavailable"),
};

test("every section of the console is emptied when its session ends", () => {
  const ending = ends.mod + ends.user;
  const sections = [...app.matchAll(/^const (\w+)(?:: \w+)? = (setup|keepWork)\w*\(/gm)].map(([, name]) => name);
  assert.ok(sections.length > 30, "the sections were found");
  for (const name of sections) {
    // `showSessionControls` empties the forms for a password.
    if (name === "passwords") continue;
    assert.match(ending, new RegExp(`\\b${name}\\.(clear|showUnavailable)\\(`), `${name} is emptied`);
  }
});

test("a section that can be cleared is cleared, and not only shown as not loaded", () => {
  const ending = ends.mod + ends.user;
  for (const [, name, setup] of app.matchAll(/^const (\w+)(?:: \w+)? = (setup\w+)\(/gm)) {
    const file = app.match(new RegExp(`import \\{[^}]*\\b${setup}\\b[^}]*\\} from "\\./([\\w-]+)\\.js"`));
    assert.ok(file, `${setup} is imported`);
    const module = read(`../src/${file[1]}.ts`);
    const own = module.slice(module.indexOf(`export function ${setup}(`));
    const returned = own.match(/\n {2}return \{.*?\};\n\}/s);
    assert.ok(returned, `${setup} returns its section`);
    if (/\bclear\b(?!\()/.test(returned[0])) assert.ok(ending.includes(`${name}.clear()`), `${name} is cleared`);
  }
});

test("both views are emptied, and only the two notes of an ally stay", () => {
  assert.ok(ends.mod.includes('emptyView(byId("panel-mod"))'));
  assert.ok(ends.user.includes('emptyView(byId("panel-user"))'));
  const kept = [...page.matchAll(/<form id="([\w-]+)"[^>]*data-outlives-session/g)].map(([, id]) => id);
  assert.deepEqual(kept, ["mod-checkin-form", "mod-review-form"]);
  // Every form and every code is in one of the two views.
  const views = page.slice(page.indexOf('id="panel-mod"'));
  for (const what of [/<form\b/g, /<code id=/g]) {
    assert.equal(views.match(what).length, page.match(what).length);
  }
});

test("signing out, a 401 and another tab end a session in the same place", () => {
  for (const name of ["handleLogout", "apiFetch", "endedInAnotherTab"]) {
    const body = app.match(new RegExp(`function ${name}\\b.*?\\n}\\n`, "s"))[0];
    assert.ok(body.includes("forgetModeratorSession"), `${name} ends a session`);
  }
  for (const [, name] of app.matchAll(/function (\w+)[^\n]*\{\n(?:(?!\n}\n).)*?\b(?:sessionToken|userToken) = null;/gs)) {
    assert.ok(["forgetModeratorSession", "forgetUserSession"].includes(name), `${name} does not end one by itself`);
  }
});

test("an answer that came after its session says that, and not what it held", () => {
  const late = new LateAnswerError();
  assert.equal(
    failureMessage("create_sign_in_code", late),
    "Could not create a sign-in code. Your session has ended. Sign in again."
  );
  assert.equal(
    failureMessage("give_pause", late),
    "Your session has ended. Sign in again. It is not known whether the pause was given."
  );
});

for (const [name, { emptyView, onSessionGone, NO_CODE }] of Object.entries({ dist, source })) {
  test(`${name}: a view is emptied of its forms and codes`, () => {
    const forms = [{ reset: () => done.push("a") }, { reset: () => done.push("b") }];
    const done = [];
    const codes = [{ textContent: "one" }, { textContent: "two" }];
    emptyView({ querySelectorAll: (what) => (what.startsWith("form") ? forms : codes) });
    assert.deepEqual(done, ["a", "b"]);
    assert.deepEqual(codes, [{ textContent: NO_CODE }, { textContent: NO_CODE }]);
  });

  test(`${name}: a page notices that another tab signed out`, () => {
    const listeners = {};
    const before = { window: globalThis.window, storage: Object.getOwnPropertyDescriptor(globalThis, "localStorage") };
    let kept = null;
    globalThis.window = { addEventListener: (type, listener) => (listeners[type] = listener) };
    Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: () => kept } });
    try {
      let ended = 0;
      onSessionGone("mine", () => ended++);
      listeners.storage({ key: "other", newValue: null });
      listeners.storage({ key: "mine", newValue: "next" });
      listeners.pageshow({ persisted: false });
      assert.equal(ended, 0);
      listeners.storage({ key: "mine", newValue: null });
      listeners.storage({ key: null, newValue: null });
      listeners.pageshow({ persisted: true });
      assert.equal(ended, 3);
      kept = "still here";
      listeners.pageshow({ persisted: true });
      assert.equal(ended, 3);
    } finally {
      globalThis.window = before.window;
      if (before.storage) Object.defineProperty(globalThis, "localStorage", before.storage);
      else delete globalThis.localStorage;
    }
  });
}
