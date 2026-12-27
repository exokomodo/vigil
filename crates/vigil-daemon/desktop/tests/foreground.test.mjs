// Runs the helpers for KDE Plasma and GNOME against stand-ins for KWin and GNOME Shell. Neither desktop is needed,
// so this does not show that a real one behaves like the stand-in.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import test from "node:test";
import vm from "node:vm";

const NAME = "com.exokomodo.vigil.Foreground";
const PATH = "/com/exokomodo/vigil/Foreground";
const MINUTE = 60 * 1000;

/** Load the KWin script, and return what it says each time that its timer fires. Then it gets the answer. */
function kwin(workspace) {
  const said = [];
  let timer;
  class QTimer {
    timeout = { connect: (callback) => (this.fire = callback) };
    start() {
      timer = this;
    }
  }
  const callDBus = (...call) => said.push(call);
  const source = readFileSync(new URL("../kwin-foreground.js", import.meta.url), "utf8");
  vm.runInNewContext(source, { workspace, QTimer, callDBus });
  assert.equal(timer.interval, 5000);
  return (beforeAnswer = () => {}, ...answer) => {
    said.length = 0;
    timer.fire();
    assert.equal(said.length, 1);
    const [service, path, iface, method, text, then, ...rest] = said[0];
    assert.deepEqual([service, path, iface, method, rest.length], [NAME, PATH, NAME, "Report", 0]);
    beforeAnswer();
    then(...answer);
    return text;
  };
}

test("KWin names the process and the class, and never the title", () => {
  const window = { pid: 42, resourceClass: "org.kde.kate" };
  Object.defineProperty(window, "caption", { get: () => assert.fail("the title was read") });
  const workspace = { activeWindow: window };
  const next = kwin(workspace);
  assert.equal(next(), '{"window":{"pid":42,"class":"org.kde.kate"}}');
  workspace.activeWindow = { pid: 43, resourceClass: "" };
  assert.equal(next(), '{"window":{"pid":43,"class":null}}');
  workspace.activeWindow = null;
  assert.equal(next(), '"nothing"');
});

test("KWin says unknown if it cannot tell", () => {
  for (const activeWindow of [undefined, {}, { pid: 0 }, { pid: -1 }]) {
    assert.equal(kwin({ activeWindow })(), '"unknown"');
  }
  const broken = {
    get activeWindow() {
      throw new Error("gone");
    },
  };
  assert.equal(kwin(broken)(), '"unknown"');
});

/** A window that notes how often it was asked to close, by the method that the desktop has for it. */
function closable(method, about) {
  const window = { ...about, asked: 0 };
  window[method] = () => window.asked++;
  return window;
}

test("KWin asks a window to close only if it was told to and that window is still in front", () => {
  const window = closable("closeWindow", { pid: 42, resourceClass: "supertux" });
  const other = closable("closeWindow", { pid: 42, resourceClass: "supertux" });
  const workspace = { activeWindow: window };
  const next = kwin(workspace);
  next(undefined);
  next(undefined, "");
  next(() => (workspace.activeWindow = other), "close");
  assert.deepEqual([window.asked, other.asked], [0, 0]);
  workspace.activeWindow = null;
  next(undefined, "close");
  workspace.activeWindow = window;
  next(undefined, "close");
  assert.deepEqual([window.asked, other.asked], [1, 0]);
});

// Stand-ins for the modules of GNOME Shell. They use `globalThis.shell`, which each test sets.
const STAND_INS = {
  "gi://Gio": `export default {
    Cancellable: class { cancel() { this.cancelled = true; } },
    DBusCallFlags: { NO_AUTO_START: 2 },
    DBus: { session: { call: (...call) => globalThis.shell.call(...call) } },
  };`,
  "gi://GLib": `export default {
    PRIORITY_DEFAULT: 0,
    SOURCE_CONTINUE: true,
    Variant: class { constructor(type, value) { this.type = type; this.value = value; } },
    VariantType: class {},
    timeout_add_seconds: (_, seconds, fire) => { globalThis.shell.timer = { seconds, fire }; return 7; },
    Source: { remove: (id) => { if (id === 7) globalThis.shell.timer = null; } },
  };`,
  "resource:///org/gnome/shell/extensions/extension.js": "export class Extension {}",
  "resource:///org/gnome/shell/ui/main.js": "export const sessionMode = globalThis.shell.sessionMode;",
};
// icon.test.mjs looks at the icon. Here it breaks, which must not reach the reports.
globalThis.icon = { made: 0 };
STAND_INS["./icon.js"] = `export class ScreenTime {
  constructor() { globalThis.icon.made++; throw new Error("this GNOME is different"); }
};`;
const url = (source) => `data:text/javascript,${encodeURIComponent(source)}`;
registerHooks({
  resolve: (name, context, next) =>
    name in STAND_INS ? { url: url(STAND_INS[name]), shortCircuit: true } : next(name, context),
});

const shell = (globalThis.shell = { sessionMode: { isLocked: false }, said: [] });
shell.call = (service, path, iface, method, { type, value }, _reply, _flags, _timeout, _cancellable, done) => {
  if (service === "org.gnome.SessionManager") {
    assert.deepEqual([method, type, value], ["IsInhibited", "(u)", [8]]);
    shell.answer = () =>
      done({
        call_finish: () => {
          if (shell.keptAwake === null) throw new Error("no answer");
          return { deepUnpack: () => [shell.keptAwake] };
        },
      });
    return;
  }
  assert.deepEqual([service, path, iface, method, type], [NAME, PATH, NAME, "Report", "(s)"]);
  shell.said.push(value[0]);
  shell.reply = (text) =>
    done({
      call_finish: () => {
        if (text === null) throw new Error("nobody listens");
        return { deepUnpack: () => text };
      },
    });
};
const { default: VigilForeground } = await import("../gnome/extension.js");
const { front } = await import("../gnome/front.js");

/** What the extension says about `window` after `idleMs` without input. */
function gnome({ idleMs = 0, window = null, locked = false, keptAwake = null, monitor = true }) {
  Object.assign(shell, { said: [], answer: null, keptAwake });
  shell.sessionMode.isLocked = locked;
  globalThis.global = {
    backend: { get_core_idle_monitor: () => (monitor ? { get_idletime: () => idleMs } : null) },
    display: { focus_window: window },
  };
  const extension = new VigilForeground();
  extension.enable();
  assert.equal(shell.timer.seconds, 5);
  shell.said.length = 0;
  assert.equal(shell.timer.fire(), true);
  shell.answer?.();
  extension.disable();
  assert.equal(shell.timer, null);
  assert.equal(shell.said.length, 1);
  return shell.said[0];
}

const editor = {
  get_pid: () => 42,
  get_wm_class: () => "org.gnome.TextEditor",
  get_title: () => assert.fail("the title was read"),
};
const EDITOR = '{"window":{"pid":42,"class":"org.gnome.TextEditor"}}';

test("GNOME names the process and the class, and never the title", () => {
  assert.equal(gnome({ window: editor }), EDITOR);
  assert.equal(gnome({ window: { ...editor, get_wm_class: () => null } }), '{"window":{"pid":42,"class":null}}');
  assert.equal(gnome({ window: null }), '"nothing"');
  assert.equal(gnome({ window: editor, locked: true }), '"nothing"');
});

test("GNOME asks a window to close only if it was told to and that window is still in front", () => {
  const window = closable("delete", editor);
  const other = closable("delete", editor);
  globalThis.global = {
    backend: { get_core_idle_monitor: () => ({ get_idletime: () => 0 }) },
    display: { focus_window: window },
    get_current_time: () => 0,
  };
  const extension = new VigilForeground();
  extension.enable();
  for (const answer of [null, [], [""]]) shell.reply(answer);
  global.display.focus_window = other;
  shell.reply(["close"]);
  assert.deepEqual([window.asked, other.asked], [0, 0]);
  global.display.focus_window = window;
  shell.reply(["close"]);
  assert.deepEqual([window.asked, other.asked], [1, 0]);
  global.display.focus_window = null;
  shell.timer.fire();
  shell.reply(["close"]);
  assert.deepEqual([window.asked, other.asked], [1, 0]);
  extension.disable();
});

test("GNOME is idle only if nothing keeps it awake and it says so", () => {
  const window = editor;
  assert.equal(gnome({ window, idleMs: 5 * MINUTE - 1 }), EDITOR);
  assert.equal(gnome({ window, idleMs: 5 * MINUTE, keptAwake: false }), '"idle"');
  assert.equal(gnome({ window, idleMs: 60 * MINUTE, keptAwake: true }), EDITOR);
  assert.equal(gnome({ window, idleMs: 60 * MINUTE, keptAwake: null }), '"unknown"');
});

test("GNOME says unknown if it cannot tell", () => {
  assert.equal(gnome({ window: editor, monitor: false }), '"unknown"');
  assert.equal(gnome({ window: {} }), '"unknown"');
  assert.equal(gnome({ window: { ...editor, get_pid: () => 0 } }), '"unknown"');
  for (const idleMs of [undefined, NaN, -1]) {
    assert.equal(front({ idleMs, keptAwake: false, locked: false, window: null }), "unknown");
  }
});

test("the reports go on if the icon breaks, and stop although it cannot be taken away", async (t) => {
  t.mock.method(console, "error", () => {});
  globalThis.global = {
    backend: { get_core_idle_monitor: () => ({ get_idletime: () => 0 }) },
    display: { focus_window: editor },
  };
  globalThis.icon.made = 0;
  shell.said.length = 0;
  const extension = new VigilForeground();
  extension.enable();
  await new Promise((done) => setTimeout(done, 50));
  assert.equal(globalThis.icon.made, 1);
  shell.timer.fire();
  assert.deepEqual(shell.said, [EDITOR, EDITOR]);
  extension._screenTime = { destroy: () => assert.fail("broken") };
  extension.disable();
  assert.equal(shell.timer, null);
  // Node.js may warn there too.
  const said = console.error.mock.calls.map((call) => String(call.arguments[0])).filter((text) => text.startsWith("Vigil"));
  assert.equal(said.length, 2);
});

test("GNOME says nothing after the extension was turned off", () => {
  globalThis.global = { backend: { get_core_idle_monitor: () => ({ get_idletime: () => 60 * MINUTE }) } };
  const extension = new VigilForeground();
  extension.enable();
  extension.disable();
  shell.said.length = 0;
  shell.answer();
  assert.deepEqual(shell.said, []);
});
