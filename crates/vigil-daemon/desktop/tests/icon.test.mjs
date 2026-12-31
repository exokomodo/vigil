// Runs the icon of GNOME against stand-ins for GNOME Shell. No real desktop is needed, so this does not show that one
// behaves like the stand-ins.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

import { isLightBehind, optionsFor, reading, squared } from "../gnome/picture.js";

const picture = (text, size = 'width="32" height="32"') =>
  `<svg xmlns="x" ${size}>\n<title>t</title>\n<desc>${text}</desc>\n</svg>\n`;

const CHART = 'width="560" height="380" viewBox="0 0 560 380"';

test("only a whole picture from a command that succeeded has numbers", () => {
  const svg = picture("Measured today: 5 min\nLimit &lt;a&gt; &amp;amp; b: 1 min left");
  assert.deepEqual(reading({ ok: true, svg }), {
    svg,
    text: "Measured today: 5 min\nLimit <a> &amp; b: 1 min left",
  });
  const unknown = (answer, reason) =>
    assert.deepEqual(reading(answer), { svg: null, text: `Screen time today: unknown\n${reason}` });
  unknown({ ok: false, svg: picture("no answer from &lt;it&gt;") }, "no answer from <it>");
  unknown(null, "Vigil did not answer. If this stays, tell your ally.");
  for (const bad of ["", null, "0", svg.slice(0, -10), picture(""), picture(" "), "<svg ></svg>"]) {
    unknown({ ok: true, svg: bad }, "Vigil gave no numbers. If this stays, tell your ally.");
  }
});

test("a chart is put in the middle of a square, whatever its shape", () => {
  const wide = squared(picture("x", CHART));
  assert.deepEqual([wide.side, wide.width, wide.height], [560, 560, 380]);
  assert.equal(wide.svg, picture("x", 'width="560" height="560" viewBox="0 -90 560 560"'));
  const high = squared(picture("x", 'width="560" height="600" viewBox="0 0 560 600"'));
  assert.equal(high.svg, picture("x", 'width="600" height="600" viewBox="-20 0 600 600"'));
  for (const size of ["", 'width="0" height="0" viewBox="0 0 0 0"', 'width="5" height="6" viewBox="0 0 7 8"']) {
    assert.equal(squared(picture("x", size)), null);
  }
});

test("only what is known and not ordinary is added to the command", () => {
  assert.deepEqual(optionsFor("chart"), []);
  assert.deepEqual(optionsFor("chart", { isLight: false, textScale: 1.001 }), []);
  assert.deepEqual(optionsFor("chart", { isLight: true, textScale: 1.5 }), ["--light", "--text-scale", "1.50"]);
  assert.deepEqual(optionsFor("ring", { isLight: true, textScale: 1.5 }), ["--light"]);
  for (const [textScale, option] of [[0, "0.50"], [99, "4.00"]]) {
    assert.deepEqual(optionsFor("chart", { textScale }), ["--text-scale", option]);
  }
  assert.deepEqual(optionsFor("chart", { textScale: NaN }), []);
  assert.ok(isLightBehind({ red: 46, green: 52, blue: 54 }));
  assert.ok(!isLightBehind({ red: 242, green: 242, blue: 242 }));
});

// Each part of GNOME remembers what was done with it here.
const shell = (globalThis.shell = {
  now: 1_000_000,
  sources: new Map(),
  processes: [],
  config: null,
  missing: false,
  added: [],
});
class Signals {
  handlers = {};
  connect(name, handler) {
    this.handlers[name] = handler;
    return name;
  }
  disconnect(name) {
    delete this.handlers[name];
  }
  emit(name, ...rest) {
    this.handlers[name]?.(this, ...rest);
  }
}
class Actor extends Signals {
  foreground = { red: 242, green: 242, blue: 242 };
  has_key_focus = () => this.isFocused === true;
  get_theme_node() {
    return { get_foreground_color: () => this.foreground };
  }
  children = [];
  clutter_text = {};
  width = 100;
  height = 20;
  constructor(properties = {}) {
    super();
    Object.assign(this, properties);
  }
  destroy_all_children() {
    this.children = [];
  }
  add_child(child) {
    this.children.push(child);
  }
  set_size(width, height) {
    this.size = [width, height];
  }
  set_position(x, y) {
    this.at = [x, y];
  }
  get_transformed_position() {
    return [950, 0];
  }
  get_transformed_size() {
    return [40, 30];
  }
  destroy() {
    this.gone = true;
  }
}
class Menu extends Signals {
  isOpen = false;
  items = [];
  actor = new Actor();
  addMenuItem(item) {
    this.items.push(item);
  }
  addAction(label, action) {
    this.items.push({ label, action });
  }
  toggle() {
    this.isOpen = !this.isOpen;
    this.emit("open-state-changed", this.isOpen);
  }
}
class Button extends Actor {
  hover = false;
  menu = new Menu();
  constructor(_alignment, accessible_name) {
    super({ accessible_name });
  }
}
class Process {
  constructor(argv) {
    if (shell.missing) throw new Error("no such file");
    this.argv = argv;
    shell.processes.push(this);
  }
  communicate_utf8_async(_input, cancellable, done) {
    this.cancellable = cancellable;
    this.end = (ok, svg) => {
      this.ended = true;
      this.ok = ok;
      this.svg = svg;
      done(this, null);
    };
  }
  communicate_utf8_finish() {
    if (this.cancellable.cancelled) throw new Error("cancelled");
    return [true, this.svg, null];
  }
  get_successful = () => this.ok;
  force_exit() {
    this.killed = !this.ended;
  }
}
let lastSource = 0;
const addSource = (seconds, fire) => {
  shell.sources.set(++lastSource, { seconds, fire });
  return lastSource;
};
const sessionMode = Object.assign(new Signals(), { isLocked: false });
const monitor = Object.assign(new Signals(), { cancel: () => (monitor.cancelled = true) });
shell.modules = {
  Clutter: { ActorAlign: { CENTER: 2 }, KEY_Page_Up: 1, KEY_Page_Down: 2, EVENT_STOP: true, EVENT_PROPAGATE: false },
  St: {
    BoxLayout: Actor,
    Icon: Actor,
    Label: Actor,
    ScrollView: Actor,
    Widget: Actor,
    ThemeContext: { get_for_stage: () => ({ scaleFactor: 1 }) },
  },
  GLib: {
    PRIORITY_DEFAULT: 0,
    SOURCE_CONTINUE: true,
    SOURCE_REMOVE: false,
    Bytes: class {
      constructor(bytes) {
        this.text = new TextDecoder().decode(bytes);
      }
    },
    get_real_time: () => shell.now * 1e6,
    get_user_config_dir: () => "/home/sam/.config",
    build_filenamev: (parts) => parts.join("/"),
    mkdir_with_parents: () => 0,
    timeout_add_seconds: (_priority, seconds, fire) => addSource(seconds, fire),
    idle_add: (_priority, fire) => addSource(0, fire),
    Source: { remove: (id) => assert.ok(shell.sources.delete(id), "a source was removed twice") },
  },
  Gio: {
    Settings: class {
      constructor({ schema_id }) {
        assert.equal(schema_id, "org.gnome.desktop.interface");
      }
      get_double(key) {
        assert.equal(key, "text-scaling-factor");
        return shell.textScale;
      }
    },
    Cancellable: class {
      cancel() {
        this.cancelled = true;
      }
    },
    SubprocessFlags: { STDOUT_PIPE: 1, STDERR_SILENCE: 2 },
    Subprocess: { new: (argv) => new Process(argv) },
    FileMonitorFlags: { NONE: 0 },
    FileCreateFlags: { NONE: 0 },
    BytesIcon: { new: (bytes) => bytes.text },
    icon_new_for_string: (path) => path,
    File: {
      new_for_path: (path) => {
        assert.equal(path, "/home/sam/.config/vigil/screen-time-icon");
        return {
          monitor_file: () => monitor,
          get_parent: () => ({ get_path: () => "/home/sam/.config/vigil" }),
          load_contents: () => {
            if (shell.config === null) throw new Error("not found");
            return [true, new TextEncoder().encode(shell.config)];
          },
          replace_contents: (text) => {
            shell.config = text;
            monitor.emit("changed");
          },
        };
      },
    },
  },
  main: {
    sessionMode,
    layoutManager: { uiGroup: new Actor(), primaryMonitor: { x: 0, y: 0, width: 1000, height: 500 } },
    panel: { addToStatusArea: (id, button) => shell.added.push([id, button]) },
  },
  panelMenu: { Button },
  popupMenu: { PopupBaseMenuItem: Actor },
};
const url = (source) => `data:text/javascript,${encodeURIComponent(source)}`;
registerHooks({
  resolve: (name, context, next) => {
    const library = /^gi:\/\/(\w+)$/.exec(name)?.[1];
    if (library) return { url: url(`export default globalThis.shell.modules.${library};`), shortCircuit: true };
    const module = /^resource:.*\/(\w+)\.js$/.exec(name)?.[1];
    if (!module) return next(name, context);
    const names = Object.keys(shell.modules[module]);
    const source = `export const { ${names.join(", ")} } = globalThis.shell.modules.${module};`;
    return { url: url(source), shortCircuit: true };
  },
});
globalThis.global = { stage: {} };
const { ScreenTime } = await import("../gnome/icon.js");
const { isOn, turn } = await import("../gnome/switch.js");

const UNKNOWN = "/extension/unknown.svg";
const extension = { path: "/extension", uuid: "vigil", openPreferences: () => (shell.opened = true) };

function start(t, missing = false) {
  shell.sources.clear();
  Object.assign(shell, { processes: [], added: [], config: null, missing, textScale: 1 });
  Object.assign(sessionMode, { isLocked: false, handlers: {} });
  const screenTime = new ScreenTime(extension);
  t.after(() => {
    screenTime.destroy();
    assert.equal(shell.sources.size, 0, "a timer was left");
    assert.deepEqual(sessionMode.handlers, {});
    assert.ok(shell.processes.every((process) => process.ended || process.killed));
  });
  return screenTime;
}
const button = () => shell.added.at(-1)[1];
const icon = () => button().children[0].gicon;
const hint = () => shell.modules.main.layoutManager.uiGroup.children.at(-1);
const running = (kind) => shell.processes.filter((p) => p.argv[3] === kind && !p.ended && !p.killed);
const fire = (seconds) => {
  for (const [id, source] of [...shell.sources]) {
    if (source.seconds === seconds && source.fire() !== true) shell.sources.delete(id);
  }
};
/** The timer that looks and the one that ends a command both have 10 seconds, so this fires only the first. */
const look = (secs) => {
  shell.now += secs;
  [...shell.sources.values()].find(({ seconds }) => seconds === 10).fire();
};
const timeOut = () => {
  const [id, source] = [...shell.sources].at(-1);
  assert.equal(source.seconds, 10);
  assert.equal(source.fire(), false);
  shell.sources.delete(id);
};

test("the ring starts unknown, shows the numbers, and is renewed once a minute", (t) => {
  start(t);
  assert.equal(shell.added[0][0], "vigil");
  assert.equal(icon(), UNKNOWN);
  assert.deepEqual(shell.processes[0].argv, ["vigil-daemon", "usage-today", "--svg", "ring"]);
  const first = picture("Measured today: 5 min");
  shell.processes[0].end(true, first);
  assert.equal(icon(), first);
  assert.match(button().accessible_name, /Measured today: 5 min/);
  look(50);
  assert.equal(shell.processes.length, 1);
  look(10);
  assert.equal(shell.processes.length, 2);
  assert.equal(icon(), first, "it stays while the next one is on its way");
  const second = picture("Measured today: 6 min");
  shell.processes[1].end(true, second);
  assert.equal(icon(), second);
});

test("a command that fails or gives no numbers takes the old picture away", (t) => {
  start(t);
  shell.processes[0].end(true, picture("Measured today: 5 min"));
  look(60);
  const refusal = picture("the daemon shows them to another account only");
  shell.processes[1].end(false, refusal);
  assert.equal(icon(), UNKNOWN);
  assert.match(button().accessible_name, /unknown\nthe daemon shows them to another account only/);
  look(60);
  shell.processes[2].end(true, "0");
  assert.equal(icon(), UNKNOWN);
});

test("a command that hangs is ended, and no second one runs beside it", (t) => {
  start(t);
  shell.processes[0].end(true, picture("Measured today: 5 min"));
  look(60);
  look(60);
  assert.equal(running("ring").length, 1);
  timeOut();
  assert.ok(shell.processes[1].killed && shell.processes[1].cancellable.cancelled);
  assert.equal(icon(), UNKNOWN);
  shell.processes[1].end(true, picture("Measured today: 9 min"));
  assert.equal(icon(), UNKNOWN, "an answer that comes too late counts for nothing");
  look(60);
  assert.equal(running("ring").length, 1);
});

test("after sleep, or with a clock that went back, the old picture is gone at once", (t) => {
  start(t);
  for (const gap of [8 * 3600, -3600]) {
    shell.processes.at(-1).end(true, picture("Measured today: 5 min"));
    assert.notEqual(icon(), UNKNOWN);
    look(gap);
    assert.equal(icon(), UNKNOWN);
    assert.equal(running("ring").length, 1);
  }
});

test("without vigil-daemon the time is unknown, and the shell goes on", (t) => {
  start(t, true);
  fire(0);
  assert.equal(icon(), UNKNOWN);
  assert.match(button().accessible_name, /unknown/);
});

test("the numbers are there while the pointer is on the ring, and stay on the screen", (t) => {
  start(t);
  shell.processes[0].end(true, picture("Measured today: 5 min"));
  assert.equal(hint().visible, false);
  button().hover = true;
  button().emit("notify::hover");
  assert.equal(hint().visible, true);
  assert.equal(hint().text, "Measured today: 5 min");
  assert.deepEqual(hint().at, [900, 30]);
  assert.match(hint().style, /max-width: 1000px;/);
  assert.equal(hint().clutter_text.line_wrap, true, "a long line stays on the screen");
  button().menu.toggle();
  assert.equal(hint().visible, false);
  button().menu.toggle();
  button().hover = false;
  button().emit("notify::hover");
  assert.equal(hint().visible, false);
});

test("the numbers are there while the keyboard is on the ring too", (t) => {
  start(t);
  shell.processes[0].end(false, picture("no numbers yet"));
  const focus = (isFocused) => {
    button().isFocused = isFocused;
    button().emit(isFocused ? "key-focus-in" : "key-focus-out");
  };
  focus(true);
  assert.equal(hint().visible, true);
  assert.equal(hint().text, "Screen time today: unknown\nno numbers yet");
  button().menu.toggle();
  assert.equal(hint().visible, false, "the chart is there");
  button().menu.toggle();
  assert.equal(hint().visible, true);
  focus(false);
  assert.equal(hint().visible, false);
});

test("a long chart scrolls with the keyboard, in GNOME 45 too", (t) => {
  start(t);
  const { menu } = button();
  const scroll = menu.items[0].children[0];
  const press = (key) => menu.actor.handlers["key-press-event"](menu.actor, { get_key_symbol: () => key });
  for (const name of ["vadjustment", "vscroll"]) {
    const adjustment = { value: 0, page_size: 100 };
    Object.assign(scroll, { vadjustment: undefined, [name]: name === "vscroll" ? { adjustment } : adjustment });
    assert.equal(press(2), true);
    assert.equal(adjustment.value, 90);
    assert.equal(press(1), true);
    assert.equal(adjustment.value, 0);
    assert.equal(press(3), false, "other keys go on to the menu");
  }
});

test("a click shows a new chart each time, or that it is unknown", (t) => {
  start(t);
  const { menu } = button();
  const scroll = () => menu.items[0].children[0];
  const chart = () => scroll().children[0].children[0];
  const inChart = () => chart().children[0];
  menu.toggle();
  assert.equal(inChart().text, "Loading…");
  const svg = picture("Measured today: 5 min", CHART);
  running("chart")[0].end(true, svg);
  assert.equal(inChart().gicon, squared(svg).svg);
  assert.deepEqual(chart().size, [560, 380]);
  assert.deepEqual([inChart().icon_size, inChart().at], [560, [0, -90]], "the middle of the square is shown");
  assert.equal(scroll().style, "max-width: 800px; max-height: 400px;", "a larger one scrolls");
  assert.equal(inChart().accessible_name, "Measured today: 5 min");
  menu.toggle();
  menu.toggle();
  assert.equal(inChart().text, "Loading…", "the old chart is gone");
  running("chart")[0].end(false, picture("the daemon has no numbers for today yet"));
  assert.match(inChart().text, /unknown\nthe daemon has no numbers/);
  assert.deepEqual(chart().size, [-1, -1]);
  menu.items[1].action();
  assert.ok(shell.opened);
});

test("the switch takes the ring away and brings it back, and nothing runs in between", (t) => {
  start(t);
  assert.ok(isOn());
  const first = button();
  turn(false);
  assert.ok(!isOn() && first.gone && hint().gone);
  assert.equal(shell.sources.size, 0);
  assert.ok(shell.processes[0].killed);
  turn(true);
  assert.ok(isOn());
  assert.equal(shell.added.length, 2);
  assert.equal(running("ring").length, 1);
});

test("the lock screen shows nothing", (t) => {
  start(t);
  sessionMode.isLocked = true;
  sessionMode.emit("updated");
  assert.ok(button().gone);
  assert.equal(shell.sources.size, 0);
  sessionMode.isLocked = false;
  sessionMode.emit("updated");
  assert.equal(shell.added.length, 2);
});

test("the pictures are for a light bar and large text if GNOME says so", (t) => {
  start(t);
  const follow = (shade) => {
    button().foreground = { red: shade, green: shade, blue: shade };
    button().emit("style-changed");
  };
  assert.equal(running("ring").length, 1);
  follow(255);
  assert.equal(shell.processes.length, 1, "nothing that matters changed");
  follow(20);
  assert.equal(icon(), "/extension/unknown-light.svg");
  assert.ok(shell.processes[0].killed, "the old colors are not waited for");
  assert.deepEqual(running("ring")[0].argv.slice(3), ["ring", "--light"]);
  shell.textScale = 2;
  // The menu can have other colors than the bar.
  button().menu.toggle();
  assert.deepEqual(running("chart")[0].argv.slice(3), ["chart", "--text-scale", "2.00"]);
});
