// Runs the applet for Cinnamon against stand-ins for Cinnamon. No real desktop is needed, so this does not show that
// one behaves like the stand-ins. When a command starts and what its answer is worth is tested in widget.test.mjs.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const DIRECTORY = fileURLToPath(new URL("../cinnamon", import.meta.url));
const RING = "timeout --kill-after=2 10 vigil-daemon usage-today --svg ring";
const CHART = "timeout --kill-after=2 10 vigil-daemon usage-today --svg chart";
const picture = (text) =>
  `<svg xmlns="x" width="560" height="380" viewBox="0 0 560 380">\n<desc>${text}</desc>\n</svg>\n`;

/** What was done with Cinnamon. */
let seen;

class Actor {
  children = [];
  constructor(properties = {}) {
    Object.assign(this, properties);
  }
  foreground = { red: 255, green: 255, blue: 255 };
  handlers = {};
  connect(name, handler) {
    this.handlers[name] = handler;
  }
  get_theme_node() {
    return { get_foreground_color: () => this.foreground };
  }
  set_style(style) {
    this.style = style;
  }
  add_actor(child) {
    this.children.push(child);
  }
  addActor(child) {
    this.children.push(child);
  }
  destroy_all_children() {
    this.children = [];
  }
  set_size(...size) {
    this.size = size;
  }
  set_position(...at) {
    this.at = at;
  }
}
class Menu {
  isOpen = false;
  addMenuItem(item) {
    this.item = item;
  }
  toggle() {
    this.isOpen = !this.isOpen;
  }
  destroy() {
    this.isGone = true;
  }
}
class BaseApplet {
  actor = new Actor();
  _menuManager = { addMenu: () => {} };
  _applet_tooltip = { _tooltip: { set_style: (style) => (this.style = style) } };
  setAllowedLayout() {}
  getPanelIconSize = () => seen.iconSize;
  set_applet_tooltip(text) {
    this.tooltip = text;
  }
}
class Process {
  constructor(argv) {
    if (seen.isTimeoutMissing) throw new Error("no such file");
    this.command = argv.join(" ");
    seen.processes.push(this);
  }
  communicate_utf8_async(_input, _cancellable, done) {
    this.end = (status, output, isText = true) => {
      this.communicate_utf8_finish = () => {
        if (!isText) throw new Error("not text");
        return [true, output, null];
      };
      this.get_if_exited = () => status !== null;
      this.get_exit_status = () => status;
      done(this, null);
    };
  }
  send_signal(signal) {
    this.signal = signal;
  }
}
const addSource = (seconds, fire) => {
  seen.sources.set(++seen.lastSource, { seconds, fire });
  return seen.lastSource;
};
const imports = {
  gi: {
    Gio: {
      icon_new_for_string: (path) => path,
      Settings: class {
        constructor({ schema_id }) {
          assert.equal(schema_id, "org.cinnamon.desktop.interface");
        }
        get_double(key) {
          assert.equal(key, "text-scaling-factor");
          return seen.textScale;
        }
      },
      BytesIcon: { new: (bytes) => bytes.text },
      SubprocessFlags: { STDOUT_PIPE: 1, STDERR_SILENCE: 2 },
      Subprocess: { new: (argv) => new Process(argv) },
    },
    GLib: {
      Bytes: class {
        constructor(bytes) {
          this.text = new TextDecoder().decode(bytes);
        }
      },
      PRIORITY_DEFAULT: 0,
      SOURCE_CONTINUE: true,
      SOURCE_REMOVE: false,
      Source: { remove: (id) => assert.ok(seen.sources.delete(id), "a source was removed twice") },
      filename_to_uri: (path) => pathToFileURL(path).href,
      get_real_time: () => seen.now * 1e6,
      idle_add: (_priority, fire) => addSource(0, fire),
      timeout_add_seconds: (_priority, seconds, fire) => addSource(seconds, fire),
    },
    St: { BoxLayout: Actor, Icon: Actor, IconType: { FULLCOLOR: 1 }, Label: Actor, ScrollView: Actor, Widget: Actor },
  },
  ui: {
    main: { layoutManager: { primaryMonitor: { width: 1000, height: 800 } } },
    applet: { Applet: BaseApplet, AppletPopupMenu: Menu, AllowedLayout: { BOTH: 1 } },
    popupMenu: { PopupBaseMenuItem: Actor },
  },
};
const global = { ui_scale: 2, logError: (...said) => seen.errors.push(said) };
const source = readFileSync(`${DIRECTORY}/applet.js`, "utf8");
const main = await import(
  `data:text/javascript,${encodeURIComponent(`export default (imports, global) => {${source}\nreturn main;};`)}`
).then(({ default: load }) => load(imports, global));

const soon = () => new Promise((resolve) => setTimeout(resolve, 10));
/** Until the applet has loaded its files, or has failed to. */
const settled = async () => {
  while (!seen.sources.size && !seen.errors.length) await soon();
};
const fire = (seconds) => {
  for (const [id, source] of [...seen.sources]) {
    if (source.seconds === seconds && source.fire() !== true) seen.sources.delete(id);
  }
};
const look = (secs) => {
  seen.now += secs;
  fire(10);
};
const icon = (applet) => applet.actor.children[0].gicon;
const scroll = (applet) => applet.menu.item.children[0];
const chart = (applet) => scroll(applet).children[0].children[0];
const inChart = (applet) => chart(applet).children[0];
const commands = () => seen.processes.map(({ command }) => command);
const UNKNOWN = `${DIRECTORY}/unknown.svg`;

async function start({ path = DIRECTORY, isTimeoutMissing = false } = {}) {
  seen = { now: 1e6, processes: [], sources: new Map(), lastSource: 0, errors: [], iconSize: 24, textScale: 1, isTimeoutMissing };
  const applet = main({ path }, 0, 40, 1);
  assert.deepEqual([icon(applet), applet.tooltip], [`${path}/unknown.svg`, "Screen time today: unknown"]);
  await settled();
  return applet;
}

test("the ring starts unknown and shows the numbers of the command", async () => {
  const applet = await start();
  assert.deepEqual(commands(), [RING]);
  seen.processes[0].end(0, picture("Limit a: at most 5 min left"));
  assert.equal(icon(applet), picture("Limit a: at most 5 min left"));
  assert.equal(applet.tooltip, "Limit a: at most 5 min left");
  assert.equal(applet.actor.accessible_name, "Screen time today. Limit a: at most 5 min left");
  look(60);
  assert.deepEqual(commands(), [RING, RING]);
});

test("a command that fails, is killed or prints no text takes the old picture away", async () => {
  const answers = [
    [[1, picture("another account only")], "another account only"],
    [[null, picture("5 min")], "Vigil did not answer. If this stays, tell your ally."],
    [[127, ""], "Vigil did not answer. If this stays, tell your ally."],
    [[0, null, false], "Vigil gave no numbers. If this stays, tell your ally."],
  ];
  for (const [answer, reason] of answers) {
    const applet = await start();
    seen.processes[0].end(0, picture("5 min"));
    look(60);
    seen.processes[1].end(...answer);
    assert.deepEqual([icon(applet), applet.tooltip], [UNKNOWN, `Screen time today: unknown\n${reason}`]);
  }
});

test("a command that hangs is ended, and what it says later counts for nothing", async () => {
  const applet = await start();
  look(20);
  assert.equal(seen.processes[0].signal, 15);
  look(60);
  assert.equal(seen.processes.length, 2);
  seen.processes[0].end(0, picture("5 min"));
  assert.equal(icon(applet), UNKNOWN);
  seen.processes[1].end(0, picture("6 min"));
  assert.equal(applet.tooltip, "6 min");
});

test("without the program timeout the time is unknown", async () => {
  const applet = await start({ isTimeoutMissing: true });
  fire(0);
  assert.equal(applet.tooltip, "Screen time today: unknown\nVigil did not answer. If this stays, tell your ally.");
  seen.isTimeoutMissing = false;
  look(60);
  assert.deepEqual(commands(), [RING]);
});

test("the chart appears after a click, in its own shape, and is asked for again each time", async () => {
  const applet = await start();
  applet.on_applet_clicked();
  assert.equal(inChart(applet).text, "Loading…");
  assert.deepEqual(commands(), [RING, CHART]);
  seen.processes[1].end(0, picture("chart"));
  assert.match(inChart(applet).gicon, /width="560" height="560" viewBox="0 -90 560 560"/);
  assert.deepEqual([inChart(applet).at, inChart(applet).icon_size], [[0, -180], 560]);
  assert.deepEqual(chart(applet).size, [1120, 760]);
  assert.equal(scroll(applet).style, "max-width: 400px; max-height: 320px;", "a larger one scrolls");
  applet.on_applet_clicked();
  applet.on_applet_clicked();
  assert.equal(inChart(applet).text, "Loading…");
  seen.processes[2].end(1, picture("no numbers yet"));
  assert.equal(inChart(applet).text, "Screen time today: unknown\nno numbers yet");
});

test("a chart that comes after the menu was closed is not shown", async () => {
  const applet = await start();
  applet.on_applet_clicked();
  applet.on_applet_clicked();
  seen.processes[1].end(0, picture("chart"));
  assert.equal(inChart(applet).text, "Loading…");
});

test("nothing is left when the applet is removed, also while it loads", async () => {
  const applet = await start();
  applet.on_applet_clicked();
  applet.on_applet_removed_from_panel();
  assert.deepEqual(seen.processes.map(({ signal }) => signal), [15, 15]);
  assert.deepEqual([seen.sources.size, applet.menu.isGone], [0, true]);
  seen.processes[0].end(0, picture("5 min"));
  assert.equal(icon(applet), UNKNOWN);

  const late = main({ path: DIRECTORY }, 0, 40, 1);
  late.on_applet_removed_from_panel();
  // Its files are loaded already, so this is long enough.
  for (let i = 0; i < 10; i++) await soon();
  assert.deepEqual([seen.processes.length, seen.sources.size], [2, 0]);
});

test("an applet that cannot load its files stays unknown and says so", async () => {
  const applet = await start({ path: "/nowhere" });
  assert.equal(seen.errors.length, 1);
  applet.on_applet_clicked();
  assert.equal(inChart(applet).text, "Screen time today: unknown");
  applet.on_applet_removed_from_panel();
});

test("the pictures are for a light panel and large text if Cinnamon says so", async () => {
  const applet = await start();
  const follow = (shade) => {
    applet.actor.foreground = { red: shade, green: shade, blue: shade };
    applet.actor.handlers["style-changed"]();
  };
  seen.processes[0].end(1, "");
  follow(250);
  assert.equal(seen.processes.length, 1, "nothing that matters changed");
  follow(20);
  assert.equal(icon(applet), `${DIRECTORY}/unknown-light.svg`);
  assert.equal(commands().at(-1), `${RING} --light`);
  seen.textScale = 2;
  applet.on_applet_clicked();
  assert.equal(commands().at(-1), `${CHART} --light --text-scale 2.00`);
});

test("the ring follows the size of icons in the panel", async () => {
  const applet = await start();
  seen.iconSize = 48;
  applet.on_panel_icon_size_changed();
  assert.equal(applet.actor.children[0].icon_size, 48);
});

test("the applet has nothing that reports the foreground", () => {
  assert.doesNotMatch(source, /Foreground|DBus|focus_window/);
  const { uuid } = JSON.parse(readFileSync(`${DIRECTORY}/metadata.json`, "utf8"));
  assert.equal(uuid, "vigil-screen-time@exokomodo.com");
});
