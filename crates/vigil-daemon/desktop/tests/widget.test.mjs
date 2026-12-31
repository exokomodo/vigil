// Runs the part of the widget for KDE Plasma that decides, without Plasma. The rest is in main.qml, which this does
// not run.

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { Watch } from "../plasma/contents/ui/watch.mjs";

const T0 = 1_000_000;
const RING = "timeout --kill-after=2 10 vigil-daemon usage-today --svg ring";
const CHART = "timeout --kill-after=2 10 vigil-daemon usage-today --svg chart";
const picture = (text) => `<svg xmlns="x">\n<desc>${text}</desc>\n</svg>\n`;

function widget() {
  const seen = { started: [], stopped: [], ring: undefined, chart: undefined };
  seen.watch = new Watch(
    (command) => seen.started.push(command),
    (command) => seen.stopped.push(command),
    (kind, read) => (seen[kind] = read)
  );
  seen.watch.look(T0, false);
  return seen;
}
const isUnknown = (read, reason) => {
  assert.equal(read.svg, null);
  assert.match(read.text, new RegExp(`^Screen time today: unknown\n.*${reason}`));
};

test("the ring starts unknown, shows the numbers, and is renewed once a minute", () => {
  const seen = widget();
  isUnknown(seen.ring, "");
  assert.deepEqual(seen.started, [RING]);
  seen.watch.ended(RING, 0, picture("5 min"));
  assert.deepEqual(seen.ring, { svg: picture("5 min"), text: "5 min" });
  seen.watch.look(T0 + 50, false);
  assert.equal(seen.started.length, 1);
  seen.watch.look(T0 + 60, false);
  assert.deepEqual(seen.started, [RING, RING]);
  assert.equal(seen.ring.text, "5 min", "it stays while the next one is on its way");
  seen.watch.ended(RING, 0, picture("6 min"));
  assert.equal(seen.ring.text, "6 min");
});

test("a command that is missing, fails or prints no picture takes the old picture away", () => {
  const answers = [
    [127, "", "Vigil did not answer. If this stays, tell your ally."],
    [124, "", "Vigil did not answer. If this stays, tell your ally."],
    [137, picture("5 min"), "Vigil did not answer. If this stays, tell your ally."],
    [1, picture("Only the account that an administrator chose can see them"), "Only the account that an administrator chose"],
    [1, "", "Vigil gave no numbers. If this stays, tell your ally."],
    [0, "", "Vigil gave no numbers. If this stays, tell your ally."],
    [0, "0", "Vigil gave no numbers. If this stays, tell your ally."],
    [undefined, picture("5 min"), "5 min"],
  ];
  for (const [exitCode, output, reason] of answers) {
    const seen = widget();
    seen.watch.ended(RING, 0, picture("5 min"));
    seen.watch.look(T0 + 60, false);
    seen.watch.ended(RING, exitCode, output);
    isUnknown(seen.ring, reason);
  }
});

test("a command that never ends is forgotten, and no second one runs beside it", () => {
  const seen = widget();
  seen.watch.ended(RING, 0, picture("5 min"));
  seen.watch.look(T0 + 60, false);
  seen.watch.look(T0 + 70, false);
  assert.deepEqual([seen.started.length, seen.stopped.length, seen.ring.text], [2, 0, "5 min"]);
  seen.watch.look(T0 + 80, false);
  assert.deepEqual(seen.stopped, [RING]);
  isUnknown(seen.ring, "Vigil did not answer. If this stays, tell your ally.");
  seen.watch.ended(RING, 0, picture("9 min"));
  isUnknown(seen.ring, "Vigil did not answer. If this stays, tell your ally.");
  seen.watch.look(T0 + 120, false);
  assert.equal(seen.started.length, 3);
});

test("after sleep, or with a clock that went back, the old picture is gone at once", () => {
  for (const later of [8 * 3600, -3600]) {
    const seen = widget();
    seen.watch.ended(RING, 0, picture("5 min"));
    seen.watch.look(T0 + later, false);
    isUnknown(seen.ring, "");
    assert.equal(seen.started.length, 2);
  }
});

test("the pictures suit the desktop as it looks when they are asked for", () => {
  const look = { isLight: true, textScale: 1.5 };
  const started = [];
  const shown = [];
  const stopped = [];
  const watch = new Watch(
    (command) => started.push(command),
    (command) => stopped.push(command),
    (kind, read) => shown.push([kind, read.text]),
    () => look
  );
  watch.look(T0, true);
  assert.deepEqual(started, [`${RING} --light`, `${CHART} --light --text-scale 1.50`]);
  // It is still the answer to what was asked.
  Object.assign(look, { isLight: false, textScale: 1 });
  watch.ended(started[0], 0, picture("5 min"));
  assert.deepEqual(shown.at(-1), ["ring", "5 min"]);
  watch.askForRing(T0 + 5);
  assert.equal(started.at(-1), RING);
  watch.askForRing(T0 + 6);
  assert.deepEqual([started.length, stopped], [3, []]);
  look.isLight = true;
  watch.askForRing(T0 + 7);
  assert.deepEqual([started.at(-1), stopped], [`${RING} --light`, [RING]], "the old colors are not waited for");
});

test("sleep while a command runs starts a new one", () => {
  const seen = widget();
  seen.watch.look(T0 + 8 * 3600, false);
  assert.deepEqual([seen.stopped, seen.started], [[RING], [RING, RING]]);
});

test("the chart is asked for after a click, and renewed only while it is open", () => {
  const seen = widget();
  seen.watch.ended(RING, 0, picture("5 min"));
  seen.watch.askForChart(T0 + 1);
  seen.watch.askForChart(T0 + 2);
  assert.deepEqual(seen.started, [RING, CHART]);
  seen.watch.ended(CHART, 0, picture("chart"));
  assert.deepEqual([seen.chart.text, seen.ring.text], ["chart", "5 min"]);
  seen.watch.look(T0 + 60, true);
  assert.deepEqual(seen.started.slice(2), [RING, CHART]);
  seen.watch.ended(RING, 0, picture("6 min"));
  seen.watch.ended(CHART, 1, picture("no numbers for today yet"));
  isUnknown(seen.chart, "no numbers for today yet");
  seen.watch.look(T0 + 120, false);
  assert.deepEqual(seen.started.slice(4), [RING]);
});

test("the widget only uses files that it has, and none that reports the foreground", () => {
  const file = (name) => new URL(`../plasma/${name}`, import.meta.url);
  const { KPlugin, KPackageStructure } = JSON.parse(readFileSync(file("metadata.json"), "utf8"));
  assert.deepEqual([KPlugin.Id, KPackageStructure], ["com.exokomodo.vigil.screentime", "Plasma/Applet"]);
  const source = readFileSync(file("contents/ui/main.qml"), "utf8");
  const names = [...source.matchAll(/"([\w.-]+\.(?:mjs|js|svg|qml))"/g)].map((match) => match[1]);
  assert.deepEqual(names, ["picture.mjs", "watch.mjs", "unknown-light.svg", "unknown.svg"]);
  for (const name of names) assert.ok(existsSync(file(`contents/ui/${name}`)), name);
  assert.doesNotMatch(source, /callDBus|Foreground"/);
});
