// Runs the command for the panel of Xfce with stand-ins for `vigil-daemon`, `timeout` and `xdg-open`. It does not show
// what the panel makes of the output.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const DIRECTORY = fileURLToPath(new URL("../xfce", import.meta.url));
const SCRIPT = `${DIRECTORY}/screen-time.sh`;
const picture = (text, side = 32) =>
  `<svg xmlns="x" width="${side}" height="${side}" viewBox="0 0 32 32">\n<title>t</title>\n<desc>${text}</desc>\n</svg>\n`;

/** Runs the script. `status` and `printed` are what the command for the daemon ends with and prints. */
function run(t, { status = 0, printed = "", chart = false, runtime } = {}) {
  const bin = mkdtempSync(join(tmpdir(), "vigil-panel-"));
  const pictures = mkdtempSync(join(tmpdir(), "vigil-panel-"));
  t.after(() => [bin, pictures].forEach((directory) => rmSync(directory, { recursive: true })));
  writeFileSync(join(bin, "printed"), printed);
  const program = (name, body) => writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  program("timeout", `echo "$*" >'${bin}/asked'\ncat '${bin}/printed'\nexit ${status}`);
  program("xdg-open", `echo "$1" >'${bin}/opened'`);
  const env = { PATH: `${bin}:${process.env.PATH}`, XDG_RUNTIME_DIR: runtime ?? pictures };
  const { stdout } = spawnSync(SCRIPT, chart ? ["chart"] : [], { env, encoding: "utf8" });
  const read = (name) => readFileSync(join(bin, name), "utf8").trim();
  const [, image, click, tool] =
    /^<img>([^<]*)<\/img><click>([^<]*)<\/click><tool>([^<]*)<\/tool>\n$/.exec(stdout) ?? [];
  return { stdout, pictures, read, image, click, tool };
}

test("the panel gets the ring at the size of a panel, its numbers and what a click runs", (t) => {
  const words = "Measured today: 5 min\n  games: 5 min\nLimit &lt;/tool&gt;&amp;: at most 5 min left";
  const { image, click, tool, pictures, read } = run(t, { printed: picture(words) });
  assert.equal(read("asked"), "--kill-after=2 10 vigil-daemon usage-today --svg ring");
  assert.equal(tool, words, "still escaped, because the panel reads markup");
  assert.equal(click, `'${SCRIPT}' chart`);
  assert.equal(image, `${pictures}/vigil-ring.svg`);
  assert.equal(readFileSync(image, "utf8"), picture(words, 20));
  assert.deepEqual(readdirSync(pictures), ["vigil-ring.svg"]);
});

test("without numbers the ring is the question mark, and the text says unknown and why", (t) => {
  const answers = [
    [124, "", "vigil-daemon did not answer"],
    [127, "", "vigil-daemon did not answer"],
    [137, picture("5 min"), "vigil-daemon did not answer"],
    [1, picture("another account only"), "another account only"],
    [1, "", "vigil-daemon gave no numbers"],
    [0, "", "vigil-daemon gave no numbers"],
    [0, "5 min\n", "vigil-daemon gave no numbers"],
    [0, picture(" "), "vigil-daemon gave no numbers"],
    [0, picture("5 min").slice(0, -10), "vigil-daemon gave no numbers"],
  ];
  for (const [status, printed, reason] of answers) {
    const { image, tool, stdout } = run(t, { status, printed });
    assert.equal(tool, `Screen time today: unknown\n${reason}`, stdout);
    assert.match(readFileSync(image, "utf8"), /width="20".*[^]*>\?<\/text>/);
  }
});

test("without a directory for the picture the ring is unknown too", (t) => {
  for (const runtime of ["", "/nonexistent"]) {
    const { image, tool } = run(t, { printed: picture("5 min"), runtime });
    assert.equal(image, `${DIRECTORY}/unknown.svg`);
    assert.match(tool, /^Screen time today: unknown\n/);
  }
});

test("a click opens the chart, or the question mark if there is none", (t) => {
  const chart = run(t, { chart: true, printed: picture("5 min", 560) });
  assert.match(chart.read("asked"), /--svg chart$/);
  assert.equal(chart.read("opened"), `${chart.pictures}/vigil-chart.svg`);
  assert.equal(readFileSync(chart.read("opened"), "utf8"), picture("5 min", 560));
  assert.equal(chart.stdout, "");
  const failed = run(t, { chart: true, status: 1 });
  assert.match(readFileSync(failed.read("opened"), "utf8"), />\?<\/text>/);
});
