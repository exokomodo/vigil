import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

import { addPerson, prepareDevice, readKeys, settingsHtml, usableOrigin } from "../dist/add-device.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";

const OWN = "A".repeat(43);
const KIM = "k".repeat(43);
const LEE = `${"l".repeat(42)}-`;
const ORIGIN = "https://vigil.example.test";
const TOKEN = { enrollment_token: "enr_made-up", moderator_pk_b64: OWN, expires_at: 1_797_600_000 };

function page(answer) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    request: async (path, init) => {
      calls.push([init.method, path, JSON.parse(init.body)]);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message, isError = false) => said.push([message, isError]),
    reload: async (notice) => said.push([notice, false]),
  };
}

const prepare = (seen, { user = "usr_sam", name = "Sam's computer 1", own = OWN, others = "" } = {}) =>
  prepareDevice(user, name, own, others, ORIGIN, seen);

test("a person is added by name", async () => {
  const seen = page({});
  assert.equal(await addPerson("  Sam ", seen), true);
  assert.deepEqual(seen.calls, [["POST", "/api/v1/mod/users", { display_name: "Sam" }]]);
  assert.match(seen.said[0][0], /^Added Sam\./);
  for (const name of [" ", "x".repeat(101)]) {
    const refused = page({});
    assert.equal(await addPerson(name, refused), false);
    assert.equal(refused.calls.length, 0);
    assert.equal(refused.said[0][1], true);
  }
});

test("a person who may not have been added is not reported as added", async (t) => {
  t.mock.method(console, "error", () => {});
  const seen = page(new NoAnswerError());
  assert.equal(await addPerson("Sam", seen), false);
  assert.match(seen.said[0][0], /not known whether this person was added/);
});

test("keys are read from lines or a list, and anything else is no key", () => {
  assert.deepEqual(readKeys(` ${KIM}\n\n${LEE}, ${OWN}`), [KIM, LEE, OWN]);
  assert.deepEqual(readKeys("\n"), []);
  for (const text of ["short", `${KIM}=`, `${KIM} VIGIL_X=1`]) assert.equal(readKeys(text), null);
});

test("the settings hold the key that the moderator entered", async () => {
  const seen = page(TOKEN);
  const settings = await prepare(seen, { others: `${KIM}\n${LEE}` });
  assert.deepEqual(seen.calls, [["POST", "/api/v1/mod/enrollment-tokens", { user_id: "usr_sam" }]]);
  assert.equal(
    settings.text,
    `VIGIL_SERVER_URL=${ORIGIN}\nVIGIL_MODERATOR_PK=${OWN}\nVIGIL_RELEASE_HOLDERS=${KIM},${LEE}\nVIGIL_DEVICE_NAME="Sam's computer 1"\nVIGIL_ENROLLMENT_TOKEN=enr_made-up`
  );
  assert.ok(!settingsHtml(settings).includes("Nobody else can help"));
  assert.ok(!settingsHtml(settings).includes("loses their key"));
  const two = await prepare(page(TOKEN), { others: KIM });
  assert.match(settingsHtml(two), /Only two people can release this device[\s\S]*add a third person/);
  assert.ok(!JSON.stringify(seen.said).includes("enr_made-up"));
  assert.match(settingsHtml(await prepare(page(TOKEN))), /Nobody else can help/);
});

test("the saved file is the one that the daemon reads", async () => {
  // crates/vigil-daemon/tests/set_up.rs reads the same file.
  const wanted = readFileSync(new URL("../../crates/vigil-daemon/testdata/vigil-setup.txt", import.meta.url), "utf8");
  const [, own, others] = wanted.match(/MODERATOR_PK=(.*)\nVIGIL_RELEASE_HOLDERS=(.*)/);
  const name = "Zoë's \"2nd\" $HOME `id` \\ <b>computer</b> #;";
  const settings = await prepare(page({ ...TOKEN, moderator_pk_b64: own }), { name, own, others });
  const html = settingsHtml(settings);
  const [, address, fileName] = html.match(/<a href="([^"]*)" download="([^"]*)">/);
  assert.equal(fileName, "vigil-setup.txt");
  const saved = await (await fetch(address.replaceAll("&#39;", "'").replaceAll("&#039;", "'"))).text();
  assert.equal(saved, wanted);
  assert.match(html, /sudo vigil-daemon set-up vigil-setup\.txt/);
  assert.ok(!html.includes("<b>"));
});

test("a shell reads the name in the settings as it was typed", { skip: process.platform === "win32" }, async () => {
  for (const name of ["Zoë's 2nd computer", 'a "b" $HOME `id` $(id) \\ \\n #;', "$'x'"]) {
    const { text } = await prepare(page(TOKEN), { name });
    const line = text.split("\n").find((part) => part.startsWith("VIGIL_DEVICE_NAME="));
    const read = execFileSync("sh", ["-c", `${line}\nprintf %s "$VIGIL_DEVICE_NAME"`], { encoding: "utf8" });
    assert.equal(read, name);
  }
});

test("no settings are made with a key that the server does not have for this account", async () => {
  const seen = page({ ...TOKEN, moderator_pk_b64: KIM });
  assert.equal(await prepare(seen), null);
  const [message, isError] = seen.said.at(-1);
  assert.match(message, /not the public key that this server has/);
  assert.equal(isError, true);
  assert.ok(!message.includes(OWN) && !message.includes(KIM));
});

test("a token that could add lines to the settings is refused", async () => {
  for (const token of [`enr_x\nVIGIL_MODERATOR_PK=${KIM}`, "enr_", "other", undefined]) {
    const seen = page({ ...TOKEN, enrollment_token: token });
    assert.equal(await prepare(seen), null);
    assert.match(seen.said.at(-1)[0], /not a token for a device/);
  }
});

test("a device gets an encrypted address, except on the same computer", async () => {
  assert.ok(usableOrigin(ORIGIN));
  assert.ok(usableOrigin("http://127.0.0.1:8080"));
  assert.ok(!usableOrigin("http://192.0.2.7:8080"));
  assert.ok(!usableOrigin("http://localhost.example.test"));
  const seen = page(TOKEN);
  assert.equal(await prepareDevice("usr_sam", "Desk", OWN, "", "http://vigil.example.test", seen), null);
  assert.equal(seen.calls.length, 0);
});

test("nothing is asked of the server for a wrong form", async () => {
  for (const [form, says] of [
    [{ user: "" }, /Choose who/],
    [{ name: " " }, /Enter a name/],
    [{ name: "x".repeat(101) }, /Enter a name/],
    [{ name: `Desk\nVIGIL_MODERATOR_PK=${KIM}` }, /Enter a name/],
    [{ own: "" }, /Your public key/],
    [{ own: `${OWN} ${KIM}` }, /Your public key/],
    [{ others: "nonsense" }, /Each key of another person/],
    [{ others: OWN }, /your own, or is there twice/],
    [{ others: `${KIM} ${KIM}` }, /your own, or is there twice/],
  ]) {
    const seen = page(TOKEN);
    assert.equal(await prepare(seen, form), null);
    assert.equal(seen.calls.length, 0);
    assert.match(seen.said[0][0], says);
  }
});

test("a refused token gives no settings, and the server's text is not logged", async (t) => {
  const logged = t.mock.method(console, "error", () => {});
  const seen = page(new HttpError(403, "enr_secret"));
  assert.equal(await prepare(seen), null);
  assert.match(seen.said[0][0], /not allowed/);
  assert.ok(!JSON.stringify(logged.mock.calls.map((call) => call.arguments)).includes("enr_secret"));
});
