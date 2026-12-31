import test from "node:test";
import assert from "node:assert/strict";

import { acceptInvitation, invitationLink, secretIn } from "../dist/accept-invitation.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";

const SECRET = "s-_".repeat(14) + "s";
const KEY = "k".repeat(43);
const PASSWORD = "a long enough password";
const NEW = { name: " Kim ", email: " kim@example.org ", publicKey: ` ${KEY} `, password: PASSWORD, repeated: PASSWORD };

function page(failure) {
  const seen = { calls: [], said: [], failures: [] };
  return Object.assign(seen, {
    request: async (path, init) => {
      seen.calls.push([path, init]);
      if (failure) throw failure;
      return { moderator_id: "mod_kim", has_role: true };
    },
    setStatus: (message, isError = false, field) => seen.said.push([message, isError, field]),
    failed: (err) => seen.failures.push(err),
  });
}

test("the secret is in the link behind the #, and nowhere else", () => {
  const link = new URL(invitationLink("https://vigil.example.org", SECRET));
  assert.equal(link.origin + link.pathname + link.search, "https://vigil.example.org/invitation");
  assert.equal(secretIn(link.hash), SECRET);
});

test("a link with a second secret works, and the page does not take that for the first", () => {
  assert.equal(secretIn(`#invitation=${SECRET}&key=${KEY}`), SECRET);
  assert.equal(secretIn(`#key=${KEY}&invitation=${SECRET}`), SECRET);
  assert.equal(secretIn(`#key=${KEY}`), null);
});

test("a link that was cut short is no invitation", () => {
  for (const hash of ["", "#", SECRET, `#${SECRET}`, "#invitation=", `#invitation=${SECRET.slice(1)}`]) {
    assert.equal(secretIn(hash), null, hash);
  }
});

test("the account is created with the secret in the body, and the ID comes back", async () => {
  const p = page();
  assert.deepEqual(await acceptInvitation(SECRET, NEW, p), { moderator_id: "mod_kim", has_role: true });
  const [path, init] = p.calls[0];
  assert.equal(path, "/api/v1/invitations/accept");
  assert.deepEqual(Object.keys(init).sort(), ["body", "method"]);
  assert.deepEqual(JSON.parse(init.body), {
    secret: SECRET,
    email: "kim@example.org",
    display_name: "Kim",
    password: PASSWORD,
    signing_pk_b64: KEY,
  });
});

test("a signing key is never sent, whichever field it is in", async () => {
  for (const field of Object.keys(NEW)) {
    const p = page();
    assert.equal(await acceptInvitation(SECRET, { ...NEW, [field]: `vigil_mod_v1_${"A".repeat(56)}` }, p), null);
    assert.deepEqual(p.calls, [], field);
    assert.match(p.said[0][0], /signing key/);
    assert.equal(p.said[0][2], field);
  }
});

test("what the server would refuse is not sent", async () => {
  for (const [change, field] of [
    [{ name: " " }, "name"],
    [{ publicKey: "modkey_1234" }, "publicKey"],
    [{ password: "a".repeat(14), repeated: "a".repeat(14) }, "password"],
    [{ password: "KIM@example.org", repeated: "KIM@example.org" }, "password"],
    [{ repeated: "another long password" }, "password"],
  ]) {
    const p = page();
    assert.equal(await acceptInvitation(SECRET, { ...NEW, ...change }, p), null);
    assert.deepEqual(p.calls, [], Object.keys(change).join());
    assert.ok(p.said[0][1]);
    assert.equal(p.said[0][2], field);
  }
});

test("a refusal is explained without the server's text, and the page hears of it", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [failure, words] of [
    [new HttpError(401, "secret detail"), /works once and for 7 days/],
    [new HttpError(409, "secret detail"), /cannot be used/],
    [new HttpError(429, "secret detail"), /in a few minutes.*tomorrow/],
    [new NoAnswerError(), /may exist already/],
  ]) {
    const p = page(failure);
    assert.equal(await acceptInvitation(SECRET, NEW, p), null);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
    assert.ok(!p.said[0][0].includes("secret detail"));
    assert.deepEqual(p.failures, [failure]);
  }
});
