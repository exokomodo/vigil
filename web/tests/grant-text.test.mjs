import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";

import * as compiled from "../dist/grant-text.js";
import * as source from "../src/grant-text.ts";

const NOW = 1_797_600_000;
const MODERATOR = "mod_1";

function asked(changes = {}) {
  return {
    id: "req_1",
    device_id: "dev_laptop",
    requested_scope: "allow_domain:forum.example.com",
    requested_ttl_s: 3600,
    user_reason: "Need the parts list",
    ...changes,
  };
}

function grant(changes = {}, envelope = {}) {
  return JSON.stringify(
    {
      payload_jcs: JSON.stringify({
        device_id: "dev_laptop",
        expires_at: NOW + 60,
        grant_id: "grt_1",
        issued_by_moderator_id: MODERATOR,
        not_before: NOW,
        reason: "Lost my private key ring and need a secret recipe",
        scope: { type: "allow_domain", value: "forum.example.com" },
        single_use: false,
        ...changes,
      }),
      moderator_key_id: `modkey_${randomBytes(12).toString("base64url")}`,
      signature_ed25519: randomBytes(64).toString("base64url"),
      ...envelope,
    },
    null,
    2
  );
}

function argumentsSeenBy(shell, command) {
  const printed = execFileSync(
    shell,
    ["-c", `vigilctl() { printf '%s\\0' "$@"; }\n${command}`],
    { encoding: "utf8" }
  );
  return printed.split("\0").slice(0, -1);
}

for (const [label, grants] of [
  ["dist/grant-text.js", compiled],
  ["src/grant-text.ts", source],
]) {
  const { checkGrant, readScope, signGrantCommand } = grants;

  test(`[${label}] reads the scopes that vigilctl can sign`, () => {
    for (const [text, type, value] of [
      ["allow_domain:forum.example.com", "allow_domain", "forum.example.com"],
      ["domain: forum.example.com ", "allow_domain", "forum.example.com"],
      ["allow_app:com.example.chat", "allow_app", "com.example.chat"],
      ["pause_filtering", "pause_filtering", null],
      ["pause_all", "pause_filtering", null],
      ["travel", "travel_window", null],
      ["unenroll", "unenroll", null],
    ]) {
      assert.deepEqual(readScope(text), { type, value }, text);
    }
    for (const text of ["", "allow_domain", "allow_domain: ", "pause_all:x", "everything", "constructor"]) {
      assert.equal(readScope(text), null, text);
    }
  });

  test(`[${label}] the command carries the values of the request`, () => {
    assert.equal(
      signGrantCommand(asked(), MODERATOR),
      'vigilctl sign-grant --device-id="dev_laptop" --scope="domain:forum.example.com" --ttl-secs="3600" ' +
        '--issued-by="mod_1" --reason="Need the parts list" --key="PATH-TO-YOUR-KEY-FILE"'
    );
    assert.match(
      signGrantCommand(asked({ requested_scope: "pause_filtering" }), MODERATOR),
      /--scope="pause_all"/
    );
  });

  test(`[${label}] a reason cannot add anything to the command`, () => {
    for (const user_reason of [
      '"; echo injected; "',
      "'; echo injected; '",
      "$(echo injected) `echo injected` ${HOME} !! %PATH%",
      "\\",
      'a\\"; echo injected; \\"',
      "“; echo injected; ”",
      "line one\necho injected\r\nline three\u2028echo injected",
      "\u001b[201~\necho injected\n",
      "\u0003echo injected\u202e",
      "--key=other",
      "& echo injected | echo injected > injected",
      "x".repeat(5000),
    ]) {
      const command = signGrantCommand(asked({ user_reason }), MODERATOR);
      assert.doesNotMatch(command, /[\p{C}\u2028\\$`!%“”„]/u, user_reason);
      assert.equal(command.split('"').length, 13, user_reason);
      for (const shell of ["sh", "bash"]) {
        const seen = argumentsSeenBy(shell, command);
        assert.equal(seen.length, 7, user_reason);
        assert.ok(seen[5].startsWith("--reason=") && seen[5].length > "--reason=".length);
        assert.equal(seen[6], "--key=PATH-TO-YOUR-KEY-FILE");
      }
    }
  });

  test(`[${label}] a value that does not belong in a command gives no command`, () => {
    for (const changes of [
      { requested_scope: 'allow_domain:a.example";echo injected;"' },
      { requested_scope: "allow_domain:$(echo injected)" },
      { requested_scope: "allow_app:a\necho injected" },
      { requested_scope: "allow_domain:ex\u0430mple.com" },
      { device_id: 'dev_1" --key="x' },
      { id: "req_1;x" },
      { requested_ttl_s: "60;x" },
      { requested_scope: "everything" },
    ]) {
      assert.equal(signGrantCommand(asked(changes), MODERATOR), null, JSON.stringify(changes));
    }
    assert.equal(signGrantCommand(asked(), '"x'), null);
  });

  test(`[${label}] sends only the three fields of a grant that fits the request`, () => {
    const text = grant({}, { note: "extra" });
    const { envelope, expiresAt } = checkGrant(`\n${text}\n`, asked(), NOW);
    const { note, ...fields } = JSON.parse(text);
    assert.equal(note, "extra");
    assert.deepEqual(envelope, fields);
    assert.equal(expiresAt, NOW + 60);
  });

  test(`[${label}] refuses a grant that does not fit the request`, () => {
    const problem = (text, request = asked()) => checkGrant(text, request, NOW).problem;
    const scope = (type, value) => grant({ scope: { type, value } });
    assert.equal(problem("  "), "empty");
    assert.equal(problem(grant({ device_id: "dev_other" })), "other_device");
    assert.equal(problem(scope("allow_domain", "example.com")), "other_scope");
    assert.equal(problem(scope("allow_app", "forum.example.com")), "other_scope");
    assert.equal(problem(scope("pause_filtering")), "other_scope");
    assert.equal(problem(scope("unenroll")), "other_scope");
    assert.equal(problem(grant({ expires_at: NOW - 1 })), "expired");
    assert.equal(problem(grant({ expires_at: NOW })), undefined);
    assert.equal(problem(grant(), asked({ requested_scope: "everything" })), "other_scope");
    for (const text of [
      "vigilctl sign-grant",
      "[]",
      "null",
      "{}",
      grant({}, { payload_jcs: "{" }),
      grant({}, { payload_jcs: 1 }),
      grant({}, { signature_ed25519: "x" }),
      grant({}, { moderator_key_id: "x" }),
      grant({ grant_id: undefined, policy_id: "pol_1" }),
      grant({ expires_at: "soon" }),
      grant({ single_use: "yes" }),
      grant({ single_use: null }),
    ]) {
      assert.equal(problem(text), "not_a_grant", text);
    }
  });

  test(`[${label}] a grant is for one use only where a device ends it after one`, () => {
    const oneUse = (changes, requested_scope = asked().requested_scope) =>
      checkGrant(grant(changes), asked({ requested_scope }), NOW).oneUse;
    const app = { type: "allow_app", value: "com.example.chat" };
    assert.equal(oneUse({ single_use: true }), true);
    assert.equal(oneUse({ single_use: true, scope: app }, "app:com.example.chat"), true);
    assert.equal(oneUse({}), false);
    assert.equal(oneUse({ single_use: undefined }), false);
    assert.equal(oneUse({ single_use: true, scope: { type: "pause_filtering" } }, "pause_all"), false);
  });

  test(`[${label}] a request for a whole site can be approved as asked, or for one name of it`, () => {
    const request = asked({ requested_scope: "domain:*.example.com" });
    assert.match(signGrantCommand(request, MODERATOR), /--scope="domain:\*\.example\.com"/);
    assert.match(signGrantCommand(request, MODERATOR, true), /--scope="domain:example\.com"/);
    for (const shell of ["sh", "bash"]) {
      assert.equal(argumentsSeenBy(shell, signGrantCommand(request, MODERATOR))[2], "--scope=domain:*.example.com");
    }
    for (const scope of ["domain:*", "domain:a*.example.com", "domain:*.*.example.com", "app:*.example"]) {
      assert.equal(signGrantCommand(asked({ requested_scope: scope }), MODERATOR), null, scope);
    }
    const check = (value, type = "allow_domain") =>
      checkGrant(grant({ scope: { type, value } }), request, NOW);
    assert.equal(check("*.Example.com").onlyName, null);
    assert.equal(check("*.example.com").expiresAt, NOW + 60);
    assert.equal(check("example.com").onlyName, "example.com");
    assert.equal(check("www.example.com").onlyName, "www.example.com");
    for (const value of ["*.com", "com", "notexample.com", "*.notexample.com", "*.www.example.com", "*"]) {
      assert.equal(check(value).problem, "other_scope", value);
    }
    assert.equal(check("example.com", "allow_app").problem, "other_scope");
    const exact = checkGrant(grant({ scope: { type: "allow_domain", value: "*.forum.example.com" } }), asked(), NOW);
    assert.equal(exact.problem, "other_scope");
  });

  test(`[${label}] recognizes a private key in every form that vigilctl and openssl write`, () => {
    const seed = randomBytes(32);
    const body = seed.toString("hex");
    const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
    for (const text of [
      `vigil_mod_v1_${body}`,
      ` VIGIL_MOD_V1_ ${body.match(/.{4}/g).join(" ")}`,
      `vigil-${"_mod_v1_"}${body}`,
      seed.toString("base64url"),
      seed.toString("base64"),
      body,
      `${body.slice(0, 32)}\n${body.slice(32)}`,
      pem,
      JSON.stringify({ moderator_key_id: "modkey_x", secret_key_b64: seed.toString("base64url") }, null, 2),
      grant({}, { secret_key_b64: seed.toString("base64url") }),
      grant({ reason: `vigil_mod_v1_${body}` }),
    ]) {
      assert.deepEqual(checkGrant(text, asked(), NOW), { problem: "private_key" });
    }
  });
}
