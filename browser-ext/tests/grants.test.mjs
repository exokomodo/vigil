// Zero-dependency Node.js unit tests for checking an ally's grants (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distGrants from "../dist/grants.js";
import { evaluateUrl } from "../src/filter.ts";
import { newSigner } from "./signing.mjs";
import { importSource } from "./sources.mjs";

const tsGrants = await importSource("grants.ts");
const DEFAULTS = {
  prompts: ["pause", "delay", "ally_prompt", "block"],
  window_minutes: 30,
  delay_seconds: 60,
  words: "kind",
  adult_pages: false,
};

const readExamples = (name) =>
  JSON.parse(fs.readFileSync(new URL(`../../crates/vigil-core/testdata/${name}`, import.meta.url), "utf8"));
// vigil-core judges the same examples in `crypto.rs`.
const { examples, weak_keys: weakKeys } = readExamples("browser_grants_kat.json");
// And these in `unlisted_sites.rs`.
const { examples: unlisted } = readExamples("unlisted_sites_kat.json");
const { ally_public_key: ally, server_public_key: server, device_id: device, now } = examples;

for (const [label, mod] of [
  ["dist/grants.js", distGrants],
  ["src/grants.ts", tsGrants],
]) {
  const isAllowed = (grant) => {
    const policy = { device_id: device, domains_deny: ["*.example.com"] };
    return evaluateUrl("https://docs.example.com/", policy, grant ? [grant] : [], { trustedNow: now }).allowed;
  };

  test(`[${label}] a grant that the ally signed for this device counts`, async () => {
    assert.ok(!isAllowed(null), "blocked without a grant");
    for (const [name, envelope] of Object.entries(examples.accepted)) {
      const grant = await mod.verifyGrant(envelope, ally, device);
      assert.equal(grant?.grant_id, "grt_01TEST", name);
      assert.equal(grant.single_use, false, name);
      assert.ok(isAllowed(grant), name);
    }
  });

  test(`[${label}] a grant that anything is wrong with is refused`, async () => {
    for (const [name, envelope] of Object.entries(examples.refused)) {
      assert.equal(await mod.verifyGrant(envelope, ally, device), null, name);
    }
    const good = examples.accepted["a site"];
    for (const envelope of [null, "text", [], {}, { ...good, payload_jcs: 1 }, { ...good, signature_ed25519: null }]) {
      assert.equal(await mod.verifyGrant(envelope, ally, device), null, JSON.stringify(envelope));
    }
    const padded = { ...good, signature_ed25519: `${good.signature_ed25519}==` };
    assert.equal(await mod.verifyGrant(padded, ally, device), null);
    for (const key of ["", server, `${ally}=`, ally.slice(1)]) {
      assert.equal(await mod.verifyGrant(good, key, device), null, key);
    }
  });

  test(`[${label}] a grant for another device or another time opens nothing`, async () => {
    for (const [name, envelope] of Object.entries(examples.not_now)) {
      const grant = await mod.verifyGrant(envelope, ally, device);
      assert.equal(grant === null, name === "for another device", name);
      assert.ok(!isAllowed(grant), name);
    }
  });

  test(`[${label}] a policy that the ally signed for this device turns searches off`, async () => {
    for (const [name, envelope] of Object.entries(examples.policy_accepted)) {
      const rules = await mod.verifyPolicy(envelope, ally, device);
      if (name === "for another device") {
        assert.equal(rules, null);
        continue;
      }
      assert.equal(rules?.user_id, "usr_01TEST", name);
      assert.equal(rules.block_image_search, name === "image search", name);
      assert.equal(rules.block_video_search, name.startsWith("video search"), name);
      const excluded = name === "sites that content analysis leaves out" ? ["forum.example.com", "example.org"] : [];
      assert.deepEqual(rules.excluded_sites, excluded, name);
      const keywords = {
        "search words and addresses": {
          url_path_deny: ["/casino"],
          search_query_deny_lists: ["cc0-gambling-terms-v1", "a-list-from-later"],
        },
        "search words and no word on addresses": { url_path_deny: [], search_query_deny_lists: ["cc0-gambling-terms-v1"] },
      };
      assert.deepEqual(rules.keywords, keywords[name] ?? { url_path_deny: [], search_query_deny_lists: [] }, name);
      const interrupts =
        {
          "prompts on a blocked page": {
            ...DEFAULTS,
            prompts: ["pause", "ally_prompt", "ally_prompt", "ally_prompt"],
            window_minutes: 1_440,
            delay_seconds: 10,
          },
          "prompts of which one is from a later version": { ...DEFAULTS, prompts: ["pause", "block", "block", "block"] },
        }[name] ?? DEFAULTS;
      assert.deepEqual(rules.interrupts, interrupts, name);
    }
    for (const [name, envelope] of Object.entries(examples.policy_refused)) {
      assert.equal(await mod.verifyPolicy(envelope, ally, device), null, name);
    }
    const good = examples.policy_accepted["image search"];
    assert.equal(await mod.verifyPolicy(good, server, device), null);
    assert.equal(await mod.verifyPolicy(examples.accepted["a site"], ally, device), null);
    assert.equal(await mod.verifyGrant(good, ally, device), null);
  });

  test(`[${label}] a policy that blocks unlisted sites is read as vigil-core reads it`, async () => {
    const verify = (envelope) => mod.verifyPolicy(envelope, unlisted.ally_public_key, unlisted.device_id);
    const rules = {
      user_id: "usr_01TEST",
      policy_version: 7,
      block_image_search: true,
      block_video_search: false,
      keywords: { url_path_deny: [], search_query_deny_lists: [] },
      excluded_sites: [],
      report_findings: false,
      interrupts: DEFAULTS,
      hide_unknown_site_images: false,
      approved_sites: [],
    };
    assert.deepEqual(await verify(unlisted.plain), { ...rules, block_unlisted_sites: false });
    assert.ok(Object.keys(unlisted.readable).length >= 5);
    for (const [name, envelope] of Object.entries(unlisted.readable)) {
      assert.deepEqual(await verify(envelope), { ...rules, block_unlisted_sites: true }, name);
    }
    assert.ok(Object.keys(unlisted.refused).length > 10);
    for (const [name, envelope] of Object.entries(unlisted.refused)) {
      assert.equal(await verify(envelope), null, name);
    }
  });

  test(`[${label}] only a time that the server signed for this device counts`, async () => {
    assert.equal(await mod.verifyServerTime(examples.time_accepted, server, device), now);
    for (const [name, time] of Object.entries(examples.time_refused)) {
      assert.equal(await mod.verifyServerTime(time, server, device), null, name);
    }
    const good = examples.time_accepted;
    const changed = [{ server_unix_ts: String(now) }, { latest_policy_version: 43 }, { latest_policy_version: undefined }];
    for (const time of [null, {}, ...changed.map((change) => ({ ...good, ...change }))]) {
      assert.equal(await mod.verifyServerTime(time, server, device), null, JSON.stringify(time));
    }
  });

  test(`[${label}] a key that everybody can sign for is refused before the browser sees it`, async (t) => {
    // Stands in for a browser that accepts every signature.
    t.mock.method(crypto.subtle, "importKey", async () => ({}));
    t.mock.method(crypto.subtle, "verify", async () => true);
    assert.equal(await mod.verifyServerTime(examples.time_accepted, server, device), now);
    assert.equal(weakKeys.length, 14);
    for (const key of weakKeys) {
      const keyBytes = Buffer.from(key, "base64url");
      const signature = Buffer.concat([keyBytes, Buffer.alloc(32)]).toString("base64url");
      const signed = { ...examples.time_accepted, server_time_sig_ed25519: signature };
      assert.equal(await mod.verifyServerTime(signed, server, device), null, `${key} in a signature`);
      assert.equal(await mod.verifyServerTime(examples.time_accepted, key, device), null, key);
    }
  });

  test(`[${label}] a text that Rust would write or read in another way is refused, whoever signed it`, async () => {
    const signer = newSigner();
    const verify = (text) => mod.verifyGrant(signer.signGrantText(text), signer.publicKey, device);
    const good = examples.accepted["a site"].payload_jcs;
    const pause = examples.accepted["a pause"].payload_jcs;
    assert.ok(await verify(good));
    // The order is that of UTF-16 and not of the code points.
    assert.ok(await verify(good.replace(/}$/, ',"\u{1F600}":0,"\uFB33":0}')));
    assert.equal(await verify(good.replace(/}$/, ',"\uFB33":0,"\u{1F600}":0}')), null);
    for (const [text, from, to] of [
      [good, "1797537300", "1797537300.0"],
      [good, "1797537300", "1.7975373e9"],
      [good, "1797537300", "18446744073709551615"],
      [good, "1797533640", "-0"],
      [good, "1797533640", "0.5"],
      [good, '"Work"', '"W\\/k"'],
      [good, '"Work"', '"\\ud800"'],
      [good, '"reason":"Work",', ""],
      [good, '"issued_by_moderator_id":"mod_01TEST",', ""],
      [good, '"single_use":false', '"single_use":null'],
      [good, '"docs.example.com"', "1"],
      [pause, '"pause_filtering"', '"pause_filtering","value":"docs.example.com"'],
      [good, "{", " {"],
    ]) {
      assert.ok(text.includes(from), from);
      assert.equal(await verify(text.replace(from, to)), null, to);
    }
  });

  test(`[${label}] a browser that cannot check signatures accepts nothing`, async (t) => {
    t.mock.method(crypto.subtle, "importKey", async () => {
      throw new DOMException("Unrecognized name.", "NotSupportedError");
    });
    assert.equal(await mod.verifyGrant(examples.accepted["a site"], ally, device), null);
    assert.equal(await mod.verifyServerTime(examples.time_accepted, server, device), null);
  });

  test(`[${label}] the time runs on from what the server signed, and is unknown otherwise`, () => {
    let steady = 50;
    let wall = now;
    const pass = (secs) => {
      steady += secs;
      wall += secs;
    };
    const newClock = (reached) => new mod.SignedClock(reached, () => steady, () => wall);
    const clock = newClock();
    assert.equal(clock.now(), null, "no signed time yet");
    assert.ok(clock.accept(now));
    pass(3600);
    assert.equal(clock.now(), now + 3600);
    pass(1);
    assert.equal(clock.now(), null, "more than an hour old");
    assert.ok(clock.accept(now + 3601));
    assert.equal(clock.now(), now + 3601);

    for (const drift of [301, -301]) {
      wall += drift;
      assert.equal(clock.now(), null, "the clock of the computer was set");
      wall -= drift;
    }
    wall += 200;
    assert.equal(clock.now(), now + 3601, "the clock of the computer does not count");
  });

  test(`[${label}] a time that arrives late counts from when it was signed`, () => {
    let steady = 0;
    const newClock = () => new mod.SignedClock(0, () => steady, () => now + 900 + steady);
    const clock = newClock();
    assert.ok(clock.accept(now));
    assert.equal(clock.now(), null, "15 minutes behind");
    assert.ok(clock.accept(now, 900));
    assert.equal(clock.now(), now + 900);
    steady = 2700;
    assert.equal(clock.now(), now + 3600);
    steady = 2701;
    assert.equal(clock.now(), null, "more than an hour old");
    for (const age of [-1, 0.5, "900", null, 3601]) {
      assert.ok(!newClock().accept(now, age), String(age));
    }
  });

  test(`[${label}] an old signed time does not turn the time back, also after a restart`, () => {
    let steady = 0;
    let wall = now;
    const newClock = (reached) => new mod.SignedClock(reached, () => steady, () => wall);
    const clock = newClock();
    assert.ok(clock.accept(now));
    steady += 1000;
    wall += 1000;
    const restarted = newClock(clock.reached());
    for (const each of [clock, restarted]) {
      assert.ok(!each.accept(now + 699), "well behind");
      assert.ok(each.accept(now + 995), "a slow answer");
      assert.equal(each.now(), now + 1000);
    }
    steady = 0;
    assert.equal(clock.now(), now + 1000, "a steady clock that starts again does not turn it back either");
    for (const reached of [NaN, -1, "1", null]) {
      assert.throws(() => newClock(reached), RangeError);
    }
  });
}
