import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as compiled from "../dist/key-text.js";
import * as source from "../src/key-text.ts";

const vectors = JSON.parse(
  fs.readFileSync(
    new URL("../../crates/vigil-core/testdata/key_text_kat.json", import.meta.url),
    "utf8"
  )
);

for (const [label, keyText] of [
  ["dist/key-text.js", compiled],
  ["src/key-text.ts", source],
]) {
  test(`[${label}] known keys have the known text`, async () => {
    for (const vector of vectors.keys) {
      const seed = Uint8Array.from(Buffer.from(vector.seed_hex, "hex"));
      assert.equal(await keyText.encodeSigningKey(seed), vector.text);
      assert.deepEqual(await keyText.decodeSigningKey(vector.text), seed);
      assert.deepEqual(await keyText.publicHalf(seed), {
        publicKey: vector.public_key_b64,
        keyId: vector.key_id,
      });
    }
  });

  for (const vector of vectors.accepted) {
    test(`[${label}] accepts: ${vector.name}`, async () => {
      const seed = await keyText.decodeSigningKey(vector.text);
      assert.equal((await keyText.publicHalf(seed)).keyId, vector.key_id);
    });
  }

  for (const vector of vectors.refused) {
    test(`[${label}] refuses: ${vector.name}`, async () => {
      const error = await keyText.decodeSigningKey(vector.text).then(
        () => assert.fail("accepted"),
        (reason) => reason
      );
      assert.equal(error.problem, vector.error);
      assert.equal(error.message, `key text refused: ${vector.error}`);
    });
  }

  test(`[${label}] a new key reads back as itself and is new each time`, async () => {
    const first = await keyText.createSigningKey();
    const second = await keyText.createSigningKey();
    const seed = await keyText.decodeSigningKey(first.text);
    assert.equal((await keyText.publicHalf(seed)).publicKey, first.publicKey);
    assert.notEqual(first.publicKey, second.publicKey);
  });

  test(`[${label}] tells a key from a password`, () => {
    assert.ok(keyText.looksLikeVigilKey(vectors.keys[0].text));
    assert.ok(keyText.looksLikeVigilKey(` ${vectors.keys[0].text.toUpperCase()}`));
    assert.ok(!keyText.looksLikeVigilKey("vigil-demo-password"));
    assert.ok(!keyText.looksLikeVigilKey("vigil_demo_password"));
  });
}
