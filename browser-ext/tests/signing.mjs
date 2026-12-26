// Signs grants, policies and times for the tests, as an ally and a server would.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import { createHash, generateKeyPairSync, sign } from "node:crypto";

const sha256 = (data) => createHash("sha256").update(data).digest();

/** A new key, which lasts as long as the test. */
export function newSigner() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const rawKey = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const signEnvelope = (kind, payload_jcs, format = "v1") => ({
    payload_jcs,
    moderator_key_id: `modkey_${sha256(rawKey).subarray(0, 12).toString("base64url")}`,
    signature_ed25519: signText(Buffer.concat([Buffer.from(`exokomodo-vigil:${kind}:${format}\n`), sha256(payload_jcs)])),
  });
  const signText = (message) => sign(null, message, privateKey).toString("base64url");
  return {
    publicKey: rawKey.toString("base64url"),
    signGrantText: (payload_jcs) => signEnvelope("grant", payload_jcs),
    /** Signs what the extension reads of a policy. A real one has more. */
    signRules: ({ version = 1, user_id = "usr_test", ...safesearch }) =>
      signEnvelope("policy", JSON.stringify({ policy_version: version, safesearch, user_id })),
    /** A policy with rules for unlisted sites, signed as `v2` or as `v1`. */
    signListed: (format) =>
      signEnvelope(
        "policy",
        JSON.stringify({ policy_version: 6, unlisted_sites: { list_sha256: "a".repeat(64), mode: "known_sites" }, user_id: "usr_test" }),
        format,
      ),
    signTime: (device, server_unix_ts, age_secs = 0) => ({
      server_unix_ts,
      latest_policy_version: 1,
      server_time_sig_ed25519: signText(Buffer.from(`exokomodo-vigil:server-time:v1\n${device}\n${server_unix_ts}\n1`)),
      age_secs,
    }),
  };
}

/** The text of a grant, with its fields in the order of canonical JSON. */
export function grantText({ device_id, scope, not_before, expires_at, single_use = false }) {
  const [grant_id, issued_by_moderator_id, reason] = ["grt_test", "mod_test", "Test"];
  return JSON.stringify({
    device_id, expires_at, grant_id, issued_by_moderator_id, not_before, reason, scope, single_use,
  });
}
