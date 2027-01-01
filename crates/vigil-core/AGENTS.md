# `crates/vigil-core/AGENTS.md`

Everything that decides or verifies something lives in this crate. The root [`AGENTS.md`](../../AGENTS.md) applies
here too. [`protocol.md`](../../docs/architecture/protocol.md) describes the message formats and lists every
prefix, and [`trust-and-keys.md`](../../docs/architecture/trust-and-keys.md) says what each key may authorize. This
page covers how to change them safely.

## Signing

- **Sign canonical bytes only.** `src/jcs.rs` implements RFC 8785. Use `to_canonical_string` for a Rust value and
  `canonicalize_json_str` for text. `serde_json::to_string` output is not canonical, and two builds may order or
  format it differently, so never sign or hash it.
- **Verify before parsing.** `verify_envelope_signature` in `src/crypto.rs` checks the key ID, then that the
  payload is already canonical, then the signature. Only then is the payload deserialized. Do not add a path that
  reads a policy or grant out of an envelope first, even to log it.
- **Every signed message kind has its own domain-separation prefix**, `exokomodo-vigil:<kind>:v1` and a newline.
  Without one, a signature made for a harmless message could be replayed as a grant. A new kind gets a new constant
  beside `POLICY_DOMAIN_PREFIX` (`src/crypto.rs`) or `HEARTBEAT_DOMAIN_PREFIX` (`src/protocol.rs`), a row in
  `protocol.md`, and a test that a signature from another kind is refused, like
  `domain_separation_prevents_cross_type_replay`.
- **Use `verify_strict`**, never the plain `verify`. It rejects weak public keys that `verify` accepts.
- **Compare secrets in constant time**, as `src/offline.rs` does for response codes.

## Anti-rollback

A signature proves who wrote a policy, not that it is the current one. An old, laxer policy is still correctly
signed. `PolicyVersionGuard::verify_and_apply` therefore refuses a lower version, the same version with a different
payload hash, and a policy outside its validity window.

- Clients apply a policy through `verify_and_apply`. `verify_policy` alone does not protect against rollback.
- State advances only after every check has passed. Keep that order.
- The guard is only as good as the state it is built from. The Linux daemon keeps the policy in force in its
  state file and builds the guard from it at start, so a client that keeps no such state has no rollback
  protection across a restart.
- `src/clock.rs` has the same shape: trusted time never moves below the highest value seen. Take `trusted_now` as
  an argument and never read the system clock in this crate.

## Wire-format changes

Devices update on their own schedule, and some not for months. Old and new versions always run side by side.

These are wire-format changes, even when the Rust diff is small:

- adding, renaming, retyping or removing a field of `PolicyBundle`, `UnlockGrant`, `HeartbeatPayload`,
  `SignedEnvelope` or any type inside them;
- changing a `serde` attribute on one of them, including `default` and `skip_serializing_if`;
- adding a variant to an enum they carry, such as `GrantScope`, `TamperEventKind` or `ProtectionTier`;
- changing a prefix, the canonicalizer, the device request message, or the offline code layout.

What a change breaks depends on how the signature is checked, and the two cases differ:

| Message | How it is verified | Adding a field |
| --- | --- | --- |
| Policy, grant | Over the `payload_jcs` text that was received | The signature stays valid. An old client **silently ignores** the field |
| Heartbeat | The server parses it, then canonicalizes the parsed struct again | The signature **fails** wherever one side does not know the field |

An unknown enum variant fails to parse in both cases. An event kind is the exception on a current server, which
[keeps the heartbeat and stores the event under the kind it received](../../docs/architecture/protocol.md#events).
A server from before that rule rejects the whole heartbeat, so a device sending a new event kind to it looks as if
it went silent.

To make a change compatibly:

1. Ask first. The root guide lists wire-format changes among those that need options before code.
2. Add an optional field: `Option<T>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`, as
   `PolicyBundle::device_id` has. Being left out when unset is what keeps signatures on existing heartbeats valid.
3. Update the server before any client sends the new field or variant.
4. If an old client ignoring a policy field would leave something unenforced, the moderator has to be able to see
   that. Say in the pull request how.
5. If the meaning of an existing field or message changes, do not reuse `v1`. Define a `v2` prefix and accept both
   while old clients remain. Nothing negotiates versions today, and no code reads `schema_version`, so the
   acceptance logic is part of the change.
6. Add a test that verifies a payload written by the previous version. The existing tests sign and verify with the
   same build, so they pass even when compatibility is broken.
7. Update `protocol.md`, and the copies of these types in `web/src/app.ts` and `browser-ext/src/filter.ts`.

## Parsers

`src/dns.rs`, `src/sni.rs`, `src/quic.rs`, `src/blocklist.rs` and the plist reader in `src/mobileconfig.rs` read
bytes that an attacker controls. Check lengths before indexing, return an error and never panic, and add a
truncated and a malformed input to the tests for anything you change.
