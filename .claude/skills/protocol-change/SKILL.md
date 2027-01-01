---
name: protocol-change
description: Change a signed or wire-format type in vigil-core, such as PolicyBundle, UnlockGrant, HeartbeatPayload, TelemetryEvent, an enum they carry, or how a message is signed or canonicalized. Use before adding, renaming or removing any field or variant that devices, the server or vigilctl exchange.
---

# Change the wire format

Clients, server and `vigilctl` are upgraded at different times. Read
`docs/architecture/protocol.md` first. This is sensitive code: see SECURITY.md.

## 1. Know what is signed

Ed25519 over a domain-separation prefix, then the message. Canonical JSON is RFC 8785, in
`crates/vigil-core/src/jcs.rs`.

| Message | Prefix constant | Source | What the verifier hashes |
| --- | --- | --- | --- |
| `PolicyBundle` | `POLICY_DOMAIN_PREFIX`, or `POLICY_V2_DOMAIN_PREFIX` with `unlisted_sites` | `crypto.rs` | The received `payload_jcs` string |
| `UnlockGrant` | `GRANT_DOMAIN_PREFIX` | `crypto.rs` | The received `payload_jcs` string |
| `HeartbeatPayload` | `HEARTBEAT_DOMAIN_PREFIX` | `protocol.rs` | Its own re-serialization of the parsed struct |
| Device request | `DEVICE_REQUEST_DOMAIN_PREFIX` | `protocol.rs` | Method, path, timestamp, body bytes |
| Server time | `SERVER_TIME_DOMAIN_PREFIX` | `protocol.rs` | A fixed list of values |

## 2. Work out what breaks

- **Heartbeat fields.** The server drops fields it does not know before re-serializing, so a new
  device sending one to an old server fails verification. A new server that fills in a default and
  serializes it fails to verify an old device. Either way heartbeats are refused and the device is
  eventually reported `missing`. This includes the nested `HealthFlags`, `TelemetryCounters` and
  `TelemetryEvent`.
- **Policy and grant fields.** An old device still verifies the signature and silently ignores the
  new field. A new restriction is therefore not enforced there. A new required field makes new
  devices reject every old, already signed envelope.
- **Enum variants** (`TamperEventKind`, `GrantScope`, `ProtectionTier`, `TelemetrySeverity`). An old
  reader fails to parse the whole message. Two readers do better: a current server keeps a heartbeat
  whose event kind it does not know and stores that event under the kind it received, and the Linux
  daemon skips a grant it cannot read, reports it and applies the others.
- **Server time, device request, prefixes, canonicalization.** Any change breaks every peer that has
  not been updated.

## 3. Make it compatible

1. New fields get `#[serde(default)]`. In a heartbeat also use `Option` with
   `#[serde(default, skip_serializing_if = "Option::is_none")]`, so an absent value adds no bytes.
2. Upgrade readers before writers: the server before devices start sending a heartbeat field or
   event kind, devices before moderators sign a new policy field or grant scope. Gate the sender if
   the order cannot be guaranteed.
3. Never rename, remove or reuse a field or variant in place.
4. If compatibility is impossible, introduce a `v2` prefix and message, keep verifying `v1` for a
   stated period, and reject anything else. Do not weaken verification to accept both.

## 4. Update the other ends

`crates/vigil-daemon`, `crates/vigil-server` (the `tier_to_str`-style string mappings and stored
columns), `crates/vigil-cli`, `crates/vigil-ffi`, `shims/apple`, `shims/android`, `web/src/app.ts`.

## 5. Test

In the `#[cfg(test)]` module of the file you changed:

- a round trip of sign then verify with the new field set and unset;
- an old message, written as a literal JSON string with the signature over those bytes, still parses
  and verifies;
- the new message as an old reader sees it, using a copy of the old struct;
- tampering with the new field fails verification.

## 6. Document and verify

Update `docs/architecture/protocol.md` in the same change, state the upgrade order in the pull
request, then run `make check` and `make test`.
