# Wire Protocol

Devices and moderators talk to `vigil-server` in JSON over HTTP. The server itself speaks plain
HTTP, so a deployment puts a TLS reverse proxy in front of it. Signatures do not depend on TLS.

All signatures are Ed25519 and are checked with `verify_strict`. Keys and signatures are encoded as
unpadded base64url.

## Canonical JSON

Signed payloads are canonicalized with RFC 8785 (JCS) so both sides hash the same bytes.
`crates/vigil-core/src/jcs.rs` sorts object keys by UTF-16 code units, uses the RFC's number and
string formats, and rejects non-finite numbers. Use `to_canonical_string` for a Rust value and
`canonicalize_json_str` for JSON text.

A receiver of a policy or grant envelope re-canonicalizes the payload and rejects it if the text
changes (`verify_envelope_signature` in `crates/vigil-core/src/crypto.rs`).

## Domain separation

Each kind of signed message starts with its own prefix, so a signature made for one purpose is not
valid for another. Every prefix ends with a newline byte.

| Message | Signer | Prefix | Signed bytes after the prefix | Source |
| --- | --- | --- | --- | --- |
| Policy | Moderator | `exokomodo-vigil:policy:v1\n` | SHA-256 of the canonical payload | `crypto.rs` |
| Grant | Moderator | `exokomodo-vigil:grant:v1\n` | SHA-256 of the canonical payload | `crypto.rs` |
| Heartbeat | Device | `exokomodo-vigil:heartbeat:v1\n` | SHA-256 of the canonical payload | `protocol.rs` |
| Device request | Device | `exokomodo-vigil:device-req:v1\n` | Method, path, timestamp, body hash | `protocol.rs` |
| Server time | Server | `exokomodo-vigil:server-time:v1\n` | Device ID, time, policy version | `protocol.rs` |

Offline codes use an HMAC rather than a signature, with the label `exokomodo-vigil-v1-offline`
(`crates/vigil-core/src/offline.rs`). All source files are in `crates/vigil-core/src/`.

Changing a prefix breaks every client that has not been updated. Changing a field inside a signed
payload behaves differently by type:

- Policies and grants are verified over the `payload_jcs` text as received, then parsed. A device
  that does not know a new field accepts the signature and ignores the field, so a new restriction is
  silently not enforced on that device.
- Heartbeats are verified over a re-serialization of the parsed payload. A field one side does not know
  changes the bytes that are checked, so verification fails until both sides are updated, unless the
  field is omitted when absent.

## Signed envelopes

Policies and grants travel as a `SignedEnvelope` (`crates/vigil-core/src/crypto.rs`):

| Field | Content |
| --- | --- |
| `payload_jcs` | The canonical JSON payload, as a string |
| `moderator_key_id` | `modkey_` plus the base64url of the first 12 bytes of SHA-256 of the public key |
| `signature_ed25519` | The signature |

Verification checks, in order: the key ID matches the pinned key, the payload is canonical, and the
signature is valid. Only then is the payload parsed.

## Policy

The payload is a `PolicyBundle` (`crates/vigil-core/src/policy.rs`). It has a `policy_version`, a
`user_id`, an optional `device_id`, a validity window (`not_before`, `expires_at`) and sections for
enforcement, anti-bypass, SafeSearch, categories, domains, apps, keywords and local AI.

Not every section is enforced by every client. [platforms.md](./platforms.md) says which are.

Domain decisions are evaluated in this order by `PolicyEvaluator`:

1. An active grant allows. This step is skipped when the clock is tampered with and
   `fail_closed_on_clock_tamper` is set.
2. An explicit deny blocks.
3. An explicit allow permits.
4. A denied category blocks.
5. If the denied categories cannot be checked, the domain is blocked or the gap is reported, as below.
6. Everything else is allowed.

Two fields make up `categories`: `deny`, a list of category names, and the optional `list_bundle_sha256`, the
SHA-256 digest of the compiled blocklist (`lists.blk`) that says which domains belong to them. The digest is all the
policy says about the list. It gives no URL, and no route or message carries the list itself.

`PolicyEvaluator::category_rules` checks the list a client holds against the policy, for every enforcement point:

| The policy denies categories and | Undecided domains | Reason | Event |
| --- | --- | --- | --- |
| the named list is valid | Allowed | `default_allow` | None |
| names a list the client does not have | Blocked | `blocklist_missing` | `FIREWALL_RULE_TAMPER`, `HIGH_TAMPER` |
| the list is damaged or has another digest | Blocked | `blocklist_invalid` | `FIREWALL_RULE_TAMPER`, `HIGH_TAMPER` |
| names no list | Allowed | `categories_unenforced` | `FIREWALL_RULE_TAMPER`, `HIGH_TAMPER` |

An undecided domain is one that steps 1 to 4 do not decide.

### Anti-rollback

`PolicyVersionGuard::verify_and_apply` in `crates/vigil-core/src/crypto.rs` rejects:

- a version lower than the last applied one,
- the same version with a different payload hash,
- a policy outside its validity window.

The daemon reports a rollback as a `POLICY_ROLLBACK_ATTEMPT` event. It holds the guard in memory, so
the version floor does not survive a daemon restart today.

The server also refuses to store a version that is not higher than the latest for the same user and
device (`insert_policy` in `crates/vigil-server/src/db.rs`).

## Grants

The payload is an `UnlockGrant` (`crates/vigil-core/src/policy.rs`): a grant ID, the device ID, the
issuing moderator, a scope, a reason, `not_before`, `expires_at` and `single_use`.

| Scope | Effect in code |
| --- | --- |
| `allow_domain` | Allows one domain pattern |
| `allow_app` | Allows one app in `evaluate_app`, which no client calls today |
| `captive_portal_bypass` | Allows all domains while active |
| `pause_filtering` | Allows all domains while active |
| `travel_window` | Suspends the dead-man's switch on the server (#26 plans to change this) |
| `unenroll` | Releases the device |

In the daemon, known DNS-over-HTTPS and iCloud Private Relay names are checked before grants, so they
stay blocked during a pause. The firewall rules also stay in place.

A device fetches active grants from `GET /api/v1/grants/active` when a heartbeat response lists
pending grant IDs. It verifies each one against the pinned moderator key and skips those for another
device. `single_use` is carried in the payload, but nothing enforces it today. The server has a
`revoked_at` column, but no route sets it.

## Device request signing

Every device request after enrollment carries three headers:

| Header | Content |
| --- | --- |
| `X-Device-Id` | The enrolled device ID |
| `X-Device-Timestamp` | Unix seconds |
| `X-Device-Signature` | Signature over the message below |

After the prefix, the message is the uppercase method, the path, the timestamp and the lowercase hex
SHA-256 of the body, separated by newlines. See `sign_device_request` in
`crates/vigil-core/src/protocol.rs`.

The server looks up the device's public key, verifies the signature and rejects timestamps more than
15 minutes from its own clock (`authenticate_device_request` in `crates/vigil-server/src/api.rs`).

Enrollment is the exception: it is authorized by a single-use token instead.

## Heartbeats

`POST /api/v1/heartbeat` carries a `SignedHeartbeat` (`crates/vigil-core/src/protocol.rs`). It is
signed twice: once as a heartbeat payload and once as a device request.

| Field | Meaning |
| --- | --- |
| `device_id` | Must match the authenticated device |
| `seq` | Must be greater than the last accepted value |
| `device_unix_ts` | Device wall clock |
| `monotonic_uptime_sec` | In the daemon, seconds since the daemon process started |
| `active_policy_version`, `active_policy_sha256` | The policy being enforced |
| `platform`, `os_version`, `client_version` | Client description |
| `protection_tier` | `TIER_0_NETWORK_ONLY`, `TIER_1_STANDARD` or `TIER_2_HARDENED` |
| `health_flags` | DNS proxy, network filter, owner/MDM, clock, and local AI state |
| `counters_since_last` | `dns_queries_total`, `dns_blocked`, `sni_blocked`, `bypass_attempts_blocked` |
| `events` | Tamper and audit events since the last heartbeat |

There are no usage or screen-time fields. The planned schema is #30.

### Events

Each event has an ID, a timestamp, a severity, a kind and free-form JSON metadata. Kinds and
severities are defined in `crates/vigil-core/src/antibypass.rs`. A device chooses all five, so the server
applies `TamperEventKind::report_rule` to what it receives:

| Lowest severity | Kinds |
| --- | --- |
| `INFO` | `BYPASS_QUIC_ATTEMPT`, `CLEAN_UNENROLL` |
| `WARN` | `BYPASS_DOH_ATTEMPT`, `UNAUTHORIZED_BROWSER_LAUNCHED`, `OFFLINE_UNLOCK_USED`, `LOCAL_AI_FLAGGED` |
| `HIGH_TAMPER` | `UNINSTALL_ATTEMPT`, `MDM_PROFILE_REMOVED`, `VPN_LOCKDOWN_REVOKED`, `ACCESSIBILITY_REVOKED`, `FIREWALL_RULE_TAMPER`, `DAEMON_KILLED_RESTARTED`, `SAFE_MODE_BOOT`, `CLOCK_TAMPER`, `POLICY_ROLLBACK_ATTEMPT`, `BYPASS_VPN_ATTEMPT`, `BYPASS_DNS_ATTEMPT` |
| Not accepted from a device | `CRITICAL_DEADMAN`, `GATEWAY_WITNESS_MISSING` |

A lower severity is raised to the one in the table, and a higher one is kept. An event ID has to be unique
for the device. Sending the same event again under its ID is safe, and is how a client should retry. What the
server records for anything else is in [server.md](./server.md#reported-events).

### Sequence numbers

If `seq` does not increase, the server stores a `CLOCK_TAMPER` event, sets the device to
`tamper_suspected`, alerts and returns 409. It does not detect skipped numbers today (#24).

The daemon starts its counter at zero on each run and does not persist it (#23). It also removes
events and counters from its queue before sending, so a failed heartbeat loses them (#23).

### Health flags

The server treats a device as `healthy` when `dns_proxy_active`, `network_filter_active` and
`clock_verified` are all true, and as `degraded` otherwise.

In the daemon, only `clock_verified` is measured. `dns_proxy_active` and `network_filter_active` are
always sent as true, and `device_owner_or_mdm_active` is derived from the configured tier (#22).

## Server time anchor

The heartbeat response (`HeartbeatResponse`) contains `server_unix_ts`, `latest_policy_version`,
`pending_grant_ids` and a server signature over the device ID, time and policy version. The enrollment
response carries the same kind of signature.

The device verifies it with the server key it received at enrollment, then re-anchors its
`ClockGuard` (`crates/vigil-core/src/clock.rs`). The guard works out trusted time from the last
anchor plus the monotonic clock. It reports tampering when:

- the wall clock moves backwards,
- the wall clock drifts more than 300 seconds from trusted time,
- the monotonic clock goes backwards,
- trusted time falls below the highest value seen.

Once tampered, the guard stays that way until a valid server anchor arrives. The highest value seen is
designed to be persisted, but the daemon keeps it in memory today.

## Offline codes

Offline codes let a moderator approve something when the device cannot reach the server. The code is in
`crates/vigil-core/src/offline.rs`.

1. The device issues a challenge: 4 bytes of device short ID, a 4-byte counter and a 4-byte nonce, in
   Crockford Base32 (20 characters).
2. The moderator gets a response from the server (`POST /api/v1/mod/devices/{id}/offline-code`) or
   from `vigilctl offline-code` with the device's offline secret.
3. The response is the action digit plus the first 40 bits of
   HMAC-SHA256(secret, label, device ID, challenge, action), as `<action>-XXXX-XXXX`.
4. The device compares the tag in constant time, then moves its replay floor past that counter.

| Code | Action | Effect in the daemon |
| --- | --- | --- |
| 1 | `captive_15m` | Allows all domains for 15 minutes |
| 2 | `pause_1h` | Allows all domains for 1 hour |
| 3 | `pause_24h` | Allows all domains for 24 hours |
| 4 | `allow_temp_network` | Same effect as `pause_1h` |
| 9 | `clean_unenroll` | Removes enforcement and stops the agent |

Five failed attempts in an hour block further attempts until the oldest one expires. Each accepted
code queues an `OFFLINE_UNLOCK_USED` event.

A release by code 9 has no stored grant to refer to, so the server records it as an
`UNINSTALL_ATTEMPT` rather than a clean release. #28 plans to remove code 9.

`DaemonAgent` implements both sides of the device flow (`issue_offline_challenge` and
`redeem_offline_code` in `crates/vigil-daemon/src/agent.rs`), but no `vigil-daemon` command exposes
them today.
