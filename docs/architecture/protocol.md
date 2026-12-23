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
  field is omitted when absent. A heartbeat with an [unknown event kind](#events) or with [usage](#usage) is the exception: it is verified
  over the JSON that was received.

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
5. Everything else is allowed.

### Anti-rollback

`PolicyVersionGuard::verify_and_apply` in `crates/vigil-core/src/crypto.rs` rejects:

- a version lower than the last applied one,
- the same version with a different payload hash,
- a policy outside its validity window.

The daemon reports a rollback as a `POLICY_ROLLBACK_ATTEMPT` event. It saves
the policy in force, so the version floor survives a restart. The other clients hold the guard in memory.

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
device. A grant that it cannot verify or read, such as one with a scope from a newer version, does not affect
the others. The daemon reports it once, as a `POLICY_ROLLBACK_ATTEMPT` with the reason `grant_not_applied`,
because no event kind says exactly that. The metadata tells whether the moderator signed it. A policy that cannot
be applied does not hold back the grants either.

`single_use` is carried in the payload, but nothing enforces it today. The server has a
`revoked_at` column, but no route sets it.

The message format has no maximum lifetime, and a device does not apply one. The server
[refuses grants that last too long](./server.md#lifetimes-a-moderator-can-choose).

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
| `usage` | Optional: [time spent in apps](#usage). No client sends it yet |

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

**Upgrade the server before the clients.** A newer client can report kinds that an older server does not know. The
server then keeps the heartbeat and the other events, stores the unknown one under the kind it received at
`HIGH_TAMPER` or above, and alerts. It accepts names of up to 64 uppercase letters, digits and underscores. What
the event means is lost until the server is upgraded, and every one of them alerts. Three things still refuse
the whole heartbeat, so that the device ends up as `missing`:

- a server from before this rule, for any unknown kind,
- an unknown severity,
- an unknown field in a heartbeat whose event kinds are all known and that has no `usage`.

### Sequence numbers

If `seq` does not increase, the server stores a `CLOCK_TAMPER` event, sets the device to
`tamper_suspected`, alerts and returns 409. It does not detect skipped numbers today (#24).

The daemon saves the number before it sends it, so a restart never uses one twice. What happens after a
failure depends on whether the server can have stored the heartbeat:

| Failure | Next number |
| --- | --- |
| No connection, or a 4xx answer other than 408 and 409 | The same one |
| Connection lost, timeout, 5xx, 409, or an answer with a wrong signature | One higher |

The server does not recognize an exact repeat of a heartbeat, only of an event. Repeating the number after an
answer was lost would therefore be recorded as a replay.

### Unacknowledged events

The daemon forgets events and counters only when a heartbeat that carried them is answered with a valid server
time signature. Until then they are sent again, with the same event IDs, so the server stores each event once.
Counters have no ID, so if only the answer was lost, they are counted twice.

After a failure the daemon waits 5 seconds before the next heartbeat, then twice as long each time, up to 5
minutes or the normal interval if that is shorter. One heartbeat carries up to 250 queued events, and the rest
follows a second later.

The queue holds 2,000 events of up to 4 KiB. When it is full, the oldest event of the most frequent kind at the
lowest severity makes room. `CLEAN_UNENROLL` and `OFFLINE_UNLOCK_USED` rank with `HIGH_TAMPER` for this. For
each kind that lost events, the next heartbeat carries one more event of that kind, with the number in
`dropped_events` and the reason `events_dropped_from_full_queue`.

### Health flags

The server treats a device as `healthy` when `dns_proxy_active`, `network_filter_active` and
`clock_verified` are all true, and as `degraded` otherwise.

The Linux daemon measures each flag just before it sends the heartbeat:

| Flag | True when |
| --- | --- |
| `dns_proxy_active` | The proxy answered a query that the daemon sent to its address |
| `network_filter_active` | The live `nftables` table [equals the expected one](./platforms.md#linux), after any repair |
| `device_owner_or_mdm_active` | No account of a person is in a group that leads to root, and no `sudo` rule names one |
| `clock_verified` | The server confirmed the time since the daemon started, and `ClockGuard` found no tampering |

The flags are booleans, so they cannot say "unknown". **A flag that could not be measured is false**, because a
device that wrongly looks healthy hides a problem, and one that wrongly looks degraded only prompts a question.
This has effects that are not faults:

- A device without a policy has no firewall rules and is `degraded`.
- After a restart the first heartbeat says `clock_verified: false`. The next one follows a second later.
- `/etc/sudoers` is readable by root only. A daemon that runs as `_vigil` therefore reports
  `device_owner_or_mdm_active: false` wherever `sudo` is installed. The flag does not affect the state.

### Usage

`usage` reports how long apps were in use: identifiers and durations, never a window title, a URL or any content.
`crates/vigil-core/src/usage.rs` defines and checks it. **No client collects or sends it yet** (#31, #32, #33),
nothing enforces a limit (#34), and there is no weekly digest of it (#35).

```json
{
  "records": [
    {
      "start_unix_ts": 1797750000,
      "utc_offset_min": 60,
      "foreground_seconds": 1200,
      "attributes": {
        "vigil.app.id": "org.mozilla.firefox",
        "vigil.app.category": "browsers",
        "url.registered_domain": "example.com"
      }
    }
  ],
  "events": [
    {
      "event_id": "evt_0123456789abcdef0123456789abcdef",
      "ts": 1797753595,
      "utc_offset_min": 60,
      "name": "vigil.limit.reached",
      "attributes": { "vigil.app.category": "social" }
    }
  ]
}
```

| Attribute | Value | In a record |
| --- | --- | --- |
| `vigil.app.id` | The operating system's ID for the app: up to 128 letters, digits and `.-_+!` | Required |
| `vigil.app.category` | A name from `data/app-categories.toml` | Optional, stored as `uncategorized` |
| `url.registered_domain` | The website shown, reduced to two labels as `RegistrableDomain::from_host` does | Optional |

An event names at least one of them. The events are `vigil.limit.reached`, `vigil.limit.overridden` and
`vigil.session.started_after_block`. They are not tamper events and do not alert.

There is no public suffix list, so a host below a suffix like `co.uk` has no domain, and `sam.github.io` becomes
`github.io`.

#### Counting

- **A record is the total for its hour so far**, not the change since the last report. The server keeps the highest
  total for a device, hour, app and domain. A report that arrives twice or late therefore changes nothing. A
  device that forgets its total within an hour reports too little, never too much.
- **Only the app with the input focus counts**, so everything in one hour adds up to at most 3,600 seconds. Round
  down. Time on a known website goes in a record with that domain and in no other record.
- **An event is recognized by its ID**, which is random and stays the same when it is sent again.
- **An empty report** says that the device measures usage and has nothing new. No report says nothing at all.

#### The user's day

A day is the one on the user's calendar where they were at the time. A bucket starts on a full hour of local time and
carries the UTC offset in force at its start, so it never spans two days, also where the offset is not a whole hour.
A day with a change of clocks or a flight can have more or fewer than 24 hours. If the offset
changes within an hour, the bucket keeps its start and offset until it ends.

#### What is refused

An invalid record or event is left out and counted, and the rest of the report is stored. The heartbeat and its
tamper events are accepted whatever `usage` contains, as long as the signature is valid. Refused are:

- a field, attribute, category or event name that the server does not know,
- a time more than 15 minutes ahead of the server, or more than 31 days old, or older than the server keeps usage,
- zero seconds, more than have passed since the bucket started, or more than its hour has left,
- everything after the first 500 records and 100 events of one heartbeat, or after 1,000 events of one device in a day.

#### Old and new versions

An older server refuses the whole heartbeat if it has `usage`. A server that reads usage says so with
`usage_schema_version` in every heartbeat response, currently 1. A client must therefore:

1. send `usage` only if the server's last answer had that field, and only what that version knows,
2. forget what it reported only when the answer to that heartbeat has the field, because the server leaves it out
   when it could not store the usage,
3. after a 400 or 401, send the next heartbeat without `usage`, because the server may have been replaced by an
   older one.

Without `usage` a heartbeat has the same bytes as before, and older clients ignore the new response field.

#### OpenTelemetry

The shape follows OpenTelemetry, so that an export stays possible. There is no collector and no OTLP.

| Here | In OpenTelemetry |
| --- | --- |
| The device, `platform` and `os_version` of the heartbeat, and the user | Resource attributes [`device.id`][otel-device], [`os.type`, `os.version`][otel-os] and [`user.id`][otel-user]. `macos` is `darwin` there |
| A record | A data point of a [cumulative, monotonic sum][otel-metrics] in seconds, for example `vigil.app.foreground.time` with unit `s`. `start_unix_ts` is its start time |
| An event | A log record with an event name |
| `url.registered_domain` | [The same attribute][otel-url]. OpenTelemetry recommends the public suffix list for it, which is not used here |
| `vigil.app.id`, `vigil.app.category` | Nothing. The [`app` namespace][otel-app] has no ID or category for an app, and the [naming rules][otel-naming] ask for a prefix of one's own instead of adding to an existing namespace |

The names were checked against version 1.45.0 of the semantic conventions, where all of these attributes have the
status "development" and may change.

[otel-app]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/app.md
[otel-device]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/device.md
[otel-metrics]: https://github.com/open-telemetry/opentelemetry-specification/blob/main/specification/metrics/data-model.md#sums
[otel-naming]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/general/naming.md
[otel-os]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/os.md
[otel-url]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/url.md
[otel-user]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/user.md

## Server time anchor

The heartbeat response (`HeartbeatResponse`) contains `server_unix_ts`, `latest_policy_version`,
`pending_grant_ids`, `usage_schema_version` and a server signature over the device ID, time and policy version. The enrollment
response carries the same kind of signature.

The device verifies it with the server key it received at enrollment, then re-anchors its
`ClockGuard` (`crates/vigil-core/src/clock.rs`). The guard works out trusted time from the last
anchor plus the monotonic clock. It reports tampering when:

- the wall clock moves backwards,
- the wall clock drifts more than 300 seconds from trusted time,
- the monotonic clock goes backwards,
- trusted time falls below the highest value seen.

Once tampered, the guard stays that way until a valid server anchor arrives. The daemon saves
the highest value seen. After a restart it takes the wall clock as its anchor until the first answer from the
server, and reports tampering if that clock is behind the saved value.

Times are whole seconds. The daemon places the anchor just after the answer arrived, so that rounding and the
time the request took never put trusted time ahead of the server's.

## Offline codes

Offline codes let a moderator approve something when the device cannot reach the server. The code is in
`crates/vigil-core/src/offline.rs`.

1. The device issues a challenge: 4 bytes of device short ID, a 4-byte counter and a 4-byte nonce, in
   Crockford Base32 (20 characters). The short ID is the first 4 bytes of SHA-256 of the device ID
   (`device_short_id`). The server refuses a challenge with another one.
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

A release by code 9 has no stored grant to refer to. The server accepts it if a moderator recently generated
the code there, and otherwise
[records it as an `UNINSTALL_ATTEMPT`](./trust-and-keys.md#what-the-server-records). #28 plans to remove code 9.

`DaemonAgent` implements both sides of the device flow (`issue_offline_challenge` and
`redeem_offline_code` in `crates/vigil-daemon/src/agent.rs`), but no `vigil-daemon` command exposes
them today.
