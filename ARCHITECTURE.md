# Vigil Architecture

Vigil is a self-hosted accountability and content-filtering suite. A person (the user) agrees to
have their devices filtered and watched for tampering. Someone they trust (the moderator, also
called an ally) signs the rules, sees when protection stops working, and decides on exceptions.

This page is the short version. It describes the code on this branch, not the plan. The per-topic
pages are in [docs/architecture/](./docs/architecture/README.md), and
[features.md](./docs/architecture/features.md) lists what is implemented, partial or planned.

## Two halves

**Device clients** enforce policy where the browsing happens.

- `crates/vigil-core` holds the rules: canonical JSON, signatures, the policy evaluator, DNS and TLS
  parsing, offline codes, clock checks. Everything else calls into it.
- `crates/vigil-daemon` is the desktop agent. Its `run` command is a working Linux client: a DNS
  proxy, an `nftables` ruleset and signed heartbeats.
- `crates/vigil-ffi` exposes `vigil-core` through a C ABI to the Swift shims in `shims/apple` and the
  Kotlin shims in `shims/android`.
- `browser-ext/` is a TypeScript extension that filters URL paths and search terms.
- `crates/vigil-relay` carries allowed TCP connections and UDP from a VPN tunnel to the internet. The Android app uses it.
- `crates/vigil-ai` is an on-device classifier library. No client uses it yet.

**The control plane** is `crates/vigil-server`: one binary with an HTTP API, a SQLite database, the
dead-man's-switch scheduler, alert delivery, a DNS-over-HTTPS endpoint, a small Apple MDM server and
the web console (`web/`, embedded at build time).

Moderators also use `crates/vigil-cli` (`vigilctl`) to create keys and sign policies and grants on
their own machine.

```text
 moderator                         vigil-server                        device
 vigilctl: signs    -- policy -->  verifies, stores    <-- fetch --    verifies against pinned key,
 policy and grants     grants      and relays                          then enforces
                                   checks sequence,    <-- signed --   health flags, counters,
 alerts            <-- notify --   watches for silence    heartbeat    tamper events
```

## Load-bearing ideas

1. **Devices trust the moderator's key, not the server.** Policies and grants are signed with the
   moderator's Ed25519 key. The device pins the public half at enrollment and verifies every
   envelope. The server cannot write a policy or a grant that a device accepts. There is one
   exception today: the server can compute offline codes, because it holds a copy of each device's
   offline secret. See [trust-and-keys.md](./docs/architecture/trust-and-keys.md).
2. **Heartbeats are signed and numbered.** Each device signs its heartbeats and increments a sequence
   number. The server rejects a number that does not increase and records it as tampering.
   The daemon saves its counter, keeps events until the server acknowledges them, and measures its
   health flags for each heartbeat.
3. **Silence is a signal.** The server marks a device `missing` and alerts its moderators when no
   heartbeat arrives within the grace window, 4 hours unless the policy says otherwise. This works
   even if the client was removed.
4. **Exceptions are signed grants.** A grant names one device, one scope and a time window. Releasing
   a device takes more: signatures from at least two of the key holders that the device pinned, which it
   checks itself.
5. **Protection tiers are stated, not implied.** No client can fully resist someone with
   administrator rights, so each device reports a tier and the console shows it. The tier is
   reported by the client, not attested. See [platforms.md](./docs/architecture/platforms.md).
6. **Metadata only, never images.** Wire types carry counters, event kinds and short structured
   metadata. No wire type or table has a field for screenshots or image data, and tests fail when
   one is added. See [no-image-data.md](./docs/no-image-data.md) for what they cover.

The server can store time spent in apps, but no client reports it yet (#20).

## Where a change goes

| Change | Start in |
| --- | --- |
| A signed or canonicalized format | `crates/vigil-core/src/protocol.rs`, `crypto.rs` |
| A policy field or filtering decision | `crates/vigil-core/src/policy.rs` |
| An HTTP route or a table | `crates/vigil-server/src/api.rs`, `db.rs` |
| Anything an upgrade from the previous release must survive | [`docs/upgrades.md`](docs/upgrades.md) |
| Linux enforcement | `crates/vigil-daemon/src/firewall.rs`, `dns_proxy.rs` |
| An Apple or Android decision | `crates/vigil-core`, exposed in `crates/vigil-ffi/src/lib.rs` |
| An Apple or Android OS integration | `shims/apple`, `shims/android` |
| The console | `web/src/app.ts`, then `make generate` to rebuild `web/dist/app.js`. `web/dist/index.html` and `web/dist/styles.css` are edited directly |

`unsafe` code is forbidden across the workspace except in `crates/vigil-ffi`.

## Read next

- [docs/dev-onboarding.md](./docs/dev-onboarding.md): run the server, CLI and Linux daemon locally.
- [docs/architecture/protocol.md](./docs/architecture/protocol.md): what is signed, and how.
- [docs/architecture/trust-and-keys.md](./docs/architecture/trust-and-keys.md): who can authorize what.
- [docs/architecture/server.md](./docs/architecture/server.md): tables, routes, alerts.
- [docs/architecture/platforms.md](./docs/architecture/platforms.md): enforcement per platform.
- [docs/architecture/features.md](./docs/architecture/features.md): feature inventory with status.
