# Demo Server

Run a Vigil server with realistic data in it, to look at a change to the web console or the API. Everything listens on loopback and uses the real HTTP API with real signatures.

## Start it

```sh
make demo
```

This starts a server with an in-memory database, seeds it, and prints the URL and the sign-in details. Set `SERVER_PORT` to use another port than 8080. Ctrl-C stops the server and discards the data.

The console is compiled into the server. After editing `web/src`, run `make build/web` and start the demo again.

To run the real `vigil-server` binary instead, use two terminals:

```sh
make serve/server   # Terminal 1: new database in the system's temporary directory
make demo/seed      # Terminal 2
```

`make demo/seed` works once per server, because it registers the first moderator. That needs the server's [bootstrap token](./architecture/trust-and-keys.md#first-moderator), so `make serve/server` creates one in `target/bootstrap-token-<port>`, and the seed reads it from there. It also makes an [operator account](./architecture/server.md#operator-accounts), whose password is in a file beside the database, because the second moderator needs [an invitation](./architecture/server.md#inviting-a-moderator). `make serve/server` uses a new database and new keys each time, so seed again after each restart. Neither of the two fetches [lists of sites](./architecture/server.md#lists-that-the-server-fetches) from their publishers.

## What the seed creates

| Account | Sign-in |
| --- | --- |
| Moderator | `moderator@vigil.example` / `vigil-demo-password` |
| Second release key holder | `cosigner@vigil.example` / `vigil-demo-password` |
| Operator, at `/operator` | `operator`, with the random password that the seed prints |
| Protected user, "Sam (demo user)" | The single-use code that the seed prints. It expires after 15 minutes. Create another with **Create Sign-In Code** in the console. |

All can sign out in the console. **Sign Out Everywhere** also ends their sessions on other devices.

| Device | Platform | State | How it got there |
| --- | --- | --- | --- |
| Work laptop | `linux` | `healthy` | Sent a healthy heartbeat. Can be released by two key holders. Somebody has started to [leave alone](./architecture/server.md#leaving-alone) on it, which no real client can do yet |
| Family desktop | `windows` | `degraded` | Reported its network filter as off, and runs at Tier 1. Cannot be released, because it has one key holder. The moderator has asked to add the second one, who has not signed yet |
| Old MacBook | `macos` | `tamper_suspected` | Replayed a heartbeat |
| Traded-in phone | `android` | `unenrolled` | Checked a release that both moderators signed |
| Spare laptop | `linux` | `unknown` | Enrolled, and never sent a heartbeat |
| Travel tablet | `ios` | `travel` | Has a signed three-day travel window |
| Pocket phone | `android` | `missing` | Has a signed policy with a one-second grace window, and went silent. It had blocked a gambling app before, which the console shows as unknown now |

The second key holder has proven their key in a [key check-up](./architecture/trust-and-keys.md#key-check-ups), and the moderator never has.

The work laptop reports two browsers without Vigil's settings, three denied categories that nothing blocks, that its app limits are only measured, and 44 connections without a site name in a day. It also has 19 days of time in three apps, one of them measured in part and one missing. The seed also creates tamper events of every severity, two pending access requests, one approved and one denied, check-ins from both sides, one open and one declined suggestion of what to block, and a signed `standard` policy.

The seeded devices send no further heartbeats. Those still in `healthy`, `degraded`, `unknown` or `tamper_suspected` become `missing` when the policy's four-hour grace window ends.

## Make a device go dark

With a seeded server running, start the simulated device in another terminal:

```sh
make demo/device            # A signed heartbeat every 5 seconds
make demo/device TAMPER=1   # The same, but reporting a switched-off firewall
```

It enrolls as "Simulated laptop" with a 20-second grace window. Stop it with Ctrl-C, and within about 25 seconds the console shows it as `missing`, with a `CRITICAL_DEADMAN` event. Press **Refresh Dashboard** to see the change. Run the target again and the same device recovers. **Silent Periods** then lists the outage with its length and cause, there and in the user view.

For other timings, run the example directly. The grace window is fixed when the device first enrolls.

```sh
cargo run -p vigil-server --example demo -- device --interval-sec 2 --grace-sec 6
```

## Where the code lives

The demo is a Cargo example, [`crates/vigil-server/examples/demo`](../crates/vigil-server/examples/demo), so no released binary contains it. Its password and signing keys are public. For that reason it refuses any server that is not on loopback.

`crates/vigil-server/tests/demo_seed.rs` runs the seed against a real server as part of `make test/integration`.
