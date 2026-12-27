# Upgrades and Version Support

This page says which versions of Vigil work together, how to move from one release to the next, and what the
tests check about that. It describes the code as it is, including the upgrade from 0.2.0, which cannot keep devices
connected.

## What is supported

- **One release at a time.** Upgrading from the previous release (`N-1` to `N`) is supported and tested. To skip
  releases, upgrade through each one in turn. Nothing tests a jump over several releases.
- **No downgrades.** A server refuses a database written by a newer `vigil-server`, and the daemon refuses a
  `state.json` written by a newer daemon. Neither changes the file. Run the newer version again, and do not delete
  the file: a daemon without its state enrolls again as a new device, and the old one is reported as missing.
  Releases before the schema version (0.2.0 and earlier) do not check, so they would open a database that a newer
  server upgraded. The same is true of two builds between releases that have the same schema version: the older one
  opens the database and ignores the tables that it does not know. Do not go back that way. Restore the backup.
- **Clients may lag the server by one release.** `vigil-server` `N` accepts heartbeats, events and requests from
  clients of release `N-1`. The rules that keep this true are in
  [the wire-format guide](../crates/vigil-core/AGENTS.md#wire-format-changes). The reverse is not supported: a
  client newer than its server may send fields or event kinds that the server rejects, and then it looks silent.

| Component | Upgrade from `N-1` | Notes |
| --- | --- | --- |
| `vigil-server` | Supported and tested | Upgrades the database in place at start, in one transaction. A failed upgrade leaves the database as it was, and the server does not start. Keeps the key file |
| `vigil-daemon` | Supported, tested for `state.json` | Continues as the same device from `state.json`, enforcing the saved policy before it reaches the server. The [Debian package](./linux-hardening.md#with-the-debian-package), the [Arch Linux package](./linux-hardening.md#with-the-arch-linux-package) and the [Fedora package](./linux-hardening.md#with-the-fedora-package) restart it. `make test/deb`, `make test/arch` and `make test/rpm` test that with one build under two versions, not with the previous release |
| `vigilctl` | Supported | Signs policies and grants. A policy field that an older client does not know is ignored there, as the wire-format guide says |
| Browser extension | Not versioned against the server | Reads its settings from managed browser storage, and two switches from the signed policy that the Linux daemon hands over. Never talks to the server |
| Apple and Android shims | Nothing to upgrade yet | No shim fetches a policy, and only the Android app enrolls. It is not released ([platforms](./architecture/platforms.md)) |

## Upgrade order

1. **Back up** the database and its key file (`vigil.db.keys`, or wherever `--key-file` or `VIGIL_SERVER_KEYS`
   points), separately. The database is of little use without the keys.
2. **Upgrade `vigil-server`.** Stop it, replace the binary, and start it with the same `--db` and keys. The
   [Debian package](./self-hosting.md#with-the-debian-package) and the
   [Fedora and Arch Linux packages](./self-hosting.md#with-the-fedora-or-arch-linux-package) do that, and copy the
   database first. Devices
   are silent while it is down. That time is recorded as [server downtime](./architecture/server.md#server-downtime),
   so the gaps it causes are attributed to the server. Keep the stop short: after a long one, the first sweep can
   still alert for every device.
3. **Upgrade `vigilctl`** on the moderators' machines.
4. **Upgrade the daemons** last, with the same `--state-dir`. Stopping the daemon leaves its firewall rules in the
   kernel. It reports `DAEMON_KILLED_RESTARTED` when it starts again.

A daemon that was installed by hand on Linux keeps its old systemd unit. Print it again, or a release
[does not restore the system](./linux-hardening.md#7-after-a-release).

Clients always go after the server, because a server accepts what the previous release sends but not what a newer
one sends.

## From 0.2.0

Release 0.2.0 kept neither server keys nor daemon state. Its server made new keys at every start, and its daemon
enrolled again at every start. Nothing can carry its devices over, so this upgrade is the
["Lost keys" procedure](./architecture/trust-and-keys.md#lost-keys):

1. Back up the database. Start the new `vigil-server` once: it refuses the database and says why.
2. Run `vigil-server replace-lost-keys --db vigil.db`. It creates the key file and keeps every policy, event,
   heartbeat, check-in and audit entry. Back up the new key file.
3. Moderators save their alert channels again, because the old settings cannot be decrypted.
4. Enroll every device again with a new enrollment token. The new daemon receives the policy that was in force and
   enforces it. A 0.2.0 daemon rejects the new server's answers, because they are signed by a key it was not given.
   The server still accepts its heartbeats.

## What the tests check

The fixtures of the previous release are in `crates/vigil-server/tests/fixtures/v0.2.0/`. Release 0.2.0 wrote them
itself: `make generate/upgrade-fixtures RELEASE=v0.2.0` checks out the tag, runs
`scripts/upgrade-fixtures/v0.2.0.rs` against its server, and copies out the database and `fixture.json`. The
fixture holds synthetic keys only, and the next heartbeat that the 0.2.0 device would have sent, signed by 0.2.0.

| Test | Checks |
| --- | --- |
| `crates/vigil-server/tests/upgrade_from_previous_release.rs` | The database is refused until its lost keys are replaced. Afterwards every row is kept, the 0.2.0 heartbeat is accepted as the device's next one, and the policy it is served verifies against its moderator's key |
| `crates/vigil-cli/tests/upgrade_from_previous_release.rs` | `vigilctl verify-log` accepts the upgraded log and counts the rows from before the chain |
| `crates/vigil-daemon/tests/upgrade_from_previous_release.rs` | A new daemon enrolled on the upgraded server enforces the policy signed under 0.2.0 |
| `crates/vigil-server/tests/schema_upgrades.rs` | Database upgrades keep rows and triggers, newer databases are refused, and a failed step rolls back |
| `crates/vigil-daemon/src/state.rs` | An older `state.json` keeps its identity, counters and unsent events, and a newer one is refused |

They run with `make test` and in CI on every pull request.

### After each release

Once release `N` is tagged, it becomes the previous release:

1. Write `scripts/upgrade-fixtures/vN.rs`, which drives that release the way an install does. From 0.3.0 on it
   should also keep the key file and the daemon's `state.json`, and the tests should start from them instead of
   replacing the keys and enrolling again.
2. Run `make generate/upgrade-fixtures RELEASE=vN` and commit the output.
3. Point the three `upgrade_from_previous_release.rs` tests at the new fixtures, and update this page.
