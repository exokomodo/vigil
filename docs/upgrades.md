# Upgrades and Version Support

This page says which versions of Vigil work together, how to move from one release to the next, and what the
tests check about that. It describes the code as it is, including the upgrade from 0.2.0, which cannot keep devices
connected.

What a release brings, in plain words, is in its release notes. Those of the next one are
[a draft for 0.3.0](./releases/0.3.0.md).

## What is supported

- **One release at a time.** Upgrading from the previous release (`N-1` to `N`) is supported and tested. To skip
  releases, upgrade through each one in turn. Nothing tests a jump over several releases.
- **No downgrades.** A server refuses a database written by a newer `vigil-server`, and the daemon refuses a
  `state.json` written by a newer daemon. Neither changes the file. Run the newer version again, and do not delete
  the file: a daemon without its state enrolls again as a new device, and the old one is reported as missing. Until the
  newer daemon runs again, the firewall rules stay in the kernel, and the allies are told that the device is silent. A
  [running exit](./architecture/platforms.md#leaving-alone-on-linux) stays in the file and is neither lost nor finished.
  Releases before the schema version (0.2.0 and earlier) do not check, so they would open a database that a newer
  server upgraded. The same is true of two builds between releases that have the same schema version: the older one
  opens the database and ignores the tables that it does not know. Do not go back that way. Restore the backup.
- **Clients may lag the server by one release.** `vigil-server` `N` accepts heartbeats, events and requests from
  clients of release `N-1`. The rules that keep this true are in
  [the wire-format guide](../crates/vigil-core/AGENTS.md#wire-format-changes). The reverse is not supported: a
  client newer than its server may send fields or event kinds that the server rejects, and then it looks silent.

| Component | Upgrade from `N-1` | Notes |
| --- | --- | --- |
| `vigil-server` | Supported and tested | Upgrades the database in place at start, in one transaction. A failed upgrade leaves the database as it was, and the server does not start. Keeps the key file. An upgraded server [fetches lists of sites](./self-hosting.md#lists-that-the-server-fetches) too, unless it is started with `--fetch-lists false` |
| `vigil-daemon` | Supported, tested for `state.json` | Continues as the same device from `state.json`, enforcing the saved policy before it reaches the server. The [Debian package](./linux-hardening.md#with-the-debian-package), the [Arch Linux package](./linux-hardening.md#with-the-arch-linux-package) and the [Fedora package](./linux-hardening.md#with-the-fedora-package) restart it. `make test/deb`, `make test/arch` and `make test/rpm` test that with one build under two versions, not with the previous release |
| `vigilctl` | Supported | `verify-log` of an older one reports a broken log once [a deletion has removed entries](./architecture/protocol.md#lists-of-removed-entries). Upgrade it before the first deletion. Signs policies and grants. A policy field that an older client does not know is ignored there, as the wire-format guide says |
| Browser extension | Not versioned against the server | Reads its settings from managed browser storage. [Some rules](./architecture/platforms.md#browser-extension) come from the signed policy, which the Linux daemon hands over. Never talks to the server. No package or release contains it |
| Android app | Not tested | It enrolls and fetches policies, grants and releases, and keeps its state across an update of the app. It is in no release, and nobody has used it on a phone ([platforms](./architecture/platforms.md#android)) |
| Apple shims | Nothing to upgrade yet | They neither enroll nor fetch a policy ([platforms](./architecture/platforms.md)) |

## Upgrade order

1. **Back up** the database and its key file (`vigil.db.keys`, or wherever `--key-file` or `VIGIL_SERVER_KEYS`
   points), separately. The database is of little use without the keys.
2. **Upgrade `vigil-server`.** Stop it, replace the binary, and start it with the same `--db` and keys. The
   [Debian package](./self-hosting.md#with-the-debian-package), the
   [Arch Linux package](./self-hosting.md#with-the-arch-linux-package) and the
   [Fedora package](./self-hosting.md#with-the-fedora-package) do that, and copy the database first. Devices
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
["Lost keys" procedure](./architecture/trust-and-keys.md#lost-keys). The [release notes](./releases/0.3.0.md#upgrading-from-020)
have the same upgrade as a plan for a household.

**The 0.2.0 daemon ends at its first heartbeat that fails**, so soon after its server stops. It cannot start again, because its
enrollment token is used up. If the system resolver points at it, the computer can then look up no names until step 6 is done.
Its firewall rules stay in the kernel. Download the new daemon before you begin.

1. Back up the database. Start the new `vigil-server` once: it refuses the database and says why.
2. Run `vigil-server replace-lost-keys --db vigil.db`. It creates the key file and keeps every policy, event,
   heartbeat, check-in and audit entry. Back up the new key file.
3. Moderators save their alert channels again, because the old settings cannot be decrypted.
4. Choose the [release key holders](./architecture/trust-and-keys.md#who-can-release-a-device). 0.2.0 had none, and a device
   learns them only when it enrolls.
5. If the policy in force has ended, publish a new one. The server
   [refuses an enrollment](./architecture/server.md#enrollments-that-cannot-finish) with rules that have ended.
6. Enroll every device again with a new enrollment token. The new daemon receives
   the policy that was in force and enforces it. A 0.2.0 daemon that still runs rejects the new server's answers, because
   they are signed by a key it was not given, and ends. The server accepts the heartbeat all the same.
7. Give each user a sign-in code for the console. 0.2.0 had no sign-in for them.

The old entry of each device stays and is reported as missing every 24 hours. Nothing can end that yet (#594).

## Data that gets an end date

From schema version 11 on, the server deletes events, check-ins, answered requests and suggestions, and most log entries after a year. Earlier versions kept them for
good. The first start after the upgrade deletes none of them. It tells every person and every ally, and the times apply after 14 days in which the server
ran. Until then heartbeats and time in apps are not deleted either. [Choose longer times](./self-hosting.md#how-long-data-is-kept) before that if you want to keep more.

Use a `vigilctl` of the same release for `verify-log`: an older one reports a broken log once entries have ended.

From schema version 12 on, the server also deletes the [whole record of a person](./architecture/server.md#a-record-that-ends-by-itself) one year after their last device was
released. If that is long ago, the first start after the upgrade begins the 14 days in which the person and their allies are told and the person can keep it.
[Set a hold](./self-hosting.md#keep-everything-for-a-court-case) before the upgrade for everybody whose record a court case or an investigation is about.

## New moderators need an invitation

From schema version 14 on, a moderator cannot create an account for another one. Whoever runs the server
[invites them](./self-hosting.md#add-a-second-moderator) instead, and needs an operator account for it. Accounts from before stay as they are.

From schema version 15 on, a primary ally can invite somebody for a person whom they help, without the operator.

From schema version 16 on, a person can invite somebody themselves, who [only watches until a primary ally approves them](./architecture/server.md#a-person-invites-somebody-themselves).
Nobody who helps somebody before the upgrade waits for an approval.

From schema version 17 on, the [setup token of a new server](./architecture/trust-and-keys.md#setting-up-a-new-server) creates the operator
account, who invites the first moderator. For a server that is in use:

- **Everybody signs in as before**, moderators and operators. If there is no operator, nothing changes until
  you want one, and then [the command](./self-hosting.md#create-an-operator-account) creates it.
- **A setup token for an organization that nobody has used ends.** [Invite the person](./self-hosting.md#add-a-second-moderator) with the ID
  of the organization instead. New organizations get an invitation from the start.
- **Scripts need a change** if they use `/api/v1/mod/register`, which is gone, or `--setup-token-file` of `vigilctl organization create`,
  which is now `--invitation-file` and holds a link.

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

They run with `make test`, and in CI on every pull request that touches the code. `make test/deb/server`, `make test/arch/server` and `make test/rpm/server` also
upgrade the 0.2.0 database, with the packages of the server.

### After each release

Once release `N` is tagged, it becomes the previous release:

1. Write `scripts/upgrade-fixtures/vN.rs`, which drives that release the way an install does. From 0.3.0 on it
   should also keep the key file and the daemon's `state.json`, and the tests should start from them instead of
   replacing the keys and enrolling again.
2. Run `make generate/upgrade-fixtures RELEASE=vN` and commit the output.
3. Point the three `upgrade_from_previous_release.rs` tests at the new fixtures, and `scripts/test-server-deb.bash`, which
   copies the database of 0.2.0.
4. Update this page, and the pages that name the last release: `docs/self-hosting.md`, `docs/linux-hardening.md` and
   `site/index.html`.
5. Take the draft notice out of the [release notes](./releases/0.3.0.md), and put them into the release on GitHub.
   `.github/workflows/release.yml` fills that with a list of pull requests only.
