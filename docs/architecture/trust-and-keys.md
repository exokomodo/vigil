# Trust and Keys

Vigil separates the person being protected from the person who can change the rules. Keys are how
that separation is enforced. Message formats are in [protocol.md](./protocol.md).

## Who holds what

| Key | Generated | Stored today | Authorizes |
| --- | --- | --- | --- |
| Moderator signing key (Ed25519) | In the moderator's browser at `/key-setup`, or with `vigilctl keygen` | Wherever the moderator keeps it: a password manager, a printed sheet or a file. The server stores only the public key | Policies, grants and releases |
| Device key (Ed25519) | On the device at enrollment | Daemon state directory. The server stores the public key | That device's requests and heartbeats |
| Server key (Ed25519) | On the first start with a new database | The key file, or the environment | Time anchors and log checkpoints |
| Master key (32 random bytes) | On the first start with a new database | The key file, or the environment | Encrypts secrets in the database |
| Bootstrap token | By the operator, or at server start while no moderator exists | Server memory, as a SHA-256 hash | Registering the first moderator, once |
| Offline secret (256-bit, per device) | On the server at enrollment | Encrypted in `devices.offline_secret_enc`, and in the daemon state directory | Offline codes for that device |
| MDM enrollment secret (256-bit, per profile) | On the server when a moderator downloads an enrollment profile | A SHA-256 hash in `mdm_enrollment_secrets`, and in the profile on the Apple device | MDM check-in and connect requests for one device and UDID |

Moderators also have a password for the console, stored as an Argon2id hash. The password and the
signing key are separate: signing in does not let the server sign for the moderator. A new password needs
[at least 15 characters](./server.md#passwords). Moderators and users can
[end their sessions](./server.md#ending-sessions), which works at once and does not touch the signing key.

### Moderator signing key

A moderator creates the key in one of two places:

- **In a browser**, on the server's [key setup page](./server.md#key-setup-page). It suits people who do not
  use a command line.
- **With `vigilctl keygen`**, which writes a JSON file (mode 0600 on Unix), or one line of text with
  `--format text`. With `--store <command>` it hands the key to a password manager instead of writing a file.
  `vigilctl key-text --key <file>` prints an existing key as one line, so that it can move into a password
  manager.

The signing commands read a file in either form with `--key`, or run a command that prints the key with
`--key-cmd`. [Keeping the signing key in a password manager](../signing-key-storage.md) describes both options and
has recipes. The server receives the public key when the moderator registers.

Rotation and recovery (#71) are planned. There is no rotation
path today. Keys for release holders who are not moderators come with #28.

#### Text form of the key

The line is `vigil_mod_v1_` followed by 58 characters of Crockford Base32: the 32-byte Ed25519 seed, then the
first 4 bytes of `SHA256("exokomodo-vigil:key-checksum:mod:v1\n" || seed)`. `mod` is the kind of key and `v1` the
version of the format.

- Case, spaces, line breaks and hyphens do not matter. `O` is read as `0`, and `I` and `L` as `1`.
- A wrong prefix, another kind of key, another version, missing characters, extra characters and a checksum
  that does not match each have their own error. No error repeats any part of the key.
- The checksum finds mistakes. It does not protect the key: whoever has the line has the key.

`parse_moderator_key` in `crates/vigil-core/src/key_text.rs` reads this form and the JSON file. In a JSON file it
also checks that the two halves belong together. `web/src/key-text.ts` reads and writes the text form in the
browser. Both are tested with `crates/vigil-core/testdata/key_text_kat.json`. Saved keys depend on this format,
so a change needs a new version.

### Device key

`DaemonAgent::enroll` in `crates/vigil-daemon/src/agent.rs` generates it. The daemon saves
it unencrypted in its [state directory](./platforms.md#linux), in a file that only its own user can read, and
deletes it after a reported release. Whoever can read that file can report as the device.

### Server key and master key

`crates/vigil-server/src/keys.rs` creates both keys on the first start with a new database, and loads
them on every later start. They come from one of two places:

- a key file, named by `--key-file`. The default is the database path followed by `.keys`,
- the `VIGIL_SERVER_KEYS` environment variable, holding the contents of a key file. The server does not
  create keys in this case.

The server does not start if both are given, or if the keys are malformed. On Unix the file is created
with mode 0600, and a file that any other account can access is refused. On Windows it inherits the
permissions of its directory, so choose one that only the server's account can read.

**Back up the key file, apart from the database.** The database is of little use without it, and
whoever holds both can read the encrypted settings.

The database records which keys it belongs to in `server_key_identity`: an HMAC made with the master
key, and the public signing key. If the keys are absent or do not match, neither the server nor
`assign-primary` works, and no new keys are created. A key file is never overwritten.

Secrets are encrypted by `encrypt_secret` in `crates/vigil-server/src/db.rs`, using a SHA-256 counter
keystream with an HMAC-SHA256 tag. Only offline secrets and alert channel settings are encrypted.
Events, check-ins and policies are stored in the clear. End-to-end encryption is planned in #38.

### Lost keys

If the key file is lost and there is no backup, what the keys protected cannot be recovered. This is
also the case for **every database written by 0.2.0 or earlier**, because those versions did not store
their keys. The server refuses to start with such a database until you choose one of these:

- **Start again** with a new database.
- **Keep the records and replace the keys.** Policies, events, check-ins and the audit log are kept.

To replace the keys, stop the server and back up the database. If a key file is there but is the wrong
one, move it away. Then run this under the server's account, with its usual `--db` and `--key-file`:

```sh
vigil-server replace-lost-keys --db vigil.db
```

It creates a key file if there is none, ties the database to the keys, prints how much is affected and
exits. It deletes nothing. Start the server as usual afterwards, and then:

1. Tell moderators to save their [alert channels](./server.md#alert-channel-ownership) again. The old
   settings cannot be decrypted, so each channel is `unusable`. **Until it is saved again, it gets no
   alerts.**
2. Enroll every device again. A device trusts the signing key it received at enrollment, so it rejects
   the server's answers. It keeps enforcing and reporting, but gets no new policy, grant or release, and
   the server can no longer compute its offline codes. The old device record stays, with its dead-man's
   switch armed, so it is reported as missing once the old client stops.

Passwords, sessions, login codes, enrollment tokens and MDM enrollment secrets keep working, because the
server stores only hashes of them.

The replacement is written to the audit log as `SERVER_KEYS_REPLACED`, with the IDs of the channels and
devices. If the original keys turn up later, put them back and run the command again. That undoes it for every
channel that was not saved and every device that was not enrolled in the meantime.

### Offline secret

The server derives it with HKDF-SHA256 from random input, a random salt and the device ID
(`device_enroll` in `crates/vigil-server/src/api.rs`), and returns it once in the enrollment response.
Because both sides hold it, the server can compute any offline code for that device.

### MDM enrollment secret

`mod_mdm_enroll_profile` in `crates/vigil-server/src/mdm.rs` generates it and returns it only inside the
profile, so **the profile file is a credential**. It identifies an Apple device to the MDM routes and does
nothing else: it cannot sign a policy or a grant. How it is bound and revoked is in
[server.md](./server.md#apple-mdm).

It travels in the URL, because an Apple device repeats nothing else from the profile on each request. A
reverse proxy that logs full URLs therefore logs the secret.

## What each party can do

| Party | Can | Cannot |
| --- | --- | --- |
| Moderator | Sign policy, grants and releases for assigned users, and assign other moderators to them | Sign for a device that pinned another moderator's key, or act for a user they are not assigned to |
| Moderator assigned as `viewer` | Read that user's data and receive alerts | Change policy, grants, release, requests, devices or assignments, get an offline code or login code, or read signed grants and MDM command contents |
| Server | Relay or withhold envelopes, sign time, compute offline codes | Forge a policy or grant |
| Device | Report its own state | Change policy, or mark itself released without a stored release grant or a recently generated offline release code |
| User | See their summary, post check-ins, request exceptions through a device | Approve their own request |

### Assignment rules

Assignment roles are `primary`, `backup`, `quorum_cosigner` and `viewer`. The first three are acting
roles. They have the same authority on the server, except over who is `primary`. A `viewer` only reads,
without [signed or secret fields](./server.md#fields-withheld-from-a-viewer).
The routes for each role are listed in [server.md](./server.md#moderator-sessions).

Only a moderator with an acting role for a user may add or change that user's assignments, and:

1. A `primary` keeps that role until they give it up themselves.
2. Only a `primary` may make someone else `primary`. If the user has no `primary`, any moderator with an
   acting role may.
3. At least one moderator must keep an acting role.

To hand over, a `primary` makes the other moderator `primary` and then changes their own role.
`check_assignment_change` in `crates/vigil-server/src/db.rs` applies the rules in the transaction that
makes the change.

These are server rules: a device does not know about roles, and accepts only what its pinned key signed.

### Grants from a former moderator

A grant is signed by the moderator and verified by the device, so the server cannot cancel one. When the
issuer loses their acting role, the server only stops using the grant itself:

- It no longer relays the grant, so a device that has not fetched it does not get it from the server.
- It no longer accepts the grant as the reason for a release. A device that fetched a release grant just
  before the change and reports afterwards is recorded as an `UNINSTALL_ATTEMPT`.
- It no longer lets the grant delay the dead-man's switch. This part needs nothing from the device.

A device that already holds the grant can keep applying it until it expires. Nor does the change reach the
moderator's key: a device that pinned it still accepts whatever it signs. To stop trusting the key, the
device has to be enrolled again with another moderator. A device that was already released stays released.

An offline code that was given out earlier also keeps working for the challenge it answers, because the
device checks it without the server.

### Grants that last too long

The server [limits how long a grant may last](./server.md#lifetimes-a-moderator-can-choose) when a
moderator submits it. The limits are defined once, in `crates/vigil-core/src/grant_limits.rs`, and
`vigilctl sign-grant` applies them too unless it is told that the server will not relay the grant. No device
applies them. **A device that receives a longer grant by another route
still honours it until it expires**, because the device checks that it is inside the validity window and not
how long the window is. This stays so until devices enforce limits themselves.

### A user without a moderator

Every new user has a `primary`, and the rules above keep someone in charge. A database from an earlier
version can still hold a user with no moderator, or with only a `viewer`. Upgrading does not change such
a user, because the server cannot know who should be responsible for them. Whoever runs the server can
name a registered moderator, using the server's own account and database file:

```bash
vigil-server assign-primary --db vigil.db --user usr_... --moderator mod_...
```

It needs the [server's keys](#server-key-and-master-key), as the server does. The server can keep running.
The command refuses a user who has a moderator with an acting role, so it
cannot replace or add to a working assignment. It writes a `MODERATOR_ASSIGNED` audit entry with the
actor type `operator`.

## What the log chain proves

The server [chains its audit and event rows](./server.md#log-chain) and signs the head. `vigilctl verify-log`
compares a database with a checkpoint that somebody saved earlier.

**It proves** that the entries the checkpoint covers are the ones the server signed for: none was edited, removed,
added or reordered, and the end was not cut off.

**It does not prove:**

- **Anything without a checkpoint kept elsewhere.** Whoever holds the database and the server key can rewrite the
  whole log and sign it again. Without the key they can still rebuild the chain, and the server then signs it. Only a
  checkpoint they cannot reach shows the difference. One taken from the same server at the time of the check is
  worth nothing.
- **Anything about entries after the checkpoint.** They follow from the covered ones, but could have been rewritten.
  Save checkpoints regularly.
- **Anything about rows from before the upgrade** that added the chain. `verify-log` says how many there are.
- **That an entry was true when it was written**, or that everything was logged. A changed server can write what it
  likes.
- **What the original entry said.** It shows that something changed and where the chain breaks, and restores nothing.

The checkpoint says how many entries the whole server has, and nothing about their content.

Save the server's public key with the first checkpoint, from `server_pk_b64` in `GET /api/v1/health`. Do not take it
from the checkpoint that is being checked, or from the server at the time of the check.

## First moderator

While the `moderators` table is empty, `POST /api/v1/mod/register` needs a bootstrap token in the
`X-Bootstrap-Token` header. After that, it needs an existing moderator's session.

The token comes from one of three places:

- the `VIGIL_BOOTSTRAP_TOKEN` environment variable,
- the file named by `--bootstrap-token-file`, which only the server's account should be able to read,
- the server itself, if neither is given. It creates a random 256-bit token and prints it to standard
  error. A restart before anyone registers prints a new one.

There is no flag for the value itself, because other accounts on the machine can read command lines. A
supplied token needs at least 32 printable characters without spaces. Create one with
`openssl rand -hex 32`. If it is too short, unreadable or given in both places, the server does not
start.

The token registers one moderator and authorizes nothing else. It stops working as soon as a moderator
exists, and the server then ignores both settings, so they can be removed. A registration that fails,
for example because of a malformed public key, does not use it up. The token is not written to the
database or the audit log.

The rule is the same on a loopback address. The server is meant to sit behind a reverse proxy, so
listening on loopback does not mean that nobody else can reach it. Guesses are not rate limited: a
random token of the required length cannot be found by guessing.

## Enrollment and pinning

1. A moderator assigned to the user, other than as `viewer`, creates an enrollment token
   (`POST /api/v1/mod/enrollment-tokens`). It is single use and lasts 30 minutes by default, and
   [24 hours at most](./server.md#lifetimes-a-moderator-can-choose).
2. The moderator passes the token and their public key to the device by some other route, such as a
   command line or a QR code.
3. The device generates its key and posts the token and its public key to `/api/v1/enroll`.
4. The server consumes the token, creates the device and returns the moderator's public key, its own
   public key, the offline secret, the latest user-wide policy and a signed time.
5. The device compares the returned moderator key with the one it was given in step 2. If they differ,
   enrollment fails.

After this the device has pinned **one** moderator key. It is the only key whose policies and grants
it accepts. The server key is accepted as delivered in the response, not checked against a separate
copy.

The server records which key it returned in `device_moderator_pins`, and refuses a grant signed by any
other key, because the device would reject it. For a device enrolled before that table existed, the
server fills in the record at start from the enrollment token consumed at the moment the device
enrolled. If tokens from two moderators were consumed for the same user in that second, the pin stays
unknown. For such a device the server stores a grant from any moderator with an acting role, as it did
before, and writes `GRANT_PINNED_KEY_UNKNOWN` to the audit log. If the device then rejects the grant, it
reports that, and the pinned moderator has to sign one.

Policies follow the same record. The server refuses a policy with 409 if the device it names pinned another key, or,
for a policy without a device, if none of the user's enrolled devices pinned the signer's key. A user without devices
can be given a policy in advance, and an unknown pin counts as a match. A device is given only policies signed with the
key it pinned, also at enrollment, whatever an earlier version stored.

The tier in the token (`expected_tier`) is stored but not compared with the tier the device reports.

## Release today

Release means a device stops enforcing and the server stops expecting heartbeats. There are three
paths.

### One moderator

`POST /api/v1/mod/devices/{id}/unenroll` takes one signed grant with scope `unenroll` from an assigned
moderator other than a `viewer`. If the server knows that the device pinned another moderator's key, it
refuses the grant. The device receives an accepted grant after its next heartbeat.

### Two moderators

1. A moderator with a role other than `viewer` opens a request with
   `POST /api/v1/mod/devices/{id}/unenroll-quorum`. This counts as the first approval. The request
   expires after 24 hours by default, and after 7 days at most.
2. A different moderator with such a role approves it with `POST /api/v1/mod/quorum/{id}/approve`.
3. One of the two must be the moderator whose key the device pinned, and must attach a signed `unenroll`
   grant when they open or approve the request, because each moderator approves only once. The server uses
   the final approver's grant if it is signed by the pinned key, and otherwise the one attached earlier.
4. If the approval would complete the request but no such grant can be used, or the pinned moderator
   approves without one, the server refuses the approval and says what has to happen next. The approval is
   not recorded and the request stays pending.
5. The server stores that single grant, and the device picks it up as usual. The server does not accept or use an
   expired grant for a two-person release.

An approval, and the grant attached to it, counts only if its moderator still has an acting role for the
user when the request is completed. If too few approvals count, the new one is recorded, the request stays
pending, and another moderator with an acting role can complete it before it expires.

The server checks and records an approval in one database transaction: that the request is still pending
and unexpired, that nobody approved or lost a role since the approval was checked, the approval itself, the
grant, the new status and the audit entries. When two approvals race, one completes the request and the
other is refused with a conflict and leaves nothing behind. Database triggers also refuse an approval of a
request that is no longer pending, and any change to a request once it has been answered.

Three situations need more than another approval:

- **The pinned moderator has no acting role.** No release through the server can complete until they have
  one again. Any moderator with an acting role can give them `backup`. Without the pinned moderator, the
  device can be released only with an [offline code](#offline-code).
- **The pinned moderator's grant expired while the request was open.** They open a new request with a new
  grant.
- **Everyone has already approved**, for example because a role lapsed and was then restored. Nobody can
  approve twice, so one of them opens a new request.

The second approval is a server rule. The device sees one grant with one signature and verifies it
against its one pinned key. It follows that:

- the device cannot tell a two-person release from a one-person release,
- the grant must be signed by the pinned moderator, or the device rejects it. If the server does not
  know the pin, it cannot check this, and the response has `pinned_key_known` set to false.

Making the device require two signatures, and removing the single-key paths, is #28.

### Offline code

Action 9 releases the device locally without the server. See
[protocol.md](./protocol.md#offline-codes). The server generates a code only for a challenge that the named device
issued. When a moderator generates a release code on the server, the server
remembers the device, the challenge counter, the moderator and the time, but not the code.

### What the server records

When a device finishes releasing, it sends a `CLEAN_UNENROLL` event. `release_basis` in
`crates/vigil-server/src/api.rs` accepts it in two cases:

- **It names a grant**, which must be an active `unenroll` grant stored for that device and issued by a moderator
  who still has an acting role.
- **It says that an offline code was used.** The device must also have reported an `OFFLINE_UNLOCK_USED` event for
  a release, and a moderator who still has an acting role must have generated a release code on the server for that
  challenge counter in the last 24 hours. Accepting the release uses up every code generated for the device.

Otherwise it stores an `UNINSTALL_ATTEMPT` at `HIGH_TAMPER`, sets the device to `tamper_suspected` and keeps
the dead-man's switch armed. The `reason` in its metadata tells an offline release without a matching code from
a release without a valid grant.

**The server cannot verify that an offline code was entered.** It relies on a moderator having decided to release
the device, as it does for a grant. A code made with `vigilctl offline-code` leaves no record on the server, and
neither does one from before the server kept these records, so a release by either is recorded as an
`UNINSTALL_ATTEMPT`. So is one that reaches the server more than 24 hours after the code was generated.

Once it has accepted a release, the server
[refuses further reports from that device](./server.md#device-states). Only a new enrollment brings it back.

A way for a user to leave on their own, slowly and with notice to their moderators, is planned in #29.
It does not exist today.
