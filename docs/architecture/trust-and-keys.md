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
| Bootstrap token, also called setup token | By the operator, or at the start of a server that nobody has set up | Server memory, as a SHA-256 hash. The database keeps the hash once it was used | Creating the first operator account, once |
| Offline secret (256-bit, per device) | On the server at enrollment | Encrypted in `devices.offline_secret_enc`, and in the daemon state directory | Offline codes for that device |
| MDM enrollment secret (256-bit, per profile) | On the server when a moderator downloads an enrollment profile | A SHA-256 hash in `mdm_enrollment_secrets`, and in the profile on the Apple device | MDM check-in and connect requests for one device and UDID |

Moderators also have a password for the console, stored as an Argon2id hash. The password and the
signing key are separate: signing in does not let the server sign for the moderator. A new password needs
[at least 15 characters](./server.md#passwords). Moderators and users can
[end their sessions](./server.md#ending-sessions), which works at once and does not touch the signing key. Moderators can
also [change their password](./server.md#changing-a-password).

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

The key also proves who a moderator is when they
[forgot their password](#recovering-a-moderators-sign-in). Rotation and recovery of the key itself (#71) are planned.
There is no rotation path today.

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
Events, check-ins, suggestions of what to block and policies are stored in the clear. End-to-end encryption is planned in #38,
and [private-data.md](./private-data.md) says for what.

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

The replacement is written to the audit log of each organization as `SERVER_KEYS_REPLACED`, with the IDs of the channels and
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
| Moderator | Sign policy and grants for assigned users, sign releases together with other key holders, and assign other moderators | Release a device alone, sign for a device that did not pin their key, or act for a user they are not assigned to |
| Moderator assigned as `viewer` | Read that user's data and receive alerts | Change policy, grants, release, requests, devices or assignments, get an offline code or login code, or read signed grants and MDM command contents |
| Server | Relay or withhold envelopes, sign time, compute offline codes | Forge a policy, a grant or a release |
| Device | Report its own state | Change policy, or mark itself released without a release that enough key holders signed |
| Operator account | See [the state of the server](./server.md#operator-accounts) | Read a record, assign a moderator, or set or change a password through Vigil. Whoever controls the machine can still [open the database](./private-data.md) |
| User | See their summary, post check-ins, request exceptions for their own devices, suggest what to block, [invite somebody who only watches](./server.md#a-person-invites-somebody-themselves) | Approve their own request, or whom they invited |

### Assignment rules

Assignment roles are `primary`, `backup`, `quorum_cosigner` and `viewer`. The first three are acting
roles. They have the same authority on the server, except over who is `primary`. A `viewer` only reads,
without [signed or secret fields](./server.md#fields-withheld-from-a-viewer).
The routes for each role are listed in [server.md](./server.md#moderator-sessions).

Only a moderator with an acting role for a user may add or change that user's assignments. The one exception is that a user can bring a [`viewer` who waits for
approval](./server.md#a-person-invites-somebody-themselves). And:

1. A `primary` keeps that role until they give it up themselves.
2. Only a `primary` may make someone else `primary`. If the user has no `primary`, any moderator with an
   acting role may.
3. At least one moderator must keep an acting role. One whose [sign-in is turned off](./server.md#turning-off-a-moderators-sign-in) does not count.
4. Only a `primary` may give a role to somebody [whom the user invited themselves](./server.md#a-person-invites-somebody-themselves). Until then that one is a `viewer`.

A `primary` can also give a role with [an invitation](./server.md#an-ally-invites-another-one) to somebody who has no account yet.

To hand over, a `primary` makes the other moderator `primary` and then changes their own role.
`check_assignment_change` in `crates/vigil-server/src/db.rs` applies the rules in the transaction that
makes the change.

These are server rules: a device does not know about roles, and accepts only what its pinned key signed.

### Grants from a former moderator

A grant is signed by the moderator and verified by the device, so the server cannot cancel one. When the
issuer loses their acting role, the server only stops using the grant itself:

- It no longer relays the grant, so a device that has not fetched it does not get it from the server.
- It no longer lets the grant delay the dead-man's switch. This part needs nothing from the device.

A device that already holds the grant can keep applying it until it expires. Nor does the change reach the
moderator's key: a device that pinned it still accepts whatever it signs. To stop trusting the key, the
device has to be enrolled again with another moderator. A device that was already released stays released.

A signature on [a release](#release) works the same way: it counts on the server only while its moderator has an
acting role. A device that applied the release just before the change and reports afterwards
[counts as released](#what-the-server-records), late.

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

## Recovering a moderator's sign-in

A moderator who forgot their password [sets a new one](./server.md#a-forgotten-password) by signing a challenge with
their signing key. If the key is lost too, whoever runs the server can create a code for them:

```sh
vigil-server create-recovery-code --db vigil.db --email ally@example.org
```

**The code gives its holder the moderator's account**, with everything that a sign-in allows: reading the user's
record, sign-in codes, offline codes that pause filtering, and changes of assignments. It does not give the signing
key, so it approves no policy, grant or release.

The operator should therefore not be the protected user. The code is made so that it cannot be used unnoticed by
people who look:

- It starts to work 24 hours after the running server has sent the alerts about it, to the moderator concerned and to
  everybody who shares a user with them. That leaves time to see the alert and to cancel the code.
- The user and those moderators see it in the console, and it is in the [log chain](#what-the-log-chain-proves).
- The moderator's old password and sessions stop working when it is used. A moderator who can still sign in, or has
  their key, cancels an open code by changing or recovering the password.

**It does not hold against an operator who changes the server or its database**, or who keeps it from reaching the
alert channels. No command can prevent that, because the operator controls the machine. Failed deliveries are in the
audit log. A second moderator and checkpoints kept elsewhere help to notice it.

## What the log chain proves

The server [chains its audit and event rows](./server.md#log-chain) and signs the head. `vigilctl verify-log`
compares a database with a checkpoint that somebody saved earlier.

**It proves** that the entries the checkpoint covers are the ones the server signed for: none was edited, added or
reordered, the end was not cut off, and none was removed without a trace. Either all of them are there, or
`verify-log` says that the log is not complete, how many entries were removed, by which deletions and when. The
entries that are gone are exactly the ones that a [signed list](./protocol.md#lists-of-removed-entries) in the same
chain names.

A checkpoint from before a deletion still fits afterwards, and still finds an entry that was removed and is not listed.

The server lists entries only when it [deletes the record of a person](./server.md#deleting-a-record). All allies of that person are told
before and after it. If the log lists a deletion on a day of which no ally was told, ask whoever runs the server.
Deleting [an ally's account](./server.md#deleting-an-allys-account) removes no entry.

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
- **What a removed entry said**, or of what kind it was. Its place in the chain is checked, and nothing is left to
  compare its hash with. Before deletions could be listed, a log that passed the check was always complete. That is no
  longer so: read what `verify-log` says about removed entries, and not only that the log is valid.
- **That a deletion was asked for, or who started it.** The list says it, and whoever can write to the database of a
  running server can write a list, which the server then signs. It cannot be done quietly, because it is in the report
  from then on. Ask the allies whether they were told. If the deletion is newer than the checkpoint, only the server
  vouches for it, and the report says so.
- **How many deletions there were.** A later one could have removed the entry of an earlier one and listed its
  entries again. All removed entries are counted all the same.
- **Which of the rows from before the chain were removed.** A deletion only says how many.
- **That nobody can guess what a removed entry said.** Somebody who knows everything that was in it, with the random
  IDs, can compute its hash and compare.
- **What the original entry said.** It shows that something changed and where the chain breaks, and restores nothing.

The checkpoint says how many entries the whole server has, and nothing about their content.

Save the server's public key with the first checkpoint, from `server_pk_b64` in `GET /api/v1/health`. Do not take it
from the checkpoint that is being checked, or from the server at the time of the check.

## Setting up a new server

A new server is set up in two steps, both at `/operator`:

1. **Whoever runs the server creates an [operator account](./server.md#operator-accounts)** with the bootstrap token, under
   **Set up a new server**. That is `POST /api/v1/operator/register` with a `name` and a `password`, and the token in the
   `X-Bootstrap-Token` header.
2. **They [invite](./server.md#inviting-a-moderator) the first moderator**, who chooses their own password and signing key.

Somebody who does both jobs opens the link themselves, and has two accounts. They stay apart, so that looking after the server never
gives a look at a record, and so that the server can be handed to somebody who is no moderator.

The token comes from one of three places:

- the `VIGIL_BOOTSTRAP_TOKEN` environment variable,
- the file named by `--bootstrap-token-file`, which only the server's account should be able to read,
- the server itself, if neither is given. It creates a random 256-bit token and prints it to standard
  error. A restart before anybody uses it prints a new one, and the one before it has then expired.

There is no flag for the value itself, because other accounts on the machine can read command lines. A
supplied token needs at least 32 printable characters without spaces. Create one with
`openssl rand -hex 32`. If it is too short, unreadable or given in both places, the server does not
start. A supplied token has no expiry.

**The token works once, and only while the server has neither an operator nor a moderator.** The server ignores both settings
after that, so they can be removed. It checks this in the transaction that creates the account, so of two people who use the token
at the same moment, one gets an account. A token that is wrong, missing or used, or that comes too late, gets the same 401. The
database keeps the hash of a used one, so it does not work again if the operator is removed. An account that cannot be created, for
example because the password is too short, does not use the token up. The token is not written to the audit log.

The rule is the same on a loopback address. The server is meant to sit behind a reverse proxy, so
listening on loopback does not mean that nobody else can reach it. Guesses are not rate limited: a
random token of the required length cannot be found by guessing.

**The form is there on every server**, so it does not show whether one was set up.

- **A server with moderators and no operator goes on as it is.** `vigil-server create-operator`, run on the machine,
  [creates an operator](./server.md#operator-accounts) when one is needed.
- **A server with an operator and no moderator** is half set up. The operator signs in and makes the invitation. If the password is lost,
  `remove-operator` and `create-operator` replace the account.

The first moderator of every further [organization](./server.md#adding-an-organization) gets an invitation too.

## Key check-ups

A key that was saved once and never used may be gone when a release needs it. Each moderator is therefore asked to prove
**every 90 days** that they still have theirs:

1. They press **Start a Check-Up** under **Signing Key** in the console. The server makes a challenge that is valid for
   an hour, for this moderator, this key and this server.
2. They run the `vigilctl prove-key` command that the console shows, on the computer that has the key.
3. They paste the signature into the console. The server checks it and uses up the challenge, whether it was right or
   not.

The signature [approves nothing](./protocol.md#key-check-up). The user and everyone assigned to them see the result
under **Who Still Has Their Key**, for each key that signs rules for the user or that one of their devices pinned for a
release:

| Shown | Meaning |
| --- | --- |
| Key proven | The last proof is less than 90 days old |
| Check-up overdue | The last proof is older, or dated in the future because a clock was wrong |
| Never checked | There was no proof yet. This is so for every key after an update from a version without check-ups |

- A key whose holder is not assigned to the user is listed without a name. A holder without an account on the server
  cannot do a check-up, so their key stays at "Never checked".
- A device that did not report its key holders is named, because holders may be missing from the list.
- **A missing check-up changes nothing else.** The key keeps working. Its holder gets [reminders](#reminders-of-a-check-up),
  and nobody else is told. Ask the person.
- **It shows that somebody had the key at that time**, not who, and not that nobody else has a copy.
- **It is what the server says.** A server that was changed can show a proof that did not happen.

If a holder cannot prove their key, [change the key holders](#changing-the-key-holders) of each device while enough
others still have theirs.

### Reminders of a check-up

A moderator whose check-up is due gets a `KEY_CHECK_DUE` message at `WARN` through their own alert channels. It says how to
do the check-up, and to tell the others if the key cannot be found. It names no person, device or key.

- **When:** 90 days after the last proof, or after the account was made if the key was never proven. Then twice more, 30
  days apart. After three, no more come until the key is proven, which starts the count again. Somebody who gets more may
  mute the channel, and alerts about devices use the same one. The console still shows the check-up as overdue.
- **Who:** only moderators with an acting role for at least one person. A viewer, a former moderator and an account
  without a key get none. A reminder that no channel takes does not count, so it comes once there is one that does.
- **Nobody else is told, however late the check-up is.** Late does not mean lost, and a message to the user or the other
  moderators would read as an accusation. They see the state under **Who Still Has Their Key** when they look. That one
  lost key can lock a device is true whether or not somebody is late, so the console [says that about the
  device](#a-device-with-one-key-holder).
- **It is not a tamper signal.** It stores no event and changes no device's state.
- **A restart** neither repeats nor loses one. `db/key_checks.rs` stores the count together with a row for each channel in
  [`alert_retries`](./server.md#alerts-that-are-sent-again). Before each attempt, the server checks again that the check-up is
  due and that the role still acts.

## Enrollment and pinning

1. A moderator assigned to the user, other than as `viewer`, creates an enrollment token
   (`POST /api/v1/mod/enrollment-tokens`). It is single use and lasts 30 minutes by default, and
   [24 hours at most](./server.md#lifetimes-a-moderator-can-choose).
2. The moderator passes the token, their public key and the public keys of the other
   [release key holders](#who-can-release-a-device) to the device by some other route, such as a command line.
   The QR code for Android carries them too. The console writes the settings of a Linux computer. The
   moderator types in their own public key there, and the page refuses if the server has another one for them. The page
   itself comes from the server, so a changed server could still write other keys. The moderator therefore compares every
   key in the file with a copy saved elsewhere, or fills in the file by hand.
3. The device generates its key and posts the token and its public key to `/api/v1/enroll`.
4. The server checks the token, and [whether the setup can finish](./server.md#enrollments-that-cannot-finish). If so,
   it consumes the token, creates the device and returns the moderator's public key, its own
   public key, the offline secret, the latest user-wide policy and a signed time.
5. The device compares the returned moderator key with the one it was given in step 2. If they differ,
   enrollment fails. The token is used up by then, so the daemon says to compare the keys and ask for a new token.

After this the device has pinned **one** moderator key, the only one whose policies and grants it accepts, and
the set of keys that can release it together. The server key is accepted as delivered in the response, not checked against a separate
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

## Release

Release means a device stops enforcing and the server stops expecting heartbeats. **No single key can do this.** The
device keeps a list of key holders and the number of signatures it needs, checks every signature itself, and does
not rely on the server for any of it. The format is in [protocol.md](./protocol.md#releases).

### Who can release a device

`vigil-daemon run` pins the key holders at enrollment: `--release-holders` names their public keys, separated by
commas, and `--release-threshold` says how many have to sign. The threshold is 2 or more, and 2 if not given. The
moderator's own key is always one of the holders. After enrollment these options are ignored. `vigilctl android-qr` has the
same two options for an Android phone, which pins what the QR code says.

**Name three people and keep the threshold at 2.** If more holders lose their key than the threshold allows for, the
device can never be released, and nobody can repair that from outside. The console and `vigilctl` warn when there are
only as many holders as have to sign, because then one lost key is enough. The device cannot tell whether two keys
belong to two people. That is for the moderators to make sure of.

### Signing a release

1. A holder signs a release, on [a page of the console](./server.md#page-for-signing-a-release) or with `vigilctl sign-release`, and sends it to
   `POST /api/v1/mod/devices/{id}/unenroll-quorum`. The request stays open for 24 hours, or for up to 7 days.
2. Another holder gets it from `GET /api/v1/mod/quorum`, reads what the page or `vigilctl cosign` shows, and sends the message
   with the added signature to `POST /api/v1/mod/quorum/{id}/approve`.
3. When there are enough signatures, the device gets the message after its next heartbeat and checks it.

The console guides both of them through this, under **Release a Device**. It opens the page for signing or
shows the command to run, says the reason, who asked, who signed, and how many signatures are there and missing, and takes the signed
message as a file or as pasted text. The console itself never takes a key. The page for signing does, and cannot send it. The console
offers no signature that the device would not count, and says why: the reader may only read, their key is not one of
the key holders, the key holders changed, or the request expired. If something that it needs is unknown, it says so and
offers no signature either. The device is shown as released only after it confirmed it.

The user sees who asked and when, but not the reason. The console says so beside the field, and asks the moderator to
tell them. It also says that nobody should be pressed to ask or to sign, because Vigil cannot see pressure.

The server alerts the user's moderators at `WARN` when somebody asks for a release (`RELEASE_REQUESTED`), so that they know
that their signature is wanted, and when enough people signed it (`RELEASE_SIGNED`). The alerts do not repeat the reason.
The user and their moderators see every request of the last 30 days in the console, under **Who Still Has Their Key**: who
asked, when, for which device, and what became of it.

Everybody signs the same message. The server refuses one that the device would refuse, such as one for another
device or for an earlier set of holders. To sign through the server, a holder needs a moderator account with an
acting role for the user. A signature counts there only while they have that role, even after the request was
approved. Nobody can sign the same request twice. If all of them signed while the role of one had lapsed, open a new
request.

The server checks and records a signature in one database transaction, together with the new status and the audit
entries. When two last signatures race, one completes the request, and the other is refused with a conflict.
Database triggers also refuse a signature on a request that is no longer pending, and any change to a request once it
has been answered.

### Changing the key holders

A change is one message with the complete new set and the new threshold. A holder signs it on
[a page of the console](./server.md#page-for-signing-a-change-of-the-key-holders) or with `vigilctl sign-key-holders`. It goes to
`POST /api/v1/mod/devices/{id}/key-holders` and is completed like a release. The device accepts it when:

- as many of the present holders signed it as a release needs,
- every key that is added signed it too, which proves that somebody has that key,
- its version is exactly one higher than the present one, so an earlier set can never come back.

**Everybody who is added needs an account first.** The server takes a signature only from the moderator whose key made it, and
only while they have an acting role for the user. Nobody can hand it in for them. So a change that adds somebody without such an
account can never be completed through the server, and the console refuses to begin one.

A change cancels every release signed before it, because a release names the version it was signed for.

**A change does not replace the key that signs the rules.** The device keeps the moderator key that it pinned at
enrollment, also when that key is not in the new set. To stop trusting that key, release the device and enroll it
again. `vigilctl` and the console say so before anybody signs a change.

The server alerts the moderators when a device reports a new set. If no approved change leads to that set, it
records a `POLICY_ROLLBACK_ATTEMPT` at `HIGH_TAMPER`.

It also alerts them as soon as somebody asks for a change, with `KEY_HOLDER_CHANGE_REQUESTED` at `WARN`. The
request is in the same list as those for a release.

### A device with one key holder

Every device that was enrolled before there were key holders trusts one key, and a new one may be enrolled with one,
so that somebody with a single moderator can still be protected. **Such a device keeps working and cannot be
released.** The console and the user's own page say so.

The one holder can only add others, with a signature from each. After that the device accepts no release for 14
days, so one person who adds a second key of their own cannot use it at once, and the moderators and the user see the
change in the meantime. A way for a user to leave on their own, slowly and with notice to their moderators, is
planned in #29. The server already [takes the notices](./server.md#leaving-alone) for it, and the Linux daemon
[can count and finish it](./platforms.md#leaving-alone-on-linux), but nobody can start it, so it does not exist today.

**An ally cannot [delete their account](./server.md#deleting-an-allys-account)** while a device that is not released trusts their key. After that the server keeps
the public key, and a device checks old signatures with the keys it has itself.

The device counts these 14 days in the time that the server signs. Whoever runs the server could move that time
forward, but would still need the signatures.

### Devices that only MDM manages

An iPhone or iPad that is managed by MDM alone runs no Vigil code that could check a release. `RemoveProfile` lifts
its protection, so the server asks for a release first, signed by two moderators with an acting role for the user.
Here the server decides, not the device. The release names version 0 of the key holders, which no device accepts.

### Without the server

An offline code can pause filtering, but not release a device. A device that will never reach its server again cannot
be released with signatures.

### What root checks after an exit

A person cannot [leave alone](./protocol.md#leaving-alone) yet. After a finished exit, root would restore the system of a Linux
computer [from the proof that the daemon leaves](./platforms.md#restoring-the-system-after-an-exit). Compared with a release:

- **No key holder signs an exit.** The device key signs its notices, and it lay in the daemon's state directory.
- **Only the server's receipts come from outside,** and they show that the server had the notices, not that an ally read them.
  Root compares the server key with a record of its own.
- **An exit without the server has nothing from outside behind it.** Root restores the system because the daemon says so, and
  the output and the log say that.

This decides nothing for the server, which [checks an exit by its own record](./server.md#leaving-alone).

### Versions that do not match

| Daemon | Server | What happens |
| --- | --- | --- |
| Earlier | This one | The device stays protected. It never reports key holders, so the server refuses to open a release until the daemon is updated |
| This one | Earlier | The device stays protected. It logs that the server is too old, and refuses a release with one signature |

Update the server first. A release that is under way should be finished before the update: a request that was opened
by an earlier version cannot be completed and has to be opened again. An earlier daemon can still accept an offline
release code made with an earlier `vigilctl`. An updated one does not.

### What the server records

When a device finishes releasing, it sends a `CLEAN_UNENROLL` event with the `release_id`. `supporting_release` in
`crates/vigil-server/src/api.rs` accepts it if that release was approved and the device would still accept it now.

A device without a connection can report later than that. So the server notes in `device_release_handovers` which
release it last handed to each device, and when. A release that is no longer valid counts if it is the one in that
note. The event and the audit entry then have `reported_late: true` and `handed_over_at`, which only the server sets,
and the console shows when the device says that it accepted the release and when the server heard of it. The alert says
that the report was late and how long before it the server handed over the release. The note goes when

- the server hands over another release, or has none to give when the device asks, or
- it accepts a heartbeat. A device that accepted a release sends none, so this one did not end Vigil. It gets the release
  again if that is still valid. Without this rule, a release that was never used could end the record of a device much later.

A release that was handed over by a server from before this rule has no note, so a late report of it is refused.

In all other cases the server stores an `UNINSTALL_ATTEMPT` at `HIGH_TAMPER`, sets the device to `tamper_suspected` and keeps the
dead-man's switch armed. The answer to the report [says whether the release counted](./protocol.md#reporting-a-release).

Once it has accepted a release, the server
[refuses further reports from that device](./server.md#device-states). Only a new enrollment brings it back.
