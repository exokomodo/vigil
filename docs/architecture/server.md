# Server

`crates/vigil-server` is one binary: HTTP API, SQLite database, dead-man's-switch scheduler, alert
delivery, DNS-over-HTTPS endpoint, Apple MDM endpoints and the embedded web console.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8080` | HTTP bind address |
| `--db` | `vigil.db` | SQLite file |
| `--sweep-interval-sec` | `60` | Time between dead-man's-switch sweeps, at least 5 |
| `--key-file` | The `--db` path followed by `.keys` | File holding the [server's keys](./trust-and-keys.md#server-key-and-master-key), created for a new database |
| `--bootstrap-token-file` | None | File holding the token that [sets up a new server](./trust-and-keys.md#setting-up-a-new-server) |
| `--allow-alert-destination` | None | A local, private or unencrypted [alert destination](#where-alerts-may-go) that channels may use. Can be repeated |
| `--mail-account-file` | None | JSON file with the [mail account](#email-from-the-servers-account) that alerts by email are sent from |
| `--public-address` | None | Where moderators open this server, such as `https://vigil.example.org`. The alert for an access request then [links to its page](#the-page-for-one-request), and the link of an [invitation](#inviting-a-moderator) starts with it. `https` only, or `http` for a loopback address, and nothing after the host and port. The server does not start with another value |
| `--dns-queries-per-minute` | `3000` | DNS queries answered per minute for [one source address](#query-limit). 0 answers none |
| `--fetch-lists` | `true` | Whether the server [fetches the lists of sites](#lists-that-the-server-fetches) itself. `false` turns that off |
| `--usage-retention-days` | `90` | Days that [usage](#usage) is kept, from 1 to 3650. For this and the next two, a shorter time than before [applies after 14 days](#a-shorter-time) |
| `--heartbeat-retention-days` | `90` | Days that [heartbeats are kept](#what-is-deleted-on-schedule), from 30 to 3650. The server does not start with another value |
| `--entry-retention-days` | `365` | Days that [events, check-ins, answered requests and suggestions, and most log entries are kept](#what-is-deleted-on-schedule), from 180 to 3650. The server does not start with another value |

The `VIGIL_BOOTSTRAP_TOKEN` environment variable can hold that token instead of a file,
`VIGIL_SERVER_KEYS` the contents of the key file, and `VIGIL_MAIL_ACCOUNT` those of the mail account file.

These commands do their work and exit instead of starting the server. All take `--db` and `--key-file`, and
refuse a database that no server has used:

| Command | Does |
| --- | --- |
| `assign-primary --user <id> --moderator <id>` | [Gives a moderator to a user who has none](./trust-and-keys.md#a-user-without-a-moderator) |
| `set-hold --user <id> --kind case\|order`, `list-holds`, `keep-hold --id <id>`, `end-hold --id <id>` | Set, list, confirm and end a [hold](#holds) on one person's record |
| `delete-record --user <id> --no-court-case`, `cancel-deletion --user <id>` | Ask for the [deletion of one person's record](#asking-for-a-deletion), or cancel one that waits |
| `delete-ally --email <address> --no-court-case`, `cancel-ally-deletion --email <address>` | Ask for the [deletion of an ally's account](#deleting-an-allys-account), or cancel one that waits |
| `create-recovery-code --email <address>` | [Lets a moderator set a new password](#a-forgotten-password) who lost both the old one and the signing key |
| `create-operator --name <name> --password-file <path>` | [Creates an account](#operator-accounts) that sees how the server is doing, and writes its password to a new file |
| `remove-operator --name <name>` | Removes that account, and ends its sessions and open invitations |
| `replace-lost-keys` | [Moves the database to other keys](./trust-and-keys.md#lost-keys) |

The server serves plain HTTP and needs a TLS reverse proxy for anything beyond loopback. It runs as one
[organization](#organizations) until an operator adds another. Ctrl-C, or `SIGTERM` on Unix, stops it after
[the alerts under way](#delivery-and-failures) have ended.

| File in `crates/vigil-server/src/` | Role |
| --- | --- |
| `main.rs`, `lib.rs` | Startup and shared state |
| `api.rs` | Router, handlers and authentication |
| `access_requests.rs` | [Requests for an exception](#asking-for-access), from a device or its user |
| `request_page.rs`, `db/assigned_request.rs` | One request, for [the page that an alert links to](#the-page-for-one-request) |
| `closed_setups.rs`, `db/closed_setups.rs` | [Closing a setup that never finished](#closing-a-setup-that-never-finished), and opening it again |
| `tier_falls.rs` | [A lower protection tier](#a-lower-protection-tier) than in the last report |
| `db/grant_uses.rs` | [Whether an approval for one use was used](#approvals-for-one-use) |
| `db/grant_pickups.rs` | [Whether a device has a grant](#whether-the-device-has-the-grant), and when to ask it for the next heartbeat soon |
| `public_address.rs` | The address that links in alerts and invitations start with |
| `block_suggestions.rs`, `db/block_suggestions.rs` | [What a user asks to have blocked](#suggesting-what-to-block), and the answer |
| `bootstrap.rs` | The token that [sets up a new server](./trust-and-keys.md#setting-up-a-new-server) |
| `user_moderators.rs` | [Who is there for a user](#who-is-there-for-a-user) |
| `readiness.rs`, `db/readiness.rs` | [Whether protection works](#whether-protection-works) on each device |
| `renewals.rs` | [Rules to renew](#rules-to-renew) |
| `db.rs` | Schema, queries, encryption at rest, digest calculation |
| `keys.rs` | Creates, loads and replaces the server's keys |
| `organizations.rs`, `db/organizations.rs` | [Organizations](#organizations): the routes that add, show and rename one, and the triggers that keep them apart |
| `db/log_chain.rs` | The [log chain](#log-chain) and its signed checkpoints |
| `db/gaps.rs` | Tables and queries of the gap ledger |
| `journal.rs`, `db/journal.rs` | [Journal backfill](#journal-backfill) and the gaps it explains |
| `end_dates.rs`, `db/end_dates.rs` | [Deleting old heartbeats and ended credentials](#what-is-deleted-on-schedule) |
| `holds.rs`, `db/holds.rs` | [Holds](#holds), which stop the deletion of one person's record |
| `record_deletion.rs`, `db/record_deletion.rs` | [Deleting the record of a person](#deleting-a-record), and the list that repeats it after a backup was restored |
| `record_deletion_routes.rs`, `record_deletion_alerts.rs`, `db/deletion_notices.rs` | [Asking for a deletion](#asking-for-a-deletion): the routes, and what everybody is told |
| `ally_deletion.rs`, `ally_deletion_routes.rs`, `ally_deletion_alerts.rs`, `db/ally_deletion.rs` | [Deleting the account of an ally](#deleting-an-allys-account) |
| `usage.rs`, `db/usage.rs` | Receiving, storing, showing and deleting [usage](#usage) |
| `time_use.rs` | The [weekly time-use digest](#weekly-time-use-digest): outliers, its text, its routes and its weekly alert |
| `trends.rs`, `db/trends.rs` | [Trends and goals](#trends-and-goals): time by day and week for the person, and the goals that they set |
| `weekly_reviews.rs`, `db/weekly_reviews.rs` | The [weekly review](#weekly-review) by each moderator, and what the user sees of it |
| `deadman.rs` | Dead-man's-switch sweep |
| `gaps.rs` | [Gap ledger](#gap-ledger): what counts as silence, its cause, and the routes that list it |
| `cross_check.rs`, `db/cross_check.rs` | [Cross-checks](#cross-checks) of a device's signals, and the findings they store |
| `pauses.rs`, `db/pauses.rs` | [How long](#pauses-and-travel-windows) grants and offline codes applied, for the digest and the gaps, and [which run now](#what-runs-on-a-device) |
| `notify.rs` | Alert channels and delivery |
| `solo_exit.rs`, `solo_exit_alerts.rs`, `solo_exit_view.rs`, `db/solo_exits.rs` | [Leaving alone](#leaving-alone): notices, receipts, what the allies are told, and [what they see](#what-the-allies-see) |
| `alert_retries.rs`, `db/alert_retries.rs` | [Alerts that are sent again](#alerts-that-are-sent-again) |
| `alert_groups.rs`, `db/alert_groups.rs` | [Counts of repeated alerts](#repeated-alerts), and the messages that say how many there were |
| `backups.rs`, `db/backup_watch.rs` | [Age of the last backup](#age-of-the-last-backup), and the messages [when backups stop](#when-backups-stop) |
| `destination.rs` | Where alert channels may connect |
| `email_alerts.rs` | [Alerts by email](#email-from-the-servers-account) to an address that got a code |
| `login.rs` | Rules for new moderator passwords, and limited sign-in attempts |
| `moderator_password.rs`, `db/moderator_password.rs` | [Changing a password](#changing-a-password), [recovering an account](#a-forgotten-password), and the alerts about both |
| `grant_limits.rs` | Re-export of the grant limits in `vigil-core` |
| `refusals.rs` | Bounded records of refused requests |
| `category_lists.rs`, `db/category_lists.rs` | [Compiled lists of sites](#category-lists), from a moderator to devices |
| `list_fetch.rs`, `db/fetched_lists.rs` | [Lists of sites that the server fetches](#lists-that-the-server-fetches) |
| `list_page.rs` | The page `/lists` with their licences and original texts |
| `db/unlisted_sites.rs` | [Which devices can block unlisted sites](#rules-that-block-unlisted-sites), and whether they use the rules that say so |
| `held_passcodes.rs`, `db/held_passcodes.rs` | Who holds a passcode for a device, handover and reminders |
| `key_checks.rs`, `db/key_checks.rs` | [Key check-ups](#key-check-up-routes): challenges, answers and who holds which key |
| `operators.rs`, `db/operators.rs` | [Accounts of the people who run the server](#operator-accounts), and what they see |
| `moderator_accounts.rs`, `sign_in_switch_alerts.rs`, `db/moderator_accounts.rs` | [The moderators' accounts for the operator](#turning-off-a-moderators-sign-in): the list, turning a sign-in off and on, and who is told |
| `moderator_invitations.rs`, `ally_invitations.rs`, `db/moderator_invitations.rs` | [Invitations](#inviting-a-moderator) to an account as a moderator, from an operator, [from an ally](#an-ally-invites-another-one) or [from the person](#a-person-invites-somebody-themselves) |
| `db/ally_approvals.rs` | Which allies a person brought themselves and [nobody has approved yet](#a-person-invites-somebody-themselves) |
| `dns_gateway.rs` | DNS over HTTPS and related helpers |
| `gateway_profiles.rs`, `db/gateway_profiles.rs` | [Secret DNS profiles of devices](#dns-profiles-of-devices), and the sweep step that runs the [gateway witness](#gateway-witness) |
| `mdm.rs` | Apple MDM check-in and commands |
| `mdm_signature.rs` | Verification of the `Mdm-Signature` CMS signature on Apple MDM requests |
| `apns.rs`, `db/mdm_pushes.rs` | [Pushes that wake a managed Apple device](#waking-a-device-with-a-push) when a command waits for it |
| `rate_limit.rs` | In-memory limits for user, device and enrollment routes, moderator sign-in and invitations |
| `web.rs` | Serves the files built into the binary from `web/dist/` |

## Data model

The schema is created in `Database::init_connection` in `db.rs` with `CREATE TABLE IF NOT EXISTS`.
`PRAGMA user_version` holds the schema version, and `UPGRADES` in `db.rs` lists the steps that move a database from
one version to the next. At each start the server runs the `CREATE` statements and the steps the database still
needs, then sets the version, all in one transaction: an upgrade that fails leaves the database as it was, and the
server does not start. A database with a newer version than the binary knows is refused and not changed. Releases
from before the schema version do not check it. Step 1 is `log_chain::upgrade` in `db/log_chain.rs`, which adds
the chain columns. Step 2 is `cross_check::upgrade` in `db/cross_check.rs`, which adds `evidence_json` to
`cross_check_findings`. Step 3 is `upgrade` in `db/usage.rs`, which adds the category to the key of `usage_records`.
Step 4 is `upgrade` in `db/user_sign_in.rs`, which adds the moderator whose code opened a session to `user_sessions`.
Step 5 is `upgrade` in `db/organizations.rs`, which adds [organizations](#organizations) and puts every row in the
default one. It copies `users` to a new table, so foreign keys are off until the upgrade is stored.
Step 6 is `upgrade` in `db/end_dates.rs`, which notes for every device that none of its heartbeats was deleted so far.
Step 7 is `upgrade` in `db/holds.rs`, which creates the two tables of [holds](#holds). They are not in the `CREATE` statements of every start:
a lost table must stop deletions, and an empty one in its place would allow them.
Step 8 is `upgrade` in `db/record_deletion.rs`, which replaces the triggers that refuse every deletion with ones that allow
[one exception](#deleting-a-record).
Step 9 is `upgrade` in `db/alert_groups.rs`, which adds the category, the action and the times of content findings to `alert_groups`.
Counts that are running go on.
Step 10 is `upgrade` in `db/ally_deletion.rs`, which replaces the trigger on `weekly_reviews`, so that a private note can go with [the account of its writer](#deleting-an-allys-account).
Step 11 is `upgrade` in `db/kept_times.rs`, which creates the two tables of [end dates](#what-is-deleted-on-schedule). They are not in the `CREATE`
statements either, so a lost one stops deletions. What was kept without an end until then [gets one after 14 days](#a-shorter-time).
Step 12 is `allow_schedule` in `db/record_deletion.rs`, which makes `record_deletions` again with its rows, so that a record can [end by itself](#a-record-that-ends-by-itself).
Step 13 is `upgrade` in `db/moderator_accounts.rs`, which creates the table of the [sign-ins that are turned off](#turning-off-a-moderators-sign-in). It is not in
the `CREATE` statements either: without it nobody can sign in, and an empty one in its place would let everybody in.
Step 14 is `upgrade` in `db/moderator_invitations.rs`, which creates the table of [invitations](#inviting-a-moderator).
Step 15 is `upgrade_for_allies` in the same file, which adds the person, the ally, the name and the role of an [invitation from an ally](#an-ally-invites-another-one).
Step 16 is `upgrade_for_people` in the same file. It makes the table again with its rows, so that [a person can invite somebody](#a-person-invites-somebody-themselves), and creates `unapproved_allies`.
Step 17 is `upgrade_setup_tokens` in `db/operators.rs`. It creates `used_setup_tokens`, and deletes the table of the setup tokens that organizations had.
The database runs in WAL mode with foreign keys on, and every transaction takes the write lock when it begins.

| Table | Holds |
| --- | --- |
| `organizations` | [Organizations](#organizations): ID and name |
| `used_setup_tokens` | Hashes of the tokens that [set up this server](./trust-and-keys.md#setting-up-a-new-server), so that none works twice |
| `moderators` | Accounts: email, Argon2id password hash, public signing key |
| `moderator_sessions` | SHA-256 hashes of session tokens, with expiry |
| `moderator_sign_in_changes` | [Password changes, recoveries and recovery codes](#who-is-told) of moderators, and when the alerts about each went out. For a recovery with a signing key, the hash of the challenge |
| `moderator_sign_in_off` | Moderators whose [sign-in is turned off](#turning-off-a-moderators-sign-in), each with the change that people see |
| `moderator_recovery_codes` | Hash of the one [recovery code](#a-forgotten-password) that a moderator can have, with its expiry |
| `users` | Protected people |
| `user_login_codes` | Hashes of single-use portal sign-in codes |
| `user_sessions` | Hashes of user session tokens, and [whose sign-in code](#what-outlasts-a-role) opened each |
| `moderator_assignments` | Which moderator is assigned to which user, and in what role |
| `enrollment_tokens` | Hashes of single-use device enrollment tokens |
| `devices` | Public key, encrypted offline secret, tier, last heartbeat, state |
| `device_moderator_pins` | Which moderator's key each device was given to pin at enrollment |
| `device_policy_reports` | Whether each device is known to [block unlisted sites](#rules-that-block-unlisted-sites), and the digest of the policy that its last heartbeat named |
| `policies` | Every published signed policy version |
| `unlock_grants` | Signed grants |
| `access_requests` | Exceptions requested for a device, by the device or by its user, and their outcome |
| `grant_pickups` | When a device first [fetched a grant or refused it](#whether-the-device-has-the-grant). No row means that neither was seen |
| `grant_uses` | What a device last said about [the use of an approval for one use](#approvals-for-one-use). No row means unknown |
| `heartbeats` | One row per accepted heartbeat, with health flags and counters as JSON. [Old ones are deleted](#what-is-deleted-on-schedule) |
| `heartbeat_deletions` | Before which time the heartbeats of each device were deleted, empty if none were. No row means unknown |
| `kept_times` | How many days each kind of data is kept, empty for no end, and a [shorter time](#a-shorter-time) that waits |
| `entry_deletions` | Before which time the events, check-ins, requests, suggestions, log entries and time in apps of each person were deleted, empty if none were. No row means unknown |
| `record_holds` | [Holds](#holds): the person, the kind, who set it, when it ends or ended, and the hash of the code of a hold that the person set. A trigger refuses to delete one, except [with the whole record](#deleting-a-record) |
| `kept_rows` | Rows whose end date has come and that a [hold](#holds) keeps, each as JSON with the table it was in. No route reads them |
| `tamper_events` | Events reported by devices or created by the server |
| `device_contacts` | When something first arrived from each device. [A setup can be closed](#closing-a-setup-that-never-finished) only without a row |
| `record_deletions` | [Deletions of a record](#deleting-a-record) that somebody asked for: the person, who asked, when, from when it can be carried out, and whether it waits or was cancelled or stopped. It goes with the record |
| `deleted_records` | Deletions that were carried out: a random ID, the random ID that the person had, when, and who asked |
| `record_deletion_told` | Which waiting deletions the person was told of, and which ones that were called off everybody was told of. It goes with the record |
| `deletion_notices` | For each former ally of a record that was deleted: their ID and the date. It does not say whose record it was |
| `ally_deletions`, `ally_deletion_told` | [Deletions of an ally's account](#deleting-an-allys-account) that somebody asked for, as for a record, and of which ones those concerned were told |
| `ally_deletion_people` | Whom the ally of such a deletion helped. A row goes with the record of that person |
| `deleted_ally_accounts` | Accounts that were deleted: a random ID, the ID of the ally, when, and who asked. Triggers keep such an account closed, and refuse to delete a row |
| `deletion_list` | One row once the server keeps [the list for backups](#the-list-for-backups) |
| `closed_setups` | Who closed the entry of a setup that never finished, when, and when the device was heard from after all. Rows are deleted only [with the whole record](#deleting-a-record) |
| `set_up_again_marks` | Which silent device a moderator [marked as set up again](#a-device-that-was-set-up-again), as which one, when, and when that ended. Rows are deleted only [with the whole record](#deleting-a-record) |
| `gaps` | The [gap ledger](#gap-ledger): one row per silent period |
| `analysis_gaps` | The [gap ledger](#content-analysis): one row per period in which content analysis did not run |
| `journal_entries` | The verified chain of each device's [journal](#journal-backfill): sequence number, device time, record type and hashes. Never the record's content |
| `gap_journals` | Gaps that a device's journal covers without a break, with the entries that cover them |
| `heartbeat_schedules` | How often each device was last told to send heartbeats |
| `cross_check_findings` | [Disagreements between signals](#cross-checks) of a device: the rule, its version, a confidence, a period, the gap it helps explain and its evidence |
| `server_presence` | One row: when this server first and last said that it runs, and when it will again |
| `server_outages` | When this server was not running |
| `alert_channels` | Per-moderator channels, with encrypted settings |
| `alert_retries` | Which channel lacks which [alert that is sent again](#alerts-that-are-sent-again), and when it is tried next. Never the text |
| `backup_watch` | One row: when the newest backup seen was made, and whether moderators were told that [backups have stopped](#when-backups-stop) |
| `alert_groups` | [Counts of repeated alerts](#repeated-alerts) by device and kind, and for content findings by category and action, until the message about them is sent |
| `audit_log` | Administrative and security actions |
| `log_chain` | One row: where the [log chain](#log-chain) starts, how many entries it has and the hash of the last one |
| `log_checkpoint` | One row: the latest signed checkpoint of the chain |
| `removed_log_entries` | The number and hashes of each entry of the chain whose row [a deletion removed](./protocol.md#lists-of-removed-entries) |
| `mdm_enrollments` | Apple devices known to the MDM endpoints |
| `mdm_enrollment_secrets` | Hashes of MDM enrollment secrets, with the device and Apple UDID each belongs to |
| `mdm_signing_certificates` | Fingerprint of the identity certificate pinned to each MDM enrollment secret |
| `mdm_commands` | Queued MDM commands and their results |
| `mdm_pushes` | Each Apple device that the server [wants to wake](#waking-a-device-with-a-push): since when, how many attempts, Apple's last answer and when to try again |
| `gateway_witness` | Last DNS gateway query of each device with a profile, and whether it is checked for heartbeats without queries |
| `gateway_profiles` | [Secret DNS profiles of devices](#dns-profiles-of-devices): the hash of each secret ID, when it was made and revoked |
| `quorum_requests` | Releases and changes of the release key holders, which need several signatures |
| `quorum_approvals` | The signatures for those requests |
| `device_release_holders` | The [release key holders](./trust-and-keys.md#who-can-release-a-device) that each device last reported |
| `device_release_handovers` | The release that each device was last handed, and when, until its next heartbeat. A [late report](./trust-and-keys.md#what-the-server-records) is checked against it |
| `solo_exits`, `solo_exit_notices` | [Exits](#leaving-alone) that a device declared, and each notice as the device signed it, with when it arrived and how many allies it was put out to |
| `solo_exit_seen` | Which ally said when that they have seen an exit |
| `solo_exit_reports` | What the last heartbeat of a device said about an exit, how that differs from the notices, and when the allies were told |
| `check_ins` | Notes and moods posted by the user or a moderator |
| `check_in_asks` | For a check-in that [asks an ally to get in touch](./protocol.md#asking-an-ally-to-get-in-touch): the device, and when the button was pressed |
| `block_suggestions` | [What a user asks to have blocked](#suggesting-what-to-block): the choice, a note, and the answer with its reason |
| `server_key_identity` | One row: a check value for the master key and the public signing key the database belongs to |
| `category_lists` | [Compiled lists of sites](#category-lists) that a moderator uploaded for a user, by digest |
| `list_sources`, `list_source_failures`, `list_texts`, `fetched_lists`, `fetched_list_texts`, `fetched_list_changes` | [Lists of sites that the server fetches](#lists-that-the-server-fetches): the state of each source, the original texts, the compiled lists, what each was made of, and how the newest differs from the older ones. The same for everybody |
| `held_passcodes` | That a moderator holds a passcode for a device, of which kind, since when, and who takes over. Ended records stay. Never the passcode |
| `usage_records` | Seconds in one app, or on one website in it, for one device and hour |
| `usage_hours` | How much of an hour one device could not measure |
| `usage_events` | Limits reached or overridden, and sessions after a block |
| `usage_status` | When each device last reported usage, and how much of it was refused |
| `operators` | [Operator accounts](#operator-accounts): name and Argon2id password hash |
| `operator_sessions` | SHA-256 hashes of their session tokens, with expiry |
| `moderator_invitations` | Hashes of the secrets of open [invitations](#inviting-a-moderator), each with its organization, its expiry and the operator who made it. One [from an ally](#an-ally-invites-another-one) has the person, the ally, the role and the name of the invited one in place of the operator. One [from the person](#a-person-invites-somebody-themselves) has the hash of the session token in which they made it in place of the ally |
| `unapproved_allies` | Accounts that [a person invited themselves](#a-person-invites-somebody-themselves) and that no primary ally has approved. The person is empty once their record is deleted. A trigger refuses every role but `viewer` for them |
| `key_check_challenges` | The open [key check-up](./trust-and-keys.md#key-check-ups) of each moderator, at most one. Answering it removes it |
| `key_proofs` | When each signing key was last proven, by key ID |
| `key_check_reminders` | How many [reminders](./trust-and-keys.md#reminders-of-a-check-up) the holder of each key got since it was last proven, and when the last one was |
| `record_views` | [Which moderator opened which part of a user's record](#who-opened-a-record), by UTC day |
| `weekly_digests` | Each user's [weekly digest](#weekly-time-use-digest) alert: the week, whether it was sent, the attempts and which channels have it |
| `habit_goals` | [Goals](#trends-and-goals) that a person set for themselves: the category and the most minutes a day, at most one for each category |
| `weekly_reviews` | [Which moderator was expected to review which week](#weekly-review) of a user, when they did, and their private note |

A database from an earlier version may also have `offline_release_codes`. Nothing reads or changes it any more.

No table has a column for images or page content. A test fails when a column is added without review, or without a mark
that says whether [the operator is meant to read it](./private-data.md).

## Routes and authentication

All routes are registered in `build_router` in `api.rs`.

| Group | Routes | Authentication |
| --- | --- | --- |
| Console | `/`, `/request/{id}`, `/key-setup`, `/rules-setup`, `/rules-renew`, `/pause-sign`, `/release-sign`, `/holders-sign`, `/operator`, `/invitation`, `/assets/*`, `/favicon.ico` | None. The page at `/request/{id}` is the same for every ID and holds nothing about a request |
| Public | `/api/v1/health`, `/api/v1/health/ready`, `/api/v1/profiles`, `/api/v1/block-choices` | None. The health routes return [check states](#health-and-metrics) and the server key, nothing about a user |
| Whether a record was deleted | `/api/v1/deleted-records/{id}` | None, because the session went with the record. The ID is random, and the answer is [a date](#asking-for-a-deletion) |
| Licences of the lists of sites | `/lists`, `/lists/gpl-3.0.txt`, `/lists/texts/{sha256}`, `/lists/compiled/{sha256}` | None, because devices get these lists without anybody signing in. Nothing about a user. A list that a moderator uploaded is not found there. The original texts and the lists are limited to 30 downloads an hour together for each source address |
| Metrics | `/api/v1/metrics` | The operator's metrics token, as `Authorization: Bearer`. Off without one. See [Health and metrics](#health-and-metrics) |
| Setting up a new server | `/api/v1/operator/register` | [Bootstrap token](./trust-and-keys.md#setting-up-a-new-server) in `X-Bootstrap-Token`, while there is neither an operator nor a moderator |
| Accepting an invitation | `/api/v1/invitations/accept` | The secret of an [invitation](#inviting-a-moderator), in the body |
| Moderator sign-in | `/api/v1/mod/login` | Email and password |
| Moderator recovery | `/api/v1/mod/recover/challenge` | None. It returns [a challenge](#a-forgotten-password), stores nothing and answers the same for an address without an account |
| Moderator recovery | `/api/v1/mod/recover/key`, `/api/v1/mod/recover/code` | A challenge signed with the account's signing key, or a recovery code, in the body |
| Moderator | Other `/api/v1/mod/*`, `/api/v1/enroll/start` | Moderator session, [in a header](#where-the-cookie-is-enough) except on two routes |
| [Deletion of one's own account](#deleting-an-allys-account) | `GET` and `POST /api/v1/mod/account/deletion`, `POST /api/v1/mod/account/deletion/cancel` | Moderator session, in a header. No assignment and no ID, because it is always the caller's own account. To ask, the password again |
| Allies who leave | `/api/v1/mod/leaving-allies` | Moderator session, in a header. Only those who share a user with the caller |
| Age of the last backup | `/api/v1/mod/last-backup` | Moderator session, in a header. No assignment, because it is about the server and not about a user. See [Age of the last backup](#age-of-the-last-backup) |
| Operator sign-in | `/api/v1/operator/login` | Name and password of an [operator account](#operator-accounts) |
| Operator | `/api/v1/operator/status`, `/api/v1/operator/moderators`, `/api/v1/operator/moderators/{moderator_id}/sign-in`, `/api/v1/operator/organizations`, `/api/v1/operator/invitations`, `/api/v1/operator/invitations/{invitation_id}`, `/api/v1/operator/logout` | Operator session, as `Authorization: Bearer` only. No other route accepts it |
| Apple profiles | `/api/v1/mdm/profile/{device_id}`, `/api/v1/mdm/enroll-profile/{device_id}` | Moderator session, in a header |
| Apple MDM protocol | `/api/v1/mdm/checkin`, `/api/v1/mdm/connect` | Enrollment secret in the URL, bound to one device and UDID, and `Mdm-Signature` by the identity certificate pinned to the secret. See [Apple MDM](#apple-mdm) |
| DNS | `/dns-query`, `/dns-query/{profile_id}` | None. [Limited per source address](#query-limit). A secret [profile ID](#dns-profiles-of-devices) in the path is the only proof of a device |
| User sign-in | `/api/v1/user/login` | Single-use login code, in the body |
| User sign-out | `/api/v1/user/logout`, `/api/v1/user/logout-all` | User session |
| Whose session it is | `/api/v1/user/session` | User session. Returns only the ID that sign-in returned |
| User | `/api/v1/user/{user_id}/summary`, `/api/v1/user/{user_id}/usage`, `/api/v1/user/{user_id}/time-use`, `/api/v1/user/{user_id}/check-ins` | User session or signed device request |
| User's access requests | `POST /api/v1/user/{user_id}/access-requests` | User session. Not a device request, because a device has `/access-requests`. See [Asking for access](#asking-for-access) |
| User's suggestions | `GET` and `POST /api/v1/user/{user_id}/block-suggestions` | User session. Not a device request, because a person suggests. See [Suggesting what to block](#suggesting-what-to-block) |
| [Holds](#holds) | `GET` and `POST /api/v1/user/{user_id}/holds`, `POST /api/v1/user/{user_id}/holds/private` | User session. Not a device request, because a person decides |
| [Deletion of the user's record](#asking-for-a-deletion) | `GET` and `POST /api/v1/user/{user_id}/deletion`, `POST /api/v1/user/{user_id}/deletion/cancel` | User session. Not a device request, because only the person decides |
| Inviting an ally | `POST /api/v1/user/{user_id}/invitations`, `DELETE /api/v1/user/{user_id}/invitations/{invitation_id}` | User session. Not a device request, because its key does not say who asks. See [A person invites somebody themselves](#a-person-invites-somebody-themselves) |
| Allies who leave | `/api/v1/user/{user_id}/leaving-allies` | User session. Not a device request, because it is for the person. See [Deleting an ally's account](#deleting-an-allys-account) |
| Time by day and week, and own goals | `GET /api/v1/user/{user_id}/trends`, `POST /api/v1/user/{user_id}/goals`, `DELETE /api/v1/user/{user_id}/goals/{goal_id}` | User session. Not a device request, because goals are for the person only. See [Trends and goals](#trends-and-goals) |
| What changed in the user's rules | `/api/v1/user/{user_id}/policy-changes` | User session. Not a device request, for the same reason as the gaps. See [What each version changed](#what-each-version-changed) |
| Copy of the user's record | `POST /api/v1/user/{user_id}/copy`, `GET /api/v1/user/{user_id}/copy/{part}` | User session. Not a device request, because only the person may take a copy. See [A copy of the record](#a-copy-of-the-record) |
| Reviews of the user's weeks | `/api/v1/user/{user_id}/weekly-reviews` | User session. Not a device request, because it is about people. See [Weekly review](#weekly-review) |
| Sites that the user's rules leave out of content analysis | `/api/v1/user/{user_id}/excluded-sites` | User session. Not a device request, because a device has the policy. See [Sites left out of content analysis](#sites-left-out-of-content-analysis) |
| User's gaps | `/api/v1/user/{user_id}/gaps` | User session. Not a device request, because its signature would not cover the page asked for |
| Enrollment | `/api/v1/enroll`, `/api/v1/enroll/complete` | Single-use enrollment token, in the body. [Limited per source address](#device-and-enrollment-limits) |
| Device | `/api/v1/heartbeat`, `/events`, `/journal`, `/policy/latest`, `/grants/active`, `/release/sync`, `/access-requests`, `/solo-exit`, `/category-lists/{sha256}` | Signed device request. [Limited per device](#device-and-enrollment-limits) |

Device routes other than enrollment also have aliases under `/api/v1/device/`. The names match, except
that `/access-requests` becomes `/device/requests`.

### Device and enrollment limits

`authenticate_device_request` checks every signed device request, on the device routes, their aliases and the
user routes a device may call. After the signature it refuses a [released device](#device-states) with 403,
and then counts the request for its device. One device may make 120 such requests a minute
(`DEVICE_REQUEST_LIMIT`), counted together over all routes. Further requests get 429 and are recorded as
`DEVICE_REQUEST_LIMITED`, [once an hour](#repeated-refusals). Other devices keep their own count.

Enrollment allows 30 attempts a minute from one source address (`ENROLL_SOURCE_LIMIT`), counted as DNS queries
are, [with the same caveats](#query-limit). Further attempts get 429.

Bodies have a fixed limit, and a larger one gets 413 before the signature is checked: 2 MiB for a heartbeat,
events or `/journal` (`DEVICE_REPORT_BODY_LIMIT`, which the daemon sizes its batches to fit), and 64 KiB for an enrollment, an
access request or a check-in (`DEVICE_FORM_BODY_LIMIT`). `tests/device_route_limits.rs` checks all of these.

### Enrollments that cannot finish

`device_enroll` refuses what it can before the token is used up, so that the same token works afterwards:

- **Rules that have ended or not begun.** The device would take the token and then refuse the rules. The server looks at
  the latest rules that the device would get, with the same check as the device (`check_policy_validity` in
  `vigil-core`). It answers with 409 and says what the moderator has to do. The first refusal of each user and reason in an
  hour is recorded as `ENROLLMENT_REFUSED`, [with the number of the others](#repeated-refusals).
- **Rules with [`unlisted_sites`](./protocol.md#unlisted-sites)**, unless the request has `"enforces_unlisted_sites": true`.
  The device would refuse the rules and filter almost nothing. Only the Linux daemon sends that. This is answered and recorded like the first case, and holds for `ios` and `macos` too, because MDM alone cannot
  block every site that nobody listed.
- **A request that cannot be read**, such as a wrong `offline_ikm_b64`, gets 400.

These are not refused:

- **A user without rules**, or with none signed by the key that the device will pin. The device enrolls and waits for the
  first rules. Until then it blocks nothing and shows as `degraded`.
- **An enrollment that names `ios` or `macos` as its platform.** A device that only MDM manages never reads the rules, so
  their dates do not matter. A device that names one of them wrongly still checks the rules itself.

Whoever has no usable token is told only what is wrong with the token.

### Where secrets travel

Secrets go in a header or the request body, never in the URL, because proxies, browsers and access logs keep
URLs. The bootstrap token is read only from `X-Bootstrap-Token`, sessions only from `Authorization`, `X-Moderator-Token` or the
`vigil_session` cookie, and enrollment tokens, login codes, recovery codes and passwords only from the JSON body. The one exception is
the [Apple MDM enrollment secret](#apple-mdm), because Apple fixes the shape of the URLs a device calls.

The server repeats none of them in an error, an audit entry or its log. Error messages name a field, never its
value, and the structs that hold a secret do not implement `Debug`, so `tracing` cannot print one by accident.
`tests/secret_handling.rs` checks each secret against every response, the audit log and the captured log.

### Errors

`ApiError` in `api.rs` turns every error into a status and `{"error": "..."}`. Input that breaks a rule of the
database, such as an email address, signing key or ID that is already in use, or a moderator who does not exist, is
answered with a 409 or 404 in plain words. An error of the server itself is a 500 with a general sentence. Its details
go only to the server's log, without user content. `tests/rejected_input.rs` checks both.

### Security headers

`with_security_headers` in `web.rs` runs on every response, errors and unknown paths included. It sends
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and a
`Content-Security-Policy`:

| Response | What the policy allows |
| --- | --- |
| `/`, `/request/{id}`, `/operator`, `/invitation` | Scripts, styles, images, requests and form submissions, all to this server only. No inline script or style |
| `/key-setup`, `/rules-setup`, `/rules-renew`, `/pause-sign`, `/release-sign`, `/holders-sign` | Their own scripts and styles, and no requests or form submissions |
| `/lists` | Its style, and nothing else |
| Everything else | Nothing |

The server does not send `Strict-Transport-Security`, because it speaks plain HTTP. The reverse proxy that ends TLS
has to add it, for example in nginx with `add_header Strict-Transport-Security "max-age=31536000" always;`. The proxy
should leave the other headers as they are, because a second policy makes the first one stricter.

### Key setup page

`/key-setup` lets a moderator, or anybody else who will be one of the
[key holders of a device](./trust-and-keys.md#who-can-release-a-device), create their [signing key](./trust-and-keys.md#moderator-signing-key) in their own
browser, without an account. It shows the key once, offers to copy or print it, puts it in a username and
password form so that a password manager can save it, and then asks for it back. Only when the saved key
matches does the page show the public key, which goes into the registration request.

- **The private key stays in the browser.** The page's content security policy lets it load its own script and
  style and nothing else, so requests and form submissions are blocked. The page stores nothing.
- **The browser asks before the page goes away while it shows a key**, because a key that was not saved is lost. It does
  not ask once the moderator has said that the key is saved. Some browsers on phones may not ask at all.
- **It needs HTTPS**, except on a loopback address. Browsers offer no key functions without it, and someone on the
  network could change the page.
- **Whoever runs the server controls the page** and could change it to keep keys. A moderator who does not trust
  them should use `vigilctl keygen` on their own computer.
- The console has the same address as this page, so a password manager may fill the signing key into the sign-in
  form, above all while it has no password for the console yet. The console and the page for one request take the key out
  of the form and say so. They never send a password that looks like a Vigil key, and the console refuses one as
  a sign-in code or email code too.

### Page for the first rules

`/rules-setup` lets a moderator sign the first rules for somebody without a terminal. It offers the starter profiles
that `vigilctl init-policy` uses and what `vigilctl block-choices` lists, shows exactly what is signed, takes the
[signing key](./trust-and-keys.md#moderator-signing-key) and gives back a file with the signed rules. The moderator
publishes that file in the console under **Publish Signed Rules**, where the page says what the rules do.

- **The key stays in the browser.** The page has the content security policy of the [key setup page](#key-setup-page), so
  it cannot send anything. It also stores nothing, and it needs HTTPS for the same reasons. The profiles,
  the choices and what the server knows about its list of sites are part of the page, because it cannot ask for them. The console links to it with the person's ID after `#`, which a
  browser does not send.
- **Whoever runs the server controls the page** and could change it to keep keys or to sign other rules. A moderator who
  does not trust them should use `vigilctl` on their own computer.
- **The ticked boxes decide what is blocked**, and the rest comes from the profile. What the profile blocks, adult content
  and gambling are ticked at the start. Each box says what it covers, what stays open and where it works, and a ticked one
  what to ask the person first. The boxes that a profile ticks come first. What holds for all of them stands once above them: which
  devices use the list, or that no website of a kind is blocked while the server has none.
- **What a profile says about itself** is the summary in `crates/vigil-core/src/profiles.rs`. A test there fails if the rules deny
  something or set a time that it does not name. It says of the
  [search words and addresses](./platforms.md#search-words-and-addresses-from-the-signed-policy) in which browsers they work.
- **It says when apps close.** For a profile that [closes denied apps](./protocol.md#closing-denied-apps) it says that work which
  is not saved can be lost and that only Linux computers close apps so far, and the summary names [the browsers](./platforms.md#browsers-that-strict-rules-close) that close.
- **It makes version 1 only.** Devices refuse a second version 1. Later versions come from [the page for renewing
  rules](#page-for-renewing-rules) or, if something has to change, from `vigilctl`.
- **The rules name the newest list that the server [fetched](#lists-that-the-server-fetches)**, if it has sites for something
  that the rules block. The page shows for each choice how many sites the list has, who publishes them and how old they are.
  It says that the moderator cannot check there whether each site belongs on the list, or whether the server tells the
  truth about it. If the server has fetched no list, the rules name none, and sites are not blocked by category until a
  version [with a list](#category-lists) is published.
- They apply to all devices of the person, last 90 days, and use the time zone of the browser for blocked hours.

`web/src/starter-rules.ts` writes and signs the rules, and is tested against `build_starter_policy` and `sign_policy` in
`vigil-core` with `crates/vigil-server/testdata/starter_rules_kat.json`.

### Page for renewing rules

`/rules-renew` signs the last rules of a moderator again. They choose the file that they saved, read what is different, and
enter the key. The page has the same content security policy as the one for the first rules: it sends and stores nothing.

- **Only the version, the ID, the dates and the list of sites change.** The new rules last 90 days, and do not begin earlier
  than the old ones. A file with something in it that the page could not write again exactly, such as a very large number, is
  refused.
- **Only the key that signed the old rules can renew them.** The page checks their signature before it signs. So a moderator
  who lost the file can take [the copy on the server](#what-each-version-changed): if the server changed it, the page refuses it.
  If the server gives out an older version that the moderator did sign, the renewed one is not higher than the version in
  force, and devices that have that one refuse it.
- **What is different** from the old list is said for each blocked choice, as the number of sites added and removed. Up to ten
  examples of each are hidden at first, because the names can be explicit. The server compares each list that it keeps
  with the newest one when it makes that (`fetched_list_changes`), and puts the result in the page.
- **An old copy is pointed out.** The page says which version is in the file and from when. It warns if the rules are more than
  90 days old, have ended, or do not say when they were made. It cannot know whether there are newer ones.
- **A separate tick is needed** if a blocked category lost more than a tenth of its sites or has none any more, or if the
  server does not have the old list and cannot compare. The page is a help and no protection: `vigilctl` signs without it.
- If the server has fetched no list, or none with sites for what the rules block, they keep the list that they name. A
  [list of known sites](./protocol.md#unlisted-sites) is never renewed here.

`web/src/renew-rules.ts` makes the rules, and is tested against `vigil-core` with the same file.

### Page for signing a pause

`/pause-sign` signs a [pause](#giving-a-pause) that a moderator chose in the console, or one that [somebody asked for](#answering-an-access-request). It shows what the pause does and exactly
what is signed, takes the reason and the key, and gives back the signed pause, to save as a file or to copy. The moderator chooses the
file or pastes the text in the console or at the request, which check both like a pasted grant.

- **The key stays in the browser.** The page has the content security policy of the [key setup page](#key-setup-page), sends and
  stores nothing, and needs HTTPS. A reason that looks like it has a key in it is removed and never signed, because
  the reason is part of what is signed.
- **Only the signed text can be copied**, never the key. If the browser does not allow it, the page shows the text and selects it
  (`web/src/copy-text.ts`). The pages for a release and for the key holders do the same.
- **Whoever runs the server controls the page** and could change it to keep keys or to sign something else. That matters more
  here, because a pause is signed more often than rules. The console and the page for a request therefore offer the `vigilctl` command as well.
- **The address has IDs only.** The page is opened with the ID of the device, the length, the ID of the moderator and
  the ID of their key after `#`, which a browser does not send. It does remember the address, so the name of the
  device, the name of the person and the reason are not in it. The moderator writes the reason on the page, and the console
  names the device and the person before it sends the pause.
- **It signs a pause and nothing else**, for one device and for 15 minutes, 30 minutes or an hour. An address with
  anything else in it opens no form. The time runs from the signing.
- **It takes only the key of the moderator who is signed in.** The console or the page for a request gives the ID of that key to the page.
- **It opens in a new tab that has no link to the tab that opened it** (`rel="noopener"`), so that no script there can
  reach into the page.

`web/src/sign-pause.ts` makes and signs the pause, and is tested against `sign_grant` in `vigil-core` with
`crates/vigil-server/testdata/pause_kat.json`. `web/src/signing.ts` and `web/src/signing-page.ts` are what the pages for signing
share.

### Page for signing a release

`/release-sign` signs the [release of a device](./trust-and-keys.md#signing-a-release), so that a key holder needs no terminal.
The console opens it from **Release a Device**. Each key holder signs on their own, and hands the signed release to the console, as the saved file or as the copied text.

- **The first key holder** writes the reason on the page and signs a new release.
- **Every other one** saves the waiting release in the console and chooses that file on the page. The page shows its reason,
  until when it can be signed and how many signatures it has, and adds theirs.
- **It says what ends before it asks for the key**, and that nobody can take it back. For a device that
  [only MDM manages](./trust-and-keys.md#devices-that-only-mdm-manages) it says that the device checks nothing: the server counts
  the signatures, and the protection ends only when an ally has the management profile removed.
- **The key stays in the browser**, as on the [page for a pause](#page-for-signing-a-pause): the same content security policy,
  nothing sent or stored, HTTPS only, a new tab without a link to the console's, and a key in the field for the reason is removed.
- **Whoever runs the server controls the page.** It is the same key that the other pages for signing ask for, so a changed
  server gets no chance to take it that those pages do not give already. The console still offers the `vigilctl` commands.
- **The address has IDs only:** those of the device, the person, the key and the waiting release, with the version of the key
  holders and the number of signatures needed. So the page shows no name. The console shows the same IDs beside the names.
- **It refuses** a key other than that of the signed-in moderator, a key that signed already, and a file with another device,
  another release, other key holders, too few signatures, a time that is over, or a text that is not in the canonical form.
  It cannot check the signatures of the others, or notice every change in the text. The console compares the text with the
  release that waits before it sends anything, the server checks the new signature, and the device checks all of them.
- **If something is unknown, the page is not offered**, for example if the device never reported its key holders.

What is signed is what `vigilctl sign-release` signs, with the same three days. `web/src/sign-release.ts` makes it, and is tested
against `vigil-core` with `crates/vigil-server/testdata/release_sign_kat.json`.

### Page for signing a change of the key holders

`/holders-sign` signs a [change of the people who can release a device](./trust-and-keys.md#changing-the-key-holders). The console
opens it from **Change Who Can Release a Device**, where an ally ticks who stays, pastes the public keys of new holders and chooses
how many signatures a release needs. It works like the [page for a release](#page-for-signing-a-release), except for this:

- **It shows the complete new set, with every public key**, and marks which ones stay, are added or are removed. The names in the
  console come from the server, so a signer compares each added key with a copy from its owner.
- **It says before it asks for the key** that earlier releases stop counting, that the key that signs the rules stays the same,
  whether one lost key would lock the device, and whether the device then waits 14 days.
- **The address has public keys too**, those of the present set and of the new one. A file with another set is refused.
- **It checks every signature in the file** with those keys, so it notices a text that was changed after it was signed.
- **The present set is what the server says.** The page cannot check it. The device refuses a change that does not fit its own.

The console names everybody whose signature is missing: enough of the present holders, and each one who is added. An added holder
signs in with their own account, finds the change in the same list and signs it there. The console does not offer a change that
[could not be completed](./trust-and-keys.md#changing-the-key-holders) because an added key belongs to nobody who may act for the
user. If it cannot know whether an ally may act or only read, it says so. It calls a change in force only once the device reports
exactly that set. For a device that only MDM manages it offers none, because nothing there takes a change.

`web/src/sign-holders.ts` makes what `vigilctl sign-key-holders` makes, and is tested against `vigil-core` with
`crates/vigil-server/testdata/holders_sign_kat.json`, which also has changes that `vigil-core` refuses.

### Organizations

An organization owns moderators, users, devices, policies, alert channels and audit entries. Each of those tables has
an `organization_id`. A server starts with one organization, `org_default`, which has everything from before the
upgrade too. It has no name until a moderator gives it one, and the console does not mention it before that.

- **An assignment never crosses two organizations.** Triggers refuse it in the database, and refuse to move a
  moderator, user, device, policy or channel to another organization. A query that goes through
  `moderator_assignments` is therefore limited to the caller's organization.
- **Rows take their organization from their owner:** a user from the moderator who adds them, a device or policy from
  its user, and a channel from its moderator. A trigger refuses a row that says otherwise.
- **An ID from another organization gets the answer for one that does not exist.** Routes look a device up with
  `find_device` in `api.rs`, and check requests, release requests and MDM enrollments with `is_own_user`.
- **A key of another organization shows as never proven**, also when a device names it as one that can release it.
- **A user's email address is unique in an organization.** The same person can be a user of two, and neither learns
  of the other.

These are still shared by the whole server:

- a moderator's email address and signing key, because sign-in has no organization to ask for. Whoever registers one
  that is in use learns that it is
- the IDs of policies, grants and MDM commands, which a client chooses. Publishing one that is in use is refused
- the UDID of an Apple device. One that is enrolled for a device cannot be enrolled for another
- the answer to a device request with a bad signature, which says whether the device exists. Its ID is random
- the limit on codes sent to one email address, which protects the inbox
- [the age of the last backup](#age-of-the-last-backup), the alert when backups stop, and the operator's metrics
- [operator accounts](#operator-accounts). Moderators of every organization see that one was created or removed

#### Adding an organization

An [operator](#operator-accounts) adds one at `/operator`, or with `vigilctl organization create`. Both use
`POST /api/v1/operator/organizations` with a `display_name`. The answer has the `id`, and in `invitation` an
[invitation](#inviting-a-moderator) for the first moderator of the organization: the same `id`, `secret`, `expires_at` and `public_address`
that the route for invitations returns. It is made in the same transaction, and everything that holds for an invitation holds for it.
An operator [invites the others](#inviting-a-moderator) with the ID of the organization, and also the first one if the link was lost or
has expired. The ID is not shown to an operator again, so it has to be saved.

No route lists organizations or deletes one.

#### Showing and naming an organization

`GET /api/v1/mod/organization` returns the `id` and `display_name` of the caller's own organization. The name is null
for `org_default` while nobody has named it. Any moderator can change the name for all of them with `PATCH` and
`{"display_name": …}`: 1 to 100 characters on one line. Two organizations can have the same name, so that a refusal does
not say that there is another. The console shows the name under **Your Account**, with the ID for an [invitation](#inviting-a-moderator), and `vigilctl organization show`
and `rename` do the same from a terminal.

All moderators of an organization see `ORGANIZATION_CREATED` and `ORGANIZATION_RENAMED` in the audit log. Neither has
the name in it.

`tests/organization_isolation.rs` calls every moderator route that takes an ID with one of another organization. A new
route of that kind belongs in its list.

### Moderator sessions

Sign-in returns a random token that lasts 24 hours, or until the session is [ended](#ending-sessions). It is
accepted as a bearer token or in `X-Moderator-Token`, and in the `vigil_session` cookie
[where that is enough](#where-the-cookie-is-enough).

Every list holds only what concerns the moderator who asks. `/mod/users` lists the users assigned to them, each with
their role, and `/mod/audit` is [scoped the same way](#who-sees-which-entries). Any moderator can register another, who joins
the same [organization](#organizations).

The console sends the bearer token and does not use the cookie. User sessions have no cookie. The cookie is
always set with `HttpOnly`, `Secure`, `SameSite=Strict` and `Path=/`, also on a loopback address. A client
that relies on it therefore needs HTTPS, and one that sends the token in a header does not. No flag changes
this.

#### Where the cookie is enough

**A route that changes something or creates a credential needs the token in a header**, whatever its method. A
browser adds a cookie to a request by itself, but a page has to know the token to put it in a header.
`SameSite=Strict` keeps the cookie out of requests that another site starts, but not out of those from a
sibling subdomain. `authenticate_moderator` in `api.rs` applies the rule, and a new route gets it unless it
calls `authenticate_moderator_to_read`.

Two `GET` routes call that and accept the cookie alone: `/api/v1/mod/users` and `/api/v1/mod/alerts/channels`. They
change nothing, write no audit entry and create no credential. The server allows no cross-origin access, so another
page can cause such a request but not read the answer. A route that shows a user's record
[records the view](#who-opened-a-record), so it needs the header. Otherwise another page could make it look as if a
moderator had opened the record.

Both Apple profile routes are also `GET` but need the header: one creates an enrollment secret, and both write
to the audit log. A plain link in a browser therefore cannot download a profile.

#### Ending sessions

| Route | Ends |
| --- | --- |
| `POST /api/v1/mod/logout` | The moderator session that the request was made with |
| `POST /api/v1/mod/logout-all` | Every session of that moderator |
| `POST /api/v1/mod/password` | Every session of that moderator, except the one that the request was made with |
| `POST /api/v1/mod/recover/key`, `/recover/code` | Every session of the recovered account |
| `POST /api/v1/user/logout` | The user session that the request was made with |
| `POST /api/v1/user/logout-all` | Every session of that user |

The server deletes the sessions, so the next request with one gets a 401. The answer has the number in
`sessions_ended`, and the audit log gets an entry. The moderator sign-out routes also
tell the browser to drop the cookie. The console has both controls in both views.

The console keeps a user's session token but not their ID. When the page loads, it asks `GET /api/v1/user/session`
whose session it is and loads that summary, also when a link names another user. After a 401 it drops the token and
clears the summary.

A session holds no permissions. Every request looks up the moderator's current role, so a moderator who
becomes a `viewer`, or has no assignment, stays signed in and at once has only
[what that role allows](#roles-and-routes). A moderator can [delete their own account](#deleting-an-allys-account). An operator can
[turn off the sign-in](#turning-off-a-moderators-sign-in), which ends the sessions. Otherwise nobody can end another person's sessions, unless they recover the account. A change of a moderator's role [ends some of a user's](#what-outlasts-a-role).

#### Passwords

A new password needs at least 15 characters, the minimum that NIST SP 800-63B-4 sets
where a password is the only factor. It must not be the account's email address. There are no other rules.
The server answers 400 otherwise. The rule does not apply at sign-in, so accounts from before it keep
working. The first operator chooses a password with [the setup token](./trust-and-keys.md#setting-up-a-new-server), and a
moderator with [an invitation](#inviting-a-moderator). For an operator, the name takes the place of the email address.

##### Changing a password

`POST /api/v1/mod/password` takes `current_password` and `new_password` from a signed-in moderator. A wrong current
password is a 403, because a 401 means that the session has ended. It counts as a
[failed sign-in](#sign-in-attempts), so a stolen session gives no further guesses. The change cancels an open recovery
code and every challenge that was issued before it, and [ends unused codes](#unused-codes-end-with-a-change-of-the-sign-in).

##### A forgotten password

A recovery sets a new password, ends every session of the account and [every unused code](#unused-codes-end-with-a-change-of-the-sign-in), and gives no session. It cannot sign anything and
does not touch the signing key or what devices pinned. There are two proofs:

| Proof | How | Lasts |
| --- | --- | --- |
| The signing key | `POST /mod/recover/challenge` returns [a challenge](./protocol.md#recovery-challenge) for an email address. `vigilctl sign-recovery` signs it, and `POST /mod/recover/key` takes the challenge, the signature and the new password | 10 minutes, once |
| A code from the operator | `vigil-server create-recovery-code` prints it, and `POST /mod/recover/code` takes the email address, the code and the new password | From 24 hours after its alerts to 3 days after it was made, once. A newer code replaces it |

- **The server stores no challenge**, because anyone can ask for one. It recognizes its own by a code made with a key
  that is only in memory, so a restart ends every open challenge.
- **A code starts to work 24 hours after the alerts about it were handed over for delivery.** That does not mean that
  they arrived. The command stores the code, and the running server sends the alerts at its next sweep. Until the wait is
  over, the right code gets a 409.
- **Ten failed attempts for one account in a five-minute window** make further ones a 429, for both proofs together.
  Sign-in has a counter of its own. As there, somebody who keeps failing on purpose can delay the owner.
- **Refusals for an existing account are in the audit log** as `MODERATOR_RECOVERY_FAILED` and
  `MODERATOR_RECOVERY_LIMITED`, at most once per account and window. Those of a password change are
  `MODERATOR_PASSWORD_CHANGE_FAILED` and `MODERATOR_PASSWORD_CHANGE_LIMITED`, and those of [the deletion of an account](#deleting-an-allys-account)
  `ALLY_DELETION_PASSWORD_FAILED` and `ALLY_DELETION_PASSWORD_LIMITED`. An address without an account gets
  the same answers.

##### Unused codes end with a change of the sign-in

When a moderator changes their password, recovers their account or has their sign-in [turned off](#turning-off-a-moderators-sign-in), what they
handed out and nobody has used ends in the same transaction. `end_unused_codes` in `src/db/unused_codes.rs` does it for all of them.

| Handed out by the moderator | What happens |
| --- | --- |
| Unused login code | Deleted. It gets a 401 |
| Unused enrollment token | Deleted. It gets a 404 that says so |
| Apple MDM profile that no device enrolled with | [Refused with 403](#apple-mdm) |
| Used code, token or profile, and what it opened: the session of a person, an enrolled device | Stays |
| Unused [invitation to help a person](#an-ally-invites-another-one) | Deleted. It gets a 401 |
| Codes, tokens, profiles and invitations from other moderators | Stay |
| Code to confirm an email address for alerts | Stays, because only a session of the same moderator can use it |
| Offline code | Cannot be ended. The device checks it [without the server](./protocol.md#offline-codes) |
| Grant, policy, release or review | Stays. It is signed with the key and not with the session |
| Alert channel, assignment, new account, MDM command that waits | Stays, because it is a change that was made and not something to use later. The log has it |

The [setup token](./trust-and-keys.md#setting-up-a-new-server) comes from whoever runs the server, and codes for a hidden hold from the person, so they are not among these.

The entry in the log has the number of them in `unused_codes_ended`, without saying which. Turning the sign-in on again does not bring them back. The routes that hand
one out ask for the session again in the transaction that stores it, so none is left over from the same moment.

##### Who is told

Each password change, recovery and recovery code

- is in the audit log as `MODERATOR_PASSWORD_CHANGED`, `MODERATOR_RECOVERED` or `MODERATOR_RECOVERY_CODE_CREATED`,
  for that moderator and everybody who shares a user with them
- sends a `MODERATOR_SIGN_IN_CHANGED` alert to the channels of the same people, at `HIGH_TAMPER` if a code is involved
  and at `WARN` otherwise. An alert that a crash prevented goes out at the next sweep, and one that a channel did not take is
  [sent again](#alerts-that-are-sent-again) without the name of the moderator
- is among the latest ten in `sign_in_changes` on the dashboard, and in `moderator_sign_in_changes` in the summary of
  each user of that moderator. The console shows both. Users have no alert channels, so they see it when they open
  their summary

What this does not stop is in [trust-and-keys.md](./trust-and-keys.md#recovering-a-moderators-sign-in).

#### Asking for access

A grant is signed for one device, so every request names one. A device asks for itself. A user asks from the console
for a website with `device_id`, `domain`, `requested_ttl_s` and `user_reason`, and the session alone decides who is asking. A device
of someone else gets the same 404 as one that does not exist, and a released device gets a 409. The domain has to be a
full host name, and is stored as the scope `domain:<name>`. With `include_subdomains` the request is for the whole site:
a leading `www.` is dropped and the scope is `domain:*.<name>`, which covers the name itself too.

A request for everything under a name where anybody can have a site gets a 422, also when a device sends it, and the
form then offers the exact name. `is_shared_domain` in `vigil-core` knows country suffixes such as `co.uk` and the
hosting domains in `data/shared-domains.toml`. That list is not complete, so the ally still has to look at the name.

**For time in an app** the user sends `app` instead of `domain`. A body with both, with neither, or with `app` and
`include_subdomains` is a 400. The server takes only an app that the latest policy of that device blocks, limits, puts
under a curfew or warns about, and any other is a 422, because an approval would change nothing. The scope is
`app:<ID>`. `apps_to_ask_for` in the summary has these apps for each enrolled device, with what the rules do about each:
`blocked` for `apps.deny`, `limited` for a strict limit or a curfew, and `warned` for a soft limit. `closes_denied` says
whether that policy has [`apps.close_denied`](./protocol.md#closing-denied-apps). `apps` is `null` if
there is no policy or the server cannot read it. `apps_to_ask_for` in `crates/vigil-core/src/app_requests.rs` decides.

- **The user sees which apps close before the first one does.** Under **Apps That Vigil Closes** the console lists, for each Linux
  computer, the apps in `apps.deny` of rules with `closes_denied`, and says that work which is not saved can be lost. It also says
  whether the computer reported that it can close apps under these rules.
- **A grant names one app, never a category.** For a rule about a category, the list has the apps of that category in
  which the device has reported time. One that was never used, or that the device sorts into no category, is missing.
- **The form says whether the device enforces the rule**, from its latest reports about
  [app limits](./protocol.md#whether-app-limits-are-enforced) and [blocked apps](./protocol.md#blocked-apps). Without a
  report about the current policy it says that this is unknown.
- **An approval for an app lifts no limit on time on websites.** The form says so.

**A device reads how its requests stand** with a signed `GET /access-requests` (alias `/device/requests`). It gets its own latest 20,
also those that its user sent from the console: `id`, `requested_scope`, `requested_ttl_s`, `status`, `grant_id`,
`approved_until` and `created_at`. It gets neither the reason nor who answered. None of this is signed, so a device never opens
anything because of it. The read makes no audit entry, like that of the policy.

`submit` in `access_requests.rs` handles all kinds alike: the reason has 1 to 2,000 characters, the scope at most 300,
the time is at most 30 days, neither text may hold [binary data](../no-image-data.md), and the reason no signing key. One user may send 10 requests
an hour, counted together over the console and all their devices. Each one alerts the moderators and writes
`ACCESS_REQUEST_SUBMITTED` with the user as the actor. The entry has the device and the length of time, not the scope or
the reason.

The user reads the state of their latest 25 requests in the summary, each with its grant and
[whether the device has it](#whether-the-device-has-the-grant). There is no other route for it. If the ally approved
another scope or a shorter time than was asked for, the console says what was approved. A scope that the server cannot
read is shown as unknown. An approval [for one use](#approvals-for-one-use) says so.

#### Suggesting what to block

A user can ask for more blocking in the console: one of the choices in `data/block-choices.toml`, with a note if they want.
`block_suggestions.rs` keeps this apart from access requests, with its own table, IDs and routes, so that no route or
client that resolves access requests can take a suggestion for one. **A suggestion can only ask for more, and neither it
nor its answer changes a policy.** The moderator adds the choice with `vigilctl` and signs the policy.

- `POST /api/v1/user/{user_id}/block-suggestions` takes `choice_id` and an optional `note`. Any other field is a 400, and
  so is a name that is not the ID of a choice, a note of more than 500 characters, or
  [binary data](../no-image-data.md) in it. A choice that waits for an answer already is a 409, and so is a sixth
  open suggestion. One user may send 10 an hour.
- `GET` on the same path returns the latest 25, open ones first. `GET /api/v1/mod/users/{user_id}/block-suggestions`
  gives every assigned moderator the same list.
- `POST /api/v1/mod/users/{user_id}/block-suggestions/{id}/answer` takes `{"status": "done"}`, or
  `{"status": "declined", "reason": "…"}`. A reason is required and has the limits of the note. A second answer is a 409.
  The server does not check that a policy blocks the choice: "done" is what the moderator says.
- The audit log has `BLOCK_SUGGESTED`, `BLOCK_SUGGESTION_ANSWERED` and `USER_BLOCK_SUGGESTIONS_VIEWED`, with the ID and
  the status, and never the choice, the note or the reason.
- **No alert is sent.** A moderator sees a suggestion when they open the console.
- The rows are not encrypted, like check-ins (#38).

#### Answering an access request

`/api/v1/mod/requests/{id}/resolve` denies a request, or approves it together with a grant that the moderator signed.
It refuses an approval without a grant, and a grant that is for another device, is signed with another key, breaks
[the grant limits](#lifetimes-a-moderator-can-choose) or has expired. The grant is stored and the request marked as
approved in one transaction with the audit entry, after checking again that the moderator may still act for the
user, so a request that was already answered stores no grant, and one grant approves one request. A trigger refuses
any change to an access request once it has been answered.
**The server does not compare the scope of the grant with the request**, because the request is free text. The console
does. When a whole site was asked for, it also accepts a grant for one name of that site.

The console shows the `vigilctl sign-grant` command for a request, and a box for the grant that it prints. It leaves
characters out of the reason that a shell or a terminal could act on, and shows no command if the scope has any. Before
it sends a pasted grant it checks that it fits the device and scope of the request and has not expired. It refuses
text that looks like a private key without sending or repeating it. It does not approve a request to unenroll.

For a pause of 15 minutes, 30 minutes or an hour it first offers [the page that signs a pause](#page-for-signing-a-pause) and a
field for the file that it saves, with a box to paste the text instead. The command is folded, for whoever has their key elsewhere or does not trust the
page. The content of a file is put in that box, which is the only thing that is checked and sent, so the later of the two counts. A
private key is taken out of it at once. The cards for a pause, a release and the key holders work the same way (`takeFile` in `web/src/approve-panel.ts`).

Every action loads the dashboard again. A grant that was pasted and not sent yet stays while its request waits, and so do a
pasted signature for a release or a change of who can release, the reason for declining a suggestion and a new name for a device
(`web/src/kept-work.ts`). They are only in the memory of the page and go when the session ends. Text that looks like a private key is not kept.

#### Giving a pause

Under **Pause a Device** a moderator gives a pause of 15 minutes, 30 minutes or an hour without a request. They sign it on
[a page that cannot send their key](#page-for-signing-a-pause) and choose the file that it saved or paste what it copied, or they run the command
shown and paste what it prints. The console checks either one as it does for a request, and sends it to
`POST /api/v1/mod/devices/{id}/grants`. Before that it asks for a confirmation, which has the end of the signed pause and
the minutes left. It warns if a device may hear of it too late. The running approvals list only answered requests. The
[device itself](#what-runs-on-a-device) shows every pause that runs, and it counts in the
[time under pauses](#pauses-and-travel-windows).

#### The page for one request

`/request/{id}` shows one access request on a page made for a phone. The alert for a request links to it if the operator
set `--public-address`.

- **The link gives no access.** It holds only the request ID. The page asks for a sign-in, or uses the session that the
  console has in this browser, and then gets the request from `GET /api/v1/mod/requests/{id}`. A session lasts as long
  as any other.
- **A request of somebody else's user looks like one that does not exist.** Both get the same 404. Without a session both
  get the same 401. Opening a request counts as [a view of the record](#who-opened-a-record).
- **It shows** who asks, on which device, for what, for how long and why, and marks a whole site differently from a single
  name. After an answer it shows what the grant allowed and until when, which can be less than was asked,
  and [whether the device has it](#whether-the-device-has-the-grant).
- **Answering is the same as in the console**, with the same route. Deny needs a confirmation. Approve needs a grant that
  was signed with `vigilctl` on a computer and pasted into the page, or for a pause the file or the text from
  [the page that signs one](#page-for-signing-a-pause). The page for the request takes and stores no key, and asks
  `GET /api/v1/mod/key-checks` only for the ID of the moderator's own. A phone cannot approve a site yet (#270).
- A `viewer` can read the request and gets no buttons.

#### Whether the device has the grant

The page for one request says what became of an approved grant, and the console says it for each approval that still
runs. The user sees the same states in other words under each of their approved requests. All of them rest on what the device did with its own [signed requests](./protocol.md#device-request-signing).

| Shown | What the server recorded |
| --- | --- |
| Not yet | Nothing, and the grant still runs. The page adds when the device last checked in |
| Unknown | Nothing, and the grant has ended |
| Fetched | The device fetched its grants while this one was among them, and did not report that it refused it |
| Refused | The device reported the grant as [not applied](./protocol.md#grants) |

- **The first time counts**, because a device fetches its running grants at every heartbeat. It is logged as
  `GRANT_FETCHED`.
- **Fetched is not a proof that the grant works.** The answer can be lost on its way, and then the device asks again
  at its next heartbeat. A refusal arrives with the heartbeat after the fetch.
- **An older daemon does not say which grant it refused** if it could not verify the signature. Such a grant stays
  "Fetched", and the refusal is only among the events.
- A device that fetched a grant before the server was updated to record this is shown from its next heartbeat on, if the
  grant still runs then.

#### Approvals for one use

A moderator can sign a grant for [one use](./protocol.md#single-use-grants). The page for one request, the list of
running approvals and the user's own requests say so beside the end time. `one_use` in `granted` is `true` only for a site
or an app, because one use of anything else lasts until the grant ends. The server reads it from the signed payload each
time, and it is `null`, shown as unknown, if that cannot be read.

The console also says whether it was used, from what the device [reports](./protocol.md#uses-of-grants) with its
heartbeats. Only the Linux daemon and the Android app send that, so for other devices it is unknown.

| Shown | When |
| --- | --- |
| Not used yet | The device named the approval as not used, and it still runs |
| Not used | The device said so in a heartbeat after the approval ended |
| Used | The device reported the use. That is never taken back, and a later report can only make its end earlier |
| Unknown | Anything else, such as an older device, or one that has not reported since the approval ended |

- **The user sees when the use ends or ended** (`use_ends_at` in their summary), and that their allies do not see it.
- **Allies get only the day on which it ends** (`use_ends_day`), as a UTC day. No answer to a moderator has the time. One who
  looks often can still tell roughly when the state changed.
- **A day after the use ended, the server forgets the time** and keeps the day.
- There is no alert, no audit entry and no event, because those are kept for good and have an exact time.
- A report counts only from the device that the approval is for.

The form in which a moderator pastes a grant tells them
that it is for one use, and what that means, before they send it.

#### Console errors

`web/src/failure-messages.ts` picks what the console says about a failed request, from what the person was doing and
the status. The `error` text of an answer goes only to the browser console, without long random strings, and not at
all for sign-in, sign-in codes and offline codes. When a change got no answer, the console says that the result is not
known.

#### Console forms

Password managers can save and fill the moderator sign-in, update it when the password is changed or recovered, and save the password of a moderator who is being registered. A
signing key that they fill in there is [taken out](#key-setup-page). The forms that change a password, set a new one or ask for the
deletion of the account show the email address of that account in a read-only field, so that a password manager can tell its entry from the
one of the signing key. The address is not sent with them. For a signed-in moderator it is `moderator_email` on `/api/v1/mod/dashboard`, which is
always the caller's own. The page drops it at sign-out. The field for a signature or recovery code takes only
text of that shape. Anything else is cleared and not sent, because it could be the signing key. The user's sign-in code is marked
as a one-time code, and device IDs, challenges and user IDs ask not to be remembered. The console itself never
takes a signing key (`/key-setup`, `/rules-setup`, `/rules-renew`, `/pause-sign`, `/release-sign` and `/holders-sign` do), a bootstrap token or the password or token of an alert channel. It sets up email from the server's account, and ntfy
with a random topic that the page makes, shows once and drops when the session ends. The settings for a Linux computer
hold an enrollment token. The link that saves them as a file is made in the page, so the server gets no request for it.
They are hidden when the session ends and when the
token expires. Every form is `method="post"`, so if the script
does not run, what was typed goes into the request body and not into the address, and the server answers 405.
The moderator sign-in form is removed from the page while a session is active, not only hidden, because Firefox offers
to save the password when the form is removed; the detached password field is cleared immediately afterwards, and an
empty form returns in the same place as soon as any request of the session is answered with 401 or another tab signs
out. Every end of a session, signing out included, empties its forms and takes away the codes, links and passcodes that were made in it, on the user
view too. An answer that comes after the session ended is not shown. Only the notes to a person stay, for the same moderator, and another one does not get to see them. On the user view, the one-time sign-in code form and manual user-ID
lookup are hidden and cleared while a user session is active, and return when the session ends.

#### What the console shows

Times are in the time zone of the browser, with the UTC timestamp in the title. Devices and users are named where
the console has the name, with the ID after it. Protection tiers, device states, event severities, check-in moods and
moderator roles are shown as plain-English badges (with the protocol code in the title), and event kinds and access
request scopes name the action before the raw identifier. The dashboard's event list shows an event's metadata as
labelled fields. No key is left out, and metadata that the fields cannot repeat exactly is also shown as it was stored.

`browser_coverage` on `/api/v1/mod/dashboard` and in a user's summary is the latest
[report about browsers](./protocol.md#browsers) of each device, read from `tamper_events`. A device that never sent one is
left out, and `not_covered` is `null` when the report cannot be read. `category_coverage` is the same for the
[report about denied categories](./protocol.md#denied-categories), with a `report` that is `null` when it cannot be read.
`limit_enforcement` is the same for the
[report about enforcing app limits](./protocol.md#whether-app-limits-are-enforced). For each device the console shows
"Enforced", "Only measured" or "Unknown". It is unknown if there is no report, if the report cannot be read or is about another
version of the policy, and if a device that reported "Enforced" is missing now. No client sends these reports yet, so
every real device shows "Unknown".
`app_blocks` is the same for the [report about blocked apps](./protocol.md#blocked-apps), and the console shows it for Android
phones: "Blocked", "None now", "Not blocked" or "Unknown". It is unknown for the same reasons, and for every phone that is missing.
`unnamed_connections` is the same for the [report about connections without a site name](./protocol.md#connections-to-addresses-without-a-name),
and the console shows it for Linux and Android. It is the number of the last report, with "At least" before it if the device did not count
all the time, or "Unknown": if there is no report, if the device could not count, and if it is missing now. It alerts nobody.

Each entry in `users` on `/api/v1/mod/dashboard` carries the caller's assignment `role`. When that role is `viewer`,
the console shows the read-only badge and disables ally check-in, sign-in code, request-resolution and offline-code
controls that would be refused with 403.

The open view is in the address as `?tab=mod` or `?tab=user`, so Back, Forward and bookmarks work. The page never
adds a user ID, a code or a token to its address, and it drops a `user_id` that was there when the view changes.

#### Sign-in attempts

- **An address without an account gets the same answers.** The server checks the password against the hash
  of a random one, so the work is the same too. At most two passwords are checked at a time.
- **Ten failed attempts for one email address in a five-minute window** make every further attempt a 429
  until the window ends, including one with the right password. A successful sign-in does not count. The
  counters are in memory, so a restart clears them.
- **The counters take a fixed 256 KiB**, whatever number of addresses is tried. A random hash assigns each
  address to one of 65,536 counters, and none is ever dropped to make room, so trying other addresses does not
  give an account new attempts. Two addresses can share a counter, which only makes the limit stricter.
  Limiting accounts at random would take hundreds of thousands of failed attempts in one window, and an attempt
  counts only when its turn for a password check comes.
- **The limit is per account only.** Behind the reverse proxy every request comes from the proxy, and no
  setting says that a proxy is in front, so the server ignores `X-Forwarded-For`. Someone who keeps failing
  on purpose can therefore keep the owner of an account from signing in while they continue. Sessions that
  already exist and alerts are not affected.
- **Refusals for an existing account are in the audit log**, as `MODERATOR_LOGIN_FAILED` and
  `MODERATOR_LOGIN_LIMITED`, each at most once per account and window. Attempts for other addresses are not
  recorded.

User login codes and the bootstrap token have no limit. They are random and too long to guess.

#### Roles and routes

Handlers for one user or device then check the moderator's assignment to that user. What each role may
do is decided in one place, `ensure_moderator_signing_role` in `api.rs`:

| Assignment | Routes |
| --- | --- |
| Any role, including `viewer` | Read [one access request](#the-page-for-one-request), the digest, usage, the week of time use, gaps, check-ins, suggestions of what to block, who holds passcodes, [who else is assigned](#who-is-there-for-a-user), [whether protection works](#whether-protection-works), when each key was last proven, a device and its release key holders, and an MDM device with its command queue. Say that they [have seen an exit](#what-the-allies-are-told), unless they [wait for approval](#a-person-invites-somebody-themselves). The dashboard, device, request, event and quorum lists include that user. A `viewer` gets [fewer fields](#fields-withheld-from-a-viewer) |
| `primary`, `backup` or `quorum_cosigner` | Everything above, and: change assignments, create enrollment tokens and login codes, publish policies, upload [category lists](#category-lists), issue grants, open and sign [releases and changes of the key holders](./trust-and-keys.md#release), resolve access requests, generate offline codes, post check-ins, answer suggestions of what to block, generate Apple profiles, queue MDM commands, [record a held passcode](#held-passcodes) |
| None | None of the above. A route for one user or device returns 403, the one for a single access request 404, and the lists leave that user out |

The moderator who creates a user always becomes its `primary`, in the same transaction. A request that
still sends the former `auto_assign_primary` option has it ignored.

`POST /api/v1/mod/assignments` adds an assignment or changes the role of an existing one. It enforces the
[assignment rules](./trust-and-keys.md#assignment-rules), and returns 403 when the caller may not make
the change and 409 when it would leave nobody who may act for the user. No route removes an assignment,
and no route can assign a moderator to a user who has none with an acting role.

`POST /api/v1/mod/policies` returns 403 for a policy that names a device of another user, and 400 for one
whose [app limits](./protocol.md#app-limits) or
[sites left out of content analysis](./protocol.md#sites-that-content-analysis-leaves-out) are outside the bounds or
whose `categories.list_bundle_sha256` is not a SHA-256 digest. This route and the next also return 400 for a policy whose
[`unlisted_sites`](./protocol.md#unlisted-sites) is outside its bounds, and for one whose version is
[far above the last](./protocol.md#anti-rollback).

`POST /api/v1/mod/policies/compare` says what a new policy loosens and tightens, for a moderator who may publish it. It
stores nothing. The body is `{"policy": {…}}`, without the signature, so that the server cannot use a policy that
its moderator has not published. The answer has one comparison for each latest policy among the user's devices,
because a policy for all devices with a higher version also replaces the ones for a single device. It names the devices that
did not report using that latest policy, those that keep it because the new version is not higher, and those that take
policies from another moderator's key. `has_category_list` says whether the server has the [list](#category-lists) that the
policy names for its denied categories. If so, the console publishes the rules without asking for that file. It shows what a stored policy says, so it counts as a view of the record. The console names the server as the source; `vigilctl compare-policies` does the same without it.

#### The list of known sites comes first

`POST /api/v1/mod/policies` answers 409 if a policy names a list of known sites that nobody uploaded for this user. The
name is in `unlisted_sites.list_sha256`, or in `safesearch.known_sites_sha256` for
[hiding pictures](./protocol.md#hiding-pictures-on-unknown-sites). Upload the list first, as the console does.

#### Rules that block unlisted sites

`POST /api/v1/mod/policies` answers 409, and names the devices, if a policy with
[`unlisted_sites`](./protocol.md#unlisted-sites) would reach a device that is not known to enforce it. Such a device would
refuse the policy and keep the older one. Released devices, closed setups and devices that take another moderator's key do
not count. A policy for a user without devices is stored, because a device that cannot enforce it is
[refused when it enrolls](#enrollments-that-cannot-finish).

A device is known to enforce the section if it said so when it enrolled, or if it enrolled as `linux` and an accepted
heartbeat came from a release after 0.2.0. Both are what the device says about itself. A build between releases has the
number of the last one, so a device that was updated to such a build, and enrolled before, has to enroll again.

`unlisted_sites` on `/api/v1/mod/dashboard` and in a user's summary has an entry for each device that was neither released
nor closed:

| Field | Meaning |
| --- | --- |
| `enforces` | Whether the device is known to enforce the section |
| `rules` | `null` if the latest rules for the device do not have it. Otherwise their version, `mode` and `starts_at` |
| `rules.in_use` | Whether the last heartbeat named the digest of exactly these rules. `null` if it named none. Text that is no digest is not stored |
| `rules.list_uploaded_at` | When the list of known sites was uploaded. `null` if the server does not have it |
| `hidden_pictures` | `null` if the latest rules do not [hide pictures on unknown sites](./protocol.md#hiding-pictures-on-unknown-sites). Otherwise their version, `in_use` and `list_uploaded_at` as above, and `names_list`, which is whether they name a list of known sites |
| `rules_unreadable` | Whether the server could not read the latest rules |

The console shows "Blocked", "Learning", "Older rules" or "Unknown" from it. It cannot say "Blocked" for a device that is
missing. For pictures it shows "Hidden" only if every browser in the [last report](./protocol.md#browsers) said that it
follows the rule. A browser that said nothing is unknown, and so is a device without such a report. Whoever runs the server can read the approved sites, which are in `domains.allow`. `vigilctl sign-policy` and
the console say so before the policy is signed and published.

#### Who is there for a user

`GET /api/v1/mod/users/{user_id}/moderators` returns the ID, name and role of everyone who is assigned to the user, and in
`awaits_approval` whether [the user brought them and nobody has approved them yet](#a-person-invites-somebody-themselves). The
console shows it beside the form that gives somebody a role. It has no email addresses.

#### Whether protection works

`GET /api/v1/mod/readiness` answers, for each device of the caller's users, the questions that come up after an
enrollment. It leaves out released devices and [closed setups](#closing-a-setup-that-never-finished).

| Field | Meaning |
| --- | --- |
| `heartbeat_received` | Whether a signed heartbeat has ever arrived |
| `policy` | `active` if the last heartbeat named the latest version of the rules, which the device does only after it checked their signature. Otherwise `outdated`, `not_in_force` if those rules have ended or not begun, `none` if there are no rules that the device takes, or `unknown` |
| `dns_answering` | What the last heartbeat said about the DNS filter. `null` if that is not known |
| `deadman_state` | The [state](#device-states) of the device |
| `ready` | `true` only if all four are good, and nobody [left the device alone](#what-the-allies-see). Unknown is not good |

All of this is what the device reports. It does not show which sites are blocked. The console asks again every 15 seconds
while a device is not ready, the page is visible and it was loaded less than about 30 minutes ago. Each answer counts as a
view of the record. The answer does not have pauses. The console takes them from `running_pauses` in the dashboard, and says that
blocking is paused, or that this is unknown, instead of that protection is working.

#### Rules to renew

`rules_to_renew` on `/api/v1/mod/dashboard` has the rules that the ally should sign again. It looks at the latest rules that
each device takes, or for somebody without a device at those for all devices. The `reason` is the first that fits:

| Reason | When |
| --- | --- |
| `unreadable` | This server cannot read when they end |
| `ended` | They have ended. Devices keep them, and no new device can join |
| `ends_soon` | They end within 30 days |
| `newer_list` | They were published 30 days ago or earlier, and the server [made a newer list](#lists-that-the-server-fetches) than the one they name |

So an ally who renews is asked about a newer list once a month at most. Nothing is said about a list that an ally made
themselves, because the server cannot know whether its own is better. `viewer` is not asked. The console shows this under
the action items, with a link to the [page for renewing](#page-for-renewing-rules). No alert is sent.

#### Sites left out of content analysis

`src/excluded_sites.rs` shows and checks
[`local_ai.excluded_sites`](./protocol.md#sites-that-content-analysis-leaves-out). It also shows whether the policy asks for
[findings](./protocol.md#content-findings), as `reports_findings`. That is null if the server cannot read the policy. It changes no
policy.

- `GET /api/v1/user/{user_id}/excluded-sites` shows a user both, and
  `GET /api/v1/mod/users/{user_id}/excluded-sites` gives every assigned moderator the same, as a view of the record. The
  answer has an entry for each latest policy among the user's devices, and names the devices that did not report using it.
  `sites` is `null` if the policy cannot be read. A user has 30 requests a minute, and each writes
  `USER_EXCLUDED_SITES_VIEWED`.
- `POST /api/v1/mod/excluded-sites/check` with `{"sites": […]}` answers for each site with the entry that a policy needs, or
  with `not_a_website` or `shared_domain`. Any moderator may ask, because it is about no user. Nothing is stored or logged.

#### What each version changed

`GET /api/v1/user/{user_id}/policy-changes` shows a user what every published version of their policy loosened and
tightened. `GET /api/v1/mod/users/{user_id}/policy-changes` gives every assigned moderator the same list, as a view of the
record. Both use the comparison that `vigil-core` also makes before publishing. `src/policy_history.rs` has the rules:

- **Each version is compared with the one that the same devices had from the same key** when it was published. A policy for
  all devices also replaces one for a single device, so the devices can have different ones to compare with.
- **What cannot be compared is reported as such**, and never as a version without changes: the first version of a key,
  a policy that cannot be read or is too long, and a setting that this server does not know. Of such a setting the answer has
  the name and not the value.
- A version that a device does not use, because it had a higher one already, is `not_used`. Devices that pinned another key
  are listed apart.
- The answer has when each version was published, begins and ends, and the name of the moderator whose key signed it. It also
  has `interrupts`, [the prompts](./protocol.md#prompts-on-a-blocked-page) as they were signed, if the version sets any, and
  `exit_wait_days`, [the wait before leaving alone](./protocol.md#wait-before-leaving-alone), in the same way. So
  they show up for the first version too, which has nothing to compare with. It has
  10 versions, newest first. `?before=` lists older ones, so that later versions cannot hide an earlier change.
- A user has 30 requests a minute, and each writes `USER_POLICY_CHANGES_VIEWED`.
- `GET /api/v1/mod/users/{user_id}/policies/{policy_id}/signed` gives an assigned moderator one version as it was signed:
  the stored text and signature, unchanged. It counts as a view of the record. A policy of another user is a 404, like one that
  does not exist. The console offers it for the newest version of each signer, to a moderator who lost their own file and wants
  to [renew the rules](#page-for-renewing-rules).

The server makes the comparison and does not check the signatures again, so the page is only as honest as the server.

**The moderators get an alert at `WARN`** when a new version loosens something for at least one enrolled device
(`RULES_LOOSENED`), or when the server cannot tell (`RULES_MAY_BE_LOOSENED`). `src/policy_alert.rs` reads the version back
after it was stored and compares it with the same code as the list:

- "Cannot tell" includes a change whose effect is unclear, such as another category list. So a renewal that also brings a
  new list sends an alert, and one that changes only the dates does not.
- Rules that only tighten, the first ones of a key, and a version that no device uses send none.
- The alert has who published the version, how many settings it loosens and for which devices, as IDs. It does not say which
  settings.
- Publishing neither waits for the comparison nor fails with it. If the server stops before it is done, no alert is sent, and the list
  still shows the change.

#### Key check-up routes

`src/key_checks.rs` has the routes of a [key check-up](./trust-and-keys.md#key-check-ups). Each needs a moderator's
session in a header.

| Route | Does |
| --- | --- |
| `GET /api/v1/mod/key-checks` | Says when the caller's own key was last proven |
| `POST /api/v1/mod/key-checks` | Makes a challenge for the caller. An earlier one stops working. At most 10 an hour |
| `POST /api/v1/mod/key-checks/answer` | Takes `{"signature": "…"}` for the open challenge and uses it up. 400 for a wrong signature, 409 if none is open or it has expired |
| `GET /api/v1/mod/users/{user_id}/key-checks` | Lists the keys that the user depends on. Any assignment to the user will do, and it counts as a view of their devices |

The list also has `requests`, those of the last 30 days to release a device (`unenroll`) or to change who can
(`change_key_holders`). The `state` of each is `waiting`, `signed` or `not_signed`. For a release it can also be `released`,
or `lapsed` if enough people signed it and the device would not accept it any more, or somebody [left alone](#what-the-allies-see) on it. The reason that somebody typed is left out.

The user gets the same list as `key_checks` in their summary. A key's `state` is `never_checked`, `overdue` or `proven`.
`unknown_device_ids` names the devices that did not report their key holders.

#### Category lists

`POST /api/v1/mod/users/{user_id}/category-lists` stores a compiled list for the devices of one user. The body is the file
that `vigilctl` wrote, up to 64 MiB.

- **The server does not choose a list and is not trusted with it.** A device asks for the digest in its signed policy and
  checks what it gets.
- **Only names of sites and categories are accepted.** `parse` and `check_names` in `vigil-core` refuse a file with anything
  else in it, such as an image. The list is stored in the clear, like the policy that names its categories.
- The answer has the digest, the number of entries and the categories. A list that is stored already is a 200 and changes
  nothing. A new one is a 201 and writes `CATEGORY_LIST_UPLOADED` to the audit log.
- **Old lists are removed** with each new one: all but the two newest and those that a policy in force names, for its
  denied categories or as its [list of known sites](./protocol.md#unlisted-sites).
- `GET /api/v1/category-lists/{sha256}` gives a device the list if it was uploaded for the device's user or if the server
  [fetched](#lists-that-the-server-fetches) it, and otherwise a 404.

#### Lists that the server fetches

The server fetches the sources in `data/list-sources.toml` itself and compiles all of them into one list for everybody.
Every server does that (`FETCH_LISTS_BY_DEFAULT` in `list_fetch.rs`), also one that is upgraded, unless it is started with
`--fetch-lists false`. Then it contacts none of them. A list that it has already stays, and is not renewed. Only the program has
this default, so the tests and the demo fetch nothing. The [page for the first
rules](#page-for-the-first-rules) puts its digest in the rules, and any enrolled device can get the list under that digest.
Later rules name a newer list only if somebody signs that, on the [page for renewing](#page-for-renewing-rules) or with
`vigilctl`: no device takes a list without a signature.

- **Once a week for each source**, and after a day if that failed. A server that never made a list waits only 5 minutes
  after the first failure of a source, and twice as long after each further one, up to a day. A restart changes neither
  the count nor the wait. With a list the server looks once an hour at what is due, and without one when the next try is
  due, but at most once a minute. The operator's page says after which time each failed source is tried again. Only over HTTPS, from the addresses in that file, and by
  the [rules for alerts](#where-alerts-may-go) about public addresses. `--allow-alert-destination` makes no exception
  here. No redirect is followed, a text has at most 32 MB, and a download at most five minutes.
- **A bad answer never replaces a good list.** That is an error, a text that fails the checks of `vigilctl fetch-lists`, or
  one with less than half of the sites of the last. The last good text stays in use with its own date, the other
  sources are still renewed, and the operator sees the problem. The server goes on, also if it never got a list.
- **If no new list can be made**, the one from before stays, for all categories. That can happen after an upgrade, if a stored
  text fails a new check. The operator's page says so, and that text is fetched again after that wait.
- **What is kept:** the newest list, those that a policy in force names, and those replaced in the last two weeks, so that
  rules signed for them can still be published. Each stays with its original texts, which takes about 28 MB for a list.
- **Memory:** one text is in memory at a time. On 2026-12-28, a release build that fetched and compiled all sources used at
  most 108 MB, and still 102 MB five seconds later. With `--fetch-lists false` it used at most 31 MB.
- **Licences:** some lists are under the GPL. The page `/lists` has the licence, the credits and the original texts of every
  list that is kept.
- **Checking the server:** `/lists/compiled/{sha256}` gives anybody the compiled list, and `vigilctl compare-lists` says how
  it differs from one that the ally [made themselves](../self-hosting.md#check-the-servers-list).
- **Privacy:** the publishers see the address of the server, and nothing about a user.

#### Who opened a record

Each route that shows a moderator a user's record calls `record_view` in `api.rs` after reading the data. It adds a
row to `record_views` for the moderator, the user, the UTC day and the kind: `overview` (the dashboard), `digest`,
`usage`, `time_use`, `gaps`, `events`, `devices`, `requests`, `check_ins`, `held_passcodes`, `audit`, `policy` or `block_suggestions`. A route that
lists several users records a view of every assigned one, because it shows all of them.

- **The first view of a kind on a day also writes `RECORD_VIEWED`** to the audit log, in the same transaction, so there
  are at most 13 entries a day for each moderator and user.
- **If the view cannot be recorded, the server returns an error and not the data.**
- **The user's summary has `moderator_views`:** for each assigned moderator the name, the start of the latest day with a
  view, and on how many of the last seven days there was one. It has no times and no kinds, because a time would show the
  user when nobody is looking. The day is null when no view was recorded, also when the last one was before the server
  recorded them.
- **It shows that something was opened, not that it was read.** Alerts, and reading the database file or a backup, are not
  views.

`tests/moderator_roles.rs` calls every route that reads, taken from the source, and checks that it records the view.

#### Fields withheld from a viewer

A `viewer` sees that a release request or an MDM command exists, its state and its timestamps, but not
signed or secret contents. The fields are left out of the response, not set to null, because null already
means that nobody signed or no response has arrived.

| Route | Left out for a `viewer` |
| --- | --- |
| `GET /api/v1/mod/quorum` | `envelope`, and `grant_payload_jcs` and `signature_b64` in each approval |
| `GET /api/v1/mod/mdm/devices/{udid}` | `payload_plist` and `response_plist` in each command, and the enrollment's `push_magic` and `push_token_b64` |

The quorum list applies the role that the caller holds for each entry's user.

#### Alert channel ownership

Alert channels belong to a moderator, not to a user, so assignments do not matter.
`GET /api/v1/mod/alerts/channels` lists the caller's own. `PUT` without an `id` creates a channel, and the
server chooses its ID. `PUT` with an `id` updates one of the caller's own channels. Any other ID returns 404,
whether it is unknown or belongs to another moderator. There is no route that deletes a channel. Set
`enabled` to false instead.

No route returns the settings, because they hold the destination and its credentials. Each entry has
`id`, `moderator_id`, `kind`, `min_severity`, `enabled`, `destination` and `status`. `destination` is the scheme
and host that alerts go to, such as `https://ntfy.example.org` or `smtps://mail.example.org`, without the port,
path, query or user name. To change any setting, save the channel again with its `id` and the whole new `config`.

`PATCH /api/v1/mod/alerts/channels/{id}` changes `min_severity`, `enabled` or both of one of the caller's own channels,
and leaves everything else as it is. It needs no `config`, so it works without the credentials, and an `unusable`
channel can be turned off with it.

`POST /api/v1/mod/alerts/channels/{id}/test` sends a `CHANNEL_TEST` alert to one of the caller's own channels, whatever
its severity setting is, and answers `{"delivered": true}` or `false`. `true` means that the service behind the channel
accepted the alert, not that somebody saw it. A channel that is off answers 409. A moderator can send 10 tests an hour.

Each channel has a `status`. `unusable` means that its stored settings cannot be decrypted or read, so it gets
no alerts, and its `destination` is null. After [lost keys were replaced](./trust-and-keys.md#lost-keys) that is
every channel. Saving the channel again with its `id` repairs it. `ready` says nothing about whether the
destination answers.

Saving checks the settings as well as the destination. A base URL may not have a query, and no URL a fragment.
The server adds the ntfy topic, the Matrix room ID and its own path to the base URL as percent-encoded path
segments, so none of them can change the host, path or query. An ntfy topic is 1 to 64 letters, digits, `-` or
`_`. A Matrix room ID starts with `!`. The Signal sender is an E.164 number, and each recipient is printable ASCII
without spaces. Mail addresses have to parse, and the port may not be 0. A bearer or access token is printable
ASCII without spaces, so it cannot add a header.

### User sessions

An assigned moderator other than a `viewer` creates a login code
(`POST /api/v1/mod/users/{user_id}/login-code`), valid for 15 minutes. The user exchanges it for a
session that lasts 30 days, or until the user [ends it](#ending-sessions).

The summary and check-in routes accept either that session or a signed request from one of the user's
own enrolled devices. Another user's ID returns 403, and an unenrolled device is refused. They are
limited per user to 30 summary requests a minute and 10 check-ins an hour, and both write to the audit
log. A device can also send [a request to get in touch](./protocol.md#asking-an-ally-to-get-in-touch), which has a fixed text and the
time of asking. It counts towards the 10 an hour. The list of check-ins then has `asked_at` beside `created_at`, and the console
shows both if it arrived five minutes late or more. The gaps route accepts only the session, has a limit of 30 requests a minute and writes to the audit log
too. The [access request](#asking-for-access) and [suggestion](#suggesting-what-to-block) routes accept only the session as well.

### A copy of the record

A person can save everything that the server has about them and their devices (#654). The console makes two files: a page to
read, without scripts, and JSON for programs. The server only sends rows, because it could no longer make the
files once records are encrypted (#38).

1. `POST /api/v1/user/{user_id}/copy` writes `RECORD_COPY_STARTED` to the audit log and answers with the names of the parts,
   what a copy leaves out and why, and how many private notes each ally wrote. Ten an hour.
2. `GET /api/v1/user/{user_id}/copy/{part}` answers with up to 1000 rows and `next`, which the next request sends as `after`.
   600 a minute. **Without a copy in the log in the last hour it answers 409**, so no page is sent that the log
   does not know of.

- **Only the person's own session opens it.** An ally has no such route, and the operator has no command. That would be a new
  way to read across people. No alert is sent.
- **Every column is in the copy or has a reason why not.** `PARTS` and `LEFT_OUT` in `src/db/record_copy.rs` name them all, and a
  unit test fails for a new column that is in neither.
- **Left out** are secrets of every kind, also as hashes, the addresses and alert channels of allies, and the text of private notes.
- **What cannot be read is named.** `could_not_be_read` in a row lists its fields. A part that fails is marked as
  not complete in both files, and the console says so.
- **What was deleted because of its age is named with its date**, in the part `deleted_on_schedule`. It comes last, so that it is
  right for the rows before it. If the server does not know, it says so.
- **Visits and reviews by allies have a day and no time**, also in the log entries, as on [the person's page](#who-opened-a-record).
- **A copy never tells of a hidden hold.** An ally makes the sign-in codes, so an ally may read the copy. Entries with an action
  that begins with `HIDDEN_` are left out, also those about [goals](#trends-and-goals), and so are the numbers of entries, which would have gaps. Every copy has the
  same sentence that a hold or a law may keep data for longer. `tests/record_copy.rs` compares the answers with and without one.

### Operator accounts

Whoever runs the server can have an account that shows how the server is doing. It is not a moderator account, and nobody
who has one of those gets it. **The first one of a new server** is created with [its setup token](./trust-and-keys.md#setting-up-a-new-server), at
`/operator`. A command on the machine itself creates every other one, also the first on a server that has moderators already:

```sh
vigil-server create-operator --db vigil.db --name robin --password-file operator-password
```

It writes a random password to a new file that only its owner can read, says where the file is, and stores the hash. The
password is not printed, because the output of a command can end up in a log that is kept. If the file exists or cannot be
written, no account is created, and without an account no file stays. Delete the file after signing in. A lost password cannot be changed: run `remove-operator`, which also
ends the sessions and the [open invitations](#inviting-a-moderator) from that account, and create the account again. The server can keep running for both.

The operator signs in at `/operator`. `GET /api/v1/operator/status` returns the server's version, start and time, whether [deleting on
schedule](#what-is-deleted-on-schedule) works, the
[check states](#health-and-metrics), the time of the last sweep, the size of the database, the counts of delivered, failed,
dropped and waiting alerts, the [age of the last backup](#age-of-the-last-backup), the state of [the list of deleted records and accounts](#the-list-for-backups), for each [list of sites that the server
fetches](#lists-that-the-server-fetches) when that last worked and why not since, and in `apple_push` whether a [push
certificate](#waking-a-device-with-a-push) was named, its topic, when it ends, whether it is `valid`, `expires_soon` (within 30
days) or `expired`, and the counts of accepted, failed and rejected pushes since the start. What is not known is null or
`unknown`. It names no user, device or moderator and does not count them. Free disk space is not in it.
Only [the list of moderators](#turning-off-a-moderators-sign-in) names anybody.

- **Accounts and sessions have their own tables.** The code that checks a moderator's, a user's or a device's credentials
  never looks there, and the other way round. `tests/operator_accounts.rs` takes every API route from the source and
  checks that an operator's session gets the same answer as an invented one. `tests/moderator_roles.rs` does so
  with a complete body for each moderator route.
- **An account belongs to the whole server** and to no [organization](#organizations). It shows nothing about one, not
  even its name or how many there are, and a new field must not either. The list of moderators has those of all
  organizations and does not say which belong together.
- **One person can have both accounts**, as in a household. They are two sign-ins with two passwords, and neither session opens anything of the
  other. The page says so when it asks for the first moderator.
- **An operator can [add an organization](#adding-an-organization)**, and gets the invitation for its first moderator. Whoever
  makes an [invitation](#inviting-a-moderator) could use it themselves. That gives them an account that helps nobody, and
  the link would then not work for the person it was meant for.
- **A session lasts 12 hours** and counts only in the `Authorization` header. Signing out ends all sessions of the account.
- **Failed sign-ins are limited** per name, like those of [moderators](#moderator-sessions).
- **Moderators can see that an account was created or removed** (`OPERATOR_CREATED`, `OPERATOR_REMOVED`), because these
  audit entries have no target. The actor is `vigil-server` if a command did it, and the account itself if it was created with the setup token. The entries for signing in and out are about the operator and are shown to no moderator.

**An operator has no access to records through Vigil. This does not mean that they cannot read them.** Whoever controls
the machine can [open the database](./private-data.md). An account is therefore useful for somebody who looks after the
server without being a moderator, and no protection from whoever can run commands on it. The rest of the role is
planned in #39.

### Inviting a moderator

An operator adds moderators, also the first of a server or an organization. A primary ally can also [invite somebody for one person](#an-ally-invites-another-one), and so can [that person](#a-person-invites-somebody-themselves).
The operator does it at `/operator`, under **Invite a moderator**, and sends the link to the person. The invited person opens it, and chooses their own password
and [signing key](./trust-and-keys.md#moderator-signing-key). Nobody else ever knows them. The new moderator sees nobody's record until
somebody [gives them a role](./trust-and-keys.md#assignment-rules).

| Route | What it does |
| --- | --- |
| `POST /api/v1/operator/invitations` | Makes an invitation. `organization_id` is optional, and without it the person joins `org_default`. Returns `id`, `secret`, `expires_at` and `public_address`, the start of the link if `--public-address` is set. |
| `GET /api/v1/operator/invitations` | The open ones of operators: `id`, `created_at` and `expires_at`. No secret, and not which organization |
| `DELETE /api/v1/operator/invitations/{invitation_id}` | Takes one back. 404 if it is not open |
| `POST /api/v1/invitations/accept` | For the invited person: `secret`, `email`, `display_name`, `password` and `signing_pk_b64`. Returns the `moderator_id`, in `has_role` whether an ally or a person made the invitation, and in `awaits_approval` whether [a person did](#a-person-invites-somebody-themselves) |

**The link is `https://vigil.example.org/invitation#invitation=<secret>`.** A browser never sends what is after the `#`, so the secret is in no
server log, proxy or referrer. The page takes it out of the address at once, keeps it only in memory and sends it in the body of one request. The server
stores only a hash.

The part after the `#` has the form of a query string, `name=value` joined with `&`. The page reads `invitation`, ignores every other name, and never
sends one. So there is room for a second secret that the server must not get, which #38 needs to hand over a key: it can be `&key=<second secret>`.

**An invitation ends** when it is used, after 7 days, when an operator takes it back, or when the operator who made it is removed with
`remove-operator`. That is also how a lost password is replaced. Signing out does not end it.

- **A secret that is unknown, used, taken back or expired gets the same 401**, before anything else in the request is looked at. The page then says that the link
  does not work.
- **Attempts are limited** to 10 in 5 minutes for each secret, like sign-ins for each email address. A wrong secret cannot be found by guessing.
- **An address or a key that has an account already gets a 409** that does not say which of the two it was. Only somebody with an open invitation can
  see it. The invitation stays open.
- **Accepting is one transaction.** Of two people who use a link at the same moment, one gets an account.
- **Whoever opens the link first can use it.** The operator should send it in a way that only the person can read. `MODERATOR_REGISTERED` and
  `MODERATOR_INVITATION_USED` show that it was used.

The log has `MODERATOR_INVITED`, `MODERATOR_INVITATION_TAKEN_BACK` and `MODERATOR_INVITATION_USED` with the ID of the invitation. Every moderator of that
organization sees them, and nobody in another one. `OPERATOR_REMOVED` has the number of invitations that ended with the account.

**Without an operator account only an ally or a person can invite somebody.** Whoever has the machine makes one with [`create-operator`](#operator-accounts).

#### An ally invites another one

A primary ally of a person invites somebody who is to help this person too, in the console under **Other Moderators**. The link, the page, the limits and
the 401 are the same. The difference is that accepting also gives the role, for this person and for nobody else, in the same transaction.

| Route | What it does |
| --- | --- |
| `POST /api/v1/mod/users/{user_id}/invitations` | `role` and `invited_name`, which the ally types. Returns the same as the route for an operator. 409 while a [deletion of the record](#deleting-a-record) waits |
| `GET /api/v1/mod/users/{user_id}/invitations` | The open ones for this person, of all their primary allies: `id`, `invited_name`, `role`, the name of the ally in `invited_by`, `created_at` and `expires_at`. `invited_by` is null for one [that the person made](#a-person-invites-somebody-themselves) |
| `DELETE /api/v1/mod/users/{user_id}/invitations/{invitation_id}` | Takes one back, and returns its `id`. 404 if it is not open |

- **Only a primary ally of the person** makes, sees and takes back these. Every other role gets a 403. A primary can give [every role](./trust-and-keys.md#assignment-rules),
  so an invitation can have every one.
- **All of it is looked up again when the link is used.** The ally still has to be a primary of the person, their sign-in has to be on, and nobody may have
  asked to delete the record. If one of these changes, or the ally [changes their password](#unused-codes-end-with-a-change-of-the-sign-in), the invitation is also
  deleted, so it does not come back later.
- **The person sees it** on their page, under **Who Helps You**: whom an ally invited, as what and until when, and then the new ally with the day on which they
  accepted. As with [giving a role](./trust-and-keys.md#assignment-rules), nobody asks the person first.
- **An operator does not see it.** It is not in their list, and taking it back gets the 404 of an unknown one. They do see the new account among the moderators,
  as they see every other, and not whom it helps.
- **It is for a new account only.** Somebody who has an account signs in and gets a role by their ID. The ally types no email address and is
  told nothing about one. An ally who opens their own link could try addresses and see which get the 409. So all invitations of one ally together allow 20
  attempts to create an account in a day.
- **The log** has the same three actions, about the person, and `MODERATOR_ASSIGNED` for the role. It has the role and never the name. The name is deleted with the invitation,
  and is in the [copy of the record](#a-copy-of-the-record) while that is open.

#### A person invites somebody themselves

A person does it on their page, under **Who Helps You**. The link, the page, the 401 and the week are the same. **Whoever comes can watch, and nothing else
until a primary ally of the person approves them.** A release always needs somebody other than the person, and the server cannot tell
whether an account belongs to somebody else or to the person under another email address.

| Route | What it does |
| --- | --- |
| `POST /api/v1/user/{user_id}/invitations` | `invited_name` and nothing else. There is no role to choose, and a body with one is refused. Returns the same as the route for an operator. 409 while a [deletion of the record](#deleting-a-record) waits, if no primary ally can sign in, or if three are open or waiting |
| `DELETE /api/v1/user/{user_id}/invitations/{invitation_id}` | Takes one back that the person made, and returns its `id`. 404 for any other |

Until the approval:

- The new ally has the role `viewer` and a row in `unapproved_allies`. Every check for an acting role therefore refuses them as it refuses every viewer: rules,
  pauses, releases, codes, enrollment tokens and MDM commands. A device pins the key of whoever made its enrollment token, and
  the server names only the keys of acting allies as key holders, so **no device comes to trust their key**. A trigger refuses to give them an acting role in any other way.
- What every role may do, and what counts allies of any role, asks for the row as well. They cannot say that they [have seen an exit](#what-the-allies-are-told),
  they do not count in `allies_told`, and another ally cannot [delete their account](#deleting-an-allys-account) because this one is there. They cannot add a
  person or rename the organization, which otherwise needs no role.
- They see the record as a viewer does, and get the same alerts. That begins when they accept, and an approval does not change it.
- It has no end. Without an approval they only watch, for as long as it takes.

The approval:

- **A primary ally of the person approves** by giving them a role with `POST /api/v1/mod/assignments`, as for anybody else. The role can also be `viewer`: they
  then go on watching and no longer wait. Everyone else gets a 403, also an ally with another acting role.
- **The other allies are told** when somebody comes, with `ALLY_AWAITS_APPROVAL` on every channel that is switched on, whatever its `min_severity` is. It names nobody, and
  asks them to talk to both before they approve. Another one who waits is not told. The console shows primary allies who waits, and the open invitations.
- **The log** has `MODERATOR_INVITED`, `MODERATOR_INVITATION_TAKEN_BACK` and `MODERATOR_ASSIGNED` with the person as the one who did it, `MODERATOR_INVITATION_USED` with the new
  account, and `MODERATOR_APPROVED` with the ally.

**The invitation ends** when it is used, after 7 days, or when the person or a primary ally takes it back, and with everything that ends the access or the
record of the person:

- The session in which they made it ends: they sign out, here or everywhere, it expires, or it came from a login code of an ally who loses the acting role. The row
  refers to the session, so whatever deletes the session deletes the invitation.
- Somebody asks to delete the record.
- No primary ally who can sign in is left. It works again if one comes back before it expires.

**The first ally** of a person does not come this way. Nobody could approve them, and if the first one counted at once, a person could be their own ally. A person without a primary ally who can sign in gets a
409. Whoever has the machine gives them one with [`assign-primary`](./trust-and-keys.md#a-user-without-a-moderator).

**Limits.** A person can make 10 a day. Open ones and allies who wait are at most three together, so that nobody can fill the list that a primary ally has to look at. All links of a
person together allow 20 attempts to create an account in a day, as those of an ally do.

**What a person gains with a second account of their own.** No approval, no release and no code. They learn what a viewer learns: their own record, and what their allies see and are told of
it. They can also ask a primary ally to approve it. Nothing in Vigil shows that two accounts belong to one human, so the ally has to know who it is.
No route takes an assignment away, so an ally whom nobody approves goes on watching.

### Turning off a moderator's sign-in

For an account that somebody else may use, or a moderator who left. The operator does it at `/operator`, under **Moderators**.

| Route | What it does |
| --- | --- |
| `GET /api/v1/operator/moderators` | Every account that is not [closed](#deleting-an-allys-account): `moderator_id`, `display_name`, `email` and `sign_in_on`. Never whom the moderator helps, nor how many people that are |
| `PUT /api/v1/operator/moderators/{moderator_id}/sign-in` | `sign_in_on` turns it off or on. An unknown account and a closed one get the same 404. If it is like that already, nothing happens. At most 20 requests an hour for each account |

While it is off:

- every session of the moderator has ended, and so has an open [recovery code](#a-forgotten-password) and [every unused code](#unused-codes-end-with-a-change-of-the-sign-in) from them,
- the right password gets a 403 and a wrong one the usual 401, so only somebody with the password learns of it. A recovery with the signing key gets a
  403 too, and `create-recovery-code` refuses. The log has `MODERATOR_LOGIN_WHILE_OFF` and `MODERATOR_RECOVERY_WHILE_OFF`,
- a sign-in, a recovery or a change of the password that runs at the same moment stores nothing. A trigger refuses a session on its own,
- **nothing changes on a device, and alerts still go to the moderator.** Roles, keys, signatures that were given, holds, passcodes and channels stay.

**What only this moderator could do waits.** Nobody approves in their place, and nothing is loosened because they are away. If they were the last one
who may act for a person, a request stays open or expires, and a release stays without their signature. The page says so before it is turned off, and does
not say whether it is so, because that would tell the operator something about the people.

- **They do not count as somebody who is left.** Another ally cannot give up [the last acting role](./trust-and-keys.md#assignment-rules) or
  [delete their account](#deleting-an-allys-account) if only moderators who cannot sign in would remain.
- **A deletion that waits goes on**, of a record or of this moderator's own account. They cannot cancel that one now, and the operator can.
- **`assign-primary` does not help**, because the person still has a moderator who may act.

**Turned on again**, the old password works. Sessions, codes, tokens and challenges from before do not.

**Everybody concerned is told in the same transaction**, so if that fails, the sign-in stays as it was:

| Who | How |
| --- | --- |
| The moderator | `OWN_SIGN_IN_TURNED_OFF` or `OWN_SIGN_IN_TURNED_ON` on every channel that is switched on, whatever its `min_severity` is, and an email |
| The other moderators of the people they help | `ALLY_SIGN_IN_TURNED_OFF` or `ALLY_SIGN_IN_TURNED_ON` in the same way, and in `sign_in_changes` on the dashboard |
| The people they help | In `moderator_sign_in_changes` in their summary, and an email |

- **The messages name nobody.** The console does. A sign-in that is still off stays at the top of both lists.
- **They are [sent again](#alerts-that-are-sent-again)** to a channel that did not take them. The emails need a [mail account](#email-from-the-servers-account) and are only in memory, so a stop
  of the server loses them.
- **The log** has `MODERATOR_SIGN_IN_TURNED_OFF` and `MODERATOR_SIGN_IN_TURNED_ON` with the ID of the operator, for the same moderators, and keeps them as long as the record.

This does not hold against an operator who [changes the server or its database](./trust-and-keys.md#recovering-a-moderators-sign-in). A backup from before
the change does not have it.

### What outlasts a role

Whatever a moderator issued for a user is checked against their role again when it is used. If they are now
a `viewer`, or have no assignment:

| Issued earlier | What happens |
| --- | --- |
| Unused enrollment token | Refused with 409. The token is not used up |
| Unused login code | Cancelled. It gets a 401, like an expired one |
| User session that a login code from them opened | Ended. The user signs in again with a code from a moderator who may act |
| Unused Apple MDM profile | [Refused with 403](#apple-mdm). The secret is not used up. A device that enrolled with it earlier stays enrolled |
| Signature on a release or a change of the key holders | [It does not count](./trust-and-keys.md#signing-a-release). A request that is open stays open, and an approved one that now lacks a signature is not relayed |
| MDM command not delivered yet | Marked `cancelled` when the device next connects, with an `MDM_COMMAND_NOT_DELIVERED` audit entry. The commands behind it are delivered |
| Unexpired grant | Not relayed, and neither counted as a travel window nor as the cause of a gap. [A device that already holds it is not affected](./trust-and-keys.md#grants-from-a-former-moderator) |
| Held passcode record | Stays, and says that the holder may no longer act. A primary moderator has to [hand it over](#held-passcodes) |
| Enrolled device | Stays enrolled. [The moderators are asked to check it](#who-enrolled-a-device) |
| Published policy, completed release, user session that another moderator's code opened | Unchanged |

The login codes and sessions are deleted in the transaction that changes the role, and stay gone if the moderator gets
an acting role back. The audit log gets one `USER_ACCESS_FROM_CODES_ENDED` entry with both numbers, if there was
anything to end. A code that is redeemed at the same moment either is refused or opens a session that the change ends.
Apart from these and a cancelled MDM command, nothing is deleted or marked, so what has not expired counts again with
the role.

**A session of which nobody knows whose code opened it ends too**, when any moderator loses the role for that user.
Schema version 4 stores the moderator. For older sessions the upgrade takes it from the code that was used in the
same second, and leaves it unknown if two moderators' codes were. Somebody can always make a new code, because
[the last moderator who may act](./trust-and-keys.md#assignment-rules) cannot give up that role.

### Held passcodes

A moderator can hold a passcode that the user must not know. [The guide](../held-passcodes.md) describes the
flow in the console. The passcode is created in the moderator's browser. The server has no route, column or log
line for it, and the two `POST` routes refuse any request body with 400.

All paths are under `/api/v1/mod`. `{kind}` is `screen_time_passcode` for an `ios` device, or
`administrator_password` for a `windows`, `macos` or `linux` one.

| Route | Who | Effect |
| --- | --- | --- |
| `GET /users/{user_id}/held-passcodes` | Any assigned moderator | The current records, and who can take over. That second list is empty for a `viewer` |
| `POST /devices/{id}/held-passcodes/{kind}` | The holder, the named successor, or any acting moderator if there is no record | Records that the caller holds a new passcode from now on, and ends the earlier record |
| `POST /devices/{id}/held-passcodes/{kind}/confirm` | The holder | Records that they still have it |
| `PUT /devices/{id}/held-passcodes/{kind}/handover` | The holder or a `primary` | Names the successor in `to_moderator_id`. Naming the holder withdraws it |
| `DELETE /devices/{id}/held-passcodes/{kind}` | The holder or a `primary` | Ends the record |

- **The routes that change something need an acting role.** A `viewer` gets a 403.
- **The holder stays on record until the successor has set a new passcode.** Nobody else can record over them (409).
- **The server cannot check any of this.** A record is what a moderator said, not proof that a passcode is set.
- **Audit entries** are `HELD_PASSCODE_RECORDED`, `_CONFIRMED`, `_HANDOVER_SET`, `_ENDED` and `_REMINDER_SENT`, and
  `HELD_PASSCODE_CHANGE_REFUSED` when an acting moderator tries something that the rules above do not allow.
- **Reminders** go out with the dead-man's-switch sweep. When the holder has not confirmed for 180 days, the server
  sends a `HELD_PASSCODE_CHECK_DUE` alert at `WARN`, and another every 30 days until they do. As with every alert, it
  goes to all moderators assigned to the user. A released device causes none.

### Editing time limits and prompts

The console edits `apps.limits` (`web/src/limits-editor.ts`, `limit-rules.ts`), the
[prompts on a blocked page](./protocol.md#prompts-on-a-blocked-page) (`prompts-editor.ts`, `prompt-rules.ts`) and the
[wait before leaving alone](./protocol.md#wait-before-leaving-alone) (`exit-wait-editor.ts`, `exit-wait.ts`). Each has a form of
its own, and none has a route of its own. `rules-file.ts` does what they share:

- **The rules come from the moderator's own computer**, as the latest signed file. A server that somebody took over could
  put other rules into the stored copy, and the moderator would sign them, because nothing here checks the signature. So the
  console offers that copy only for [renewing](#page-for-renewing-rules), and says there that it is not for these forms.
- **Only the limits, the prompts or the wait, `policy_version` and `policy_id` change.** Settings that the console does not know stay,
  in the policy, in a limit and in `interrupts`. Rules that the console cannot write back byte for byte are refused, and so
  are rules with limits, prompts or a wait that it cannot read. A prompt that it does not know is shown with its name, and the form
  stays closed. It never starts from empty rules.
- **"As usual" takes `interrupts` out.** The form cannot choose a prompt that is gentler than the one before. It writes
  `words` and `adult_pages` only where they are not what applies without them, and words that it does not know are shown with
  their name, with the form closed.
- **Default solo-exit settings take the fields out.** The form lets an ally allow or disable leaving alone
  (`solo_exit_enabled`), set a wait from 14 to 365 days (`exit_wait_days`), and opt into leaving without the server
  (`solo_exit_without_server`), and says that nobody can leave alone yet.
- **It offers no file to sign before the server has compared the new rules**, and none if a newer policy is in force on every
  device or if no device takes policies from this moderator's key.
- **The key stays out of it.** The moderator signs with `vigilctl sign-policy --replaces`, which compares again on their
  own computer, and publishes the result as before. `vigilctl` leaves out settings that it does not know, and warns.

### Lifetimes a moderator can choose

| Item | Default | Maximum |
| --- | --- | --- |
| Enrollment token (`ttl_secs`) | 30 minutes | 24 hours |
| Request for a release or a change of the key holders (`ttl_secs`) | 24 hours | 7 days |
| The signed release or change itself | 3 days with `vigilctl` | 14 days, which the device checks too |

A longer one is refused with 400. The limits apply when the item is created, so one that an earlier version
created with a longer lifetime keeps it. The lifetime of a login code cannot be chosen.

The signer chooses the validity window of a grant. The server refuses one with 400 if the time from
`not_before` to `expires_at` is above the maximum for its scope:

| Grant scope | Maximum | Why |
| --- | --- | --- |
| `pause_filtering`, `captive_portal_bypass` | 24 hours | The longest pause an offline code gives |
| `travel_window` | 7 days | It delays the dead-man's switch, so a longer trip needs another decision |
| `allow_domain`, `allow_app` | 30 days | An exception needed for longer belongs in the policy |

It also refuses a grant whose `not_before` is more than 7 days ahead. Both rules are defined in
`crates/vigil-core/src/grant_limits.rs`. The server applies them wherever a grant is submitted. A grant with the scope
`unenroll` is always refused, because [a release needs several signatures](./trust-and-keys.md#release). `vigilctl sign-grant` refuses to sign outside them unless it is given
`--server-will-not-relay`.

A grant stored by an earlier version stays valid until it expires, except that a longer travel window stops
delaying the dead-man's switch 7 days after its `not_before`. The rules apply to the server only:
[a device does not check them](./trust-and-keys.md#grants-that-last-too-long).

### Device requests

Devices sign each request. See [protocol.md](./protocol.md#device-request-signing).

The server generates an offline code only for a challenge that carries the short ID of the device named in the
request. Any other challenge is refused with 400, and nothing is recorded.

## Device states

`devices.deadman_state` takes one of these values:

| State | Set when |
| --- | --- |
| `unknown` | At enrollment, until the first heartbeat, or a heartbeat leaves out a core health flag and reports none as false |
| `healthy` | A heartbeat reports the core health flags as true and no travel window is active |
| `degraded` | A heartbeat reports one of them as false, or an Apple device checks out of MDM |
| `travel` | The device would be `healthy`, and a heartbeat or sweep finds an active `travel_window` grant |
| `missing` | A sweep finds the grace window exceeded |
| `tamper_suspected` | A heartbeat sequence did not increase, a release claim had nothing to support it, or a device reported a kind that only the server records |
| `unenrolled` | The device reported [a release that enough key holders signed](./trust-and-keys.md#what-the-server-records) |

`setup_unfinished` stands beside the state. The server works it out whenever it reads a device: it is true while there is
no heartbeat, no event from the device and no MDM check-in. The console then shows `unknown` and `missing` as "Setup did
not finish", and the digest says so with the same severity as before. Nothing else depends on it. The sweep, the alerts, the gap
ledger and the protection score treat the device like any other in its state.

### Names of devices

A device sends its name once, when it enrolls. The Linux daemon takes it from `VIGIL_DEVICE_NAME`, and is called
`linux-workstation` without one. It never sends the hostname, which can hold a person's name. An Android device sends its
model. The console asks for a
name when it makes the settings, and suggests one from the person's name and a number.

A moderator who may act for the user can change the name with `POST /api/v1/mod/devices/{id}/name` and `{"name": …}`.
It has 1 to 100 characters on one line. The name is not signed and the device does not learn of it, so nothing that the device
enforces depends on it. The user sees the new name. The audit log gets `DEVICE_RENAMED` with the device and neither
name, and alerts have only the ID of the device, as before.

Two devices can have the same name. The console then says so in the list of devices, and adds a part of the ID wherever
else it names one of them.

### Who enrolled a device

`device_enrollers` on the dashboard and in the user's summary has an entry for each device: the name of the moderator who
created its enrollment token, and whether they may act for the user now. `moderator` is `null` if the server does not
know, as for some devices from before `device_moderator_pins` existed. The console shows it in both lists of devices.

**Everyone hears of a new device.** When one is enrolled, every moderator of the user gets a `DEVICE_ENROLLED` alert at
`WARN`, also a viewer and the one who made the token. It says what kind of device it is, whose token was used, and
whether it is the first one of this user. The first is called a normal part of setting up Vigil. For any other the alert says
whom to ask. It does not have the [name of the device](#what-an-alert-says), which is in the console. Which channels
lack the alert is stored in one transaction with the audit entry, so a server that stops in between sends it later. A
refused enrollment sends none, and a token works once, so a repeated one sends none either.

The user has no alert channel. Their page, like the dashboard, shows when each device was set up, and calls it new for
seven days.

When a moderator's role for a user changes to one that may not act, nothing changes on the devices they enrolled. If there
are any that were not released, all moderators of the user get one `ENROLLED_DEVICES_TO_CHECK` alert at `WARN` with the
IDs, so that somebody can check that each is still in use. The entry of each device asks for the same in the console, for
as long as that role lasts. Nobody has to confirm that they checked.

### Closing a setup that never finished

A moderator who may act for the user can close the entry of a device from which nothing at all ever arrived, with
`POST /api/v1/mod/devices/{id}/close-setup`. One moderator is enough, because there is no reporting that this could
end. It is not a release:

- **Only the alerts about the silence stop.** The sweep, the protection score and the triage list no longer count the
  device as missing. Its entry stays, as "Setup did not finish", with who closed it and when. The state,
  the open period in the [gap ledger](#gap-ledger) and every earlier event stay as they are.
- **Everyone is told.** All moderators of the user get an `UNFINISHED_SETUP_CLOSED` alert at `WARN`, the audit log has the
  same action, and the user sees the closed entry in their own list.
- **The device keeps its key**, so its requests are accepted.
- **Whatever arrives opens the entry again**, without anyone's help, and for good. The server records a
  `CLOSED_SETUP_REPORTED` event at `WARN` and a `CLOSED_SETUP_REOPENED` audit entry, and alerts all moderators. The console
  then says when the entry was closed and when it opened again. From then on, only
  [a release](./trust-and-keys.md#release) ends it.

"Nothing at all" is stricter than `setup_unfinished`. `device_contacts` holds every device from which the server got a
request with a valid device signature, a signed MDM request or a DNS query to the device's own gateway profile. That
includes requests refused for another reason, such as a wrong clock or a body that cannot be read.
`note_contact` in `closed_setups.rs` records it before the request is handled. For the time before this table
existed, reported key holders, journal entries and DNS queries count too. `setup_closable` in a device says whether all this holds. The
transaction that closes the entry checks it again, so a device that begins to report at that moment is either refused
or opened again.

A server restored from a backup may not know that a device reported, and may let its entry be closed. The next request
from the device opens it again. A restored server that lost the closing itself shows the entry as it was before, and it can be
closed again.

### A device that was set up again

A device that is installed anew without a release gets a new entry, and the old one stays missing. A moderator who may act
for the user can mark the old entry as set up again, with `POST /api/v1/mod/devices/{id}/set-up-again` and the
`new_device_id`. The server cannot check that both are the same device, and says so wherever it shows the mark.

- **It ends nothing.** The state, the open period in the [gap ledger](#gap-ledger), the triage list, the protection score,
  and the severity of each alert stay as they are, and no reminder comes later. The text of the daily alert changes: it names the
  moderator and the new device by their IDs, and says that Vigil cannot check it. Several marked devices of one user
  [share it](#a-device-that-stays-missing).
- **Both entries must fit.** The old one is `missing`. They belong to one user, neither was released or closed, and the new one was enrolled after the
  last heartbeat and the last DNS query of the old one. An entry of another user gets the answer of one that does not exist.
- **Everyone is told.** All moderators of the user get a `DEVICE_MARKED_SET_UP_AGAIN` alert at `WARN`, the audit log has the
  same action, and the user sees the mark with the name of the moderator in their own list.
- **Whatever arrives from the old entry ends the mark**, as it [opens a closed setup](#closing-a-setup-that-never-finished).
  That sends `MARKED_DEVICE_REPORTED` at `WARN` to all moderators and adds a `SET_UP_AGAIN_MARK_ENDED` audit entry.
- **A wrong mark can be replaced** by one with another new entry. Every mark stays on record.

During an active travel window, `travel` replaces `healthy` and no other state. The heartbeat handler and
the sweep both apply this rule through `state_for_travel_window` in `deadman.rs`, so `degraded` and
`tamper_suspected` stay visible while a device travels.

#### A lower protection tier

Every heartbeat carries the [protection tier](./platforms.md#protection-tiers) that the device worked out. The server compares
it with the one before, and the first with the one at enrollment. If it is lower, `tier_falls.rs` records a
`PROTECTION_TIER_LOWERED` event at `WARN` with both tiers, and alerts the moderators. A device cannot send this event itself.
A device that names no tier at enrollment gets `TIER_1_STANDARD`.

A Linux computer that could not check who has administrator rights reports the lower tier too. So one that had the higher
tier and cannot check any more is such a fall.

A Linux client from before it measured the tier always said `TIER_2_HARDENED`. After the update, its first heartbeat can be such a
fall, although nothing changed on the computer.

The triage list says what is missing for the higher tier. For a Linux computer that is one of two things: somebody has
administrator rights, or may have them, or Vigil could not check. Clients from before the change said the same for both.
From an Android phone at the lower tier, and from any device with only the DNS gateway, Vigil can be removed too easily,
and the list says so. A Mac, a Windows computer and an iPhone have the lower tier because nothing works it out there, so
the list says that it is not known.

Any accepted heartbeat sets the state to `healthy`, `travel`, `degraded` or `unknown` again, unless an event in it sets
`tamper_suspected` or `unenrolled`. After a window ends, `travel` remains until the next heartbeat, or until a
sweep finds the device overdue. What the health flags mean is described in
[protocol.md](./protocol.md#health-flags).

**`unenrolled` is final.** The server refuses every signed request from a released device with 403, even an
exact repeat heartbeat, stores nothing from them and leaves the state alone. Neither a sweep nor an MDM `CheckOut`
changes it. The refusals are recorded as `RELEASED_DEVICE_REFUSED`, [once an hour](#repeated-refusals). To
protect the hardware again, enroll it again, which creates a new device. Earlier versions let a heartbeat
revive a released device. At start, the server sets every such device back to `unenrolled`.

Earlier versions called a device `healthy` from its enrollment. At start, the server sets every such device that
has never sent a heartbeat to `unknown`.

## Reported events

`ingest_device_events` in `api.rs` handles the events in a heartbeat and those sent to `/events`. What a
device may report is described in [protocol.md](./protocol.md#events).

A heartbeat's sequence number, its events and what follows from them are stored in one transaction, and so is
a batch sent to `/events`. If anything cannot be stored, nothing is, the response is a 500, and the device can
send the same request again. Alerts are sent after the transaction. The dead-man's switch and an MDM
`CheckOut` store their event together with the state change in the same way.

One refused event does not affect the others or the heartbeat:

| Report | Stored as | Audit entry |
| --- | --- | --- |
| A kind that only the server records | `UNINSTALL_ATTEMPT` at `HIGH_TAMPER`, with the reported kind in its metadata | `EVENT_KIND_REJECTED` |
| `CLEAN_UNENROLL` without a release that [supports it](./trust-and-keys.md#what-the-server-records) or a [finished exit](#a-finished-exit) | `UNINSTALL_ATTEMPT` at `HIGH_TAMPER` | `CLEAN_UNENROLL_REJECTED` |
| A kind that this server does not know | The kind as received, at `HIGH_TAMPER` or above, with `unknown_kind: true` and what was reported in its metadata | None |
| An ID that the device already used for a different event | Its own kind, at `WARN` or above, under an ID from the server | `EVENT_ID_CONFLICT` |
| An exact repeat of an earlier event | Nothing new, and no second alert | None |
| Metadata or an ID with [image data](../no-image-data.md#what-the-server-does-with-an-image) in it | The same as without it, with the size in place of each value removed from the metadata. An ID is replaced by one from the server, so a repeat of that event is stored again | One `IMAGE_DATA_REMOVED` for each request |
| A `LOCAL_AI_FLAGGED` event that is not a [content finding](./protocol.md#content-findings) | Its own kind, at `WARN` or above, with only the reason `malformed_content_report` as metadata. An ID that could hold text is replaced by one from the server, so a repeat of that event is stored again | `CONTENT_REPORT_REJECTED`, with nothing from the metadata |

All but the exact repeat alert, or are [counted](#repeated-alerts) with others of their kind. In `tamper_events`, the ID of a reported event is the device ID, a colon and the ID
the device chose, so devices cannot use up each other's IDs. Rows from versions that stored the chosen ID
alone are kept as they are, and a repeat of one from the same device is still recognized.

### Which events a moderator sees

`GET /api/v1/mod/events` lists the latest 200 events and, in addition, the latest 200 at `HIGH_TAMPER` or
above, so minor events never push a severe one out. The dashboard does the same with 100. The number left out
is in the `X-Events-Not-Shown` and `X-Severe-Events-Not-Shown` headers of the list, and in `events_not_shown`
and `severe_events_not_shown` of the dashboard, which the console shows below the table.

## Usage

The server stores the [usage](./protocol.md#usage) in a heartbeat, and can show and delete it. The daemon on
Linux and [on a Mac](./platforms.md#time-in-apps-on-a-mac) and the Android app report hourly time and limit events
([platforms](./platforms.md#linux)). The console shows it in the [weekly time-use digest](#weekly-time-use-digest), and to the person also as [trends](#trends-and-goals).

- **Storing** happens after the heartbeat and its events are stored, in a transaction of its own, so nothing about
  usage can undo them. If it fails, the server logs an error without the content, and the response tells the device to
  keep the report.
- **Reading.** `GET /api/v1/mod/users/{user_id}/usage` needs an assignment to the user in any role, and the session in a
  header. `GET /api/v1/user/{user_id}/usage` is for the user and their own devices, with 30 requests a
  minute. Both write `USER_USAGE_VIEWED` with the dates to the audit log, each time.
- **Query.** `from` and `to` are dates as `YYYY-MM-DD` on [the user's calendar](./protocol.md#the-users-day), and
  `device_id` and `category` narrow the answer. Without dates it covers seven days up to today, by the UTC offset of the user's
  latest usage. A signed device request cannot have a query, because the signature does not cover it.
- **Answer.** `totals` has the seconds by day, device and category. `apps` has the 200 apps and websites with the most time,
  and `events` the latest 200 events, with the number left out in `apps_not_shown` and `events_not_shown`.
- **No row means that nothing was reported**, not that no time was spent. `devices` says for each device when it last
  reported usage, or null if it never did, and how many items were refused. An item sent again is counted again.
- **Retention.** After each sweep the server deletes usage from days more than `--usage-retention-days` before the
  current day in UTC. A shorter value applies [after 14 days](#a-shorter-time).
  [Other data](#what-is-deleted-on-schedule) has end dates of its own. Deleted usage can remain in backups, and in unused parts of the
  database file until they are overwritten.
- **The rows are not encrypted**, like events and check-ins, so whoever can read the database file can read them (#38).

## What is deleted on schedule

After each sweep the server deletes old rows of these kinds, by its own clock. Everything else stays while the record exists:
silent periods, outages, findings, journals, policies, grants, requests to release a device, and weekly reviews with their notes.
A [hold](#holds) keeps all of it for the person it is about.

| Data | Deleted |
| --- | --- |
| [Usage](#usage) | `--usage-retention-days` after its day |
| Heartbeats | `--heartbeat-retention-days` after they arrived |
| Events | `--entry-retention-days` after they arrived |
| Check-ins | `--entry-retention-days` after they were written |
| Requests for access, and suggestions of what to block | `--entry-retention-days` after the answer. One that is open stays, and so does a request whose approval still runs |
| Entries of the audit log | `--entry-retention-days` after they were written, except those [that stay](#entries-that-leave-the-log) |
| Sessions of moderators, users and operators | 30 days after they expired. Signing out deletes one at once |
| Sign-in codes and enrollment tokens | 30 days after they were used, or expired unused |

Some heartbeats stay longer, so that nothing that is worked out from them changes:

- **The last one before the limit, for each device.** It is the start of what came after it, and goes when the next one is
  as old. So the latest heartbeat of a device always stays, however long the device has been silent. Its health flags are
  shown, and the next heartbeat is compared with it.
- **The one before each use of an offline code.** The time of the use is [never taken to be earlier](#pauses-and-travel-windows).
- **Those that the [cross-checks](#cross-checks) still look at**, if their rules look back further than the limit.

Some events stay longer as well:

- **The latest report about each state of an enrolled device**, such as which browsers are covered. The console shows it as the state of now.
- **One event of an enrolled device that never sent a heartbeat.** Without it, the device would look as if nothing had ever arrived from it.
- **A use of an offline code whose pause can lie in a silent period.** The period stays and names the pause.

**The clean streak does not count further back than the events.** If events of a person ended, it starts at that date at the earliest, and it is
unknown if the date is.

An enrollment token also stays while nobody recorded which moderator's key its device was given, because the server works
that out from the tokens.

**The console says that heartbeats were deleted.** Each device in the answers has `heartbeats_deleted`, from
`heartbeat_deletions`. With `before`, the page says "Heartbeats from before 3 March 2027 are no longer shown. They were deleted on schedule, unless a hold or a law keeps them". The date is the same with a [hold](#holds), which
keeps a copy where no route reads it. A `before` of null means that none was
deleted. If `heartbeats_deleted` itself is null, the page says "unknown".

**It says the same for every other list**, for each person and kind. `entries_deleted` of the dashboard and of the person's summary has
`events`, `check_ins`, `access_requests`, `suggestions`, `log_entries` and `time_in_apps`, each like `heartbeats_deleted`. `/mod/events`, `/mod/audit`, the check-ins of a
person and both lists of suggestions have the header `X-Deleted-Before`: a time in seconds, `none` or `unknown`. For a list about several people it is
the latest date of any of them. The date of a person moves only if something of theirs ended, except that of the log: its
entries are not only about one person, so all get the same date. For time in apps, the date is unknown until the first deletion after the upgrade to schema version 11, because earlier
versions did not note it.

### Entries that leave the log

Events and entries of the audit log are links of the [log chain](#log-chain). Once a day, the server takes out those whose time is over, writes one
`LOG_ENTRIES_EXPIRED` with [the list of their numbers](./protocol.md#lists-of-removed-entries) and signs a checkpoint, in one transaction
(`db/old_entries.rs`). `vigilctl verify-log` accepts exactly these, says that the log is not complete, and still accepts a checkpoint from before.
The entry has numbers and no names, kinds or people.

These stay as long as the server has the record: entries about releases and who may give them, leaving alone, becoming an ally, a sign-in that was turned off or on, operator accounts,
new server keys, end dates, holds, deletions, and the lists themselves. `STAY_IN_LOG` has the actions.

### A shorter time

- **A shorter time applies 14 days after the server first saw it.** Until then the old one counts. A longer time applies at once.
- **Everybody is told.** Every ally in any role gets `END_DATES_SHORTER` on each channel that is switched on, also one that is set to serious alerts only, and it is
  [sent again](#alerts-that-are-sent-again) if a channel does not take it. A person gets an email if the server has a mail account and
  their address. Both pages show the time that applies and the one that waits, from `kept_times` in the dashboard and the summary.
- **The database has the time that applies**, and not the option. So a restart changes nothing.
- **Another shorter time during the 14 days** starts them anew, with a new message. If the option is set back or to a longer time, nothing gets
  shorter, and everybody gets `END_DATES_STAY`.
- **Time in which the server was off does not count**, and if it cannot be recorded how long that was, nothing changes.
- **The first start after an update is a shorter time as well**, for all three options, because the database does not have an earlier value. So nothing at all
  is deleted by these three in the first 14 days, and heartbeats and usage stay that much longer once.
- **The log says it:** `END_DATE_CHANGE_ANNOUNCED`, `END_DATE_CHANGE_DROPPED` and `END_DATE_CHANGED`, with the kind of data and the days. They are about
  nobody, so no list for moderators has them.
- An email is not repeated if the mail account does not take it or the server stops before it is sent. The page says it all the same.

What was deleted cannot be brought back. Deleted rows can remain in backups, and, if an
earlier version deleted them, in unused parts of the database file until they are overwritten.

## Holds

While a hold is on, nothing of that person's record is deleted, and nothing for 30 days after the last one ended. Several
holds are separate. Each has a kind and never a reason, because a reason would be read by people it is not meant for.

| Kind | Set by | Ends | Who is told |
| --- | --- | --- | --- |
| Precaution | An ally with an acting role | After 90 days. Two renewals add 90 days each | The person and all allies |
| Precaution | The person | The same | Nobody. The operator sees it |
| Case | The operator, with a command | When the operator ends it | The person and all allies |
| Case | The person | When the person ends it | Nobody. The operator sees it |
| Order | The operator, with a command | When the operator ends it, in a second step | Nobody |

- **One function decides.** `may_delete_data_of` in `db/holds.rs` answers whether anything of a person may be deleted now. Every
  deletion on schedule asks it in its own transaction. If it cannot be read whether there is a hold, nothing is deleted, the log has an error, and
  `deletions` is `failing` on the [page of the operator](#operator-accounts).
- **A kept row moves.** When its end date comes, a row of a person with a hold goes from its table to `kept_rows`. So every page, sum and digest is
  the same as without a hold. A [goal](#trends-and-goals) that the person changes or removes is kept as it was too. Whoever runs the server can read the kept rows in the database. They are deleted 30 days after the last hold ended.
- **Allies share three periods of 90 days**, however many they are: a new precaution takes one, and so does a renewal. Ending one early gives none back.
  They get three again 90 days after their last precaution ended. A precaution of the person does not count, because a refusal
  would tell the allies of it.
- **Whoever set a hold can end it**, and nobody else. An ally needs an acting role for that at the time. If they lose it, the precaution ends by itself.
- **Notices.** The person sees a visible hold on their page. Their allies also get the alerts `HOLD_SET`, `HOLD_RENEWED`, `HOLD_ENDS_SOON` 30 and 7 days before the end, and `HOLD_ENDED`, at `WARN`. A case has no
  end date. Every 90 days without an answer, its item says `needs_an_answer`, and it stays. For the operator, a line in the
  log of the server says that a hold ends soon, ended or needs an answer. It names nobody, and `list-holds` says which.
- **No answer says that there is no hold.** Every answer has a `note`: a law can stop a deletion, and it cannot always be told.

| Route | What it does |
| --- | --- |
| `GET /api/v1/mod/users/{user_id}/holds` | Any assigned moderator. The holds that are not hidden, until 30 days after their end |
| `POST` to the same path, and to `/{hold_id}/renew` and `/{hold_id}/end` below it | An acting moderator. Sets a precaution, renews it or ends it. A hidden hold gets the answer of an unknown ID |
| `GET /api/v1/user/{user_id}/holds` | The person. The same list as for allies, and never their own holds |
| `POST` to the same path, with `kind` | The person. Sets a precaution or a case, and answers with a code, once |
| `POST /api/v1/user/{user_id}/holds/private`, with `code` and `action` | The person. `show`, `renew`, `still_needed` or `end` |

### Hidden holds

A person may need to keep evidence against an ally, and a court can forbid telling. So a hold that the person set is hidden from the allies, and an
order from everybody but the operator.

**An ally makes the codes that a person signs in with**, so whoever is signed in as the person can be an ally. That is why the person's own list does
not show their holds, and why each opens only with its code. The server has a hash of the code. If it is lost, the operator can end the hold with
`--person-lost-code`. The person gets no notice before a hidden precaution ends, because allies set the address and make the codes. The
answer says so.

**The audit log has every step.** The actions of hidden holds begin with `HIDDEN_`, and no list for moderators has them. They are in the
[log chain](#log-chain), so `vigilctl verify-log` finds a removed one.

What an ally can still find out:

- **That there are entries they do not see.** The numbers of the entries and the count in a checkpoint have gaps. Looking at the person's page for holds, or trying a
  code, adds a hidden entry too (`HIDDEN_HOLDS_CHECKED`), whether there is a hold or not. So a gap does not show that there is a hold. It can
  show that somebody looked, and roughly when. Entries about other people leave gaps as well.
- **That the person signed in**, from the time of the sign-in and from who made the code.
- **Everything, with access to the server.** An ally who runs the server sees all holds. Every answer says this.
- An ally who signs in as the person can set a hidden hold themselves. The operator sees it.

What is not covered: the kept rows have no page, a backup made before a hold does not have it, and backups
[run out](../self-hosting.md#keep-everything-for-a-court-case). Signing out and changing a role delete sessions at once, also during a hold.

## Leaving alone

`solo_exit.rs` takes the [notices](./protocol.md#leaving-alone) of a device whose person leaves alone. The Linux daemon
[can already send them](./platforms.md#leaving-alone-on-linux), but **no client can start an exit yet**
([#29](https://github.com/exokomodo/vigil/issues/29)), so nobody can leave alone. The device counts the wait. The server
cannot start, confirm or cancel an exit, and neither can an ally. It decides what its own record calls a proper exit.

For a new notice, the server stores the notice, an audit entry (`SOLO_EXIT_NOTICE_STORED`) and a row for each alert in one
transaction. Only then does it sign the receipt. `allies_told` is the number of allies with a channel that is switched on, without those who [wait for approval](#a-person-invites-somebody-themselves).

### Which notices are refused

The signature, the device and the form are checked first. After that, a notice that does not follow from what the server
has is a 409 with one of these words:

| Word | Meaning |
| --- | --- |
| `unknown_exit` | The server has no notice of this exit |
| `older_notice` | It has a later one than this, or than the one that this continues from. A copy of an older state of the device does this |
| `exit_ended` | The exit was cancelled, has lapsed or is finished |
| `another_exit` | Another exit of the device runs or was finished, or the ID belongs to another device |
| `declared_recently` | The last declaration arrived less than 24 hours ago |
| `disabled_by_policy` | Every policy that the device can have disables leaving alone (`solo_exit_enabled: false`) |
| `wait_too_short`, `wait_changed` | The wait is shorter than [every policy allows](#which-wait-is-long-enough) that the device can have, or not the declared one |
| `broken_chain` | It does not name the notice before it, or a step is left out |
| `too_early` | `last_day` more than 24 hours before the end, or `finished` before the end, by the server's clock |
| `without_server_disabled` | `finished` came after 30 days without the server, without `last_day` or before the wait, and no policy that the device can have opted into `solo_exit_without_server` |
| `too_late` | The time to confirm was over, and the device was heard from after that |
| `refused_before` | The device said earlier that this exit was finished, when it could not be |

Each refused notice gets one `SOLO_EXIT_NOTICE_REFUSED` in the audit log, one event and one alert, however often it is sent.
The event is an `EXIT_NOTICE_MISMATCH` at `WARN`. For `declared_recently` there is only the audit entry, because a device that
was offline can do that honestly. If it goes on with that exit, its heartbeats show it.

### Which wait is long enough

The device counts [the days in the policy](./protocol.md#wait-before-leaving-alone) that it has, which may not be the newest. So
a declaration is held against the policies that the device can have had:

- **The one that it last reported,** by version and digest in the last accepted heartbeat. Version 0 there means no policy, so 14 days.
- **Every newer one published for it,** because it may have fetched one since. The shortest wait among all of these is enough.
- **Only the newest,** if the device never sent a heartbeat, or the server does not have or cannot read the policy that it reported.

A device that named the exit in a heartbeat before the notice arrived is also held to what was enough at that time, because the
wait is fixed when it is declared.

If every policy that the device can have disables leaving alone (`solo_exit_enabled: false`), a declaration is refused
with `disabled_by_policy`. If the newest policy disables leaving alone, asks for more days than the declaration has, or
cannot be read, a declaration allowed by an older policy is accepted. The alert `SOLO_EXIT_STARTED` then says so, and so
does `SOLO_EXIT_NOTICE_STORED` with `policy_difference` (`asks_for_more`, `disabled` or `unreadable`) and
`policy_wait_secs` (for `asks_for_more`). A policy that is published during the wait changes nothing.

### A finished exit

`finished` is accepted in one of two ways, by what the server itself saw:

- **`after_the_wait`:** `last_day` was accepted, the declared wait has passed since the declaration arrived, and 24 hours have
  passed since `last_day` arrived. The device was not heard from later than 7 days and an hour after that.
- **`without_server`:** at least one policy that the device can have opted into `solo_exit_without_server: true` (while
  leaving alone is enabled), and the server had no heartbeat for 30 days or the heartbeats said for 30 days that the same
  receipt was missing. If this holds, the record says so even if the wait has passed. Without that opt-in, a `finished`
  notice that did not complete `after_the_wait` is refused with `without_server_disabled`.

Anything else is an attempt to remove Vigil: an `UNINSTALL_ATTEMPT` at `HIGH_TAMPER`, the state `tamper_suspected` and the alert
`SOLO_EXIT_REFUSED`. **The device stays enrolled,** and the dead-man's switch stays armed. An exit that was finished too early
or too late does not count later either.

The device is released when its `CLEAN_UNENROLL` arrives and the latest exit in the server's record is finished. The event is
stored with the server's own words about the way, at `INFO`, or at `WARN` for `without_server`. A device that never sends it
goes missing like any other.

### Comparison with the heartbeats

Every accepted heartbeat is compared with the notices. A difference is an `EXIT_NOTICE_MISMATCH` at `WARN` and an alert, at once
and again every 3 days while it stands. A device cannot send this event itself.

| Difference | Meaning |
| --- | --- |
| `no_notice` | The device speaks of an exit that the server has no notice of |
| `older_exit` | It speaks of an earlier exit than the latest |
| `another_step` | Both know the exit, but not the same last step |
| `receipt_missing` | The device has no receipt for its last notice |
| `not_reported` | An exit runs, and the heartbeat does not mention it |
| `unreadable` | The ID is not one. It is not stored |

### What the allies are told

These alerts go to every ally in any role, on every channel that is switched on, and are
[sent again](#alerts-that-are-sent-again) if a channel does not take them. They have IDs and times in UTC, and no names.

| Alert | When |
| --- | --- |
| `SOLO_EXIT_STARTED` | The declaration arrived. Says how often that happened in 30 days, what became of the earlier ones, and if the newest policy asks for a longer wait |
| `SOLO_EXIT_STILL_RUNNING` | Once, 3 days later, if no ally said that they have seen it |
| `SOLO_EXIT_HALF_TIME` | Half of the wait has passed by the server's clock, also if the device is silent |
| `SOLO_EXIT_LAST_DAY` | `last_day` arrived |
| `SOLO_EXIT_NOT_REPORTED` | `last_day` is later than the device's grace |
| `SOLO_EXIT_CANCELLED`, `SOLO_EXIT_LAPSED` | The notice of that arrived. Protection goes on |
| `SOLO_EXIT_FINISHED`, `SOLO_EXIT_WITHOUT_SERVER` | `finished` was accepted |
| `SOLO_EXIT_REFUSED` | `finished` was not accepted. The only one at `HIGH_TAMPER`, the others are `WARN` |

`POST /api/v1/mod/devices/{id}/solo-exit/seen` with an `exit_id` records that an ally has seen the exit (`SOLO_EXIT_SEEN`). Every
role may do it, because every role gets the alerts. It changes nothing about the wait. Only an ally who [waits for approval](#a-person-invites-somebody-themselves) gets
a 403, because the person could have made that account themselves, and the others would then not be told again.

### What the allies see

`GET /api/v1/mod/users/{user_id}/solo-exits` is for any assigned moderator, in any role, and counts as a view of the person's
devices. It has the person's `allies`, and an entry for each device with something to show:

- **`exits`:** the latest 20, newest first, each with its `state`, the earliest end, every step with its time, and who has seen it.
- **`comparison`:** whether the last heartbeat `agrees` with the notices or `differs`, with [the difference](#comparison-with-the-heartbeats).
  It is `unknown` if no heartbeat has said anything about the latest notice.
- **`refused_notices`:** the latest 20 with [the reason](#which-notices-are-refused), from the audit log.

| `state` | Meaning |
| --- | --- |
| `waiting`, `last_day` | The exit runs |
| `last_day_not_reported` | The last day is overdue by more than the device's grace, and the device has not said so |
| `end_not_reported` | The time to confirm is over by more than that grace, and the device has not said what happened |
| `cancelled`, `lapsed` | It ended, and protection goes on |
| `left_after_the_wait`, `left_without_server` | `finished` was accepted |
| `refused` | `finished` was not accepted |
| `released` | The key holders released the device while the exit ran |
| `unknown` | The record does not say |

The answer has fixed words, IDs, times and the names of allies, and no text from a device. The card **Leaving Vigil Alone** in the
console (`web/src/solo-exits.ts`) shows it, and is hidden while there is nothing to show. If it cannot be loaded, the card says so.
A word that the console does not know is shown as unknown. A device that somebody left stays at the top for 30 days, and is
under **Earlier exits** after that.

**Such a device never looks like an ordinary release.** Every device that a moderator reads has `left_alone`, with the `way` that was
accepted, or `refused_at` if the server only refused one. From it:

- The state, the event and the release keys have words of their own in the console, and so has a silence that ended with the exit.
- The triage list has an item in the category `left_alone`: `warn` for `after_the_wait`, `high` for anything else.
- [`ready`](#whether-protection-works) is `false` as soon as `finished` was accepted, even if heartbeats still come.
- A release that the key holders had signed is `lapsed` and not `released`.
- The [copy of the record](#a-copy-of-the-record) has `left_alone` for each device.

## Deleting a record

`record_deletion.rs` deletes everything that the server has about one person, 14 days after that person asked for it on their
page or the operator with a command.
**A lawyer has to look at this before anybody outside the owner's household uses it** (#690). The page and the command say so too. A law can
require that something is kept, or that it is deleted.

It must not become a way to hide silence. So the devices have to be released first. That takes the signatures of two key holders, or a finished
exit of a person who [leaves alone](#leaving-alone), of which every ally is told.

| Condition | What stands in the way |
| --- | --- |
| Every device is released | One that is missing too. Not a [closed setup](#closing-a-setup-that-never-finished) from which nothing ever arrived, and not a device that was [set up again](#a-device-that-was-set-up-again) as one that is released |
| Nobody can add a device | An enrollment token that is not used and not expired |
| No request waits | A release, or a change of the key holders, that waits for signatures |
| No [hold](#holds) | One that is on, or ended less than 30 days ago |

- **Only the person or the operator can ask**, and the server starts one [after a year without a device](#a-record-that-ends-by-itself). An ally can neither ask nor start one. An ally can delay one, with a precaution or
  an enrollment token, and the person sees both.
- **The conditions are checked twice**, at the request and again in the transaction that deletes. A device that was enrolled in between
  stops the deletion at once, also if it was released again. A deletion that was stopped does not go on. Somebody has to ask anew, or a year has to pass.
- **The person is not told of a hidden hold.** An ally makes the sign-in codes and could be the one who asks. So a request gets the same answer with
  and without such a hold. Then the deletion is [called off](#what-an-ally-can-conclude-from-a-deletion-that-ended) without a reason. The
  operator sees all holds anyway, so a request by the operator is refused at once.
- **The database checks on its own.** Its triggers let a silent period, a journal, a finding, a mark, a review or a hold go only
  while a deletion of that person is `running`. Another trigger refuses to start one before the 14 days are over, with a device
  that is not released, or with a hold. `tests/record_deletion.rs` tries this with statements that go past the code. `server_outages` are about the server and
  stay for ever.
- **All of it is one transaction**: the conditions, every row, the entry in the log and a signed checkpoint.

**Every table is on one of two lists** in `db/record_deletion.rs`: `GOES`, or `STAYS` with the reason why nothing in it is about the person. A test
fails for a table that is on neither.

What stays:

- **In the log, the place of each entry** that is gone, and an entry `RECORD_DELETED` with [their numbers](./protocol.md#lists-of-removed-entries). It
  names nobody. Entries of other people and their devices stay as they are, also if they have an ID of this person.
- **`SERVER_KEYS_REPLACED` entries**, which have the random IDs of the devices of several people.
- **The random ID that the person had**, in `deleted_records`.
- **What left the server before**: alerts that were sent, copies that somebody saved, checkpoints and backups.

`PRAGMA secure_delete` overwrites deleted rows in the database file, and the write-ahead log is emptied after each deletion. If somebody reads the
database at that time, this is tried again. What earlier versions deleted can still be in unused parts of the
file until they are overwritten. What the disk itself keeps is out of reach.

### Asking for a deletion

| Route | For |
| --- | --- |
| `GET /api/v1/user/{user_id}/deletion` | The person. Whether one waits and from when it is carried out, or that the last one was called off, or what is in the way |
| `POST /api/v1/user/{user_id}/deletion`, with `confirm` (`delete`) and `no_court_case` (`true`) | The person. At most 5 a day |
| `POST /api/v1/user/{user_id}/deletion/cancel` | The person |
| `GET /api/v1/deleted-records/{id}` | Anybody who has the random ID of the deletion, which only the person's page got. The date, and nothing else about the record. It is public because the session went with the record. Every other ID gets the same 404 |
| `GET /api/v1/mod/users/{user_id}/deletion` | Any assigned moderator. Whether one waits, who asked and from when it is carried out |
| `GET /api/v1/mod/deleted-records` | Every moderator. The dates on which records were deleted that they had access to |

**The page of the person** (`web/src/delete-record.ts`) offers [a copy](#a-copy-of-the-record) first. Then it asks about a court case or an
investigation. "Yes" and "I Am Not Sure" lead to a [hold](#holds) and end there: nothing is sent or stored. Only after a "No" can the person type
the word `delete`. While the deletion waits, the page has a button to cancel it, and says until when copies of the database can
still have the data: 32 days after the deletion if the server knows of [a recent backup](#when-backups-stop), because `vigil-backup` deletes
copies after 30 days, and otherwise that nobody can say. The browser keeps the ID of the deletion until then, so that the page can say what happened when the session is gone.

**The operator** uses `delete-record` and `cancel-deletion`, [under the same conditions](../self-hosting.md#delete-a-persons-record). The operator can also cancel a
deletion that the person asked for. The account of an [operator](#operator-accounts) in the console can do neither.

**An ally makes the codes that a person signs in with**, and so could ask in the person's name. Two things protect against that: the 14 days, and
that every ally is told at once.

- **The messages are stored in the same transaction as the request.** If that fails, nobody has asked for anything. Each is [sent again](#alerts-that-are-sent-again)
  to a channel that did not take it.
- **They go to every ally in any role**, on every channel that is switched on, also one that takes only serious alerts. An ally without a channel sees a
  waiting deletion in the console only, and nobody checks whether an ally read a message.
- **Time in which the server was off does not count.** Nobody could be told or cancel then. So the date moves by each
  [outage](#gap-ledger) since the request, and a server that comes back after the date deletes nothing before the rest of the 14 days has passed.

| Message | To the allies | To the person |
| --- | --- | --- |
| `RECORD_DELETION_STARTED` | At once: when, on the page or with a command, or that the last device was released a year ago, and the date | With the next sweep |
| `RECORD_DELETION_CALLED_OFF` | With the next sweep, the same text for every reason | The same |
| `RECORD_DELETED` | "A record that you had access to was deleted on" and the date. Nobody is named, and both IDs are `none` | The same date, and that copies can still have the data |

The person gets theirs by email, if an ally entered an address and the server has a [mail account](#email-from-the-servers-account). It is tried for about an hour. The address is
only in memory meanwhile, so that nothing of a deleted record stays, and a stop of the server loses the message.

### A record that ends by itself

One year after the last device of a person was released, the server starts the deletion of their record (`start_scheduled` in `record_deletion.rs`, at
each sweep). It is the same deletion, with the same conditions, messages and 14 days. The messages, the pages and the log say that the server started it.

- **The year begins with the release of the last device.** It does not begin while one is enrolled, however long that one has been silent. A person who never
  had a device keeps their record without an end.
- **The person can keep the record for another year**, with the button on their page, and so can the operator with `cancel-deletion`. An ally can only
  set a [hold](#holds).
- **After every deletion that was called off, it is another year**, counted from the message about it. That is so for each reason, because a shorter time
  after a hidden hold would show that there was one.
- **While something stands in the way that everybody may see**, such as a hold of an ally or an open enrollment token, nothing starts and nobody is told. The
  server tries again at each sweep. A [hidden hold](#hidden-holds) does not prevent the start. It stops the deletion later, like one that a person asked for.
- **After an update to schema version 12**, records whose year is over get their 14 days then, with all messages.
- **Without a list of deletions**, as in a server that is only a part of a test, nothing starts.
- The year is fixed. No option changes it.

`ends_by_itself_at` in the answers to the person and to allies is the time from which the server starts it. It is null while a device is not released, while a
deletion waits, for a person who never had a device, and between the end of a deletion and the message about it. Both pages show the date.

### What an ally can conclude from a deletion that ended

If allies were told why a deletion did not take place, a [hidden hold](#hidden-holds) would be the only reason that nobody names. So there is one outcome, "called
off", for all of them. The person's page has it too, because an ally can be the one who reads it.

- **The same words, entries and answers**, whether the person or the operator cancelled, or a condition stopped it. Who or what it was is only in an entry whose
  action begins with `HIDDEN_`, and there too the reason is missing.
- **A hidden hold stops a deletion at a moment that looks random**, between the request, or the hold if that is later, and the date. If it always were the date,
  the date would tell. The moment comes from the ID of the deletion and the master key. The allies are always told by the scheduler and never by the request that cancels.
- **The end is shown when everybody is told of it.** Until that sweep, both pages go on showing the deletion as waiting, whatever ended it
  (`shown_record_deletion`), and nobody can ask for a new one. Whoever cancels gets the answer that it was called off, and their browser tab remembers it
  after a reload. Both pages say that a deletion that was just called off can still be shown.
- **The page shows what is in the way only when somebody wants to ask again**, and never beside the message about the last one.

An ally can still find out more:

- **By asking.** If the person says that they did not cancel, it was the operator, a condition or a hidden hold. The same goes for an ally who
  is sure that nobody signed in as the person: the log shows sign-ins.
- **By trying.** An ally who signs in as the person and asks again and again, without cancelling, sees that it is called off every time. All allies are told each time,
  and the person can see it on the page.
- **What was open to see.** Shortly before the date, a device that is not released or a hold that all may see can be the reason, and allies see both. If nothing like that was
  there, somebody cancelled or there is a hidden hold.
- **Everything, with access to the server.** The operator sees all holds, and `delete-record` names a hidden one.

The person learns no more than an ally. Nobody tells them privately that a hidden hold was the reason. The page says beforehand
that a hold of their own, or one that nobody may tell them about, has this effect.

### Deleting an ally's account

An ally can have their own account deleted in the console, and the operator can do it with `delete-ally` for one who does not answer. Nobody else can.
`ally_deletion.rs` carries it out after 14 days, under the same rules for the wait as for a record. **A lawyer has to look at this before
anybody outside the owner's household uses it** (#690).

An ally who goes must not weaken anybody's protection. So the account stays as long as somebody needs it:

| In the way (`in_the_way`) | What has to happen first |
| --- | --- |
| `still_acts`: the ally can act for somebody | Another `primary` takes over and makes the ally a `viewer` |
| `key_trusted`: a device that is not released obeys the ally's key or needs it for a release, or a change that would add it is open | The [key holders are changed](./trust-and-keys.md#changing-the-key-holders) on that device and it reports so, or it is released. A silent device counts |
| `keys_unknown`: a device of somebody they help never reported its keys | It reports them, or is released |
| `keeps_passcode`: the ally keeps a passcode or is to take one over | [The passcode is handed over](#held-passcodes) |
| `last_ally`: nobody else who [can sign in](#turning-off-a-moderators-sign-in) is left for a person, or for the people of the organization. One who [waits for approval](#a-person-invites-somebody-themselves) does not count | Somebody else becomes an ally |
| `only_alerts`: nobody else who helps a person with a device has an alert channel that is switched on. One who [waits for approval](#a-person-invites-somebody-themselves) does not count | Another ally switches one on |
| `hold`: a [hold](#holds) that the ally may see is on, or ended less than 30 days ago | It ends |

- **The conditions are checked at the request, at every sweep and in the transaction that deletes.** One that comes back stops the deletion. Triggers
  check roles, keys and passcodes on their own.
- **The ally enters their password again**, so a stolen session is not enough, and states that there is no court case. At most 5 requests a day. Wrong
  passwords count as [failed sign-ins](#sign-in-attempts).
- **The ally can cancel** until the end, also what the operator asked for, and the operator with `cancel-ally-deletion`. An ally whose [sign-in is off](#turning-off-a-moderators-sign-in) has to ask the operator.

What goes: the name, the email address, the password, sessions, recovery codes, alert channels, key check-ups, changes to the sign-in, assignments and the
text of private notes. What stays, because it is about a person's protection:

- **Everything the ally did**, in the records and in the [log chain](#log-chain), which is not touched. Everybody reads "Former ally" in place of the name.
- **The random ID, the public key and its ID.** Without them nobody could check an old signature, also not a device. The key cannot be used for a new account.
- **The date, who asked, and whom the ally helped.**

A closed account cannot sign in, recover, or get a role, a session, a channel or a passcode. If the last account of a
server goes, an operator can [invite somebody](#inviting-a-moderator). Without an operator, a restart prints [a new setup token](./trust-and-keys.md#setting-up-a-new-server).

#### Who is told that an ally leaves

| Message | To the other allies | To the ally | To the people they help |
| --- | --- | --- | --- |
| `ALLY_DELETION_STARTED`, `OWN_DELETION_STARTED` | At once, on every channel | At once on every channel, and by email | By email with the next sweep |
| `ALLY_DELETION_CALLED_OFF` | With the next sweep, the same text for every reason | The same | The same |
| `ALLY_ACCOUNT_DELETED` | At once | By email only, because the channels are gone | By email |

They name nobody. The console says who it is: `GET /api/v1/mod/leaving-allies` and `GET /api/v1/user/{user_id}/leaving-allies` have the name until the account is gone,
and the dates afterwards. Email needs a [mail account](#email-from-the-servers-account) on the server.

#### Holds and an ally's account

A [hidden hold](#hidden-holds) neither refuses nor stops the deletion, because the ally would learn of it. What it keeps about the ally and their
notes about that person is copied to `kept_rows` when the account goes. Every answer to an ally has the same `note`, that something can be kept
for longer. Only `delete-ally` refuses for a hidden hold, because the operator sees all holds. So an ally who is told by the operator that the command does not
work, although their own page shows nothing in the way, can conclude that there is one. The command says not to pass its answer on.

### The list for backups

A backup from before a deletion still has the record. So the server keeps a list of deletions in a file beside the
database, `vigil.db.deletions`, and with the same name in `--backup-dir`. It has random IDs, dates and who asked, and no names. The table
`deleted_records` has the same, and the files are written after each deletion and at every start.

**At a start, before it answers anybody, the server deletes again** what the list has and the database does not know of. It first marks the devices of that
person as released, and the holds as ended, as they were at the time of the deletion. Then the same triggers decide. So a hold that was set after the restore
is stronger, and the record stays until somebody has looked at it.

The list has [the accounts of allies](#deleting-an-allys-account) too. Such an account is deleted again only if nobody needs it in the restored
database. Otherwise the state is `not_repeated`, and the server tries again at each start. Nothing is marked as handed over, because that
could leave a device without the only key it obeys.

- **Each line has a check value** made with the master key, because otherwise whoever can write to the folder of the backups could have any
  record deleted. A line that does not fit is not carried out. It is reported, and stays in the file. That also happens to
  old lines after the [keys were replaced](./trust-and-keys.md#lost-keys), if the database comes from before a deletion.
- **One file is enough.** What only one of them has is added to the other.
- **A file that cannot be read is never overwritten.** While it is the one beside the database, no record and no account is deleted.
- **A missing file is said**, at every start in the log and always to the [operator](#operator-accounts), until the old one is put back.

| `deletion_list` for the operator | Meaning |
| --- | --- |
| `complete` | Both files are saved |
| `only_beside_database` | The server was started without `--backup-dir` |
| `not_in_backup_folder` | That folder could not be read or written, or did not answer within three seconds |
| `not_saved` | The file beside the database could not be written |
| `incomplete` | The file was missing. If the database is from a backup, records and accounts that were deleted may be back, and the server does not know which |
| `not_repeated` | A line could not be carried out. That record or account is back, or the line is not genuine |
| `damaged` | The file beside the database cannot be read |
| `unknown` | Nobody looked yet |

**What the server cannot notice:** that the database and both files are old together, or that the database is from before version 8 of the schema and the files
are missing. So [take the newest list along](../self-hosting.md#restore-for-real), and not the one from the day of the backup.

## Dead-man's switch

`sweep_deadman_switch` in `deadman.rs` runs at each interval. For every device that is not
`unenrolled` or [already `missing`](#a-device-that-stays-missing):

1. It measures time since the last heartbeat, or since enrollment if there was none.
2. If a `travel_window` grant is active, the grace window is at least 24 hours (`TRAVEL_GRACE_SECS`), and while
   the silence is within it, `healthy` becomes `travel` and any other state is kept. A grant counts only while the moderator who issued it has an acting role, for 7 days at most, and
   only when its stored scope parses as `travel_window`.
   A scope that does not parse does not count, and is logged as a warning.
3. If the silence is longer than the grace window, it sets `missing`, stores a
   `CRITICAL_DEADMAN` event, writes to the audit log and alerts.

The grace window comes from the user's policy and is refreshed on each heartbeat:

| Source | Heartbeat interval | Grace |
| --- | --- | --- |
| Default, and `standard` profile | 15 minutes | 4 hours |
| `focus` profile | 10 minutes | 2 hours |
| `strict` profile | 5 minutes | 30 minutes |
| Longest that a policy may ask for | 1 hour | 24 hours |

**Sooner while somebody waits.** While an access request for a device is open, and for an hour after an approval, the
answer to its heartbeat asks for the next one after a minute (`next_heartbeat_sec`). This changes neither the grace
window nor the interval that the [gap ledger](#gap-ledger) expects, so a device that goes back to its usual interval, or
an older one that ignores the wish, is not reported sooner. A device learns of a new request at its next usual
heartbeat at the latest. A request that nobody answers stays open, and so do the frequent heartbeats.

The server refuses a policy above these limits with 400, and `vigilctl sign-policy` does not sign one. They are
defined in `crates/vigil-core/src/silence_limits.rs`. Where an earlier version stored a longer time, the server uses
the limit instead. Only a policy that the device can verify counts.

A travel window does not suspend the switch. 24 hours cover the longest flights with their transfers, and match the
interval of the reminders below. The time counts from the last heartbeat, so a second window, or one that is
granted during the silence, never adds to it. When a window ends, the normal grace applies at once. A pause of filtering, by grant or offline code, changes nothing here.

The daemon follows the interval in its policy, or `--heartbeat-secs` if that is shorter. The default for it
is 900. Daemons from before the gap ledger ignored the policy and always used `--heartbeat-secs`.

### A device that stays missing

`missing` is not the end. While the silence lasts, the sweep stores another `CRITICAL_DEADMAN` event and alerts
again every 24 hours. A travel window does not hold this off. Only an accepted heartbeat, or the release of the
device, ends it.

If several missing devices of one user are [marked as set up again](#a-device-that-was-set-up-again), one alert a day names
all of them, at the same severity. As soon as one is due, all are reported, so a reminder can come early and never late.
Each device keeps its own event and audit entry. The first alert about a silence is never part of this, because only a
missing device can be marked. Devices without a mark keep their own alerts.

The event's metadata has `server_down_sec`, the part of the silence in which the server itself was not running.
The alert does not, so after a long server outage the first sweep can alert for every device. The console shows how
much of it was the server.

## Gap ledger

The `gaps` table records every period in which a device was not heard from when it should have been. It does not
depend on the device's state, a pause, a travel window or the grace window: those decide about alerts, not about
what is recorded. `update_gap_ledger` in `deadman.rs` runs before each sweep.

- **A gap opens** when no heartbeat was accepted for longer than the interval plus the smaller of the interval and
  60 seconds. The interval is that of the policy in force at the last heartbeat, or 900 seconds.
- **It starts at the last heartbeat**, or at enrollment if there was none, because nothing is known after that. It can
  therefore be longer than the actual outage by up to one interval.
- **The next accepted heartbeat closes it**, in the same transaction. If the sweep had not opened a row yet, the
  heartbeat adds a closed one.
- **Releasing the device closes it too**, at the time of the release and with the cause `unknown`.
- **Skipped sequence numbers** are counted in `skipped_heartbeats`. If the heartbeat after them came in time, the row has
  the kind `sequence` and not `silence`. A number is skipped when the device sent a heartbeat that the server never
  accepted.
- **Events sent to `/events` do not close a gap.** Only a heartbeat does.

A short stop that ends before the next heartbeat was due is not a gap.

### Causes

`classify` in `gaps.rs` picks the first one that fits when the gap closes. The uptime comes from the device, which can
lie about it, and the console says so wherever it shows a cause that rests on it. The daemon reports the uptime of its
own process, so a lower value means that the daemon or the whole machine was restarted. Nothing tells these apart.

| Cause | Evidence |
| --- | --- |
| `unknown` | The gap began before the server recorded its own outages |
| `server_down` | Without the server's own outages, the device was never overdue |
| `unknown` | There was no heartbeat before the gap to compare with, or the uptime is higher than the time that passed allows |
| `restarted` | The uptime is lower than before the gap |
| `stopped_or_asleep` | The uptime grew by less than the time that passed |
| `travel_window`, `pause` | The uptime grew by the time that passed, and a grant issued before the gap covered all of it |
| `disconnected` | The uptime grew by the time that passed |
| `offline_journal_intact` | Set later, when the device's [journal](#journal-backfill) covers the gap without a break |

A gap that is still open is `unknown`. `covered_by` names a grant that covered the whole gap whatever the cause is, so
a restart during a travel window shows as both. A `captive_portal_bypass` grant counts as a pause, because it allows
all domains too. [Partial cover](#pauses-and-travel-windows) is shown but is never the cause. A [journal](#journal-backfill) can show that a
device kept running while offline.

### Server downtime

A server that is not running hears nobody. `spawn_deadman_scheduler` stores in `server_presence` when it last ran, at
every sweep. At a start, and when a sweep comes more than two intervals late (at least 60 seconds), for example because
the machine was suspended, the time since then goes into `server_outages`. The recorded start can be early by up to one
sweep interval.

`server_down_sec` in a gap is the part of it in such an outage. A device that was silent on its own for too long before
or after the outage does not get the cause `server_down`.

### Permanence

Triggers in the database refuse to delete a gap, to change a closed one, to change where an open one started, and to
replace one through an insert. The same holds for `server_outages`. No route or command changes either. The one exception is
[deleting a whole record](#deleting-a-record), 14 days after somebody asked and only once every device of that person is released. It leaves the outages. This protects
against mistakes and faulty code. Someone who can write to the database file can drop the triggers, which hash chaining
in #27 is meant to reveal.

### Journal backfill

`POST /api/v1/journal` and its alias `/api/v1/device/journal` take the [journal](./protocol.md#device-journal) a
device kept while offline. The handler in `journal.rs` checks the request signature over the raw body before it parses
anything, refuses a released device with 403 like a heartbeat, and then verifies the entries in order against the last
stored one:

- **Every entry verifies and follows the stored chain.** The new entries go into `journal_entries`, with only their
  sequence number, time, record type and hashes. The content of a record, such as usage or an event, is not stored:
  heartbeats still carry those. Every closed `silence` gap of the device that the stored chain covers gets a row in
  `gap_journals`, and is listed with the cause `offline_journal_intact`. Covered means an entry within the allowed
  silence of the gap's start and of its end, and no two consecutive entries in between further apart than that. The
  route writes `JOURNAL_BACKFILL_ACCEPTED` to the audit log.
- **An entry repeats a stored one with the same hash.** It is skipped. A journal sent again changes nothing.
- **Anything else**: a skipped or reordered entry, a wrong `prev_hash`, a changed entry, another device's entry or
  key, or a stored sequence number with another hash. Nothing is stored, the server records a `JOURNAL_CHAIN_BROKEN`
  event at `HIGH_TAMPER` with the journal sequence number and a fixed reason word, alerts, and answers 409. The gap
  keeps the cause it had.

The cause in `gaps` itself never changes, so the [permanence](#permanence) triggers stay as they are. `gap_journals`
and `journal_entries` have the same kind of triggers: rows are only ever inserted. The entry times come from the
device's clock, so they show what the device signed, not when it happened. A device whose journal really lost
entries cannot send a later part of it, because the chain must continue from the stored head.

### Pauses and travel windows

A pause relaxes filtering and a travel window delays an alert. Neither stops heartbeats, events or this ledger.
`pauses.rs` works out when each one applied, from the stored grants and events, each time it is asked:

| Source | From | Until |
| --- | --- | --- |
| `pause_filtering` or `captive_portal_bypass` grant | `not_before`, or when the server stored it if that is later | `expires_at`, or `revoked_at` or the release of the device if that is sooner |
| `travel_window` grant | The same | The same, and 7 days after `not_before` at most |
| [Offline code](./protocol.md#offline-codes) | When the device says it was used | The length of the action later, or the release of the device |

- **`grants` in a gap** lists each one that applied during a part of it, with the grant's ID and `covered_sec`. For an
  offline code the ID is null.
- **`pauses` in the digest and the user's summary** has the totals for the window: `paused_sec`, `travel_sec`, and
  `unreadable_count` for grants and codes whose effect this server cannot read. Overlapping ones on one device count
  once. The devices are added up, as in `silence`.
- **It is the time that was approved, not the time that was used.** The server does not know when a device got a grant,
  or whether an offline pause was cut short, for example by a restart of the daemon.
- **The server knows of an offline code only from the device.** It counts from the report on, and is never the cause of a
  gap. A time outside the period between the report and the heartbeat before it is moved to the nearer end, so a wrong
  clock cannot move a pause out of the total.
- **A grant whose issuer may no longer act is still listed and counted**, because a device that has it goes on applying
  it. It does not become the cause of a gap.
- **`single_use` makes no difference**, because one use of a pause or a travel window lasts until it expires.

#### What runs on a device

`running_pauses` in the dashboard and in the user's summary has each pause and travel window that has begun and is not
over by the server's clock, from the same reading as above. The console shows them on the device, to every assigned
moderator and to the user (`web/src/running-pauses.ts`). Both see the same fields: the kind, the end, the name of who
signed it, whether it answered a request, and [what the device did with it](#whether-the-device-has-the-grant).

| Shown | When |
| --- | --- |
| Paused until … | The device fetched the grant and did not report that it refused it, or it reported an offline code |
| Pause until …, not fetched yet | A Linux computer or an Android device has not fetched it |
| Pause until …, unknown if it applies | It was not fetched by any other kind of device. Vigil there does not fetch grants |
| Pause until …, not handed out | It was not fetched, and whoever signed it [may no longer act](#what-outlasts-a-role) |
| Pause until …, refused by the device | The device reported that it does not apply it |
| Travel window until … | Whoever signed it may act. It says that it does not pause blocking. The server applies it, also if the device did not fetch it or refused it |

- **Of several pauses the one that the device has and that ends last counts.** Another line follows only if it would end
  later. A travel window beside a pause has its own line and end.
- **Nothing is shown if nothing runs.** If the server did not say, or cannot read a grant or an offline code that may
  still run (`unreadable_device_ids`), the device says that it is unknown.
- **For an offline code** `given` is null: the server does not know who gave the code. It knows of the code only from the
  report of the device, so one that a device used while offline is missing until it reports.
- One that has not begun is not listed.

### Content analysis

The `analysis_gaps` table records every period in which a device's heartbeats said that content analysis did not
run. Each accepted heartbeat updates it in the same transaction as `gaps`, from
[`local_ai_state`](./protocol.md#health-flags):

- **Any state but `running` is recorded**: `paused_battery`, `paused_thermal`, `disabled` and `failed`, `unrecognized`
  for a state this server does not know, and `missing` for a heartbeat without one.
- **A period opens at the heartbeat before**, or at enrollment if there was none, because the state may have changed
  at any time since then.
- **The same state again keeps it open.** Another state ends it at that heartbeat, and a new period with the new
  state starts there unless the new state is `running`.
- **Releasing the device ends it** at the time of the release, with `ended_by_release`.
- **Silence does not end it.** A device that is not heard from has reported nothing new.

The table has the same [permanence](#permanence) triggers as `gaps`: only `ended_at` and `ended_by_release` change,
once. Under a policy that does not ask for findings the daemon reports `disabled`, so such a device has one open period from
its first heartbeat.

### Reading it

`GET /api/v1/mod/users/{user_id}/gaps` and `GET /api/v1/user/{user_id}/gaps` return the open gaps and the latest 100
closed ones. `older` says how many more there are, and `?before=<next_before>` lists the next page. The first page
also has `analysis`: every open [period without content analysis](#content-analysis) and the latest 100 ended ones.
Later pages have none. The digest and the user's summary have the open ones and the latest 10 of each in `gaps`, and
the totals for their window in `silence` and [`pauses`](#pauses-and-travel-windows). The totals keep silence and server
downtime apart. They do not count periods without content analysis.

### Cross-checks

No signal is complete or trustworthy alone, so `cross_check::sweep` compares independent ones after each update of
the ledger and stores a disagreement in `cross_check_findings`. The rules are `vigil_core::cross_check`, with their
thresholds and confidence in `data/cross-check-rules.toml`. An operator can start the server with
`--cross-check-rules PATH` to tune them without a release; a file that cannot be read or checked stops the start.
Each sweep reads the last 48 hours of signals, or the number of hours that the rules set.

| Rule | Signals compared | Attached to a gap |
| --- | --- | --- |
| `use_without_lookups` | An hour of usage against the DNS lookups that the heartbeats of that hour count. Without enough heartbeats nothing is compared | No |
| `use_during_silence` | Usage reported for whole hours of a closed silence after a heartbeat was overdue | Yes |
| `gateway_saw_silent_device` | The last query of the device at the home DNS gateway, inside a silence after a heartbeat was overdue | Yes |
| `analysis_off_during_browsing` | An hour of browsing against the content-analysis state of its heartbeats, when the device's current policy asks for analysis | No |

- **A finding adds to a gap, it does not change its cause.** A gap without one keeps the cause the evidence
  supports, usually `unknown`.
- **Findings are labels, numbers and times**: rule, rules version, confidence, start, end, the gap and the evidence.
  Never content.
- **Each finding shows its evidence.** `evidence_json` keeps what each signal said when the finding was made, as
  `vigil_core::Evidence`: foreground seconds, heartbeat and lookup counts, how many heartbeats said content analysis
  was off, when a heartbeat was overdue and when the gateway answered, each with the threshold it was compared
  against. It also keeps the signals the device did not report in the sweep's window, and those no client reports yet
  (battery level, and screen lock and unlock). The routes return the words for these, written in
  `vigil_core::cross_check`: `summary`, `confidence_label`, `evidence` as `{signal, said}` pairs and `unavailable`
  as signal names. A finding stored before schema version 2 has `null` for both, and evidence that cannot be read is
  one line that says so. A rule or confidence this server does not know is named in the summary, or called unknown.
- **Each is stored once.** A rule finds a period of a device, and a gap, at most once, so a later sweep or a change of
  rules does not repeat it. Triggers refuse to delete, change or replace a finding, as for the gap ledger.
- **`findings` in a gap** lists those attached to it. **`findings` in the page** lists, on the first page only, the
  latest 100 of the user's devices that explain no gap.
- The gateway keeps only its latest query of each device, so `gateway_saw_silent_device` sees a silence while it lasts.
  Battery, lock and unlock, and lookups of a known app without its usage are not compared, because no client reports
  those signals.

## Alerts

`AlertDispatcher::dispatch_for_user` in `notify.rs` sends an alert to every enabled channel of every
moderator assigned to the user, in any role, if the alert meets the channel's `min_severity`. Alerts about
[leaving alone](#leaving-alone) and about a [sign-in that was turned off or on](#turning-off-a-moderators-sign-in) go to every enabled channel, whatever its `min_severity` is.

| Channel | Delivery | `config`, with optional fields in brackets |
| --- | --- | --- |
| `webhook` | JSON POST with an HMAC-SHA256 `X-Vigil-Signature` header | `url`, `secret` |
| `ntfy` | HTTP push, with priority based on severity | `topic`, [`base_url`], [`bearer_token`] |
| `email` or `smtp` | Plain-text email over STARTTLS, or over TLS on port 465 | `host`, `port` as a number, `from`, `to`, [`username`], [`password`], [`starttls`] |
| `server_email` | The same email, from the [mail account of the server](#email-from-the-servers-account) | None. A code creates it |
| `matrix` | Room message through the client-server API | `homeserver_url`, `room_id`, `access_token` |
| `signal` | Message through a self-hosted `signal-cli-rest-api` | `api_url`, `sender_number`, `recipients` as a list, [`bearer_token`] |

Severities, lowest first, are `INFO`, `WARN`, `HIGH_TAMPER` and `CRITICAL_DEADMAN`. Channels default
to `WARN`.

Alerts are sent for a missing device, a sequence problem, the [weekly time-use digest](#weekly-time-use-digest),
reported events at `WARN` or above, [new rules that loosen something](#what-each-version-changed), releases, changed release key holders,
access requests, MDM removal, an Apple device that [does not answer pushes or whose push token Apple rejects](#waking-a-device-with-a-push), a silent home device on the DNS gateway, a silent device that [still uses its DNS profile](#gateway-witness), and user check-ins with the mood
`tempted` or `struggled`, [requests to get in touch](./protocol.md#asking-an-ally-to-get-in-touch), [a held passcode that is due for a check](#held-passcodes), [a key check-up that is due](./trust-and-keys.md#reminders-of-a-check-up), [a weekly review that was missed](#reminder-of-a-missed-review), and [backups that stop](#when-backups-stop) or run again. Access requests, check-ins and the
weekly digest are `INFO`, so they reach only channels set to that level. A request to get in touch is `WARN`, although it is
stored as a check-in, so that it reaches a channel that nobody has changed.

### Email from the server's account

The operator can give the server one mail account, so that a moderator only types an address. It is a JSON object with
`host`, `port` as a number and `from`, and if needed `username` with `password`, and `starttls`. The server reads it once,
at startup, and does not start with one that it cannot use. The message names the line and never quotes the file. It
connects to that mail server wherever it is, also on a private network, and refuses to send the password without
encryption. Channels that moderators set up cannot use this exception.

| Route | Does |
| --- | --- |
| `GET /api/v1/mod/alerts/email` | Says in `available` whether there is a mail account |
| `POST /api/v1/mod/alerts/email` with `address` and `min_severity` | Sends a code of eight digits to the address. `sent` says whether the mail server took it. 409 without a mail account |
| `POST /api/v1/mod/alerts/email/confirm` with `code` | Creates a channel of the kind `server_email` for the address, or turns on the one that the moderator already has for it |

- **Only a code starts the alerts**, so nobody can point them at a stranger's inbox. `PUT` on the channel list refuses
  this kind. A code works once, for 15 minutes, for the moderator who asked for it, and not after five wrong ones. A new
  code replaces the last one. The server keeps codes in memory as hashes, so a restart ends them.
- **A moderator can ask for 5 codes an hour, and an address gets 5 a day** whoever asks. Further requests get 429.
- **Without the mail account the channel is `unusable`**, and each alert it did not get is
  [recorded](#delivery-and-failures).

### Where alerts may go

A moderator chooses the address, and the server connects to it from inside the operator's network.
`DestinationPolicy` in `destination.rs` therefore refuses a destination when:

- the connection is not encrypted, which means `http://`, or email with `starttls` off on a port other than 465, or
- the host does not resolve, or any address it resolves to is loopback, link-local, private, shared, multicast
  or otherwise reserved, or belongs to the machine the server runs on. IPv4 addresses inside IPv6 ones are
  checked as IPv4.

This is checked when a channel is saved, which then returns 400, and again for every alert. The server
connects only to the addresses it just checked, does not follow redirects, and ignores proxy environment
variables such as `HTTPS_PROXY`. A destination refused when an alert is sent is logged as
`ALERT_DESTINATION_REFUSED` in the audit log, and the other channels still get the alert.

The check cannot recognize the server's own public name when that leads to a separate reverse proxy or
router. It also does not limit which public hosts or ports a moderator may choose.

To use a service on the same machine or network, the operator names it when starting the server:

```sh
vigil-server --allow-alert-destination https://ntfy.lan.example \
  --allow-alert-destination http://127.0.0.1:8081 \
  --allow-alert-destination smtps://mail.lan.example:587
```

Each value covers one scheme, host and port, whatever address the host resolves to. `smtps` stands for
STARTTLS or TLS, and `smtp` for email without encryption. No route can change the list.

### What an alert says

Channels are third-party services, so an alert only says that something happened. It carries the kind,
the severity, the time, the device ID (`portal` for a check-in and a request to get in touch, `several-devices` for new rules, devices to check, or missing devices marked as set up again, that concern more than one), the user ID and a line telling the
moderator to sign in to the console. For an access request, the link to
[its page](#the-page-for-one-request) follows, if the operator set `--public-address`. The link holds the request ID and
gives no access. A webhook also gets it as `link`, and a tap on an ntfy push opens it. An alert about [a moderator's sign-in](#who-is-told) has `none` for both IDs, and says in one sentence what happened to
which moderator ID. No other alert has a link. An alert never carries a name, anything a person typed, or metadata a device sent. That includes
the reason and scope of an access request and the note and mood of a check-in. The [weekly time-use digest](#weekly-time-use-digest) is one
exception. Its body holds the whole summary: hours by category, unusual days, limits, silent periods, pauses and
findings with their evidence. A moderator asks for it by setting a channel to `INFO`. The other is a
[count of content findings](#repeated-alerts), which names their category from a fixed list. That count and the alert about a finding that
arrived late say when it was made. The body of an alert about new rules, a new
device, devices to check, a device marked as set up again, leaving alone, the deletion of a record or an account, a sign-in that was turned off or on, or a shorter time also has what its `metadata` says.

The kind is a `TamperEventKind`, or one of the notices that exist only in alerts:
`ACCESS_REQUEST_SUBMITTED`, `USER_CHECK_IN_CREATED`, `ASKED_TO_GET_IN_TOUCH`, `UNKNOWN_EVENT_KIND`, `HELD_PASSCODE_CHECK_DUE`,
`RELEASE_REQUESTED`, `RELEASE_SIGNED`, `KEY_HOLDER_CHANGE_REQUESTED`, `RELEASE_KEYS_CHANGED`, `UNFINISHED_SETUP_CLOSED`, `DEVICE_MARKED_SET_UP_AGAIN`, `MARKED_DEVICE_REPORTED`, `ENROLLED_DEVICES_TO_CHECK`, `DEVICE_ENROLLED`, [`ALLY_AWAITS_APPROVAL`](#a-person-invites-somebody-themselves), `RULES_LOOSENED`, `RULES_MAY_BE_LOOSENED`, `WEEKLY_TIME_USE_DIGEST`, `MORE_ALERTS`, `CHANNEL_TEST`, `MODERATOR_SIGN_IN_CHANGED`, `KEY_CHECK_DUE`, `WEEKLY_REVIEW_MISSED`, `HOLD_SET`, `HOLD_RENEWED`, `HOLD_ENDS_SOON`, `HOLD_ENDED`, `RECORD_DELETION_STARTED`, `RECORD_DELETION_CALLED_OFF`, `RECORD_DELETED`, the four about [the account of an ally](#who-is-told-that-an-ally-leaves), the four about [a sign-in that was turned off or on](#turning-off-a-moderators-sign-in), `END_DATES_SHORTER`, `END_DATES_STAY`, the ten that begin with [`SOLO_EXIT_`](#what-the-allies-are-told), `BACKUPS_STOPPED` and `BACKUPS_RUN_AGAIN`. `UNKNOWN_EVENT_KIND` stands for a reported
event of a kind this server does not know, and does not repeat the name that the device sent. A `CHANNEL_TEST` is about
no device or user, so both are `none`, and it has no line about the console. The same goes for
`KEY_CHECK_DUE`, which only the holder of the key gets, for `WEEKLY_REVIEW_MISSED`, which only the moderator who missed the week gets, and for the two [about backups](#when-backups-stop).

`AlertMessage::new` in `notify.rs` writes the text, and `AlertDetails` lists the only other fields an
alert can have. They go in `metadata`, which the webhook and email channels send:

| Alert | `metadata` |
| --- | --- |
| Missing device | `elapsed_sec`, `heartbeat_grace_sec`, `last_heartbeat_at`, `last_heartbeat_seq`. If it is [marked as set up again](#a-device-that-was-set-up-again), also `set_up_again` with `moderator_id`, `new_device_id` and `marked_at`, and its body says so |
| Several missing devices that are marked as set up again | `devices`: for each its `device_id`, `elapsed_sec` and `set_up_again` as above. Its body names each |
| [Hold](#holds) set, renewed or ending soon | `days_left`, null if it has no end date |
| [Deletion of a record](#asking-for-a-deletion) or of [an ally's account](#who-is-told-that-an-ally-leaves) | `deleted_at_the_earliest` in UTC, or `deleted_on` once it is gone |
| Device marked as set up again | `moderator_id`, `new_device_id` |
| [Leaving alone](#what-the-allies-are-told) | `ends_at_the_earliest` in UTC, `declared_in_30_days`, `policy_days`, `days_left`, `waited_days` or `difference`, whichever the kind has |
| Moderator sign-in | `moderator_id`, `change`, `changed_at` |
| [Sign-in turned off or on](#turning-off-a-moderators-sign-in) | `changed_on`, the day in UTC |
| Sequence problem | `incoming_seq`, `last_heartbeat_seq` |
| Release that was [reported late](./trust-and-keys.md#what-the-server-records) | `reported_late`, `handed_over_at` |
| Silent on the DNS gateway | `last_heartbeat_at`, `last_dns_query_at`, `silent_secs`, `gateway_grace_sec` |
| [Silent device that uses its DNS profile](#gateway-witness) | `last_heartbeat_at`, `last_dns_query_at`, `heartbeat_grace_sec` |
| Access request | `request_id` |
| Check-in | `check_in_id` |
| Request to get in touch | `check_in_id`, `asked_at`. If it arrived five minutes late or more, the body says how late |
| Enrolled devices to check | `moderator_id`, `device_ids` |
| New device | `platform` from a fixed list, `moderator_id`, `first_device` |
| New rules | `moderator_id`, `version`, `loosened` as a number, `loosened_device_ids`, `unknown_device_ids` |
| [Repeated alerts](#repeated-alerts) | `repeated`, `from`, `to`. Its body also says how many there were. For content findings also `category`, `found_from` and `found_to` |
| Content finding that arrived five minutes late or more | `reported_late`, `found_at`. Its body says how late |
| Alerts that are [sent again](#alerts-that-are-sent-again) | `sent_again`, and `heard_since` for a missing device, or `device_ids` for several. Not what the first attempt had |
| Alerts that [did not fit](#delivery-and-failures) | `alert_count` |
| Weekly time-use digest | `from`, `to`. Its body also holds [the summary](#weekly-time-use-digest), and its device is `all-devices` |
| Reported events, releases, changed release key holders, MDM removal, channel tests, key check-ups and backups | None |

Every alert is sent immediately, except those that are [counted](#repeated-alerts). Earlier versions stored a `digest_mode` for each channel and never used it. The
setting is gone: a request that still has it is accepted and the field is ignored, and an older database keeps the
unused column.

### Repeated alerts

One program that keeps trying a blocked connection can cause many events in a minute, and a device can send a content
finding every minute. So `alert_groups.rs` counts the alerts about five kinds: `BYPASS_DOH_ATTEMPT`, `BYPASS_VPN_ATTEMPT`,
`BYPASS_QUIC_ATTEMPT`, `BYPASS_DNS_ATTEMPT`, and `LOCAL_AI_FLAGGED` with a valid [content finding](./protocol.md#content-findings).

- **The first is sent at once** and opens a window of 15 minutes for its kind and device, and for a content finding also
  for its category and action. Further ones in the window are
  counted, and do not make it longer. One message at the end says how many there were, at the highest severity among them.
- **Nothing else is held back**: no other kind, no other device, and no higher severity than was already sent in the
  window. Silence, sequence problems, removal, releases and grants are never counted.
- **Content findings are counted apart by category and action**, because each says something new: looking for a way around
  the filter is not adult content, and something that stayed open is not something that was blocked. Where it was, on a
  page or in a search, does not make a group of its own. The message gives the category in plain words and
  the count. It names neither the action nor a site, so two messages about one category can follow each other. A report that was
  refused as malformed, one that says that findings were lost, and one under a used ID are always sent on their own.
- **Windows go by when an alert arrives**, not by when the event happened. A device that was offline sends its findings
  together, so the first is sent and the others are counted. An alert about a finding that is five minutes late or more says how long
  before it was made, by the clock of the device. The message with the count does the same, measured from the first alert.
  A time later than the arrival counts as the arrival. The alerts about blocked connections do not say this.
- **Only alerts are counted.** Each event is stored, shown and logged as before, with its own severity.
- **The count is stored in the same transaction as the event**, so it survives a restart. If it cannot be read or stored,
  the alert is sent on its own.
- **The message goes out whatever became of the device**, to every channel that takes its severity at that time. If a
  channel did not get it, or the server stopped while sending, it is sent again after 15 minutes to those that lack
  it, 5 times in all. Then `ALERT_SUMMARY_NOT_SENT` goes into the audit log. After a crash, a channel can get it twice.
- **A window also ends when the clock is set** to before its start or past its end.

### Delivery and failures

Each delivery runs in a background task. The request or sweep that raised the alert does not wait for it.

- **Time limits.** The host lookup, and each attempt to connect, may take 5 seconds. A delivery may take 15
  seconds in total.
- **Queues.** For each channel, each device has its own share of the queue for the events that it reports. Each kind of
  alert that the server raises itself has a share of its own for each device, and so does an accepted release. In each
  share, alerts at `HIGH_TAMPER` or above are apart from the others. A share makes up to 4 deliveries at a time and
  holds up to 256 alerts, counting those under way. No share and no channel waits for another.
- **Alerts that do not fit** are counted. A `MORE_ALERTS` alert follows in the same share, with their number and the
  highest severity among them. If it does not arrive, its number counts for the next one, if there is one.
- **Failures are not retried**, except for the weekly digest, the [count of repeated alerts](#repeated-alerts) and
  [some alerts that are raised only once](#alerts-that-are-sent-again). Each one is written to the audit log as `ALERT_DELIVERY_FAILED`, with the channel's
  ID and kind, the reason, and the alert's kind, severity and device. Alerts that did not fit are
  recorded together, with an `alert_count` and the device. The entry has the time of the alert, not of the failure.
- **An unusable channel is skipped** and recorded as `ALERT_CHANNEL_UNUSABLE` for each alert it did not get.
- **When the server is stopped**, deliveries under way get to finish, and alerts still waiting are recorded as failed.
  The queue is only in memory. If the process is killed or crashes, alerts that were waiting or under way are not
  sent, except those that are [sent again](#alerts-that-are-sent-again), and no entry says so. The events behind them are already stored and appear in the console.

#### Alerts that are sent again

`alert_retries.rs` sends an alert again to each channel that did not take it, if nothing else would tell the ally:

- a missing device, a home device that is silent on the DNS gateway, and a silent device that still uses its DNS profile,
- a removed MDM profile, and an accepted release,
- an Apple device that does not answer pushes, or whose push token Apple rejects,
- a [lower protection tier](#a-lower-protection-tier),
- a release or a change of key holders that was asked for, a signed release, and changed key holders,
- new rules that loosen something, or may do so,
- a request to get in touch, and a new device,
- a [changed sign-in](#who-is-told) of a moderator,
- everything about [leaving alone](#what-the-allies-are-told) and the [deletion of a record](#asking-for-a-deletion) or of [an ally's account](#who-is-told-that-an-ally-leaves),
- a sign-in that was [turned off or on](#turning-off-a-moderators-sign-in).

Messages [about backups](#when-backups-stop) and [reminders of key check-ups](./trust-and-keys.md#reminders-of-a-check-up) or of [missed reviews](#reminder-of-a-missed-review) wait
there too, but keep their text. The rules are:

- **Each channel for itself.** A row in `alert_retries` is stored before the first attempt and deleted when the channel has
  the alert, so a channel does not get it twice, and a restart does not lose it. For a request to get in touch and a new device, the rows are stored in one
  transaction with the request or the audit entry itself. Only a crash between delivery and
  deletion, or a destination that takes an alert without saying so, can lead to a second copy.
- **The daily alert about [several missing devices](#a-device-that-stays-missing)** replaces an undelivered one of the
  same kind for that user. Sent late, it names each device that was silent then. It does not say whether they reported
  since, and it is sent even if one of them was released.
- **The wait grows.** The first is a minute, and each further one is twice as long, up to an hour. If the destination
  sends `Retry-After` in seconds, the wait is at least that long, up to an hour. A date in it is not read. The scheduler
  looks at each sweep, so an attempt can come later by one interval.
- **The text says that it comes late.** It has the kind, the severity and the time of the first attempt, but not its
  details. About a missing device, it says whether the device has reported since. A device that is back does not stop it,
  because nothing else would tell the ally about the silence.
- **It stops** when the channel is switched off or does not take the severity any more. For the two kinds of silence, it also stops when the device was released. A
  [reminder](#a-device-that-stays-missing) about the same silence replaces the earlier alert.
- **It ends after 78 attempts**, which take about three days.
- **The audit log** has the first failure as `ALERT_DELIVERY_FAILED`, then either `ALERT_DELIVERED_LATE` or
  `ALERT_GIVEN_UP`, with the number of attempts.

The server log also names the destination of a failed delivery, by scheme and host. It leaves out the rest of the
address, which can hold a token, and the other server's reply.

## Digest

`compute_user_accountability_digest` in `db.rs` builds the summary shown in the console: days since the
last severe event, a 0 to 100 protection score, counts for the window, suggested next steps, recent
check-ins and the [silent periods](#gap-ledger). Events are counted in the database without a limit. The streak and the score are `null` while no
active device has ever sent a heartbeat, and the console shows them as unknown. An ally with several people sees the
lowest of both numbers, which is unknown if one person's is. Released devices are left out of the count of healthy ones, and
a pause on a healthy device stands beside it. The digest is calculated on
request and is not sent on a schedule. Time use has [a route and a weekly alert of its own](#weekly-time-use-digest).

### Weekly time-use digest

`time_use.rs` and `weekly_time_use` in `db/usage.rs` sum up seven days of a user's [usage](#usage) on their calendar,
by the UTC offset of their latest usage.

- **Days.** Seconds per category over all of the user's devices. A day on which no device reported usage is `null`,
  shown as unknown, never as zero. A day that a [gap](#gap-ledger) overlaps is marked `incomplete`. `unread_seconds` is
  the time for which devices ran but could not tell which app was in front, summed over them, or `null` if none said. The
  text and the console show it from one minute. `unread_not_stated` marks a day with usage from a device that did not
  say it, as older clients do not. `browser_reported_seconds` is the part of the day's total under the app ID
  `web-browser`: time that [only a browser reported](./platforms.md#linux), because the device could not tell which app
  was in front. It is `null` on a day without usage. The text and the console show it from one minute, without an app or a website.
- **Outliers.** The usual for a category is its mean per day over the days with usage in the 28 days before the week.
  With fewer than 7 such days there is no usual and no outlier. A day is called out when a category reaches an hour
  and at least twice its usual, or two hours in a category with no usual, as in "Tuesday: 7h 12m social, about four
  times your usual".
- **Limits.** `limits_reached` and `limits_overridden` count the stored `vigil.limit.*` events of the week, or are
  `null` if there are none, because not every client measures limits (F-013 in [features](./features.md)).
  `signed_limits` has the `apps.limits` of the latest policy that each enrolled device can verify, as it is now. It is
  `null` for a device without a policy, or with one that the server cannot read. The alert leaves it out.
- **Apps without a category.** `uncategorized_apps` names the 20 apps with the most time that week among those stored as
  `uncategorized`, over all devices, and `uncategorized_apps_not_shown` counts the rest. No limit on a category covers
  them. The alert leaves them out.
- **Gaps and pauses.** `silence` and `pauses` for the same week, as in the digest.
- **Findings.** `findings` holds the [cross-check findings](#cross-checks) about time that starts in the week, with
  their evidence, oldest first.

`GET /api/v1/mod/users/{user_id}/time-use` needs an assignment in any role and the session in a header.
`GET /api/v1/user/{user_id}/time-use` is for the user and their own devices, with 30 requests a minute. Both show the
seven days up to today, take no query and write `USER_TIME_USE_VIEWED` with the dates to the audit log.

**The weekly alert.** After each sweep, `send_weekly_digests` adds a row to `weekly_digests` for the last full week,
Monday to Sunday, of every user who had an enrolled device in it. A server that was not running at the end of a week
adds up to three weeks it missed. It then sends each row that is due as a `WEEKLY_TIME_USE_DIGEST` alert at `INFO`,
whose body is the week in plain text: categories with durations per day, outliers, limits, gaps, findings and
pauses. Each finding gives its summary and confidence, then what each signal said, then the signals that were not
reported, or says that its evidence was not recorded. It names no app, website or device. Users have no alert channel, so only moderators get it.

- The row records which channels have the alert, so a restart neither sends it again nor skips it.
- A delivery that fails is recorded as for any alert, and the row as `WEEKLY_DIGEST_DELIVERY_FAILED`. An hour later
  the alert goes again, only to the channels that do not have it. `WEEKLY_DIGEST_SENT` follows when all have it.
- A digest that has not reached every channel 28 days after its week is marked `not_sent`, with a
  `WEEKLY_DIGEST_NOT_SENT` audit entry.
- The sweep waits for these deliveries, [15 seconds](#delivery-and-failures) at most each.

`log_checkpoint` in the digest, and in the user's summary, is the latest [signed checkpoint](#log-chain) of the
server's log, or null before the first one. The console offers it to moderators and users as a file to save. Nobody
holds a copy unless they save one.

### Trends and goals

`trends.rs` and `db/trends.rs` show a person their time per category for each day of this week and of up to 12 weeks before,
Monday to Sunday (#696). They read the stored [usage](#usage) and keep nothing more, so trends reach back only as far as
`--usage-retention-days`. A week of which some days were deleted already is left out.

Each day has a `state`:

| State | Meaning |
| --- | --- |
| `full` | Every device that was enrolled on the day, or reported for it, measured all of it |
| `partial` | Some time was measured, and some may be missing |
| `unknown` | No device reported any time. `categories` is `null` |
| `today`, `future` | The day is not over, or has not begun |
| `not_kept` | The day is older than what the server keeps |

- **Measured in full** means that the device reported for every hour from midnight to midnight, could tell which app was in front for all but
  a minute, sent a report after the end of the day, and has no [gap](#gap-ledger) in it. Midnight is the device's own, by the UTC offset
  of each hour. So a day with a clock change has 23 or 25 hours, and devices in two time zones each have their own day.
- **A computer that was off or asleep has no full day**, because the server cannot tell that from Vigil being switched off. Many
  people's days are therefore `partial`, and the console says why. A device that never reported time in apps is named in
  `devices_without_reports`. While it is enrolled, no day is full.
- **`hours_measured`** is in how many of the 24 hours of the clock at least one device could tell which app was in front for all but a minute, or `null` if
  no device said. The console shows it for a day in part, as "measured 14 of 24 hours", unless it is 24 and another device is missing. A device that
  ran for a few minutes of an hour counts for that hour.
- **Comparison.** `change` compares a week with the one before it, weekday by weekday, for the days that are over and have time in
  both. It is `incomplete` if one of those days in either week was not full, and `null` if there is nothing to compare. Today is never compared.
- **A goal** is at most so many minutes a day in one category. On each day since it was set it is `met`, `within`, `over`, `unknown` or `today`.
  Only a full day can be `met`. `within` is a day that is over, with some time in apps, of which part was not measured, and no more than the goal in
  the rest. It is never counted, worded or shown as met. `unknown` is a day for which no time in apps was reported. More time than the goal is `over` on any day, because it is certain. Days in a row are not
  counted, and there is no score. New minutes also apply to the days before, so nobody starts over.
- **A goal does nothing.** It blocks nothing and sends no alert.
- **Goals are for the person only.** No route for moderators has one. The log entries `HIDDEN_GOAL_SET` and `HIDDEN_GOAL_REMOVED` are in
  no list for them, and `HIDDEN_GOALS_CHECKED` is written at every look, so that a missing number does not show that there is a goal. Allies make the
  codes for signing in, so one of them could open the page as the person. The console says this. Whether allies should see goals is not decided.
- **Reading** writes `USER_TIME_USE_VIEWED` with the dates, as for the week of time use. It is limited to 60 requests a minute, and changes of goals
  to 60 an hour.

A [copy of the record](#a-copy-of-the-record) has the goals.

## DNS gateway

`dns_gateway.rs` answers RFC 8484 DNS-over-HTTPS queries at `/dns-query`. It runs the same `vigil-core`
checks as the daemon and can also use a compiled blocklist.

In the shipped binary:

- `/dns-query` uses a built-in profile: anti-bypass, SafeSearch and ECH stripping, forwarding to
  `9.9.9.9:53`. That profile has no blocklist, denied domains or denied categories.
- `/dns-query` never attributes a query to a device. A header that names one is ignored.
- `/dns-query/{profile_id}` answers for the device whose [secret profile](#dns-profiles-of-devices) that is, and
  returns 404 for any other ID, a revoked profile and a released device. Profiles without a device can still be
  registered from Rust code only (`DnsGateway::register_profile`).
- DNS over TLS is a stream handler (`handle_dot_stream`) with no listener.
- The WireGuard client config is a render function with no command or route.

### DNS profiles of devices

A moderator who may act for a user makes a profile for one of the user's devices. The device, or whatever the person
sets up for it, uses `/dns-query/{profile_id}` as its DNS-over-HTTPS resolver.

| Route | What it does |
| --- | --- |
| `GET /api/v1/mod/devices/{device_id}/dns-profiles` | Any assignment, a viewer too. The device's profiles without their secrets, whether the device is checked for heartbeats without queries, and when the gateway last answered one of its queries. It counts as a view of `devices` |
| `POST` on the same path | An acting role, checked again in the transaction. Makes a profile and returns its secret path `doh_path`, and `doh_url` if the operator set `--public-address`. 409 if the device has one in use or was released |
| `POST /api/v1/mod/devices/{device_id}/dns-profiles/rotate` | The same, in place of the profile in use, which stops answering at once. 409 if there is none |
| `DELETE /api/v1/mod/devices/{device_id}/dns-profiles` | An acting role. Revokes the profile in use, which stops answering at once. 404 if there is none |

- **The ID is the only proof of the device**, because a DoH client sends nothing else. Anyone who knows it can make the
  device look active on the gateway, so it is `dgw_` and 256 bits from the operating system's random source, in
  unpadded base64url, with nothing of the device in it. `is_secret_profile_id` accepts only that form, and the gateway
  refuses to bind a device to any other ID, also one registered from Rust code (`DnsGatewayError::WeakProfileId`).
- **Shown once.** Only the answer that makes it has the secret, with `Cache-Control: no-store`. The server stores its
  SHA-256 in `gateway_profiles`, as it does for session tokens, and looks a query up by that hash. Nobody can read the
  ID again, the moderators and the operator included: a lost one is rotated.
- **At most one profile of a device is in use.** Revoked ones stay, so that the moderators can see what was handed out.
  The audit log has `GATEWAY_PROFILE_CREATED`, `GATEWAY_PROFILE_ROTATED` and `GATEWAY_PROFILE_REVOKED`, with the
  profile's row ID (`gwp_...`) and never the secret.
- **What it answers.** The policy in force for the device, as `get_latest_policy` finds it and as the device would
  verify it with the key of the moderator who signed it, and the compiled list that the policy names. A device without
  a policy gets the built-in profile. If the policy in force does not verify, the profile is not served at all, so
  that nothing looser answers in its place. If the list is missing, the gateway refuses the names it would check
  there.
- **When it changes.** The server loads the profiles before it serves, and syncs them again after a policy is
  published, after a list is uploaded, and at every sweep, which also catches a change no route passed on. A route
  that makes, rotates or revokes one changes the gateway at once. A query to the profile of a released device is
  refused before the next sync.
- **Each query counts as activity of the device.** It sets `last_dns_query_at` in `gateway_witness` and
  [counts as contact](#closing-a-setup-that-never-finished). The server stores no lookup, and logs none.
- **`witness_grace_sec`**, from 300 to 604,800 seconds, may be sent when a profile is made or rotated. Then the device is
  also checked for heartbeats without queries, below. Without it, it is not, because a device that has the address
  may not use it everywhere. It comes as the one field of a JSON object, declared as `application/json`, of at most
  256 bytes. The body is read only after the moderator is known to be allowed to act; no body, or `null`, means the defaults.
- **In the console**, `web/src/dns-profiles.ts` lists the profiles of the device that a moderator chooses, a viewer's
  too, and gives an acting moderator buttons to make, replace and revoke one, the last two after a question. It shows
  the secret address once, as text with a button that copies it: `doh_url` if the server has it, or else the page's own
  origin and `doh_path`. It drops the address when another device is chosen, when the moderator hides it, and when the
  session ends, and never puts it into storage, an input or a status message. Nothing reads the list until a device is
  chosen, because each read counts as a view.

### Gateway witness

The sweep compares the gateway with the heartbeats of devices that have a profile, in both directions
(`gateway_profiles::sweep`, after the dead-man's switch). Both read the time from `ServerClock`.

- **Queries without heartbeats.** If the profile of a device answered a query after a heartbeat of the device was
  overdue, the device is on and in use while Vigil on it does not report, which a dead battery cannot explain. The
  silence is measured as the dead-man's switch measures it, with the same [travel window](#device-states), and never
  for a released device or a closed setup. The server writes `GATEWAY_USED_WHILE_SILENT` to the audit log and sends
  all moderators of the user a `GATEWAY_USED_WHILE_SILENT` alert at `HIGH_TAMPER`, with the times and the grace. It is
  reported once for each silence: the entry is stored in the transaction that checks that none was stored since the
  last heartbeat, and the alert is [sent again](#alerts-that-are-sent-again) until a channel has it. It is a notice and
  not a tamper event, because a new event kind would change the wire format. The silence itself is in the
  [gap ledger](#gap-ledger), and `gateway_saw_silent_device` attaches the query to it.
- **Heartbeats without queries** (`GatewayWitness::sweep`), for a device checked with `witness_grace_sec`. If it sends
  heartbeats but its profile answered no query for longer than that, counted from the last query or from when the
  profile was made, whichever is later, the server records `GATEWAY_WITNESS_MISSING` at `HIGH_TAMPER` and alerts. The
  mark that a device was reported is stored together with the event, so a failed sweep reports it the next time, and a
  new query clears it.

### Weekly review

Each moderator who may act for a user is asked to look at the user's last full week, Monday to Sunday on the user's
calendar, and to say that they did. The user sees who did, on which day, and who missed a week.

- **Which reviews are expected.** A row in `weekly_reviews` says so. The sweep and each route below add one for the last
  full week and each moderator who had an [acting role](./trust-and-keys.md#assignment-rules) by the end of it, if the user had an
  enrolled device in it. A moderator who loses that role is not expected to review the week that is open.
- **The state of a review** is `open` until the next week is over, then `missed`. A review that was made is `reviewed`, and
  two triggers keep it from being changed or deleted. A missed week cannot be reviewed later.
- **A week without a row was not expected or is not known.** If the server was off from the end of one week to the end of
  the next, nobody could review it, so it is not called missed. The console says so.
- **Only the moderator's own `POST` makes a review.** Reading a page never does.
- **`days_with_usage` is the number of days with usage that the server had at the time of the review.** The console says
  that the rest was unknown. Usage that arrives later does not change it.

| Route | What it does |
| --- | --- |
| `GET /api/v1/mod/users/{user_id}/weekly-reviews` | Any assignment. Returns the [time use](#weekly-time-use-digest) of the last full week, whether the caller can review it, and their own reviews of the last 8 weeks with their notes. It counts as a view of `time_use` |
| `POST` on the same path | An acting role, checked again in the transaction. Takes `{"to": "2026-12-20"}`, the last day of the week, and an optional `note`. 409 if that is not the last full week, if no review is expected from the caller, or if they made it |
| `GET /api/v1/user/{user_id}/weekly-reviews` | The user's own session. Returns the reviews of all moderators for the last 8 weeks, with days and never times |

**The note is for its writer only.** It has at most 500 characters. [Binary data](../no-image-data.md) and anything that
looks like a signing key are refused, and no error repeats it. No answer to anybody else has it, and neither has an alert, a log or
the audit log. **The user can learn that it exists:** [a copy of their record](#a-copy-of-the-record) says how many notes each moderator
wrote, and not for which weeks. The console tells the moderator so before they write one. Co-moderators learn nothing. `WEEKLY_REVIEW_SIGNED` in the audit log has the
date only. **It is stored in the clear until #38**, so whoever has the database or a backup
[can read it](./private-data.md).

#### Reminder of a missed review

A moderator who missed a week gets one `WEEKLY_REVIEW_MISSED` message at `WARN` through their own alert channels. It says
how to review the week after it, which can still be done. It names no person and no device, and says nothing about notes.

- **One for each missed week**, also if the moderator missed it for several people. If it became missed for them at different
  times, because they live in different time zones, the first counts.
- **Nobody else is told.** The user sees the missed week when they look at their page. Co-moderators do not see it.
- **Only while it is of use:** the moderator may still act for the person, and the week after the missed one waits for
  their review. A viewer, a former moderator, and one who reviewed that next week already get none. A week that was
  missed longer ago, for example while the server was off, causes none either.
- **A restart** neither repeats nor loses one. `reminded_at` in `weekly_reviews` is stored in one transaction with a row for each
  channel in [`alert_retries`](#alerts-that-are-sent-again). If no channel takes it, nothing is stored, and it comes as soon as one does
  in the same week. Before each attempt, the server checks again that it is still right.
- **It is not a tamper signal.** It stores no event and changes no device's state.

### Query limit

Anyone who can reach `/dns-query` can use it, so the server answers at most 3,000 queries a minute for one source
address, on both paths together. `--dns-queries-per-minute` changes the number. Further queries get a 429 until
the minute ends. IPv6 addresses count per /64 network. The counters have a fixed size, as for
[sign-in attempts](#sign-in-attempts).

**Behind a reverse proxy, the source is the proxy**, because the server ignores `X-Forwarded-For`. The number is
then the total for all clients. It bounds the work and the traffic to the upstream resolver, but it does not tell
clients apart: a stranger can still use the resolver, and can use up the minute for everyone. To prevent that,
[restrict the path in the proxy](../dns-gateway.md#21-dns-over-https-rfc-8484).

## Apple MDM

`mdm.rs` handles `Authenticate`, `TokenUpdate` and `CheckOut` check-ins, and hands queued commands to
devices that connect. Supported commands are `InstallProfile`, `Restrictions`,
`InstalledApplicationList`, `DeviceLock` and `RemoveProfile`.

**Authentication.** Each download of `/api/v1/mdm/enroll-profile/{device_id}` creates a random 256-bit
secret for that device and puts it, with the device ID, in the profile's `CheckInURL` and `ServerURL`.
The server keeps only a hash. Check-in and connect requests need both values, and:

- The first `Authenticate` binds the secret to the UDID it names. Every other message needs a bound
  secret and the same UDID.
- That first `Authenticate` needs the moderator who generated the profile to have an acting role for the device's user.
  Otherwise it is refused with reason `issuer_role_ended`, and binds and pins nothing. The role is checked in the
  transactions that pin the certificate and bind the secret. A bound secret keeps working whatever the role is.
- A UDID enrolled for one device cannot be enrolled for another. To enroll the hardware again, generate
  the profile for the original device record.
- A secret stops working at `CheckOut`, when the same UDID authenticates with a newer one, or, if it was
  never used, when another profile is generated for the device or [the sign-in of its moderator changes](#unused-codes-end-with-a-change-of-the-sign-in). Unused secrets do not expire otherwise.
- Refusals are `403`, never `401`, because an Apple device removes its MDM profile when it receives a
  `401`. A refusal that involves a known secret is written to the audit log as `MDM_REQUEST_REFUSED`.
  Other refusals only produce a warning in the server log. Both are [bounded](#repeated-refusals).

**Request signatures.** The profile sets `SignMessage`, and `/api/v1/mdm/enroll-profile/{device_id}`
refuses `sign_message=false`. Every check-in and connect request must carry an `Mdm-Signature` header: a
CMS detached signature over the raw body, made with the device's identity certificate and carrying that
certificate. `mdm_signature.rs` checks it before the body is read:

- One signer, named by issuer and serial number, with RSA PKCS #1 v1.5 (2048 bits or more) or ECDSA on
  P-256 or P-384, and SHA-256, SHA-384 or SHA-512. When attributes are signed, the content type must be
  `data` and the message digest must match the body. Anything else is refused.
- The first signed request accepted with a secret, normally its `Authenticate`, pins the SHA-256
  fingerprint of the signer's certificate to that secret in `mdm_signing_certificates`. Every later request
  with the secret must be signed by the same certificate. A device with a new identity certificate needs a
  new profile.
- A missing, unreadable or wrong signature is refused with reason `signature_missing` or
  `signature_invalid`, and a valid signature from another certificate with `certificate_mismatch`.

The server does not issue the identity certificate and does not check who issued it. The pin ties the
secret to whichever device used it first, so whoever holds an unused profile can still enroll in its
place. A secret already bound before pinning existed is pinned by its next signed request.

**The secret is in the query string, so keep it out of the proxy's logs.** Apple has the device call
`CheckInURL` and `ServerURL` exactly as the profile gives them and sends no header that the server could set, so
the secret cannot move. `vigil-server` writes no request URLs to its own log, but a reverse proxy usually does. For
`/api/v1/mdm/checkin` and `/api/v1/mdm/connect`:

- **Forward the query string unchanged.** The server reads `device_id` and `secret` from it, and refuses the
  request with `403` without them.
- **Log the path without the query.** In nginx, `$request` and `$request_uri` contain it and `$uri` does not. The
  error log always writes the full request, at every level, and its format cannot be changed. So turn it off for
  these paths. A failure still shows in the access log by its status, such as `502`:

  ```nginx
  log_format vigil_mdm '$remote_addr [$time_local] "$request_method $uri" $status';
  location /api/v1/mdm/ {
      access_log /var/log/nginx/vigil-mdm.log vigil_mdm;
      error_log /dev/null crit;
      proxy_pass http://127.0.0.1:8080;
  }
  ```

- **Do not send these paths through a cache, CDN or analytics service** that records URLs.

The downloaded profile carries the same secret, so treat the `.mobileconfig` as a credential too.

**Enrollments from before enrollment secrets existed.** Their records are kept, but their profiles carry
no secret, so the server refuses the device's requests. That includes the `CheckOut` sent when the profile
is removed, so **removal is not reported until the device is enrolled again** with a newly generated
profile. A device enrolled again under the same device record keeps its history and queued commands. An old
enrollment that had no device record is linked to the new one, and its undelivered commands are cancelled.
Until then no moderator can read it or queue commands for it: both `/api/v1/mod/mdm/devices/{udid}` routes
return 403, because nothing says whose device it is.

A `CheckOut` stores an `MDM_PROFILE_REMOVED` event, marks the linked device `degraded` and alerts.

### Waking a device with a push

A device fetches commands only when it connects. So when a moderator queues a command, `apns.rs` asks Apple's push
service to wake the device: `POST /3/device/{token}` to `https://api.push.apple.com`, over HTTP/2, with the push
certificate as the TLS client identity, `apns-topic` set to the topic in the certificate, `apns-push-type: mdm`, and
`{"mdm": "<PushMagic>"}` as the body. The token and push magic are those of the device's last `TokenUpdate`. The server
connects to Apple for this, so a self-hosted server has to be allowed to reach that host.

- **The certificate stays in files.** `--apns-cert` names the PEM certificate and `--apns-key` its key. The server reads
  them once at the start and never stores either in the database. It reads the topic from the `UID` of the certificate's
  subject, and when it ends. It does not start with one of the two options without the other, or with files that
  cannot be used. `--apns-endpoint` names another address of the service, https, or http for loopback only, which the
  tests use.
- **Without a certificate the server starts**, and says in its log and in the [operator's status](#operator-accounts)
  that managed Apple devices are not woken. A queued command then waits until the device connects for another reason.
  The wish to wake it is still stored, so a certificate named later wakes it.
- **The operator is warned before it ends.** The log at the start, and the status, say when it ends, and call it
  `expires_soon` 30 days before and `expired` after.
- **A failed push is tried again.** `mdm_pushes` has a row for each device that is waited for, made when a command is
  queued. The first attempt is made at once. The [sweep](#dead-mans-switch) makes the next after a minute, and each later
  wait is twice as long, up to an hour. Pushes that Apple took go on in the same rhythm until the device connects. The
  row ends when it connects, checks out, or has no undelivered command left. A new token from `TokenUpdate` starts the
  count again.
- **A device that does not answer is a finding.** After 4 pushes that Apple took without the device connecting, the server
  writes `MDM_PUSH_UNANSWERED` to the audit log, with the count and the times, and alerts the user's moderators at
  `WARN`. It keeps pushing and does not report the same wait again.
- **A rejected token is a finding.** When Apple answers `410`, or `400` with `BadDeviceToken` or `DeviceTokenNotForTopic`,
  or the stored token is not base64, the server writes `MDM_PUSH_TOKEN_REJECTED` with the status and reason, alerts at
  `HIGH_TAMPER` and stops pushing to that token. `410` is what Apple answers after the profile was removed or the device
  erased.
- **Other failures are the server's.** No answer, `403` for a refused certificate, `429` and Apple's `5xx` are tried
  again and counted for the operator, and tell no moderator.

## Health and metrics

`metrics.rs` holds the readiness checks and the counters. Neither holds a user, a device's ID or name, a domain, a
note or anything else from a user: only states, counts and times.

`GET /api/v1/health` answers 200 whenever the server can answer, for a liveness probe. `GET /api/v1/health/ready`
returns the same body, and answers 503 unless every check is `ok`, for a reverse proxy, `systemd` or an uptime
monitor. The body has `status` (`ok` or `degraded`), `checks`, `server_unix_ts` and `server_pk_b64`. Each check is
`ok`, `failing` or `unknown`, and `unknown` never counts as `ok`:

| Check | `ok` when |
| --- | --- |
| `database` | The database answers a query |
| `server_keys` | The database belongs to the keys the server loaded, or nothing has used it yet |
| `deadman_sweep` | The last [sweep](#dead-mans-switch) ended within twice the interval (at least 60 seconds) and it and the gap ledger update succeeded. `unknown` without a scheduler, and before the first sweep for that long |
| `alert_delivery` | The alert dispatcher was not stopped |

`GET /api/v1/metrics` returns counters in the Prometheus text format. It needs the token from
`--metrics-token-file` or `VIGIL_METRICS_TOKEN`, sent as `Authorization: Bearer TOKEN`, and answers 404 when the
server was started with neither. A refusal is recorded as [a repeated refusal](#repeated-refusals). Counters live in
memory and start again at 0 when the server starts.

| Metric | What it counts |
| --- | --- |
| `vigil_uptime_seconds` | Seconds since the server started |
| `vigil_check_ok{check}` | 1 for each readiness check that is `ok`, else 0 |
| `vigil_devices{deadman_state}` | Devices in each [state](#device-states), every state listed, across all users. A device whose [unfinished setup was closed](#closing-a-setup-that-never-finished) counts as `setup_closed` instead |
| `vigil_heartbeats_accepted_total` | Accepted heartbeats |
| `vigil_deadman_sweeps_total`, `vigil_deadman_sweep_failures_total` | Sweeps, and those that failed |
| `vigil_deadman_last_sweep_age_seconds`, `vigil_deadman_last_sweep_duration_microseconds` | When the last sweep ended and how long it took. Absent before the first |
| `vigil_alert_deliveries_total{result}` | Alert deliveries that were `delivered`, `failed`, or `dropped` because too many waited for the channel |
| `vigil_alert_deliveries_waiting` | Alerts waiting for a channel or being delivered now |
| `vigil_dns_queries_rate_limited_total` | DNS queries refused by [the query limit](#query-limit) |
| `vigil_last_backup_timestamp_seconds` | When [the newest copy of the database](#age-of-the-last-backup) was made. Absent if none is known |

## Audit log

`append_audit_log` in `db.rs` writes rows with an actor, an action, a target and JSON details. Covered
actions include registration, user creation, assignments, enrollment tokens, policy publication, grants,
quorum steps, offline codes, login codes, user access, views of usage and of the week of time use, the
[weekly digest alert](#weekly-time-use-digest), MDM activity, dead-man alerts, releases,
[refused sign-ins](#sign-in-attempts) by moderators, [refused alert destinations](#where-alerts-may-go),
[alerts that were not delivered](#delivery-and-failures) and [replaced server keys](./trust-and-keys.md#lost-keys).

**Everyone assigned to a user can read the entries about that user, so an entry holds no text that a device, a user or
a moderator wrote.** It has identifiers, numbers, and values from fixed lists. `GRANT_ISSUED` names the kind of scope
but not the domain or app, and a release request or a registration is logged without its reason or email address. The full
record stays with the request or grant. Policies, grants and MDM commands carry an ID that the moderator's client
chose, and that ID is logged as it is. A platform the server does not know is logged as `other`,
an Apple UDID only if it looks like one, and the response to an MDM command names the command only if it exists.
Entries that an earlier version wrote are kept as they are.

A change that the assignment rules refuse is logged as `ASSIGNMENT_CHANGE_REFUSED`. A later signature that does
not complete a release is logged as `UNENROLL_QUORUM_NOT_COMPLETED`, with the moderators whose signatures
counted and those whose role had lapsed. Changes of the key holders have the same three entries, starting with
`KEY_HOLDER_CHANGE_`. A set that a device reports for the first time is logged as `RELEASE_KEYS_REPORTED`. A grant stored
for a device whose pinned moderator key the server does not know is logged as `GRANT_PINNED_KEY_UNKNOWN`. The first time
that a device fetches a grant is logged as `GRANT_FETCHED`, with the ID of the grant.

A [key check-up](./trust-and-keys.md#key-check-ups) is logged as `KEY_CHECK_STARTED`, and its result as `KEY_PROVEN` or
`KEY_CHECK_FAILED`, with the key ID and, for a failure, `expired` or `wrong_signature`. The result has one entry for each
user of the moderator, so that the user's other moderators see it.

Alert channel changes are logged as `ALERT_CHANNEL_CREATED`, `ALERT_CHANNEL_UPDATED`, or
`ALERT_CHANNEL_DISABLED` when a channel is saved or changed and is then off. The entry holds the channel's
ID, kind, minimum severity and whether it is enabled, and never its destination or credentials. A test is logged as
`ALERT_CHANNEL_TESTED` before it is sent. One that fails is logged [like any other alert](#delivery-and-failures), but with
the same reason for every destination that cannot be used.

A request for a code to an email address is logged as `ALERT_EMAIL_CODE_REQUESTED`, without the address.

Moderators' sign-ins, sign-outs and check-ins are logged as `MODERATOR_LOGIN`, `MODERATOR_LOGOUT` and
`MODERATOR_CHECK_IN_CREATED`. The entry for a check-in, also for `USER_CHECK_IN_CREATED`, has its ID, and neither the mood
nor the note. A
`MODERATOR_REGISTERED` entry names the new account itself. In one from before schema version 14 it can be the moderator who created the
account. Every read of a user's usage or week of time use is logged, and for each kind of record
[the first view of a day](#who-opened-a-record).

### Who sees which entries

`GET /api/v1/mod/audit` returns the latest 200 entries that concern the moderator who asks:

- what they did themselves, and what happened to their account or alert channels
- password changes, recoveries and [deletions of the account](#deleting-an-allys-account) of [moderators who share a user with them](#who-is-told)
- everything about a user assigned to them in any role, with that user's devices, requests, policies, grants and MDM
  commands, whoever did it. The assignment counts as it is now, so a new moderator also sees earlier entries
- entries about the server itself, which name no target. `SERVER_KEYS_REPLACED` has the IDs of devices and channels,
  so each organization gets its own

Every entry has the [organization](#organizations) of whoever acted, or else of its target, and nobody sees one of
another organization. The [log chain](#log-chain) does not cover this column. Whoever can change the database could
hide an entry from the console with it, but `vigilctl verify-log` reads every row whatever the column says.

Entries about anybody else are left out without a note, and so are those about [hidden holds](#hidden-holds), [who ended a deletion](#what-an-ally-can-conclude-from-a-deletion-that-ended) and [goals](#trends-and-goals), whose actions begin
with `HIDDEN_`. Whoever has the database file still sees all of them.

### Log chain

The code only inserts rows into `audit_log` and `tamper_events`, and removes them only with [a whole record](#deleting-a-record). Both are linked into
[one hash chain](./protocol.md#log-chain), so a later change to a row can be found.
[What that proves](./trust-and-keys.md#what-the-log-chain-proves) depends on somebody keeping a checkpoint.

- **A row and its place in the chain are stored in one transaction.** Where the change that a row describes uses
  `Database::in_transaction`, it is part of that transaction too. Many moderator routes write their audit entry
  after the change, in a second transaction.
- **The server signs the head of the chain** with its Ed25519 key after a sweep, when the chain has grown and the
  latest checkpoint is an hour old or was signed with another key. The log is flushed to disk first, so a power
  failure does not leave it shorter than a checkpoint that was given out.
- **Rows from before the upgrade are not in the chain.** Their chain columns are null. The start of the chain
  records how many there were, so adding or deleting one is found, but editing one is not.
- **The server does not start** if the rows are chained and the `log_chain` row is gone. Restore the database.
- **Do not run an older version on an upgraded database.** The rows it writes are outside the chain, and
  `verify-log` reports them. Releases with a schema version refuse a newer database; older ones do not.
- `heartbeats`, and every other table, are not in the chain.

To check a database, run this on a machine that can read it. The server may keep running.

```sh
vigilctl verify-log --db vigil.db --checkpoint vigil-log-checkpoint.json --server-key <server_pk_b64>
```

It prints how many entries the checkpoint covers, how many came later and how many older rows are not covered, or
says what is wrong and exits with an error. `result` says in words whether a deletion removed entries, and `deletions`
has each one, with its random ID, its time (`removed_at`), who started it (`person`, `operator` or `schedule`) and how
many entries it removed. Copy a database with SQLite's backup command, or copy its `-wal`
file too. Without that file the latest entries are absent, and the log looks truncated. So does a database
restored from a backup that is older than the checkpoint.

### Backup and restore

A backup is the database and its key file (`vigil.db.keys`, or `VIGIL_SERVER_KEYS`), taken together. Neither
is any use without the other: the server refuses a database without its own keys, and the keys alone hold no data.
The [mail account](#email-from-the-servers-account) is a file of its own that the operator sets up again.

1. Copy the database with SQLite's online backup, for example `sqlite3 vigil.db ".backup vigil-backup.db"`, while
   the server runs. It includes what is still only in the `-wal` file. Copying `vigil.db` on its own does not.
   `VACUUM INTO` is not a substitute, because it can renumber the rows that events are ordered by.
2. Copy the key file, and save the `log_checkpoint` from the [digest](#digest) at the same time.
3. To restore, put both files and the newest [list of deletions](#the-list-for-backups) in a new directory and start `vigil-server` with `--db` pointing at the copy. Check
   the log with `vigilctl verify-log` against the checkpoint, as above.

Enrolled devices carry on without enrolling again. Their next heartbeat continues the sequence, and the time the
server was away is recorded in the [gap ledger](#gap-ledger). What happened after the backup is lost.

`crates/vigil-daemon/tests/restart_survival.rs` restarts the server and the daemon, and restores a backup taken
while a device is enrolled. `a_backup_of_a_running_server_restores_a_log_that_verifies` in
`crates/vigil-cli/tests/verify_log.rs` runs `verify-log` on a restored copy.

### Age of the last backup

`--backup-dir` names the directory in which `vigil-backup` keeps its copies. `backups.rs` reads the names, sizes and times
in it and never opens a copy (it also keeps [the list of deletions](#the-list-for-backups) there), so **a recent copy says nothing about whether it can be restored**. The server looks each time
that someone asks.

- **A copy counts** if it is a file with a name such as `vigil-20260101T000000Z.db` and is not empty. The script gives
  that name only to a copy that it finished and checked. Before that the name ends in `.partial`.
- **Its time** is the one in the name or that of the file, whichever is earlier, because copying a file again makes it look
  new. A copy more than five minutes ahead of the server's clock is left out.

`GET /api/v1/mod/last-backup` returns `state`, `server_unix_ts` and, for the first two states, `made_at`:

| `state` | Meaning |
| --- | --- |
| `recent` | The newest copy is at most two days old |
| `old` | It is older than that. The timer makes one a day |
| `none_found` | The directory has no copy that counts |
| `unreadable` | The directory could not be read, or did not answer within three seconds |
| `not_set_up` | The server was started without `--backup-dir` |

Only the first is not a warning in the console. The server's log says why no copy is known, once for each reason. The path of
the directory is there and in no answer.

**Moderators and [operators](#operator-accounts) see this, and users do not.** A user can do nothing about a backup, while a moderator can speak to whoever runs the
server. It would also tell a user who is under pressure when the record could be lost for good. The health routes need no
session, so they leave it out too, and an old backup does not make the server unready.

#### When backups stop

With `--backup-dir`, `watch` in `backups.rs` looks at the copies at the end of each sweep. Moderators get one message,
`BACKUPS_STOPPED`, when backups stop, and one, `BACKUPS_RUN_AGAIN`, when they run again.

- **Stopped** means that the newest copy the server has seen is more than four days old. If it has never seen one, the four
  days start when it first looks. A directory that is empty or cannot be read does not change that time, so an hour without
  the drive sends nothing. Time in which the server was off counts, so a server that was off for a week can send both
  messages after its start.
- **Run again** means that there is a copy which is at most four days old. It is said only after "stopped".
- **Once each time.** `db/backup_watch.rs` stores that backups have stopped, together with a row in `alert_retries` for each
  channel, in one transaction. The next sweep sends them, and [again](#alerts-that-are-sent-again) to a channel that did not
  take them. So a restart neither repeats nor loses a message. One that a channel still lacks when things change is dropped.
- **Who gets it:** the channels of every moderator that are on and take `WARN`, whomever they support. Both messages are
  `WARN`, because a higher level would claim tampering. A channel for more severe alerts only gets neither. Users get
  neither, for the reason above.
- **What it says:** that it is about the server and not about a person or a device, and to tell the person who runs the
  server. It never has the path.
- **Alerts about devices** are not affected. The messages have [a share of the queue](#delivery-and-failures) of their own,
  store no event and change no device's state.
- **Without `--backup-dir`** nothing is sent, not even a message that was still waiting.

### Repeated refusals

A caller who is not signed in can repeat a refused request without end, so `RefusalLog` in `refusals.rs`
records the first five of each kind in an hour one by one, or only the first where the table says so. It counts
the rest and records the number once the hour is over. The hour starts with the first refusal. The counts are in memory, so a restart loses those
not yet recorded.

| Refusal | Recorded in |
| --- | --- |
| Setting up the server without a bootstrap token that works | Server log |
| An MDM request without a known enrollment secret | Server log |
| An MDM request with a known secret that is not valid for it or whose issuer may not act any more, or whose `Mdm-Signature` is missing, invalid or from another certificate, counted per device and reason | Audit log, as `MDM_REQUEST_REFUSED`. The entry with the number has it in `further_refusals` |
| A signed request from a released device, counted per device. Only the first is recorded | Audit log, as `RELEASED_DEVICE_REFUSED`, with the number as above |
| A signed request above [the device limit](#device-and-enrollment-limits), counted per device. Only the first is recorded | Audit log, as `DEVICE_REQUEST_LIMITED`, with the number as above |
| A DNS query above [the limit](#query-limit). Only the first is recorded | Server log, without the address |
| An enrollment above [the limit](#device-and-enrollment-limits). Only the first is recorded | Server log, without the address |
| An enrollment that [the user's rules](#enrollments-that-cannot-finish) would stop, counted per user and reason. Only the first is recorded | Audit log, as `ENROLLMENT_REFUSED`, with the number as above |
| A request for `/api/v1/metrics` without the metrics token | Server log |

[Refused sign-ins](#sign-in-attempts) have their own limit. Refused login codes, enrollment tokens, device
signatures and malformed DNS queries are answered with an error and recorded nowhere, and neither are the health routes.
