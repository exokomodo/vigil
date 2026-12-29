# `crates/vigil-server/AGENTS.md`

The control plane. The root [`AGENTS.md`](../../AGENTS.md) applies here too.
[`server.md`](../../docs/architecture/server.md) lists every table and route, and how each route authenticates.
Update it in the same change as the code.

## Schema

All tables are created in `Database::init_connection` in `src/db.rs`, in one batch of `CREATE TABLE IF NOT EXISTS`
statements that runs at every start. `PRAGMA user_version` holds the schema version, and `UPGRADES` lists the steps
from each version to the next. The batch, the steps and the new version are one transaction, and a database with a
version newer than `SCHEMA_VERSION` is refused. Therefore:

- **A new table or index is safe.** Add it to the batch, and existing databases gain it at the next start.
- **Editing an existing `CREATE TABLE` does nothing to an existing database.** The statement is skipped, and
  queries that use the new column fail on servers already in use. The tests will not show this, because each one
  starts with a new database.
- **A new column therefore needs an upgrade step.** Append it to `UPGRADES` and raise `SCHEMA_VERSION` by one. A new
  database starts at version 0 with the current tables and runs every step, so a step must be safe there too:
  check for the column, then `ALTER TABLE ... ADD COLUMN`. `upgrade` in `src/db/log_chain.rs` is the pattern. A
  step takes the transaction it is given and never commits. Raise an issue before writing one.
- **Test the upgrade.** Create a database file with the old schema, open it with `Database::open`, and use it.
  `tests/schema_upgrades.rs` is the pattern.
- **Never drop or rewrite rows** in `tamper_events`, `heartbeats`, `audit_log` or `policies` to make a change fit.
  They are the record that people rely on. Heartbeats, events and log entries end only [on schedule](../../docs/architecture/server.md#what-is-deleted-on-schedule).
  A new reader of `heartbeats` or `tamper_events` has to give the same answer after that, or say from when on it is right, with a case in `tests/end_dates.rs` or
  `tests/end_dates_of_entries.rs`.
- **`gaps` and `server_outages` have triggers** that refuse deletes and later changes. Never drop or loosen them. Their one
  exception is [deleting a whole record](../../docs/architecture/server.md#deleting-a-record), and never while a device is enrolled. A new
  column on `gaps` that is set when a gap opens belongs in `gaps_only_closed_once`.
- **A new table is in `GOES` or `STAYS`** in `src/db/record_deletion.rs`, or a test fails. One with rows about a person goes with their record.

SQL stays in `src/db.rs` and its submodules in `src/db/`, with values bound through `params!` and never formatted into the statement. Store tokens
and login codes as hashes only, as `moderator_sessions` does. Secrets that the server has to read back go through
`encrypt_secret`.

## Server keys

`src/keys.rs` loads the master key and signing key, and `server_key_identity` records which keys a database belongs
to. [`trust-and-keys.md`](../../docs/architecture/trust-and-keys.md#server-key-and-master-key) has the rules.

- **Never create keys for a database that is in use.** A start with missing or different keys fails. Only the
  `replace-lost-keys` command moves a database to other keys.
- **The binary opens the database only through `src/keys.rs`**: `open_database` to serve, `open_used_database` in a
  command. `Database::open` does not check the keys.
- **Anything new encrypted with the master key needs a decision in `replace_server_keys`**, because it becomes
  unreadable there. Report it there, and make sure that its readers cope.
- **Never log or return key material**, including parser errors that could quote it.

## Authentication on every route

`build_router` in `src/api.rs` registers every route. No middleware authenticates requests, so **a handler that
forgets to check is public**. Every new route needs a decision, made in the handler's first lines:

| Caller | Call first | Then |
| --- | --- | --- |
| Moderator reading a user's data | `authenticate_moderator` | `ensure_moderator_assigned` for the user or device concerned, then `record_view` before the answer |
| Moderator changing anything for a user | `authenticate_moderator` | `ensure_moderator_signing_role`, which refuses a `viewer` |
| Device | `authenticate_device_request` | Use the device it returns, never an ID from the body |
| User, or their device | `authenticate_user_access` | `enforce_user_rate_limit` |
| Nobody | Nothing | Say why it is public in the pull request, and in the table in `server.md` |

- **Being signed in is not being authorized.** A session proves who the moderator is, not that they may see this
  user. Any handler that takes a user, device, request or quorum ID has to check the assignment as well.
- **Another [organization](../../docs/architecture/server.md#organizations) must not be noticeable.** Look a device up
  with `find_device`, and check a record found through another ID with `is_own_user`, so that a foreign ID gets the
  answer of an unknown one. Add the route to the list in `tests/organization_isolation.rs`.
- **Take the body as `Bytes` on a device route** and parse it after the signature check. The signature covers the
  raw bytes, so a `Json` extractor would parse unauthenticated input.
- **Do not read a query string on a device route.** The signature covers `uri.path()` and the body, not the query.
- **Register the alias too.** Device routes other than enrollment also exist under `/api/v1/device/`.
- **Test the refusals**: no credentials, another user's credentials, an expired session, an unenrolled device.
  `tests/user_route_auth.rs` is the pattern. It runs against a real server with `ManualServerClock`.
- **The server verifies moderator signatures as well.** `verify_and_store_grant` rejects a bad grant early. That is
  a courtesy to the moderator. The device's own check is the one that counts.

## Recording what happened

- **Every route that changes state, issues a credential or reveals a user's record writes to the audit log**
  through `append_audit_log`. Propagate its error with `?`. Some older routes do not log yet; `server.md` names
  them.
- **Log identifiers, not content.** `USER_CHECK_IN_CREATED` records the check-in's ID, and neither the mood nor the note.
  Every moderator assigned to the user can read the entry. `testdata/audit_details.txt` lists what each entry may have, and
  a development build stops at anything else.
- **An audit entry needs a target that leads to the user**, or nobody but its actor sees it.
  `list_audit_log_for_moderator` finds the user through the target's ID. A new kind of target needs a line there, and
  one whose ID a client chooses needs its own `WHEN`.
- **Rows in `audit_log` and `tamper_events` are only ever inserted**, through `append_audit` and `append_event` in
  `src/db/log_chain.rs`, which link them into the log chain. An `INSERT` anywhere else breaks verification. Do not
  add an update or delete. Only `take_out_of_log` in `src/db/record_deletion.rs` removes rows, with a signed list of them. A new action that has
  to stay for as long as the record goes in `STAY_IN_LOG` in `src/db/old_entries.rs`. A new column
  of either table is not covered by the chain until `LogRow` in `vigil-core` has it, and that changes the hash format.
- **A rejected claim is itself an event.** When a device claims a release that was not approved, the server
  stores an `UNINSTALL_ATTEMPT` and keeps the dead-man's switch armed. Follow that: record the refusal, do not only
  return an error.
- **Any state that stops the sweep in `src/deadman.rs` is a way to go dark.** Do not add one, or lengthen a grace
  window, as a side effect of something else.

## What the operator may see

The operator is whoever runs the machine. The goal is that they see ciphertext and operational metadata: device
identity, heartbeat timing, sequence numbers and states (#38). Today only offline secrets and alert channel
settings are encrypted, and anyone who can read the database file can read events, check-ins, policies and access
requests.

- **Every column has a mark** in `testdata/reviewed_fields.txt`: `clear`, `partly` or `private`. A test fails without
  one. [`private-data.md`](../../docs/architecture/private-data.md) says how to choose. A mark is a plan and encrypts nothing.
- Never log user content with `tracing`: no domains, notes, reasons, event metadata, request bodies or tokens. Log
  IDs, counts and errors.
- Do not add a feature that needs the server to read content it only has to store. It would have to be undone for
  #38.
- Do not add a route that lists across users or organizations. The one exception is the operator's [list of moderators](../../docs/architecture/server.md#turning-off-a-moderators-sign-in),
  which has names and email addresses only. It must not say whom a moderator helps, or in which organization they are.
- An alert leaves the server for a third-party service. Send the kind and severity, and as little detail as will
  do.
- No column, field or route may hold image data. See the invariants in the root guide. A route that stores text from a
  device or a user passes it through `refuse_binary_data`, or `remove_media` where refusing would lose a report, and
  gets a case in `tests/image_data_removal.rs`.

## Running it

`make demo` starts a seeded server, and `make serve/server` starts the real binary with an empty temporary
database. The console files are embedded by `src/web.rs` at compile time, so rebuild the server after changing
them. `tests/demo_seed.rs` runs the demo seed, so a change to a route may need a change in `examples/demo/`.
