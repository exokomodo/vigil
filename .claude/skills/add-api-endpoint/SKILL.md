---
name: add-api-endpoint
description: Add or change an HTTP route in vigil-server, including its authentication, audit entry, database access, tests and web console client. Use for any new path under /api/v1 or a change to who may call an existing one.
---

# Add a server endpoint

Read `docs/architecture/server.md` and one handler that resembles yours before editing.

1. **Route.** Register it in `build_router` in `crates/vigil-server/src/api.rs`. Device routes other
   than enrollment are also registered under `/api/v1/device/`.

2. **Authentication.** Every handler makes an explicit choice. Sign-in and enrollment check a
   password or single-use token themselves. Any other handler that calls none of these is public, so
   say why in the pull request.

   | Caller | In the handler |
   | --- | --- |
   | Moderator reading data | `authenticate_moderator`, then `ensure_moderator_assigned` for the user the resource belongs to. Look that user up from the stored record, not from the request |
   | Moderator changing anything for a user | `ensure_moderator_signing_role` in place of `ensure_moderator_assigned`. It also refuses a `viewer` |
   | User or their device | `authenticate_user_access`, then `enforce_user_rate_limit` |
   | Device only | `authenticate_device_request`. Take the body as `Bytes` and pass `uri.path()`, because the signature covers both. It does not reject unenrolled devices, so check `unenrolled_at` if that matters |

   Authentication is not authorization: check that the caller owns the specific record. SECURITY.md
   lists what counts as a vulnerability here.

3. **Handler.** Validate input, return `ApiError` for failures, and keep secrets and user-written text
   out of logs.

4. **Storage.** Queries are methods on `Database` in `crates/vigil-server/src/db.rs`, with bound
   parameters. New tables go in `Database::init_connection`. There is no migration framework:
   `CREATE TABLE IF NOT EXISTS` does not add a column to an existing database, so handle that
   explicitly. Do not add columns for images, page content or other data the server should not hold.

5. **Audit.** Call `append_audit_log`, with actor type, actor ID, action, target and details, for
   changes of state and for reads of a user's data by that user or their device, as `user_summary`
   does.

6. **Test.** Add to or create a file under `crates/vigil-server/tests/`.
   `crates/vigil-server/tests/user_route_auth.rs` shows the harness: in-memory database,
   `ManualServerClock`, `MemoryNotifier` and `spawn_http_server`. Cover success, no credentials, the
   wrong kind of credential, and another user's or moderator's resource.

7. **Console client.** Only if the console uses it: add the types and an `apiFetch` call in
   `web/src/app.ts`. Markup and styles are edited directly in `web/dist/index.html` and
   `web/dist/styles.css`. Then run `make generate` and commit `web/dist/`.

8. **Docs.** Update the routes table, and the data model table if it changed, in
   `docs/architecture/server.md`, and the status in `docs/architecture/features.md`.

9. **Verify.** `make check`, `make test`, and `make demo` to try it against seeded data.
