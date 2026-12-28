# `crates/vigil-ffi/AGENTS.md`

The C ABI that the Swift and Kotlin shims call, and the only crate where `unsafe` is allowed. The root
[`AGENTS.md`](../../AGENTS.md) applies here too. The functions are listed in
[`platforms.md`](../../docs/architecture/platforms.md#shared-rust-thin-shims), and the callers are covered by
[`shims/AGENTS.md`](../../shims/AGENTS.md).

This crate translates and does not decide. A handler parses JSON, calls `vigil_core` and serializes the answer. If
you are writing a rule here, it belongs in `vigil-core`.

## The contract

- **One shape.** Every function except `vigil_ffi_string_free` and the two for the packets of a relay takes one NUL-terminated UTF-8 JSON string and
  returns another: `{"ok":true,"data":{...}}` or `{"ok":false,"error":"..."}`. Binary values travel as standard
  base64 inside the JSON. An error may also have a `code`, and the `tamper_kind`, severity and metadata to report.
- **The caller frees every returned string**, once, with `vigil_ffi_string_free`. The input is borrowed for the
  length of the call and never kept.
- **Never return null and never unwind.** `run_ffi_json` turns a null pointer, invalid UTF-8, invalid JSON, a
  handler error and a panic into an error envelope. Route every function through it. It depends on unwinding, so do
  not set `panic = "abort"` in a Cargo profile.
- **An error is not an "allow".** Callers treat `ok: false` as a refusal, so return an error when a decision could
  not be made.
- **Every request type says whether it has a policy**, in `requests!`. `run_ffi_json` refuses a policy that this version
  cannot enforce, before any handler sees it.
- **An error text quotes nothing from the request**, which may hold a secret or a token.
- **A missing blocklist is flagged, not ignored.** When a policy denies categories and names a list, the DNS, SNI and
  URL functions block every domain that no other rule decides if the request has neither `lists_blk_b64` nor a
  `lists_blk_path` where a file is. The reason is
  `blocklist_missing`, with a tamper kind. The rule is `evaluate_domain_requiring_blocklist` in `vigil-core`. A list
  that is damaged or has another digest is an error. A place to get help (`is_help_site`) is allowed in all these cases,
  with the same reason and tamper kind, so a caller has to report the kind of an allowed answer too.
- **QUIC without a readable server name follows `block_quic_for_monitored`.** With that setting on,
  `vigil_ffi_evaluate_sni` blocks it on every port and returns a tamper kind. The rule is `check_unnamed_quic` in
  `vigil-core`.
- **A connection that no rule for a site could decide is marked**, with `unnamed` in the answer of `vigil_ffi_evaluate_sni`. The
  policy has no setting that blocks one over TCP, so it is allowed, and the caller has to count it. The kinds are `UnnamedReason` in `vigil-core`.
- **A moderator key is valid or an error.** `vigil_ffi_validate_moderator_key` uses the parser that verification
  uses. A shim pins a key only after it succeeds.
- **No state is kept between calls.** Callers pass the version floor, the replay counter and the time each time,
  and have to store the values that come back. There are two exceptions. One is the last blocklist read from a file, in `src/lists.rs`.
  It is used only for the digest that it was checked against, so it changes no answer. The other is a running relay
  (`src/relay.rs`): connections last longer than a call. Add no third.
- **A relay is a number to its caller, never a pointer**, so a wrong or old one gives an error. Only `vigil_ffi_relay_decide`
  can allow a connection, and it goes by the address and the name that the relay read, not by what the caller says. The relay
  also holds the names that DNS answers gave for an address. They come from `vigil_ffi_evaluate_dns_packet` with `relay`.
- **The packets of a relay cross as bytes**, in `vigil_ffi_relay_packet_from_app` and `vigil_ffi_relay_next_packet`, because
  all data of the apps goes through them. Both read or write only during the call, and return -1 for what they cannot use.
- **Evaluation functions do not check signatures.** They take a plain `policy` and `grants`. The caller must have
  got the policy from `vigil_ffi_verify_policy`, and each grant from `vigil_ffi_verify_grant`. They look at
  `single_use` only if the request has `grant_uses`. A new function that takes grants goes through
  `decide_with_grants` too.
- **The device's private key never crosses the boundary.** Never add a function that takes or returns it. Where
  something has to be signed, a `prepare` function returns the bytes and a `finish` function checks the signature.
- **A release is verified against the caller's own key holders.** `vigil_ffi_verify_release` and
  `vigil_ffi_verify_key_holder_change` take the pinned set as `holders`. A shim has to store the set that the second
  one returns.

## `unsafe`

The workspace forbids `unsafe`. This crate sets it to `warn`, and warnings fail the build, so each use needs its
own `#[allow(unsafe_code)]`.

- It exists for two things: exporting C symbols and handling the pointers that cross the boundary. Nothing else
  qualifies, including speed.
- Put `#[allow(unsafe_code)]` on the single function or statement, never on a module or the crate.
- Every `unsafe` block has a `// SAFETY:` comment saying why it is sound, and every `unsafe fn` has a `# Safety`
  section saying what the caller must guarantee.
- Read input through `read_c_str`, by way of `run_ffi_json`. Do not write another pointer-reading path. The packets of a relay
  have the only one.

## Changing a function

A shipped app may contain an older shim than the library, or the reverse.

- **New request fields are optional**, with `#[serde(default)]` and a default that keeps the old behaviour. If
  leaving a field out would be unsafe, make it required in a new function.
- **Unknown request fields are ignored without an error**, so a misspelled key in a shim goes unnoticed. Check the
  spelling on both sides.
- **Do not rename, retype or remove** a field or a function. Add a new one.

Every one of these changes together:

1. The request and response structs, the handler and the `extern "C"` function in `src/lib.rs`, in
   `src/device.rs` for what a device client needs besides decisions on traffic, in `src/lists.rs` for a blocklist in a file and what it blocks, in `src/relay.rs` for the relay, or in
   `src/android_usage.rs` for time in apps, `src/journal.rs` for the device journal, `src/other_profiles.rs` for other users and profiles,
   `src/app_blocks.rs` for blocked apps on Android, `src/access_requests.rs` for requests to the moderator, `src/offline.rs` for offline codes on a phone and `src/unnamed_connections.rs` for the daily number of the relay.
2. The declaration and request comment in `shims/apple/include/vigil_ffi.h`. It is written by hand, and nothing
   checks that it matches the Rust.
3. The Swift wrapper, `shims/apple/Sources/VigilAppleShims/VigilFFI.swift`.
4. The Kotlin bridge, `shims/android/app/src/main/kotlin/com/exokomodo/vigil/VigilNative.kt`.
5. The function table in `platforms.md`.

## Testing

Unit tests in `src/lib.rs`, `src/relay/tests.rs` and `src/device/tests.rs` call the exported functions through real C
strings and free the results. Cover the success case, a refusal, and invalid input for each function.
`cargo test -p vigil-ffi` runs them. `make check` compiles the Swift callers only on macOS and never the Kotlin ones.
CI compiles both, but neither build checks the names and types against this crate.
