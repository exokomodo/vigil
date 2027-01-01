---
name: add-event-kind
description: Add a new tamper or telemetry event kind, such as a new TamperEventKind variant, or start reporting an existing kind from a new place. Use when a client or the server must record and alert on something it does not report today.
---

# Add an event kind

Trace a similar kind first, so you see every place it touches:
`grep -rnE 'FirewallRuleTamper|FIREWALL_RULE_TAMPER' crates shims web/src docs`

A server that does not know a kind keeps the heartbeat, stores the event under the kind it received
and alerts about an unknown kind, so nobody sees what the event means. A server from before that rule
rejects the whole heartbeat. So the server must be upgraded before any client that sends the new
kind. Say this in the pull request. See the `protocol-change` skill.

1. **Core enum.** In `crates/vigil-core/src/antibypass.rs`, add the variant to `TamperEventKind` with
   a doc comment, and its `SCREAMING_SNAKE_CASE` string to `TamperEventKind::as_str`. The serde name
   and the `as_str` value must match. Choose a `TelemetrySeverity`: `WARN` and above alerts
   moderators, `HIGH_TAMPER` and above also counts against the accountability digest
   (`is_severe_severity` in `crates/vigil-server/src/db.rs`). Add the kind to
   `TamperEventKind::report_rule`: whether a device may report it, and the lowest severity the server
   records it at. Update the table in `docs/architecture/protocol.md` to match.

2. **Producer.** Emit it from whichever side observes it.
   - Shared detection: a method on `AntiBypassDetector` returning a `BypassFinding`, in
     `antibypass.rs`.
   - Linux daemon: push a `TelemetryEvent` onto `pending_events` in
     `crates/vigil-daemon/src/agent.rs` (see `check_clock`), or return one from the module, as
     `FirewallWatchdog::verify_and_reconcile` in `firewall.rs` does (collected by
     `reconcile_firewall`). DNS findings are queued in `DnsProxy::handle_query` in `dns_proxy.rs`.
   - macOS and Windows: `verify_and_reconcile` in `macos.rs`, `drain_and_reconcile` in `windows.rs`.
   - Server-observed: build a `TamperEventRecord`, call `insert_tamper_event`, then
     `dispatch_for_user` with an `AlertMessage` built by `AlertMessage::new`. Examples: `sweep_deadman_switch` in `deadman.rs`,
     `mdm_checkin` in `mdm.rs`, `GatewayWitness::sweep` in `dns_gateway.rs` (the binary does not call it today), the sequence check in
     `device_heartbeat` in `api.rs`.
   - Shims pass the kind as a string, so the spelling must match exactly. Apple:
     `shims/apple/Sources/VigilAppleShims/VigilFamilyControlsBridge.swift`. Android:
     `VigilTelemetryBridge.emit` callers under
     `shims/android/app/src/main/kotlin/com/exokomodo/vigil/`. Kinds found by `vigil-core` reach
     them as `tamper_kind` through `crates/vigil-ffi/src/lib.rs`.

3. **Server ingest and alerting.** `ingest_device_events` in `crates/vigil-server/src/api.rs` stores
   and alerts on any kind generically. Change it only if the kind must alter device state or write an
   audit entry, as `CleanUnenroll` does. Severity, not kind, decides delivery in
   `crates/vigil-server/src/notify.rs`. Keep event metadata to short structured facts. It is stored,
   but never sent to alert channels: an alert carries only what `AlertMessage::new` writes, and
   `AlertKind::headline` needs a title in plain words for a new kind, or it does not compile.

4. **Console.** `renderEvents` in `web/src/app.ts` shows the kind and severity as received, so a new
   kind needs no console change. Metadata keys are shown too, and one that reads badly gets a label
   in `EVENT_LABELS` in `web/src/readable.ts`. If you give the kind its own label or styling, edit
   `web/src/app.ts`. After either, run `make generate` and commit `web/dist/`.

5. **Demo data (optional).** To show it in the demo, add it in
   `crates/vigil-server/examples/demo/seed.rs` and update the expected kinds in
   `crates/vigil-server/tests/demo_seed.rs`.

6. **Tests.** A unit test beside the producer, and a server test under `crates/vigil-server/tests/`
   that submits the event and checks what is stored and alerted.

7. **Docs.** Update `docs/architecture/platforms.md` or `docs/architecture/server.md` where the
   behaviour is described, and `docs/architecture/features.md` if it is a new feature.

8. **Verify.** `make check` and `make test`.
