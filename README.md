# Vigil

**Public-domain, self-hostable cross-platform accountability and content blocker.**

Vigil replaces proprietary accountability SaaS products (such as Covenant Eyes / Victory Shield, Canopy, Accountable2You, Qustodio, and Bark) with an open, self-hosted suite built around **cryptographic User vs. Moderator authority separation**, honest OS protection tiers, dead-man's-switch tamper telemetry, defense-in-depth DNS filtering, and **permanently zero cloud screenshot uploads**.

- **Homepage & product overview:** <https://vigil.exokomodo.com> (source in [`site/`](./site/), [how it deploys](./docs/site-deployment.md))
- **Architecture:** [ARCHITECTURE.md](./ARCHITECTURE.md), with per-topic pages in [`docs/architecture/`](./docs/architecture/README.md)
- **What works today:** [feature inventory](./docs/architecture/features.md)
- **Run it locally:** [developer onboarding](./docs/dev-onboarding.md)
- **Proposal:** [Proposal 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0001-vigil.md)
- **Architecture & Protocol Design:** [Design 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/designs/0001-vigil.md)

The proposal and design links point to another repository, `exokomodo/workspace`, which you may not be able to open. The pages in this repository do not depend on them.

## Architecture & Approved-Language Stack

Per [ExoKomodo ADR 0002](https://github.com/exokomodo/workspace/blob/main/planning/decisions/0002-approved-workspace-languages.md), core logic, cryptography, policy evaluation, daemons, CLI, optional local AI, and the single-binary control plane are written in approved workspace languages (**Rust**, **TypeScript**, **Python**, and optional **C**), keeping OS-mandated Apple/Android shims (Swift/Kotlin) razor-thin.

### Complete Workspace Layout (Phases 0–4)

```text
vigil/
├── Cargo.toml                 # Rust 2024 workspace (unsafe_code = "forbid" except vigil-ffi, clippy pedantic)
├── crates/
│   ├── vigil-core/            # RFC 8785 JCS, Ed25519 signing/verification & anti-rollback,
│   │                          # layered policy AST/evaluator, zero-alloc lists.blk binary blocklist,
│   │                          # DNS/SafeSearch/ECH parser & rewriter, TLS ClientHello & RFC 9001 QUIC SNI,
│   │                          # Layer 3 URL/keyword filter, Apple .mobileconfig & MDM plist builder,
│   │                          # Layer 4 anti-bypass, offline break-glass & clock-tamper guard
│   ├── vigil-ffi/             # Minimal JSON-envelope C ABI bridge for Apple Swift & Android Kotlin shims
│   ├── vigil-ai/              # Optional metadata-only on-device local AI (off by default, unsafe_code = "forbid",
│   │                          # zeroize VolatileFrame, SensitiveAppGuard, ResourceBudgetGuard, INT8 scorers)
│   ├── vigil-server/          # Single-binary self-hosted control plane (SQLite WAL, Axum REST API,
│   │                          # built-in Apple MDM server, RFC 8484 DoH / RFC 7858 DoT / WireGuard DNS gateway,
│   │                          # GatewayWitness, dead-man's-switch scheduler, Webhook/ntfy/SMTP/Matrix/Signal
│   │                          # notifiers, multi-moderator fan-out & 2-of-2 unenroll quorum, embedded web UI)
│   ├── vigil-daemon/          # Cross-platform desktop daemon (Linux nftables, macOS LaunchDaemon watchdog,
│   │                          # Windows WFP sublayer/filter compiler & DACL/GPO templates, DNS proxy, heartbeats)
│   └── vigil-cli/             # `vigilctl` Moderator & Operator CLI (keygen, policy sign/verify, compile-lists,
│                              # offline-code, mobileconfig, android-qr)
├── shims/
│   ├── apple/                 # Razor-thin Swift shims: macOS NetExt + iOS Tier 1 FamilyControls / Tier 2 MDM
│   └── android/               # Razor-thin Kotlin shims: DeviceAdminReceiver (DO), Always-On VpnService, Accessibility
├── browser-ext/               # Optional TypeScript MV3 WebExtension for Layer 3 URL-path/keyword & DOM safe-mode (MIT-0)
├── web/                       # TypeScript Moderator Console & Transparent User View (MIT-0, prebuilt dist/)
├── data/                      # CC0-1.0 SafeSearch rewrite maps & keyword taxonomies
├── docs/                      # CC0-1.0 OS hardening runbooks, DNS gateway guide, and local AI privacy spec
├── LICENSE                    # MIT-0 ("MIT No Attribution", Copyright 2026 ExoKomodo)
└── .github/CODEOWNERS         # * @exokomodo/admins
```

### Delivery Roadmap (Complete — Phases 0–4)

The phases below record when code was added. For what each feature does today, including parts that are not connected yet, see the [feature inventory](./docs/architecture/features.md).

- **Phase 0 (Implemented):** Rust workspace foundation, `vigil-core` crypto/policy/offline/clock primitives, `vigilctl` CLI, CI, and `CC0-1.0` `data/` + `docs/` scaffolding.
- **Phase 1 (Implemented):** `vigil-core` DNS/SNI/ECH/SafeSearch/anti-bypass extensions, self-hosted `vigil-server` control plane (SQLite WAL, REST API, dead-man's-switch scheduler, HMAC webhook/`ntfy`/SMTP alerts), embedded TypeScript Web Portal + Transparent User View, and Linux `nftables`/systemd `vigil-daemon` + Tier-2 hardening guide ([docs/linux-hardening.md](./docs/linux-hardening.md)).
- **Phase 2 (Implemented):** Desktop parity for macOS (thin Swift Network System Extension + `vigil-ffi` C ABI bridge + Rust `LaunchDaemon` watchdog + `.mobileconfig` server endpoint & CLI + [docs/macos-hardening.md](./docs/macos-hardening.md)), Windows (declarative boot-time WFP filter compiler & tamper watchdog + Service DACL SDDL + Chrome/Edge/Firefox GPO templates + [docs/windows-hardening.md](./docs/windows-hardening.md)), and optional MV3 TypeScript `browser-ext/`.
- **Phase 3 (Implemented):** Mobile clients for Android (thin Kotlin Device Owner + Always-On Lockdown `VpnService` + [docs/android-hardening.md](./docs/android-hardening.md)) and iOS/iPadOS (Tier 1 `FamilyControls` + Tier 2 Supervised MDM built into `vigil-server` + [docs/ios-hardening.md](./docs/ios-hardening.md)), plus zero-allocation `lists.blk` binary blocklists (`vigil_core::BlocklistRef`).
- **Phase 4 (Implemented):** Optional self-hosted DNS gateway (`POST`/`GET /dns-query` RFC 8484 DoH, RFC 7858 DoT framing, WireGuard DNS-only split-tunnel config generator, and `GatewayWitness` cross-check — [docs/dns-gateway.md](./docs/dns-gateway.md)), optional metadata-only on-device local AI (`crates/vigil-ai/` with `zeroize` `VolatileFrame`, `SensitiveAppGuard`, `ResourceBudgetGuard`, and quantized INT8 reference scorers — [docs/local-ai-privacy.md](./docs/local-ai-privacy.md)), Matrix & Signal alert adapters, multi-moderator alert fan-out (primary + backup), and 2-of-2 Unenroll Quorum REST workflows.

## `vigilctl` & Control-Plane Quickstart

Build the workspace and inspect the CLI:

```sh
cargo build --workspace
./target/debug/vigilctl version
./target/debug/vigilctl --help
```

### 1. Generate a Moderator Ed25519 Keypair

```sh
./target/debug/vigilctl keygen --out moderator.key.json --pub-out moderator.pub
```

### 2. Compile a Compact `lists.blk` Blocklist & Sign a Policy Bundle

```sh
./target/debug/vigilctl compile-lists --input domains.txt --category adult --out lists.blk
./target/debug/vigilctl sign-policy --policy policy.toml --key moderator.key.json --out policy.signed.json
./target/debug/vigilctl verify-policy --envelope policy.signed.json --pubkey moderator.pub --min-version 1
```

Policies are canonicalized with **RFC 8785 JCS** and signed with domain-separated Ed25519 (`"exokomodo-vigil:policy:v1\n" || SHA256(payload_jcs)`). Rollbacks (`policy_version < min_version`) are rejected.

A policy that denies categories needs a compiled blocklist, named by its digest in `categories.list_bundle_sha256`, to say which sites belong to them. Without one, `init-policy` and `sign-policy` refuse until you pass `--accept-unenforced-categories`. No client can receive a blocklist yet, so a policy that names one blocks every site it does not allow by name. See [platforms.md](./docs/architecture/platforms.md#category-rules).

### 3. Compute an Offline Break-Glass Code

```sh
./target/debug/vigilctl offline-code \
  --secret 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --device-id dev_01EXAMPLE \
  --challenge 0000-0000-0000-0001-0100 \
  --action pause_1h
```

### 4. Multi-Moderator Alerting, DNS Gateway & 2-of-2 Unenroll Quorum

- Configure **Webhook**, **`ntfy`**, **SMTP**, **Matrix**, or **Signal** channels per moderator via `PUT /api/v1/mod/alerts/channels`. Alerts fan out automatically to every assigned moderator (`primary`, `backup`, `quorum_cosigner`).
- Serve RFC 8484 DoH directly from `vigil-server` at `POST`/`GET /dns-query` and `/dns-query/{profile_id}`, with `GatewayWitness` detecting home-enrolled devices that stop querying the gateway while actively heartbeating.
- Require two distinct assigned moderators to authorize device unenrollment via `POST /api/v1/mod/devices/{id}/unenroll-quorum`, `GET /api/v1/mod/quorum`, and `POST /api/v1/mod/quorum/{id}/approve`.

### 5. Daily Accountability Digest, Starter Profiles & macOS Companion

- **Starter Profiles (`standard`, `strict`, `focus`):** Zero-friction policy generation via `vigilctl init-policy --profile strict --user-id usr_... --accept-unenforced-categories` and signed human grant issuance via `vigilctl sign-grant` (plus `CC0-1.0` templates in `data/profiles/`).
- **Daily Accountability & Mutual Check-Ins:** Clean-day streak tracking, `0–100` protection score, plain-English triage diagnostics (`GET /api/v1/mod/users/{id}/digest`), shared check-ins (`POST /api/v1/user/{id}/check-ins`, `POST /api/v1/mod/users/{id}/check-ins`), and upgraded Moderator & Transparent User web portal (`web/src/app.ts` -> `web/dist/app.js`).
- **User Portal Sign-In:** `GET /api/v1/user/{id}/summary` and `POST /api/v1/user/{id}/check-ins` require a user session or a device-signed request for that user. An assigned moderator who is not a `viewer` creates a single-use code with `POST /api/v1/mod/users/{id}/login-code`, and the user exchanges it at `POST /api/v1/user/login` for a 30-day session.
- **macOS Companion (`vigil-daemon` + `vigil-menubar`):** Self-service posture inspection (`vigil-daemon status`), turnkey hardening bundle generation (`vigil-daemon macos-bundle`), and thin Swift menu bar companion (`shims/apple/Sources/VigilMenuBar`).

## macOS Quickstart

```sh
# 1. Generate a signed starter policy and run server + portal
vigilctl keygen --out moderator.json --pub-out moderator.pub
vigilctl init-policy --profile standard --user-id usr_123 \
  --accept-unenforced-categories --out policy.toml
cargo run -p vigil-server   # prints the token that registers the first moderator

# 2. Generate macOS LaunchDaemon + browser DoH plists + .mobileconfig bundle
cargo build -p vigil-daemon
./target/debug/vigil-daemon macos-bundle --out-dir ./macos-bundle --org "My Accountability Group"
./target/debug/vigil-daemon status

# 3. Smoke-test or launch the Swift menu bar companion
(cd shims/apple && swift build --product vigil-menubar)
./shims/apple/.build/debug/vigil-menubar --once --daemon-bin ./target/debug/vigil-daemon --portal-url http://127.0.0.1:8080/
```

## Documentation Index

See [docs/architecture/](./docs/architecture/README.md) for how Vigil works, and [docs/README.md](./docs/README.md) for all `CC0-1.0` platform hardening, DNS gateway, and local AI privacy guides.

## Development Commands

```sh
make setup             # Set up the Rust toolchain, Node.js and git hooks
make build             # Build the web console, browser extension and crates (PROFILE=debug for debug builds)
make test              # Run every unit and integration test
make check             # Run every format, lint and type check
make check/fast        # Check staged files only
make fix               # Apply safe lint fixes and format
make generate          # Rebuild web/dist and browser-ext/dist after editing their TypeScript
make help              # List every target
```

## License

- **Code (`crates/`, scripts, tooling, shims, web assets, `browser-ext/`):** Dedicated to the public domain under **[MIT-0 (MIT No Attribution)](./LICENSE)** (`Copyright 2026 ExoKomodo`).
- **Non-Code Data & Documentation (`data/`, `docs/`):** Dedicated to the public domain under **[CC0 1.0 Universal](./data/LICENSE)** (`CC0-1.0`).
