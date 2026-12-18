# Vigil

**Public-domain, self-hostable cross-platform accountability and content blocker.**

Vigil replaces proprietary accountability SaaS products (such as Covenant Eyes / Victory Shield, Canopy, Accountable2You, Qustodio, and Bark) with an open, self-hosted suite built around **cryptographic User vs. Moderator authority separation**, honest OS protection tiers, dead-man's-switch tamper telemetry, and zero cloud screenshot uploads.

- **Proposal:** [Proposal 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0001-vigil.md)
- **Architecture & Protocol Design:** [Design 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/designs/0001-vigil.md)

## Architecture & Approved-Language Stack

Per [ExoKomodo ADR 0002](https://github.com/exokomodo/workspace/blob/main/planning/decisions/0002-approved-workspace-languages.md), core logic, cryptography, policy evaluation, daemons, CLI, and the single-binary control plane are written in approved workspace languages (**Rust**, **TypeScript**, **Python**, and optional **C**), keeping OS-mandated Apple/Android shims (Swift/Kotlin) razor-thin.

### Current Workspace Layout (Phase 2 Desktop Parity)

```text
vigil/
├── Cargo.toml                 # Rust 2024 workspace (unsafe_code = "forbid" except vigil-ffi, clippy pedantic)
├── crates/
│   ├── vigil-core/            # RFC 8785 JCS, Ed25519 signing/verification & anti-rollback,
│   │                          # layered policy AST/evaluator, DNS/SafeSearch/ECH parser & rewriter,
│   │                          # TLS ClientHello SNI & RFC 9001 QUIC Initial SNI extractors, Layer 3 URL/keyword filter,
│   │                          # Apple .mobileconfig generator, Layer 4 anti-bypass, offline break-glass & clock-tamper guard
│   ├── vigil-ffi/             # Minimal JSON-envelope C ABI bridge for Apple Swift & mobile shims
│   ├── vigil-server/          # Single-binary self-hosted control plane (SQLite WAL, Axum REST API,
│   │                          # Apple MDM .mobileconfig endpoint, dead-man's-switch scheduler, notifiers, embedded web UI)
│   ├── vigil-daemon/          # Cross-platform desktop daemon (Linux nftables, macOS LaunchDaemon watchdog,
│   │                          # Windows WFP sublayer/filter compiler & DACL/GPO templates, DNS proxy, signed heartbeats)
│   └── vigil-cli/             # `vigilctl` Moderator & Operator CLI (keygen, policy sign/verify, offline-code, mobileconfig)
├── shims/apple/               # Razor-thin Swift Network System Extension shims (NEFilterDataProvider, NEDNSProxyProvider, XPC)
├── browser-ext/               # Optional TypeScript MV3 WebExtension for Layer 3 URL-path/keyword & DOM safe-mode (MIT-0)
├── web/                       # TypeScript Moderator Console & Transparent User View (MIT-0, prebuilt dist/)
├── data/                      # CC0-1.0 SafeSearch rewrite maps & keyword taxonomies
├── docs/                      # CC0-1.0 Linux, macOS, and Windows Tier-2 hardening runbooks
├── LICENSE                    # MIT-0 ("MIT No Attribution", Copyright 2026 ExoKomodo)
└── .github/CODEOWNERS         # * @exokomodo/admins
```

### Delivery Roadmap

- **Phase 0 (Implemented):** Rust workspace foundation, `vigil-core` crypto/policy/offline/clock primitives, `vigilctl` CLI, CI, and `CC0-1.0` `data/` + `docs/` scaffolding.
- **Phase 1 (Implemented):** `vigil-core` DNS/SNI/ECH/SafeSearch/anti-bypass extensions, self-hosted `vigil-server` control plane (SQLite WAL, REST API, dead-man's-switch scheduler, HMAC webhook/`ntfy`/SMTP alerts), embedded TypeScript Web Portal + Transparent User View, and Linux `nftables`/systemd `vigil-daemon` + Tier-2 hardening guide (`docs/linux-hardening.md`).
- **Phase 2 (Implemented):** Desktop parity for macOS (thin Swift Network System Extension + `vigil-ffi` C ABI bridge + Rust `LaunchDaemon` watchdog + `.mobileconfig` server endpoint & CLI + `docs/macos-hardening.md`), Windows (declarative boot-time WFP filter compiler & tamper watchdog + Service DACL SDDL + Chrome/Edge/Firefox GPO templates + `docs/windows-hardening.md`), and optional MV3 TypeScript `browser-ext/`.
- **Phase 3:** Mobile clients for Android (thin Kotlin Device Owner + Always-On Lockdown `VpnService`) and iOS/iPadOS (Tier 1 `FamilyControls` + Tier 2 Supervised MDM built into `vigil-server`).
- **Phase 4:** Optional self-hosted DoH/DoT/WireGuard DNS gateway, optional metadata-only on-device local AI (`vigil-ai`), Matrix/Signal alert adapters, and multi-moderator quorum workflows.

## `vigilctl` Quickstart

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

### 2. Sign & Verify a Policy Bundle

```sh
./target/debug/vigilctl sign-policy --policy policy.toml --key moderator.key.json --out policy.signed.json
./target/debug/vigilctl verify-policy --envelope policy.signed.json --pubkey moderator.pub --min-version 1
```

Policies are canonicalized with **RFC 8785 JCS** and signed with domain-separated Ed25519 (`"exokomodo-vigil:policy:v1\n" || SHA256(payload_jcs)`). Rollbacks (`policy_version < min_version`) are rejected.

### 3. Compute an Offline Break-Glass Code

```sh
./target/debug/vigilctl offline-code \
  --secret 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --device-id dev_01EXAMPLE \
  --challenge 0000-0000-0000-0001-0100 \
  --action pause_1h
```

## Development Commands

```sh
make build         # Build workspace (PROFILE=debug for debug builds)
make test          # Run unit and integration tests across the workspace
make check         # Run clippy (-D warnings) and rustfmt check
make format        # Format all workspace crates
```

## License

- **Code (`crates/`, scripts, tooling, shims, web assets):** Dedicated to the public domain under **[MIT-0 (MIT No Attribution)](./LICENSE)** (`Copyright 2026 ExoKomodo`).
- **Non-Code Data & Documentation (`data/`, `docs/`):** Dedicated to the public domain under **[CC0 1.0 Universal](./data/LICENSE)** (`CC0-1.0`).
