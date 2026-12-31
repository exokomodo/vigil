# Vigil

**Public-domain, self-hostable cross-platform accountability and content blocker.**

Vigil is a self-hosted accountability and content-filtering suite. A person agrees to have their devices filtered and watched for tampering. Someone they trust, the moderator or ally, signs the rules and is told when protection stops working. A device obeys only rules that the moderator signed, so the server cannot loosen them. Screenshots are [never stored or sent](./docs/no-image-data.md).

**Vigil is early.** Linux is the only platform with a working device client, and Vigil does not replace a commercial accountability service today. See [what works](#what-works-today) before you rely on it.

- **Homepage & product overview:** <https://vigil.exokomodo.com> (source in [`site/`](./site/), [how it deploys](./docs/site-deployment.md))
- **Architecture:** [ARCHITECTURE.md](./ARCHITECTURE.md), with per-topic pages in [`docs/architecture/`](./docs/architecture/README.md)
- **What works today:** [feature inventory](./docs/architecture/features.md)
- **Run it locally:** [developer onboarding](./docs/dev-onboarding.md)
- **Proposal:** [Proposal 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0001-vigil.md)
- **Architecture & Protocol Design:** [Design 0001 — Vigil](https://github.com/exokomodo/workspace/blob/main/planning/designs/0001-vigil.md)

The proposal and design links point to another repository, `exokomodo/workspace`, which you may not be able to open. The pages in this repository do not depend on them.

## Architecture & Approved-Language Stack

Per [ExoKomodo ADR 0002](https://github.com/exokomodo/workspace/blob/main/planning/decisions/0002-approved-workspace-languages.md), core logic, cryptography, policy evaluation, daemons, CLI, optional local AI, and the single-binary control plane are written in approved workspace languages (**Rust**, **TypeScript**, **Python**, and optional **C**), keeping OS-mandated Apple/Android shims (Swift/Kotlin) razor-thin.

### Workspace Layout

This tree says where code lives, not whether it works. See [what works today](#what-works-today).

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
│   ├── vigil-relay/           # Carries allowed connections from a VPN tunnel to the internet, for Android
│   ├── vigil-ai/              # On-device classifier library with test scorers and no trained model; no client uses it
│   ├── vigil-server/          # Single-binary self-hosted control plane (SQLite WAL, Axum REST API,
│   │                          # built-in Apple MDM server, RFC 8484 DoH gateway, dead-man's-switch scheduler,
│   │                          # Webhook/ntfy/SMTP/Matrix/Signal notifiers, multi-moderator fan-out,
│   │                          # collecting release signatures, embedded web UI)
│   ├── vigil-daemon/          # Linux client (nftables, DNS proxy, heartbeats), macOS status & hardening templates,
│   │                          # Windows WFP rule compiler & policy templates
│   └── vigil-cli/             # `vigilctl` Moderator & Operator CLI (keys, policies, grants, releases, blocklists,
│                              # offline-code, mobileconfig, android-qr)
├── shims/
│   ├── apple/                 # Razor-thin Swift shims: macOS NetExt + iOS Tier 1 FamilyControls / Tier 2 MDM
│   └── android/               # Razor-thin Kotlin shims: DeviceAdminReceiver (DO), Always-On VpnService, Accessibility
├── browser-ext/               # Optional TypeScript MV3 WebExtension for Layer 3 URL-path/keyword & DOM safe-mode (MIT-0)
├── web/                       # TypeScript Moderator Console & Transparent User View (MIT-0, prebuilt dist/)
├── data/                      # CC0-1.0 SafeSearch rewrite maps & keyword taxonomies
├── docs/                      # CC0-1.0 OS hardening runbooks, DNS gateway guide, and local AI privacy spec
├── LICENSE                    # MIT-0 ("MIT No Attribution", Copyright 2026 ExoKomodo)
├── third-party/licenses/      # Licence texts of packages that come without one
└── .github/CODEOWNERS         # * @exokomodo/admins
```

### What Works Today

Linux is the only platform with a working device client. This is a summary: the [feature inventory](./docs/architecture/features.md) has the status of every feature, and [platforms](./docs/architecture/platforms.md) lists the gaps on each one.

- **Server, web console and `vigilctl`:** work. That covers signed policies and grants, the dead-man's switch, alerts, the digest, check-ins and the release workflow. The inventory lists their gaps.
- **Linux:** `vigil-daemon run` enrolls, filters DNS, applies `nftables` rules and sends signed heartbeats. Categories are blocked only with [a compiled list](./docs/linux-hardening.md#content-categories), which `vigilctl fetch-lists` makes from public lists and the server delivers. Strict time limits and curfews [close the app in front](./docs/architecture/platforms.md#closing-apps-on-linux) if the desktop tells Vigil which one that is. An app that was open before its time ran out closes only where notices are set up. An app that the policy only names as denied is not closed.
- **macOS:** the daemon blocks with the firewall and the DNS settings of macOS, which was tried on a Mac in CI only. Posture status, the hardening bundle and the menu bar app work. The network extension does not: it never receives a policy, and blocks all external traffic without one.
- **Windows:** no filtering. The rule compiler and policy templates exist, but the native backend is a placeholder that returns an error.
- **Android, iOS and iPadOS:** no usable client. The Android app can enroll, send heartbeats and fetch new policies and grants. It answers DNS queries and carries allowed TCP connections and UDP, so websites load. It was tried in an emulator, and never on a phone. Calls and games are untried. The iPhone app protects nothing yet and says so. No Apple shim can carry connections. The server's Apple MDM support is partial.
- **Browser extension:** filters URL paths and searches from managed browser settings. On Linux an administrator can [connect it to the daemon](./docs/linux-hardening.md#exceptions-in-the-browser-extension). It then also follows some parts of the signed policy, such as search words, image and video search, unlisted sites and the prompts on the block page, and the ally's temporary approvals.
- **DNS gateway:** answers DNS over HTTPS with one default profile. Per-device profiles, DNS over TLS, WireGuard setup and the gateway witness check are not connected.
- **On-device AI:** a library that no client uses, without a trained model.

Planned work is in the [open issues](https://github.com/exokomodo/vigil/issues).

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

To keep the key in a password manager instead of a file, see [docs/signing-key-storage.md](./docs/signing-key-storage.md).

### 2. Get a `lists.blk` Blocklist & Sign a Policy Bundle

```sh
./target/debug/vigilctl fetch-lists --policy policy.toml --policy-out policy-next.json --out lists.blk
./target/debug/vigilctl sign-policy --policy policy-next.json --category-list lists.blk --key moderator.key.json --out policy.signed.json
./target/debug/vigilctl verify-policy --envelope policy.signed.json --pubkey moderator.pub --min-version 1
```

Policies are canonicalized with **RFC 8785 JCS** and signed with domain-separated Ed25519 (`"exokomodo-vigil:policy:v1\n" || SHA256(payload_jcs)`, or [`v2`](docs/architecture/protocol.md#unlisted-sites) for a policy with `unlisted_sites`). Rollbacks (`policy_version < min_version`) are rejected.

### 3. Compute an Offline Break-Glass Code

No client has a way to enter a code yet.

```sh
./target/debug/vigilctl offline-code \
  --secret 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --device-id dev_01EXAMPLE \
  --challenge 0000-0000-0000-0001-0100 \
  --action pause_1h
```

### 4. Multi-Moderator Alerting, DNS Gateway & Two-Signature Release

- Each moderator sets up **`ntfy`** or email in the console, under **How Alerts Reach You**. Email needs [a mail account on the server](./docs/self-hosting.md#add-the-protected-person-and-an-alert-channel). **Webhook**, **Matrix**, **Signal** and a mail account of the moderator's own go through `PUT /api/v1/mod/alerts/channels`. Alerts fan out automatically to every assigned moderator (`primary`, `backup`, `quorum_cosigner`, `viewer`).
- Serve RFC 8484 DoH directly from `vigil-server` at `POST`/`GET /dns-query`, with the default profile.
- Releasing a device takes signatures from at least two of the key holders it pinned at enrollment, and the device checks them itself. Sign on a page of the console that cannot send the key, or with `vigilctl sign-release` and `vigilctl cosign`. See [Release](./docs/architecture/trust-and-keys.md#release).

### 5. Daily Accountability Digest, Starter Profiles & macOS Companion

- **Starter Profiles (`standard`, `strict`, `focus`):** Zero-friction policy generation via `vigilctl init-policy --profile strict --user-id usr_...` and signed human grant issuance via `vigilctl sign-grant` (plus `CC0-1.0` templates in `data/profiles/`).
- **Daily Accountability & Mutual Check-Ins:** Clean-day streak tracking, `0–100` protection score, plain-English triage diagnostics (`GET /api/v1/mod/users/{id}/digest`), shared check-ins (`POST /api/v1/user/{id}/check-ins`, `POST /api/v1/mod/users/{id}/check-ins`), and upgraded Moderator & Transparent User web portal (`web/src/app.ts` -> `web/dist/app.js`).
- **User Portal Sign-In:** `GET /api/v1/user/{id}/summary` and `POST /api/v1/user/{id}/check-ins` require a user session or a device-signed request for that user. An assigned moderator who is not a `viewer` creates a single-use code with `POST /api/v1/mod/users/{id}/login-code`, and the user exchanges it at `POST /api/v1/user/login` for a 30-day session.
- **macOS Companion (`vigil-daemon` + `vigil-menubar`):** Self-service posture inspection (`vigil-daemon status`), turnkey hardening bundle generation (`vigil-daemon macos-bundle`), and thin Swift menu bar companion (`shims/apple/Sources/VigilMenuBar`).

## macOS Quickstart

This runs the server, the posture check and the menu bar app. It does not filter traffic on the Mac ([what works today](#what-works-today)).

```sh
# 1. Generate a key and an unsigned starter policy, then run server + portal
vigilctl keygen --out moderator.json --pub-out moderator.pub
vigilctl init-policy --profile standard --user-id usr_123 --out policy.toml
cargo run -p vigil-server   # prints the token that sets up the server, at /operator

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
- **Dependencies** keep their own licences. Releases after 0.2.0 have the texts in `THIRD-PARTY-LICENSES.txt`, and [`CONTRIBUTING.md`](./CONTRIBUTING.md#licences-of-dependencies) says how that file is made.
