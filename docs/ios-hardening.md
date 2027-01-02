# Vigil iOS / iPadOS Hardening, Supervision & Personal Self-Signing Guide

> **License (`CC0-1.0`):** This guide is dedicated to the public domain by **ExoKomodo (2026)** under [CC0 1.0 Universal](../data/LICENSE).

This guide explains how to deploy **Vigil** on iOS / iPadOS (iOS 16+) under either **Tier 1 (`TIER_1_STANDARD`)** or **Tier 2 (`TIER_2_HARDENED` — Supervised MDM)**, how Vigil stays safely under Apple's strict Network Extension RAM cap (`< 20 MB`), and how to build and sign the thin Swift app + Rust core using a **personal Apple Developer Program account**.

---

## 1. Tier 1 vs. Tier 2 Enforcement Comparison (Realistic OS Ceiling)

| Capability | Tier 1 — Non-Supervised (`FamilyControls` + `NEPacketTunnelProvider`) | Tier 2 — Supervised MDM (Apple Configurator 2 / ADE + `vigil-server` MDM) |
| --- | --- | --- |
| **Apple Restrictions** | Uses `FamilyControls`, `ManagedSettings` (`VigilFamilyControlsBridge.swift`) | Signed `.mobileconfig` via built-in `vigil-server` MDM (`PayloadRemovalDisallowed = true`) |
| **Network Inspection** | Local `NEPacketTunnelProvider` (`VigilPacketTunnelProvider.swift`) routing DNS/SNI/QUIC to `vigil-core` | Mandatory `NEFilterDataProvider` (`com.apple.webcontent-filter`) + `NEDNSProxyProvider` (`com.apple.dnsProxy.managed`) |
| **App Removal Lock** | `ManagedSettingsStore.application.denyAppRemoval = true` while authorized | `allowAppRemoval = false` enforced by Supervised MDM |
| **VPN Creation Lock** | Not lockable without Supervision | `allowVPNCreation = false` enforced by Supervised MDM |
| **iCloud Private Relay** | Blocked via DNS canary (`mask.icloud.com` -> `NXDOMAIN`) | `allowCloudPrivateRelay = false` enforced by Supervised MDM + DNS canary |
| **Date & Time Lock** | Monotonic clock-drift detection fails closed (`CLOCK_TAMPER`) | `forceAutomaticDateAndTime = true` + monotonic clock-drift fail-closed |
| **Bypass Ceiling** | User can revoke Screen Time authorization (unless locked by [Moderator Screen Time passcode](./held-passcodes.md)) or toggle VPN off in Settings | Only DFU / factory wipe or hardware swap; triggers `MDM_PROFILE_REMOVED` (`CheckOut`) and `CRITICAL_DEADMAN` |

---

## 2. Staying Under iOS Network Extension `< 20 MB` Memory Cap

Apple terminates `NEPacketTunnelProvider`, `NEFilterDataProvider`, and `NEDNSProxyProvider` extensions immediately if resident memory exceeds **15 MB–50 MB** (typically enforced around **20 MB** on iOS). Vigil guarantees a tiny memory footprint by:

1. **Zero policy/blocklist structures in Swift:** All Swift shims in [`shims/apple/Sources/VigilAppleShims/`](../shims/apple/Sources/VigilAppleShims/) are stateless marshalers forwarding raw packets to Rust (`libvigil_ffi.a`).
2. **Compact Binary Blocklist (`lists.blk`, magic `VBLK0001`):** Compiled offline by `vigilctl compile-lists` into a sorted reverse-label table with 14-byte fixed entries and a deduplicated string pool. A **100,000-domain** list compiles to **`< 5 MB`** and is queried via zero-allocation binary search directly over a memory-mapped `&[u8]` slice (`BlocklistRef`).
3. **SHA-256 Policy Binding:** `PolicyBundle.categories.list_bundle_sha256` binds the exact `lists.blk` payload digest so tampered or truncated lists are rejected before lookup.

```sh
# Compile domain lists into a compact lists.blk artifact
vigilctl compile-lists \
  --input adult=adult-domains.txt \
  --input proxy-bypass=proxy-domains.txt \
  --out lists.blk

# Verify magic, SHA-256 digest, and test a domain lookup
vigilctl verify-lists --file lists.blk --lookup sub.explicit-mirror.test
```

---

## 3. Reproducible Personal Apple Developer Self-Signing

Community App Store / TestFlight distribution is deferred; self-hosted deployments compile and sign directly with a **personal Apple Developer account** (no third-party cloud dependency).

> **The app protects nothing yet.** It cannot enroll or fetch rules, and it says so on its first screen. Install it only to work on it, and not on a device with the supervised profile of section 4: [platforms](./architecture/platforms.md#the-iphone-app) says why.

### 3.1 Build `libvigil_ffi.a` for iOS

You need a Mac with an Apple chip and Xcode 16 or later.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
scripts/build-apple-ffi.bash
```

Run the script again whenever the Rust code changes. Xcode does not do it. Artifact paths:

- Static libraries: `shims/apple/.build/ffi/iphoneos/libvigil_ffi.a` and `shims/apple/.build/ffi/iphonesimulator/libvigil_ffi.a`
- C ABI header & modulemap: `shims/apple/include/vigil_ffi.h`, `shims/apple/include/module.modulemap`

### 3.2 Sign the App for Your Own Phone

The project has no team and no signing identity. Put yours into `shims/apple/ios/Local.xcconfig`, which git ignores:

```text
DEVELOPMENT_TEAM = TEAM123456
VIGIL_BUNDLE_ID = org.example.vigil
```

Leave out the second line if your team owns `com.exokomodo.vigil`. Apple gives each bundle ID to one team only. The IDs of the extensions, the app group and the keychain group follow from it.

Then open `shims/apple/ios/Vigil.xcodeproj`, choose the scheme **Vigil** and your phone, and run it. Xcode signs automatically and registers the IDs below for a paid account. Nobody has tried this yet.

### 3.3 App IDs and Entitlements

To register them by hand, in the [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list) under your **Team ID** (`10-char OU`):

1. **Container App** (`com.exokomodo.vigil`): enable **Family Controls** (Tier 1), **Network Extensions**, and **App Groups** (`group.com.exokomodo.vigil`). Every extension below uses the same app group.
2. **Packet Tunnel Extension** (`com.exokomodo.vigil.tunnel`, Tier 1): enable **Network Extensions: Packet Tunnel** + **App Groups**.
3. **Screen Time Extensions** (`com.exokomodo.vigil.monitor` and `com.exokomodo.vigil.shield`, Tier 1): enable **Family Controls** + **App Groups**.
4. **Supervised Extensions** (Tier 2 only):
   - `com.exokomodo.vigil.netext` (**Network Extensions: Content Filter**)
   - `com.exokomodo.vigil.dnsproxy` (**Network Extensions: DNS Proxy**). The project does not build this one yet.

A development build on your own phone needs only the paid account. To give the app to others, Apple also has to approve Family Controls for distribution.

---

## 4. Tier 2 Supervised Setup (Apple Configurator 2 / ADE + Built-In `vigil-server` MDM)

### 4.1 Supervise the Device (Moderator-Held)

1. Back up the iPhone/iPad, then connect it via USB to a Mac running **Apple Configurator 2** (or enroll via Apple Business Manager / Automated Device Enrollment).
2. Choose **Prepare → Manual Configuration**, check **Supervise devices**, and store the Supervision Identity certificate exclusively on the Moderator's Mac.
3. Configure an **APNs MDM Push Certificate** (`com.apple.mgmt.External.<uuid>`) for your self-hosted `vigil-server` domain.
4. Start `vigil-server` with `--apns-cert` (the push certificate as PEM) and `--apns-key` (its key as PEM), and allow it to reach `api.push.apple.com`. It then wakes the device with a push when a command is queued. Without them, a command waits until the device checks in by itself. The operator status shows when the certificate ends: renew it with Apple before then. See [waking a device with a push](architecture/server.md#waking-a-device-with-a-push).

### 4.2 Download & Install the Vigil MDM Enrollment Profile

Generate the `com.apple.mdm` enrollment `.mobileconfig` directly from `vigil-server` (authenticated as the assigned Moderator):

```sh
curl -fsSL \
  -H "Authorization: Bearer ${MODERATOR_TOKEN}" \
  "https://vigil.example.test/api/v1/mdm/enroll-profile/${DEVICE_ID}?server_url=https://vigil.example.test&topic=com.apple.mgmt.External.YOUR-UUID" \
  -o vigil-mdm-enroll-${DEVICE_ID}.mobileconfig
```

The profile's `CheckInURL` and `ServerURL` contain a secret that only this enrollment uses:

```text
https://vigil.example.test/api/v1/mdm/checkin?device_id=<device_id>&secret=<secret>
https://vigil.example.test/api/v1/mdm/connect?device_id=<device_id>&secret=<secret>
```

- Treat the file as a password. Delete it once it is installed, and do not send it over a channel others can read.
- Install the most recent download. Downloading again cancels an earlier profile that was not installed yet.
- If a reverse proxy sits in front of `vigil-server`, keep query strings for `/api/v1/mdm/` out of its access log and its error log.
- A device enrolled before profiles carried a secret has to be enrolled again with a new profile. Until then the server refuses its requests, and removal of its MDM profile is not reported.

Install `vigil-mdm-enroll-${DEVICE_ID}.mobileconfig` via Apple Configurator 2 (or Safari + Settings). The device automatically completes:

1. `PUT /api/v1/mdm/checkin` (`MessageType = Authenticate`) -> binds the secret and the Apple `UDID` to the Vigil `device_id`.
2. `PUT /api/v1/mdm/checkin` (`MessageType = TokenUpdate`) -> stores `PushMagic`, APNs `Token`, and `UnlockToken`.

### 4.3 Push the Hardened Tier 2 Profile via Built-In MDM

Generate the locked Supervised iOS `.mobileconfig` (carrying `allowAppRemoval = false`, `allowVPNCreation = false`, `allowCloudPrivateRelay = false`, `forceAutomaticDateAndTime = true`, `PayloadRemovalDisallowed = true`, `com.apple.webcontent-filter`, and `com.apple.dnsProxy.managed`) and queue an `InstallProfile` command:

```sh
PROFILE_B64=$(curl -fsSL \
  -H "Authorization: Bearer ${MODERATOR_TOKEN}" \
  "https://vigil.example.test/api/v1/mdm/profile/${DEVICE_ID}?team_id=${TEAM_ID}&server_url=https://vigil.example.test" \
  | base64 | tr -d '\n')

curl -fsSL -X POST \
  -H "Authorization: Bearer ${MODERATOR_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"request_type\":\"InstallProfile\",\"payload_b64\":\"${PROFILE_B64}\"}" \
  "https://vigil.example.test/api/v1/mod/mdm/devices/${DEVICE_UDID}/commands"
```

When the device polls `PUT /api/v1/mdm/connect` (`Status = Idle`), `vigil-server` delivers the `InstallProfile` XML plist and tracks `Acknowledged` / `Error` / `NotNow` state in SQLite (`mdm_commands`).

### 4.4 Tamper Detection (`CheckOut` -> Immediate `MDM_PROFILE_REMOVED`)

Because `CheckOutWhenRemoved = true` is set in the MDM enrollment profile, any unauthorized removal of MDM management immediately sends `MessageType = CheckOut` to `PUT /api/v1/mdm/checkin`, which:

- Marks `mdm_enrollments.status = 'checked_out'`;
- Inserts a `HIGH_TAMPER` `MDM_PROFILE_REMOVED` row into `tamper_events` and transitions the device to `degraded`;
- Dispatches an instant Moderator alert across configured Webhook, `ntfy`, and SMTP channels.

`CheckOut` also cancels the enrollment secret. To enroll the device again, generate a new profile.

---

## 5. Clean Unenrollment

1. **The iOS shim cannot lift Tier 1 `ManagedSettings` shields today.** `vigil-ffi` can verify a release that enough key holders signed (`vigil_ffi_verify_release`), but the shim pins no key holders and does not call it.
2. For Tier 2 Supervised devices, two moderators [sign a release](./architecture/trust-and-keys.md#devices-that-only-mdm-manages) first, with `--holders-version 0`. The server refuses the next step without it. Then a moderator queues a `RemoveProfile` MDM command via `POST /api/v1/mod/mdm/devices/{udid}/commands` (`{"request_type":"RemoveProfile","identifier":"com.exokomodo.vigil.profile.<device_id>"}`) to cleanly lift the locked `.mobileconfig`.

---

## License

Dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
