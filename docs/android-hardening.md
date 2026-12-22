# Vigil Android Device Owner (Tier 2) Hardening & Provisioning Guide

> **License (`CC0-1.0`):** This guide is dedicated to the public domain by **ExoKomodo (2026)** under [CC0 1.0 Universal](../data/LICENSE).

This guide walks a **Moderator** and **Protected User** through deploying **Vigil** on Android (Android 10+ / API 29+) using the razor-thin Kotlin shim in [`shims/android/`](../shims/android/) linked against Rust (`libvigil_ffi.so`), achieving **Tier 2 (`TIER_2_HARDENED`)** via **Android Device Owner (DO)** mode.

---

## 1. Tier 1 vs. Tier 2 Enforcement Comparison (Realistic OS Ceiling)

| Capability | Tier 1 — Standard (Non-DO) (`VpnService` + `AccessibilityService`) | Tier 2 — Device Owner (`VigilDeviceAdminReceiver` + Lockdown `VpnService`) |
| --- | --- | --- |
| **Always-On VPN Lockdown** | User can disable VPN or toggle "Block connections without VPN" in Settings | Locked via `setAlwaysOnVpnPackage(..., lockdownEnabled = true)` + `DISALLOW_CONFIG_VPN` |
| **Private DNS (`DoT`) Lock** | User can configure Private DNS (`dns.google`) in Settings | Locked via `DISALLOW_CONFIG_PRIVATE_DNS` |
| **Uninstall & Sideload Block** | Guarded only by optional `VigilAccessibilityGuard` settings monitor | Hard-blocked by OS via `setUninstallBlocked` + `DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY` |
| **Safe Mode / ADB / Secondary Users** | User can reboot into Safe Mode, run `adb uninstall`, or create a Guest profile | Hard-blocked via `DISALLOW_SAFE_BOOT`, `DISALLOW_DEBUGGING_FEATURES`, `DISALLOW_ADD_USER` |
| **Clock Tampering Defense** | Monotonic drift detector fails closed (`CLOCK_TAMPER`) | `DISALLOW_CONFIG_DATE_TIME` + `setAutoTimeEnabled(true)` + monotonic fail-closed |
| **Bypass Ceiling** | Safe Mode, force-stop via ADB, or revoking Accessibility/VPN in Settings | Only hardware recovery factory reset; invalidates Keystore key and fires `CRITICAL_DEADMAN` |

---

## 2. Build `libvigil_ffi.so` and the Thin Android APK

Cross-compile `crates/vigil-ffi` (`cdylib`) for Android ABIs using `cargo-ndk` (or Android NDK toolchains) and place the `.so` files under `shims/android/app/src/main/jniLibs/`:

```sh
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o shims/android/app/src/main/jniLibs \
  build --release -p vigil-ffi

cd shims/android && gradle :app:assembleRelease
```

The repository does not commit a Gradle wrapper, so install Gradle yourself, along with JDK 17 and an
Android SDK (`ANDROID_HOME`, or `sdk.dir` in `shims/android/local.properties`). `make build/shims/android`
builds the debug APK with the same tools. The release build type has no signing configuration, so Gradle
writes `app-release-unsigned.apk`. Sign it before the steps below, which expect the signed file at
`app/build/outputs/apk/release/app-release.apk`.

Compute the base64url SHA-256 signing certificate checksum for QR provisioning:

```sh
apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk \
  | grep "SHA-256 digest"
```

---

## 3. Provisioning Option A: Factory-Reset QR Provisioning (Recommended for Tier 2)

1. Generate a single-use enrollment token from `vigil-server` (`POST /api/v1/enroll/start`).
2. Generate the Android Device Owner provisioning JSON via `vigilctl android-qr`:

```sh
vigilctl android-qr \
  --apk-url "https://vigil.example.test/downloads/vigil-android-0.1.0.apk" \
  --apk-checksum "<BASE64URL_SHA256_SIGNING_CERT_CHECKSUM>" \
  --server-url "https://vigil.example.test" \
  --enrollment-token "${ENROLL_TOKEN}" \
  --moderator-pk "${MODERATOR_PK_B64}" \
  --wifi-ssid "HomeWiFi" \
  --wifi-password "WiFiPassword" \
  --out android-provisioning.json
```

3. Render `android-provisioning.json` as a QR code (e.g., `qrencode -t ANSIUTF8 < android-provisioning.json`).
4. Factory-reset the Android phone. On the **"Hi there" Welcome screen**, tap **6 times** anywhere on the screen to launch Android's built-in QR Device Owner scanner, then scan the QR code.
5. Android downloads and verifies the APK signature, grants **Device Owner** to `com.exokomodo.vigil/.VigilDeviceAdminReceiver`, delivers `EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE` to `VigilProvisioning.parseProvisioningIntent`, and immediately activates `VigilDeviceAdminReceiver.applyTier2HardeningLocks`.

---

## 4. Provisioning Option B: One-Time `adb shell dpm set-device-owner`

If a full factory reset is inconvenient, Device Owner can be granted via USB ADB on a device that currently has **zero user accounts** (temporarily remove Google/work accounts in *Settings → Passwords & accounts* first; they can be re-added immediately after provisioning):

```sh
# 1. Install the signed Vigil APK
adb install -r shims/android/app/build/outputs/apk/release/app-release.apk

# 2. Grant Device Owner privileges to VigilDeviceAdminReceiver
adb shell dpm set-device-owner com.exokomodo.vigil/.VigilDeviceAdminReceiver

# 3. Verify Device Owner status
adb shell dumpsys device_policy | grep -A3 "Device Owner"
```

Once `VigilDeviceAdminReceiver.applyTier2HardeningLocks` runs, `DISALLOW_DEBUGGING_FEATURES` locks out further ADB access so the Protected User cannot revoke Device Owner later.

---

## 5. Offline Break-Glass & Clean Unenrollment Walkthrough

When the device is offline (e.g., stuck behind a hotel captive portal or requiring Moderator-authorized clean uninstall):

1. Open the Vigil app's **Offline Unlock** screen. The device increments its monotonic `challenge_counter` and displays a Crockford Base32 challenge string (e.g., `ABCD-EFGH-JKLM-NPQR-STUV`).
2. Read or send the challenge string to the **Moderator**.
3. The Moderator computes a response code offline using `vigilctl offline-code` (or the `vigil-server` portal `POST /api/v1/mod/devices/{id}/offline-code`):

```sh
# Action codes:
#   1 = captive_15m
#   2 = pause_1h
#   3 = pause_24h
#   4 = allow_temp_network
#   9 = clean_unenroll (removes Device Owner locks!)
vigilctl offline-code \
  --secret-file device-k-offline.key \
  --device-id "${DEVICE_ID}" \
  --challenge "ABCD-EFGH-JKLM-NPQR-STUV" \
  --action clean_unenroll
```

4. Enter the 10-character response code (e.g., `9-K9M2-P7XQ`) into the Android app.
5. `VigilDeviceAdminReceiver.performVerifiedOfflineUnenroll` forwards the challenge and response to `VigilNative.verifyOfflineResponse` (Rust `vigil-core`).
6. Upon cryptographic verification (with replay protection and 5-attempt/hour rate limiting):
   - Action `1`–`4`: applies the time-bounded exception and queues `OFFLINE_UNLOCK_USED`.
   - Action `9` (`clean_unenroll`): emits `CLEAN_UNENROLL`, releases Always-On VPN lockdown, clears all `TIER2_USER_RESTRICTIONS`, unblocks uninstall, and calls `dpm.clearDeviceOwnerApp(packageName)`.

Online Moderator-signed `UnenrollGrant` envelopes (`POST /api/v1/mod/devices/{id}/unenroll`) invoke the exact same teardown path (`performVerifiedOnlineGrantUnenroll`) automatically on next sync.

---

## License

Dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
