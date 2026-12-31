# Vigil Android Device Owner (Tier 2) Hardening & Provisioning Guide

> **License (`CC0-1.0`):** This guide is dedicated to the public domain by **ExoKomodo (2026)** under [CC0 1.0 Universal](../data/LICENSE).

This guide walks a **Moderator** and **Protected User** through deploying **Vigil** on Android (Android 13+ / API 33+) using the razor-thin Kotlin shim in [`shims/android/`](../shims/android/) linked against Rust (`libvigil_ffi.so`), achieving **Tier 2 (`TIER_2_HARDENED`)** via **Android Device Owner (DO)** mode.

---

## 1. Tier 1 vs. Tier 2 Enforcement Comparison (Realistic OS Ceiling)

| Capability | Tier 1 — Standard (Non-DO) (`VpnService` + `AccessibilityService`) | Tier 2 — Device Owner (`VigilDeviceAdminReceiver` + Lockdown `VpnService`) |
| --- | --- | --- |
| **Always-On VPN Lockdown** | User can disable VPN or toggle "Block connections without VPN" in Settings | Locked via `setAlwaysOnVpnPackage(..., lockdownEnabled = true)` + `DISALLOW_CONFIG_VPN` |
| **Private DNS (`DoT`) Lock** | User can configure Private DNS (`dns.google`) in Settings | Locked via `DISALLOW_CONFIG_PRIVATE_DNS` |
| **Uninstall & Sideload Block** | Guarded only by optional `VigilAccessibilityGuard` settings monitor | Hard-blocked by OS via `setUninstallBlocked` + `DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY` |
| **Safe Mode / ADB** | User can reboot into Safe Mode or run `adb uninstall` | Hard-blocked via `DISALLOW_SAFE_BOOT`, `DISALLOW_DEBUGGING_FEATURES` |
| **Additional users and profiles** | User can add users, guests and profiles | [Restricted](./architecture/platforms.md#android) via `DISALLOW_ADD_USER`, `DISALLOW_ADD_PRIVATE_PROFILE` (Android 15+), and what Android itself sets with a Device Owner |
| **Clock Tampering Defense** | Monotonic drift detector fails closed (`CLOCK_TAMPER`) | `DISALLOW_CONFIG_DATE_TIME` + `setAutoTimeEnabled(true)` + monotonic fail-closed |
| **Bypass Ceiling** | Safe Mode, force-stop via ADB, or revoking Accessibility/VPN in Settings | Only hardware recovery factory reset; invalidates Keystore key and fires `CRITICAL_DEADMAN` |

---

## 2. Build `libvigil_ffi.so` and the Thin Android APK

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
make build/shims/android/ffi
cd shims/android && ./gradlew :app:assembleRelease
```

The first `make` target puts `libvigil_ffi.so` for each ABI in `shims/android/app/src/main/jniLibs/`. It needs an Android NDK, in
`ANDROID_HOME` or named by `ANDROID_NDK_HOME`. The app needs JDK 17 and an Android SDK (`ANDROID_HOME`, or `sdk.dir` in
`shims/android/local.properties`).
The Gradle wrapper downloads Gradle. `make build/shims/android` builds the libraries and the debug APK. The release build type has no signing configuration, so Gradle
writes `app-release-unsigned.apk`. Sign it before the steps below, which expect the signed file at
`app/build/outputs/apk/release/app-release.apk`.

Compute the base64url SHA-256 signing certificate checksum for QR provisioning:

```sh
apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk \
  | perl -ne 'print pack("H*", $1) if /^Signer #1 certificate SHA-256 digest: ([0-9a-f]+)/' \
  | base64 | tr '+/' '-_' | tr -d '='
```

`apksigner` prints the digest in hex. The pipeline turns it into the 43 characters of URL-safe base64 that
provisioning reads.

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
  --moderator-name "Sam" \
  --release-holders "${SECOND_PK_B64},${THIRD_PK_B64}" \
  --wifi-ssid "HomeWiFi" \
  --wifi-password "WiFiPassword" \
  --out android-provisioning.json
```

`--moderator-name` is optional. The start screen of the app shows it, so that the user sees who the ally is.

`--release-holders` names the others who can [release the phone](./architecture/trust-and-keys.md#who-can-release-a-device)
together with the moderator. It takes two of all of them, or as many as `--release-threshold` says. Name two others, so that
one lost key does not lock the phone for good. The phone pins these keys when it is set up, and no other QR code changes them later.

`vigilctl` refuses keys that Vigil's parser does not accept, an APK URL that is not `https`, a
checksum that is not a SHA-256 digest in URL-safe base64 and a server URL that is not `http` or `https`. It cannot
tell whether a well-formed value is the right one, so compare the key with your `.pub` file before you reset the
phone.

3. Render `android-provisioning.json` as a QR code (e.g., `qrencode -t ANSIUTF8 < android-provisioning.json`).
4. Factory-reset the Android phone. On the **"Hi there" Welcome screen**, tap **6 times** anywhere on the screen to launch Android's built-in QR Device Owner scanner, then scan the QR code.
5. Android downloads and verifies the APK signature, grants **Device Owner** to `com.exokomodo.vigil/.VigilDeviceAdminReceiver`, delivers `EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE` to `VigilProvisioning.complete`, and immediately activates `VigilDeviceAdminReceiver.applyTier2HardeningLocks`.
6. The app enrolls with the token and sends its first heartbeat. The token lasts 30 minutes by default, so scan the code soon after you made it. Nobody has gone through these steps on a phone yet.
7. If you both want time in apps to be measured, open **Vigil** in the app list and allow **usage access** in the setting that it
   leads to. Android lets only the user do this, and the user can take it back at any time. The page says what is counted: how long
   each app is in front, for each hour, with its name and kind. Banking apps, health apps and password managers that Vigil knows go
   without their name. Without this access the console shows the time as unknown, and the moderator gets an alert, a more severe
   one if the access was there and was taken away.

> **Do not set up a phone that you need.** Nobody has tried the app on a real phone, nor calls, games and other UDP anywhere but in unit tests, and only a release by enough key holders or a factory reset removes the locks.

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

**This option applies no locks today.** `adb` does not deliver the moderator key, and
`VigilDeviceAdminReceiver.applyTier2HardeningLocks` refuses to lock a device that has none, because nobody could
verify a policy or authorize a release on it. The app reports this instead. Use the QR code in Option A.

Once `VigilDeviceAdminReceiver.applyTier2HardeningLocks` runs with a pinned key, `DISALLOW_DEBUGGING_FEATURES` locks out further ADB access so the Protected User cannot revoke Device Owner later.

---

## 5. End Vigil on the Phone

The locks come off when enough of the [key holders](./architecture/trust-and-keys.md#release) sign a release. With the QR code
above that takes two people. Otherwise only a factory reset ends Vigil. A code from the ally opens the filter for a day at most and never ends Vigil.

1. The moderator signs the release and another key holder adds a signature, both under **Release a Device** in the console or with
   `vigilctl`. [Release a device](./self-hosting.md#release-a-device) has the steps.
2. The phone needs internet. It fetches the release with its next heartbeat, tells the server that it was released, and then
   [takes everything back](./architecture/platforms.md#android): blocked apps open, the VPN and the locks end, and Vigil is no longer Device
   Owner.
3. Open **Vigil** in the app list. It says that Vigil has ended, and when the app can be removed. If it asks you to wait, leave it on the
   phone until the server knows. Otherwise your ally is told that the phone went silent.
   If it says that the server did not count the release, tell your ally, who sees the phone as tampered with. The filter and the locks are
   gone all the same.

A phone that was set up without other key holders needs a [change of the key
holders](./architecture/trust-and-keys.md#a-device-with-one-key-holder) first, and then 14 days pass before a release counts.

---

## 6. Block Gambling Apps

Blocking the website category `gambling` does not touch apps. If both of you agree to block apps too, add that to the rules
that you have. Use the file from before you signed it:

```sh
vigilctl block gambling-apps --app com.example.bets --policy policy.toml --out policy-next.toml
```

This writes the next version of the policy, with a new `policy_id`. Read it, then
[sign and publish it](./self-hosting.md#change-or-renew-the-rules). For first rules, `vigilctl init-policy` takes the same as `--block
gambling-apps` and `--block-app com.example.bets`. A user can also suggest **Gambling apps on Android phones** in the console, which
then shows the ally the steps.

`gambling-apps` blocks the apps in [`data/gambling-apps.txt`](../data/gambling-apps.txt), about 70 well-known ones. That is far from all,
so look at which betting apps are on the phone and name those that are missing with `--app`, once for each. The package name of an app is
the part after `id=` in the address of its page in Google Play. Without `gambling-apps`, only the apps that you name are blocked.

`--app` also lets the rules [close denied apps on computers](./architecture/protocol.md#closing-denied-apps), so far only on
Linux. Work that is not saved there can be lost. `vigilctl` says so, and how to turn it off.

To write the rules by hand instead:

```toml
[apps]
deny = ["com.example.bets"]

[[apps.schedules]]
id = "no-gambling-apps"
apps = ["category:gambling"]
days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
block_start_local = "00:00"
block_end_local = "00:00"
timezone = "UTC"
```

Start and end at the same time mean the whole day. With other days or times, the apps are
blocked [only in those hours](./architecture/platforms.md#blocked-hours-on-android), by the local time of the phone.

- The app stays on the phone, in grey, and cannot be opened. Money and open bets in the account
  stay as they are, but cannot be reached while the app is blocked. Take the money out first, or agree on how to reach it.
- If the app is installed later, Vigil blocks it at once.
- Vigil never blocks an app that the phone needs (essential Android components, calls, messages, home screen, settings,
  keyboards and accessibility services), or one for core banking, health or passwords, also if you name it. Preinstalled
  browsers, video, store and social apps, as well as trading and crypto apps, can be blocked when named in the policy.
  The console then says "Not blocked" for protected apps. [Platforms](./architecture/platforms.md#blocked-apps-on-android)
  lists them.
- An hour's grant for the app opens it, and Vigil blocks it again afterwards. While the phone sleeps, that can be about 9 minutes late.
- "None now" in the console means that no app on the list and none that you named is installed, that a grant opens it, or that it is
  outside its blocked hours, or that no limit on its use is reached. It does not mean that there is no
  betting app on the phone.

---

## License

Dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
