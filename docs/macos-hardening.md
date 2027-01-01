# Vigil macOS Tier-2 Hardening, MDM & Personal Self-Signing Guide

> **License (`CC0-1.0`):** This guide is dedicated to the public domain by **ExoKomodo (2026)** under [CC0 1.0 Universal](../data/LICENSE).

This guide walks a **Moderator** and **Protected User** through deploying Vigil on macOS (macOS 13+ Ventura / Sonoma / Sequoia) at **Tier 2 (`TIER_2_HARDENED`)**:

- **Protected User** runs a **Standard (non-admin)** macOS account;
- **Moderator** holds the macOS Administrator password, FileVault recovery key, and Apple Silicon Recovery Lock password;
- **Thin Swift Network System Extension** (`NEFilterDataProvider` + `NEDNSProxyProvider` in [`shims/apple/`](../shims/apple/)) delegates 100% of DNS, SNI, QUIC, URL, and anti-bypass decisions to Rust (`vigil-core` via `libvigil_ffi.a`);
- **Root-owned Rust `LaunchDaemon` watchdog** (`com.exokomodo.vigil.daemon`) verifies System Extension registration, `.mobileconfig` MDM profile presence, iCloud Private Relay posture, automatic Date & Time lock, managed browser DoH policies, and XPC bridge health.

---

## 1. Threat Posture & Standard-User Account Separation (Mandatory for Tier 2)

If the Protected User has local macOS Administrator (`sudo`) privileges, they can unload `LaunchDaemon`s, disable System Extensions, or remove non-MDM configuration profiles. For genuine **Tier 2** protection:

1. **Create a Moderator-only Admin account** (e.g., `vigil-admin`) and demote the Protected User's daily account to **Standard** in *System Settings → Users & Groups* (or via `sudo dseditgroup -o edit -d <daily_user> -t user admin`).
2. **Enable FileVault** and store the FileVault Recovery Key exclusively with the Moderator.
3. **Set Recovery Lock (Apple Silicon) or Firmware Password (Intel):**
   - On Apple Silicon Macs enrolled in MDM, enable `SetRecoveryLock` (or hold the admin credentials required to enter macOS Recovery) so booting into Recovery/Terminal requires Moderator authorization.
4. **Verify standard-user isolation:** Confirm `groups <daily_user>` does **not** include `admin` or `wheel`.

---

## 2. Reproducible Build & Personal Apple Developer Self-Signing

macOS requires Network System Extensions (`NEFilterDataProvider` and `NEDNSProxyProvider`) to be embedded inside a signed `.app` bundle with matching `com.apple.developer.networking.networkextension` and `com.apple.developer.system-extension.install` entitlements. Community-notarized binary distribution is deferred until later releases; self-hosted deployments build and sign cleanly using a **personal Apple Developer Program account**.

### 2.1 Build the Rust Static Library (`libvigil_ffi.a`) and Daemon

Build universal (`arm64` + `x86_64`) or native release artifacts from the repository root:

```sh
# Build the C ABI static library linked by the Swift System Extension
cargo build --release -p vigil-ffi

# Build the root LaunchDaemon watchdog and Moderator CLI
cargo build --release -p vigil-daemon -p vigil-cli
```

Confirm the generated artifacts:

- `target/release/libvigil_ffi.a`
- `shims/apple/include/vigil_ffi.h` and `shims/apple/include/module.modulemap`
- `target/release/vigil-daemon` and `target/release/vigilctl`

### 2.2 Configure Xcode / Personal Apple Developer Entitlements

1. In the [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list), register three App IDs under your **Team ID** (10-char `OU`, e.g., `TEAM123456`):
   - Container app: `com.exokomodo.vigil` (enable **System Extension** and **Network Extensions**)
   - Content Filter extension: `com.exokomodo.vigil.netext` (enable **Network Extensions: Content Filter**)
   - DNS Proxy extension: `com.exokomodo.vigil.dnsproxy` (enable **Network Extensions: DNS Proxy**)
2. Create macOS Development or Developer ID provisioning profiles for each App ID and link the `VigilAppleShims` Swift Package (`shims/apple/Package.swift`) + `target/release/libvigil_ffi.a` into the container app and extension targets.
3. Sign extensions first, then the container app, with your Developer ID Application (or Apple Development) certificate:

```sh
TEAM_ID="TEAM123456"
SIGN_ID="Developer ID Application: Your Name (${TEAM_ID})"

codesign --force --options runtime --timestamp \
  --entitlements VigilNetExt.entitlements \
  --sign "${SIGN_ID}" \
  Vigil.app/Contents/Library/SystemExtensions/com.exokomodo.vigil.netext.systemextension

codesign --force --options runtime --timestamp \
  --entitlements VigilDNSProxy.entitlements \
  --sign "${SIGN_ID}" \
  Vigil.app/Contents/Library/SystemExtensions/com.exokomodo.vigil.dnsproxy.systemextension

codesign --force --options runtime --timestamp \
  --entitlements VigilApp.entitlements \
  --sign "${SIGN_ID}" \
  Vigil.app

# Verify designated requirements match the .mobileconfig payload
codesign --verify --deep --strict --verbose=2 Vigil.app
codesign -dr - Vigil.app/Contents/Library/SystemExtensions/com.exokomodo.vigil.netext.systemextension
```

*(Note: For local testing without notarization on a personal Mac, enable `systemextensionsctl developer on` from the Moderator admin account during initial validation; disable developer mode before finalizing Tier 2 handoff.)*

---

## 3. Generate, Sign & Install the Locked `.mobileconfig` MDM Profile

Generate a deterministic, device-scoped `.mobileconfig` either from `vigil-server` (authenticated as the assigned Moderator) or offline via `vigilctl`:

```sh
# Option A: Download from self-hosted vigil-server
curl -fsSL \
  -H "Authorization: Bearer ${MODERATOR_TOKEN}" \
  "https://vigil.example.test/api/v1/mdm/profile/${DEVICE_ID}?team_id=${TEAM_ID}&server_url=https://vigil.example.test" \
  -o vigil-${DEVICE_ID}.mobileconfig

# Option B: Generate locally via vigilctl
vigilctl mobileconfig \
  --device-id "${DEVICE_ID}" \
  --device-name "Alice MacBook" \
  --team-id "${TEAM_ID}" \
  --server-url "https://vigil.example.test" \
  --out vigil-${DEVICE_ID}.mobileconfig
```

Optionally CMS-sign the `.mobileconfig` with your Apple Developer certificate so macOS displays a verified signature:

```sh
security cms -S -N "Developer ID Installer: Your Name (${TEAM_ID})" \
  -i vigil-${DEVICE_ID}.mobileconfig \
  -o vigil-${DEVICE_ID}.signed.mobileconfig
```

### Enforced Payloads inside the `.mobileconfig`

1. **`com.apple.system-extension-policy`**: Pre-approves `com.exokomodo.vigil.netext` and `com.exokomodo.vigil.dnsproxy` for your `TEAM_ID` with **`AllowUserOverrides = false`**.
2. **`com.apple.webcontent-filter`**: Locks `VigilFilterDataProvider` (`FilterType = Plugin`, `FilterSockets = true`) with designated requirement pinned to your `TEAM_ID`.
3. **`com.apple.dnsProxy.managed`**: Locks `VigilDNSProxyProvider` so all system DNS routes through `vigil-core` (`SafeSearch`, CNAME-cloaking defense, ECH stripping).
4. **`com.apple.applicationaccess`**: Sets **`allowCloudPrivateRelay = false`** and **`forceAutomaticDateAndTime = true`**.
5. **Top-level lock**: Sets **`PayloadRemovalDisallowed = true`** (`PayloadScope = System`), preventing the Standard User from removing the profile.

Deploy the profile through your self-hosted MDM (e.g., NanoMDM / MicroMDM or Phase 3 built-in MDM) — note that macOS requires MDM enrollment (Supervision) to enforce `PayloadRemovalDisallowed = true` and silently approve System Extensions without interactive prompts.

Verify installed payloads as Moderator:

```sh
sudo profiles list
systemextensionsctl list
sudo systemsetup -getusingnetworktime
```

---

## 4. Install the Root `LaunchDaemon` Watchdog & Managed Browser Policies

As Moderator (`sudo`), install `vigil-daemon`, the hardened `LaunchDaemon` plist (`KeepAlive = true`, `RunAtLoad = true`, root-owned `0644`), and managed Chrome/Firefox/Safari `DoH`-disable plists:

```sh
sudo install -d -m 0700 -o root -g wheel /var/db/vigil /var/log/vigil /etc/vigil
sudo install -m 0755 target/release/vigil-daemon /usr/local/bin/vigil-daemon

# The firewall lets the daemon through by this group. Never add a member. launchd does not start the daemon without it.
sudo dseditgroup -o create -r "Vigil daemon" _vigil

# Settings that the LaunchDaemon reads. Fill in the server address, the moderator key, the public keys of the other
# people who can release this Mac (separated by commas), a name for this Mac between the quotes, and an enrollment token
sudo install -m 0600 -o root -g wheel /dev/null /etc/vigil/daemon.env
printf 'VIGIL_SERVER_URL=\nVIGIL_MODERATOR_PK=\nVIGIL_RELEASE_HOLDERS=\nVIGIL_DEVICE_NAME=""\nVIGIL_ENROLLMENT_TOKEN=\n' | sudo tee /etc/vigil/daemon.env

# Render and install /Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist
# (generated by vigil_daemon::macos::render_launchdaemon_plist)
sudo chown root:wheel /Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist
sudo chmod 0644 /Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist
```

Once the Mac has a policy, the daemon sends the lookups of every network service to itself and loads its firewall rules. [What it changes and what it cannot do](./architecture/platforms.md#blocking-on-macos) has the details. To see both:

```sh
scutil --dns | grep nameserver                                      # only 127.0.0.1
sudo pfctl -a com.apple/000.com.exokomodo.vigil -s rules            # the rules
sudo pfctl -s info | head -n 1                                      # Status: Enabled
```

Install the managed browser policies into `/Library/Managed Preferences/` (root-owned `0644`) so browsers cannot bypass system DNS via built-in DoH or HTTP/3 QUIC:

- `/Library/Managed Preferences/com.google.Chrome.plist` (`DnsOverHttpsMode = off`, `BuiltInDnsClientEnabled = false`, `QuicAllowed = false`, `BrowserGuestModeEnabled = false`, `IncognitoModeAvailability = 1`, `ProxySettings.ProxyMode = direct`, `ForceGoogleSafeSearch = true`, `ForceYouTubeRestrict = 1`)
- `/Library/Managed Preferences/org.mozilla.firefox.plist` (`EnterprisePoliciesEnabled = true`, `DNSOverHTTPS.Enabled = false`, `Locked = true`, `Proxy.Mode = none`, `Locked = true`, `IPProtectionAvailable = false`, `DisablePrivateBrowsing = true`, `DisableTelemetry = true`, `ExtensionSettings.*.blocked_permissions = [proxy]`, `Preferences` with `network.connectivity-service.enabled` locked to `false` and `network.trr.ohttp.config_uri` locked to an empty text)
- `/Library/Managed Preferences/com.apple.Safari.plist` (`PrivacyProxyEnabled = false`, `WebKitPreferences.http3Enabled = false`)

For Chrome and Firefox these are the settings of the [Linux templates](./architecture/platforms.md#managed-policies-on-linux), and `QuicAllowed` in addition. Both use no proxy with them, so on a network that needs one they cannot open pages. Add-ons cannot set a proxy in Firefox 153 and later, so [proxy and VPN add-ons stop working](./linux-hardening.md#managed-browser-policies). **Nobody has tried these files on a Mac.** The names and types come from the documentation of the vendors, so check them in `chrome://policy` and `about:policies`. Whoever installed an earlier version has to install the new one. There is no file for another browser than these three.

Optionally force-install the Vigil WebExtension (`browser-ext/`) via Chrome's `ExtensionInstallForcelist` or Firefox's `ExtensionSettings` for Layer 3 URL-path and search-query keyword filtering without TLS MITM.

**The extension needs managed settings.** When a policy installs it and it receives none, it blocks every page except places to get help. Write them in the format of [`managed_schema.json`](../browser-ext/managed_schema.json), and set at least one. Then open a page that they deny: Chrome and Edge ignore a setting of the wrong type, such as text in place of a list, and say nothing about it on the page.

---

## 5. Turnkey macOS Bundle Generation & Menu Bar Companion (`vigil-daemon` + `vigil-menubar`)

Use `vigil-daemon` directly on macOS to inspect local posture, generate turnkey deployment bundles, and pair with the lightweight Swift menu bar companion:

```sh
# 1. Inspect current posture in plain English or JSON
vigil-daemon status
vigil-daemon status --json --portal-url "https://vigil.example.test/?tab=user&user_id=usr_123"

# 2. Print or generate a complete macOS hardening bundle (LaunchDaemon, VigilMenuBar LaunchAgent,
#    Chrome/Firefox/Safari plists, install-macos.sh, and vigil-macos.mobileconfig)
vigil-daemon print-macos-templates --kind all
vigil-daemon macos-bundle \
  --out-dir ./macos-bundle \
  --org "ExoKomodo Family" \
  --server-url "https://vigil.example.test"

# Needs /etc/vigil/daemon.env from section 4
# Apply browser DoH policies, register the LaunchDaemon, and install the VigilMenuBar LaunchAgent
sudo ./macos-bundle/install-macos.sh
open ./macos-bundle/vigil-macos.mobileconfig

# 3. Build and install the thin Swift menu bar companion
cd shims/apple && swift build -c release --product vigil-menubar
sudo install -m 0755 shims/apple/.build/release/vigil-menubar /usr/local/bin/vigil-menubar
./shims/apple/.build/release/vigil-menubar --once --daemon-bin /usr/local/bin/vigil-daemon
```

When running live (`vigil-daemon run --status-file /var/db/vigil/status.json --portal-url ...`), the daemon persists fresh `MacosStatusReport` snapshots cleanly for `vigil-menubar --status-file /var/db/vigil/status.json`. The menu opens the console only if it knows its address, from `--portal-url` of either program.

### Start `vigil-menubar` Automatically at Login (`LaunchAgent`)

The menu bar app tells the daemon which app is in front, so that [time in apps](./architecture/platforms.md#time-in-apps-on-a-mac) can be measured, and shows today's screen time and status. It needs no permission for that and has to run in the graphical session of the Protected User.

`vigil-daemon print-macos-templates --kind launchagent` and `vigil-daemon macos-bundle` generate `/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist` with `RunAtLoad = true`, `KeepAlive = true`, and `LimitLoadToSessionType = Aqua` so macOS launches `vigil-menubar` at every graphical login and restarts it if it is closed or killed:

```sh
vigil-daemon print-macos-templates --kind launchagent > com.exokomodo.vigil.menubar.plist
plutil -lint com.exokomodo.vigil.menubar.plist
sudo install -m 0644 -o root -g wheel com.exokomodo.vigil.menubar.plist \
  /Library/LaunchAgents/com.exokomodo.vigil.menubar.plist

# Load immediately for the currently signed-in user (runs automatically on future logins)
launchctl bootstrap "gui/$(id -u)" /Library/LaunchAgents/com.exokomodo.vigil.menubar.plist

# Verify the LaunchAgent is running
launchctl print "gui/$(id -u)/com.exokomodo.vigil.menubar" | head -n 20
```

`install-macos.sh` in the bundle installs this plist automatically and loads it for the user signed in at the console. While `vigil-menubar` is not running, foreground time counts as not measured, which it says when somebody chooses to quit it in its menu. The daemon needs the socket that the generated `LaunchDaemon` names, so install the new one if you installed an earlier version.

**Today's screen time in the menu bar.** The icon of the menu bar app is a small ring with today's time by category, and its menu
has the larger chart: the time in each category, what is left of each daily limit, and what is not known. To turn it on, add
`VIGIL_USAGE_ACCOUNT=` with the short name of the Protected User's account to `/etc/vigil/daemon.env`, and start the daemon
again with `sudo launchctl kickstart -k system/com.exokomodo.vigil.daemon`. Only that account and root can read the numbers,
which cover everybody who uses the Mac at its screen. Every other account sees the ring with a question mark, and "unknown".
[What it shows](./architecture/platforms.md#todays-screen-time-on-a-mac) has the details.

---

## 6. Clean Unenrollment

When enough key holders [signed a release](./architecture/trust-and-keys.md#release):

1. `vigil-daemon` verifies every signature, saves the release proof in `/var/db/vigil/release.json`, logs `CLEAN_UNENROLL`, removes its `pf` anchor, and gives every network service its earlier DNS servers back.
2. Run `vigil-daemon restore-system` as root (`sudo`) to finish restoring the Mac:

```sh
sudo vigil-daemon restore-system
```

`vigil-daemon restore-system` re-verifies the locally saved release proof (or finished solo-exit proof) itself and **refuses to run** while the Mac is still enrolled or if the proof is missing or invalid. Once verified, it:

- removes Vigil's `pf` anchor and releases its `pf` token if still present;
- restores macOS DNS servers across saved network locations if any service still points to `127.0.0.1`;
- unloads (`launchctl bootout`) and removes `/Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist` and `/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist` when they match Vigil's generated templates (if an administrator edited either plist by hand, it leaves the file intact and reports it);
- removes unmodified Vigil-managed Chrome, Firefox, and Safari policy plists from `/Library/Preferences/` and `/Library/Managed Preferences/` (leaving modified or pre-existing files intact and reporting them);
- appends a durable JSON line recording the release to `/var/log/vigil-releases.jsonl` (mode `0600`).

3. If a locked `.mobileconfig` profile was installed, Moderator removes it via MDM (or admin unlock).

### Without a Release

If Vigil was removed or does not start any more, the Mac still sends its lookups to it, and finds no website. An administrator can set that right for each network service. `Empty` takes the servers that the network offers. The servers from before Vigil are in `/var/db/vigil/dns-before-vigil.json`, which only root can read:

```sh
networksetup -listallnetworkservices
sudo networksetup -setdnsservers "Wi-Fi" Empty
sudo pfctl -a com.apple/000.com.exokomodo.vigil -F rules
```

A restart clears the firewall rules as well. Your ally sees that the Mac went silent.

---

## License

Dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
