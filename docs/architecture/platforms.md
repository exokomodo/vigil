# Platforms

This page says what enforces filtering on each platform, what the tiers mean and what is missing. The
hardening guides in [docs/](../README.md) describe how a finished deployment should be set up. Where a
guide describes more than this page, this page reflects what the code does today.

| Platform | State today |
| --- | --- |
| Linux | Working client: DNS proxy, `nftables`, heartbeats |
| macOS | [DNS and firewall blocking](#blocking-on-macos) by the daemon, heartbeats, posture checks and profile generators. Network extension shims without a client. Tried on a Mac in CI, and never on a person's own |
| Windows | Rule compiler and policy templates. No native enforcement backend |
| Android | Device Owner, VPN and accessibility shims, enrollment, heartbeats, time in apps, policy sync, grants, answers to allowed DNS queries, and TCP connections and other UDP of the apps after a decision. Tried in an emulator, and never on a phone |
| iOS and iPadOS | An app with enrollment, policy/blocklist/grant/release sync, signed heartbeats, an on-device journal, [access requests](#asking-the-ally-on-ios), [offline break-glass codes](#offline-codes-on-ios), Screen Time and packet tunnel shims, plus MDM on the server. Traffic forwarding is not wired yet (#572), so the tunnel and filter stay off; never tried on a phone |
| Browser extension | Working URL and search filter, configured by managed browser policy |

## What CI covers

These jobs run on pull requests to `main`. A row says what is checked, not that the platform is supported.

| Platform | Built | Tested | Not covered |
| --- | --- | --- | --- |
| Linux | Workspace, release binaries, Debian, Arch Linux and Fedora packages | All Rust tests, the server, daemon and `vigilctl` together with real `nftables` rules, and the packages in containers: installing, enrolling, upgrading, releasing and removing | The browser policies in a browser, SELinux |
| macOS | Release binaries, Swift package | All Rust tests, Swift unit tests (`VigilAppleShimsTests` against the real `libvigil_ffi`: enrollment, policy/blocklist/grant/release sync, heartbeats, journal backfill, offline codes, access requests, fail-closed shared-store loading, upstream exchange), the daemon under `launchd`, blocking with `pf` and the DNS settings, a release, quitting the menu bar app, and the time in an app that it reports | A VPN, sleep, another network, the browser settings, a loaded network extension, a restart of the whole Mac |
| Windows | Release binaries | All Rust tests | Real filters, a running service |
| Android | Debug app, with `libvigil_ffi.so` for three ABIs | Enrollment, heartbeats, time in apps, policy sync, grants, the decisions, DNS lookups, TCP connections and UDP to servers on the computer, the stored state and the event queue, on a computer: the real `vigil-ffi`, and stand-ins for Android and the server. The debug app [in an emulator](#the-android-app-in-an-emulator) with the real server | Release build, lint, a phone, setup from a QR code, gambling apps, grants for an app or for one use, a pause, a release, Android's own events about apps |
| iOS and iPadOS | The app with its extensions and `libvigil_ffi.a`, for the simulator and for phones, not signed for a phone | The first screen of the app [in the simulator](#the-iphone-app-in-the-simulator), with one call into Rust; shared Swift client logic (`VigilDeviceClient`, `VigilOfflineCodes`, `VigilAccessRequests`, `VigilJournal`, `VigilLists`, `VigilPolicyStore`) tested on macOS against the real `libvigil_ffi` | Any phone, the extensions, `BGAppRefreshTask` scheduling, signing |
| Browser extension | Scripts, a Chrome package | Filter rules, navigation handling with a stand-in for the browser, `web-ext lint`, the extension running in Chromium and Firefox, also with the real daemon and server on Linux, and installed by policy in Chromium | The extension installed by policy in Firefox, or running in another browser |

- `make test/deb` boots a small system with systemd and no network. It checks that the daemon runs under the
  packaged unit, that Polkit refuses to let an ordinary user stop, disable or mask it, that systemd replaces a
  daemon that crashed or hangs, that the firewall table is present or absent when it should be, and that an upgrade
  replaces the Firefox policies of earlier versions and no others. It also checks that an upgrade or a removal after a
  release or an exit leaves the restored system alone, and that neither ends protection before. It restarts the whole
  system twice while a device is enrolled, the second time while the server takes a report and never answers. Each time the
  daemon has to save its state and end by itself, in less than a third of the time that systemd allows. Afterwards the
  same device has to block a listed site again without anybody doing anything.
- `make test/arch` runs the same checks, but for the restarts of the whole system, with the Arch Linux package in a container
  of Arch Linux. It also checks what `pacman` does with files that somebody changed.
- `make test/rpm` does that with the Fedora package in a container of Fedora. A container does not enforce
  [SELinux](#selinux), so this cannot notice that SELinux refuses something.
- `make test/deb/server` runs the package of the server in a container: installing, a daily backup, upgrades, one of them
  without room for a backup, a database of release 0.2.0, removing and purging.
- `make test/arch/server` and `make test/rpm/server` run the same checks on the packages for Arch Linux and Fedora,
  except for purging, which neither `pacman` nor `rpm` has. Both also check that an upgrade without room for a backup
  leaves the old version installed and running.
- The Rust tests use in-memory stand-ins for the firewall on every platform. They show that the shared logic
  works there, not that anything is enforced.
- `make test/e2e/linux` runs the real programs in network namespaces of their own: enrollment on a computer whose lookups already go to the daemon, blocked names and
  blocked direct DNS, removed rules, a temporary grant, and a daemon that is killed or stopped. An account that is
  not root plays the person who tries to get around it.
- `make test/e2e/macos` installs the generated `LaunchDaemon` on a Mac and enrolls it at a real server on the same Mac:
  - When `launchd` stops the service, the daemon ends within 3 seconds with its state saved, before `launchd` would kill it.
    This also holds while the server does not answer, and while there is none.
  - After the process is killed or told to end, `launchd` starts it again, and it goes on as the same device.
  - The menu bar app quits when macOS asks it to, also while it waits for an answer of the daemon, and while it asks
    somebody who chose to quit it. It also ends on `SIGTERM` while it waits for that answer. If the daemon stops answering,
    the app says that the state is not known. After the app is forced to quit, the service goes on without a break, and
    goes on sending heartbeats as the same device.
  - With a policy, macOS itself does not find a denied name and finds an allowed one. Direct DNS and known encrypted resolvers
    are blocked, for root too, and other connections are not. Changed DNS servers, flushed rules, `pf` switched off and an
    emptied main ruleset are put back and reported. A network service that is added later is covered. All of it stays while
    the daemon is stopped or killed.
  - A release gives every network service its earlier DNS servers back, and `pf` is as before. `vigil-daemon restore-system`
    refuses to run while the Mac is enrolled, and after a verified release unloads and removes the generated `LaunchDaemon`
    and `LaunchAgent` plists and records the release in `/var/log/vigil-releases.jsonl`.
  - The generated `LaunchAgent` (`com.exokomodo.vigil.menubar`) starts the menu bar app under `launchd` and restarts it after
    it is killed.
  - While Calculator is in front and the menu bar app runs, its [time](#time-in-apps-on-a-mac) reaches the server under its bundle ID. Once the
    menu bar app is gone, the time counts as not measured.

  It restarts no Mac: it stops and starts the service, as a restart does. The generated install script and browser settings are not used.
- `make test/e2e/browser-ext` loads `browser-ext/` into a headless Chromium and a headless Firefox with managed
  settings: page loads, addresses changed with `history.pushState`, embedded frames, searches in
  addresses and forms, exceptions from a stand-in for the daemon, and the first page after the background script has stopped. It also runs the
  extension without managed settings. In Chromium, a policy installs a package of it too, to check the first page after the
  browser starts, and settings of which none has the right type.
- `make test/e2e/browser-daemon` runs `browser-ext/` in a headless Chromium and a headless Firefox with the real
  `vigil-browser-helper`, `vigil-daemon`, `vigil-server` and `vigilctl`, in namespaces of their own. The daemon answers every
  lookup of the browser, and `print-extension-setup` writes the browser's settings. Under a signed policy that
  [blocks unlisted sites](#unlisted-sites-in-the-browser) it shows this:
  - A listed site opens. An unlisted one and a denied one do not, and each has its own reason.
  - The extension follows a rule that only the signed policy has, and not if its settings name another key.
  - A press on ["Ask for this site"](#asking-the-ally-for-a-site) reaches the server once, also if the server was away. The
    block page says that the ally has not answered yet. After an ally approved it with `vigilctl`, the block page that
    stayed open offers to open the site, and opens it. Another site stays blocked. There is no button for a denied site,
    or for an account that was not named.
  - While the daemon is stopped, listed sites are blocked too, and they open again when it is back.
  - A blocked search is reported without the words and the site. The daemon writes neither a site, a search nor a reason in
    its log, at any level.

  It loads the extension by hand, not by policy, and leaves out the learning week, steps such as sign-in, hidden pictures and
  a missing list.
- The network extension and Screen Time code needs entitlements that Apple gives to a paid developer account and, for some
  of it, a supervised device, so a CI runner cannot exercise it.

### The Android app in an emulator

`make test/e2e/android` starts a new Android 14 in an emulator and installs the debug app as it is built, with a small test app beside it. A
run proves this, with the real `vigil-server` and `vigilctl`:

- `adb` can make the app Device Owner. With the settings from `vigilctl android-qr`, the app makes a key in the Android Keystore, enrolls over HTTPS
  and sends heartbeats that the server accepts. The last one that the test waits for comes from an alarm.
- The app reports no lock that Android did not keep, and the one on debugging really switches `adb` off. From then on, only the server and the test app can say
  what happens on the phone.
- The app takes a signed policy and fetches the next one with a later heartbeat.
- Two names resolve for the test app before that, through the VPN. When a new policy blocks one of them, only the other one still resolves.
- The app says whether the denied categories are blocked: not with rules that name no list, and with a list only those that it has sites for.
- An app that a strict limit names is suspended when its [blocked hours](#blocked-hours-on-android) begin and opened again when they end, by the time zone of
  the phone. The ally's console gets the report of each.
- An app that a strict limit names is suspended once [the one open](#opens-and-cool-downs-on-android) that the limit allows is used. Vigil's own pages use it, because
  nothing opens the test app.
- An app that a strict limit names is suspended once [a daily budget](#daily-budgets-on-android) of one minute is used up. Vigil's own pages use it up, as
  part of a category in the same limit. The ally's console says that the app is blocked, and that the phone does not enforce the limit for that category.
- The start screen says that the filter and all locks are in place, after Android answered for each of them.
- [Asking the ally](#asking-the-ally-on-android) works for a whole round. A request that is typed on the phone's page reaches the ally and opens
  nothing. The site opens once the ally signed, the page says until when, and the site is blocked again after that. When the ally refuses a second request while the page is
  not open, a notification says so.
- [A code from the ally](#offline-codes-on-android) works for a whole round. The phone shows what to read out, refuses a wrong code, and opens
  the blocked site with the code from the server. The ally's list of events says that a code was used.
- The relay carries TCP connections and UDP of the test app. A TLS connection that names the blocked site does not arrive any more, on
  a port that is not 443. One that names the other site does.

It does not prove these, which only a real phone shows:

- The setup from a QR code after a factory reset. The test gives the settings to the app's own setup screen itself.
- A Keystore in hardware, alarms while a phone sleeps for hours, what a manufacturer changes in Android, and what a battery saver does.
- Mobile data, changes of the network, networks with IPv6, and enough traffic to see how fast it is.
- Another version than Android 14, and a restart of the phone.

The image is a small one that Google makes for tests. It has no app for the settings, so the test installs an empty one that says it is. The phone is told to trust a certificate authority that is made for the run. The two names are `example.com` and `example.net`, so the test needs the internet.

## Protection tiers

`ProtectionTier` in `crates/vigil-core/src/policy.rs` defines three tiers:

| Tier | Meaning |
| --- | --- |
| `TIER_0_NETWORK_ONLY` | DNS gateway only, no agent on the device |
| `TIER_1_STANDARD` | An agent enforces, but the user can remove it with their own rights |
| `TIER_2_HARDENED` | The OS restricts removal: supervised MDM, Android Device Owner, or a desktop user without administrator rights |

Limits of these labels:

- The client reports its own tier. The server does not verify it.
- `vigil-daemon run` looks at the account files and the `sudo` rules before each heartbeat (`health.rs`). It reports
  `TIER_2_HARDENED` only if it could confirm that nobody who uses the computer can become root. If somebody can, or if it
  could not tell, it reports `TIER_1_STANDARD`. The [health flag](./protocol.md#health-flags)
  `device_owner_or_mdm_active` says which of the two it is. The daemon may not read the `sudo` rules, so it
  asks [a helper](#the-helper-that-checks-administrator-rights) that may. Without the helper, a computer with `sudo`
  never gets the higher tier. macOS and Windows never get it either.
- The Android app works out its tier from the state of Device Owner. No other client sends one.
- The server [tells the allies](./server.md#a-lower-protection-tier) when a device reports a lower tier than before.
- `min_protection_tier` in the policy and `expected_tier` in the enrollment token are stored, but
  nothing compares them with the reported tier.
- `vigil-daemon status` on macOS works out a tier from the OS, which is not sent to the server.

No tier can stop someone with root, administrator or physical access. The dead-man's switch exists for
that case: removal shows up as silence.

## Restarts and closed windows

Two rules hold for every computer that Vigil runs on:

1. **Vigil never holds up a restart, a shutdown or a logout.**
2. **Closing or force-quitting a Vigil window never ends protection.**

Breaking the first breaks the second. If an app refuses to quit, the computer cannot restart. Then a person has to
force-quit it for an ordinary reason, and learns that this also ends the block.

They are a condition for the Mac and Windows clients, neither of which is complete yet:

- No app of Vigil refuses or delays quitting when the system asks.
- Filtering belongs to a service that the system starts at boot, before anybody signs in. It does not depend on an app that
  a person opens.
- The service ends soon when the system tells it to, also while its server does not answer. It saves its state first.

| Platform | Today |
| --- | --- |
| Linux | The daemon is a systemd service, and no window belongs to it. It [ends as soon as it is told to](#firewall-checks-and-dns-routing). The firewall rules are in force [before the network is set up](#rules-before-the-network). `make test/deb` restarts a whole system twice with a device enrolled |
| macOS | The generated `LaunchDaemon` has `RunAtLoad` and `KeepAlive`, and the menu bar app only shows the status. Nobody has tried a restart |
| Windows | There is no service yet |

A new client has to be tried with a restart on a real computer.

## Shared Rust, thin shims

Policy decisions, parsing and cryptography belong in `crates/vigil-core`. Swift and Kotlin code only
talks to the OS and passes data to Rust through `crates/vigil-ffi`.

The C ABI takes and returns JSON strings: `{"ok":true,"data":...}` or `{"ok":false,"error":"..."}`.
The header is `shims/apple/include/vigil_ffi.h`. Every returned string must be freed with
`vigil_ffi_string_free`.

| Function | Purpose |
| --- | --- |
| `vigil_ffi_verify_policy` | Check a signed policy, its version, and the user and device it names |
| `vigil_ffi_validate_moderator_key` | Check a moderator public key before it is pinned |
| `vigil_ffi_evaluate_dns_packet` | Decide on a DNS query or response. For an allowed query, say what to send to a DNS server. With the query, check what came back and build the answer |
| `vigil_ffi_evaluate_sni` | Decide on a TLS or QUIC connection |
| `vigil_ffi_evaluate_url` | Decide on a URL |
| `vigil_ffi_evaluate_blocklist` | Look up a domain in a compiled blocklist |
| `vigil_ffi_verify_blocklist_file` | Check a compiled blocklist in a file against the digest in the policy |
| `vigil_ffi_check_categories` | Say which denied categories the list of the policy does not block, if that has to be reported now |
| `vigil_ffi_check_antibypass` | Check a connection against anti-bypass rules |
| `vigil_ffi_issue_offline_challenge` | Make the next challenge for an offline code |
| `vigil_ffi_begin_offline_try` | Count the try of an offline code, before the code is checked |
| `vigil_ffi_redeem_offline_code` | Check an offline code after that, and say what it opens and what to report |
| `vigil_ffi_show_offline_opening` | Say how long what a code opened still lasts |
| `vigil_ffi_verify_offline_response` | Check an offline code and nothing else |
| `vigil_ffi_verify_release` | Check a release that several key holders signed |
| `vigil_ffi_verify_key_holder_change` | Check a change of the key holders and return the new set |
| `vigil_ffi_resume_clock` | Start trusted time again after a restart |
| `vigil_ffi_check_clock` | Compare the wall clock with trusted time, just before a heartbeat |
| `vigil_ffi_peek_clock` | The same for a decision, also while a heartbeat is under way |
| `vigil_ffi_prepare_enrollment` | Check the keys to pin and build the enrollment request |
| `vigil_ffi_verify_enrollment` | Check the server's answer to an enrollment and return what to save |
| `vigil_ffi_prepare_device_request` | Return the bytes to sign for a request |
| `vigil_ffi_finish_device_request` | Check the signature and return the headers |
| `vigil_ffi_prepare_heartbeat` | Number a heartbeat and return the bytes to sign |
| `vigil_ffi_finish_heartbeat` | Check the signature and return the body |
| `vigil_ffi_settle_failed_heartbeat` | Say which sequence number counts as used after a failure |
| `vigil_ffi_verify_heartbeat_answer` | Check that the server signed the answer, and to which heartbeat, and take over its time |
| `vigil_ffi_choose_reports` | Say which waiting reports go into the next heartbeat |
| `vigil_ffi_plan_android_usage` | Say which of Android's events about apps to read |
| `vigil_ffi_collect_android_usage` | Count time in apps from those events, and return the usage for the next heartbeat |
| `vigil_ffi_settle_android_usage` | Take over what the answer to a heartbeat says about its usage |
| `vigil_ffi_prepare_journal_entries` | Make entries of the [device journal](./protocol.md#device-journal) and return the bytes to sign |
| `vigil_ffi_finish_journal_entries` | Check the signatures and return the journal to save |
| `vigil_ffi_next_journal_upload` | Return the oldest entries that the server has not acknowledged, as a request body |
| `vigil_ffi_settle_journal_upload` | Take the acknowledged entries out of the journal |
| `vigil_ffi_check_other_profiles` | Say whether the number of other users and profiles on an Android phone has to be reported |
| `vigil_ffi_list_apps_to_check` | Name the apps that an Android phone has to look at, because the policy blocks them or Vigil suspended them |
| `vigil_ffi_check_apps` | Say which of those apps to suspend, which to open again, what to report, and what to tell the user about daily budgets |
| `vigil_ffi_count_unnamed_connections` | Add up the [connections to addresses that no DNS answer named](#connections-without-a-site-name), and say once a day what to report |
| `vigil_ffi_prepare_access_request` | Make a [request to the ally](#asking-the-ally-on-android) from what a person asks for |
| `vigil_ffi_settle_access_request` | Say what a try to send it came to |
| `vigil_ffi_show_access_requests` | Say how things stand with the requests that the server lists |
| `vigil_ffi_verify_grant` | Check a signed grant, its device, its time and its use |
| `vigil_ffi_begin_grant_use` | Begin the use of a grant |
| `vigil_ffi_report_grant_uses` | Say what a heartbeat reports about the [uses of grants](./protocol.md#uses-of-grants) |
| `vigil_ffi_relay_start`, `vigil_ffi_relay_stop` | Start and end a [relay](#carrying-connections) |
| `vigil_ffi_relay_packet_from_app`, `vigil_ffi_relay_next_packet` | Hand over a packet of an app, and wait for one for the apps. These two take bytes and not JSON |
| `vigil_ffi_relay_next_question` | Wait for a connection that needs a decision |
| `vigil_ffi_relay_decide` | Decide on it like `vigil_ffi_evaluate_sni`, by the address and the name that the relay read or remembers, and tell the relay |
| `vigil_ffi_relay_refuse` | Refuse it, for a caller without a policy |
| `vigil_ffi_relay_recheck` | Have open connections decided on again |
| `vigil_ffi_relay_status` | What the relay does now, in numbers |

When a policy denies categories and names a compiled blocklist, the DNS, SNI and URL functions need that list. If
the caller passes none, they block every domain that no other rule decides and return a tamper kind to report.
Explicitly allowed domains still work. The list comes with the request, or as the path of a file (`lists_blk_path`). A real
list has more than 15 MB, too much to pass with each packet, so the library keeps the last file that it read in memory. It
uses that only for the digest that it was checked against. A policy that denies categories without naming a list is not covered: those
categories then have no effect, and nothing is reported.

When the policy blocks QUIC, the SNI function also blocks a QUIC connection without a readable server name, on any
port, and returns a tamper kind. The policy has no setting for TCP connections without a name. The SNI function reads the name in a TLS
greeting on every port. If no rule for a site could decide, it allows the connection and says why in `unnamed`: `no_name`, or `unreadable` for a TLS greeting that
cannot be read. The caller has to count these. [The relay](#connections-without-a-site-name) counts its own, and the Apple shims do not count yet.

When Rust returns an error, the shims drop the traffic and report it: the first error of a kind of call at once, and
those that follow as one report a minute with their number. The packet tunnel and the Android VPN service report
the packets that they drop because they cannot parse them, those of protocols other than TCP and UDP included (Android leaves [ICMPv6](#android) out), in
the same way. The Apple shims bound what Rust flags along with a decision like this too, for each kind.

### Enrollment, heartbeats and grants through the C ABI

The C ABI has what a device client needs to enroll, sign requests and heartbeats, keep trusted time and check
grants. The Linux daemon uses the same code in `vigil-core` for the enrollment answer, trusted time, the check of a
grant and the choice of the next sequence number. Both the Android app (`VigilDeviceClient.kt`) and the Apple shims
(`VigilDeviceClient.swift` and `VigilPolicyStore` in `VigilAppleShims`) call these functions, including
`vigil_ffi_resume_clock`, `vigil_ffi_check_clock` and `vigil_ffi_peek_clock`.

- **The device's private key does not cross the boundary.** A `prepare` function returns the bytes to sign. The
  platform signs them, and the `finish` function checks the signature against the public key before anything is sent.
  The key has to be Ed25519. The Android Keystore offers that from Android 13 on. The Secure Enclave does not, so
  on Apple devices the key would be one that CryptoKit makes and the Keychain keeps.
- **The caller stores the state**: the clock, the last sequence number, the latest trusted time, the uses of
  single-use grants and the pinned keys. Each function takes what it needs and returns what to store.
- **A refusal has a code**, such as `expired` or `another_device`. If it has to be reported, the answer also has the
  kind, severity and metadata of the event. `vigil_ffi_verify_policy` refuses a policy for another user with
  `another_user`, one for another device of the same user with `another_device`, and an older version, or the same
  version with another payload, with `rollback`.
- **An answer to a heartbeat counts only for the heartbeat that was sent.** `vigil_ffi_verify_heartbeat_answer` gets the
  body that was sent and the saved `answer_record`, and goes by [the signature of the answer](./protocol.md#answer-to-a-heartbeat).
  What it returns in `findings` has to be reported. A caller that passes neither is served as before.
- **Without that signature, an answer with a time from before the request is not taken as one.** The clock then counts as
  tampered with, and `acknowledged` is false, so the caller keeps its events and sends them again. Reports that never went out come first then, and the others take
  turns after them. `vigil_ffi_choose_reports` picks them.
- **The calls that change the clock or the grant uses run one after the other.** A result that is stored late would
  overwrite a newer one. State that cannot be read blocks, and is not replaced by an empty one.
- **A heartbeat with a missing counter or an unknown field is refused** before it is signed.
- **`clock_verified` in a heartbeat comes from the clock state**, whatever the caller writes there.
- **The evaluation functions limit a single-use grant only if they get the saved uses** (`grant_uses`). Such a grant then
  opens nothing before its use has begun. If it would open what is blocked, the answer names it in `grant_to_begin`. The
  caller begins its use with `vigil_ffi_begin_grant_use`, saves that and asks again. No use begins while the clock counts as tampered with.

Fetching over the network, storing, and the time between two heartbeats are left to the client.

### Carrying connections

A VPN tunnel gets the packets of every app. What is allowed has to reach the internet from there. `crates/vigil-relay`
does that for TCP and UDP. The Android app uses it. It is Rust without `unsafe` and without anything of Android, so the Apple
tunnel could use it as well, but does not yet.

The relay ends each connection of an app itself, with [`smoltcp`](https://github.com/smoltcp-rs/smoltcp), and opens its
own to the server. It knows no policy: it asks its caller about each connection and does nothing without a yes. Through the C
ABI only `vigil_ffi_relay_decide` can say yes, so a shim cannot open a connection that Rust did not allow. Which
connections are asked about, and when, is in `crates/vigil-core/src/tcp_relay.rs`.

| Connection | What happens |
| --- | --- |
| To port 443 | The app's connection is accepted. The relay waits for the whole TLS greeting and asks with the site name in it. Only a yes makes it connect to the server. A greeting that does not come within 10 seconds, is longer than 16 KiB or cannot be read ends the connection |
| To another port | The relay asks with the address and the port. After a yes it connects, and the app's connection is accepted when the server accepts. What the app sends first waits in the relay. If there is a site name in it, the relay asks again with that, and only a yes passes it on |
| To port 53 | Refused, because nobody would check those DNS answers |
| To the phone itself, link-local, multicast and other addresses that are no computer's | Refused |

- **The name** on another port than 443 is the one in a TLS greeting, or on port 80 the one in the `Host` line of the first HTTP request.
  It has to be there 10 seconds after the first byte, in 16 KiB at most. A TLS greeting that cannot be read and a request that names two
  different sites end the connection. What begins in another way has no name.
- **A server that speaks first**, as for mail, is heard at once. Only what the app sends waits for the name.
- **Open connections are decided on again** when the caller says that the policy, a grant or a pause changed, and once a
  minute, because a grant can end by itself and the clock can turn out to be wrong. A no ends the connection with a reset. Until the
  answer comes, for 10 seconds at most, the connection goes on. An answer to a question from before the change does not
  count.
- **No answer is a no.** After 10 seconds without one, the connection ends.
- **Limits.** 512 connections with buffers of 96 KiB each, so 48 MiB at most, and 1,024 packets waiting in each direction.
  More connections are refused with a reset, so one app that opens too many keeps the others from new ones. A server has 20 seconds to accept. A connection without data ends after an
  hour, or after 5 minutes when one side has stopped sending.
- **An error inside** ends all connections and the relay starts afresh. It opens nothing in that case and counts it.
- **Its own connections must not come back into the tunnel.** The tunnel has to leave the app that runs the relay out, as Android can.
  Before it connects, the relay also asks the system which address of the phone the connection would come from. If that is
  the address that the apps have in the tunnel, it refuses the connection.
- It logs nothing. Its status has numbers only, no names and no addresses.

#### Connections without a site name

The relay remembers which names the allowed DNS answers gave for an address. A tunnel passes its relay along with each answer
that it has checked, so the relay knows the addresses before the app does. If an app gives no name, the names of the
address decide. **All of them have to be allowed**, because nobody knows which one is meant. A name in the greeting or the
`Host` line counts before them.

- A name is remembered for as long as the answer says, for an hour at least and a day at most, because apps use an address for
  longer than they should. There is room for 2,048 addresses with 8 names each. The memory is empty after the tunnel starts.
- After a new rule, a connection without a name can be refused for up to a day because of another site at the same address. One with a name on port 443
  is not. On other ports the address is decided on first, so there it can happen with a name too.
- The same goes for UDP. With `block_quic_for_monitored`, QUIC without a name in its greeting stays blocked, whatever the names of the address are.
- Without a name and without a remembered one, the rules for addresses and ports decide.
- **Allowed connections to public addresses that no DNS answer named are counted**, whether the app gave a name or not. Addresses in home and other private
  networks are left out. UDP flows have a number of their own, because calls between two phones are among them.
- **TCP connections to public addresses that ended because their start could not be read are counted too**: a TLS greeting that is damaged or not whole,
  a request that names two sites, and on port 443 anything but TLS. One on which the app sent nothing is not counted, because browsers open some ahead of time.
- The Android app reports [the three numbers once a day](./protocol.md#connections-to-addresses-without-a-name).

An app that connects to port 443 gets a connection before the relay knows whether the server answers. If it does not, the
app sees a connection that ends, and may not try the site's other addresses. So the relay refuses an address at once
if the network has no way to it, such as a public IPv6 address when the phone has only a local one. It does not notice IPv6
that is broken further away.

**UDP** goes through the same relay, and `vigil_ffi_relay_decide` decides on it too. What one address and port of an app sends to one
address and port outside is a flow, and it is decided on as a whole. No datagram leaves before a yes.

| Flow | What happens |
| --- | --- |
| Starts as a QUIC connection does, on any port | The relay waits for the whole greeting, which can take more than one datagram, and asks with the site name in it. One that is not whole within 10 seconds or cannot be read is dropped. With `block_quic_for_monitored`, the policy blocks it |
| To port 443, but without a QUIC greeting that can be read | The relay asks, so that the caller can report what the policy says about it, and drops it whatever the answer is. Otherwise a blocked connection could go on in a new flow without a name |
| Anything else, such as calls and games | The relay asks with the address, the port and [the names of the address](#connections-without-a-site-name) |
| To port 53, to the phone itself, multicast and so on | Dropped, as for TCP |

- **Limits.** 512 flows. Up to 16 datagrams and 16 KiB of each wait for its decision, so 8 MiB at most. What is over a limit is dropped.
  A flow ends after 2 minutes without data. An answer that is longer than the MTU of the tunnel is dropped.
- **Decided on again** like TCP connections. A refused flow is remembered until the app has sent nothing for 30 seconds, and can
  be allowed when it is decided on again.
- **Nobody else gets in.** All flows from one port of an app share a socket, so that a server for calls can tell the app the address
  where others reach it. Only an allowed destination may send anything back through it.
- UDP has no reset, so the app does not learn that something was dropped.
- The name is read once for each flow. An app that starts a second QUIC connection in the same flow is not asked about again.

**The tunnel's own addresses** are given to the relay when it starts. It refuses connections to them, on every port and without a question.
Android tries DNS over TLS at the address of its DNS server by itself, which is no way around the filter and is not reported. DNS over TLS to any other address is
blocked and reported.

Fragments of IP packets and IPv6 packets with extension headers are not carried. The Android app
[reports them](#android).

## Policy sections by client

| Policy section | Linux daemon | Apple and Android shims | Browser extension |
| --- | --- | --- | --- |
| `domains` | Yes | Yes | Yes |
| `safesearch` | Yes, in DNS, without the switches for image and video search | Yes, in DNS, without those switches | Only [those switches](#browser-extension) and [hidden pictures on unknown sites](#hidden-pictures-on-unknown-sites), where it is connected to the Linux daemon |
| `anti_bypass` | Yes, in DNS and `nftables`, on a Mac [in `pf`](#blocking-on-macos) | Yes, in DNS and connections | No |
| `categories` | With a [compiled blocklist](#category-lists). Blocks undecided domains if the named list is missing | With a compiled blocklist. Blocks undecided domains if the named list is missing | No |
| `keywords` | No | No | [Yes](#search-words-and-addresses-from-the-signed-policy), where it is connected to the Linux daemon |
| `apps` | Measured and reported in X11, Hyprland, sway, KDE Plasma 6 and GNOME sessions. [Enforced in part](#closing-apps-on-linux). [Websites](#linux) are measured in every session, and so are browsers taken together | Android: [named apps and gambling apps](#blocked-apps-on-android), at every hour or during blocked hours, with Device Owner. Apple: no | No |
| `unlisted_sites` | [In DNS](#unlisted-sites), on Linux only. The daemon on macOS and Windows [refuses a policy with it](./protocol.md#unlisted-sites). The server [does not store one](./server.md#rules-that-block-unlisted-sites) for such a device | No. Refused | [For pages](#unlisted-sites-in-the-browser), where it is connected to the Linux daemon |

- A policy that denies categories without naming a compiled blocklist blocks nothing by category on any
  client. The Linux daemon [reports that](./protocol.md#denied-categories), and no other client does. The starter
  profiles are such policies.
- `apps.deny`, curfew schedules and `apps.limits` are evaluated by `PolicyEvaluator::evaluate_app_with_usage`.
  On Linux limits and curfews are **measured, reported and enforced in part**: the daemon
  [closes an app that is opened although it is denied](#closing-apps-on-linux), and one that ran before after a notice, if
  notices were set up.
  The list `apps.deny` closes apps there [only with `apps.close_denied`](#denied-apps-on-linux). [App limits on Linux](#linux) has the details. The Android app blocks
  [named apps and gambling apps](#blocked-apps-on-android), also only [during a curfew or blocked hours](#blocked-hours-on-android), and does nothing else of this section. The Apple shims do not evaluate it.
- "Yes" for a shim means its code asks Rust for that decision, not that a complete app exists.
- The extension takes its settings from managed browser storage. On Linux, where it is connected to the daemon, it also
  follows `keywords`, `unlisted_sites`, `interrupts`, `local_ai` and the switches in `safesearch` of the signed policy.
  `domains` reaches it only through its own settings, and the daemon blocks those sites in DNS.

## Linux

**Enforcement.** `vigil-daemon run` enrolls, then runs three things in one process:

- A UDP DNS proxy (`crates/vigil-daemon/src/dns_proxy.rs`). It answers blocked names with `NXDOMAIN`,
  among them those in `BROWSER_VPN_DOMAINS` (`antibypass.rs`) if the policy blocks VPNs,
  rewrites SafeSearch names, checks the names that an answer leads to and strips ECH parameters. It sends on only
  a standard query with one question, answers any other query with an error, and passes on only a packet with
  the same ID and the same question, or an error with no question. It handles up to 256 queries at
  once and drops more than that, along with upstream answers it cannot parse. A socket error does not end it.
  A dropped query is only logged. `dns_proxy_active` turns false when the proxy itself stops answering.
  It starts after enrollment, because there are no rules before. If the system cannot look up the server until then, for
  example because it already sends its lookups to the proxy, the daemon asks `--upstream-dns` itself
  (`agent/find_server.rs`). It asks only for the host in `--server-url`, and no other program gets the answer.
- An `nftables` table named `inet vigil` (`firewall.rs`). It blocks direct DNS, known DNS-over-HTTPS
  resolvers, QUIC, and common VPN and Tor ports. Direct DNS means UDP and TCP on ports 53 and 853, which
  includes DNS over TLS and DNS over QUIC. Each block applies to IPv4 and IPv6, both to traffic the host
  sends (the `output` chain) and to traffic it routes for containers, virtual machines or a shared
  connection (the `forward` chain). Loopback and the `_vigil` user are exempt in `output` only. An approved
  VPN endpoint is allowed in both. Guests that are bridged onto the local network, or that use `macvlan`, are
  neither sent nor routed by the host, so the table does not filter them. The
  [Linux guide](../linux-hardening.md) has the details and the reason there is no `bridge` table. A second table
  [counts connections that no lookup explains](#connections-that-no-lookup-explains) and blocks nothing.
- A heartbeat loop (`agent.rs`), which also syncs policy and grants.
- With `--browser-socket` or `VIGIL_BROWSER_SOCKET`, a local socket for the browser extension (`browser_link.rs`).
  It sends the last time that the server signed, the signed policy in force, the signed `allow_domain` and
  `pause_filtering` grants, and the ends of the single uses that have begun, whenever they change. It takes these
  messages. One is that the use of a single-use grant has begun. Any local account can send it, which only ends that
  grant sooner. Another is whether the user looks at the browser. It goes into the screen time of today and
  the app limits below, and nowhere else. The third asks [what a host is](#unlisted-sites), and is answered and forgotten, except in [the learning week](#the-learning-week). The fourth [asks the ally to get in
  touch](./protocol.md#asking-an-ally-to-get-in-touch). A website cannot reach the socket, but a program on the computer can
  send this too. Its text is therefore fixed, each account can ask once in 30 minutes, and each account hears only about its
  own requests. [The block page of the extension](#asking-the-ally-from-the-block-page) sends it. The fifth
  [asks the ally for a site](#asking-the-ally-for-a-site), and is taken only from the account that an administrator
  named. The others say whether a browser hides pictures,
  whether it reports [findings](#findings-of-the-browser-extension), and what it found. Offline codes are not sent. The browser starts `vigil-browser-helper` as the user, and that only
  copies between the browser and the socket. Any local account can connect and read the policy, with the websites it
  names, and the grants, with their reasons, so it is off until an administrator [turns it
  on](../linux-hardening.md#exceptions-in-the-browser-extension).
- A [usage](./protocol.md#usage) sampler (`usage.rs`). Every 15 seconds it asks `loginctl` for the session at
  `seat0`, and for an X11 session asks `xprop` for the focused window and its class, asks the X server
  which process the window belongs to (`x_server.rs`), and reads the name of that process from `/proc`. Only if the X server does
  not say it, the window's own word counts, and then only for a process of the account whose session it is. It never reads a window title. `identify_app` in `vigil-core` decides [which app it
  is](#apps-the-daemon-recognises). Time while the session is idle or locked, or nobody is signed in, as at the sign-in screen,
  counts for nothing. A session that says it is idle or locked is so only once the X server has had no input for a
  minute. If the X server does not say, the foreground is unknown. The X server has to let the `_vigil` user connect, for example after
  `xhost +si:localuser:_vigil`. Otherwise the foreground is unknown, and the usage report only says for how long. `UsageAggregator` in `vigil-core` sorts apps into categories, reports password managers,
  banking and health apps as `vigil.sensitive` with their category only, and could move browser time to websites. No
  client names a website: the names stay in the browser until the operator cannot read usage (#38).
- With `--foreground-socket` or `VIGIL_FOREGROUND_SOCKET`, a local socket for Wayland sessions (`session_link.rs`). There
  the daemon cannot ask, so `vigil-daemon report-foreground` runs in the session, as the user. Every 5 seconds it asks
  Hyprland or sway for the focused window and sends its process and class (`wayland.rs`). These compositors answer with
  the title too, which is dropped at once. The session is idle after 5 minutes without input, unless a video or a call
  keeps it awake, by the `ext-idle-notify-v1` protocol. The last app gets those 5 minutes, and a
  locked screen is not noticed. The daemon takes reports only for the session that is active at `seat0`, and from its account, reads the name of the
  process itself, and refuses a process of another account. Without a report for 20 seconds, and in every other
  Wayland session, the foreground is unknown.
- **KDE Plasma 6 and GNOME** answer no such question, so a script of ours runs inside the desktop and calls
  `report-foreground` on the session bus every 5 seconds (`desktop_front.rs`, `session_bus.rs`). It sends the process and
  the class and never reads the title. For Plasma, `report-foreground` loads `desktop/kwin-foreground.js` into KWin
  itself, and idle time comes from `ext-idle-notify-v1`. For GNOME 45 to 51 the user turns on the extension in
  `desktop/gnome`, which also says when there was no input for 5 minutes and no app keeps the session awake. While the
  screen is locked it says that no window is in front. Only calls from KWin or GNOME Shell count. If the script is
  missing, stops or says something that cannot be read, the foreground is unknown and never idle. The GNOME extension ran in
  GNOME Shell 48 on Debian 13, in a virtual machine with a whole desktop, and the time in windows was counted there. The script for Plasma ran in Plasma 6.3 in the same
  virtual machine, and the time in windows was counted there too.
- With `--usage-account` or `VIGIL_USAGE_ACCOUNT`, a local socket with today's time by category
  (`usage_today.rs`). It answers that account and root, and refuses the others. `vigil-daemon usage-today` prints the
  answer as text or JSON: the time in each category since local midnight, what is left of each daily limit, whether the
  firewall rules were in force at the last check, the last heartbeat that the server confirmed, and a running pause.
  Rules that were missing, reports that the server has not confirmed for an hour, and not knowing either of them come first, and then the pause. It names no app,
  but shows the ID of a limit as the ally wrote it. Time without use, time for which the foreground could not be read,
  and time without a record, as when the computer was off or asleep or the daemon did not run, are numbers of their own.
  What is left of a limit takes the [unmeasured time](#what-is-left-of-a-daily-limit) into account. Without an answer from the last two minutes the command fails and prints no
  numbers. The time is that of everybody who used the computer at `seat0`, because the daemon does not tell accounts apart.
  Where the foreground cannot be read, as in a Wayland session that does not report it, the [browser extension](#browser-extension) says when
  the active tab has the user's attention, and what the page is for. That time counts for that category here, toward limits on browsers and those
  that include websites, and in the usage report under the app ID `web-browser`. That ID says that only the browser's word stands
  behind it. All other time there is reported as time that could not be read. The daemon never learns the website. A
  server that does not read [`hours`](./protocol.md#old-and-new-versions) could not show how much is unknown. For such a
  server, and after a start until the first answer, the report counts all of that time as unread.
  With `--picture-json` it prints the slices of the ring and the bars and words of the chart as numbers, for an app that
  draws them itself, as the [menu bar app of a Mac](#todays-screen-time-on-a-mac) does. Without numbers it says why, with
  the question mark, and fails.
  With `--svg ring` or `--svg chart` it prints a picture (`usage_chart.rs`), for example for
  [Waybar](../linux-hardening.md#todays-screen-time). If there are no numbers, the picture is a ring with a question
  mark. `--light` takes colors for a light background, and `--text-scale` makes the chart larger with its text. The
  desktops below pass what they know about their looks. In GNOME, Plasma and Cinnamon that is the color of the text in
  the panel and the size of text, and a chart that is larger than most of the screen scrolls there. For Xfce it is the
  name of the theme, whether the panel is dark, the font size and the dots per inch, from `xfconf-query`. A light
  theme whose name says "dark" gets the wrong colors there. Ordinary and double text size and scrolling were
  tried in GNOME Shell, Cinnamon and Plasma's widget viewer in a container, with made-up answers. A light chart was
  seen in Plasma only, and Xfce was tried with stand-ins only.
- **The ring in the top bar of GNOME** is part of the same extension (`desktop/gnome/icon.js`). It runs
  `usage-today --svg ring` once a minute, shows the numbers when the pointer or the keyboard is on it and the chart after a click or
  Enter. The command runs beside the shell and is ended after 10 seconds. If it fails, hangs or prints no picture, and after sleep,
  the ring with the question mark takes the place of the old one, and the text says "unknown". The user can turn the ring
  off in the settings of the extension. The reports of the foreground go on then, and also if the ring cannot be loaded.
  It is not shown on the lock screen. It was seen in GNOME Shell 48 on Debian 13, in a virtual machine with
  the real daemon.
- **The ring for KDE Plasma 6** is a widget that the user adds to a panel (`desktop/plasma`). It runs the same commands at
  the same times, ends them after 10 seconds with `timeout`, and shows "unknown" in the same cases. It runs them with the
  `executable` engine, which is part of `plasma-workspace`. The widget shares no code with the KWin script that reports
  the foreground, so removing or breaking it changes nothing there. It was seen in Plasma 6.3 on X11 in a container only,
  with the same stand-in for `vigil-daemon`. The keyboard reaches the ring, opens the chart and scrolls it.
- **The ring for Cinnamon** is an applet that the user adds to a panel (`desktop/cinnamon`). It loads `watch.mjs` of the
  Plasma widget and `picture.js` of the GNOME extension, so it asks at the same times and calls the same answers
  "unknown". It reports nothing: on X11 the daemon itself reads which app is in front, and in Cinnamon's Wayland session
  nothing tells it. It was seen in Cinnamon 6.4 and 6.8 on X11 in containers only, with the same stand-in. Cinnamon gives
  the keyboard no way into its panel, so the chart needs a pointer there.
- **The ring for Xfce** needs the panel plugin Generic Monitor (`xfce4-genmon-plugin`), which runs a command and shows the
  picture and text that it prints. The command is `desktop/xfce/screen-time.sh`. It asks for the ring each time that the
  plugin runs it, ends `vigil-daemon` after 10 seconds, and answers "unknown" with the question mark in the same cases.
  The plugin waits for it, so without that limit an old ring could stay. After sleep the old ring stays until the next
  run, so the guide sets 10 seconds between two. It was seen in the panel of Xfce 4.20 with version 4.1.1 of the plugin,
  on X11 in a container only, with the same stand-in.

**App limits.** Each sample also drives the app sessions (`app_sessions.rs`) that `app_limits.rs` holds against
`apps.limits` and the curfews. [Closing apps on Linux](#closing-apps-on-linux) says what happens to an app that is denied.

If the policy has a strict limit or a curfew, or closes denied apps, the daemon tells the ally [why it is not
enforced](./protocol.md#whether-app-limits-are-enforced) (`limit_watch.rs`):

- **`helper_missing`, `no_answer` or `refused`** if [the helper](#the-helper-that-ends-programs) failed its self-test. The daemon asks
  for one at the start, for each new policy and once an hour, or five minutes after a failure.
- **`foreground_unknown`** if the daemon has not been able to read for more than five minutes what is in front, or on X11 whose
  window it is. An idle or locked session and the sign-in screen count as read. A helper that works does not hide this.
- **`still_running`** with the ID of the limit if two samples in a row find an app that goes on past its budget, in its blocked
  hours or in its curfew, unless it has a notice. Also if the helper could not end it, if it changed its name three times when it was to be closed, and
  if it was closed three times within five minutes and is back. And at once if the app is denied when it comes to the front
  and its process, which ran before, is in front as this app for the first time, unless it gets a notice.
- **`refused`** with the ID of the limit if the helper or the daemon refused to close the app. For a limit that names a program
  which is never closed, such as a terminal, the daemon says so at once and not only when the limit is reached.
- **Each limit has its own entry**, which ends only when an app was closed for that very limit. A passed self-test does not end
  it.
- Each problem is reported once for each policy, also after a restart. The console shows the latest report, so a problem
  that lasts is told again when a later one has ended.
- **That limits are enforced** is said only if none of these problems is left, the helper passed its self-test, a program was
  seen in front, and the daemon can do everything that the strict rules of the policy ask for. That is true only of a
  policy whose strict limits and curfews are for named apps or for `category:browsers`, and whose strict limits do not include
  websites. With a strict daily budget, blocked hours or a curfew [notices](#the-notice-before-an-app-closes) have to be set up too, because
  otherwise a running app stays open. If that is missing and there was no problem either, it shows "Unknown". If one has ended, it goes on showing that one.

- A session starts when a sample finds the app in the foreground, and ends when one finds another app, no app, an
  idle or locked session, or nobody signed in. It then ended when the app was last seen, and the cool-down counts from
  there. Every return to an app is therefore an open, also after a short look at another window. A visit that falls
  between two samples is not seen.
- Time counts as it does for usage: what passed since the last sample goes to the app that this one found, up to 30
  seconds. Sleep, a stalled daemon and a corrected clock add nothing more.
- An unknown foreground adds no time to an app and ends no session of one. If the same app is there afterwards, also after a restart
  of the daemon, the session goes on and is not another open.
- If a denied app is not closed, its session goes on too: its time, its open and its end count like any other. The
  first sample that denies queues `vigil.limit.reached`, once a day for each rule. If the next sample still finds the
  app in use, `vigil.limit.overridden` follows, once a session. A `soft` limit queues both at once. `allow_app`
  grants lift a limit, and the use of a single-use one begins when it is first needed.
- Time on websites counts toward a budget with `include_websites`, for the category that the connected
  [extension](#browser-extension) says. It counts also where the app in the foreground is unknown. The events are the
  same, with the category and without an app or a website. Going past the limit is reported again after the user has
  looked at something else. An `allow_domain` or `allow_app` grant does not lift such a limit, and a pause does.
- Where the foreground is unknown and the extension says that the user looks at a page, a browser is in front, but not
  which one. That time is a session of the app `web-browser`. Limits, blocked hours and curfews on `category:browsers`
  apply to it, and each second counts once, whatever the page is for. It ends when the extension stops saying so. Its
  opens are not counted and it starts no cool-down, because nobody saw the browser open or close. Of the grants only a
  pause lifts these limits. Nothing is closed here, because no process is known: the events say that a limit was reached and
  gone past.
- A limit or curfew that names one browser, such as `firefox`, does not apply there, and no event says so.
  `usage-today` treats that time as [not measured](#what-is-left-of-a-daily-limit) for such a limit. The weekly summary says that such limits do not count this time.
- Use of an app in `apps.deny` counts as time. The list queues no usage event. [It closes an app](#denied-apps-on-linux) only
  if the policy says so. Limits and curfews that
  cover the app too apply to it as to any other.
- A limit or curfew on a category covers the [apps that the daemon recognises](#apps-the-daemon-recognises) as part of
  it, and counts websites if it includes them. One that names the process, such as `steam`, works for any app.
- Time is trusted time. If the wall clock is more than 5 minutes off at any sample, the next heartbeat reports
  `CLOCK_TAMPER`, as it does after a long sleep. While the clock is not trusted, app time goes on counting. With
  `fail_closed_on_clock_tamper` a limit reached then is reported only once the server has confirmed the time, and
  blocked hours that passed meanwhile are not reported.

### Names of apps on Linux

The daemon knows an app by the name of its process, by the ID of its Flatpak package and by the class of its window. Linux keeps only the first 15 bytes of the
name of a process. So a rule for `gnome-calculator` also means a process that is called `gnome-calculato`, and a rule for
`gnome-calculato` goes on working. `AppNames::means` in `crates/vigil-core/src/process_names.rs` decides this for `apps.deny`,
limits, curfews and `allow_app` grants. A shorter name has to be the same.

- **What an app ID cannot hold becomes `_`** (`app_id_text`): a space, a letter with an accent, and a dot with nothing before or
  after it. So Mullvad Browser, whose process `mullvadbrowser.real` is cut after the dot, is `mullvadbrowser_` in reports about time. A
  rule for `mullvadbrowser.real` means it.
- **If no letter from A to Z and no digit is left**, as with a name that is all in another script, the app goes by its Flatpak ID or its class
  where those say more, and otherwise by the ID `unnamed-app` (`UNNAMED_APP_ID`). Its time counts as `uncategorized`. Several apps can have that
  ID, so nobody can ask for a grant for it.
- **Programs whose names begin with the same 15 bytes are one app** to Vigil, because nothing that it reads tells them apart. A
  rule or a grant for one of them applies to them all.
- **If one of them is a program that Vigil never closes, none is closed.** When it is in front, the ally hears `refused`. If it has a name
  that many programs share, such as `wine64-preloader`, a denied app with the same beginning stays open too, and no report says so.
- The class of a window and the ID of a Flatpak package are never cut, so they have to be the same as in the rule. If the name
  of a process is the beginning of its package's ID, the ID decides, and a rule for another app with that beginning does not
  apply.
- Reports about time use the cut name. Those about [a denied app](#denied-apps-on-linux) use the name in the rules. So do the
  [notices](#the-notice-before-an-app-closes) on the computer (`name_in_rules`). If the rules have several names that mean the
  app, or only its category, a notice keeps the cut name, because nothing tells which one it is.

On a phone the whole name counts: `com.example.bet` and `com.example.bets` are two apps.

### Apps the daemon recognises

An app can go by the name of its process, by the ID of its Flatpak package and by the class that its window gives itself.
`identify_app` in `usage_collect.rs` takes the first of these that fits:

1. One that the policy names: the Flatpak ID, then the process, then the class.
2. The class, if it is a known browser and the app itself is none, or if it is on the list of social and video apps and
   nothing is known about the app itself. Many apps run under the name of a runtime, such as `electron`.
3. The Flatpak ID, or the process if there is none or only the process is known.

`categorize_app` then sorts the app. The first match counts:

1. Password managers, banking, health and lock screens, from the fixed lists in `sensitive_apps.rs`. They are reported by
   category only, and the list of apps cannot take one out of them.
2. Browsers, from a fixed list.
3. `social`, `messaging` and `video`, from [`data/app-list.toml`](../../data/app-list.toml). The whole name has to match, or what Linux
   keeps of a long process name. What is left of a long ID does not match, because apps of one maker often begin alike. A
   name that programs of another kind have too, such as `dragon`, is left out.
4. Anything else is `uncategorized`. The [weekly time use](./server.md#weekly-time-use-digest) in the console names these
   apps to the user and their moderators.

**Chat apps**, such as Discord and Telegram, are `uncategorized`. Their category is `messaging`, which has no list yet.

A Flatpak app is known by the control group of its process, `app-flatpak-<ID>-<number>.scope` (`flatpak.rs`). If the X
server does not say whose a window is, only the window's own word is left, and a Flatpak app gives the number that its
process has inside the package. If no process of the account has that number outside, the daemon looks for the Flatpak app
that has it inside, and uses the class to tell apart several of them. If it still cannot tell, the foreground is unknown.
Nothing is closed because of such a window.

### Closing apps on Linux

If a strict limit or a curfew denies the app in front, the daemon asks its window to close, and 10 seconds later orders
[the helper](#the-helper-that-ends-programs) to end its process (`app_closing.rs`). An app that was opened
although it was denied already closes at once. One that runs when its budget is used up or its curfew begins gets
[a notice of 60 seconds](#the-notice-before-an-app-closes) first. **If no notices were set up, that one stays open**, and the ally
hears that it did.

- **When the process started decides**, by the kernel's clock. For a budget, blocked hours, a curfew and a clock that is not
  trusted, it has to have started after the first look at which the app was denied, without a break since. For the opens and the
  cool-down, it has to have started after an app of the limit was last in front. Coming back to a window that was open all the
  time closes nothing.
- **In doubt it counts as one that ran before.** That is so for whatever started before the daemon did, during a sleep, or while the foreground was
  or the local time was unknown. The daemon also checks that the process in front has not ended meanwhile.
- **Which process it is** comes from the X server or from the session, never from the window itself. The daemon takes hold of the
  process at once, and decides and orders by what it read then.
- **The window is asked first**, as if the user had closed it, so that the program can ask about unsaved work. That is a
  kindness and no condition: the 10 seconds run whether the question arrives or not. Then the daemon decides again. An app
  that may run by now, for example because a grant arrived, stays. If the local time is unknown by then, blocked hours and a curfew count as in force. If the program has ended by itself, no order follows.
- **How it is asked.** On X11 the daemon sends `WM_DELETE_WINDOW` to the window, if the window knows it and still belongs to the
  process. In a Wayland session the answer to the next report of `report-foreground` is that the window in it shall close, and
  that program passes it on to Hyprland, sway, KWin or GNOME Shell. A session hears that once for each time. A second question
  could close the one about unsaved work.
- **A process of another name stays.** If only the class of the window belongs to the limited app, the process may have other windows
  too. Then only the window is asked. If it is still in front afterwards, the ally hears `refused`. If it closed, that is an
  attempt like any other, but it does not show that the helper works, so it ends no earlier report.
- **Never asked** is a program that Vigil never closes, one that `report-foreground` was started by, which can be the desktop,
  and any window while the helper does not work. The first two are reported as `refused`.
- **An attempt counts as no open** and does not prolong the cool-down. Its time in front counts.
- **An app that keeps coming back** is closed each time. From the fourth time within five minutes the ally hears that the limit
  is not enforced, and the use is reported as past the limit.
- Questions and orders run beside the heartbeats, one app at a time, for up to 30 seconds. After one the daemon looks again within
  two seconds. If the helper refused a process, it is left alone for five minutes.
- The log has the number of the process, the ID of the limit and the answer, never the app.

**What it does not do:** it takes up to 15 seconds to notice an app, and gives it 10 seconds to close, so one that is opened again is there for up to half a minute. The user
hears afterwards that it closed, [if notices were set up](#before-and-after). Only the window with the focus counts, so an app on a second screen is neither measured nor closed
while another one is in use. A program that runs as root is refused, and nothing closes a website. No soft limit closes
anything, and an `allow_app` grant for the app or a pause keeps it open.

#### Denied apps on Linux

With [`apps.close_denied`](./protocol.md#closing-denied-apps) an app in `apps.deny` is treated like one past a strict limit,
at every hour: it closes at once when it is opened, after a notice if it runs already, and again each time it is opened. An
`allow_app` grant or a pause keeps it open. Without the field nothing closes for the list.

- **Which app is meant** is one rule for the whole daemon, `closes_denied_app` in `crates/vigil-core/src/close_denied.rs`. [Long names](#names-of-apps-on-linux)
  are compared as Linux cuts them.
- **Names that must not be closed** are not closed, whatever was signed. The device looks at them itself. If the list has one,
  the ally hears `refused` for `apps.deny` at once, and the limits are never shown as enforced as a whole.
- **The ally hears of each such app** that was open, also if it ran already when the rules arrived, and what became of it
  ([`denied_apps.rs`](./protocol.md#what-became-of-a-denied-app)): of the first time on a day that it was closed, and louder
  if it could not be closed. Later times are counted, and the new counts go out at most once an hour and when the day is over.
  It does not matter whether a limit closed it.
- **It could not be closed** if the helper failed or refused, or if two samples in a row find it open and nothing closes it. A
  process that stays open counts once.
- The counts are kept across a restart, and wait on the device until the server says that it reads them. Meanwhile they go on
  over midnight.

### The notice before an app closes

With `--notice-socket` or `VIGIL_NOTICE_SOCKET` an app that ran before it was denied is closed too (`notices.rs`). This is an
option, so that no app closes without a word on a computer where nobody set up a way to say so.

- **60 seconds, once for each process and each rule.** It is for a daily budget, blocked hours, a curfew, a denied app and a limit
  that the device could not count. The opens and the cool-down never close an app that runs. If a grant arrives, the notice goes
  away. If the grant ends while the app still runs, it closes without a second notice.
- **The time runs whatever happens.** It is counted by the kernel's clock, goes on during sleep and through a restart of the
  daemon, and does not depend on whether anybody showed the notice.
- **Then it is closed** as described above: its window is asked, and 10 seconds later the order follows. That is so too if another
  window is in front by then, or if nobody can tell what is. A session on Wayland can ask only the window in front, so there
  another one is not asked. If only the window belongs to the app, it is asked when it is in front again.
- **It covers what is in front and what was.** The daemon remembers the last 32 processes that were in front as an app which a
  strict limit or a curfew covers, or which is to be closed by name. When such an app is denied, each of them gets its notice, also behind another window. That
  list is not saved, reported or logged. An app that was not in front since the daemon started, or since the rule covers it,
  gets its notice when it is next in front. So does one of which only the window belongs to the app.
- **A first notice behind another window waits for the user.** While the session is idle or locked, while another account
  uses the screen, or while nobody can tell what is in front, it does not begin.
- **No notice is given** if the app would not be closed: a program that Vigil never closes, or while the helper does not work.
- **Use during the notice** counts as time and is not reported as going past the limit.

`vigil-daemon show-notices` runs in the session, as the user, asks every three seconds and shows each notice once, over the
notifications of the desktop (`notice_link.rs`). An account gets only the notices about its own session, and only while that
session is the last one seen in front. All others, root included, get an empty list. The answer holds a random ID, the kind of news, the name of
the app, the seconds left, whether the rules always close it, and the address of the console. It does not name the limit.
`show-notices` shows the name that the list of apps has for the app (`desktop_names.rs`), so "Firefox" and not
`org.mozilla.firefox`. If no entry there is for it, or entries with different names could be, it shows the ID. The log names neither the app nor the account. The desktop is asked
not to keep the notification, but some programs that show them, such as `mako`, keep it in their history.

If the socket cannot be opened, notices count as not set up.

#### Before and after

Two more kinds of news go over the same socket, to the same account and under the same rules (`warnings.rs`). Neither decides
anything.

- **A warning when five minutes or less are left** of a strict daily budget, or before blocked hours, a curfew or the end of a
  grant closes an app that runs. In the last minute there is none, because the notice follows. The user can see it for a
  minute. It goes away earlier if it is not true any more.
- **Once for each app, rule and day**, also across a restart of the daemon. A grant that ends counts as a rule of its own.
- **Only if the time is certain.** There is no warning if the app in front is unknown, the session is idle or locked, the
  server has not confirmed the time since the daemon started, or the local time is unknown. A budget needs
  [an exact count](#what-is-left-of-a-daily-limit), and only the app in front uses it up. There is none for an app that would not be closed.
- **A message after Vigil closed an app** says that a rule applies and where to ask for more time. For an app that the rules
  always close it says that instead, and does not speak of time. The user can see it for a minute at most. It comes for an app that was opened while denied too, and can have
  [a button](#asking-the-ally-after-an-app-was-closed) to ask the ally. It has another button, "Open the console", where
  buttons are drawn, and the address of the console elsewhere. The button opens the address with `xdg-open`, as the user.
  If that fails, a second message gives the address.
- `show-notices` skips a kind of news that it does not know, and shows the others.

#### Asking the ally after an app was closed

The message after Vigil closed an app can have the button "Ask my ally to get in touch". It sends the
[fixed message](./protocol.md#asking-an-ally-to-get-in-touch) that the browser extension can send too, with the same limits: once
in 30 minutes for each account, for both together.

- **Only a press sends it.** Closing an app sends no such request.
- **The request does not say that an app was closed**, or which one. The ally can still learn of the closing from
  [its own report](./protocol.md#what-became-of-a-denied-app), at about the same time. The message says before the press what the
  allies will see, that all of them get it, and that Vigil may report the closing separately.
- **There is no button** while the last request waits, was refused, or was sent less than 30 minutes ago, or if the server
  does not read these requests.
- **Then a second message says what became of it.** "Your request was sent" stands there only once the server has it. If the daemon
  gives no answer in 20 seconds, the program asks once more what became of it. If that brings nothing either, the message
  says that Vigil does not know.
- **`show-notices` believes a press** only from the program that has the name for notifications on the session bus, and only for
  a message of its own. Any program of the user can still write to the socket itself, as to the one for the browser. So
  the text is fixed.

Many programs that show notifications say that they have actions. Some then show no button, or take a click anywhere on
the message for one. The button is therefore there only with the four that are known to draw it with its words. They are
told apart by the name that they give themselves.

| Shown by | Buttons |
| --- | --- |
| GNOME, Cinnamon, KDE Plasma, Xfce | Yes |
| `dunst` | No. A click anywhere on the message would send the request |
| `mako` | No. It draws no buttons |
| A shell made with Quickshell, and all others | No. Their name does not say whether there is a button |

This was read in the source code of these programs. The button was pressed in the notification program of Xfce, in a
container with a stand-in for the daemon, and in GNOME 48 in a virtual machine, where the request reached the ally. "Open the console" was pressed in GNOME Shell 48
in a container, with stand-ins for the daemon and for `xdg-open`.

### What is left of a daily limit

`usage-today` shows an exact number only if no time is missing. This changes nothing in what the daemon reports or in
the limit events.

- **Time that was not measured** is time in which the foreground could not be read, in which the daemon was held up, or
  in which it did not run although the computer was on. For a limit that names one browser it is also the time in a
  browser that the extension reported without saying which one it is. For no other limit is that time missing, because
  it is known to be in a browser.
- **From one minute of it on** the number is a bound: "at most 45 min left of 1 h 00 min (20 min not measured)". Less is
  left out, because all times are shown in minutes. If the measured time uses up the budget, 0 minutes are left, which
  is exact.
- **It is unknown** if the foreground was not read once that day and nothing was counted for the limit, or if the
  [day itself is not certain](#app-limits-before-the-server-confirms-the-time).
- **Time when the computer was off** is not in it, and neither is sleep while the daemon runs. At its start the daemon
  counts the time since it last counted, but not from before the computer was started. If the computer slept while the
  daemon did not run, the sleep is counted too. If the daemon did not run before the computer was last shut down, nobody
  knows for how long, and that time appears only under "No record".
- **In the chart** the striped part of the bar may be used as well. The text of both pictures says the same as the lines.
- **In the JSON** `used_secs` is `null` if the number is not exact, so that a program that knows only this field shows
  nothing wrong. `used_at_least_secs` is what was measured, or `null` if what is left is unknown, and `not_measured_secs`
  is what may come on top. An answer with less than a minute there still has `used_secs`.

### The helper that ends programs

`vigil-closer` ends one program of a person when the daemon [orders it](#closing-apps-on-linux). The daemon also asks it for
the self-test below, and [tells the ally](#linux) if that fails.

- **One right.** The [unit](../../crates/vigil-daemon/templates/vigil-closer@.service) gives it `CAP_KILL`, with which it can
  send signals to programs of other accounts. It has no network and an account that exists only while it runs, and it reads
  only four files of a process in `/proc`. The daemon does not get the right.
- **One order, then it ends.** systemd starts it for each connection to `/run/vigil-closer.sock`, which only `_vigil` can open.
  The helper checks again that the caller owns the socket. The socket starts and stops with the daemon. The daemon runs
  without it too.
- **An order is a line of JSON** of up to 1 KiB, with a version: the number of the process, when it started, its account and
  its name (`crates/vigil-core/src/close_order.rs`). There is no field for a command, a signal or a path. The order has one
  second to arrive.
- **What it refuses**: another start time or account, a program that runs under more than one account, accounts that are
  not those of people, a process outside the session of its account, such as a service or a container with accounts of its
  own, the programs in `never_closed.rs`, and whatever it cannot read. If only the name is different, it answers `changed`
  and does nothing.
- **How it ends a program.** It takes hold of the process first, so that a later process with the same number is never hit.
  It asks the program to end, waits 10 seconds, checks everything again and ends it by force. A few microseconds between the
  last check and the signal remain. In them, the process could become a program with more rights that the same person
  starts from it.
- **Its answers** are `closed`, `already_gone`, `changed`, `still_running` and `refused` with a reason. The log has the number of
  the process and the answer, never the name.
- **A self-test** does the same with process 1, without a signal that has an effect. It fails if the helper lacks the
  right, or cannot read about programs of other accounts, as with `/proc` mounted with `hidepid`.
- **Needs** Linux 5.3 or later and version 2 of control groups. Elsewhere it refuses.

### The helper that checks administrator rights

`vigil-rights-check` answers one question: is every person kept from becoming root? The daemon cannot tell by itself where
`sudo` is installed, so the [protection tier](#protection-tiers) of such a computer depends on the helper.

- **When the daemon asks**: 15 seconds before each planned heartbeat, beside its other work. No heartbeat waits for an
  answer but the first one after a start, for up to 3 seconds. Otherwise every restart would look like a lower tier.
- **What counts.** If the helper is missing, does not answer twice for 5 seconds, or says anything else, that is unknown, and the
  answer from before is gone. An answer counts for a minute longer than the longest time between two heartbeats. If the
  daemon itself finds somebody with rights, the answer does not matter.
- **Three answers.** `yes`, `no` or `unknown`, and nothing else. No name of an account and no rule is in the answer or in the
  log.
- **Nothing to choose.** The caller sends nothing, so there is no path and no name that it could pick. systemd starts the
  helper for each connection to `/run/vigil-rights-check.sock`, which only `_vigil` can open. The helper checks again
  that the caller owns the socket, and tells any other one `unknown`.
- **It only reads.** The [unit](../../crates/vigil-daemon/templates/vigil-rights-check@.service) gives it an account that
  exists only while it runs, the group `root` and no capability. It has no network. Of `/etc` it sees the account files and
  the rules of `sudo`, the settings in `sudo.conf`, and whether there are rules of `doas` or `sudo-rs`.
- **It decides as the daemon does**, with the same function in `health.rs`.
- **What is unknown**: a file that the group `root` may not read, a rule that is not understood, such as one with an alias
  or a group that Vigil does not know, rules of `doas`, a separate file for `sudo-rs`, rules in `/usr/etc`, and a `sudo.conf` with a plugin or a setting for plugins that is not the usual one. `visudo` and the
  distributions give the files mode 0440, which the group may read. Accounts and rules from a directory service are not seen.

### App limits before the server confirms the time

After a start, a new day begins only once the server has confirmed the time.

- Until then the counters of the saved day go on, and the limits are held against them. If the clock says that it is another
  day, `usage-today` shows what is left of a daily limit as unknown. No limit event is sent.
- What is counted meanwhile is also kept by itself, from the start on and from each midnight of the device's own clock on.
  It is saved with the rest, so another restart loses nothing.
- When the server confirms the time and it is still the saved day, that day has all that was counted. If it is a later
  day, only what was used since its midnight counts, and only the limit events that follow from it are sent. If the clock was
  wrong, use that may lie before midnight counts as well, up to the time since midnight.
- A device that never reaches the server keeps counting on the saved day. A single-use grant may then begin because of
  what was used on an earlier day.

### Category lists

`category_list.rs` reads a compiled list from the path in `--category-list`, `/etc/vigil/lists.blk` by default.
The daemon uses it only if it is intact and its digest is the `categories.list_bundle_sha256` of the policy in
force. It checks looked-up names and CNAME targets against the denied categories. `vigilctl fetch-lists` makes one on
the moderator's machine from the sources in `data/list-sources.toml`, after the checks in `list_sources.rs`. A
moderator uploads it, unless the server [fetched it itself](./server.md#lists-that-the-server-fetches), or installs it at that path by hand, as the [Linux guide](../linux-hardening.md#content-categories)
says.

`agent/list_delivery.rs` fetches a list that the device does not have from `/api/v1/device/category-lists/{sha256}`, in the
background, and keeps it in the state directory as `category-list-<sha256>.blk`. It tries again a minute after a failure. A
new device waits up to a minute for its first list before it applies its first policy.

A new policy whose list is not on the device waits, and the policy in force stays, with its own list. Heartbeats go on
reporting the old version. After two failed attempts, and once a day from then on, the daemon sends a `FIREWALL_RULE_TAMPER`
event with the reason `blocklist_missing`, the version that waits and the problem: `not_delivered`, or `damaged` or
`different` for what the server sent. The server cannot offer an older policy than the one that waits. A waiting policy is
kept in memory only, and fetched again after a restart. A policy does not wait if the list of the one in force cannot be
used either, or if it names something that is not a digest.

If the policy in force denies categories and names a list, and neither copy of it can be used:

- Every domain that no grant, explicit deny or explicit allow decides is blocked. That includes a CNAME target, so
  an allowed site whose name is an alias for an undecided one does not resolve either.
- Places to get help still resolve: each of the `help_sites` in `data/list-sources.toml` and the names below it, and
  what these are an alias for, unless the policy denies it by name. A name below one that looks like a DNS server
  does not. The rule is `is_help_site` in `vigil-core`. Parts of such a page that come from an undecided site stay
  blocked. The C ABI and the DNS gateway of the server apply the same rule when they cannot use the list that the
  policy names. The gateway answers other names with an error if its list is damaged.
- The host in `--server-url` still resolves, aliases included, unless the policy denies it by name. The daemon
  looks it up through its own proxy, and could otherwise neither report the problem nor get another policy.
- A `FIREWALL_RULE_TAMPER` event with the reason `blocklist_missing` reports it. Its `problem` is `missing`,
  `unreadable`, `damaged` or `different`. It is sent once until the problem changes or ends, and again after a
  restart.

The daemon looks for both copies again every 15 seconds while it has no usable list, and whenever a policy names
another digest. An accepted list stays in memory until then, so replacing or removing the file changes nothing
before the next restart or the next digest.

A denied category blocks nothing if the policy names no list, or if the list has no sites for it. The daemon also
looks for the well-known sites that `data/list-sources.toml` names for each category (`must_have`), which every
recommended list has. If one is missing, the list is incomplete for that category. The device goes on using it,
because the ally signed it. The daemon reports these categories by name, as
[`CATEGORY_NOT_BLOCKED`](./protocol.md#denied-categories), once for each policy and each change of the list, and
alerts the ally as `WARN`. It is a notice and does not count against the streak or the score. If all have sites, or
the list cannot be used, it sends `CATEGORIES_CHECKED`. The well-known sites are few, so having them does not mean
that a list has every other site. For a category of the ally's own, the daemon knows no sites to look for.
`vigil-daemon status` shows the same on a Mac, and on Linux only how many there are. The console shows the ally and the user the latest report of each
device, and "unknown" for a device that sent none or whose report is about another version of the policy. It adds when
the list of that version was uploaded or fetched, or that this is unknown because the server does not have it.
`vigilctl sign-policy` warns about the same before the policy is signed, and compares it with the list that it gets
with `--category-list`.

### Unlisted sites

The Linux daemon enforces a policy with [`unlisted_sites`](./protocol.md#unlisted-sites) in its DNS proxy: a name that nothing
opens gets no answer, whatever kind of record is asked for. The daemon says `"enforces_unlisted_sites": true` when it enrolls, and its
heartbeats name the version and the digest of the policy in force, as for every policy.

- **The list of known sites** comes from the server like a [category list](#category-lists), with the same checks, and is kept
  beside it. It cannot be installed by hand. A new policy waits until both of its lists are here, and the old one stays in
  force with its own.
- **If the list is missing, damaged or another one**, the daemon opens only what needs no list: grants, `domains.allow`,
  time, certificate checks, system updates and places to get help. It sends `FIREWALL_RULE_TAMPER` with the reason
  `known_sites_missing` and the same problems as for a category list, and fetches the list again. It never allows the rest
  meanwhile. If the category list cannot be used, the rules for that apply, and they are stricter.
- **The host in `--server-url`** opens without being listed, unless the policy denies it by name.
- **What an open site leads to** is not blocked for being unlisted. That holds for a CNAME and for the target of an
  `HTTPS` or `SVCB` record. It is blocked if the policy denies its name or its category. Whoever asks for that name itself
  gets no answer if it is not listed. A browser that got it from an `HTTPS` record can still use the plain address of the
  site.
- **The name that SafeSearch answers with** opens while the search engine does, also if a grant that is used once opens
  the engine.
- **A restart without the server** goes on with the saved policy and lists. An older daemon does not start with such a
  policy. It then answers no lookups, and its silence is reported.
- **The browser extension can ask what a host is.** The daemon answers over the socket of `--browser-socket` whether it
  [may open as a page](./protocol.md#what-a-page-may-do). It does not count, log or send the host, and an answer
  begins no use of a grant. It keeps the host only in [the learning week](#the-learning-week).

The proxy sees names and not pages. A host that only delivers parts of other sites gets its answer, so a browser without
the connected extension can open it as a page.

#### The learning week

Before `starts_at` nothing is blocked for being unlisted. The Linux daemon notes what would be, so that the user and their
ally can go through it together (`learning_week.rs`). Denied names and categories stay blocked, and SafeSearch stays on.

- **Sites** are the hosts that the browser extension asked about because somebody opened a page there. A host that only
  delivers parts of pages is noted too, because it does not open as a page later.
- **Other names** are what programs and parts of pages looked up. The daemon cannot tell these two apart. It notes the name
  that was asked for and never what it leads to, no name that does not exist, and not the host in `--server-url`.
- **Each name** stands for the whole site, by `whole_site` in `vigil-core`, and has the number of days on which it was used, by
  UTC. Where anybody can have a site below a name, only the exact name counts.
- **At most 2,000 names** are kept. A site takes the place of a looked up name if there is no room. The list says about how many
  were left out.
- **It says that it is incomplete** if a browser ran without the connected extension for five minutes, the list of known sites could not be used,
  the daemon did not run for ten minutes while the computer was on, earlier notes were lost, the clock was not trusted, or
  filtering was paused, because lookups in a pause are not noted. An empty list is then "not known" and not "none". It also
  says so if the last changes could not be saved.
- **Blocking starts on time**, at most 15 seconds after `starts_at`, also if no heartbeat gets through.

The notes are in `learning-week.json` in the state directory, which only the daemon can read, and nowhere else. No name goes
into a heartbeat, an event, the journal, the log or an alert, and so neither the server nor its operator learns one. The file is deleted
when a policy without `unlisted_sites` is applied, when the device is released, and 14 days after `starts_at`. If the
ally moves `starts_at` during the week, or ends the week early, the notes stay. A learning week that begins after blocking has
started gets a new list.

`vigil-daemon learning-week` prints the list. The daemon answers it on a socket of its own, only for root and
the account in `--learning-account` or `VIGIL_LEARNING_ACCOUNT`. Without either, that is the account for the
screen time, in `--usage-account`. That account sees what everybody on this computer opened, because the daemon does not tell accounts
apart. Names about health, money, messages, passwords and getting help are only counted, until `--show-private` asks for them. Which names
these are comes from `data/page-exclusions.toml`, and that list is short, so a small clinic or bank can stand among the others. Any local account
can connect to the socket for browsers and add names to the list.

#### The list of known sites

`vigilctl compile-known-sites` makes the list on the moderator's machine (`known_sites.rs` in `vigil-cli` and in
`vigil-core`). It prints the digest for `list_sha256`, and `vigilctl sign-policy --known-sites` checks it. The console
uploads the list with the signed policy. Each source and its licence is in `data/known-site-sources.toml`:

| Source | Use | Licence |
| --- | --- | --- |
| Chrome UX Report | The 100,000 most popular sites, if Majestic has them too | CC BY 4.0. The file is a second-hand copy, and [its repository](https://github.com/zakird/crux-top-lists) states no licence of its own |
| Majestic Million | Sites that others link to | CC BY 3.0 |
| `.gov` domains | US public bodies | CC0 1.0 |
| Public Suffix List | Names under which anybody can register one. No site comes from it | MPL 2.0 |

- **The Chrome file is fetched by hand**, because it is compressed. The command says where it is and how to unpack it, reads
  the month from its name, and downloads the rest. Vigil neither copies the sources into this repository nor publishes
  them. The command prints the credit that they ask for, and keeps it in the note beside the list, with the month of each.
- **A site counts with everything below it.** It counts only by its exact names if something below it must stay out.
- **What stays out:** sites in a list for adult content, explicit video, gambling, proxies or VPNs; names below one where
  anybody can have a site; and translators, web archives and the like, which show other sites.
- **Parts, steps and system names** are chosen by hand, in `data/known-site-names.toml`. There are few so far.
- **If a source is missing, too short or cannot be read**, the command stops and writes nothing.

**The list is not clean.** It holds popular sites that nobody looked at, and some adult and gambling sites can be on it,
because the lists that take them out do not know every one. So keep those categories blocked too. Many good sites are not on
it, above all small and local ones and those in other languages than English. A person will ask their ally for these, most
often in the first weeks. How often has not been measured.

#### Unlisted sites in the browser

With such a policy, the extension asks the daemon about the host of every page before it shows it:

- **A site** opens. **A part** never does. **A step**, such as a sign-in page, opens in a tab that shows a site that may
  open or another step, or did so in the last 10 minutes, and in a tab that such a tab opened. The extension keeps the
  numbers of the tabs and the times for that until the browser closes, and no website (`step-tabs.ts`).
  Firefox sometimes tells of the site that redirected to a step only after the step, or not at all. The step is then
  blocked first. The tab goes on to it if the requests of the tab show that such a site redirected to it, every page
  between them may open too, and the step was asked for by a plain GET. A form that was sent is never sent again. The
  extension needs the permission `webRequest` for this, because only that tells it which page redirected to the step. It
  uses it in Firefox only and for whole pages only. It keeps the addresses in memory only, and drops them once the tab
  went on, or 5 seconds after the page was answered (`late-redirects.ts`). The browsers share one manifest, so Chromium
  lists the permission too, unused.
- **Everything else is blocked**, also an address made of numbers, and `localhost`, unless the ally approved it. The block
  page says why, and can [ask the ally for the site](#asking-the-ally-for-a-site).
- **Without an answer the page is blocked**: if the daemon does not run, is silent for 2 seconds, is older than the
  question, or answers something that the extension does not know. The block page then says that Vigil on this computer
  did not say whether the website may open. That holds in the learning week too, and after a restart of the browser,
  because the extension keeps the policy.
- **The answer only blocks.** What the managed settings or the switches of the policy block stays blocked. A grant that the
  extension checked itself opens a page, whatever the daemon says about its host.
- **The managed setting `block_unlisted_sites`** says the same as the section in the policy, and holds before a policy
  has arrived. `print-extension-setup` writes it if the policy of the device has the section. No policy turns it off, so
  [print the file again](../linux-hardening.md#exceptions-in-the-browser-extension) when the ally takes the section out.
- **What a web page embeds** is left to the DNS proxy, except a frame whose host is an address made of numbers. The
  extension asks the daemon about that one as about a page. A frame in something else, such as a file on this computer, counts as
  a page.
- **A page that is open** stays when the policy changes, until it is loaded again. A new address that it gives itself is
  on the same host and is not asked about.

#### Hidden pictures on unknown sites

With [a policy that says so](./protocol.md#hiding-pictures-on-unknown-sites), the extension asks the daemon whether the
site of each document keeps its pictures. A document in a frame is asked about by its own host.

- **No picture is shown before the answer.** `content.ts` marks each document as it begins, and takes the mark away only
  when the answer is that pictures stay.
- **Hidden are** pictures, videos, canvases, pictures in SVG and pictures that the style of the page puts behind text or
  in borders and lists (`pictures.css`), also in the shadow roots of a page (`pictures.ts`). Each keeps its place, with
  a dashed line around it. Drawings that the page has as SVG stay. The sound of a video stays too. Not every way in which a page can show a picture is covered.
- **A frame that a page writes itself** has no host. It follows the page around it.
- **The managed setting `hide_unknown_site_images`** says the same as the policy, and holds before a policy has arrived.
  Like `block_unlisted_sites`, it comes from `print-extension-setup`, and no policy turns it off.
- **Text, links and forms work as before**, and screen readers still get the alternative text of each picture.
- **The page says why**, in a bar at its bottom that can be closed: that the site is not on the list, that there is no
  list, or that Vigil on this computer did not answer. It says how to ask the ally for the site. In a
  narrow window the button to close it is below the words, long words scroll, and Escape closes it while the focus is in it. A frame shows no bar.
- **Without an answer pictures are hidden**: if the daemon does not run, is silent for 2 seconds, is older than the
  question, or answers something that the extension does not know. Only places to get help and the sites in
  `domains.allow` keep them then. The extension keeps those names with the rest of the policy.
- **A grant that the extension checked itself keeps the pictures** of its site. A single-use one begins with the page.
- **A page that is open** stays as it is when the policy changes, until it is loaded again.
- **Reported as followed** is only a browser whose extension said that it hides pictures. An older extension does not
  say so.

After a [release](../linux-hardening.md#7-after-a-release) the extension stops asking once its settings are removed.

### What blocking gambling covers

Denying `gambling` blocks websites, and nothing else. This is what the recommended list had when some well-known names
were looked up in December 2026. It is a sample, and the list changes every day.

| Kind | Blocked | What stays open |
| --- | --- | --- |
| Bookmakers, casinos, lotteries, fantasy sports for money, prediction markets | 26 of 26 | Sites that nobody has listed yet |
| Odds pages, tipsters and other sites that earn from sending people to bookmakers | 6 of 9 | Adverts for betting on ordinary sites, such as sports news |
| Betting with items from games | 3 of 4 | Markets where such items are bought and sold |
| Casino games without a payout | 2 of 3 | The same games as an app |
| Trading and crypto exchanges | 1 of 7 | Meant to stay open here, and [a choice of its own](#what-blocking-high-risk-trading-covers). The one blocked is an ordinary broker, `webull.com`. Allow it in `domains.allow` if it is needed |

Vigil does not stop these:

- **Apps.** Denying `gambling` in `categories` is about websites. On an Android phone that Vigil manages as Device Owner, an ally can
  [block gambling apps as well](#blocked-apps-on-android), with a rule of its own. Linux (#262) and the iPhone (#334) block none.
  An app whose servers are on the list of websites may stop working, which nobody has measured.
- **Searches**, unless the browser has the extension and `search_query_deny_lists` names `cc0-gambling-terms-v1`, in its
  managed settings or, [on Linux](#search-words-and-addresses-from-the-signed-policy), in the signed policy. The terms are
  phrases of somebody about to bet, in English, Spanish, Portuguese, French, German and Italian, and names of the largest
  bookmakers. Scores, fixtures and most searches for help stay open. A search for help that contains one of the terms,
  such as "online casino addiction", "how to block betting sites" or "how to quit online betting", is blocked, and the
  block page names places to get help.
- **Gambling inside a game**, such as paid chances for a random prize. It looks like the rest of the game to Vigil.
- **Payments.** Vigil neither sees nor stops one. Some banks can block payments for gambling, and some countries have a
  register with which people exclude themselves from betting sites. Both work where Vigil cannot, so use them as well.
  [GambleAware](https://www.gambleaware.org/gambling-blocking-software) explains them for Great Britain.

### What blocking AI tools covers

There are three choices. All of them are lists of names, so they cannot tell what a tool is used for. The first is in every
starter profile. The other two are in none.

| Choice | Category and list | Closes |
| --- | --- | --- |
| AI companions and adult AI tools | `ai-companions`, [`data/ai-companions.txt`](../../data/ai-companions.txt) | AI partners, tools for explicit content, and assistants whose rules do not forbid it or could not be read. Grok is one of them, with `*.grok.com` and `*.x.ai` |
| AI assistants such as ChatGPT | `ai-assistants`, [`data/ai-assistants.txt`](../../data/ai-assistants.txt) | The websites of assistants whose rules forbid explicit content |
| AI coding tools and connections for programs | `ai-coding-tools`, [`data/ai-coding-tools.txt`](../../data/ai-coding-tools.txt) | What programs connect to: `*.api.openai.com`, `api.anthropic.com`, `*.githubcopilot.com` and `*.cursor.sh` |

What each choice does to the known coding tools. This comes from the pages of the makers, read in December 2026. **Nobody has
tried it with the tools.**

| Tool | Stops working with | To keep it, allow by name | Do the websites stay blocked? |
| --- | --- | --- | --- |
| Grok Build | `ai-companions` | `cli-chat-proxy.grok.com` and `auth.x.ai` | Yes, by its documentation. Whether signing in needs one more name is unknown. Updates come from `x.ai` and stay blocked |
| Claude Code | `ai-coding-tools` | `api.anthropic.com`. It also needs `platform.claude.com`, which is on none of the lists | Yes. With `ai-assistants`, signing in with a claude.ai account needs `claude.ai`. A short exception can cover that |
| Codex with a ChatGPT account | `ai-assistants` | Nothing works. It needs `chatgpt.com`, which is the website too | **No.** Allowing it opens the website |
| Codex with an API key | `ai-coding-tools` | `api.openai.com` | Yes |
| Copilot in editors and on the command line | `ai-coding-tools` | `*.githubcopilot.com`. It also needs `api.github.com`, which is on none of the lists | Yes. The Copilot page on `github.com` stays open in any case |
| Cursor | `ai-coding-tools` | `*.cursor.sh` | Yes, for the websites on the lists. `cursor.com` is on none of them and stays open |

- **An allowed name is open for every program on the computer**, not only for the tool. Vigil sees the name of a site, and not
  which program asks for it. A name in `domains.allow` goes before every denied category.
- **`ai-coding-tools` stops more than coding tools.** Every other program or script that uses one of these services stops
  working too. `vigilctl sign-policy` and the console therefore ask first whether the user needs one.
- **Signing in to Cursor** may need `accounts.x.ai`, which its maker names for a time of transition, and
  `accounts.spacexsi.com`, which is on none of the lists. With `ai-companions` the first is blocked. Whether signing in works
  without it is unknown.
- **Microsoft 365** has the chat of Copilot at `m365.cloud.microsoft` too. That name stays open, because the office programs
  are there as well.
- **Models that run on the computer** are not covered, and neither are the places to download them from, such as
  `huggingface.co` and `registry.ollama.ai`. They hold much ordinary work.
- **Which host makes the pictures** in Grok Build, Codex, Copilot and Cursor is unknown. No choice here turns off pictures
  alone.
- **Apps** are not closed. One whose servers are on a list may stop working, which nobody has measured.

### What blocking dating sites covers

Denying `dating` blocks websites for dating, hook-ups, affairs and paid dates. Two lists make up the category. In
December 2026, ShadowWhisperer's list had 20 of 44 well-known names that were looked up. Vigil's own short list,
`data/dating.txt`, adds others, such as Grindr, Feeld, Scruff, Hornet, Muzz and `gotinder.com`, which the Tinder app uses.
No list says which sites are for hook-ups and which for ordinary dating.

These stay open: dating inside social networks and chats, sites that are on no list, and sites that are for something
else, such as `meetup.com` and `theknot.com`. A list that blocks one of those two is refused. No client closes a dating
app. One whose servers are on the list may stop working, which nobody has measured. Phones, where most dating happens in
an app, do not get these lists yet (#319).

The Linux daemon reports how many lookups it blocked, and not of which sites. A request to open a site names that site
to the ally.

### What blocking social networks covers

Denying `social-networks` blocks the names on the
[HaGeZi list of social networks](https://github.com/hagezi/dns-blocklists#social). This is what it had when names were
looked up in December 2026. The list changes often.

| Kind | Names |
| --- | --- |
| Networks that close | Facebook, Instagram, TikTok, X, Snapchat, Reddit, Pinterest, Tumblr, Threads, Bluesky, LinkedIn, Quora, VK and many Mastodon servers |
| Other services that close | Discord: `discord.com` opens, but everything goes through `gateway.discord.gg`, which is blocked, and its pictures and calls come from `discordapp.com`, `discordapp.net` and `discord.media`. Facebook Messenger, LINE, and `mail.ru` with its email |
| Parts of other sites | Links shortened by X (`t.co`). Signing in to other sites with Facebook (`facebook.net`). Pictures and scripts on `meta.com`, which come from `fbcdn.net` |
| What stays open | YouTube with its Shorts, Twitch, WhatsApp and Telegram |

- **Support groups close too.** Many people get help on Reddit, Facebook or Mastodon. `vigilctl sign-policy` and the
  console therefore say what to ask the user before the rules are signed.
- **A site can be allowed by name, but a single group on it cannot.** Vigil sees the name of a site and not the page. A
  site often needs several names. For Reddit they are `*.reddit.com`, `*.redd.it`, `*.redditstatic.com` and
  `*.redditmedia.com`, and for Discord `*.discord.gg`, `*.discordapp.com`, `*.discordapp.net` and `*.discord.media`.
- **A time limit is gentler.** One on the category `social` counts the time and warns. It closes nothing, and it
  counts websites only where the browser extension is connected.
- **Apps** are not closed (#262, and #319 for phones). One whose servers are on the list may stop working, which nobody
  has measured. Short videos inside YouTube cannot be told apart by the name of the site.

### What blocking high-risk trading covers

Denying `high-risk-trading` blocks the 159 names in Vigil's own list,
[`data/high-risk-trading.txt`](../../data/high-risk-trading.txt). The list says what decides whether a site belongs on it,
and for each name which page was read and when.

| Kind | Closes | Stays open |
| --- | --- | --- |
| Crypto | Exchanges such as Coinbase, Binance, Kraken, Bybit and OKX. Sites for trading with borrowed money, such as Hyperliquid. Places for new and meme coins, such as pump.fun | Projects such as `bitcoin.org`, wallets such as MetaMask and Ledger, swap sites such as Uniswap, news, prices and charts |
| Forex, contracts for difference and spread bets | Sites that mainly offer these, such as Plus500, Pepperstone and FOREX.com | Companies that offer ordinary shares or savings as well: eToro, IG, CMC Markets, Trading 212, XTB and Saxo. OANDA, for its exchange rates |
| Short bets on a price | Binary options and the like, such as Pocket Option, Quotex and Deriv | |
| Paid trading challenges | FTMO, Topstep and others | |
| Ordinary money | | Banks, pensions, funds, tax services, and brokers such as Fidelity, Schwab, Vanguard, Robinhood, Webull and Interactive Brokers |

- **Money on an exchange cannot be reached while its site is blocked.** `vigilctl sign-policy` and the console therefore say
  what to settle before the rules are signed. The ally can also allow a site by name, for example `*.coinbase.com`.
- **All of an exchange closes**, also for somebody who only saves there, and with it a wallet that runs under its name,
  such as `wallet.coinbase.com`. Vigil cannot block only the trading with borrowed money. Buying or selling inside
  another wallet may fail too, if the wallet uses a site on the list. Nobody has measured that.
- **Some brokers that stay open sell risky products too**, such as options, contracts for difference or crypto. If that is
  the problem, name them in `domains.deny`, for example `*.robinhood.com`.
- **The list is short and not complete.** It has well-known names, chosen by hand in December 2026 and mostly in English.
  Nobody has counted how many such sites exist. New ones appear every week, and some brokers change their address often.
  ThinkMarkets and STARTRADER are missing because no page could be read that confirms what they offer.
- **`gambling` is a separate choice.** Its list also has 10 of the 159 names, such as pump.fun and Pocket Option.
- **Apps** are not closed (#262, and #319 for phones). One whose servers are on the list may stop working, which nobody
  has measured.

### What blocking alcohol covers

Denying `alcohol` blocks the 176 names in Vigil's own list, [`data/alcohol.txt`](../../data/alcohol.txt). The list says what
decides whether a site belongs on it, and for each name which page was read and when. No public list for alcohol with a
licence that allows its use was found, in two searches in December 2026.

| Kind | Closes | Stays open |
| --- | --- | --- |
| Shops, delivery and clubs | Shops for wine, beer and spirits such as Total Wine, Wine.com and Majestic, state shops such as the LCBO and Systembolaget, delivery services such as Saucey, and clubs such as Firstleaf and Beer52 | Groceries such as Tesco and Walmart, and general delivery services such as Instacart, DoorDash, Uber Eats and Gopuff. They sell alcohol too |
| Brands, breweries and wineries | About 110 well-known ones, such as Budweiser, Jack Daniel's and Moët | Company websites such as `diageo.com`, and drinks without alcohol from other makers |
| Bars, cocktails and ratings | Guides, magazines and ratings such as Difford's Guide, Untappd and Wine Spectator | The websites of single bars, restaurants, maps, and cooking |
| Help and health | | Alcoholics Anonymous, SMART Recovery and other groups, helplines, treatment, and medical information. Stopping suddenly can be dangerous, so information about withdrawal has to stay open |

- **The list is short and not complete.** It has well-known names, chosen by hand and mostly in English. Most breweries,
  wineries and local shops are missing, and nobody has counted how many there are. Some known shops, such as Master of
  Malt and K&L, are missing because no page could be read that confirms what they offer.
- **An ally can add or open a site by name**, in `domains.deny` and `domains.allow`. `vigilctl sign-policy` and the console
  ask first whether the user works with alcohol or shops for groceries on one of these sites.
- **Searches** stay open, unless the browser has the extension and `search_query_deny_lists` names `cc0-alcohol-terms-v1`, in
  its managed settings or, [on Linux](#search-words-and-addresses-from-the-signed-policy), in the signed policy. The terms are phrases
  of somebody about to buy alcohol or go out for it, in English, Spanish, Portuguese, French, German and Italian. Most
  searches about health, stopping, cleaning, chemistry and drinks without alcohol stay open. One that contains one of
  the terms, such as "buy alcohol wipes", "non alcoholic beer delivery" or "cheap vodka for cleaning", is blocked, and
  the block page names places to get help.
- **Apps** are not part of this choice. An ally can name a delivery app in `apps.deny`. What that does on each platform is in
  [the feature inventory](features.md), F-008. An app whose servers are on the list may stop working, which nobody has
  measured.
- **Advertising for alcohol on other websites, and pictures of it,** are not covered. Neither are videos and posts on
  social networks.

### Connections that no lookup explains

The daemon counts new connections to public addresses that no DNS answer of its proxy named (`connection_watch.rs`,
`agent/connections.rs`). It blocks none of them, and a pause does not stop the count. The ally gets
[two numbers once a day](./protocol.md#connections-to-addresses-without-a-name), and `vigil-daemon status` shows those since the last report.

A second table, `inet vigil_connections`, writes the address and the source port of each new TCP connection and UDP flow into
sets that forget them after five minutes. It covers IPv4, IPv6 and every port, for traffic that the host sends or routes. Its
chains come after those of `inet vigil`, so what is blocked there is not counted. The daemon reads the sets once a minute and
before each heartbeat, and compares them with the addresses in the answers that its proxy let through. The proxy remembers an answer
before it returns it, so no app can be faster. Names are kept as [on Android](#connections-without-a-site-name): for an
hour at least and a day at most, for 2,048 addresses. **No address or port leaves the daemon**, and none is logged or saved.

**Left out:** loopback, link-local, private and provider networks, multicast, the server if its URL has an address, and what the
`_vigil` user sends, which includes the lookups at the upstream resolver. Only TCP and UDP count. Guests that are bridged or use
`macvlan` are [not seen](../linux-hardening.md#5-declarative-nftables-inet-vigil--drift-watchdog). A TCP connection that was open before
the daemon started is not counted. An attempt counts, whether or not anybody answers.

**When it cannot count**, the number is unknown and never 0. That is reported once after five minutes, as a report without
numbers. A report also says for how long nobody counted, if it was five minutes or more: because the daemon did not run while
the computer was on, a set was full (65,535 connections in five minutes), or the daemon looked too late. If the table is removed or changed, it is
loaded again and `FIREWALL_RULE_TAMPER` names it.

**What an ordinary number is.** These are estimates from how the programs work. Nobody has measured them on real desktops.

| Cause | What to expect |
| --- | --- |
| Browsing, mail and updates | None to a few in a day |
| An app that uses an address for longer than its name is remembered, or from before the daemon started | A few after each start |
| An approved VPN with an address in place of a name | A few in a day |
| Video and voice calls | About 5 to 50 UDP flows for each call, because the other side is named by its address |
| Chat apps with addresses of their own | Up to hundreds in a day |
| Online games, BitTorrent, Syncthing and Tailscale | Hundreds to many thousands in a day |
| Containers and virtual machines that ask another resolver | Everything that they connect to |

So a number alone is no finding, and it alerts nobody. A change from what is usual for this computer is worth a question.

### Firewall checks and DNS routing

Before each heartbeat, `FirewallWatchdog` compares the live table with the expected one. `nft` rewrites rules
when it lists them, so the generated text cannot be compared with a listing. The daemon therefore has `nft`
print both sides: it loads the expected rules into a second table, `inet vigil_expected`, lists that and deletes
it. The second table has the `dormant` flag, so it filters nothing. Packet counters, line breaks and the order
of a set's elements are ignored, and any other difference is reported as `FIREWALL_RULE_TAMPER` and undone. That
includes a missing table, a removed, added or moved rule, a changed set element and a table switched to dormant.
The event says whether loading the rules again worked. If the table cannot be read at all, that is reported once
until it can. Of the other tables, only the one that [counts connections](#connections-that-no-lookup-explains) is checked.

The daemon does not redirect DNS traffic. The system resolver has to be pointed at the proxy, as the
[Linux guide](../linux-hardening.md) describes. Forwarded DNS is rejected, not redirected to the proxy, so a
container or virtual machine needs a resolver on the host that it can reach. TLS and QUIC inspection are not used on Linux.

#### Rules before the network

[`vigil-rules.service`](../../crates/vigil-daemon/templates/vigil-rules.service) runs `vigil-daemon load-rules` once while
the computer starts (`saved_rules.rs`). It checks the signature of the saved policy with the pinned key and loads the same
rules as the daemon. It needs neither the server nor the network, and changes nothing on the disk.

- **Order.** It comes before `network-pre.target`, for which systemd-networkd, NetworkManager, ifupdown and the other
  usual services wait before they set up a network. It comes after `nftables.service`, whose start removes all rules.
  `vigil-daemon.service` starts it, so nobody enables it, and it no longer runs once the daemon is disabled after a
  release. It also comes before anybody can sign in.
- **No device, or one that has left.** Without a saved device, after a release, and after a finished exit it loads nothing, also
  while the report of the end still waits. The first enrollment needs the network, and nothing here delays that.
- **It cannot keep the network away.** If it fails, for example because the state cannot be read, the network comes up
  at once. If it is stuck, systemd ends it after 10 seconds.
- **The daemon starts after it**, when the network is up. So the clock had its chance to be set, and a start
  without a network causes no report of its own. Lookups at `127.0.0.1` are answered from then on. The daemon loads the
  rules again and watches them, and reports what is wrong with the state or the rules. The unit itself reports nothing to
  the ally. The journal of the computer says what it did.

**State.** `state.rs` keeps the device in `state.json` under `--state-dir`, `/var/lib/vigil` by default: its
private key and offline secret, the pinned moderator key and release key holders, the sequence number, the policy in
force, the latest trusted time, the [uses of single-use grants](./protocol.md#single-use-grants), usage not
acknowledged yet, the requests to [get in touch](./protocol.md#asking-an-ally-to-get-in-touch) that wait or were sent in the last day,
the requests [for a site](#asking-the-ally-for-a-site), and the [events and counters not acknowledged yet](./protocol.md#unacknowledged-events). The file is
readable by the daemon's user only and stays below about 8 MiB. It is replaced in one step before and after each
heartbeat, when the use of a single-use grant begins, and every 15 seconds if something happened. Time in an app, a
change to an app limit, an event and a DNS lookup are something. While nobody uses the computer, or the foreground cannot be
read, the looks at it cause a save after five minutes only. If the daemon then ends suddenly, time since the last save
that nobody used is not known any more, and counts as [not measured](#what-is-left-of-a-daily-limit). If the foreground
could not be read, the next start reports all time since that save as time that could not be read, without the time
that the computer was off. A lock lets only one daemon use the directory.

**Journal.** `journal.rs`, with the rules of `crates/vigil-core/src/kept_journal.rs`, keeps the [device journal](./protocol.md#device-journal) in `journal.jsonl` in the same
directory. Before each heartbeat is sent, the daemon appends the events queued since the last one, the usage if it
changed, and a heartbeat tick, each signed with the device key, and syncs the file. After an acknowledged heartbeat
it sends the entries the server has not acknowledged, oldest first, and removes them once the server acknowledges
them. The first line of the file records the last acknowledged entry and the last entry ever sent. Above 8 MiB, the
usage samples that were never sent are merged into one and the entries after them are signed again. Ticks and
events are never merged or dropped, so the file can grow past that. A server without the journal route answers
404, and the daemon starts the journal again from entry 1, unless a server acknowledged entries of it before. A journal that cannot be read or does not verify is
logged and not used, and the server's gaps then stay unexplained.

A restart continues as the same device. It enforces the saved policy before it reaches the server, and queues a
`DAEMON_KILLED_RESTARTED` event that says whether the daemon was asked to stop. If the file cannot be read, the
daemon does not start, because enrolling again would leave the old device looking as if it went silent. A file
whose `format` is newer than the daemon's is refused with its own message, which says to run the newer daemon and
not to remove the file. The firewall rules stay in the kernel while the daemon is stopped.

| `format` | Written by | Why an older daemon refuses it |
| --- | --- | --- |
| 1 | Daemons from before devices pinned their release key holders | |
| 2 | Daemons from before [exits](#leaving-alone-on-linux) | It would lose the key holders |
| 3 | This version, also without an exit | It would lose a running exit, or not know that protection has ended |

This version reads all three, and its next save writes format 3.

**Release.** The daemon sends the report of a verified release before it removes the firewall table, and tries 4
times over about 7 seconds. If that fails, enforcement ends all the same. The report stays in the state
directory, and the daemon keeps trying, also after a restart, until it is delivered. In that time its DNS proxy
passes every lookup on unfiltered, because the system may have no other resolver. Then it deletes the saved
device and exits. If the server answers that [the release does not count](./trust-and-keys.md#what-the-server-records),
the daemon has ended all the same, but does not send the report again. It keeps the key and the state as
`state.json.release-not-counted`, and the log says to tell the ally.

**Restoring the system.** The daemon's account cannot change the resolver or the browser policies. When it accepts a
release, it keeps the signed release and the key holders it was checked with in `release.json` in the state
directory. The unit's `ExecStopPost` runs `vigil-daemon restore-system` as root each time the daemon ends
(`system_restore.rs`). While the directory holds a device, it restores nothing and only [notes which device that is](#restoring-the-system-after-an-exit),
unless its state says that Vigil ended. The server may never take the report of that.
It does nothing if there is neither such a release nor a finished exit, and it verifies either again before it changes anything. The files it may change are fixed. A resolver, a browser
policy or a Polkit rule whose contents are not what this version of Vigil installs is reported and left alone. It also
removes the link that starts the unit with the computer, which the daemon's account cannot. A state that is missing
without a verified release or exit leaves the unit enabled, so it fails and is restarted where everybody can see it. The result goes to the system journal and to
`/var/log/vigil-releases.jsonl`. The [Linux guide](../linux-hardening.md#7-after-a-release) lists each setting.
Enrolling again removes `release.json` and `solo-exit.json`.

**DNS settings that a person made.** Vigil writes `/etc/resolv.conf` and no other DNS setting. NetworkManager,
`systemd-resolved`, `systemd-networkd`, `ifupdown` and `ifcfg` files can name `127.0.0.1` only because somebody set that by
hand, so nobody knows what was there before. The same goes for the settings of `dhclient`, `dhcpcd`, `resolvconf`,
`openresolv` and `netconfig`.
`dns_leftovers.rs` looks for it after the end of Vigil, never on an enrolled device, and changes nothing. It gives the command
that undoes it. A file that cannot be read is `not_checked`, and then the restoration does not count as complete.
Connection files can hold passwords, so only the UUID, the name and the DNS lines are used. The name is shown on the
terminal of root and is in no log. The same goes for the name of a network file that is about one Wi-Fi network or that
could not be read. If the earlier `/etc/resolv.conf` was a link, and the file behind it still names `127.0.0.1`, the link is
put back and reported as `not_restored`, because some program still writes that address.
[What is looked at](../linux-hardening.md#7-after-a-release) is in the guide.

What each program does with `127.0.0.1` once nothing answers there, and after the printed change, was tried in
containers with a DHCP and DNS server of their own:

| Setup | Tried with | While `127.0.0.1` stays |
| --- | --- | --- |
| `systemd-networkd` with `systemd-resolved` | Debian 13 | No names with a fixed address or `UseDNS=no`. With DHCP the server of the network is asked too, so names work. An edit counts after `networkctl reload` |
| `systemd-networkd` through netplan | Debian 13 | No names with a fixed address. An edit in `/etc/netplan` counts after `netplan apply` |
| `ifupdown` alone | Debian 13 | `dns-nameservers` has no effect, because nothing reads it |
| `ifupdown` with `resolvconf`, `openresolv` or `systemd-resolved` | Debian 13 | No names. An edit counts after `ifdown` and `ifup` |
| `ifcfg` files, read by NetworkManager | AlmaLinux 8 and 9 | No names. The `nmcli` commands rewrite the file |
| `ifcfg` files, read by the older `network-scripts` | AlmaLinux 8 | No names, except with DHCP and `PEERDNS=no`, where nothing is written. An edit counts after `ifdown` and `ifup` |
| `dhclient.conf` | Debian 13 | No names with `supersede`. With `prepend` or `append` the server of the network is asked too. An edit counts after `ifdown` and `ifup` |
| `dhcpcd.conf` | Debian 13 | No names. An edit counts after `dhcpcd -n` |
| `head`, `base` or `tail` of `resolvconf` | Debian 13 | With DHCP the server of the network is asked too. An edit counts after `resolvconf -u` |
| `resolvconf.conf` of `openresolv` | Debian 13 | No names, except with `append_nameservers`. An edit counts after `resolvconf -u` |
| `netconfig` | openSUSE Leap 15.6, with a fixed address and no service manager | No names. An edit counts after `netconfig update -f` |

From the documentation only: `systemd-networkd` without `systemd-resolved` uses `DNS=` for nothing.

The last five are read by `dns_leftovers/hand_written.rs`, only at fixed paths and only as far as the manual of each program
describes the format. Some things are not understood and make the file `not_checked`: a name in place of an address in
`dhclient.conf`, and anything but plain assignments in `resolvconf.conf` and the settings of `netconfig`, because a shell
runs these two. So does a link that leaves its directory, other than to `/dev/null`.
**Not looked at:** a file that a DHCP client is given with an option, or for one interface only, such as
`dhclient-eth0.conf`, and the scripts that `dhclient` and `dhcpcd` run.

**Health.** What the daemon measures for each heartbeat is listed in [protocol.md](./protocol.md#health-flags).

**Status on Linux.** `vigil-daemon status` (`crates/vigil-daemon/src/linux_status.rs`), as text or with `--json`, starts
with one word for the whole: `working`, `attention`, `unknown`, `not_set_up` or `released`. It is `working` only if the
service runs, a lookup is answered, the saved rules have the ally's signature, and the server confirmed a heartbeat
within twice the time between two of them and five minutes. The firewall and the protection level do not count for it
and are shown as unknown if they are. The state directory says whether the device is set up or
released, and whether the server counted the release. An account that may not read it gets "unknown" and is told who can.
The firewall check, and for such an account the last heartbeat, come from the socket of `usage-today`, if this account may
ask there. A recent file of `run --status-file` has the firewall check too. The report has no key, no ID, no site and no
name of a category, only how many denied categories have a gap. It says whether an ally paused blocking and until when,
but not why. The daemon judges that by the grants that it checked and by trusted time, saves every change in its state,
and also tells it on the socket. The saved word counts only while the service runs. After a start it is unknown until the
server has said which grants there are. A pause is no problem, so the word for the whole stays `working`.
An account that may not read the state cannot tell a computer that was never set up or was released from one on which
somebody stopped the service and changed the resolver. If the service is stopped, no lookup is answered and
`/etc/resolv.conf` names other addresses only, the report says that all of these may be so. The command ends with 0 only for
`working`, with 3 after any other report, and with 1 if it failed itself. `--dns-addr` is `127.0.0.1:53` unless it is given, as in
the shipped unit. The lookup check depends on the upstream resolver and counts as one query.

**Status on macOS.** `vigil-daemon status`, as text or with `--json` under `operational`, reports the service manager's
state for the daemon (`launchctl print`), whether
the DNS proxy at `--dns-addr` answers one real query, whether the firewall rules were in force at the last
heartbeat, the policy version in the saved state, and how long ago the server last accepted a heartbeat. That time
is saved with the state and survives a restart. Anything it cannot tell is shown as unknown. The firewall result
comes only from the snapshot that `run --status-file` writes. The DNS check depends on the upstream resolver and
counts as one query. Reading the state directory (`--state-dir`, `/var/lib/vigil` by default) needs the daemon's
user. `--dns-addr` is `127.0.0.1:53` unless it is given, as in the generated `LaunchDaemon`. On Windows the command says that there is no report.

**Setting it up.** `vigil-daemon set-up <file>` (`crates/vigil-daemon/src/set_up.rs`, Linux only) takes
[the file that the console saves](../linux-hardening.md#set-up-with-the-file-from-the-console). It accepts the five settings
that the console writes and nothing else, and refuses a computer that has a device or a release. A person has to say that
the keys are right. The resolver is changed last, once the daemon answers a lookup that it passes on.
The packages bind the ending `.vigil` to `/usr/libexec/vigil-set-up-window`, which gets administrator rights with `pkexec`,
or `sudo` without it, and starts the same command in a terminal window. It takes nothing from the file.
Without a file, as from the list of apps, it only says what to do next, or whether the service runs.

**Running it as a service.** The unit in `crates/vigil-daemon/templates/` reads the server address, the moderator
key, the [release key holders](./trust-and-keys.md#who-can-release-a-device) and the first enrollment token from `/etc/vigil/daemon.env`. A test parses its command line, and that of the
macOS `LaunchDaemon`, with the daemon's own argument parser. The daemon exits with status 0 only after a reported
release, and with 143 when it is told to stop, so the unit restarts it in every case but the first. With
`WatchdogSec` set, it also tells systemd that it is running, and a frozen daemon is killed and restarted.

When it is told to stop, the daemon drops what it is waiting for, such as an answer of the server or a look at the
screen, saves its state and ends. That takes well under a second. The unit's `TimeoutStopSec` is 15 seconds, and not the
90 that systemd allows by default, so a daemon that is stuck cannot [hold up a shutdown](#restarts-and-closed-windows) for
long. The step that restores the system after a release has the same limit for itself. If it is cut off,
`vigil-daemon restore-system` does the rest.

The [Debian package](../linux-hardening.md#with-the-debian-package) installs this unit with the path
`/usr/bin/vigil-daemon`. Its maintainer scripts are in `crates/vigil-daemon/deb/`.
The [Arch Linux package](../linux-hardening.md#with-the-arch-linux-package) has the same files. Its install script
contains those maintainer scripts, and the rest of it is in `crates/vigil-daemon/arch/`.
The [Fedora package](../linux-hardening.md#with-the-fedora-package) has the same files and contains the same scripts.
Its spec is in `crates/vigil-daemon/rpm/`.

#### Leaving alone on Linux

The daemon can count, save, report and finish [the exit of a person who leaves alone](./protocol.md#leaving-alone)
(`crates/vigil-daemon/src/agent/solo_exit.rs` and `src/solo_exit.rs`). **Nothing can start one yet.** The functions that start,
cancel and confirm an exit are compiled only for the unit tests, and a documentation test checks that the crate as programs
use it does not have them. The commands for them are a later step of
[#29](https://github.com/exokomodo/vigil/issues/29). `vigil-core` makes every decision.

- **Filtering, heartbeats, events and gap detection go on** until the end is confirmed and saved, also in a pause.
- **The running clock** is `CLOCK_BOOTTIME`, which goes on during sleep, with the kernel's `boot_id`. Time while the daemon is
  stopped and the computer runs counts. If the clock cannot be read, the exit stands still, and that is reported once in each
  run of the daemon as `CLOCK_TAMPER`.
- **The exit is in `state.json`.** Each step is saved before the server hears of it. An exit whose start cannot be saved has not
  begun. A cancellation holds at once, and the server hears of it once it is saved. If the end cannot be saved, protection goes
  on, and that is reported once in each run as `UNINSTALL_ATTEMPT`.
- **A saved exit that does not fit together** is a state that cannot be read. The daemon does not start, the firewall rules
  stay, and the allies are told that the device is silent.
- **Notices** go out in order, before each heartbeat and after its answer, each until its receipt is there. A refusal is
  logged, and the exit goes on. After a refused `finished`, the state is set aside as after a release that does not count.
- **A heartbeat has `solo_exit`** if the server's last answer had `reads_solo_exits`. That is saved, and an outage does not change
  it. It is forgotten if a server refuses a heartbeat as one that it cannot read (400, 401 or 422).
- **After the end,** the daemon sends the last notice and then the report that releases the device. It tries for as long as after a
  release, also after a restart. When protection has ended and that is saved, it writes the notices, the receipts and the way
  out to `solo-exit.json` in the state directory (`SoloExitProof`), and root's step can restore the system. Once the server has
  the report, it writes the file again with the last receipts and deletes the saved device.

##### Restoring the system after an exit

`restore-system` restores the same settings as after a release. `SoloExitProof::verify` in
`crates/vigil-core/src/solo_exit_proof.rs` first checks the signatures, that the notices are one unbroken chain of one exit of
one device with `finished` as its last step, that each receipt covers its notice, and that the receipts fit the way out.
After the ordinary wait there must be receipts for `declared` and `last_day` with the wait between them. If anything is missing,
damaged or from elsewhere, nothing is restored, and the output says why.

**Root's record.** `solo-exit.json` belongs to the daemon's account, and so does the server key in it. So root keeps
`/etc/vigil/enrolled-device.json` with the device ID and the server key (`enrolled_device.rs`), which only root can read and
change. `set-up` writes it. On every other computer, also one that was enrolled before this version, the step after the daemon's
next stop does. An exit of another device or server is refused. The record is replaced only after its device was released or
left, or by `set-up`. If the state was lost and the computer enrolled again by hand, the journal says at each stop that the record
does not fit, and an administrator has to delete it.

| What the output and `evidence` in the log say | When | What it rests on |
| --- | --- | --- |
| `server_confirmed` | After the wait, and the record fits | The server signed that it had the notices of the start and of the last day |
| `server_key_unconfirmed` | After the wait, and there is no record | The same, but only the daemon says which key is the server's |
| `device_only` | Without the server | **Only the daemon says that the 30 days had passed.** The allies may not have heard of it |

All three restore the system. Protection has ended by then, and without a resolver the computer could look nothing up. The
second case has no less behind it than the third. The output also says whether the server signed that it has the notice of the end.

- **The record is a copy of the daemon's state.** It shows that nothing was exchanged later, not that the state was right when it was copied.
- **With a release and an exit side by side,** both have to be valid and for the same device. The release then counts.
- **After an interruption** the next run does the rest. The step after a stop does nothing more once the log has the exit.
- **Root does not wait for the server,** which may never come back. A state directory that still holds a device is accepted
  if its state can be read, fits together and says that Vigil ended. After an exit, it has to be the exit of the proof, for the
  same device and server key. After a release, the device and the key holders have to be those of `release.json`. Anything else
  counts as enrolled, also a report that the server did not count, until the daemon has set the state aside.
- **An unsent report is kept.** The step then restores the lookups, the browsers and the Polkit rule, but leaves the state, the
  settings and the start with the computer. The output says `NOT SENT`, and the log has `report_is_pending`. The daemon passes
  lookups on unfiltered and sends the report when the server answers, also after a restart. Then it ends with status 0, and
  the step disables the service and logs the end again.
- **Until then the step runs at every stop,** because an upgrade can bring browser policies back. The packages also run it
  themselves when they are installed or upgraded, because the daemon may not run then. It logs only what changed.
- **The daemon ends once with status 143** when it has left the first proof and the first report after it failed, so that root's
  step runs and systemd starts it again. It does not if the end could not be saved, because the next run would enforce again.
  `make test/e2e/linux` tests all this with a release. After an exit it is the same code, but nothing can finish one in the program yet.
  The package tests upgrade and remove the packages after an exit, with a state directory that a unit test of the daemon wrote.

#### SELinux

Vigil has no SELinux policy of its own, and does not change SELinux. Under Fedora's `targeted` policy, systemd starts the
daemon and its helpers as `unconfined_service_t`, which that policy does not restrict. The limits on them are those of
their units. SELinux therefore adds no protection to Vigil either.

On 2026-12-27 the checks of `make test/rpm` passed in a virtual machine with Fedora 45 (`selinux-policy-targeted` 45.35)
that enforced SELinux, and the audit log had no refusal. With `systemd-resolved`, NetworkManager and `firewalld` running,
the [steps for the resolver](../linux-hardening.md#system-resolver) sent the lookups of all programs through the daemon,
the firewall table was still there after `firewalld` had reloaded and restarted, and a release put the link of
`systemd-resolved` back. Not tried: accounts that SELinux confines, such as `staff_u` and `user_u`, the `mls` policy, a
system without the `unconfined` module, a desktop session, other versions of Fedora, and its Atomic desktops such as
Silverblue.

The server runs as `unconfined_service_t` too. On the same day the checks of `make test/rpm/server` passed in such a
machine, without a refusal in the audit log. The reverse proxy in front of it is confined, as `httpd_t`. Caddy worked with
the settings of the [server guide](../self-hosting.md#with-the-fedora-package), but without a certificate, because its package
sets `httpd_can_network_connect` and, with `semanage`, the label of its own port 2019. nginx was refused the connection to port 8080.

### Offline codes on Linux and macOS

`vigil-daemon run` listens on a local Unix socket (`/run/vigil/offline.sock` on Linux, `/var/run/vigil-offline.sock` on
macOS, overridable with `--offline-socket` or `VIGIL_OFFLINE_SOCKET`) so a local user without administrator rights can
use [offline break-glass codes](./protocol.md#offline-codes) when the computer cannot reach the server
(`crates/vigil-daemon/src/offline_code.rs`, `crates/vigil-daemon/src/agent/offline.rs`).

- **`vigil-daemon offline-code`** (or `--challenge`) prints the device ID, the current 20-character Crockford Base32
  challenge and its monotonic counter. Repeating the command shows the same pending challenge until its code is used,
  `--new-challenge` replaces it, or the daemon restarts. The counter is saved to `state.json` before the challenge is
  shown.
- **`vigil-daemon offline-code --code <CODE>`** (or `--code -` to read from stdin) verifies the response code in constant
  time inside the running daemon against the pinned `offline_secret`, monotonic replay floor, sliding hourly rate limit
  (5 failed attempts per hour, saved before checking), and trusted monotonic clock. Neither the secret nor the typed code
  is logged or echoed.
- **Refusals.** Wrong codes, codes for superseded or replayed challenges, codes for another device, and attempts while
  the clock is tampered (under `fail_closed_on_clock_tamper`) are refused. When the daemon is not running or not
  enrolled, the command fails cleanly.
- **Invariant #6 (pause relaxes blocking only).** A valid code queues `OFFLINE_UNLOCK_USED` on disk before relaxing DNS
  and app-limit blocking, persists the active offline pause across restarts and online grant syncs, and reflects it in
  `vigil-daemon status`. Anti-bypass DNS rules, firewall rules, heartbeats, tamper checks, and gap reporting continue
  throughout, and blocking automatically resumes once trusted time passes the pause expiry.

**Known limits today.**

- That the DNS proxy answers does not show that the system sends its lookups there.
- Active moderator-signed grants are not saved. After a restart they apply again from the first heartbeat on, except a
  single-use grant whose use is over. An active pause from an offline code is saved in `state.json` until it expires.
- The daemon cannot follow the server to another signing key. If the server's
  [lost keys were replaced](./trust-and-keys.md#lost-keys), it rejects the answers: it keeps enforcing and
  sending, but forgets no event, and gets no new policy, grant or release until it is enrolled again.

**Build.**

```sh
cargo build --release -p vigil-daemon
```

## macOS

**Enforcement today.** The daemon blocks with [the firewall and the DNS settings of macOS](#blocking-on-macos). That needs no
app and no entitlement from Apple.

**The goal.** Filtering is meant to run in a Network System Extension:

- `VigilFilterDataProvider.swift` inspects connections and passes TLS and QUIC data to Rust.
- `VigilDNSProxyProvider.swift` passes DNS queries and responses to Rust. A resolver has three seconds to
  answer. A query without an answer is dropped and written to the system log, with repeats counted.
- `crates/vigil-core/src/mobileconfig.rs` generates the configuration profile that locks both in place.

**Commands.** These work beside `run`: `vigil-daemon status`, `offline-code`, `restore-system`, `print-macos-templates` and
`macos-bundle`. The menu bar app in `shims/apple/Sources/VigilMenuBar` displays the output of `status`: the state in the menu, and every
missing part with its step in a window. It asks every 30 seconds. Without an answer in 20 seconds it ends the command and says that the
state is not known. While it runs,
`run` also [measures the time in apps](#time-in-apps-on-a-mac), which the menu bar app [shows](#todays-screen-time-on-a-mac).
Its menu also opens a window for [offline codes](#offline-codes-in-the-menu-bar-of-a-mac).

**Known limits today.**

- Nobody has tried the browser settings of `print-macos-templates` on a Mac. Those of Chrome and Firefox have every
  setting of the [Linux ones](#managed-policies-on-linux), which a test checks.
- `MacosWatchdog` in `crates/vigil-daemon/src/macos.rs` detects removed extensions and profiles, but
  only tests use it.
- `VigilXPCProtocol.swift` declares the link between daemon and extension. Nothing implements it, so the
  extension never receives a policy. Without one the filter and the DNS proxy drop all external traffic and
  report it once, in the system log and to an optional hook that nothing sets. Turning the filter on today would
  therefore cut the Mac off the network. Only loopback traffic is unaffected, because macOS does not pass it to
  the filter.
- What Rust flags along with a decision goes to the system log and to the same optional hook, so it does not reach
  the server.
- The filter makes no exception for the daemon's own connections. The daemon has to hand over the policy it saved
  earlier, and nothing does that yet.
- The filter does not examine inbound connections.
- The generated `LaunchDaemon` starts `vigil-daemon run` with the settings in `/etc/vigil/daemon.env`. It listens on port 53,
  because macOS itself uses the port 5353 that `run` has by default. Without `--dns-bind`, `run` therefore does not start on a
  Mac.
- After a release, `launchd` goes on starting the daemon until an administrator runs `sudo vigil-daemon restore-system`,
  which re-verifies the saved release proof, restores `pf` and DNS if still present, unloads and removes unmodified
  `LaunchDaemon`, `LaunchAgent` and managed browser policy plists (leaving edited or pre-existing files intact and reporting
  them), and appends the release to `/var/log/vigil-releases.jsonl` ([Clean Unenrollment](../macos-hardening.md#6-clean-unenrollment)).
- App limits and denied apps close nothing on a Mac, and nothing looks for browsers without Vigil's settings.
- The repository has no Xcode project, extension target or entitlements for macOS.

### Blocking on macOS

**DNS.** While there is a policy, the daemon sets `127.0.0.1` as the only DNS server of every network service, also of one
that is switched off (`crates/vigil-daemon/src/mac_dns.rs`). macOS then asks the daemon's proxy, which decides as on Linux.

- The earlier servers are saved in `/var/db/vigil/dns-before-vigil.json` before the first change, separately for each network
  location. A later change does not replace them.
- Every 15 seconds the daemon asks `scutil --dns` which resolvers macOS uses. If one is not Vigil, it looks at every service, and
  sets back what was changed. It looks at all of them before each heartbeat too. A new service is covered in the same way.
- A change is reported as `FIREWALL_RULE_TAMPER` with the target `DNS settings of macOS`. The first one after a heartbeat is
  reported by itself, and the rest together. Names of services and addresses are never in a report or in the log.
- The daemon cannot change the resolver of a VPN, or one from a file in `/etc/resolver`. It reports that some lookups do not
  go to Vigil, and `dns_proxy_active` is false as long as that is so.
- Nothing answers lookups while the daemon does not run, so names are not found then, as on Linux.

**Firewall.** The rules are in an anchor of `pf` (`crates/vigil-daemon/src/pf.rs`):

| Linux | macOS |
| --- | --- |
| Direct DNS, known DNS-over-HTTPS resolvers, QUIC, VPN and Tor ports | The same, from the same lists |
| Loopback is exempt | The same |
| The account `_vigil` is exempt | The daemon is root, as much else is. Only root with the group `_vigil` is exempt, and only for the upstream resolver and the port of the server |
| Traffic for containers and virtual machines is in a chain of its own | The rules for outgoing packets cover what the Mac passes on. Nobody has tried that. Guests that are bridged onto the network are not covered |
| Connections that no lookup explains are counted | `pf` has nothing for this, so the number is unknown |

- The anchor is `com.apple/000.com.exokomodo.vigil`. The main ruleset of macOS evaluates every anchor below `com.apple`, in the
  order of their names. So no file is changed, and an update of macOS that replaces `/etc/pf.conf` changes nothing about it.
- If another program loaded a main ruleset that does not reach the anchor first, the daemon puts one line in front of it that
  does. The other rules stay. It leaves a ruleset alone that `pfctl` does not list in full, and reports that its rules are not
  in force.
- `pf` is off on a new Mac. The daemon switches it on with `pfctl -E` and keeps the token in `/var/db/vigil/pf-token`, so that
  `pf` stays on when another program does not need it any more. A release gives the token back.
- Before each heartbeat the daemon compares the rules, the addresses, the main ruleset and the token with what they have to be,
  loads them again if they differ, and reports that with the target `pf anchor of Vigil`.
- Without the group `_vigil`, the rules would block the daemon's own lookups. It then loads none, and reports that.
  `launchd` does not start the generated service at all if the group does not exist. The install script creates it.

**After a release or a finished exit** the daemon itself restores both, because it is root. If a network service does not take its
earlier servers, the proxy goes on answering without filtering, and the daemon tries again. A stop, a crash or an upgrade restores
nothing. Whoever removes Vigil without a release has to [set the DNS servers by hand](../macos-hardening.md#without-a-release).

The [protection tier](#protection-tiers) is the same as before. An administrator can undo all of this.

**Build.** On a Mac with Swift:

```sh
cargo build --release -p vigil-ffi -p vigil-daemon
cd shims/apple && swift build --product vigil-menubar
```

The release workflow builds the menu bar app this way in release mode. The shim library links
`libvigil_ffi` from `target/`.

### Time in apps on a Mac

A system service cannot ask macOS which app is in front. So the menu bar app says it every 5 seconds, on a local socket that the
generated `LaunchDaemon` opens at `/var/run/vigil-foreground.sock` (`FrontReporter.swift`,
`crates/vigil-daemon/src/mac_front.rs`). It asks for no permission.

- **What is sent** is the bundle ID of the app in front, such as `com.apple.Safari`, and the number of its process. The title of a window is
  never read. An app without a bundle ID counts as `unnamed-app`.
- **Who is believed.** The daemon takes a report only from the account whose session is on the screen. It cannot check the name of the app
  that the session gives.
- **Whether anybody uses the Mac** the daemon reads from macOS itself, with `ioreg` and `pmset`, and takes no word for it. Time counts for no app while
  the screen is locked, and after 5 minutes without input unless an app keeps the display on, as a video does. The last app gets those
  5 minutes.
- **Not measured** is the time without a report for 20 seconds, for example because the menu bar app does not run, and the time for
  which macOS does not say whether the screen is locked or when there was input. That is so also while nobody uses the Mac. Only when
  nobody is signed in at the screen, no report is needed. The log of the daemon says when that begins, why, and when it ends.
- **Names.** [The same rules](#apps-the-daemon-recognises) sort the apps. Password managers, banking and health apps are reported by category
  only. The usual browsers, mail, chat and video apps are known by their bundle IDs, and other apps are `uncategorized`.
- **Nothing is closed on a Mac.** The time counts toward the limits in a policy, so the ally can hear that one was reached. The app goes on, and the
  ally hears that the part that closes apps is missing.
- **Starting at login.** `vigil-daemon print-macos-templates --kind launchagent` and `macos-bundle` generate
  `/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist` with `RunAtLoad = true`, `KeepAlive = true`, and
  `LimitLoadToSessionType = Aqua` so macOS launches the menu bar app at login and restarts it if closed or killed.
  `install-macos.sh` installs and loads it automatically. The menu item to quit still asks once, and a restart, a shutdown
  and a sign-out are never asked. While the app does not run, the time is not measured.

Nobody has tried a locked screen, a Mac that is left alone, two people who are signed in at once, or control from another
computer.

### Offline codes in the menu bar of a Mac

*Offline Break-Glass Code…* in the menu of the menu bar app opens a window that runs
[`vigil-daemon offline-code --json`](#offline-codes-on-linux-and-macos) (`Sources/VigilMenuBar/OfflineCodeWindow.swift`, with its
words in `Sources/VigilMenuText/OfflineCode.swift`).

- **The challenge.** On opening, the window asks for the current challenge and shows it with the device ID and whether
  filtering is paused, and until when. *Copy Challenge* puts both on the pasteboard, to send to the ally. *New Challenge* runs
  `--new-challenge`.
- **The code.** *Apply Code* runs `offline-code --code - --for-challenge=<challenge> --json` and writes the typed code to its
  standard input, so that it never shows in the arguments that every account can see. The field is emptied when the code is
  sent and when the window closes. The window then shows what the daemon answered in plain words: how long filtering is paused
  and that reporting goes on, too many wrong codes and when to try again, or why the code was refused (a wrong code, a clock
  that is not trusted, a challenge that is no longer the current one, Vigil having ended, and the rest). It asks for the
  challenge again and tells the menu to check the status anew, whatever the answer.
- **Unknown.** The command is ended after 15 seconds. If it cannot be found, fails without an answer, hangs, prints something
  that cannot be read, answers another question, or reports success with a failed exit, the window says that the challenge, or
  whether the code worked, is not known, with the technical reason. It never shows a challenge that the daemon did not give.
- The app checks nothing. The challenge, the check of the code, the rate limit and the pause are the daemon's.
- Only the Swift unit tests run it, on macOS in CI, with the answers of the daemon written out. Nobody has opened the window
  on a Mac, and no test runs it against a real daemon.

### Today's screen time on a Mac

With `VIGIL_USAGE_ACCOUNT` in `/etc/vigil/daemon.env`, the daemon offers [today's time](#linux) to that account and root, as on
Linux, at `/var/run/vigil-usage.sock`, because macOS has no `/run`. The notes of a learning week are at
`/var/run/vigil-learning.sock` for the same reason. The menu bar app runs `vigil-daemon usage-today --picture-json` beside the
status, every 30 seconds (`Sources/VigilMenuText/ScreenTime.swift`, `Sources/VigilMenuBar/ScreenTimeImages.swift`).

- **The ring** takes the place of the icon, to the left of the state of protection. It has the slices, colors and marks of
  the Linux ring: a slice for each group of categories, grey stripes for time that was not measured, a thin circle for a day
  without any, and `!` in the middle if the rules or the reports are not confirmed. Each slice is drawn with the colors for
  a dark or a light menu bar, whichever macOS uses at that moment.
- **The menu** keeps the state of protection at the top, and has the larger chart below it: what is wrong and a pause first,
  the time measured today, a bar for each category and for unknown time, a bar for each daily limit with what is left as
  exact, a bound or unknown, and the rest of the day under *More About Today*. Its lines open the window, which has
  everything in words, for the keyboard and for VoiceOver. VoiceOver reads the state of protection and the time measured for the
  ring.
- **Unknown.** The command is ended after 10 seconds. If it fails, hangs, prints something that cannot be read or numbers with
  a failure, the ring is a dashed circle with a question mark, the menu says "Screen time today: unknown" and why, and the
  window adds the technical reason. So does every account that `VIGIL_USAGE_ACCOUNT` does not name. After sleep the old ring
  is replaced by the question mark until the next answer. A status that hangs does not hold up the ring, nor the other way
  round.
- The app only draws. The sums, the slices, the bars and their words come from `picture_data` in `usage_chart.rs`, the same as
  in the Linux pictures. An answer whose parts do not add up to a ring, or whose colors are not colors, counts as no answer.

`scripts/e2e/macos.bash` checks that the ring says "unknown" without numbers and shows the measured time with them, as text
through `--print-title`. Nobody has looked at the ring or the menu on a Mac, in a light or a dark menu bar, or with VoiceOver.

## Windows

**What exists.** `crates/vigil-daemon/src/windows.rs` compiles a policy into a Windows Filtering
Platform ruleset. The direct DNS ports, the known DNS-over-HTTPS resolver addresses and the ports blocked on them
come from the same lists in `vigil-core` as the Linux rules, in both address families. It also renders service
permissions, hardening commands, and Chrome, Edge and Firefox policies. The policies have every setting of the
[Linux ones](#managed-policies-on-linux), which a test checks, with the names and types that the vendors document for
Windows.

**Known limits today.**

- `SystemWindowsWfpBackend` is a placeholder. Its `apply_ruleset` always returns an error, so no filters
  are installed. Only the in-memory test backend works.
- `vigil-daemon run` uses the `nftables` backend, so it cannot apply a policy on Windows.
- The ruleset covers outbound connections only, not traffic the machine forwards for connection sharing, Hyper-V
  or WSL. The forwarding layers of the Windows Filtering Platform have no protocol or port condition, so the
  Linux `forward` rules have no direct equivalent there.
- No daemon command prints the Windows templates. They are available as Rust functions.
- Nobody has tried the browser policies on Windows.

**Build.** The release workflow builds this on Windows:

```sh
cargo build --release -p vigil-daemon
```

## Android

**Enforcement.** The Kotlin code is in `shims/android/app/src/main/kotlin/com/exokomodo/vigil/`.

- `VigilDeviceAdminReceiver.kt` applies Device Owner locks: always-on VPN with lockdown, uninstall block,
  and restrictions on safe boot, debugging, private DNS, VPN settings, clock changes, and additional users and profiles.
  `VigilDeviceOwnerLocks.kt` sets those that are missing and reads each one back.
- `VigilVpnService.kt` reads packets and asks Rust about DNS and connections. `VigilDnsForwarder.kt` gets the answers to allowed DNS queries.
  `VigilRelay.kt` hands TCP packets, and UDP other than DNS, to [the relay](#carrying-connections) and has each connection decided on.
- `VigilAccessibilityGuard.kt` watches for visits to sensitive settings screens. It does not read
  on-screen content (#57).
- `VigilProvisioning.kt` saves the settings from a provisioning QR code made by `vigilctl android-qr`.
- `VigilUsage.kt` and `VigilUsageAccess.kt` measure time in apps.
- `VigilKeepRunningService.kt` starts the VPN service again after Android ended the app.
- `VigilFilterWatch.kt` and `VigilFilterNotice.kt` tell the user when the filter is not running.
- `VigilStatus.kt` says for the start screen whether the phone is protected and who the ally is.
- `VigilAsk.kt` and `VigilRequests.kt` let the user [ask the ally](#asking-the-ally-on-android) and show how each request stands.
  `VigilAnswerNotice.kt` tells the user of an answer.
- `VigilOfflineCode.kt` and `VigilOfflineCodes.kt` take [a code from the ally](#offline-codes-on-android) when there is no network.
- `VigilOtherProfiles.kt` reports users and profiles that Vigil does not cover.
- `VigilAppBlocks.kt` and `VigilAndroidApps.kt` suspend the apps that the policy blocks, at every hour, [during blocked hours](#blocked-hours-on-android) or once
  [a daily budget](#daily-budgets-on-android) is used up. `VigilBudgetNotice.kt` tells the user about budgets.
- `VigilUnnamedConnections.kt` reports once a day how many connections and UDP flows went to
  [addresses that no DNS answer named](#connections-without-a-site-name), and how many connections had a start that could not be read.
- `VigilDeviceClient.kt` enrolls the device, sends heartbeats and fetches newer policies. `VigilHeartbeatReceiver.kt` says
  when. `VigilLists.kt` fetches and keeps category lists.

**Additional users and profiles.** The filter and the app work for the user that they were set up for. A phone with the
locks allows no other users or profiles.

| What | Restriction | Set by |
| --- | --- | --- |
| Users and guests | `DISALLOW_ADD_USER` | The app |
| [Private space](https://developer.android.com/reference/android/os/UserManager#DISALLOW_ADD_PRIVATE_PROFILE), Android 15 and later | `DISALLOW_ADD_PRIVATE_PROFILE` | Android, and the app |
| [Work profile](https://developer.android.com/reference/android/os/UserManager#DISALLOW_ADD_MANAGED_PROFILE) | `DISALLOW_ADD_MANAGED_PROFILE` | Android, on every phone with a Device Owner |
| Clone profile | `no_add_clone_profile`, which the SDK does not name | Android, on every phone with a Device Owner |

If one that Android sets is missing, the app tries to set it. When a private space already exists and its restriction is newly set,
Android deletes that private space with everything in it.

Before each heartbeat the app also counts the users and profiles that exist anyway, and reports
[`OTHER_PROFILE_FOUND`](./protocol.md#other-users-and-profiles). `VigilOtherProfiles.kt` keeps the last number in a file of its own.

- It counts what `DevicePolicyManager.getSecondaryUsers` and `UserManager.getUserProfiles` list: users, guests, work profiles, clone
  profiles and the private space. The user that Vigil runs in and Android's own system user do not count.
- Android gives no type for them. If Android itself makes a profile for another purpose, it counts too.
- On a phone without Device Owner the app does not count, because Android then does not list them all.
- **Phone makers have second spaces and app clones of their own. None was tried.** One that is a user or profile of Android
  should be in the lists. An app that keeps two accounts apart by itself is not. Do not rely on either.

### Blocked apps on Android

A phone with Device Owner suspends the apps that the policy blocks, for as long as it does. The icon stays, in grey. Instead of
opening the app, Android says "Blocked by work policy" (seen on 14 and 16). Below that, Android 14 showed the words that Vigil sets: that Vigil blocks this, and that
the user can open Vigil and ask the ally. Android has one such text for everything, so a setting that Vigil locked shows it too. Nothing in the app is deleted, and it sends no notifications. Which apps these are is
decided in `crates/vigil-core/src/app_blocks.rs`:

| In the policy | Blocks | Reported as |
| --- | --- | --- |
| A package name in `apps.deny`, except [the browsers for Linux](#browsers-that-strict-rules-close) | That app | `named` |
| A curfew in `apps.schedules`, or `blocked_schedules` of a strict limit, for a package name | That app, [in those hours](#blocked-hours-on-android) | `named` |
| `daily_budget_minutes` of a strict limit, for a package name | That app, [once the time is used up](#daily-budgets-on-android) | `named` |
| `max_opens_per_day` or `cool_down_minutes` of a strict limit, for a package name | That app, [once it was opened that often, or until the wait is over](#opens-and-cool-downs-on-android) | `named` |
| The same for `category:gambling` | The apps in [`data/gambling-apps.txt`](../../data/gambling-apps.txt), at those times | `gambling` |

[The Android guide](../android-hardening.md#6-block-gambling-apps) shows how to add that with `vigilctl block`. Denying `gambling` in `categories` is about websites, and blocks no app.

- **The list has 70 well-known names and is not complete.** Each one was looked up in Google Play in December 2026. An app that is
  not on it is not covered, unless the policy names it.
- **When.** Before each heartbeat, after a new policy or a grant arrived, when [blocked hours](#blocked-hours-on-android) begin or end, and as soon as an app is installed or updated. A phone
  that is offline goes by the policy that it has.
- **Never blocked, also if the policy names it:** Vigil, essential Android OS components (the core framework, SystemUI,
  telephony and emergency services, package installer, permission controller, and persistent system processes carrying
  `FLAG_PERSISTENT`), the apps in use for calls, messages, the home screen and settings, each keyboard and accessibility
  service that is switched on, and apps for passwords, core banking, health and the lock screen that Vigil knows. Without
  them the user could lose the phone, or help that they need. Preinstalled consumer apps that carry `FLAG_SYSTEM`
  (such as Chrome, Samsung Internet, YouTube, Google Play Store and OEM-preinstalled social apps) and brokerage or crypto
  trading apps (such as Coinbase and Robinhood) are not exempt and are suspended when the policy blocks or limits them;
  trading apps remain excluded from AI screen capture and named usage reporting. If the policy blocks a protected app
  anyway, the phone reports it as not blocked, so the ally sees that the rule has no effect.
  A user can therefore keep an app open by making it the home screen or a keyboard, if the app offers that. That is reported too.
- **If Android does not say which apps those are**, nothing new is suspended, and what was suspended stays so. On a phone that does not say which
  app is its settings, for example, no app gets blocked, and the ally reads "Not blocked" for each kind of rule that applies then.
- **If something else makes a suspended app usable again**, Vigil suspends it again at the next check and reports that. An
  app that was removed and installed again counts as that too, unless a check came in between.
- **Vigil lifts only its own suspensions**, when the policy no longer blocks the app. Android keeps those of other apps apart.
  `blocked-apps.json` holds which ones are Vigil's. If that file is damaged, the app asks Android which apps are suspended, and
  lifts its own that the policy does not block.
- **A pause or a grant for the app opens it** when it arrives, with a heartbeat. A [single-use grant](./protocol.md#single-use-grants) begins at that
  moment, because Android does not say when a suspended app is tapped.
- **The app wakes up when the grant ends** and suspends the app again. That is a few seconds late, and never sooner than a
  minute after the last heartbeat. In deep sleep Android can delay it by about 9 minutes, or until the screen comes on. If the
  phone is off, the app is suspended at the first heartbeat after the start. After a restart, grants apply again only from
  the first answer of the server on, so the app is blocked until then.

The phone reports [`APPS_BLOCKED` or `APP_NOT_BLOCKED`](./protocol.md#blocked-apps), and no name of an app. The console shows the last
report of each phone. It says "Blocked" only for the version of the policy that is in force, and "Unknown" if there is no report, if it is
about another version, or if the phone is silent.

**Not covered:** every other category, app stores inside other apps, and websites in a browser, for which there is `categories`. A phone without Device Owner blocks no app and
reports that.

#### Blocked hours on Android

An app that a curfew or the `blocked_schedules` of a strict limit covers is suspended when those hours begin, and opened again when they
end. If both rules or two windows cover it, it opens when the last one ends. `Hour` in `app_blocks.rs` uses the function that decides on
Linux, and a test compares both for each minute of a week.

- **No notice.** An app that is in use closes when the hours begin. What was not saved in it can be lost.
- **How late.** While the screen is on, up to about a minute, because the alarm comes no sooner than a minute after the last heartbeat. In deep sleep
  Android can hold it back for about 9 minutes, or until the screen comes on. If somebody then uses the phone, the app can be open for the moment until
  the alarm arrives. The same holds for the end. The app has had the permission for exact alarms for its heartbeats already.
- **Whose time.** Trusted time, which is the server's and runs on without the clock of the phone, in the time zone of the phone. As on
  Linux, the `timezone` of a curfew is not used. While Vigil's locks are in place, the user can change neither the clock nor the time zone, but
  Android can set the zone by the network. A new zone counts at once. A change to or from summer time counts within seconds, because the phone checks
  at each half hour of UTC. Hours that such a change skips are not made up for, and hours that come twice are blocked twice.
- **A clock that was changed** blocks such apps at every hour if the policy has `fail_closed_on_clock_tamper`, and is reported as `CLOCK_TAMPER`.
  Without that setting, the trusted time still counts.
- **If nobody knows what hour it is**, no app is opened for that. This is so after a start of the app until the server has answered, and if
  Android gives no time zone. What was suspended stays so. If it is a blocked hour by the clock of the phone, the apps close at once. Otherwise an open app
  closes at the second such check in a row, about a minute after the first, and that is reported as unknown. A phone that starts without a
  network therefore keeps these apps closed until it has one. An [offline code](#offline-codes-on-android) opens them.
- **A policy that arrives within the hours** counts at once. One whose validity has ended stays in force until the next one.
- **A grant or a pause** opens the app within the hours as [above](#blocked-apps-on-android). One for a single use begins only when the app would be blocked, so one that is
  given at noon for the evening begins when the evening's hours do.

#### Daily budgets on Android

An app that a strict limit with `daily_budget_minutes` names is suspended once the time is used up, until the next local day begins. It is
the same mechanism as for [blocked hours](#blocked-hours-on-android), with the same exceptions, grants and pauses. A soft limit
only tells the user. `AppLimit::reached` decides, as on Linux, by the seconds that `crates/vigil-core/src/day_counts.rs` keeps in
`usage.json`. The server gets nothing of these counters beyond [time in apps](#android).

- **What counts** is every app that can be seen while the screen is on, not only the one that was opened last. So this can be more than
  the [time in apps](#android) that the ally sees, which gives each second to one app. Two apps side by side each use up their own budget. All targets of
  a limit count together, also a category such as `category:games`, and a second in which two of them can be seen counts once. Time goes on counting during a pause.
- **An app can be seen from when one of its activities opens until Android says that it stopped.** By [Android's
  documentation](https://developer.android.com/guide/components/activities/activity-lifecycle) a paused activity can still be visible, and
  it is stopped once it is not. So an app in a [picture-in-picture](https://developer.android.com/develop/ui/views/picture-in-picture)
  window counts, and so does one behind a dialog or another transparent page.
- **An event that is missing does not count on for ever.** Android stops what is open when the screen goes off, and has a new event for
  what is seen again. So an app without one while the screen was off for a minute no longer counts, unless it was opened last. After a
  restart only what was opened since then counts.
- **How exact.** While the app can be seen, the phone counts at least once a minute, and again at the second at which the time is used up. If
  no such app could be seen at the last look, one that is opened with little time left can go on up to 30 seconds longer. The timer stands still while the phone
  sleeps, so it wakes nothing.
- **Notices.** The user is told five minutes before the end and at the end, once each a day for each limit, if the app can be seen.
  The notification does not name the app. What was not saved in the app can be lost when it closes. A tap opens the page to
  [ask the ally](#asking-the-ally-on-android), with "An app that Vigil closed" chosen if the app is closed by then.
- **A new day begins only by time that the server confirmed** since the app started, as [on
  Linux](#app-limits-before-the-server-confirms-the-time). Until then the counters of the saved day go on. An app whose time was used up
  stays closed after a start without a network, and one with time left stays open. So a normal start closes nothing.
- **Without usage access nobody knows what was used, so a strict budget counts as used up.** The app is closed at the next look, and opens again
  about a minute after the user turned the access on. If the access was taken away, the time since the last look counts against every budget.
- **If Android gives no events although there is access**, the phone goes by the last count for a minute, and closes the app after that. If
  the counters were lost, the app is closed until the next day.
- **What a phone cannot enforce is reported, never as fine.** It sends [`APP_LIMIT_NOT_ENFORCED`](./protocol.md#whether-app-limits-are-enforced)
  with the ID of the first rule that has something of the list below, `APP_LIMITS_ENFORCED` if none has, and nothing if the policy has no curfew and no strict limit. It
  sends one for a new version of the policy or when the answer changes, once the server said that it reads them.

| Strict rule | On a phone | `problem` |
| --- | --- | --- |
| A category other than `gambling` | Its time counts, and the user is told. None of its apps is closed, only those that the same limit names | `still_running` |
| `include_websites` | Time in apps counts. Time on websites does not, because the phone does not measure it | `still_running` |
| A budget, a number of opens or a cool-down without usage access | The apps that it names are closed | `foreground_unknown` |
| An app that is never suspended | It stays open | `refused` |

The social and video limits of the starter profiles are about categories, so a phone only counts them and tells the user.

#### Opens and cool-downs on Android

`max_opens_per_day` and `cool_down_minutes` of a strict limit suspend the apps that it names between their uses, with the same exceptions, grants,
pauses and reports as [daily budgets](#daily-budgets-on-android). `AppLimit::reached` decides, as on Linux.
`crates/vigil-core/src/app_uses.rs` keeps the uses of the day in `usage.json`, and the server gets nothing of them.

As on Linux, all apps of a limit count together, and both rules decide only when an app opens. One that is open goes on, also past the last open. The
wait begins when the app was last seen, and none goes on past midnight. An app that goes on past midnight is one open of the new day.

- **What one use is.** It begins when the app [can be seen](#daily-budgets-on-android). It is over once other apps, the home screen included, were on
  the screen for a minute without it, and then ended when the app was last seen. If the app is seen again before that, the use goes on.
- **So these are no new open:** the screen going off and on, however long that takes, turning the phone, another page of the
  same app, the dialog for a permission, a page of the settings or a look at another app for less than a minute, and an app beside another one, whichever of them is used.
- **This differs from Linux**, where every return to a window is an open and a locked screen ends the use. Android tells of each page and each pause of an app, which
  nobody would call opening it. The wait does not begin when the screen goes off either, because the same use goes on afterwards.
- **From one app of a limit to another** the wait counts at once, as on Linux. Two that can be seen together for more than 15 seconds are side by side, and both go on.
  Android can take 10 seconds to stop an app that another one replaced.
- **How late.** The phone looks at least once a minute while it is awake. Android closes no app at the moment it opens, so one that was opened again too
  soon can go on until the next look. It then closes with a notice. That was only an attempt: as on Linux it is no open and does not prolong the wait. If the user
  left it before the look, it counts.
- **An app that a grant or a pause opened counts as an open.** It closes when that ends, if the limit did not allow the open.
- **Notices.** One says when an app of the limit was opened for the last time today, and one when it was opened too often, once each a day. One tells of a wait that is not over, for each
  time that the app was opened. None names the app. A soft limit only tells.
- **The wait goes by a clock that nobody can set.** It runs on while the phone sleeps. After a restart only the time since the start counts until the server has
  confirmed the time, so the wait can take longer then, and never less. A restart ends every use.
- **A new day** begins as for budgets, only by time that the server confirmed.
- **Without usage access the apps are closed.** The time in which it was taken away counts as one open for each limit, and the wait begins with it. If Android
  gives no events, or the counters were lost, it is as for budgets. A short failure ends no use.

### Asking the ally on Android

"Ask your ally for something" on the start screen leads to a page where the user asks for a website, an app or a pause of the
filter, for a time and with a reason. Rust (`access_request.rs`) checks and makes the request, and the phone signs and sends it.

- **Asking opens nothing.** Only a grant that Rust verified does. The page says "Approved until" only when that grant is on
  the phone. If the server says "approved" and the grant is not here, the page says so and has a heartbeat sent, which fetches it.
- **"Your ally said no" is the word of the server**, without a signature. A server that lies about it opens nothing.
- **The phone asks the server for the state** with [`GET /access-requests`](server.md#asking-for-access), every 20 seconds
  while the page is open. If that fails, the page says that the state is not known, or that it is an old one.
- **A notification says that the ally answered**, or that nobody did in time, unless the page is open. The phone asks the server
  after each heartbeat while a request waits. It sends a heartbeat right after the request, and the server wants one each minute from then on. "Your ally said yes" appears only once the
  grant is on the phone, and goes away when its time is over. Others can see the screen, so the notification does not say what was
  asked for. A request that was made in the console counts only if the page showed it while it waited.
- **A request that could not be sent stays on the phone**, also after a restart. The page says why, and it goes out with a later
  heartbeat. If there was no answer, the phone first looks whether the server has the request, so that the ally does not get it
  twice. A request that the server refuses stays until the user sends it again or drops it. Only one can wait.
- **The page says "Sent" at its top once the server has the request**, until the user leaves the page or the ally answers. A dropped
  request is never called sent. The page asks before it drops one, and says that the ally still sees it if it did arrive.
- **The reason is on the phone only until the server has it**, in `request.json`. Neither the reason nor what was asked for goes into
  the log or an event. The list of requests is in memory only. `awaited-answers.json` holds the IDs of those that wait for an answer.
- **The apps to choose from are those that Vigil closed on this phone.** An app with [blocked hours](#blocked-hours-on-android)
  is among them only during those hours, and one with a [daily budget](#daily-budgets-on-android) or [a number of opens or a cool-down](#opens-and-cool-downs-on-android) while
  that closes it.
- **A website is asked for by its name.** The rest of a pasted address stays on the phone. A name with letters such as `ü` has to
  be typed in its `xn--` form.

A pause changes nothing about heartbeats and reports.

### Offline codes on Android

"Use a code from your ally" on the start screen leads to a page that needs no network. It shows a challenge of 20 letters and digits to
read out to the ally, and takes the [code](protocol.md#offline-codes-on-a-phone) that the ally gets for it from the console or `vigilctl`.
Rust makes the challenge, checks the code and says what it opens.

- **What a code opens is no grant.** The app keeps it in the state of the device, apart from the grants, and nothing that the server
  says about grants changes it. Rust looks at it again for each decision and after each start of the app.
- **It ends on time without a clock that the user can set.** The time counts from the moment the code was accepted. After a restart of
  the phone it is over. Android's count of its starts (`BOOT_COUNT`) tells one start from another. If Android does not give it, no code
  opens anything.
- **Websites close at that second for new connections, and open ones are looked at again once a minute.** Apps close with the next check,
  which comes a minute after the end at most while the phone is awake. The alarm can come later while the phone sleeps.
- **The ally is told.** `OFFLINE_UNLOCK_USED` is on disk before anything opens, and goes out once there is a network. Heartbeats go on
  as in any pause.
- **A challenge stays the same until its code was used**, also after a restart, so the user can close the page during the call.

### Locks and heartbeats on Android

**Keeping the locks.** The app looks at each lock when it starts after a boot or an update and before each heartbeat, and sets what
is missing. Android ignores some calls without an error, so the app reads each lock again afterwards. One that is not in place
is reported once as `FIREWALL_RULE_TAMPER`, the nearest kind, with its name. The app keeps trying, and
`device_owner_or_mdm_active` is false meanwhile.
One that was in place and is gone is reported the same way, also if the app could set it again.

**Enrollment.** The app needs Android 13, because that is the first version whose Keystore has Ed25519 keys. The device
key is made there and cannot be read out. A phone that cannot make one pins nothing, gets no locks and reports it. The app
then enrolls with the token of the QR code, and tries again after at most 5 minutes as long as it cannot reach the server. Rust checks
the answer against the pinned moderator key. If only the answer to the enrollment is lost, the token is used up, and
the phone needs a factory reset and a new code.

**State.** One file in the app's private folder holds what was pinned, the last sequence number, the saved times, the
offline secret and the signed policy. It is always replaced as a whole. If it cannot be read, the app sends nothing and does
not enroll again, so the server sees silence. Android opens the file only after the phone was unlocked once since it
started, so a phone that nobody unlocks is silent too.

**Heartbeats.** An alarm that Android also fires while the phone sleeps starts each one: after a boot, after an update of the
app, when the VPN starts, and then as often as the policy or [the server](./server.md#dead-mans-switch) asks. After a failure the
next one comes after a minute, and then after up to 5. The alarms are exact, but in deep sleep Android lets about 9 minutes pass
between two of them. A shorter interval, such as the 5 minutes of the strict profile, is therefore not kept while the phone sleeps, and
the [gap ledger](./server.md#gap-ledger) records that. One below a minute never is kept.

| Health flag | What the app reports |
| --- | --- |
| `network_filter_active` | True if the VPN service reads from its tunnel, has a verified policy, and Android says that the VPN is always on and blocks what goes around it |
| `dns_proxy_active` | False if there is no tunnel or no policy, or if the last three DNS queries or more got no answer. True if a query got an answer in the last 10 minutes, also "this name is blocked". If no app asked in that time, the app looks up `probe.invalid` itself, which cannot exist and is in no counter. Android keeps the app's own queries out of the tunnel, so that lookup skips the tunnel and tests all that follows. Left out only if the network names no DNS server or if the app cannot tell the time |
| `device_owner_or_mdm_active` | True if the app is Device Owner and Android has each of the locks |
| `clock_verified` | Decided by Rust, as on Linux |

What Android does not say is left out too. Events and counters stay on the phone until the server confirmed them.
Counters are in memory between two heartbeats, so Android ending the app loses what was counted since the last one.

If the clock refuses the time in an answer, the events stay on the phone too, and those that never went out go first. The
server may have the counters of that heartbeat already, so they are not sent again until an answer counts, and then go out once
more. After a restart of the app they are sent again.

**Policy sync.** When the answer to a heartbeat says that the server has a newer policy, the app fetches it at once. Rust
checks the signature, the version, and the user and device it names. A policy that Rust refuses is never used. The one in force
stays, and a `POLICY_ROLLBACK_ATTEMPT` event says why, once for each policy. One that has not begun yet is not reported. If the
policy cannot be fetched, the next heartbeat leads to another attempt. The app stores a policy before it enforces it. After a
restart, a stored policy whose validity has ended stays in force until the next one, as on Linux.

**Category lists.** The app fetches the list that a policy names in the background, and Rust checks its digest and its form
before the file is moved to its place. A new policy waits for its list, as [on Linux](#category-lists), with the same event if
the list does not come. The first policy does not wait: until its list is here, Rust blocks what no other rule decides. A list
that is not here is asked for again with each heartbeat. The app looks only for the list of the policy that waits, or else of
the one in force. Lists that neither needs are deleted when a policy takes effect.

The app says [whether the denied categories are blocked](./protocol.md#denied-categories) as [on Linux](#category-lists): once for
each policy and each change of its list, after the answer to a heartbeat. Rust makes the report and says when one is due. A list
that is not here, damaged or another one is `unusable` in it. A new phone can say that first and `in_use` once its list has
arrived. If the report cannot be made, the app sends none, and the console goes on saying that nobody knows.

**Grants.** When the answer to a heartbeat names grants, the app fetches them, and Rust checks each one: the pinned
moderator's signature, the device, the time and whether it was used. One that is refused does not affect the others. If the
moderator did not sign it, or this version cannot read it, the app reports it once, so that the server can say
[which grant was refused](./server.md#whether-the-device-has-the-grant). The [use of a single-use
grant](./protocol.md#single-use-grants) begins with the first DNS query or connection that would be blocked without it, and is
on disk before the grant opens anything. If it cannot be saved, or the saved uses cannot be read, the grant opens nothing.
Grants are not saved. After a restart they apply again from the first heartbeat on, except those that are used up. A pause
opens sites. Heartbeats, events and counters go on during it, and ways around the filter stay blocked.

**Whether a grant for one use was used.** The heartbeats [say so](./protocol.md#uses-of-grants) if the server reads it. After a
start, the app asks first, so the first heartbeat does not. What the app does not know, it leaves out, which the server shows as
unknown and never as not used:

- **A use that could not be saved** opened nothing. The grant is left out until a use of it is saved.
- **If the saved uses or the list of what to report cannot be read**, no grant is named. The list is begun anew, and the grants
  that began before that are named only once a use of them is saved. Unreadable uses are never replaced.
- **After an update from a version that did not report this**, the same holds for the grants that began before.

The first two are reported once, as `FIREWALL_RULE_TAMPER`, without the site or the ID of the grant.

**Key holders and releases.** The app pins the
[release key holders](./trust-and-keys.md#who-can-release-a-device) and the threshold of the QR code. Rust checks them before the
app stores anything or locks the phone. A second QR code with others is refused and reported. After each answer to a heartbeat the
app tells the server what it pinned, and [asks for a release](./protocol.md#fetching-a-release) or a change of the key holders. Rust
checks both, by trusted time and not by the clock of the phone. A phone that was enrolled before QR codes had key holders pinned the
moderator alone and keeps that. The moderator can
[add others](./trust-and-keys.md#a-device-with-one-key-holder).

**The end after a release.** Only a release that Rust accepted ends Vigil on the phone. No offline code, pause, answer of the server or
tap does. `VigilDeviceClient.kt` goes through these steps:

1. It saves the release. From here on no lock is set and no event is added.
2. It sends the events that wait and then `CLEAN_UNENROLL`, as the Linux daemon does. If the server does not take it, it tries three more
   times, after 1, 2 and 4 seconds, and then goes on all the same.
3. It opens the apps that it suspended, takes off the always-on VPN and the other locks, and gives up Device Owner last. If the VPN lock or
   an app stays, the app remains Device Owner and tries again after a minute, because without Device Owner nobody could undo them.
4. It ends the tunnel and forgets the policy.
5. If the server has no report yet, it tries again every 15 minutes. Then it deletes its events, settings and key, and keeps only the proof
   that Vigil has ended here. If the server answers that [the release does not count](./trust-and-keys.md#what-the-server-records), the
   app keeps its key and state and does not send the report again. The start screen then says to tell the ally.

If the app is ended in between, it has Rust check the saved release again, by the time at which it was accepted, and goes on. The start
screen then says that Vigil has ended, and that the app can be removed once the server knows. To use Vigil on this phone again, remove the
app first and set the phone up anew.

**Time in apps.** Before each heartbeat, and more often while the policy has [limits on use](#daily-budgets-on-android), the app reads what Android recorded about activities and the screen, through
`UsageStatsManager`. `crates/vigil-core/src/android_usage.rs` counts it into the same [hourly report](./protocol.md#usage) as on
Linux. `VigilUsage.kt` keeps the state in a file of its own, and `VigilUsageAccess.kt` reads the events.

- **Only the user can turn it on.** Android calls this usage access, under *Settings > Apps > Special app access*. By
  [Android's documentation](https://developer.android.com/reference/android/Manifest.permission#PACKAGE_USAGE_STATS) it is not a
  runtime permission, and those are the only ones that a Device Owner can
  [grant or lock](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#setPermissionGrantState(android.content.ComponentName,%20java.lang.String,%20java.lang.String,%20int)).
  So the user can also turn it off again, at any time.
- **The page "Vigil" in the app list says what is counted and who sees it**, whether it is on, and leads to the setting.
- **Without access the time is unknown**, never zero: the report says that it could not be read. `USAGE_NOT_MEASURED` goes out once,
  as `WARN` if the user never gave access and as `HIGH_TAMPER` if it was taken away. What happened meanwhile is not read later,
  although Android keeps it.
- **An app counts while it was opened last and the screen is on.** Of two apps side by side only that one counts here, so that the hours add up. [Daily budgets](#daily-budgets-on-android) count both. Before the
  first event, after a crash of the phone and for events older than three days, what was open is unknown.
- **Which kind of app it is** comes from Vigil's own lists, then from what the app says about itself (`ApplicationInfo.category`).
  Android has one kind for social networks, chat and email, which counts as `social`. Most apps say nothing and are
  `uncategorized`. Home screens and settings are `system`.
- **What was measured waits in the file** until the server confirmed it, also across restarts, for up to 31 days. Time in which the phone
  was off is not counted at all.
- **A changed clock moves no time.** Android moves its events along with the clock, and Rust finds its place in them by the clock
  that runs on during sleep. The hours are those of trusted time. If the clock was changed while the phone was off, some of
  the time around that can be unknown.

**Journal.** Before each heartbeat goes out, the app writes the events that are new, the time in apps if it changed, and that it was
running to the [device journal](./protocol.md#device-journal), in `journal.json`. Rust makes, links and checks the entries, by the same rules as [on
Linux](#linux), and the key store signs each. `VigilJournal.kt` stores the text.

- After a heartbeat that the server acknowledged, the app sends the entries that the server does not have, oldest first. It goes on for up to
  15 seconds, and the rest follows with the next heartbeat. An entry leaves the phone's file only once the server says that it has it.
- Above 256 KiB, time in apps that was never sent is merged into one entry. Events and heartbeat ticks are never merged or dropped, so the
  file can grow past that. The limit is lower than on Linux because the entries after the merged one are signed again.
- A server that answers 404 has no journal route, and the journal starts again from entry 1, unless a server acknowledged entries of it before.
- A journal that cannot be read, does not verify or cannot be saved is reported once, as `FIREWALL_RULE_TAMPER`. A damaged one stays as it is and is not used. Heartbeats go on,
  and the server's gaps then stay unexplained.
- An event that a full queue dropped before it was in the journal is in there only as a count, as in the heartbeats.
- After a release, the final events go out without the journal.

**DNS.** Lookups of the apps go to Vigil's own address in the tunnel, over IPv4 or IPv6. A lookup that an app sends to another DNS
server over UDP is answered the same way, and never reaches that server.

1. Rust decides on the query. A blocked name is answered at once. An allowed one goes to the DNS servers of the network that the
   phone uses, whatever address they have. Only a standard query with one question is sent. Any other query is answered with
   an error.
2. Only a packet from the server that was asked, with the same ID and the same question, counts as the answer. Others are ignored.
   An answer that was cut is fetched again over TCP.
3. Rust decides on the query once more, with the rules of that moment, and checks the answer as on Linux: names that it leads to,
   and the key for a hidden site name (ECH). A SafeSearch name gets the addresses of the safe version, because Android does not
   look those up itself.
4. An answer that cannot be checked is dropped. The app gets none.

A server has 2 seconds, and a lookup 5 in all. Then the next server is asked, over the network that the phone uses by then. 64
lookups can be under way, and more are dropped. Failures go to the system log only, at most one line a minute, without the name
of the site. The DNS server can be a public one that the policy blocks for apps, such as when a home router names it. Vigil
still checks each query and each answer, and the block for the apps stays. The lookups are not encrypted, as on Linux.

**Known limits today.**

- Rust verifies the stored policy again at each start. Without a policy the VPN service drops all packets and reports it.
- Rust looks at the clock for each decision, so a wall clock that was changed counts at once. The report goes out with the next
  heartbeat. If Rust cannot say what time it is, the packet is dropped and that is reported.
- The list of the policy in force stays in memory, which takes about 15 to 20 MB.
- Rust checks the moderator key before it is pinned. A key that it refuses is not stored, no locks are applied, and
  that is reported.
- The pinned moderator key and server settings cannot be changed. A second attempt is refused and reported.
- Device Owner locks are applied only when a moderator key is pinned. Without one the app applies none and reports
  it. Only QR provisioning delivers a key, so a device set up with `adb` alone gets no locks.
- **UDP other than DNS was tried in the emulator** (Android 14), with a small test app, and [not on a phone](https://github.com/exokomodo/vigil/issues/269).
  - Datagrams went both ways over IPv4 and IPv6, and public STUN servers answered. IPv6 reached only the computer that ran the emulator, because
    that had no public IPv6. A page loaded over HTTP/3 in a WebView that was told to use QUIC.
  - A flow went on after 131 seconds without data, from a new port outside. Answers after a pause of 60 seconds arrived.
  - When Wi-Fi was switched off and on again, two flows with two datagrams a second lost none. After 8 seconds without any network they went on
    by themselves.
  - QUIC to a blocked name was dropped on two ports. A new policy that blocked the name of a server ended the open flow to it, and one with
    `block_quic_for_monitored` stopped QUIC and was reported as `BYPASS_QUIC_ATTEMPT`.
  - **Nobody has tried a real call or a game**, a browser that picks QUIC by itself, or many flows at once.
- **A datagram with more than 1,372 bytes over IPv4 or 1,352 over IPv6 does not get out**, because Android splits it into fragments. An answer
  of more than that is dropped by the relay without a report.
- Finding devices at home, such as a TV to cast to, does not work, because multicast is dropped.
- **A packet that the app cannot take apart is dropped and reported** as `FIREWALL_RULE_TAMPER`, the nearest kind, at most once a minute with
  the number of packets. That covers fragments, IPv6 extension headers, and all that is neither TCP nor UDP, such as a ping. Three kinds are dropped without a report,
  because Android sends them by itself: ICMPv6, reports about multicast groups (IGMP), and the ICMP message that a UDP answer came for a port that no app has open any more.
- A new policy, a grant and a use that begins make the app [decide on open connections again](#carrying-connections). The end of a
  grant and a clock that was changed count for them within a minute. Without a policy, all of them end.
- **When the network changes**, a connection ends when Android takes its old network away, and apps have to connect again. In the
  emulator, switching Wi-Fi off reset the open connections after about 2 seconds, and new ones went over mobile data. When Wi-Fi came back, an open
  connection stayed on mobile data and new ones used Wi-Fi.
- **If Android ends the app, the phone has no internet until the VPN service runs again.** The lock stays on, so nothing gets out meanwhile.
  Android itself does not bring the VPN service back reliably. It does so with `VigilKeepRunningService.kt`, which it keeps bound for a Device
  Owner, and that service starts the VPN service. If Android ends the app again within about a minute, it waits four times as long each time: 1, 4,
  16, 64 seconds and so on. When memory is short, it can add up to 30 seconds. The alarm for the next heartbeat also starts the VPN service if it is
  missing. In the emulator (Android 14), the tunnel was back 1.3 to 1.7 seconds after the process was killed, 4.4 seconds after a second kill right
  behind it, and 30 seconds with memory set to critically low. No connection of another app got out in that time. How long it takes on a phone that
  is really short of memory, or whose maker ends apps itself, is unknown.
- In the emulator, eight downloads of 25 MB at once took 12.5 seconds, and 10 without the app, on a computer with little else to do. A file of 200 MB arrived whole. The app
  used 25 to 30 MB of memory, and 77 MB with 512 connections open. Speed, memory and battery on a phone are unknown.
- If Android does not let the VPN service leave Vigil itself out of the tunnel, no relay starts, and the app reports it.
- The ally gets a `FIREWALL_RULE_TAMPER` event when the relay cannot start or ends all connections because of an error inside. Connections over the
  limit are in the system log only, because any app that opens many causes that. The user is told only when it cannot start. Otherwise apps say that there is no connection.
- The daily number of [connections to addresses that no DNS answer named](#connections-without-a-site-name) is saved with each heartbeat. If
  Android ends the app, those since the last one are not in it. Some messengers and games connect to fixed addresses, and an
  app that remembered an address from before the VPN started counts too. A device at home with a public IPv6 address counts as well.
- DNS over TCP to the tunnel is not answered. An answer longer than 4,096 bytes is dropped.
- Tamper events wait in a local preferences file for the next heartbeat, also severe ones. It holds at most 500 entries. When it is full, the mildest are removed first and counted by severity and
  kind, and the next heartbeat says how many. A new entry more severe than `WARN` is on disk before the call returns. Milder entries, and the count of a
  repeat within the same second, are written asynchronously. What Rust flags with a decision, such as names that are blocked because a list is missing, goes out at once the first
  time. What follows is counted, and one report a minute says how often. What was counted since the last one is lost if Android ends the app.
- **ICMPv6 is dropped without a report**, because each network with IPv6 uses it to find routers and neighbors. So `ping` over IPv6 gets no
  answer. A packet that is cut, a fragment and any other protocol than TCP and UDP is still reported as one that the app cannot parse,
  `ping` over IPv4 among them.
- **The start screen says whether the phone is protected**, when it last reached its server, and who the ally is.
  - "Protected" goes by the measurements behind `network_filter_active` and `device_owner_or_mdm_active`. If one of them is missing, the
    screen says that it is not known. A DNS server that does not answer does not count, because nothing gets around the filter then.
  - **If something is missing, it says what, and what the user can do.** It names the filter, the rules from the ally, Vigil's place as Device
    Owner, and each lock by its own name. What Android does not tell is in a list of its own and never counts as fine. A unit test goes
    through all combinations and compares the screen with the flags of the heartbeat.
  - The user can start the filter again, and can turn on Wi-Fi or mobile data if the rules are missing. They cannot set a lock: the app
    tries that itself before each heartbeat. Only a new setup, which erases the phone, makes the app Device Owner again. The screen says so.
  - It also says when an app that the rules block [can still be opened](#blocked-apps-on-android), or when that is not known. That is the last
    report for the ally, as `AppBlocks::status` in `vigil-core` reads it. After a start of the app it is not known until the first check.
    This does not change "Protected", because no health flag has it either.
  - It says nothing about [other users and profiles](#android), a category list that has not arrived, a limit that a phone
    [cannot enforce](#daily-budgets-on-android), or the accessibility service.
    The service is optional, and no health flag has it.
  - After a release that has not ended Vigil yet, it says that instead, because no lock is set again then.
  - The last contact is the trusted time of the last answer to a heartbeat that counted, or of the enrollment.
  - The name of the ally comes from the setup code, if it was made with `vigilctl android-qr --moderator-name`. Nobody can change it later. The ID
    of the pinned key stands under "Details". The server cannot change either. If the ID is not known, that stands below the name.
  - **Only explanations are folded away**: what does not work yet, what Vigil counts and who sees it, and "Details". What is missing, not
    known or off always stands on the page. The text about what Vigil counts is open while usage access is off.
  - The screen was looked at in an emulator on a phone without Device Owner, without rules and without the filter. Only unit tests have run
    the other missing parts and all unknown ones. Nobody has looked at it on a phone yet.
- **The user is told when the filter is not running**, on the start screen and in a notification that stays until it runs. That is so when
  there is no tunnel, no policy, or the relay did not start. It appears after 5 seconds, so that a normal start shows nothing. After 3
  minutes it says to restart the phone, and then to tell the ally. If the filter runs and only has no rules, it says that instead, and to check
  Wi-Fi and mobile data. The start screen has a button to try again, which says that it is trying and, after 5 seconds, that it did
  not help. A row there opens a list of what does not work with Vigil yet.
  Vigil allows itself to show notifications as Device Owner, and the user cannot take that back. The notification can show on the lock screen, so it names no
  app or website. The ally's reports are the same as without it.
  - **While the app is not running, it cannot show a new notification.** A phone short of memory can be without internet for half a minute with no
    word about it.
  - It is not shown if the phone has no network, if the DNS server does not answer, or if the relay ends connections after an error.
  - No text says whether emergency calls work in this state. Android's documentation does not say so, as far as we found, and nobody tried it on a phone.
- Rust checks the whole journal for each step with it. That is quick while the phone has a connection, and slower the longer it was offline.
  How long the key store of a phone takes to sign the entries was not measured.
- **What stays after the end**: automatic network time stays on until somebody changes it, the permission to show notifications stays with the app
  until it is removed, and settings that a lock had protected are as they were.
- The end was tried in the emulator (Android 14) only, also with the app ended in the middle and with a server that did not take the report.

**Build.** `make build/shims/android` builds `libvigil_ffi.so` for three ABIs and the debug app around it. See the
[Android guide](../android-hardening.md).

## iOS and iPadOS

**Enforcement and device client.**

- `VigilDeviceClient.swift`, `VigilEnrollmentConfig.swift`, `VigilDeviceKey.swift`, `VigilStorage.swift`,
  `VigilEventQueue.swift`, `VigilLists.swift`, `VigilJournal.swift`, `VigilOfflineCodes.swift` and
  `VigilAccessRequests.swift` in `shims/apple/Sources/VigilAppleShims/` implement enrollment,
  policy/blocklist/grant/release sync, signed heartbeats with measured health flags, trusted time
  (`vigil_ffi_resume_clock`, `vigil_ffi_check_clock`, `vigil_ffi_peek_clock`), offline break-glass codes,
  signed access requests and the hash-chained device journal through `vigil-ffi`.
- The device Ed25519 key is generated with CryptoKit and stored in the shared Keychain with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecAttrSynchronizable = false` so the app and its
  extensions can use it after first unlock without ever including it in iCloud or local backups.
- Verified state, signed policy envelopes, verified `lists.blk` files, queued tamper events and the signed journal
  are stored atomically in the shared App Group container (`group.<bundle-id>`), marked excluded from backups.
- `VigilDeviceClient` passes the user and device IDs that it saved at enrollment, and the version and digest of the
  policy in force, to every `vigil_ffi_verify_policy` call, so a policy for another user or device, or an older one,
  is refused also after a restart. `VigilDeviceClientTests` covers each refusal against the real `libvigil_ffi`.
- `VigilPacketTunnelProvider.swift`, `VigilFilterDataProvider.swift` and `VigilDNSProxyProvider.swift` reload the
  shared App Group state through `VigilPolicyStore`, re-verify the policy signature, its user and device, and the rollback floor in Rust
  (`vigil_ffi_verify_policy`), verify `lists.blk` (`vigil_ffi_verify_blocklist_file`) and grants
  (`vigil_ffi_verify_grant`), and fail closed (drop all traffic) whenever state is missing, damaged or unverified.
- `VigilFamilyControlsBridge.swift` applies Screen Time shields, the adult-content filter and app-removal
  prevention. Public callers can only add shields; shields and network-extension configurations are cleared only
  through `VigilDeviceClient` after `vigil_ffi_verify_release` accepts a release co-signed by the pinned key
  holders.
- For supervised devices, `vigil-server` acts as an MDM server. See [server.md](./server.md#apple-mdm).

**Known limits today.**

- The packet tunnel answers blocked DNS queries but still has no code to forward allowed traffic (#572). Until that
  exists, nothing in the app turns on the tunnel or the content filter automatically.
- Enrollment takes a pasted `vigil://enroll?...` link, console `setup.vigil` text or JSON QR payload (or opens
  from a `vigil://` deep link). Live camera QR scanning is not wired yet.
- No curfew is registered. Schedules have to come from a verified policy, and the C ABI cannot derive them yet.
- iOS does not expose whether the device is supervised or under MDM to the app, so `device_owner_or_mdm_active` is
  left out of heartbeats and shows as unknown on the server.
- Nobody has installed or run the app on a real phone yet.
- Usage signals are planned in #33. Whether the strongest mode should require supervision is open in #37.

### Background heartbeats and sleep on iOS

Unlike Linux `systemd` timers or Android exact alarms, iOS does not grant an ordinary app a fixed background
heartbeat interval. The app schedules `BGAppRefreshTask` requests through `BGTaskScheduler` with an
`earliestBeginDate` of at least 15 minutes (or longer when the policy's `heartbeat_interval_sec` asks for less
frequent heartbeats), and iOS decides when to wake the app:

- **While the phone is awake and used regularly:** iOS typically grants background refreshes every 15 minutes to a
  few hours, depending on battery level, thermal state, network connectivity and how often the user opens the app.
- **While the phone is asleep overnight or in Low Power Mode:** iOS aggressively defers `BGAppRefreshTask`. An
  iPhone left unplugged overnight can go 6 to 10+ hours without a single background refresh, and Low Power Mode
  pauses background app refresh altogether until the mode is switched off or the phone is plugged in on Wi-Fi.
- **After the user swipes the app away in the app switcher:** iOS stops delivering `BGAppRefreshTask` wakes until
  the user opens the app again.
- **What `vigil-server` should expect while an iPhone is asleep:** Expect multi-hour silent periods overnight and
  during Low Power Mode. Short dead-man's switch grace windows will fire false missing-device alerts for a sleeping
  iPhone unless the grace window or travel window accommodates overnight sleep. Because iOS cannot execute app code
  while suspended, the on-device journal cannot record `heartbeat_tick` entries during sleep either; once iOS wakes
  the app (or the user opens it) and a heartbeat is acknowledged, the journal backfills only the events and ticks
  recorded while the app actually ran. Continuous heartbeats while locked will require an active network extension
  once #572 carries allowed traffic through the tunnel.

### Asking the ally on iOS

When enrolled, the **Ask** tab (`AskView.swift`, backed by `VigilAccessRequests.swift`) lets the user request a
website (one host or the whole site) or a pause of the filter, for a bounded duration and with a reason, and see
how each request stands. It uses the same Rust FFI functions (`vigil_ffi_prepare_access_request`,
`vigil_ffi_settle_access_request`, `vigil_ffi_show_access_requests`) and `/api/v1/access-requests` wire contract as
[Android](#asking-the-ally-on-android):

- **Asking opens nothing.** A request is shown as approved only once this device has fetched and locally verified
  its moderator-signed grant through `vigil_ffi_verify_grant`. If the server reports `approved` before the grant
  arrives, the screen states that approval is missing and triggers a heartbeat sync.
- **Offline queuing and privacy.** An unsent request stays in `request.json` inside the shared App Group container
  until the server confirms receipt or the user drops it, and retries on reconnect (checking `GET /api/v1/access-requests`
  first after `no_answer` to avoid duplicates). The reason is removed as soon as the server has it or the request is
  dropped, and never enters logs or events.
- **Unknown stays unknown.** When the server cannot be reached or trusted time is tampered, the list is shown as
  unknown rather than empty or approved.

### Offline codes on iOS

When enrolled, the **Offline Code** tab (`OfflineCodeView.swift`, backed by `VigilOfflineCodes.swift`) works
without internet access. It displays a 20-character Crockford Base32 challenge to read or copy for the ally (with a
"New challenge" control that advances the persisted monotonic counter) and verifies the ally's code through
`vigil_ffi_begin_offline_try` and `vigil_ffi_redeem_offline_code`.

- **What a code opens is not a grant.** The active opening is stored under `offline_codes.opening` in the shared
  App Group state, separate from verified grants, and reloaded by `VigilPolicyStore` so network extensions pass
  `offline_opening` to Rust on DNS, SNI and URL checks while heartbeats, events and the journal continue.
- **Rate limit, clock checks and reboot expiry.** Failed tries are persisted before checking each code (5 failed
  tries per hour). Redemption refuses when clock tampering is detected (`vigil_ffi_peek_clock`) or when the OS boot
  session identifier cannot be read (`start_unknown`). On Darwin, boot session identity prefers
  `kern.bootsessionuuid` and falls back to `kern.boottime` inside the iOS sandbox; restarting the device ends any
  active offline pause immediately.
- **Reporting continues.** `OFFLINE_UNLOCK_USED` (`WARN`) is persisted in the shared event queue before the pause
  activates and is delivered on the next heartbeat.

### The iPhone app

`shims/apple/ios/Vigil.xcodeproj` builds the app and four extensions. The project is written by hand, and its folders are
synchronised groups of Xcode 16, so a new Swift file needs no change to it. No project generator is used.

| Part | Bundle ID | What it does today |
| --- | --- | --- |
| App | `com.exokomodo.vigil` | Shows honest unenrolled/enrolled/released status, enrolls from a pasted link, `setup.vigil` text or JSON QR payload (`vigil://` links supported), provides **Status**, **Ask** and **Offline Code** tabs when enrolled, syncs policy/lists/grants/releases, sends signed heartbeats and journal uploads, schedules `BGAppRefreshTask`, and shows measured diagnostics |
| Packet tunnel | `com.exokomodo.vigil.tunnel` | Contains `VigilPacketTunnelProvider`, wired to verify policy and blocklists from the shared App Group container and fail closed without one. Nothing turns it on yet (#572) |
| Content filter | `com.exokomodo.vigil.netext` | Contains `VigilFilterDataProvider`, wired to verify policy and blocklists from the shared App Group container and fail closed without one. Nothing in the app turns it on yet (#572) |
| Activity monitor | `com.exokomodo.vigil.monitor` | Logs that an interval started. Nothing registers one |
| Shield | `com.exokomodo.vigil.shield` | The text over an app or site that Screen Time blocks. Nothing blocks one yet |

- All five may use the app group `group.com.exokomodo.vigil` and the keychain group `com.exokomodo.vigil.shared`. The app
  checks that it can reach both, and writes pinned state, policy, lists, queued events and the journal to the app group
  (excluded from backups) and the Ed25519 device key to the shared keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`)
  only once enrollment begins.
- The app, the packet tunnel and the content filter link `libvigil_ffi.a`. The two Screen Time extensions ask Rust nothing
  yet, so they do not contain it.
- The app shows whether Rust answers, whether it reaches the two shared stores, whether a tunnel or a filter is set up, and
  the Screen Time permission. It asks for no permission on launch. What it cannot read is shown as unknown.
- **Do not install it on a device that has the supervised profile without enrolling first.** The profile names this app
  for its content filter. If iOS starts the filter before a verified policy is stored in the shared App Group container,
  it drops all traffic.
- There is no extension for the DNS proxy. Which of the providers carries the filter is open in #572.

### The iPhone app in the simulator

`make test/e2e/ios` starts the app in a simulator and reads its first screen: that it says it protects nothing, that
Rust answered, and that the app reaches the app group and the keychain group. The simulator cannot say whether a tunnel or
a filter is set up, so the app shows "Unknown" for both there.

The simulator does not show whether:

- a network extension starts, filters or stays under Apple's memory limit;
- Screen Time gives its permission, blocks an app or shows the shield;
- the entitlements are accepted when the app is signed, and whether the extensions then share the storage and the keychain.

Those need a real phone and a paid developer account.

**Build.** `make build/shims/apple/ios` builds everything on a Mac with an Apple chip, Xcode 16 or later, and the Rust
targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`. It needs no signing identity. The [iOS
guide](../ios-hardening.md#3-reproducible-personal-apple-developer-self-signing) says how to sign it for your own phone.

## Browser extension

**Enforcement.** `browser-ext/` is a Manifest V3 extension for Chromium browsers and Firefox.

- `background.ts` checks each top-level navigation, and each address that a page gives itself without loading
  (`history.pushState`). It sends blocked ones to `blocked.html`. It judges nothing before the managed settings are
  read, also after the browser has stopped and restarted it. The source view (`view-source:`), the reader view of
  Firefox (`about:reader`) and the reading mode of Chromium and Brave (`chrome-distiller:`) are judged by the address of
  the page that they show (`page-address.ts`).
- `content.ts` hides page elements that match a list of CSS selectors. It also hides each document, in a
  tab or an embedded frame, until `background.ts` has allowed its address, and shows the block page in its place
  otherwise. Right after the browser starts, that can take a few seconds.
- `policy.ts` reads the managed settings and refuses values of the wrong type. Chromium leaves such a value out before the
  extension can see it.
- `filter.ts` holds the rules: domains, URL paths and search terms. It looks for search terms in the address of every
  site: in parameters with a usual name for a search, or a name that contains `search`, `query` or `keyword`, in the
  path after a part such as `/search/`, and in the same places after a `#`.
- `content.ts` also judges a search that a page does not put in its address. It reads a text field only if the page
  describes it as one for searching, by its type, role, name, label or form. It never reads a password or payment
  field. A form waits for the answer and is not sent without one. A page that searches with a script of its own does
  not wait: the search is judged on Enter and when the user leaves the field, and the block page then replaces the
  page. The words go to `background.ts` in the same browser and are not stored, logged or sent. The block page names
  the blocked term, not the search.
- On the search engines of `media-search.ts`, `content.ts` also judges a search before somebody sends it, by the same
  terms and with the same block page. **The word at the cursor never counts then**, because it may be half typed.
  - **After a pause of one second in typing:** what is before that word, and what is after it. A term counts once
    something other than a letter or a number follows it, such as a space. Typing on cannot make such a search an
    allowed one. A term at the end waits for Enter, as before. What the browser or the page has completed is selected, and
    does not count.
  - **When somebody clicks on a suggestion** and the page puts it in the search box: all of it.
  - **When a page has loaded with a search in its box**, because not every engine has it in the address: all of it.

  This happens in the page of a tab only, and not in frames. Nothing is read early while the page shows a field for a
  password, a payment or a one-time code, on [pages that are never looked at](../local-ai-privacy.md#21-web-pages-that-are-never-looked-at),
  such as web mail, and on `local_ai.excluded_sites` of the signed policy. An ally's approval for the engine keeps it
  open, and typing does not begin the use of one for a single use. It works without the daemon. If the managed settings have the
  keys for it and no signed policy has ever arrived, those sites are not known, and only Enter and the other rules above count.
  Nothing of what is typed is stored, counted, logged or sent, not even its length. As for every blocked search on the two lists
  of `help.ts`, `moments.ts` keeps the time of the block.
- `media-search.ts` holds the addresses of image and video search for Google, DuckDuckGo, Bing, Brave Search, Yahoo,
  Yandex, Startpage and Ecosia. `block_image_search` and `block_video_search` block them, each if the managed
  settings or the [signed policy](./protocol.md#image-and-video-search) turn it on. Both are off otherwise. With
  image search blocked, `pictures.css` also hides the pictures among ordinary results, harmless ones included. For
  Google, Bing and Yandex that is below `/search`, and for the others on every page of the engine.
- `media-results.ts` recognises an image search on any other site, while image search is blocked. The page has to show a
  search, in its address or in a search box, and at least 10 pictures from at least 6 other websites, which are half of
  its pictures or more. Then `pictures.css` hides the pictures, and the page itself stays. `content.ts` finds the website
  of a picture in its link, in a caption that is the name of a website, or in its own address. Icons do not count. Only
  the names of those websites and the address of the page go to `background.ts` in the same browser, and nothing of
  that is stored, logged or sent. An ally can allow the site for a time.
- While video search is blocked, `media-results.ts` recognises that in the same way. The page has to show a search and at
  least 5 videos that are on other websites, which are half of its videos or more. One website may have them all. A
  picture counts as a video if a running time such as 3:05 is on it, and it is elsewhere if its link or its caption says
  so. Then `pictures.css` hides the pictures and the video players in frames, and the page itself stays.
- `help.ts` holds the places to get help that `blocked.html` shows when a search matched the gambling, the alcohol or
  the explicit list, or when a page labels itself as adult. They are among the `help_sites` in `data/list-sources.toml`.
- `content.ts` looks for the label with which a page says that it is for adults: `<meta name="rating">` with `adult` or
  with the RTA label, the two forms that
  [Google reads](https://developers.google.com/search/docs/specialty/explicit/guidelines). It looks in the head only,
  until the page has loaded, and tells `background.ts` only that there is a label. `adult-label.ts` decides: the page is
  blocked wherever the list of explicit search words is on, which is the default. Pages of `domains_allow`, of an ally's
  exception and of the `help_sites` stay open. The ally hears of it only if [the signed policy asks for
  that](#findings-of-the-browser-extension).
  A label that is only in the HTTP header `Rating` is not seen. Reading it would take access to the headers of every
  request, or one more look into the browser's cache for every page, which
  [misses some pages](https://github.com/exokomodo/vigil/issues/492). In a small sample, 1 of 20 adult front pages had
  the label only there.
- `reason.ts` holds why a page is blocked, what to do about it and the rule in words. The block page says why first. It
  names no exception where none can help: for a part or a step of another website, with damaged settings, and while the
  daemon does not answer.
- **In an embedded frame**, the block page says that Vigil blocked this part of the page, why, and which website it was. It has no "Go back" there, because
  that would take the whole tab out of the page around the frame. For the searches of `kind-words.ts` it keeps the kind
  words, the message to copy and the places to get help.
- **The look** of the block page and of the notice about hidden pictures is that of the console, in light and dark. If Vigil itself is not working, because
  the daemon does not answer or the list or the settings are missing, the reason stands in a yellow box.
- `kind-words.ts` holds the words of the block page for searches on the lists of `help.ts`, and for a page that labels itself as
  adult. Such a page says why it stays closed, and has the message to copy and the places to get help. Unless the signed
  policy sets [`adult_pages`](./protocol.md#prompts-on-a-blocked-page), it always has the same words, because it does
  not count towards the prompts below, and it has no button to [ask the ally](#asking-the-ally-from-the-block-page). With it, such a page
  that fills its tab counts like a search, and has words about a page for each prompt and the button. In a frame it looks like any other
  blocked part of a page, and never counts.
  The signed policy can choose `direct` words instead of these. The page then has the title, the reason and the details of every other
  block page, and the prompts do the same as with kind words: the wait, the message first, and the button. Neither opens anything, and
  both are reported alike.
  For a search, the rule that matched is under "Details", and the page offers a message to copy to the clipboard. The page has four prompts, one for each such search
  within 30 minutes: a pause, a wait of one minute, the message to somebody they trust, and plain words that the
  search stays closed. The fourth stays, and after 30 minutes without such a search the first is next. An ally can set the prompts, the
  30 minutes and the wait in the [signed policy](./protocol.md#prompts-on-a-blocked-page), which `interrupts.ts` reads. The
  search stays blocked either way, also after the wait, and every prompt has the places to get help and, outside a frame, "Go back". For that,
  `moments.ts` keeps in local storage when the last such search was and how many there were, up to four, without the search or
  the website. It deletes that after those 30 minutes, or as long as the ally set, which is a day at most, or when the
  browser starts next. What is blocked within 10 seconds of the last one counts
  as the same search. If that cannot be read or saved, the page has the first prompt. What of that is
  reported, and when, is under [Findings of the browser extension](#findings-of-the-browser-extension).
  The page can also [ask the ally to get in touch](#asking-the-ally-from-the-block-page).
- "Go back" on the block page opens the page that the tab showed before, or a new tab if that was no web page. The history
  of the tab would often lead to the blocked page again. For that, `background.ts` keeps the addresses of the last two
  pages in each tab in the session storage of the extension, which is in memory only, until the tab is closed. An address
  that is blocked is not kept, also when that shows only after a redirect or in the label of the page. A page that comes
  back this way is loaded again.
- `daemon-link.ts` gets an ally's grants and the signed policy from the daemon, if the managed settings have the
  public keys of the ally and the server (`ally_public_key`, `server_public_key`) and the `device_id`. The browser
  starts `vigil-browser-helper` for that. `grants.ts` checks each signature, and the time that the server signed.
  `allow_domain` opens a site with its paths, searches and pictures, and `pause_filtering` opens everything. Grants
  are never stored, and none counts when the daemon is gone, when the last signed time is over an hour old, or when
  the clock of the computer is more than 5 minutes off. Of the policy it applies the [search words and
  addresses](#search-words-and-addresses-from-the-signed-policy), the two switches for image and video search and the prompts
  of the block page, and [blocks unlisted sites](#unlisted-sites-in-the-browser). It stores that with the
  version, so it stays when the daemon is gone and when the policy has expired. Only a higher version for the same user replaces them. That is the `user_id` of the
  managed settings, or without one the user of the first policy that arrived. The daemon leaves out a policy that
  takes more than 500,000 bytes in the message, and logs that. The extension then keeps the rules it had.
- `usage.ts` adds up the time that the active tab of a focused window had the user, per registrable domain and
  local hour, in the record shape of `crates/vigil-core/src/usage.rs`. `background.ts` takes a checkpoint when the
  tab, the window focus or the idle state changes, and once a minute. While Firefox has the background script stopped and
  the user is away, only that minute, the tab or the focus tells that the user is back. A longer gap between
  checkpoints counts for nothing, so a closed browser or a sleeping computer adds no time. Banking, health and password manager sites are
  kept by category only, and so are all `help_sites`. Those with a country ending such as `.org.uk` count as browser
  time without a site, like every site with one. The records stay in local storage.

This is the one client that does not call Rust. `filter.ts` reimplements the logic of
`crates/vigil-core/src/url_filter.rs`, `usage.ts` reimplements `RegistrableDomain::from_host`, and `grants.ts`
reimplements `verify_grant`, `verify_policy_with_unlisted_sites` and `verify_server_time`, and `interrupts.ts` reads the
prompts of a policy like `crates/vigil-core/src/interrupts.rs`, so a change to one needs the same change in the other.

**Known limits today.**

- Settings come from managed browser storage (`managed_schema.json`), and nobody signs those. The switches for image and
  video search, the search words and addresses and the rule about unlisted sites come from the signed policy too, on Linux.
  The prompts of the block page come only from there. The extension does not contact the server. The names of websites, and the time on each,
  never leave the browser (#32) until usage is encrypted so that the operator cannot read it (#38). The Linux daemon
  learns only whether the user looks at the browser, and what the website is for by `data/site-categories.toml`, such as
  video. It counts time in the browser for that category, `browsers` if the website is not in the list. A limit
  counts that time if it [includes websites](./protocol.md#app-limits).
- Search engines that `media-search.ts` does not have are judged on submit, on Enter and when the field is left, and not
  while somebody types. An engine gets each letter as it is typed, for its suggestions, before anything is judged. The
  extension cannot see the address bar of the browser: a search from there is judged by its address. Judging while typing was tried
  with pages made for the tests, in Chromium and Firefox, and not with the real engines.
- Without managed settings it blocks every page if an administrator's policy installed it (`installType` is `admin`), and
  the block page says that the settings are missing or damaged. Chromium hands over the settings a few seconds after it
  starts, so pages can stay hidden for up to 10 seconds before that. Installed in any other way, such as by hand, the
  extension falls back to a few built-in path rules and search terms.
- While the settings are missing or cannot be read, the `help_sites` stay open, under the built-in rules, and the block page
  links to one of them. It goes on looking for the settings, and the block ends when they arrive.
- An exception that a moderator approves reaches it only after a
  [setup by hand](../linux-hardening.md#exceptions-in-the-browser-extension) for each browser, on Linux. The files of
  `print-extension-setup` were tried with Chromium 159, Brave 1.101, Firefox 162 and the
  [ten browsers below](#browsers-without-the-extension), not with Chrome or Edge. Some browsers
  [share a file](../linux-hardening.md#exceptions-in-the-browser-extension). A page
  that is open when a grant ends stays until it is loaded again or changes its address.
- A page without a label is not recognised as adult by this rule, and labelling is up to each website. On 2026-12-26 the
  front pages of 23 well-known adult websites were requested, without a browser. Of the 20 that answered with a page, 17
  were labelled: 16 in the head, and one only in an HTTP header, which the extension does not see. None of 57 well-known
  other websites and none of 27 places to get help was. Pages behind a sign-in or an age check were not looked at.
- The words of the block page are in English only. Nobody who has been through such a moment has read them yet.
- When it blocks one of the search engines above, the block page names those of DuckDuckGo, Google and Bing that its
  own settings leave open. It does not know what the policy blocks on the network.
- An engine may change its addresses. The switches of the signed policy reach only an extension that is
  [connected](../linux-hardening.md#exceptions-in-the-browser-extension) to the Linux daemon, from the first time that
  the daemon hands them over. No other client applies them. Startpage may leave the kind of search out of its address,
  and then only the pictures are hidden. Pictures that a style sheet draws, or that are in a shadow root or an
  embedded frame of another website, are not hidden. With only video search blocked, ordinary results still show
  videos.
- A search is missed if the page does not describe its field as one for searching, if the field is in a shadow root
  and the search starts with a button, or if the address uses a name that is not listed. Terms match whole
  words. In Chinese and Japanese, which have no spaces, a term also counts inside a longer text, but not inside a
  longer word in Katakana. Thai, Lao, Khmer and Burmese have no spaces either and are not covered. The explicit list
  has English, Spanish, Portuguese, French, German, Italian, Polish, Russian, Arabic, Chinese and Japanese terms, and
  few besides the English ones. No native speaker has checked the others.
- The search terms are tested with innocent searches about health, sex education, the law and getting help
  (`crates/vigil-core/testdata/explicit_searches.json`). Nobody has measured how often they block something harmless
  on real sites. "Porn addiction" and "safe sex videos" are known to be blocked.
- An image or video search on an unknown site is recognised only if the page says where its pictures or videos come
  from, and not in a shadow root. Its pictures can show for a moment before they are hidden, and they stay hidden until
  the page is loaded again. The ally is not told that an unknown search site was used (#280).
- A search page that is built like an image or video search is treated as one, such as a site that collects pictures from
  many museums or blogs. On 2026-12-26 both rules were tried in Chromium on 69 pages of shops, newspapers, video sites,
  photo libraries, forums and others, 58 of them with 5 pictures or more. The rule for videos hid nothing on any of them.
  The rule for pictures hid those of one: the search of a forum whose posts link to pictures on many websites. Many
  other sites turned the automated browser away, so they are not measured.
- When the managed settings cannot be read, or Firefox passes on one of the wrong type, it blocks every page.
- In Chromium, one setting of the wrong type beside others that are right is ignored, and nothing reports it. The other
  settings apply. Only when no setting is left does the extension block every page.
- It does not read the text of pages or look at their pictures. That is planned in #55.

### Search words and addresses from the signed policy

An extension that is connected to the Linux daemon follows the section `keywords` of the policy. `url_path_deny` has parts of
addresses, and `search_query_deny_lists` names lists of `data/explicit-terms.toml`. No other client follows it. Without the
connection, only the managed settings count.

- **Blocked if either blocks it.** The signed policy adds to `url_path_deny` and `search_query_deny_lists` of the managed settings and
  takes nothing away, so connecting the daemon never opens a page. When an ally takes a rule out of the policy, it goes on
  wherever the managed settings have it. The explicit list is on there unless somebody set other lists.
- **The explicit list also blocks pages that label themselves as adult**, as in the managed settings. `domains_allow` of the managed
  settings keeps the pages of a site open, wherever the list comes from.
- **The extension checks the signature, the user, the device and the version** (`grants.ts`, `daemon-link.ts`). A policy that fails
  one of these changes nothing. The last good one stays when the daemon is gone and after a restart of the browser.
- **A list that the extension does not have** blocks nothing, as in the managed settings, and the other rules still count. The
  extension writes that to its console, and does not say that it [reports everything](#findings-of-the-browser-extension). The list of
  changes for the ally calls such a list unclear.
- **Grants** open these pages as they open others: a site with its searches and addresses, or everything during a pause.
- **Before the first policy** has arrived, a page waits up to 2 seconds for the daemon. A page that is open when a rule arrives stays
  until it is loaded again or changes its address.
- `withSigned` in `policy.ts` puts both together. `url_paths.json` and `search_addresses.json` in `crates/vigil-core/testdata/` hold
  the extension and `url_filter.rs` to the same answers.

### Findings of the browser extension

If the signed policy has `local_ai.enabled`, the ally hears of two things that the extension recognises. They go through the
Linux daemon as [content findings](./protocol.md#content-findings). Without that switch nothing is kept or sent.

| What | `category` | `surface` |
| --- | --- | --- |
| A search with a term of the explicit list | `adult` | `search` |
| A search with a term of the bypass list | `proxy-bypass` | `search` |
| A page that labels itself as adult | `adult` | `page` |

- **What is in one:** those two values, the time, the kind of system, and `block` as the action. `confidence_percent` is 100,
  because the term or the label was there. It never has the words, the term that matched, the address, the website, or a text,
  picture or hash of the page. `findings.ts` has no field for them. The daemon reads only the fields it knows, so
  the name of a site that an extension sends anyway is dropped (`browser_findings.rs`).
- **What is not reported:** searches on the gambling and alcohol lists and an ally's own terms, because findings have no category
  for them. Blocked sites, image search and video search. Anything on sensitive or help sites ([help, health, finance,
  password managers, home network and internal browser pages](../local-ai-privacy.md#21-web-pages-that-are-never-looked-at)).
  Explicit blocked searches and adult-labelled pages on `local_ai.excluded_sites` or messaging domains are still reported as
  labels only (without the URL, domain, search query or page text). What a frame holds is not reported, because a page can
  embed one where nobody sees it.
- **A pause does not stop it.** What opens because of one is reported with the action `none`. What an ally approved with a grant for
  the site is not reported.
- **How many:** the same category, surface and action count once a minute. The extension and the daemon both see to that.
- **Nothing is lost silently.** The extension holds up to 100 findings in its local storage while no daemon takes them, with the kind
  and the time only, and hands them over with their age. The daemon works out the time from its own trusted clock, takes an age of
  up to 30 days, and saves each finding in [its queue](./protocol.md#unacknowledged-events) until the server has it. If the extension
  could not hold or save one, it says that it does not report, and so does the daemon if it cannot read one. The ally then
  sees [`failed`](./protocol.md#health-flags). A finding that is on its way when the browser or the daemon is killed can be lost.
- **A browser says that it reports** only if its managed settings or the signed policy have the explicit list on, because it
  recognises nothing without it, only if it has every list that the signed policy names, and only if it knows which sites the
  policy leaves out.
- **The person knows.** The block page says whether the ally hears of the block and what they see. The console shows both of
  them [whether the rules ask for this](./server.md#sites-left-out-of-content-analysis) and all that is sent.
- **Old and new versions work together.** The daemon says `reads_findings`, and the extension sends nothing about findings to one
  that does not. An older extension says nothing about them, so the state is `failed` while the policy asks for them.
- **Known limits.** Any program on the computer can send the daemon findings that are made up. A page can lead a tab to a
  search or to another page, so a finding does not prove that the person wanted it.

### Asking the ally from the block page

The block page for searches on the explicit, gambling and alcohol lists has the button "Ask my ally to get in touch", and so does
the one for a page that labels itself as adult where the signed policy sets `adult_pages`, where the
extension is connected to a Linux daemon that [can send that](./protocol.md#asking-an-ally-to-get-in-touch). `ask-ally.ts`
holds its words. Without such a daemon there is no button, and the message to copy stays.

- **Only a press sends it.** A blocked search does not send it. It can be [reported as a finding](#findings-of-the-browser-extension),
  if the policy asks for that. When the page opens, it only asks the daemon what became of the
  last request, and that stays on the computer.
- **What the allies learn** is that the person wants to talk, when they asked, and that a device sent it. It is a check-in with
  the mood `tempted` and a fixed sentence. The extension hands the daemon the word `ask` and nothing else: not the search, not
  the site, and not that there was a search. The page says this before the press, and that every ally in Vigil gets it.
- **The page says what is known.** "Your request was sent" stands there only once the server has it, and never that somebody read
  it. If the server cannot be reached, the page says that the request goes out later and that the ally does not know yet. If
  the daemon was asked and gave no answer in 20 seconds, or the connection ended, it says that nobody knows whether it
  worked. It then asks once more what became of it.
- **Who can ask.** Only the block page itself, in a page that fills its tab, and only while the last thing in that tab was such
  a blocked search, or such a page. `background.ts` remembers that beside the addresses for "Go back", in memory only. A website can open the
  block page too, and gets one without the button. A press that a script made does not count.
- **After a restart of the browser** a block page that it opens again has no button, because the browser forgot that.
- **People who share an account** of the computer see each other's last request, with its time. The daemon knows accounts, not
  people.
- **If the daemon goes away** while the page is open, the button stays, and a press says that Vigil cannot ask right now.

### Asking the ally for a site

The block page for a site that nobody listed has a field for a reason and the button "Ask for this site", where the
extension is connected to a Linux daemon that [can send that](./protocol.md#asking-an-ally-for-a-site-from-the-browser).
`ask-site.ts` holds its words, and `site_requests.rs` and `agent/ask_site.rs` in the daemon keep and send the request.
Without such a daemon the page says how to ask the ally in another way, as before.

- **Who can ask.** Only the account in `--learning-account` or `VIGIL_LEARNING_ACCOUNT`, or without either the one in
  `--usage-account`. The daemon asks the operating system which account is at the other end of the socket. If none is
  named, nobody has the button.
- **Any program of that account can ask too**, not only the browser. It can ask only for a site that is blocked for
  being unlisted, 10 times an hour, and the ally still decides.
- **Only a press sends it**, on the block page itself, in a page that fills its tab. The page does not say which site it
  means. `background.ts` takes the one that was blocked last in that tab, and only while nothing else opened there. It
  keeps a digest of the address of the block page for that, in memory only. A website can open the block page with any
  address, and gets one without the button. A press that a script made does not count.
- **What the allies learn** is the name of the site, the reason, the time and the device, as with a request from the
  console. The address of the page and the search do not leave the browser. The page says so before the press, and that
  whoever runs the server can read the request.
- **A request opens nothing**, and the page says so. There is no button for a site on a deny list or in a denied
  category, for a part of other sites, or while Vigil did not say whether the site may open.
- **The page says what is known.** "Your request was sent" stands there only once the server has it. Without a server
  the page says that the request goes out later and that the ally does not know yet. If the daemon gave no answer, it
  says that nobody knows whether it worked.
- **The page says what the ally answered**, once the server has the request: that nobody answered yet, that they
  approved it, that they said no, that nobody answered in time, that an approval is over, or that Vigil cannot tell
  right now. It looks again 2 seconds after a press, then every 30 seconds while the answer may change, and on a press of
  "Check again". Browsers do that less often in a tab that is not in view. The ally gives no reason for a refusal that
  the page could show.
- **An approval counts only with the signed grant.** The daemon says "approved" only once it has verified the grant of
  the ally. Until then the page says that the approval has not reached the computer yet, and the site stays blocked.
  "Open the site" appears with that answer, and `background.ts` opens the site only if the extension has verified a
  grant that opens the host now as well. It opens the start page of the site, at the scheme of the page that was
  blocked if it still knows that, in memory only, and otherwise at `https`. Older daemons do not say what the ally
  answered, and the page then says that it cannot tell. Once an approval has arrived, the site opens as before.
- **What stays on the computer.** The daemon forgets the reason when the server has taken or refused the request, and
  the site a day after it was asked for, at the next heartbeat that the server acknowledges. Neither goes into the log,
  an event or a heartbeat.
- **After a restart of the browser** a block page that it opens again has no button. Opening the site again brings it
  back.

### Managed policies on Linux

`vigil-daemon print-templates` prints a policy for each browser. The Chromium browsers share one base in
`crates/vigil-daemon/templates/`, and `CHROMIUM_BROWSERS` in `templates.rs` holds what differs. The base turns off
DNS over HTTPS, the built-in DNS client, proxies, and private and guest windows, and turns on SafeSearch for Google and the
restricted mode of YouTube. The Debian,
Arch Linux and Fedora packages install the files. They do not install the extension (#202).

The files say nothing about the search engine of the address bar unless `--search-engine duckduckgo` or
`--search-engine google` is given. Chromium 159 then used that engine and let no other be chosen. Firefox 162
started with it, and lets the user choose another. The option was not tried with the other browsers.

Firefox and the browsers built on it share one policy too, and `FIREFOX_BROWSERS` holds where each reads it. It turns
off DNS over HTTPS, proxies, the built-in VPN and private windows, and add-ons cannot set a proxy in Firefox 153 and
later. It replaces a policy file that came with the browser. In
LibreWolf that one also installs an ad blocker.

These Chromium browsers were tried by hand, headless, with their packages for Linux. Each read only the directory
listed, and the extension passed the checks of page loads, changed addresses, frames, searches and a stopped service
worker, except where the table says otherwise.

| Browser | Version tried | Directory | Added to the base | Not covered |
| --- | --- | --- | --- | --- |
| Brave | 1.101.68 | `/etc/brave/policies/managed` | Tor windows and VPN off | |
| Edge | 159.0.4402.72 | `/etc/opt/edge/policies/managed` | SafeSearch for Bing | No policy for its built-in VPN was found. Microsoft says that managed devices do not have it, and Edge calls itself managed with these settings. The VPN was not tried |
| Vivaldi | 8.3.4191.64 | `/etc/vivaldi/policies/managed` | VPN off | |
| Opera | 142.0.6098.63 | `/etc/opt/opera/policies/managed` | | Its built-in VPN, which works with these settings. No policy for it was found, so Opera is [reported as not covered](#browsers-that-are-not-covered). It has no page that lists policies. Of the policies, only DNS over HTTPS and the one against proxies were seen to apply |
| Whale | 5.41.429.7 | `/etc/opt/whale/policies/managed` | | A stopped service worker was not checked, because the test could not stop it. The check of a frame that changes its address ran with `--site-per-process`, because the test cannot reach the frame without it |
| Helium | 0.23.4.1 | `/etc/chromium/policies/managed` | | |
| Thorium | 138.0.7204.303 | `/etc/chromium/policies/managed` | | |
| Ungoogled Chromium | 159.0.8154.112 | `/etc/chromium/policies/managed` | | |

**Proxies.** Each browser was started with our file and without it, and opened a page of a local server while a proxy was
set. Without the file, the page came through the proxy. With it, the page came directly.

| Browsers | How the proxy was set |
| --- | --- |
| Chromium 159.0.8154.112 and the eight in the table | On the command line, in the environment, and by an extension with `chrome.proxy.settings`, as a fixed server and as a script |
| Firefox 162.0.2, LibreWolf 162.0.1, Zen 1.28b, Waterfox 6.7.10, Floorp 12.21.6 | In the profile |

**Add-ons that need the permission `proxy`.** On 2026-12-26, FoxyProxy was installed in Firefox 162.0.2, LibreWolf 162.0.1,
Zen 1.28b, Waterfox 6.7.10 and Floorp 12.21.6, and then the browser started with our file. Each turned it off,
refused another add-on with that permission, and ran add-ons without it, Vigil's among them. FoxyProxy stayed off when the file was
taken away again. An add-on that asks for the permission later was not tried, nor a version before 153, which does not
have the setting.

**Tor and VPN.** Tried with a window on a hidden desktop, with the file and without it:

- **Brave:** without the file, `brave --tor` opened a window that loaded a page through Tor. With it, the settings and the
  list of shortcuts no longer mention Tor, and `brave --tor` opened no window: the browser that was running crashed, and no
  Tor process started. The main menu was not looked at.
- **Brave's VPN** was in neither the toolbar, the settings nor the shortcuts, even without the file. So this says nothing about
  the policy against it.
- **Vivaldi:** the button of its VPN is in the toolbar without the file and gone with it. Connecting needs an account and
  was not tried.

**Time per website.** With the extension, every browser named above kept the time of two test websites, headless. One
that was open for 12 seconds got 7 to 12, and one that was open for 6 seconds got 6. In the first of two runs, Helium
counted most of that as browser time without a website. Why was not looked into. The extension also told a stand-in
for `vigil-browser-helper` that the user looks at the browser. The test wrote the files for the extension itself.

What the vendors' own documentation says about Linux, as of 2026-12-26:

| Browser | Directory | Policies |
| --- | --- | --- |
| Brave | [`/etc/brave/policies/managed/`](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy) | Every policy of Chromium, and `TorDisabled` and `BraveVPNDisabled` |
| Edge | Unknown. [The list of policies](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies) names Windows, macOS and Android only | The same list has those in the file, not for Linux. [The VPN](https://support.microsoft.com/en-us/edge/use-the-microsoft-edge-secure-network-to-protect-your-browsing) is not available on managed devices |
| Vivaldi | Unknown. [Its page](https://help.vivaldi.com/developers/enterprise/vivaldi-enterprise/) names a template for Linux, but no directory | Most policies of Chromium, and [`VivaldiVPNEnabled`](https://vivaldi.com/blog/desktop/desktop-snapshots/summer-fixes-vivaldi-browser-snapshot-4106-4/) |
| Opera | Unknown. No page about policies was found | Unknown |

Where that says unknown, the directory is known only from trying it, and a new version of the browser may change it.

Firefox 162.0.2, LibreWolf 162.0.1, Zen 1.28b, Waterfox 6.7.10 and Floorp 12.21.6 were tried the same way, without the
extension. Each read only `/etc/<name>/policies/policies.json`, locked DNS over HTTPS and its VPN off, and had no private
windows.

**Lookups at the start.** Some browsers look up a name of an encrypted DNS service by themselves when they start. Vigil
blocks and reports these names, so the ally would hear of a bypass that nobody tried. On 2026-12-28 each browser was started
headless with a new profile for 20 seconds, on a network of its own where every name led to a local server.

| Browser | With the file from before | With the file of today |
| --- | --- | --- |
| Firefox 162.0.2, Zen 1.28b, Floorp 12.21.6 | `cloudflare-dns.com`, for the check of the connection | No such name |
| Waterfox 6.7.10 | `dooh.cloudflare-dns.com`, for settings of its DNS over HTTPS, although that is off | No such name |
| LibreWolf 162.0.1 | No such name | No such name |
| Chromium and Chrome 159.0.8154.112, Brave 1.101.68, Edge 159.0.4402.72, Vivaldi 8.3.4191.64, Opera 142.0.6098.63 | No such name | The file did not change |

Whale, Helium, Thorium, Ungoogled Chromium and the Flatpak packages were not looked at. What a browser looks up later, or with
an older profile, was not looked at either.

These cannot be covered by a policy:

| Browser | Version tried | Why |
| --- | --- | --- |
| Tor Browser, Mullvad Browser | 16.0.4 | They ignore managed policies |
| Yandex Browser | 26.12.1.2530 | It reads `/etc/opt/yandex/browser/policies/managed` but ignores the policy that turns DNS over HTTPS off |

#### Flatpak packages

Tried on 2026-12-26 with packages from Flathub, installed for everyone, on `x86_64` with Flatpak 1.18.6. Each browser
was started headless, without our files, with them in the directories of `/etc` above, and with two files in Flatpak's directory for
administrators. Only the setting against proxies was checked, with a proxy set on the command line or in the profile.

| Package | Version | Reads our file in |
| --- | --- | --- |
| `org.chromium.Chromium` | 159.0.8154.112 | `/var/lib/flatpak/extension/org.chromium.Chromium.Policy.vigil/<architecture>/1/policies/managed/` |
| `org.mozilla.firefox` | 162.0.2 | `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/<architecture>/stable/policies/` |
| `com.brave.Browser` | 1.101.68 | `/etc/brave` |
| `com.google.Chrome`, `com.google.ChromeDev` | 159.0.8154.112, 162.0.8222.0 | `/etc/opt/chrome` |
| `com.microsoft.Edge` | 159.0.4402.72 | `/etc/opt/edge` |
| `com.opera.Opera` | 142.0.6098.63 | `/etc/opt/opera` |
| `one.ablaze.floorp`, `app.zen_browser.zen` | 12.21.6, 1.28b | Not `/etc`. Flatpak's directory, under their own names, where Vigil puts nothing |
| `com.vivaldi.Vivaldi`, `ru.yandex.Browser`, `io.gitlab.librewolf-community` | 8.3.4191.64, 26.11.1.1111, 162.0.1 | None of these places |
| `net.waterfox.waterfox` | 6.7.10 | Unknown for `/etc`, where the trial did not finish. Its package has no directory for administrators |
| `org.ecosia.Browser` | 156.2.8078.10 | Unknown. It opened no page of the test |
| `io.github.ungoogled_software.ungoogled_chromium` | 159.0.8154.112 | Unknown. It did not start headless. Its package has an extension point like that of Chromium |

- **Vigil installs the first two files**, for `x86_64` and `aarch64`. `aarch64` was not tried.
- **The extension** ran in the packages of Chromium and Firefox, loaded by the test. It took its settings from policies
  in the same two directories and talked to a stand-in for the helper that the test had put where the package can see it.
  The real helper in `/usr/libexec` and the daemon's socket in `/run/vigil` are not visible in a package, so the extension cannot
  connect. The extension was not tried in the other packages.
- **So every Flatpak package is reported** as not covered, also with the settings in place.

**Not tried:** Chrome from its maker, which was only tried as a Flatpak package, Snap packages, which need the `snapd` service, and Flatpak
packages that are not in the table. [Which browsers a device reports](#browsers-that-are-not-covered) is below.

### Browsers that are not covered

`crates/vigil-daemon/src/browsers.rs` looks for the browsers in `KNOWN_BROWSERS` (`crates/vigil-core/src/known_browsers.rs`) every 15 seconds and compares the
settings that each one reads with the templates. A setting has to be right in every file of a Chromium browser that has
it. Added settings and the strict form of YouTube's restricted mode are fine.

- **What is reported:** the names of the known browsers that are not covered, and why, and of those that no longer are a
  problem. Once when that changes, and once
  at the start, so that "no problem" differs from "never looked". A problem alerts the ally as `WARN`. It is a notice:
  it does not count against the streak or the score. Whether such a browser also closes is up to the signed rules. The
  [`strict` starter profile](#browsers-that-strict-rules-close) closes those that Vigil has no settings for.
- **What is not:** any other program, a browser that was covered all along, websites, or how a browser is used.
- **Where it looks:** `/usr/bin`, `/usr/local/bin`, and the Snap and Flatpak packages installed for everyone. It does not
  look in home directories, and it does not know a browser that is not in the list, such as a beta build of any but
  Chrome.
- **Opera** is reported as `not_supported` even with its settings in place, because they do not turn off its
  built-in VPN. That was tried with Opera 142.0.6098.63, with and without the settings.
- **Snap and Flatpak packages** are reported as `unverified_package`, even if the settings that they read are in place. For the
  Flatpak packages of Chromium and Firefox, a missing or changed [file of their own](#flatpak-packages) is reported as
  such instead. No file is compared for the other packages.
- **An old Firefox**, or an old browser built on it, does not know all of the settings and is reported as `version_too_old`. The
  oldest version that will do is `OLDEST_FIREFOX` in `crates/vigil-daemon/src/templates.rs`. The daemon reads the version of
  Firefox that the browser is built on from `platform.ini` in its package and never starts the browser. It finds the package through the link or
  the script in `/usr/bin` or `/usr/local/bin`, or in the usual directories. A version that cannot be read, such as that of a
  browser behind a link into a home directory, is `unknown`. A problem with the settings is reported first. On 2026-12-26 it found the version in the packages of Debian, Fedora,
  openSUSE, Mozilla and LibreWolf, and in the archives of Zen, Waterfox and Floorp, set up as in the AUR. The package of Arch was tried only as a copy of its script in a test. Versions of the
  browsers built on Chromium, and of Snap and Flatpak packages, are not looked at.
- **A check that fails** twice in a row is reported as `unknown`. If a directory of programs cannot be read, that is every
  browser in the list.
- **What "covered" does not mean:** the extension is there. That is checked only where an administrator
  [connected it](../linux-hardening.md#exceptions-in-the-browser-extension), as described below. A device without that
  says that it does not look (#202).

The user and the ally see the same latest report in the console, and the user also sees how to fix each problem. The
ally's list of events has the earlier reports too.

### Browsers that strict rules close

New rules from the `strict` starter profile name the browsers that Vigil has no settings for in `apps.deny`, and
[close them](#denied-apps-on-linux): Ecosia, Epiphany (GNOME Web), Falkon, FireDragon, Konqueror, Mullvad Browser, Pale Moon,
qutebrowser, SeaMonkey, Tor Browser and Yandex Browser. The ally hears of it as for any denied app. The daemon has no rule of its own
for browsers: it does what was signed. `standard` and `focus` name none, so there these browsers are only reported.

- **One list.** `KNOWN_BROWSERS` says which browsers are known, and which have settings. The profile, `vigilctl init-policy` and the page for
  the first rules take the names from it, and a test compares `data/profiles/strict.toml`. So a browser that is added there
  without settings is closed by new `strict` rules too.
- **Rules that were signed before do not change**, also not when they are [renewed](./server.md#page-for-the-first-rules). To add
  the browsers to them, name them with `vigilctl block --app`.
- **To keep one open**, take its names out of `apps.deny` before signing. A grant for the app opens it for a while.
- **By which names.** The rules have the names of the program, the Flatpak ID and, where it differs, the name of the process or the class
  of the window. They were looked up in the packages in December 2026, and no browser of the list was started for this.
  [How the daemon knows an app](#names-of-apps-on-linux) is the same on X11, Hyprland, sway, KDE Plasma and GNOME.
- **Only the window of Tor Browser and of Ecosia outside Flatpak is asked to close**, because their processes have names like those of Firefox
  and Chrome, which must stay open. If the window stays, the ally hears that it was not closed. In a Flatpak package the ID decides.
- **What stays open:** a browser that is not in the list, or that runs under a name which is not in the rules, and that can
  depend on the package it comes from; Opera, whose settings help but do not cover
  it; and a browser that has settings which are missing or changed, that is too old, or that is a Snap or Flatpak package. Vigil
  reports the browsers of the list where it [finds them](#browsers-that-are-not-covered), and says nothing about others.
- **Phones** skip these names. No Android app has one, so a phone does not report that it could not block them. macOS and Windows close
  nothing.

### Browsers without the extension

Once `VIGIL_BROWSER_SOCKET` is set, `crates/vigil-daemon/src/extension_watch.rs` also looks at whether the browsers
that `print-extension-setup` knows run with the extension. Every 15 seconds it reads the names and parents of the running
processes, and nothing else about them. A connection of `vigil-browser-helper` belongs to the browser process that
started it.

- **Missing:** a browser process ran for five minutes without a connection. That alerts the ally as the problem
  `extension_missing`, also
  when the browser has another problem already. It lasts until the browser runs with the extension. Closing the browser does not end it.
- **Connected:** every process of that browser had a connection when it ran last. That is a
  sign and not proof.
- **Not seen:** the browser has not run for long enough since the daemon began to look. The console calls that
  unknown.
- **What "missing" does not say:** why. The extension can be off or not set up, and the daemon can have failed to open
  its socket.
- **Not looked at:** other browsers, and which profile of a browser has the extension.
- **Names that two browsers share:** the archive of Ungoogled Chromium runs as `chrome`, like Chrome, and packages of it can
  run as `chromium`. Such a process counts for both browsers if both are installed, so one can be reported for the other.
- A browser that a program starts for its own tests counts too.

On 2026-12-26 these ten were tried headless with the real daemon, the real helper and the files of
`print-extension-setup`, all at the same time. The daemon counted each as connected: Vivaldi 8.3.4191.64,
Opera 142.0.6098.63, Whale 5.41.429.7, Helium 0.23.4.1, Ungoogled Chromium 159.0.8154.112, Thorium 138.0.7204.303,
LibreWolf 162.0.1, Zen 1.28b, Waterfox 6.7.10 and Floorp 12.21.6. Another run
left out the file that names the helper for Thorium and the one for Whale. After five minutes Thorium was missing the
extension, and the others still had it. Whale did too, because without a file of its own it reads the one in
`/etc/opt/chrome`.

**Build.** Browsers load the committed files in `browser-ext/dist/`, so no build is needed to use it.
Running the tests needs only Node.js 22:

```sh
make test/unit/browser-ext
```

After changing the TypeScript, run `make generate` and commit the output. CI type-checks the extension and
fails if the committed scripts differ from a fresh build. `make check/browser-ext/package` checks that Firefox
and Chrome accept the result.

## On-device AI

`crates/vigil-ai` is a library that no other crate depends on. It is off by default in policy and not
connected to screen capture on any platform (#58).

What the code does:

- `LocalAiPipeline` checks for sensitive apps first, then battery, heat, screen state and app category.
  Only then does it ask its caller for a frame.
- The frame is a `VolatileFrame`. It cannot be serialized or cloned, and its memory is zeroed when
  dropped, which happens straight after scoring.
- After enough consecutive flagged frames, it returns a `ContentFinding`, which holds
  [labels only](./protocol.md#content-findings). It reduces the host to the registrable domain and leaves out
  the app.
- The action is `none` unless the caller sets another one. No intervention is implemented (#56).
- The bundled classifiers are small reference scorers for tests. The image scorer uses average colour, and
  the text scorer adds up a few word weights. Neither is a trained model.
