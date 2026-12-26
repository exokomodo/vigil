# Feature Inventory

Use this list to check whether Vigil does something. Each line has a stable identifier. Never renumber
or reuse one: add new features at the end of their section, using the next free number in the file.

| Status | Meaning |
| --- | --- |
| `Implemented` | A shipped binary, command or client runs this code |
| `Partial` | Some code exists, but it is incomplete, unused, or limited as the notes say |
| `Planned` | No working code. The pointer is a GitHub issue |

Update the status in the same change that alters the behaviour. Paths starting with `src/` are inside
the crate named in the section heading.

## Policy and cryptography (`crates/vigil-core`)

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-001 | Canonical JSON (RFC 8785) | Implemented | `src/jcs.rs` |
| F-002 | Moderator-signed policies | Implemented | `src/crypto.rs` |
| F-003 | Moderator-signed grants with scopes and expiry | Implemented | `src/crypto.rs`, `src/policy.rs` |
| F-004 | Single-use grants | Partial | `src/grant_use.rs`. [One use](./protocol.md#single-use-grants) of a domain lasts up to an hour. Only the Linux daemon and the browser extension enforce it |
| F-005 | Policy rollback protection, and refusal of a policy for another user or device | Partial | `src/crypto.rs`. The Linux daemon saves the last version and its IDs. The shims have no IDs to compare yet |
| F-006 | Domain allow and deny rules | Implemented | `src/policy.rs` |
| F-007 | Category blocking from compiled blocklists | Partial | `src/blocklist.rs`. The Linux daemon loads [the list that the policy names](./platforms.md#category-lists) (`vigil-daemon/src/category_list.rs`). `vigilctl fetch-lists` downloads, checks and compiles recommended lists (`vigil-core/src/list_sources.rs`). Some of them are Vigil's own (`data/*.txt`). The pages on [dating](./platforms.md#what-blocking-dating-sites-covers), [social networks](./platforms.md#what-blocking-social-networks-covers) and [high-risk trading](./platforms.md#what-blocking-high-risk-trading-covers) say what those lists cover and leave open. A moderator uploads the list and [the Linux daemon fetches it](./platforms.md#category-lists). A new policy waits for its list. The console publishes signed rules together with their list (`web/src/publish-rules.ts`) and shows when the list in use was uploaded. The shims get no list. The daemon and the C ABI block undecided domains when the list of the policy in force is missing, except [places to get help](./platforms.md#category-lists). A policy that names no list blocks nothing by category |
| F-008 | App blocking and curfew schedules | Partial | `src/policy.rs` (`evaluate_app`). The Linux daemon evaluates both for the focused app of an X11, Hyprland, sway, KDE Plasma 6 or GNOME session and reports use during a curfew as a limit reached. It does not report use of an app in `apps.deny` as such, and closes no app |
| F-009 | Layered policy inheritance | Partial | `src/policy.rs` (`merge_policy_layers`). Library only |
| F-010 | Clock-tamper detection | Implemented | `src/clock.rs`, `src/device_clock.rs`. The Linux daemon saves the latest trusted time |
| F-011 | Offline break-glass codes | Partial | `src/offline.rs`. No daemon command to enter one |
| F-012 | Starter profiles (`standard`, `strict`, `focus`) | Implemented | `src/profiles.rs`. `vigilctl block-choices` describes in plain words what a policy can block, from `data/block-choices.toml`, and `vigilctl init-policy --block` adds a choice to a starter policy. For social networks and high-risk trading both, and `vigilctl sign-policy`, say what to ask the user first. The console shows the same choices to the ally and the user (`web/src/block-choices.ts`), and the user can suggest one (F-139) |
| F-013 | Configurable limits for any app or category | Partial | `apps.limits` in `src/policy.rs`, bounds in `src/app_limits.rs`, presets in `src/profiles.rs`. The server and `vigilctl sign-policy` refuse limits outside the bounds. `crates/vigil-daemon/src/app_limits.rs` measures limits on Linux from the samples of the focused app (F-111), keeps the day's counts across restarts, begins a [new day](platforms.md#app-limits-before-the-server-confirms-the-time) only by time that the server confirmed, and reports limits reached and gone past. No device enforces them: a limit closes no app. The daemon sorts apps only into browsers, finance, health and system, so a limit on another category, such as those of the starter profiles, covers no app yet. It counts websites of that category if it has `include_websites`, as those of the starter profiles do, where the browser extension is connected. The console lists the signed limits for the user and their moderators |
| F-145 | Report of whether app limits are enforced | Partial | `crates/vigil-core/src/limit_reports.rs`, `app_time.rs`, `never_closed.rs`. The server reads [the two reports](protocol.md#whether-app-limits-are-enforced), and the console shows for each device "Enforced", "Only measured" or "Unknown". No client sends them, so every device is unknown. The time left for an app and the list of programs that are never closed are library code only. Nothing closes apps yet (#262) |
| F-148 | Known sites only, or only sites that an ally approved | Planned | #281. Only [the format of the signed section](./protocol.md#unlisted-sites), its comparison and [the order of decisions](./protocol.md#order-with-unlisted-sites) exist, in `vigil-core` (`src/unlisted_sites.rs`, `src/policy_changes.rs`, `src/policy.rs`, `src/starter_sites.rs`). Nothing blocks an unlisted site yet. The server is ready to [keep both lists](./server.md#category-lists) of such a policy and to turn away a device that cannot enforce it. Every client and the server refuse a policy with it, and `vigilctl` does not sign it |

## Linux client (`crates/vigil-daemon`)

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-020 | Enrollment with a pinned moderator key | Implemented | `src/agent.rs`. [Rules that have ended or not begun](./server.md#enrollments-that-cannot-finish) are refused before the token is used up. A device that never reported shows as "Setup did not finish" |
| F-021 | Filtering DNS proxy | Implemented | `src/dns_proxy.rs` |
| F-022 | SafeSearch rewriting | Implemented | `src/dns_proxy.rs` |
| F-023 | CNAME checks and ECH stripping | Implemented | `src/dns_proxy.rs` |
| F-024 | `nftables` anti-bypass rules | Implemented | `src/firewall.rs` |
| F-025 | Firewall tamper detection and repair | Implemented | `src/firewall.rs`. Checked at each heartbeat. Covers the `inet vigil` table only |
| F-026 | Signed heartbeats | Implemented | `src/agent.rs`. As often as the policy asks (`heartbeat_interval`) |
| F-027 | Measured health flags | Implemented | `src/agent.rs` (`measure_health`), `src/health.rs`. What cannot be measured is reported as not healthy |
| F-028 | State that survives a restart | Implemented | `src/state.rs`, `src/outbox.rs`. Active grants are fetched again |
| F-029 | Durable journal with backfill | Partial | `vigil-core/src/journal.rs`, `vigil-server/src/journal.rs`, `vigil-daemon/src/journal.rs`. The Linux daemon keeps the journal and sends it after each acknowledged heartbeat. The Apple and Android shims keep none (#25) |
| F-030 | Hardening templates for systemd, Polkit and browsers | Implemented | `templates/`. Managed policies for [seven Chromium browsers, Firefox and four browsers built on it](platforms.md#managed-policies-on-linux). `make test/deb` runs the unit in systemd and the rule in Polkit. No test in CI loads the policies in a browser. All but Chrome's were [tried by hand](platforms.md#managed-policies-on-linux). The Flatpak packages of Chromium and Firefox do not read them (#426) |
| F-141 | System settings restored after a release | Partial | `src/system_restore.rs`, `templates/vigil-daemon.service`. Linux only. The unit puts back [the resolver, the browser policies and the Polkit rule](../linux-hardening.md#7-after-a-release) once the device verified a release, and records it. Edited files and DNS set in NetworkManager or `systemd-resolved` are left to the administrator. The service stays enabled (#293) |
| F-127 | `vigil-daemon status` service, DNS proxy, firewall, policy and heartbeat checks | Implemented | `crates/vigil-daemon/src/status.rs`, `src/main.rs`. Text and `--json`. Unknown when it cannot tell. Firewall result only from a `--status-file` snapshot |
| F-130 | Debian package for the Linux daemon and `vigilctl` | Implemented | `deb/`, `scripts/build-deb.bash`, tested by `scripts/test-deb.bash`. [What it installs and keeps](../linux-hardening.md#with-the-debian-package). Not signed. No package for the server and no `.rpm` (#202) |
| F-131 | Report of browsers that Vigil does not cover | Implemented | `crates/vigil-daemon/src/browsers.rs`. The Linux daemon looks for [a fixed list of browsers](platforms.md#browsers-that-are-not-covered), and the console shows the result to the user and the ally. Where the extension was connected, [it checks that too](platforms.md#browsers-without-the-extension). Opera always counts as not covered, because of its built-in VPN. It does not look in home directories or block a browser |
| F-132 | Report of denied categories that nothing blocks | Implemented | `crates/vigil-core/src/categories.rs`, `crates/vigil-daemon/src/agent.rs` (`report_categories`), `vigilctl sign-policy`. [What the Linux daemon reports](platforms.md#category-lists), shown to the user and the ally. Other devices show as unknown |
| F-137 | What a new policy loosens and tightens | Implemented | `crates/vigil-core/src/policy_changes.rs`, `vigilctl compare-policies` and `sign-policy --replaces`, `crates/vigil-server/src/policy_compare.rs`. Compares each setting, and says so where the effect cannot be told, such as another category list. The console shows it before new rules are published. Afterwards the user sees [what each version changed](./server.md#what-each-version-changed), and when and by whom it was published (`crates/vigil-server/src/policy_history.rs`, `web/src/rule-changes.ts`). No alert is sent |

## Other clients

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-040 | C ABI for Swift and Kotlin | Partial | `crates/vigil-ffi/src/lib.rs`. Only the unfinished shims call it. The check of a list in a file is in `src/lists.rs`. [Enrollment, signed heartbeats, trusted time and grants](platforms.md#enrollment-heartbeats-and-grants-through-the-c-abi) are in `src/device.rs`. The Android app calls them, except those for grants. The Apple shims do not |
| F-041 | macOS posture status and hardening bundle | Implemented | `crates/vigil-daemon/src/macos.rs` |
| F-042 | macOS menu bar app | Implemented | `shims/apple/Sources/VigilMenuBar/main.swift` |
| F-043 | macOS network filtering | Partial | `shims/apple/Sources/VigilAppleShims/`. Never receives a policy, and blocks all traffic without one |
| F-044 | Windows filtering | Partial | `crates/vigil-daemon/src/windows.rs`. Native backend is a placeholder |
| F-045 | Android Device Owner locks | Partial | `VigilDeviceAdminReceiver.kt`. Needs a pinned moderator key, which Rust checks first, and a key in the Android Keystore. No release |
| F-046 | Android VPN filtering | Partial | `VigilVpnService.kt`. Accepts only a signed policy, and [fetches newer ones and their category lists](platforms.md#android). No grants or traffic forwarding |
| F-149 | Android enrollment and heartbeats | Partial | `VigilDeviceClient.kt`, `VigilHeartbeatReceiver.kt`, `VigilLists.kt`. [Enrolls with the QR code, sends signed heartbeats](platforms.md#android) with measured health and queued events, and fetches newer policies. Tested on a computer against the real `vigil-ffi`. Tried by hand in an emulator, never on a phone |
| F-047 | iOS Screen Time shields | Partial | `VigilFamilyControlsBridge.swift`. Only adds shields. No curfews, no release and no app around it |
| F-048 | iOS packet tunnel filtering | Partial | `VigilPacketTunnelProvider.swift`. No policy sync or traffic forwarding |
| F-049 | Browser URL-path and search filtering | Implemented | `browser-ext/src/filter.ts`, `content.ts`. Search terms are checked [on every site](platforms.md#browser-extension), in addresses and in search forms. Reads managed settings, not signed policy |
| F-134 | Image and video search switches | Partial | `browser-ext/src/media-search.ts`, `daemon-link.ts`, `safesearch` in `crates/vigil-core/src/policy.rs`. In the [signed policy](protocol.md#image-and-video-search) and in the managed settings of the extension, for [eight search engines](platforms.md#browser-extension). On other sites the switches hide the pictures of a page that is built like an image or video search, and the video switch also hides players (`browser-ext/src/media-results.ts`). The signed ones need an extension that is connected to the Linux daemon. No other client has them |
| F-135 | Exceptions in the browser extension | Partial | `browser-ext/src/daemon-link.ts`, `grants.ts`, `crates/vigil-daemon/src/browser_link.rs`. The extension checks the ally's signature [itself](platforms.md#browser-extension). An administrator [connects each browser by hand](../linux-hardening.md#exceptions-in-the-browser-extension). Linux only |

## Server (`crates/vigil-server`)

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-060 | Moderator accounts and sessions | Implemented | `src/api.rs`, `src/db.rs`, `src/login.rs`. Moderators and users can end their sessions. No route changes a password or disables an account |
| F-061 | Safe first-moderator bootstrap | Implemented | `src/bootstrap.rs`, `src/api.rs` (`mod_register`). Needs a one-time token |
| F-062 | User portal sign-in with single-use codes | Implemented | `src/api.rs` (`user_login`, `user_session`). The console loads the summary again after a reload |
| F-063 | Separate operator role | Planned | #39 |
| F-064 | Heartbeat checks and device states | Implemented | `src/api.rs` (`device_heartbeat`), `src/deadman.rs` (`state_for_travel_window`). A released device is refused. Health that was not reported is `unknown` |
| F-065 | Dead-man's switch | Implemented | `src/deadman.rs`. Alerts again every 24 hours while a device stays missing. A travel window raises the grace to 24 hours and does not suspend it |
| F-150 | Closing a setup that never finished | Implemented | `src/closed_setups.rs`, `src/db/closed_setups.rs`, `web/src/close-setup.ts`. [One moderator who may act](./server.md#closing-a-setup-that-never-finished), only while nothing at all ever arrived from the device. Whatever arrives later opens the entry again and alerts |
| F-066 | Permanent record of silent periods | Implemented | `src/gaps.rs`, `src/db/gaps.rs`. Names the grants that covered a part of a gap. The cause rests on what the device reports. A verified device journal marks a gap `offline_journal_intact`. Only the Linux daemon sends one (#25) |
| F-067 | Access requests and approvals | Partial | `src/access_requests.rs`, `src/api.rs`, `web/src/ask-access.ts`, `web/src/answer-request.ts`, `web/src/grant-text.ts`. A user asks for one name or a whole site in the console and sees the answer there. To approve one in the console, a moderator pastes a grant signed with `vigilctl`. The daemon has no command to send one |
| F-144 | A page for one request, linked from the alert | Partial | `src/request_page.rs`, `src/public_address.rs`, `src/db/grant_pickups.rs`, `web/src/request-page.ts`, `web/src/grant-pickup.ts`. [Made for a phone](server.md#the-page-for-one-request). Denies in the browser. To approve, a moderator still pastes a grant signed with `vigilctl` on a computer (#270). The page and the console show [whether the device fetched or refused the grant](server.md#whether-the-device-has-the-grant), and the server asks for the next heartbeat after a minute while a request is open. Only the Linux daemon does either. Needs `--public-address` for the link. Tried only in Chromium at a phone width, not on a phone |
| F-139 | Suggestions of what to block | Implemented | `src/block_suggestions.rs`, `web/src/block-suggestions.ts`. The user asks for one of the choices of F-012 in the console, and the ally sees the `vigilctl` steps to add it and marks it as done or declines it with a reason. Both see what to ask first, if the choice has such a question. [It changes no policy](server.md#suggesting-what-to-block), and sends no alert |
| F-068 | Alerts by webhook, ntfy, email, Matrix and Signal | Implemented | `src/notify.rs`, `src/destination.rs`, `src/email_alerts.rs`, `web/src/alert-channels.ts`. The console lists, tests and switches a moderator's channels, and sets up ntfy, and email to an address that got a code if the operator gave the server a mail account. The other kinds are added through the API. Public, encrypted destinations only, unless the operator allows others. Failures are recorded, not retried. Alerts still queued are lost in a crash |
| F-069 | Accountability digest in the console | Implemented | `src/db.rs`, `src/pauses.rs`. Shows the time under pauses and travel windows. Not sent on a schedule. Its time-use part, F-112, is sent weekly |
| F-070 | Check-ins from users and moderators | Implemented | `src/api.rs` |
| F-071 | Audit log | Implemented | `src/db.rs` |
| F-072 | Tamper-evident audit log | Implemented | `src/db/log_chain.rs`, `src/deadman.rs`, `crates/vigil-core/src/log_chain.rs`, `vigilctl verify-log`. The sweep signs the head at most hourly, and every digest and user summary carries the latest one. Audit and event rows only, not heartbeats. Shows changes only against a checkpoint that someone saved: digests are fetched, not pushed |
| F-073 | Keys that survive a restart | Implemented | `src/keys.rs`. No key rotation |
| F-128 | Tested restart and restore from backup | Implemented | [Procedure](./server.md#backup-and-restore). `crates/vigil-daemon/tests/restart_survival.rs` restarts the server and the daemon and restores a backup with a device enrolled. Backups are not taken automatically |
| F-074 | DNS over HTTPS with the default profile | Implemented | `src/dns_gateway.rs`. Open to anyone who can reach it, with a limit per source address |
| F-075 | DNS gateway profiles per user or device | Partial | `src/dns_gateway.rs`. Rust API only |
| F-076 | DNS over TLS and WireGuard setup | Partial | `src/dns_gateway.rs`. No listener or command |
| F-077 | Gateway witness check | Partial | `src/dns_gateway.rs`. The binary never runs it. Only queries to a profile bound to a device count, and nothing checks that the profile ID is secret |
| F-078 | Apple MDM check-in and commands | Partial | `src/mdm.rs`. Requests need the enrollment secret and an `Mdm-Signature` by the identity certificate pinned to it; who issued the certificate is not checked. Commands of a moderator who lost their role are cancelled, and a profile is removed only after a release. Does not send push notifications |
| F-079 | End-to-end encryption of user data | Planned | #38 |
| F-080 | Organizations | Planned | #46 |
| F-081 | Subscriptions on the hosted service | Planned | #47 |
| F-119 | Moderator assignment roles, with a read-only `viewer` | Implemented | `src/api.rs` (`ensure_moderator_signing_role`), `src/db.rs` (`check_assignment_change`), `web/src/app.ts` |
| F-120 | Recovery of a user without a moderator | Implemented | `src/main.rs` (`assign-primary` command) |
| F-124 | Versioned schema upgrades | Implemented | `src/db.rs` (`SCHEMA_VERSION`, `UPGRADES`). Upgrades a database in place in one transaction, and refuses one from a newer release. Releases before this one do not check. The daemon refuses a `state.json` from a newer daemon. |
| F-121 | Limits on grant lifetimes | Partial | `crates/vigil-core/src/grant_limits.rs`. The server and `vigilctl` refuse longer grants. Devices do not check |
| F-133 | Cross-checks of signals, kept as findings | Partial | `crates/vigil-core/src/cross_check.rs`, `data/cross-check-rules.toml`, `src/cross_check.rs`. Compares usage with DNS lookups and content-analysis state, and usage and the home DNS gateway with silences. Findings attach to the gap they help explain and keep their evidence (F-118). Battery, lock and unlock, and app-domain-without-usage rules are planned: no client reports those signals. Findings do not alert |
| F-126 | Readiness checks and operational metrics | Implemented | `src/metrics.rs`, `src/api.rs` (`health`, `health_ready`, `metrics`). Counts and states only. Metrics need the operator's token, and their counters start again at each restart |
| F-129 | Record of who opened a user's record | Implemented | `src/db/record_views.rs`, `web/src/record-views.ts`. The user sees the days for each moderator, and never the times. Opening is not reviewing: there is no confirmation by the moderator and no reminder (#39) |
| F-125 | Tested upgrade from the previous release | Partial | [Policy and tests](../upgrades.md). `tests/upgrade_from_previous_release.rs` here, in `vigil-cli` and in `vigil-daemon`, on a database that 0.2.0 wrote. From 0.2.0 the server keys must be replaced and every device enrolled again, because 0.2.0 stored neither. Package and service upgrades, the browser extension and the shims are not tested |

## Release and key handling

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-090 | Reported release checked against an approved one | Implemented | `crates/vigil-server/src/api.rs` (`supporting_release`) |
| F-091 | Collecting the signatures for a release | Implemented | `crates/vigil-server/src/release.rs`. Counts moderators who still have an acting role. Alerts them when a release is asked for and when it is signed. Signing is done with `vigilctl`, not in the console. `vigilctl` and the console warn when one lost key would lock a device (`web/src/release-keys.ts`) |
| F-092 | Several signatures checked by the device | Partial | `crates/vigil-core/src/release.rs`, `crates/vigil-daemon/src/agent/release.rs`. In the daemon. The phone apps cannot release at all, and for a device that only MDM manages the server checks. A device with one key holder cannot be released until another is added |
| F-093 | Solo exit with a 14-day delay | Planned | #29 |
| F-094 | Key generation, and policy, grant and release signing | Implemented | `crates/vigil-cli/src/main.rs`, `crates/vigil-cli/src/release.rs`. The key comes from a file or a command (`src/signing_key.rs`, `src/key_command.rs`) |
| F-095 | Keys that suit password managers | Partial | `crates/vigil-core/src/key_text.rs`, `web/src/key-setup.ts`. Moderator signing keys only. Saving was tried only in Chromium. `vigilctl` reads and stores keys through [commands you give it](../signing-key-storage.md). Not every recipe there was run |
| F-122 | Console sign-in that suits password managers | Partial | `web/dist/index.html`, `web/src/app.ts`. No form to register or change a password. Tried only in Chromium (#67) |
| F-096 | Passkey sign-in | Planned | #68 |
| F-097 | Key rotation and recovery | Planned | #71 |
| F-123 | Guided handover of partner-held passcodes | Partial | `web/src/held-passcodes.ts`, `crates/vigil-server/src/held_passcodes.rs`. For iPhone, iPad, Windows, macOS and Linux. Records what the partner says and does not check the device. No iOS client enrolls itself yet, so an iPhone needs a device record made through the API |
| F-138 | Key check-ups | Implemented | `crates/vigil-core/src/key_check.rs`, `vigilctl prove-key`, `crates/vigil-server/src/key_checks.rs`, `web/src/key-checks.ts`. A moderator signs a [harmless challenge](./trust-and-keys.md#key-check-ups), and the user and their moderators see when each key was last proven, and who asked to release a device or to change its holders. The console shows what is due. No alert or reminder is sent, and a holder without an account cannot do one |

## Time use and content understanding

| ID | Feature | Status | Pointer and notes |
| --- | --- | --- | --- |
| F-110 | Usage telemetry schema | Partial | `crates/vigil-core/src/usage.rs`, `crates/vigil-server/src/usage.rs`. The server stores, shows through its API and deletes it. Only the Linux daemon reports any: hourly time (F-111), and limit events (F-013). The report also says how much of each hour could not be measured. The console shows usage only as the weekly totals of F-112 |
| F-111 | Usage collectors | Partial | `crates/vigil-daemon/src/usage.rs`, `crates/vigil-core/src/usage_collect.rs`, `browser-ext/src/usage.ts`. The Linux daemon samples the focused app and idle state of an X11 session every 15 seconds, and of a Hyprland, sway, KDE Plasma 6 or GNOME session if the user's session runs `report-foreground` (`crates/vigil-daemon/src/session_link.rs`, `wayland.rs`, `desktop_front.rs`). Plasma and GNOME need a script inside the desktop (`crates/vigil-daemon/desktop/`), which nobody has run on a real one yet. The daemon reports hourly totals in heartbeats. Sensitive apps are reported by category only, and the daemon counts browser time given to a website for the site and not twice. The browser extension keeps the time that the active tab of a focused window had the user, per registrable domain and local hour, and pauses while the user is idle. Banking, health and password manager sites are kept by category only, and no title, path or full address is kept. Its records stay in the extension's local storage: nothing passes them to the daemon or the server yet, so the daemon has no website time to reconcile (#32). [Tried by hand](platforms.md#managed-policies-on-linux) in fourteen browsers on Linux. It does tell the daemon the category of a well-known website (`data/site-categories.toml`), such as video, and the daemon reports the browser's time under it. Other Wayland desktops, macOS, Windows, Android (#31) and iOS (#33) are not sampled |
| F-136 | Today's screen time on the user's own desktop | Partial | `crates/vigil-daemon/src/usage_today.rs`. `vigil-daemon usage-today` prints time by category, unknown time and what is left of each daily limit, for [one account](platforms.md#linux) that an administrator names, also as a ring for a desktop bar and a larger chart (`usage_chart.rs`). Tried in Waybar only. Nothing on macOS or Windows (#342). As F-111, it knows only X11, Hyprland, sway, KDE Plasma 6 and GNOME sessions on Linux, and in other Wayland sessions the time in a browser with the connected extension |
| F-112 | Weekly time-use digest | Partial | `crates/vigil-server/src/time_use.rs`, `web/src/time-use.ts`. Hours per day by category over all devices, outliers in plain words, gaps and pauses, for the user and their moderators, and sent weekly to moderators' alert channels set to `INFO`. Only the Linux daemon reports usage (F-111), so days without its reports show as unknown. A day also shows how long a device ran without knowing which app was in front. Limits reached and overrides used come from the Linux daemon (F-013), and show as unknown in a week without any. Users have no alert channel, so only moderators get the alert |
| F-113 | On-device classifier pipeline | Partial | `crates/vigil-ai/src/pipeline.rs`. No model, and no client uses it |
| F-114 | Label-only reporting contract | Implemented | `crates/vigil-core/src/content.rs`, enforced by the server. The state of content analysis in each heartbeat goes into the [gap ledger](server.md#content-analysis). No client sends findings yet, and the daemon always reports the state `disabled` (F-115). Whether an ally can see more than a label is open in #36 |
| F-115 | Content analysis in clients | Planned | #55, #57, #58 |
| F-116 | On-device interrupts | Planned | #56 |
| F-117 | Tests that no image data is stored or sent | Implemented | [What they cover](../no-image-data.md). `crates/vigil-server/tests/image_data_schema.rs`, `image_data_removal.rs`, `crates/vigil-ai/tests/no_disk_writes.rs` |
| F-118 | Cross-checked signals and findings with evidence | Implemented | `crates/vigil-core/src/cross_check.rs`, `src/cross_check.rs`, `web/src/findings.ts`. Each finding keeps what each signal said and which were not reported, and the console, the time-use routes and the weekly digest show its summary, confidence and evidence. The user and their moderators see the same findings, in the same gap view of the console |
