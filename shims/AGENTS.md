# `shims/AGENTS.md`

Rules for the Swift shims in `shims/apple/` and the Kotlin shims in `shims/android/`. The root
[`AGENTS.md`](../AGENTS.md) applies here too. [`platforms.md`](../docs/architecture/platforms.md) says what each
platform enforces today and what is missing. Much of this code has no app around it yet, so check there before you
describe something as working.

## What stays in Rust

A shim receives something from the operating system, passes it to Rust, and does what the answer says. It exists
only because Apple and Google require Swift and Kotlin for these interfaces.

| In the shim | In `vigil-core`, through `vigil-ffi` |
| --- | --- |
| Network extension, VPN, Device Owner and Screen Time calls | Whether a domain, connection or URL is allowed |
| Taking packet headers apart far enough to find the payload | Parsing DNS, TLS and QUIC |
| Base64 and JSON for the FFI call | Signatures, policy versions, offline codes |
| Storing the values that Rust hands back | Blocklists, SafeSearch and anti-bypass rules |

If you are about to write a domain list, a regular expression, a comparison of versions or any cryptography here,
stop. Add it to Rust, where it is tested and where every platform gets it. This is also a memory limit: an iOS
network extension is killed if it grows too large, so `VigilPacketTunnelProvider.swift` keeps no domain sets in
Swift.

## Rules for both

- **Call Rust through the one bridge file**: `VigilFFI.swift` or `VigilNative.kt`. They free every returned string,
  on the error path too. A new function changes the header and both bridges, as
  [`crates/vigil-ffi/AGENTS.md`](../crates/vigil-ffi/AGENTS.md) lists.
- **Block when Rust cannot answer.** An error envelope or a failed decode means dropping the traffic, as the
  existing error paths do. So does a flow type the shim does not know, a missing endpoint or URL, and an action
  that is not on the list. Compare with `allow` and drop the rest.
- **Report every error from Rust that drops traffic**, through `VigilFFIErrorReporter` in Swift or
  `VigilFfiErrorReporter` in Kotlin. Do not swallow an error with `try?` or `getOrNull`.
- **Give every forwarded DNS query a deadline** with `VigilUpstreamExchange` in Swift or `VigilDnsForwarder` in Kotlin, and
  report one without an answer through `VigilUpstreamFailureReporter`.
- **On Android, all TCP, and all UDP other than DNS, goes through `VigilRelay`**, whose decisions are made and applied in Rust. Never open a connection or send
  a datagram for an app in Kotlin. A change of the policy, the grants or their uses calls `recheck`, through `VigilRuntimeState.onChange`.
- **On Android, send a DNS server only `forward_packet_b64`**, and give the app only what Rust returned for the answer.
  Pass the relay of the tunnel along with the answer, so that it knows the names of an address before the app connects.
- **Report a packet dropped because it cannot be parsed**, through `VigilUnparsedPacketReporter`. On Android, `isOrdinaryHousekeeping` names the
  few kinds that are dropped without a report, because Android sends them by itself.
- **Bound a report that traffic can repeat with `VigilReportLimiter`.** The first of a kind is sent at once. Later
  ones are counted and sent together, at most once a minute for each kind.
- **No policy means block, and say so.** A provider without a verified policy drops all traffic and reports it once,
  through `VigilMissingPolicySignal` in Swift or `VigilTelemetryBridge` in Kotlin.
- **Pass on every finding.** When Rust returns a `tamper_kind` with a decision, hand it over once for that decision,
  to `VigilFindingReporter`, which bounds it. Read optional fields in Kotlin with
  `stringOrNull`: `optString` turns a JSON `null` into the text "null".
- **Pass the blocklist to every evaluation call**, from the same snapshot as the policy. When it is missing, Rust
  decides what to block and flags it. Do not check for it in the shim. Android passes the path of a file, and `VigilLists`
  puts a file there only after Rust has checked it.
- **Never use the wall clock as trusted time.** Judging whether the clock was tampered with belongs to
  `vigil_ffi_check_clock` and `vigil_ffi_peek_clock`. The Android app calls the first before each heartbeat and the
  second for each decision, both through `VigilRuntimeState.useClock`, so that no change of the clock is lost. On Apple,
  `VigilDeviceClient` and `VigilPolicyStore` call `vigil_ffi_resume_clock`, `vigil_ffi_check_clock` and
  `vigil_ffi_peek_clock` through `VigilPolicyStore.useClock` and `snapshot()`.
- **What an offline code opened is not a grant.** On Android only `VigilOfflineCodes` keeps it, and each decision gets it as
  `offline_opening`. Never put it among the grants.
- **Accept only a policy that Rust has verified** against the pinned moderator key. On Android only
  `VigilRuntimeState.verify` makes a `VigilVerifiedPolicy`, and `enforce` takes nothing else. `VigilDeviceClient` is the one
  caller of both, and stores a policy before it enforces it. On Apple only code inside `VigilAppleShims` can write to
  `VigilPolicyStore`, and policies loaded from the shared App Group container are re-verified through
  `vigil_ffi_verify_policy`. Accept a grant only from `vigil_ffi_verify_grant` (`VigilRuntimeState.verifyGrant` on Android,
  `VigilDeviceClient.verifyGrant` on Apple).
- **Pass the grants and the saved uses to every evaluation call.** If the answer has a `grant_to_begin`, begin that use, save
  it, and only then ask again. If either fails, the first answer stands. On Android `VigilDecisions` does this.
- **The moderator key is pinned once, and only after Rust has accepted it.** Call `validateModeratorKey` before you
  store a key, and report a refusal. `VigilProvisioning.persistBootstrapConfig` (Android) and `VigilDeviceClient.enroll`
  (Apple) do both, and refuse and report a second enrollment.
  Device Owner locks are not applied without it, and that is reported.
- **Release needs proof that Rust has checked.** Only `vigil_ffi_verify_release`, with the key holders that the device
  pinned, gives that. Never clear Device Owner, remove a shield or disable the VPN on
  the strength of a string or a flag passed in by other code. On Android only `VigilDeviceClient` asks for a release and changes the
  pinned holders, and what it refuses is reported once. Only it calls `VigilPhoneRelease`, whose `VigilAndroidRelease` is the one place that
  takes locks off. The same goes for weakening one: `applyShields` only
  adds.
- **Take no curfew times from a caller.** `VigilFamilyControlsBridge.swift` lists what must exist before a schedule
  can be registered.
- **A local event queue has a limit and counts what it drops.** `VigilTelemetryBridge` gives up its mildest entries
  first. Only `VigilEventQueue` may write to its file, and it removes an event only after the server confirmed it. A new entry more severe than `WARN` is written with `commit`, so that it
  survives the process being killed.
- **Report lost protection.** When the system revokes a permission, stops the VPN or unbinds a service, emit a
  tamper event with a kind that `TamperEventKind` in `vigil-core` knows.
- **Do not read or keep screen content.** `VigilAccessibilityGuard.kt` looks at package and class names only.
  Reading more is a product decision (#57), and the image and label invariants in the root guide apply to it.

## Apple

```sh
cargo build --release -p vigil-ffi   # the package links libvigil_ffi from target/
make build/shims/apple               # macOS only
make build/shims/apple/ios           # the iPhone app and its extensions; needs Xcode 16
make test/e2e/ios                    # the first screen of that app in a simulator
make test/unit/shims/apple           # the tests; needs Xcode, and builds vigil-ffi itself
```

`make check` compiles the package for macOS on a Mac and skips it elsewhere. It never builds for iOS. The "Swift
Package Build" job builds for both on every pull request to `main` that touches `shims/apple/`, `crates/vigil-ffi/`,
`crates/vigil-relay/` or `crates/vigil-core/`. That proves that it compiles, not that a network extension runs. The job also runs the tests in `shims/apple/Tests/`, which cover only code
that needs no network extension. `vigil-menubar` shows what
`vigil-daemon status` prints and must not work out a status of its own. Its words are in `Sources/VigilMenuText`, which the
tests read. It asks through `runCommand` in `Sources/VigilMenuCommand`, which has a time limit. It draws today's screen time from
`vigil-daemon usage-today --picture-json` and adds up nothing: a sum, a slice or a word about the time goes into `usage_chart.rs`. It hands an offline code to
`vigil-daemon offline-code --code -` on standard input, never in the arguments, and checks neither the code nor the challenge. **Only its own menu item may ask before it quits**, never `applicationShouldTerminate`, which a restart passes through.

`shims/apple/ios/` is the Xcode project of the iPhone app. [`platforms.md`](../docs/architecture/platforms.md#the-iphone-app)
lists its parts.

- **The provider classes stay in the Swift package.** An extension names its class in `Info.plist`, and
  `scripts/check-ios-app.bash` checks that the class is in the program.
- **Nothing may turn on the tunnel or the filter** until a verified policy reaches them and allowed traffic gets through
  (#572). Without a policy they cut the phone off.
- **The app claims no protection that it has not measured.** What it cannot read is shown as unknown.
- **No team ID, signing identity or profile in the repository.** They go into `Local.xcconfig`, which git ignores.
- A new file in one of the folders belongs to that target without a change to the project. Do not add a project generator.

Put an API that exists on one platform only behind `#if os(...)`, and give the other platform a branch that still
blocks what it should.

`include/vigil_ffi.h` is written by hand, and neither build notices when it no longer matches `crates/vigil-ffi`.
Change them together.

## Android

```sh
make build/shims/android       # needs JDK 17, ANDROID_HOME with an NDK, and the Rust targets; the wrapper downloads Gradle
make test/unit/shims/android   # needs JDK 17 and ANDROID_HOME
make test/e2e/android          # the app in an emulator; needs Linux with KVM, and the SDK's emulator and image
```

- **Keep Android out of `VigilDeviceClient.kt`, `VigilAppBlocks.kt`, `VigilDecisions.kt`, `VigilDeviceOwnerLocks.kt`, `VigilDnsForwarder.kt`, `VigilFilterWatch.kt`, `VigilOtherProfiles.kt`, `VigilRelay.kt`, `VigilRequests.kt`, `VigilStatus.kt`, `VigilUnnamedConnections.kt`, `VigilUsage.kt`, `VigilJournal.kt` and `VigilIpPacket.kt`.** The client takes the key, the server, the clocks and the health through
  interfaces, so the unit tests run it on a computer against the real `vigil-ffi`. What only Android can answer goes in
  `VigilHeartbeatReceiver.kt`, `VigilKeystoreKey.kt`, `VigilUsageAccess.kt`, `VigilAsk.kt`, `VigilAndroidApps.kt`, `VigilFilterNotice.kt`, `VigilAnswerNotice.kt`, `VigilAndroidRelease.kt` or one of the services, which only `make test/e2e/android` runs, and only [in part](../docs/architecture/platforms.md#the-android-app-in-an-emulator).
- **Change the stored state only through `change` in `VigilDeviceClient`.** The VPN service begins uses of grants while a
  heartbeat is under way, and `change` lets neither undo the other.
- **Only `VigilStateStore` holds what the device pinned at enrollment.** A file that cannot be read is an error, never an
  empty state. Save a sequence number before you use it.
- **Time in apps goes through `VigilUsage`**, which hands Android's events to Rust as they are. Say `null` for what Android does not
  tell: an empty list means that nothing was open. A failure there never stops a heartbeat.
- **Write to the journal only through `VigilJournal`**, before anything is sent. Rust makes and removes the entries. Never begin a new
  journal in place of a damaged one.
- **Suspend an app only through `VigilAppBlocks`**, which saves what it is about to suspend first. No name of an app goes into
  an event or the log.
- **Send what the user asks for only through `VigilRequests`.** What was asked for and the reason go into no event and no log. The
  screen calls a request approved only if Rust says so, which takes the verified grant.
- **A new Device Owner lock is a `VigilLock`** in `VigilDeviceAdminReceiver.kt`, with a way to read it back.
- **Leave out health that was not measured.** `VigilMeasuredHealth` takes `null` for that.
- **Pass a list to JSON as a `JSONArray`.** Android's `JSONObject.put` turns a Kotlin list into text, while the `org.json` of
  the unit tests does not, so no test notices.
- **`make check` does not build this module.** The "Android Shim Build" job assembles the debug app and runs the
  unit tests on every pull request to `main` that touches `shims/android/`, `crates/vigil-ffi/`, `crates/vigil-relay/` or `crates/vigil-core/`. If you cannot build it yourself, say in the
  pull request that only CI has compiled the change.
- **What is in `src/androidTest` is an app of its own** for `make test/e2e/android`, and nothing of it gets into the Vigil app. Never change
  the app under test for that test, such as by leaving out a lock.
- **To change the Gradle version**, run the wrapper task with `--gradle-version` and `--gradle-distribution-sha256-sum`,
  and commit everything it rewrites. Never edit the wrapper files by hand. CI rejects a wrapper jar that Gradle did
  not publish.
- `make build/shims/android/ffi` puts `libvigil_ffi.so` for each ABI in `shims/android/app/src/main/jniLibs/`. Gradle refuses
  to build an app without them, but does not notice that they are old. `make build/shims/android` does both steps.
- Each build puts the licence texts of its libraries into the app, with Node.js. A new or updated library fails the build
  until its text is there: [`CONTRIBUTING.md`](../CONTRIBUTING.md#licences-of-dependencies).
- Never commit those libraries or Gradle's output. `.gitignore` lists both.
- The bridge calls C symbols by name through JNA. A misspelled function compiles, and fails when it is first
  called. The unit tests call each function that `VigilDeviceClient` uses.
