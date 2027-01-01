// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// XPC protocol bridging the macOS Network System Extension (`VigilFilterDataProvider` /
// `VigilDNSProxyProvider`) and the root-owned Rust `LaunchDaemon` watchdog (`vigil-daemon`).

import Foundation
import os

/// Mach service name registered by `com.exokomodo.vigil.daemon.plist`.
public let vigilDaemonMachServiceName = "com.exokomodo.vigil.daemon.xpc"

/// XPC interface exposed by the System Extension to receive verified policy updates
/// and report live health/tamper telemetry back to the Rust `LaunchDaemon`.
@objc public protocol VigilExtensionXPCProtocol {
    /// Push a freshly verified canonical policy JSON and active UnlockGrants JSON into the extension.
    ///
    /// An implementation must check that the caller is Vigil's own daemon before it touches
    /// `VigilPolicyStore`, and must ignore `grantsJSON` until `vigil-ffi` can verify a grant.
    func reloadPolicy(
        policyJSON: String,
        grantsJSON: String,
        trustedNowUnixTS: UInt64,
        clockTampered: Bool,
        reply: @escaping (Bool, String?) -> Void
    )

    /// Query System Extension health status (returns JSON `{ "filter_active": true, "dns_proxy_active": true, "policy_version": N }`).
    func healthStatus(reply: @escaping (String) -> Void)
}

/// XPC interface exposed by the Rust `LaunchDaemon` for System Extensions to forward
/// anti-bypass and tamper telemetry events (never raw page content or screenshots).
@objc public protocol VigilDaemonXPCProtocol {
    /// Report a structured JSON telemetry event emitted by `vigil-ffi` during flow/DNS filtering.
    func reportTelemetryEvent(eventJSON: String, reply: @escaping (Bool) -> Void)

    /// Fetch the latest verified policy JSON snapshot on extension startup.
    ///
    /// The providers drop all traffic until this answers, the daemon's own included, so the daemon
    /// must answer from the verified policy it saved and not from the network.
    func fetchActivePolicy(reply: @escaping (String?, String?, UInt64, Bool) -> Void)
}

/// Thread-safe holder for the latest Rust-verified policy snapshot shared between
/// `VigilFilterDataProvider`, `VigilDNSProxyProvider`, `VigilPacketTunnelProvider`,
/// XPC reloads, and the shared App Group container.
///
/// Only code in this module can write to it. Every policy loaded from disk is verified through
/// `vigil_ffi_verify_policy` against the pinned moderator key before it can be enforced, and
/// trusted time is checked through `vigil_ffi_peek_clock`.
public final class VigilPolicyStore: @unchecked Sendable {
    public struct Snapshot: Sendable {
        public let policyJSON: String
        public let listsBlkB64: String?
        public let listsBlkPath: String?
        public let grantsJSON: String
        public let grantUsesJSON: String?
        public let offlineOpeningJSON: String?
        public let trustedNow: UInt64
        public let clockTampered: Bool

        public init(
            policyJSON: String,
            listsBlkB64: String? = nil,
            listsBlkPath: String? = nil,
            grantsJSON: String = "[]",
            grantUsesJSON: String? = nil,
            offlineOpeningJSON: String? = nil,
            trustedNow: UInt64,
            clockTampered: Bool
        ) {
            self.policyJSON = policyJSON
            self.listsBlkB64 = listsBlkB64
            self.listsBlkPath = listsBlkPath
            self.grantsJSON = grantsJSON
            self.grantUsesJSON = grantUsesJSON
            self.offlineOpeningJSON = offlineOpeningJSON
            self.trustedNow = trustedNow
            self.clockTampered = clockTampered
        }
    }

    public struct ClockStatus: Equatable, Sendable {
        public let clockVerified: Bool
        public let clockTampered: Bool

        public init(clockVerified: Bool, clockTampered: Bool) {
            self.clockVerified = clockVerified
            self.clockTampered = clockTampered
        }
    }

    public static let shared = VigilPolicyStore()

    private let lock = NSLock()
    private let ffi: VigilFFI
    private let readMonotonicSecs: @Sendable () -> UInt64
    private let readWallUnixSecs: @Sendable () -> UInt64
    private let readBootID: @Sendable () -> String

    /// Verified policy (when loaded via `VigilDeviceClient` or shared App Group container).
    private var verifiedPolicy: VigilVerifiedPolicy?
    /// Raw policy JSON (also set by legacy in-memory `update(verifiedPolicyJSON:...)`).
    private var policyJSON: String?
    private var listsBlkB64: String?
    private var listsBlkPath: String?
    private var grants: [VigilVerifiedGrant] = []
    private var grantUsesJSON: String?
    /// What an offline code opened. Never mixed into `grants`; re-checked by Rust on every snapshot.
    private var offlineOpening: [String: Any]?

    /// `DeviceClock` state as returned by `vigil-ffi`. Never stored on disk across restarts.
    private var deviceClock: [String: Any]?
    private var lastClockVerified: Bool = false
    private var lastClockTampered: Bool = false

    /// Monotonic anchor fallback used only when `update(verifiedPolicyJSON:...)` was called without a `DeviceClock`.
    private var trustedTimeAtAnchor: UInt64 = 0
    private var monotonicAtAnchor: UInt64 = 0
    private var anchorClockTampered: Bool = false

    /// Optional shared App Group container watched by Network Extensions across processes.
    private var sharedContainer: VigilSharedContainer?
    private var sharedLists: VigilLists?
    private var lastLoadedFileSignature: String?
    private var lastLoadedHighWater: UInt64 = 0
    private var lastLoadedConfirmed: UInt64 = 0
    private var lastVerifiedVersion: UInt64 = 0
    private var lastVerifiedSha256: String?
    private var didConfigureFromBundle = false

    public init(
        ffi: VigilFFI = .shared,
        monotonicSecs: @escaping @Sendable () -> UInt64 = { VigilPolicyStore.monotonicSeconds() },
        wallUnixSecs: @escaping @Sendable () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) },
        bootID: @escaping @Sendable () -> String = { VigilPolicyStore.bootIdentifier() }
    ) {
        self.ffi = ffi
        self.readMonotonicSecs = monotonicSecs
        self.readWallUnixSecs = wallUnixSecs
        self.readBootID = bootID
    }

    /// Point this store at a shared App Group container so Network Extensions automatically reload
    /// and re-verify policies written by the container app.
    public func configureSharedContainer(_ container: VigilSharedContainer) {
        lock.lock()
        defer { lock.unlock() }
        sharedContainer = container
        sharedLists = VigilLists(folderURL: container.listsDirectoryURL, ffi: ffi)
        lastLoadedFileSignature = nil
    }

    /// Point this store at the App Group container named by `VigilAppGroup` in `Bundle.main`, once.
    public func configureFromMainBundleIfNeeded() {
        lock.lock()
        if didConfigureFromBundle || sharedContainer != nil {
            lock.unlock()
            return
        }
        didConfigureFromBundle = true
        lock.unlock()

        if let container = try? VigilSharedContainer.fromMainBundle() {
            configureSharedContainer(container)
        }
    }

    /// Run a `vigil-ffi` clock transition (`resume_clock`, `check_clock`, `peek_clock`, `verify_enrollment`,
    /// or `verify_heartbeat_answer`) atomically and keep the returned `DeviceClock`.
    func useClock(_ call: ([String: Any]?) throws -> [String: Any]) throws -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        let reading = try call(deviceClock)
        if let nextClock = reading["clock"] as? [String: Any] {
            deviceClock = nextClock
        }
        if let verified = VigilFFI.jsonBool(reading["clock_verified"]) {
            lastClockVerified = verified
        }
        if let tampered = VigilFFI.jsonBool(reading["clock_tampered"]) {
            lastClockTampered = tampered
        }
        if let highWater = VigilFFI.jsonUInt64(reading["high_water_unix_ts"]) {
            lastLoadedHighWater = max(lastLoadedHighWater, highWater)
        }
        if let confirmed = VigilFFI.jsonUInt64(reading["confirmed_unix_ts"]) {
            lastLoadedConfirmed = max(lastLoadedConfirmed, confirmed)
        }
        return reading
    }

    func enforce(policy: VigilVerifiedPolicy, listPath: String?) {
        lock.lock()
        defer { lock.unlock() }
        verifiedPolicy = policy
        policyJSON = policy.policyJSON
        listsBlkB64 = nil
        listsBlkPath = listPath
        lastVerifiedVersion = max(lastVerifiedVersion, policy.version)
        lastVerifiedSha256 = policy.sha256Hex
    }

    func useGrants(_ verified: [VigilVerifiedGrant]) {
        lock.lock()
        defer { lock.unlock() }
        grants = verified
    }

    func useGrantUsesJSON(_ json: String?) {
        lock.lock()
        defer { lock.unlock() }
        grantUsesJSON = json
    }

    func useOfflineOpening(_ opening: [String: Any]?) {
        lock.lock()
        defer { lock.unlock() }
        offlineOpening = opening
    }

    /// Peek at trusted time and clock health via `vigil_ffi_peek_clock` without requiring a policy.
    func peekClockStatus() -> (trustedNow: UInt64, clockTampered: Bool)? {
        lock.lock()
        defer { lock.unlock() }
        guard let clock = deviceClock else { return nil }
        let req: [String: Any] = [
            "clock": clock,
            "monotonic_secs": readMonotonicSecs(),
            "wall_unix_ts": readWallUnixSecs(),
        ]
        guard let reqJSON = try? VigilFFI.encodeJSON(req),
              let raw = try? ffi.peekClock(requestJSON: reqJSON),
              let reading = try? VigilFFI.dataOf(raw),
              let now = VigilFFI.jsonUInt64(reading["trusted_now"]),
              let tampered = VigilFFI.jsonBool(reading["clock_tampered"])
        else {
            return nil
        }
        if let nextClock = reading["clock"] as? [String: Any] {
            deviceClock = nextClock
        }
        lastClockVerified = VigilFFI.jsonBool(reading["clock_verified"]) ?? lastClockVerified
        lastClockTampered = tampered
        return (now, tampered)
    }

    func stopEnforcing() {
        lock.lock()
        defer { lock.unlock() }
        clearEnforcedLocked()
    }

    func currentPolicy() -> VigilVerifiedPolicy? {
        lock.lock()
        defer { lock.unlock() }
        return verifiedPolicy
    }

    func lacksList() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let verifiedPolicy else { return false }
        return verifiedPolicy.listToFetch != nil && listsBlkPath == nil && listsBlkB64 == nil
    }

    func verifiedGrants() -> [VigilVerifiedGrant] {
        lock.lock()
        defer { lock.unlock() }
        return grants
    }

    func verifiedGrant(id: String) -> VigilVerifiedGrant? {
        lock.lock()
        defer { lock.unlock() }
        return grants.first { $0.id == id }
    }

    func clockStatus() -> ClockStatus {
        lock.lock()
        defer { lock.unlock() }
        return ClockStatus(clockVerified: lastClockVerified, clockTampered: lastClockTampered)
    }

    /// Store a policy that Rust has already verified against the pinned moderator key, with the
    /// blocklist that belongs to it.
    ///
    /// The list is replaced along with the policy. When the policy names one and `listsBlkB64` is
    /// nil, Rust blocks what the policy does not decide by other rules and flags it.
    func update(
        verifiedPolicyJSON policyJSON: String,
        trustedNowUnixTS: UInt64,
        clockTampered: Bool,
        listsBlkB64: String? = nil
    ) {
        let monotonicNow = readMonotonicSecs()
        lock.lock()
        defer { lock.unlock() }
        self.verifiedPolicy = nil
        self.policyJSON = policyJSON
        self.listsBlkB64 = listsBlkB64
        self.listsBlkPath = nil
        self.trustedTimeAtAnchor = trustedNowUnixTS
        self.monotonicAtAnchor = monotonicNow
        self.anchorClockTampered = clockTampered || monotonicNow == 0
    }

    func updateBlocklist(listsBlkB64: String?) {
        lock.lock()
        defer { lock.unlock() }
        self.listsBlkB64 = listsBlkB64
    }

    /// Reset all in-memory state (for unit tests simulating an app/extension restart).
    func resetForTesting() {
        lock.lock()
        defer { lock.unlock() }
        clearEnforcedLocked()
        deviceClock = nil
        lastClockVerified = false
        lastClockTampered = false
        sharedContainer = nil
        sharedLists = nil
        lastLoadedFileSignature = nil
        lastLoadedHighWater = 0
        lastLoadedConfirmed = 0
        lastVerifiedVersion = 0
        lastVerifiedSha256 = nil
        didConfigureFromBundle = false
    }

    /// The current verified policy snapshot, or `nil` when none is available.
    /// `nil` ALWAYS means "block all traffic" (fail closed), never "nothing to enforce".
    public func snapshot() -> Snapshot? {
        lock.lock()
        defer { lock.unlock() }

        if sharedContainer != nil {
            reloadFromSharedContainerLockedIfChanged()
        }

        guard let policyJSON else { return nil }

        let trustedNow: UInt64
        let tampered: Bool

        if let clock = deviceClock {
            let req: [String: Any] = [
                "clock": clock,
                "monotonic_secs": readMonotonicSecs(),
                "wall_unix_ts": readWallUnixSecs(),
            ]
            guard let reqJSON = try? VigilFFI.encodeJSON(req),
                  let raw = try? ffi.peekClock(requestJSON: reqJSON),
                  let reading = try? VigilFFI.dataOf(raw),
                  let now = VigilFFI.jsonUInt64(reading["trusted_now"]),
                  let clockTampered = VigilFFI.jsonBool(reading["clock_tampered"])
            else {
                // Fail closed when Rust cannot determine trusted time.
                return nil
            }
            if let nextClock = reading["clock"] as? [String: Any] {
                deviceClock = nextClock
            }
            lastClockVerified = VigilFFI.jsonBool(reading["clock_verified"]) ?? lastClockVerified
            lastClockTampered = clockTampered
            trustedNow = now
            tampered = clockTampered
        } else {
            let (elapsed, wentBack) = readMonotonicSecs().subtractingReportingOverflow(monotonicAtAnchor)
            let (computedNow, overflowed) = trustedTimeAtAnchor.addingReportingOverflow(wentBack ? 0 : elapsed)
            trustedNow = overflowed ? trustedTimeAtAnchor : computedNow
            tampered = anchorClockTampered || wentBack || overflowed
        }

        let activeUsesJSON = grants.isEmpty ? nil : grantUsesJSON
        let grantsArrayJSON: String
        if activeUsesJSON != nil, !grants.isEmpty {
            grantsArrayJSON = "[\(grants.map { $0.grantJSON }.joined(separator: ","))]"
        } else {
            grantsArrayJSON = "[]"
        }

        let activeOfflineOpeningJSON = validatedOfflineOpeningJSONLocked()

        return Snapshot(
            policyJSON: policyJSON,
            listsBlkB64: listsBlkB64,
            listsBlkPath: listsBlkPath,
            grantsJSON: grantsArrayJSON,
            grantUsesJSON: activeUsesJSON,
            offlineOpeningJSON: activeOfflineOpeningJSON,
            trustedNow: trustedNow,
            clockTampered: tampered
        )
    }

    private func validatedOfflineOpeningJSONLocked() -> String? {
        guard let opening = offlineOpening else { return nil }
        let mono = readMonotonicSecs()
        let boot = mono == 0 ? "" : readBootID()
        let candidate: [String: Any] = [
            "opening": opening,
            "since_boot": [
                "boot": boot,
                "secs": mono,
            ],
        ]
        guard let reqJSON = try? VigilFFI.encodeJSON(["offline_opening": candidate]),
              let raw = try? ffi.showOfflineOpening(requestJSON: reqJSON),
              let data = try? VigilFFI.dataOf(raw),
              VigilFFI.jsonUInt64(data["left_secs"]) != nil
        else {
            return nil
        }
        return try? VigilFFI.encodeJSON(candidate)
    }

    private func reloadFromSharedContainerLockedIfChanged() {
        guard let container = sharedContainer else { return }
        let stateURL = container.stateFileURL
        guard FileManager.default.fileExists(atPath: stateURL.path) else {
            if lastLoadedFileSignature != "missing" {
                clearEnforcedLocked()
                lastLoadedFileSignature = "missing"
            }
            return
        }

        let signature: String
        if let attrs = try? FileManager.default.attributesOfItem(atPath: stateURL.path) {
            let mtime = (attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
            let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
            let inode = (attrs[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
            signature = "\(inode):\(size):\(mtime)"
        } else {
            signature = UUID().uuidString
        }

        if signature == lastLoadedFileSignature {
            return
        }
        lastLoadedFileSignature = signature

        guard let state = try? container.stateStore.load() else {
            // Damaged or unreadable state file -> fail closed.
            clearEnforcedLocked()
            return
        }
        if VigilFFI.jsonBool(state["ended"]) == true {
            clearEnforcedLocked()
            return
        }
        guard let moderatorPk = VigilFFI.jsonString(state["moderator_pk_b64"]),
              let userID = VigilFFI.jsonString(state["user_id"]),
              let deviceID = VigilFFI.jsonString(state["device_id"]),
              let storedPolicy = state["policy"] as? [String: Any],
              let envelope = storedPolicy["envelope"] as? [String: Any]
        else {
            clearEnforcedLocked()
            return
        }

        // Resume or refresh trusted time from saved high-water/confirmed timestamps.
        let highWater = VigilFFI.jsonUInt64(state["high_water_unix_ts"]) ?? 0
        let confirmed = VigilFFI.jsonUInt64(state["confirmed_unix_ts"]) ?? 0
        if deviceClock == nil || highWater > lastLoadedHighWater || confirmed > lastLoadedConfirmed {
            let resumeReq: [String: Any] = [
                "high_water_unix_ts": highWater,
                "confirmed_unix_ts": confirmed,
                "monotonic_secs": readMonotonicSecs(),
                "wall_unix_ts": readWallUnixSecs(),
            ]
            guard let reqJSON = try? VigilFFI.encodeJSON(resumeReq),
                  let raw = try? ffi.resumeClock(requestJSON: reqJSON),
                  let reading = try? VigilFFI.dataOf(raw),
                  let nextClock = reading["clock"] as? [String: Any]
            else {
                clearEnforcedLocked()
                return
            }
            deviceClock = nextClock
            lastClockVerified = VigilFFI.jsonBool(reading["clock_verified"]) ?? false
            lastClockTampered = VigilFFI.jsonBool(reading["clock_tampered"]) ?? false
            lastLoadedHighWater = highWater
            lastLoadedConfirmed = confirmed
        }

        // Verify the stored policy signature and rollback floor in Rust every time it reloads.
        let storedVersion = VigilFFI.jsonUInt64(storedPolicy["version"]) ?? 0
        let floorVersion = max(lastVerifiedVersion, storedVersion)
        let floorSha: String? = (floorVersion == lastVerifiedVersion && lastVerifiedSha256 != nil)
            ? lastVerifiedSha256
            : VigilFFI.jsonString(storedPolicy["sha256_hex"])

        guard let verified = try? VigilDeviceClient.verifyPolicy(
            ffi: ffi,
            envelope: envelope,
            moderatorPkB64: moderatorPk,
            userID: userID,
            deviceID: deviceID,
            lastVersion: floorVersion,
            lastSha256Hex: floorSha,
            trustedNow: nil
        ) else {
            clearEnforcedLocked()
            return
        }

        let listPath = verified.listToFetch.flatMap { sharedLists?.pathOf(digest: $0) }
        verifiedPolicy = verified
        policyJSON = verified.policyJSON
        listsBlkB64 = nil
        listsBlkPath = listPath
        lastVerifiedVersion = max(lastVerifiedVersion, verified.version)
        lastVerifiedSha256 = verified.sha256Hex

        let grantUses = (state["grant_uses"] as? [String: Any]) ?? [:]
        grantUsesJSON = try? VigilFFI.encodeJSON(grantUses)

        // Re-verify cached grant envelopes against the pinned moderator key in Rust.
        var verifiedGrantsList: [VigilVerifiedGrant] = []
        if let rawEnvelopes = state["grant_envelopes"] as? [Any], !rawEnvelopes.isEmpty,
           let clock = deviceClock,
           let peekReq = try? VigilFFI.encodeJSON([
               "clock": clock,
               "monotonic_secs": readMonotonicSecs(),
               "wall_unix_ts": readWallUnixSecs(),
           ]),
           let peekRaw = try? ffi.peekClock(requestJSON: peekReq),
           let peekData = try? VigilFFI.dataOf(peekRaw),
           let trustedNow = VigilFFI.jsonUInt64(peekData["trusted_now"])
        {
            for grantEnv in rawEnvelopes {
                if let grant = try? VigilDeviceClient.verifyGrant(
                    ffi: ffi,
                    envelope: grantEnv,
                    moderatorPkB64: moderatorPk,
                    deviceID: deviceID,
                    grantUses: grantUses,
                    trustedNow: trustedNow
                ) {
                    verifiedGrantsList.append(grant)
                }
            }
        }
        grants = verifiedGrantsList
        let offlineSection = state["offline_codes"] as? [String: Any]
        offlineOpening = offlineSection?["opening"] as? [String: Any]
    }

    private func clearEnforcedLocked() {
        verifiedPolicy = nil
        policyJSON = nil
        listsBlkB64 = nil
        listsBlkPath = nil
        grants = []
        grantUsesJSON = nil
        offlineOpening = nil
    }

    /// Seconds on a clock that nobody can set and that keeps counting during sleep. 0 if it failed.
    public static func monotonicSeconds() -> UInt64 {
        return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000_000_000
    }

    /// Identifier for the current OS boot session, or empty string if unreadable (fail closed).
    /// Prefers `kern.bootsessionuuid`; falls back to `kern.boottime` inside iOS app sandboxes.
    public static func bootIdentifier() -> String {
        var size: Int = 0
        if sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 {
            var buffer = [CChar](repeating: 0, count: size)
            if sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 {
                let uuid = String(cString: buffer).trimmingCharacters(in: .whitespacesAndNewlines)
                if !uuid.isEmpty {
                    return uuid
                }
            }
        }
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        var bootTime = timeval()
        var bootSize = MemoryLayout<timeval>.size
        if sysctl(&mib, UInt32(mib.count), &bootTime, &bootSize, nil, 0) == 0, bootTime.tv_sec > 0 {
            return "\(bootTime.tv_sec).\(bootTime.tv_usec)"
        }
        return ""
    }
}

/// Default tamper-signal sink for Network Extensions when no custom `onTamperSignal` hook is set.
/// Persists tamper events into the shared App Group event queue so the next heartbeat delivers them.
enum VigilSharedTamperSink {
    static func defaultHook() -> ((String, String) -> Void)? {
        guard let container = try? VigilSharedContainer.fromMainBundle() else {
            return nil
        }
        let queue = VigilEventQueue(store: container.eventsStore)
        return { kind, detail in
            queue.add(kind: kind, severity: "HIGH_TAMPER", detail: detail)
        }
    }
}

/// Seconds in which repeats of a report are counted instead of sent.
private let vigilReportIntervalSeconds = 60

/// Bounds how often each kind of report is sent, without losing count.
///
/// The first occurrence of a key is sent at once. Those that follow within the interval are counted,
/// and one report gives their number and the last detail when the interval ends. Each key therefore
/// causes at most one report per interval, so a slow hook cannot make a queue grow. Reports are sent
/// on a queue of their own, and a hook does not hold up traffic.
final class VigilReportLimiter<Key: Hashable>: @unchecked Sendable {
    struct Report {
        var count = 0
        var lastDetail = ""
        var onTamperSignal: ((String, String) -> Void)?
    }

    private let queue: DispatchQueue
    private let lock = NSLock()
    /// What has not been sent yet, for each key whose interval is running.
    private var pending: [Key: Report] = [:]
    private let send: (Key, Report) -> Void

    init(label: String, send: @escaping (Key, Report) -> Void) {
        self.queue = DispatchQueue(label: label)
        self.send = send
    }

    func report(_ key: Key, detail: String, to onTamperSignal: ((String, String) -> Void)?) {
        lock.lock()
        let isIntervalRunning = pending[key] != nil
        if isIntervalRunning {
            pending[key]?.count += 1
            pending[key]?.lastDetail = detail
            pending[key]?.onTamperSignal = onTamperSignal
        } else {
            pending[key] = Report()
        }
        lock.unlock()

        if !isIntervalRunning {
            let first = Report(count: 1, lastDetail: detail, onTamperSignal: onTamperSignal)
            queue.async { self.deliver(first, of: key) }
        }
    }

    /// Start the interval in which repeats are only counted, then send one report.
    private func deliver(_ report: Report, of key: Key) {
        queue.asyncAfter(deadline: .now() + .seconds(vigilReportIntervalSeconds)) {
            self.endInterval(of: key)
        }
        send(key, report)
    }

    private func endInterval(of key: Key) {
        lock.lock()
        let counted = pending[key]
        let hasRepeats = (counted?.count ?? 0) > 0
        pending[key] = hasRepeats ? Report() : nil
        lock.unlock()

        if hasRepeats, let counted {
            deliver(counted, of: key)
        }
    }
}

/// Passes on the findings that Rust returns with a decision.
///
/// Each provider holds one and calls it once per decision. Findings of one kind are rate-bounded by
/// `VigilReportLimiter`: a report gives how many there were and the last detail. The system log gets
/// each report, because no hook may be set. The detail can name a domain, so the log marks it private.
final class VigilFindingReporter: Sendable {
    private let limiter: VigilReportLimiter<String>

    init(provider: String) {
        let log = Logger(subsystem: "com.exokomodo.vigil", category: "finding")
        limiter = VigilReportLimiter(label: "com.exokomodo.vigil.findings") { kind, report in
            let detail = "\(report.lastDetail) (findings since the last report: \(report.count))"
            log.error("\(provider, privacy: .public) \(kind, privacy: .public): \(detail, privacy: .private)")
            report.onTamperSignal?(kind, detail)
        }
    }

    func report(kind: String?, detail: String, to onTamperSignal: ((String, String) -> Void)?) {
        guard let kind else { return }
        limiter.report(kind, detail: detail, to: onTamperSignal)
    }
}

/// The calls whose errors make a provider drop traffic.
enum VigilFFIOperation: String {
    case dnsQuery = "a DNS query"
    case dnsResponse = "a DNS response"
    case connection = "a connection"
    case url = "a URL"
}

/// Reports that `vigil-ffi` returned an error and that the provider dropped the traffic it was asked
/// about.
///
/// Errors of one operation are rate-bounded by `VigilReportLimiter`: a report gives how many there
/// were and the last message. Reports go to the system log and to the hook.
final class VigilFFIErrorReporter: Sendable {
    private let limiter: VigilReportLimiter<VigilFFIOperation>

    init(provider: String) {
        let log = Logger(subsystem: "com.exokomodo.vigil", category: "ffi")
        limiter = VigilReportLimiter(label: "com.exokomodo.vigil.ffi-errors") { operation, report in
            let detail = "\(provider) dropped \(operation.rawValue) because vigil-ffi returned an error: "
                + "\(report.lastDetail) (errors since the last report: \(report.count))"
            log.error("\(detail, privacy: .private)")
            // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be applied.
            report.onTamperSignal?("FIREWALL_RULE_TAMPER", detail)
        }
    }

    func report(
        _ error: Error,
        during operation: VigilFFIOperation,
        to onTamperSignal: ((String, String) -> Void)?
    ) {
        limiter.report(operation, detail: error.localizedDescription, to: onTamperSignal)
    }
}

/// Reports that IP packets were dropped because the shim could not take their headers apart.
///
/// Rate-bounded by `VigilReportLimiter`. A report gives how many there were and describes the last
/// one by its IP version and length only.
final class VigilUnparsedPacketReporter: Sendable {
    private let limiter: VigilReportLimiter<String>

    init(provider: String) {
        let log = Logger(subsystem: "com.exokomodo.vigil", category: "packet")
        limiter = VigilReportLimiter(label: "com.exokomodo.vigil.unparsed-packets") { _, report in
            let detail = "\(provider) dropped packets it could not parse, the last with \(report.lastDetail) "
                + "(packets since the last report: \(report.count))"
            log.error("\(detail, privacy: .public)")
            // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be applied.
            report.onTamperSignal?("FIREWALL_RULE_TAMPER", detail)
        }
    }

    func report(_ packet: Data, to onTamperSignal: ((String, String) -> Void)?) {
        let version = packet.first.map { "IP version \($0 >> 4)" } ?? "no IP header"
        limiter.report("unparsed", detail: "\(version), \(packet.count) bytes", to: onTamperSignal)
    }
}

/// Reports that a provider has no verified policy and is dropping traffic.
///
/// Each provider holds one. It writes one system log entry and calls the tamper hook once, waiting
/// for a hook to be attached if there is none yet.
final class VigilMissingPolicySignal: @unchecked Sendable {
    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "policy")

    private let provider: String
    private let lock = NSLock()
    private var isLogged = false
    private var isDelivered = false

    init(provider: String) {
        self.provider = provider
    }

    func report(to onTamperSignal: ((String, String) -> Void)?) {
        let detail = "\(provider) has no verified policy and is dropping traffic"

        lock.lock()
        let shouldLog = !isLogged
        let shouldDeliver = !isDelivered && onTamperSignal != nil
        isLogged = true
        isDelivered = isDelivered || shouldDeliver
        lock.unlock()

        if shouldLog {
            Self.log.fault("\(detail, privacy: .public)")
        }
        if shouldDeliver {
            // The nearest kind that `TamperEventKind` knows: the filter's rules are not in place.
            onTamperSignal?("FIREWALL_RULE_TAMPER", detail)
        }
    }
}
