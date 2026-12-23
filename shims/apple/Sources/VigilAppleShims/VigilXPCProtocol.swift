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
    /// `VigilPolicyStore`, and must ignore `grantsJSON` until `vigil-ffi` can verify a grant (#28).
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
/// `VigilFilterDataProvider`, `VigilDNSProxyProvider`, and XPC reloads.
///
/// Only code in this module can write to it. A public way in must take a signed envelope and pass it
/// through `vigil_ffi_verify_policy` with the pinned moderator key. The store holds no grants, because
/// `vigil-ffi` cannot verify one yet (#28).
public final class VigilPolicyStore: @unchecked Sendable {
    public typealias Snapshot = (
        policyJSON: String,
        listsBlkB64: String?,
        trustedNow: UInt64,
        clockTampered: Bool
    )

    public static let shared = VigilPolicyStore()

    private let lock = NSLock()
    private var policyJSON: String?
    private var listsBlkB64: String?
    private var trustedTimeAtAnchor: UInt64 = 0
    private var monotonicAtAnchor: UInt64 = 0
    private var clockTampered: Bool = false

    private init() {}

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
        let monotonicNow = Self.monotonicSeconds()
        lock.lock()
        defer { lock.unlock() }
        self.policyJSON = policyJSON
        self.listsBlkB64 = listsBlkB64
        self.trustedTimeAtAnchor = trustedNowUnixTS
        self.monotonicAtAnchor = monotonicNow
        self.clockTampered = clockTampered || monotonicNow == 0
    }

    func updateBlocklist(listsBlkB64: String?) {
        lock.lock()
        defer { lock.unlock() }
        self.listsBlkB64 = listsBlkB64
    }

    /// The current policy, or nil when none has arrived. Nil means "block", never "nothing to enforce".
    ///
    /// Trusted time is the time handed over with the policy plus the monotonic time since then. The
    /// wall clock has no part in it. `ClockGuard` in `vigil-core` should decide this from both clocks
    /// and a server-signed time, but `vigil-ffi` does not expose it yet, so nothing here notices a
    /// wall clock that was changed. A monotonic reading that cannot be used counts as tampering.
    public func snapshot() -> Snapshot? {
        lock.lock()
        defer { lock.unlock() }
        guard let policyJSON else { return nil }
        let (elapsed, wentBack) = Self.monotonicSeconds().subtractingReportingOverflow(monotonicAtAnchor)
        let (trustedNow, overflowed) = trustedTimeAtAnchor.addingReportingOverflow(wentBack ? 0 : elapsed)
        return (
            policyJSON,
            listsBlkB64,
            overflowed ? trustedTimeAtAnchor : trustedNow,
            clockTampered || wentBack || overflowed
        )
    }

    /// Seconds on a clock that nobody can set and that keeps counting during sleep. 0 if it failed.
    private static func monotonicSeconds() -> UInt64 {
        return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000_000_000
    }
}

/// Passes on every finding that Rust returns with a decision.
///
/// Each provider holds one and calls it once per decision. The hook runs on its own queue, so a slow
/// one does not hold up traffic. The system log gets the kind in any case, because no hook may be set.
/// The detail can name a domain, so the log marks it private.
final class VigilFindingReporter: @unchecked Sendable {
    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "finding")

    private let provider: String
    private let queue = DispatchQueue(label: "com.exokomodo.vigil.findings")

    init(provider: String) {
        self.provider = provider
    }

    func report(kind: String?, detail: String, to onTamperSignal: ((String, String) -> Void)?) {
        guard let kind else { return }
        Self.log.error("\(self.provider, privacy: .public) \(kind, privacy: .public): \(detail, privacy: .private)")
        if let onTamperSignal {
            queue.async { onTamperSignal(kind, detail) }
        }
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
/// The first error of an operation is reported at once. Errors that follow within `intervalSeconds`
/// are counted, and one report gives their number and the last message when the interval ends. Each
/// operation therefore causes at most one report per interval, and no error goes uncounted while the
/// provider runs. Reports go to the system log and to the hook, on a queue of their own.
final class VigilFFIErrorReporter: @unchecked Sendable {
    private struct Pending {
        var errors = 0
        var lastMessage = ""
        var onTamperSignal: ((String, String) -> Void)?
    }

    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "ffi")
    private static let intervalSeconds = 60

    private let provider: String
    private let queue = DispatchQueue(label: "com.exokomodo.vigil.ffi-errors")
    private let lock = NSLock()
    /// Errors not reported yet, for each operation whose interval is running.
    private var pending: [VigilFFIOperation: Pending] = [:]

    init(provider: String) {
        self.provider = provider
    }

    func report(
        _ error: Error,
        during operation: VigilFFIOperation,
        to onTamperSignal: ((String, String) -> Void)?
    ) {
        let message = error.localizedDescription
        lock.lock()
        let isIntervalRunning = pending[operation] != nil
        if isIntervalRunning {
            pending[operation]?.errors += 1
            pending[operation]?.lastMessage = message
            pending[operation]?.onTamperSignal = onTamperSignal
        } else {
            pending[operation] = Pending()
        }
        lock.unlock()

        if !isIntervalRunning {
            queue.async {
                self.deliver(
                    Pending(errors: 1, lastMessage: message, onTamperSignal: onTamperSignal),
                    during: operation
                )
            }
        }
    }

    /// Send one report and start the interval in which further errors are only counted.
    private func deliver(_ report: Pending, during operation: VigilFFIOperation) {
        let detail = "\(provider) dropped \(operation.rawValue) because vigil-ffi returned an error: "
            + "\(report.lastMessage) (errors since the last report: \(report.errors))"
        Self.log.error("\(detail, privacy: .private)")
        queue.asyncAfter(deadline: .now() + .seconds(Self.intervalSeconds)) {
            self.endInterval(of: operation)
        }
        // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be applied.
        report.onTamperSignal?("FIREWALL_RULE_TAMPER", detail)
    }

    private func endInterval(of operation: VigilFFIOperation) {
        lock.lock()
        let counted = pending[operation]
        let hasErrors = (counted?.errors ?? 0) > 0
        pending[operation] = hasErrors ? Pending() : nil
        lock.unlock()

        if hasErrors, let counted {
            deliver(counted, during: operation)
        }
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
