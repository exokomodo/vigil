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
    public typealias Snapshot = (policyJSON: String, trustedNow: UInt64, clockTampered: Bool)

    public static let shared = VigilPolicyStore()

    private let lock = NSLock()
    private var policyJSON: String?
    private var listsBlkB64: String?
    private var trustedNowOffset: Int64 = 0
    private var clockTampered: Bool = false

    private init() {}

    /// Store a policy that Rust has already verified against the pinned moderator key.
    func update(
        verifiedPolicyJSON policyJSON: String,
        trustedNowUnixTS: UInt64,
        clockTampered: Bool,
        listsBlkB64: String? = nil
    ) {
        lock.lock()
        defer { lock.unlock() }
        self.policyJSON = policyJSON
        if let listsBlkB64 {
            self.listsBlkB64 = listsBlkB64
        }
        let wallNow = Int64(Date().timeIntervalSince1970)
        self.trustedNowOffset = Int64(bitPattern: trustedNowUnixTS) - wallNow
        self.clockTampered = clockTampered
    }

    func updateBlocklist(listsBlkB64: String?) {
        lock.lock()
        defer { lock.unlock() }
        self.listsBlkB64 = listsBlkB64
    }

    public func blocklistB64() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return listsBlkB64
    }

    /// The current policy, or nil when none has arrived. Nil means "block", never "nothing to enforce".
    public func snapshot() -> Snapshot? {
        lock.lock()
        defer { lock.unlock() }
        guard let policyJSON else { return nil }
        let wallNow = Int64(Date().timeIntervalSince1970)
        let trusted = UInt64(max(0, wallNow + trustedNowOffset))
        return (policyJSON, trusted, clockTampered)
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
