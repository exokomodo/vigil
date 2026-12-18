// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// XPC protocol bridging the macOS Network System Extension (`VigilFilterDataProvider` /
// `VigilDNSProxyProvider`) and the root-owned Rust `LaunchDaemon` watchdog (`vigil-daemon`).

import Foundation

/// Mach service name registered by `com.exokomodo.vigil.daemon.plist`.
public let vigilDaemonMachServiceName = "com.exokomodo.vigil.daemon.xpc"

/// XPC interface exposed by the System Extension to receive verified policy updates
/// and report live health/tamper telemetry back to the Rust `LaunchDaemon`.
@objc public protocol VigilExtensionXPCProtocol {
    /// Push a freshly verified canonical policy JSON and active UnlockGrants JSON into the extension.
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
    func fetchActivePolicy(reply: @escaping (String?, String?, UInt64, Bool) -> Void)
}

/// Thread-safe holder for the latest Rust-verified policy snapshot shared between
/// `VigilFilterDataProvider`, `VigilDNSProxyProvider`, and XPC reloads.
public final class VigilPolicyStore: @unchecked Sendable {
    public static let shared = VigilPolicyStore()

    private let lock = NSLock()
    private var policyJSON: String?
    private var grantsJSON: String = "[]"
    private var listsBlkB64: String?
    private var trustedNowOffset: Int64 = 0
    private var clockTampered: Bool = false

    private init() {}

    public func update(
        policyJSON: String,
        grantsJSON: String,
        trustedNowUnixTS: UInt64,
        clockTampered: Bool,
        listsBlkB64: String? = nil
    ) {
        lock.lock()
        defer { lock.unlock() }
        self.policyJSON = policyJSON
        self.grantsJSON = grantsJSON
        if let listsBlkB64 {
            self.listsBlkB64 = listsBlkB64
        }
        let wallNow = Int64(Date().timeIntervalSince1970)
        self.trustedNowOffset = Int64(bitPattern: trustedNowUnixTS) - wallNow
        self.clockTampered = clockTampered
    }

    public func updateBlocklist(listsBlkB64: String?) {
        lock.lock()
        defer { lock.unlock() }
        self.listsBlkB64 = listsBlkB64
    }

    public func blocklistB64() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return listsBlkB64
    }

    public func snapshot() -> (policyJSON: String, grantsJSON: String, trustedNow: UInt64, clockTampered: Bool)? {
        lock.lock()
        defer { lock.unlock() }
        guard let policyJSON else { return nil }
        let wallNow = Int64(Date().timeIntervalSince1970)
        let trusted = UInt64(max(0, wallNow + trustedNowOffset))
        return (policyJSON, grantsJSON, trusted, clockTampered)
    }
}
