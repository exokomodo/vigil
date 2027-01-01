// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// iOS-specific device facts, measured health probes, and post-release OS teardown.

import Foundation
import NetworkExtension
import UIKit
import VigilAppleShims

private final class IOSLockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: Value

    init(_ value: Value) {
        self.storage = value
    }

    func set(_ value: Value) {
        lock.lock()
        storage = value
        lock.unlock()
    }

    func get() -> Value {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

/// Supplies iOS platform facts and measured health flags to `VigilDeviceClient`.
/// What cannot be measured is returned as `nil` (never defaulted to healthy).
final class VigilIOSFacts: VigilDeviceFacts, @unchecked Sendable {
    private let name: String
    private let osVer: String
    private let clientVer: String

    @MainActor
    init() {
        self.name = UIDevice.current.name
        self.osVer = UIDevice.current.systemVersion
        self.clientVer = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
    }

    /// Background-safe initializer when launched without a main-actor UI context.
    init(backgroundFallbackName: String = "iPhone") {
        let ver = ProcessInfo.processInfo.operatingSystemVersion
        self.name = backgroundFallbackName
        self.osVer = "\(ver.majorVersion).\(ver.minorVersion).\(ver.patchVersion)"
        self.clientVer = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
    }

    func monotonicSecs() -> UInt64 {
        VigilPolicyStore.monotonicSeconds()
    }

    func bootID() -> String {
        VigilPolicyStore.bootIdentifier()
    }

    func wallUnixSecs() -> UInt64 {
        UInt64(max(0, Date().timeIntervalSince1970))
    }

    func platform() -> String {
        "ios"
    }

    func deviceName() -> String {
        name
    }

    func osVersion() -> String {
        osVer
    }

    func clientVersion() -> String {
        clientVer
    }

    func protectionTier() -> String {
        "TIER_1_STANDARD"
    }

    func measureHealth() -> VigilMeasuredHealth {
        let filterEnabled = Self.measureFilterEnabled()
        let tunnelEnabled = Self.measureTunnelEnabled()
        let networkActive: Bool?
        switch (filterEnabled, tunnelEnabled) {
        case (.some(true), _), (_, .some(true)):
            networkActive = true
        case (.some(false), .some(false)):
            networkActive = false
        default:
            networkActive = nil
        }

        // iOS does not expose supervision/MDM status to the app, and no DNS proxy extension runs yet.
        return VigilMeasuredHealth(
            networkFilterActive: networkActive,
            dnsProxyActive: false,
            deviceOwnerOrMDMActive: nil
        )
    }

    func pause(secs: UInt64) {
        Thread.sleep(forTimeInterval: TimeInterval(secs))
    }

    /// Disable any active `NEFilterManager` or `NETunnelProviderManager` configurations after
    /// Rust has verified a co-signed release.
    static func disableNetworkExtensionsAfterVerifiedRelease() throws {
        let filterSem = DispatchSemaphore(value: 0)
        let filterError = IOSLockedBox<Error?>(nil)
        let filterManager = NEFilterManager.shared()
        filterManager.loadFromPreferences { error in
            if let error {
                filterError.set(error)
                filterSem.signal()
                return
            }
            if filterManager.isEnabled {
                filterManager.isEnabled = false
                filterManager.saveToPreferences { saveError in
                    filterError.set(saveError)
                    filterSem.signal()
                }
            } else {
                filterSem.signal()
            }
        }
        _ = filterSem.wait(timeout: .now() + .seconds(10))

        let tunnelSem = DispatchSemaphore(value: 0)
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            guard let managers, !managers.isEmpty else {
                tunnelSem.signal()
                return
            }
            let group = DispatchGroup()
            for manager in managers {
                manager.connection.stopVPNTunnel()
                if manager.isEnabled {
                    group.enter()
                    manager.isEnabled = false
                    manager.saveToPreferences { _ in group.leave() }
                }
            }
            group.notify(queue: .global()) {
                tunnelSem.signal()
            }
        }
        _ = tunnelSem.wait(timeout: .now() + .seconds(10))

        if let error = filterError.get() {
            throw error
        }
    }

    private static func measureFilterEnabled() -> Bool? {
        let sem = DispatchSemaphore(value: 0)
        let result = IOSLockedBox<Bool?>(nil)
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            if error == nil {
                result.set(manager.isEnabled)
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .seconds(3))
        return result.get()
    }

    private static func measureTunnelEnabled() -> Bool? {
        let sem = DispatchSemaphore(value: 0)
        let result = IOSLockedBox<Bool?>(nil)
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if error == nil, let managers {
                result.set(managers.contains { $0.isEnabled && $0.connection.status == .connected })
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .seconds(3))
        return result.get()
    }
}
