// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin iOS/iPadOS Tier 1 `FamilyControls` / `ManagedSettings` / `DeviceActivity`
// shielding shim and authorization-revocation signal emitter.
// Contains zero duplicated policy, cryptographic, or blocklist logic.

import Foundation

/// Structured tamper/lifecycle signal emitted when Screen Time / FamilyControls
/// authorization is revoked or degraded on Tier 1 iOS devices.
public struct VigilFamilyControlsSignal: Codable, Sendable {
    public let kind: String
    public let severity: String
    public let detail: String
    public let timestampUnix: UInt64

    public init(kind: String, severity: String, detail: String, timestampUnix: UInt64) {
        self.kind = kind
        self.severity = severity
        self.detail = detail
        self.timestampUnix = timestampUnix
    }
}

/// Callback invoked whenever authorization status degrades or is revoked so the container
/// app / heartbeat loop immediately queues a signed tamper event to `vigil-server`.
public typealias VigilSignalHandler = @Sendable (VigilFamilyControlsSignal) -> Void

#if os(iOS) && canImport(FamilyControls) && canImport(ManagedSettings) && canImport(DeviceActivity)
import DeviceActivity
import FamilyControls
import ManagedSettings

@available(iOS 16.0, *)
public final class VigilFamilyControlsBridge {
    private let managedStore = ManagedSettingsStore()
    private let activityCenter = DeviceActivityCenter()
    private let onSignal: VigilSignalHandler

    public init(onSignal: @escaping VigilSignalHandler) {
        self.onSignal = onSignal
    }

    /// Request individual or child FamilyControls authorization.
    /// Emits an immediate tamper signal if authorization is denied or later revoked.
    public func requestAuthorization(for member: FamilyControlsMember = .individual) async throws {
        do {
            try await AuthorizationCenter.shared.requestAuthorization(for: member)
        } catch {
            emitRevocationSignal(detail: "FamilyControls authorization denied: \(error.localizedDescription)")
            throw error
        }
    }

    /// Inspect current `AuthorizationCenter.shared.authorizationStatus`; if revoked,
    /// emit a `HIGH_TAMPER` signal (`UNINSTALL_ATTEMPT`) for immediate upload to `vigil-server`.
    public func verifyAuthorizationOrEmitTamper() -> Bool {
        let status = AuthorizationCenter.shared.authorizationStatus
        if status == .approved {
            return true
        }
        emitRevocationSignal(detail: "FamilyControls authorization status changed to \(status)")
        return false
    }

    /// Apply Tier 1 `ManagedSettings` shields for selected apps, categories, web domains,
    /// automatic adult web-content filtering, and app-removal prevention.
    public func applyShields(
        selection: FamilyActivitySelection,
        blockAdultWebContent: Bool = true,
        denyAppRemoval: Bool = true
    ) {
        managedStore.shield.applications = selection.applicationTokens.isEmpty ? nil : selection.applicationTokens
        managedStore.shield.applicationCategories = selection.categoryTokens.isEmpty
            ? nil
            : .specific(selection.categoryTokens)
        managedStore.shield.webDomains = selection.webDomainTokens.isEmpty ? nil : selection.webDomainTokens

        if blockAdultWebContent {
            managedStore.webContent.blockedByFilter = .auto()
        }
        managedStore.application.denyAppRemoval = denyAppRemoval
    }

    /// Register a daily `DeviceActivitySchedule` curfew window (e.g., 22:30 -> 06:30)
    /// derived from the Moderator-signed Vigil policy schedule.
    public func registerCurfewSchedule(
        scheduleID: String,
        startHour: Int,
        startMinute: Int,
        endHour: Int,
        endMinute: Int
    ) throws {
        let schedule = DeviceActivitySchedule(
            intervalStart: DateComponents(hour: startHour, minute: startMinute),
            intervalEnd: DateComponents(hour: endHour, minute: endMinute),
            repeats: true
        )
        let activityName = DeviceActivityName(rawValue: "com.exokomodo.vigil.curfew.\(scheduleID)")
        try activityCenter.startMonitoring(activityName, during: schedule)
    }

    /// Tear down all shields and schedules strictly after `vigil-ffi` verifies a Moderator
    /// `UnenrollGrant` or offline break-glass action code `9` (`clean_unenroll`).
    public func clearAllShieldsForVerifiedUnenroll() {
        managedStore.clearAllSettings()
        activityCenter.stopMonitoring()
    }

    private func emitRevocationSignal(detail: String) {
        let now = UInt64(max(0, Date().timeIntervalSince1970))
        onSignal(
            VigilFamilyControlsSignal(
                kind: "UNINSTALL_ATTEMPT",
                severity: "HIGH_TAMPER",
                detail: detail,
                timestampUnix: now
            )
        )
    }
}
#else
/// Non-iOS compilation stub keeping `VigilAppleShims` cross-platform parseable on macOS toolchains.
public final class VigilFamilyControlsBridge {
    private let onSignal: VigilSignalHandler

    public init(onSignal: @escaping VigilSignalHandler) {
        self.onSignal = onSignal
    }

    public func verifyAuthorizationOrEmitTamper() -> Bool {
        let now = UInt64(max(0, Date().timeIntervalSince1970))
        onSignal(
            VigilFamilyControlsSignal(
                kind: "UNINSTALL_ATTEMPT",
                severity: "HIGH_TAMPER",
                detail: "FamilyControls framework unavailable on this target",
                timestampUnix: now
            )
        )
        return false
    }

    public func clearAllShieldsForVerifiedUnenroll() {}
}
#endif
