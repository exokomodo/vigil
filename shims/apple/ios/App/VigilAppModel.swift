// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Observable state holder connecting the SwiftUI iOS app to `VigilDeviceClient`,
// the shared App Group container, and `VigilBackgroundRefresh`.

import Foundation
import VigilAppleShims

@MainActor
final class VigilAppModel: ObservableObject {
    @Published var status: VigilClientStatus
    @Published var readings: [Reading] = []
    @Published var isBusy = false
    @Published var showEnrollmentSheet = false
    @Published var pendingEnrollmentInput = ""
    @Published var errorMessage: String?

    private let client: VigilDeviceClient?
    private let workerQueue = DispatchQueue(label: "com.exokomodo.vigil.client.ui", qos: .userInitiated)

    init() {
        let createdClient = Self.makeClient(facts: VigilIOSFacts())
        self.client = createdClient
        self.status = createdClient?.status() ?? VigilClientStatus(
            enrolled: false,
            released: false,
            ended: false,
            endReported: false,
            endNotCounted: false,
            deviceID: nil,
            deviceShortIDHex: nil,
            serverURL: nil,
            moderatorName: "",
            policyVersion: nil,
            hasVerifiedPolicy: false,
            lastContactUnixSecs: nil,
            clockTampered: false,
            clockVerified: false,
            lastError: nil
        )

        VigilBackgroundRefresh.shared.register {
            Self.makeClient(facts: VigilIOSFacts(backgroundFallbackName: "iPhone"))
        }
    }

    /// Refresh measured device readings and client status when the app becomes active.
    /// Does not touch the Keychain or create a key while unenrolled.
    func refreshOnActive() async {
        if let client {
            let current = client.status()
            status = current
            if current.enrolled {
                await syncNow()
            }
        }
        readings = await Reading.all(policyVersion: status.policyVersion)
    }

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == "vigil" else { return }
        pendingEnrollmentInput = url.absoluteString
        showEnrollmentSheet = true
    }

    func enroll(rawInput: String) async -> Bool {
        errorMessage = nil
        let config: VigilEnrollmentConfig
        do {
            config = try VigilEnrollmentConfig.parse(rawInput)
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
        guard let client else {
            errorMessage = "Shared app storage is unavailable on this device."
            return false
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let enrolledStatus: VigilClientStatus = try await withCheckedThrowingContinuation { continuation in
                workerQueue.async {
                    do {
                        _ = try client.enroll(with: config)
                        if let nextWait = client.syncOnce() {
                            VigilBackgroundRefresh.shared.scheduleNext(afterSeconds: nextWait)
                        }
                        continuation.resume(returning: client.status())
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
            status = enrolledStatus
            readings = await Reading.all(policyVersion: status.policyVersion)
            pendingEnrollmentInput = ""
            showEnrollmentSheet = false
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    func syncNow() async {
        guard let client, !isBusy else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        let updatedStatus: VigilClientStatus = await withCheckedContinuation { continuation in
            workerQueue.async {
                if let nextWait = client.syncOnce() {
                    VigilBackgroundRefresh.shared.scheduleNext(afterSeconds: nextWait)
                } else {
                    VigilBackgroundRefresh.shared.cancelPending()
                }
                continuation.resume(returning: client.status())
            }
        }
        status = updatedStatus
        errorMessage = updatedStatus.lastError
        readings = await Reading.all(policyVersion: status.policyVersion)
    }

    nonisolated private static func makeClient(facts: VigilDeviceFacts) -> VigilDeviceClient? {
        guard let container = try? VigilSharedContainer.fromMainBundle() else {
            return nil
        }
        VigilPolicyStore.shared.configureSharedContainer(container)
        let key = VigilKeychainDeviceKey.fromMainBundle()
        let events = VigilEventQueue(store: container.eventsStore, nowUnixSecs: { facts.wallUnixSecs() })
        let lists = VigilLists(folderURL: container.listsDirectoryURL)
        let journal = VigilJournal(store: container.journalStore, key: key, events: events)
        let releaseHandler = VigilAppleReleaseHandler(
            key: key,
            journal: journal,
            events: events,
            lists: lists,
            extraTeardown: {
                try VigilIOSFacts.disableNetworkExtensionsAfterVerifiedRelease()
            }
        )
        return VigilDeviceClient(
            store: container.stateStore,
            key: key,
            transport: VigilURLSessionTransport(),
            facts: facts,
            events: events,
            lists: lists,
            journal: journal,
            policyStore: .shared,
            releaseHandler: releaseHandler
        )
    }
}
