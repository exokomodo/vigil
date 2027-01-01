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

    // Offline break-glass code state.
    @Published var offlineState = VigilOfflineCodeState(challenge: nil, activeLeftSecs: nil)
    @Published var offlineStatusMessage: String?
    @Published var offlineIsError = false
    @Published var isRedeemingCode = false

    // Access request (Ask) state.
    @Published var accessRequests = VigilAccessRequestsShown(
        waiting: nil,
        listed: nil,
        isCurrent: false,
        hasArrived: false
    )
    @Published var askErrorMessage: String?
    @Published var askWasLoaded = false
    @Published var isAskBusy = false

    private let client: VigilDeviceClient?
    private let workerQueue = DispatchQueue(label: "com.exokomodo.vigil.client.ui", qos: .userInitiated)
    private var syncedMissingApprovalIDs: Set<String> = []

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
            offlinePauseLeftSecs: nil,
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

    // MARK: - Offline Break-Glass Codes

    func loadOfflineState() async {
        guard let client else {
            offlineState = VigilOfflineCodeState(challenge: nil, activeLeftSecs: nil)
            return
        }
        let result: (VigilOfflineCodeState, VigilClientStatus) = await withCheckedContinuation { continuation in
            workerQueue.async {
                continuation.resume(returning: (client.offlineCodeState(), client.status()))
            }
        }
        offlineState = result.0
        status = result.1
    }

    func refreshOfflineCountdown() async {
        guard let client else { return }
        let wasActive = offlineState.activeLeftSecs != nil
        let left: UInt64? = await withCheckedContinuation { continuation in
            workerQueue.async {
                continuation.resume(returning: client.offlineOpeningLeftSecs())
            }
        }
        offlineState = VigilOfflineCodeState(challenge: offlineState.challenge, activeLeftSecs: left)
        if wasActive && left == nil {
            if !offlineIsError && offlineStatusMessage != nil {
                offlineStatusMessage = "The time of the code is over. Filtering has resumed."
            }
            let updated: VigilClientStatus = await withCheckedContinuation { continuation in
                workerQueue.async {
                    continuation.resume(returning: client.status())
                }
            }
            status = updated
        }
    }

    func issueNewOfflineChallenge() async {
        guard let client, !isRedeemingCode else { return }
        isRedeemingCode = true
        defer { isRedeemingCode = false }

        let next: VigilOfflineCodeState = await withCheckedContinuation { continuation in
            workerQueue.async {
                let challenge = client.offlineChallenge(issueNew: true)
                let left = client.offlineOpeningLeftSecs()
                continuation.resume(returning: VigilOfflineCodeState(challenge: challenge, activeLeftSecs: left))
            }
        }
        offlineState = next
        if next.challenge == nil {
            offlineIsError = true
            offlineStatusMessage = "Vigil could not create a new challenge. Restart this device and try again."
        } else {
            offlineIsError = false
            offlineStatusMessage = "A new challenge is ready. Read this one to your ally."
        }
    }

    func redeemOfflineCode(_ rawCode: String) async -> Bool {
        let trimmed = rawCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            offlineIsError = true
            offlineStatusMessage = "Type the code that your ally gave you."
            return false
        }
        guard let client else {
            offlineIsError = true
            offlineStatusMessage = "Shared app storage is unavailable on this device."
            return false
        }
        guard !isRedeemingCode else { return false }
        isRedeemingCode = true
        defer { isRedeemingCode = false }

        let outcome: (VigilOfflineCodeResult, VigilOfflineCodeState, VigilClientStatus) =
            await withCheckedContinuation { continuation in
                workerQueue.async {
                    let result = client.redeemOfflineCode(trimmed)
                    let state = client.offlineCodeState()
                    let status = client.status()
                    continuation.resume(returning: (result, state, status))
                }
            }

        offlineState = outcome.1
        status = outcome.2

        switch outcome.0 {
        case .accepted(let leftSecs):
            offlineIsError = false
            let durationText = leftSecs > 0
                ? " for \(VigilDurationFormat.hoursAndMinutes(leftSecs))"
                : ""
            offlineStatusMessage = "The code is right, and filtering is paused\(durationText). Heartbeats and reports continue."
            return true
        case .rateLimited(let waitSecs):
            offlineIsError = true
            offlineStatusMessage = "There were too many wrong codes. You can try again in \(VigilDurationFormat.hoursAndMinutes(waitSecs))."
            return false
        case .refused(let code):
            offlineIsError = true
            offlineStatusMessage = Self.offlineRefusalMessage(code: code)
            return false
        }
    }

    private static func offlineRefusalMessage(code: String?) -> String {
        switch code {
        case "wrong_code":
            return "This is not the code for the challenge above. Nothing was opened. Check both with your ally."
        case "used_up":
            return "This challenge was already used. Read the new challenge above to your ally."
        case "other_device":
            return "That challenge did not match this device. Read the new challenge above to your ally."
        case "clock_tampered":
            return "The clock on this device cannot be trusted right now. An offline code cannot pause filtering until the clock is verified with your Vigil server."
        case "start_unknown":
            return "iOS could not report when this device started, so Vigil would not know when to close the filter again. Nothing was opened. Restart this device and try again."
        case "not_enrolled":
            return "This device is not enrolled with Vigil."
        case "no_challenge":
            return "No challenge is active yet. Tap \"New challenge\" and try again."
        default:
            return "Vigil could not verify this code. Nothing was opened. Try again."
        }
    }

    // MARK: - Access Requests (Ask Your Ally)

    func refreshAccessRequests() async {
        guard let client else { return }
        let shown: VigilAccessRequestsShown = await withCheckedContinuation { continuation in
            workerQueue.async {
                if client.accessRequests.isWaiting() {
                    _ = client.sendWaitingAccessRequest(byItself: true)
                }
                client.refreshAccessRequests()
                continuation.resume(returning: client.shownAccessRequests())
            }
        }
        accessRequests = shown
        askWasLoaded = true

        // If the server claims a request was approved but this device does not hold the
        // locally verified signed grant yet, run a heartbeat sync once per request ID.
        let missingIDs = (shown.listed ?? []).compactMap { item -> String? in
            if case .approvalMissing = item.state, !syncedMissingApprovalIDs.contains(item.id) {
                return item.id
            }
            return nil
        }
        if !missingIDs.isEmpty {
            syncedMissingApprovalIDs.formUnion(missingIDs)
            await syncNow()
            let updated: VigilAccessRequestsShown = await withCheckedContinuation { continuation in
                workerQueue.async {
                    continuation.resume(returning: client.shownAccessRequests())
                }
            }
            accessRequests = updated
        }
    }

    func submitAccessRequest(askedFor: VigilAskedFor, secs: UInt64, reason: String) async -> Bool {
        askErrorMessage = nil
        guard let client else {
            askErrorMessage = "Shared app storage is unavailable on this device."
            return false
        }
        guard status.enrolled && !status.ended else {
            askErrorMessage = "This device is not enrolled with Vigil."
            return false
        }
        guard !isAskBusy else { return false }
        isAskBusy = true
        defer { isAskBusy = false }

        do {
            let (arrived, shown): (Bool, VigilAccessRequestsShown) =
                try await withCheckedThrowingContinuation { continuation in
                    workerQueue.async {
                        do {
                            try client.prepareAndQueueAccessRequest(
                                askedFor: askedFor,
                                secs: secs,
                                reason: reason
                            )
                            let didArrive = client.sendWaitingAccessRequest(byItself: false)
                            continuation.resume(returning: (didArrive, client.shownAccessRequests()))
                        } catch {
                            continuation.resume(throwing: error)
                        }
                    }
                }
            accessRequests = shown
            askWasLoaded = true
            if arrived {
                await syncNow()
            }
            return true
        } catch let refusal as VigilFFIRefusal {
            askErrorMessage = Self.askRefusalMessage(code: refusal.code)
            return false
        } catch {
            askErrorMessage = "This request could not be prepared. Nothing was sent. Try again."
            return false
        }
    }

    func retryWaitingAccessRequest() async {
        guard let client, !isAskBusy else { return }
        isAskBusy = true
        defer { isAskBusy = false }

        let (arrived, shown): (Bool, VigilAccessRequestsShown) = await withCheckedContinuation { continuation in
            workerQueue.async {
                let didArrive = client.sendWaitingAccessRequest(byItself: false)
                continuation.resume(returning: (didArrive, client.shownAccessRequests()))
            }
        }
        accessRequests = shown
        if arrived {
            await syncNow()
        }
    }

    func discardWaitingAccessRequest() async {
        guard let client, !isAskBusy else { return }
        isAskBusy = true
        defer { isAskBusy = false }

        let shown: VigilAccessRequestsShown = await withCheckedContinuation { continuation in
            workerQueue.async {
                client.discardWaitingAccessRequest()
                continuation.resume(returning: client.shownAccessRequests())
            }
        }
        accessRequests = shown
    }

    func forgetAccessRequestArrival() {
        guard let client else { return }
        workerQueue.async {
            client.forgetAccessRequestArrival()
        }
        accessRequests = VigilAccessRequestsShown(
            waiting: accessRequests.waiting,
            listed: accessRequests.listed,
            isCurrent: accessRequests.isCurrent,
            hasArrived: false
        )
    }

    private static func askRefusalMessage(code: String?) -> String {
        switch code {
        case "no_reason":
            return "Write why you need it, so your ally can decide. Nothing was sent."
        case "reason_too_long":
            return "Your reason is too long. Use at most 2,000 characters. Nothing was sent."
        case "key_in_reason":
            return "Your reason contains a signing key. Remove it: nobody except its owner should ever have it. Nothing was sent."
        case "not_a_website":
            return "That is not a website address. Write it like example.com. Nothing was sent."
        case "shared_domain":
            return "Anybody can host a site under this name. Ask for the exact site name instead, without everything under it. Nothing was sent."
        case "time":
            return "That duration is longer than a grant may last. Choose a shorter time. Nothing was sent."
        case "already_waiting":
            return "Another request is waiting to be sent. Retry or drop it first."
        default:
            return "This could not be asked. Nothing was sent. Try again, or call your ally."
        }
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
            requestStore: container.requestStore,
            awaitedAnswersStore: container.awaitedAnswersStore,
            policyStore: .shared,
            releaseHandler: releaseHandler
        )
    }
}
