// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// iOS/Apple device client for enrollment, policy/blocklist/grant/release sync, signed heartbeats,
// trusted time, and on-device journal backfill.
//
// All cryptographic verification, rollback guards, heartbeat numbering, clock checks, and release
// verification execute in Rust (`vigil-core`) through `VigilFFI`. Injectable storage, key, HTTP,
// clock/facts, and release protocols let macOS SwiftPM unit tests exercise the full flow against
// the real `libvigil_ffi`.

import Foundation

/// Outcome of an HTTP call to `vigil-server`.
public enum VigilHTTPResponse: Sendable {
    /// No TCP/TLS connection was established; the server has seen nothing.
    case notConnected(String)
    /// Connected to the server, but no complete HTTP response arrived; the server may have acted.
    case noAnswer(String)
    /// Complete HTTP response received.
    case answer(status: Int, body: Data)
}

/// Synchronous HTTP transport abstraction (injectable for unit tests).
public protocol VigilHTTPTransport: Sendable {
    func send(
        serverURL: String,
        path: String,
        method: String,
        headers: [String: String],
        body: Data?
    ) -> VigilHTTPResponse

    func download(
        serverURL: String,
        path: String,
        headers: [String: String],
        into destinationURL: URL
    ) -> VigilHTTPResponse
}

/// Thread-safe value container for bridging synchronous Foundation callbacks cleanly under Swift concurrency.
private final class VigilLockedValue<Value>: @unchecked Sendable {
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

/// Production `URLSession`-backed transport (extension-safe).
public final class VigilURLSessionTransport: VigilHTTPTransport, @unchecked Sendable {
    private let session: URLSession
    private let timeoutSecs: TimeInterval

    public init(timeoutSecs: TimeInterval = 30) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSecs
        config.timeoutIntervalForResource = max(timeoutSecs, 120)
        config.waitsForConnectivity = false
        self.session = URLSession(configuration: config)
        self.timeoutSecs = timeoutSecs
    }

    public func send(
        serverURL: String,
        path: String,
        method: String,
        headers: [String: String],
        body: Data?
    ) -> VigilHTTPResponse {
        guard let url = URL(string: serverURL + path) else {
            return .notConnected("invalid URL")
        }
        var request = URLRequest(url: url, timeoutInterval: timeoutSecs)
        request.httpMethod = method
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        if let body {
            request.httpBody = body
            if request.value(forHTTPHeaderField: "Content-Type") == nil {
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            }
        }

        let semaphore = DispatchSemaphore(value: 0)
        let outcome = VigilLockedValue<VigilHTTPResponse>(.noAnswer("no response"))
        let task = session.dataTask(with: request) { data, response, error in
            defer { semaphore.signal() }
            if let error {
                outcome.set(Self.classifyTransportError(error))
                return
            }
            guard let http = response as? HTTPURLResponse else {
                outcome.set(.noAnswer("non-HTTP response"))
                return
            }
            outcome.set(.answer(status: http.statusCode, body: data ?? Data()))
        }
        task.resume()
        semaphore.wait()
        return outcome.get()
    }

    public func download(
        serverURL: String,
        path: String,
        headers: [String: String],
        into destinationURL: URL
    ) -> VigilHTTPResponse {
        guard let url = URL(string: serverURL + path) else {
            return .notConnected("invalid URL")
        }
        var request = URLRequest(url: url, timeoutInterval: max(timeoutSecs, 120))
        request.httpMethod = "GET"
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }

        let semaphore = DispatchSemaphore(value: 0)
        let outcome = VigilLockedValue<VigilHTTPResponse>(.noAnswer("no response"))
        let task = session.downloadTask(with: request) { tempURL, response, error in
            defer { semaphore.signal() }
            if let error {
                outcome.set(Self.classifyTransportError(error))
                return
            }
            guard let http = response as? HTTPURLResponse else {
                outcome.set(.noAnswer("non-HTTP response"))
                return
            }
            guard http.statusCode == 200, let tempURL else {
                outcome.set(.answer(status: http.statusCode, body: Data()))
                return
            }
            do {
                if FileManager.default.fileExists(atPath: destinationURL.path) {
                    try FileManager.default.removeItem(at: destinationURL)
                }
                try FileManager.default.moveItem(at: tempURL, to: destinationURL)
                outcome.set(.answer(status: 200, body: Data()))
            } catch {
                outcome.set(.noAnswer("could not move downloaded file"))
            }
        }
        task.resume()
        semaphore.wait()
        return outcome.get()
    }

    private static func classifyTransportError(_ error: Error) -> VigilHTTPResponse {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain {
            switch nsError.code {
            case NSURLErrorNotConnectedToInternet,
                 NSURLErrorCannotFindHost,
                 NSURLErrorCannotConnectToHost,
                 NSURLErrorDNSLookupFailed,
                 NSURLErrorSecureConnectionFailed,
                 NSURLErrorServerCertificateHasBadDate,
                 NSURLErrorServerCertificateUntrusted,
                 NSURLErrorServerCertificateHasUnknownRoot,
                 NSURLErrorServerCertificateNotYetValid,
                 NSURLErrorAppTransportSecurityRequiresSecureConnection:
                return .notConnected(nsError.localizedDescription)
            default:
                return .noAnswer(nsError.localizedDescription)
            }
        }
        return .noAnswer(error.localizedDescription)
    }
}

/// Measured component health just before a heartbeat.
/// `nil` means the component could not be measured and is omitted so the server shows "unknown"
/// rather than falsely reporting healthy.
public struct VigilMeasuredHealth: Equatable, Sendable {
    public let networkFilterActive: Bool?
    public let dnsProxyActive: Bool?
    public let deviceOwnerOrMDMActive: Bool?
    public let localAIState: String

    public init(
        networkFilterActive: Bool?,
        dnsProxyActive: Bool?,
        deviceOwnerOrMDMActive: Bool?,
        localAIState: String = "disabled"
    ) {
        self.networkFilterActive = networkFilterActive
        self.dnsProxyActive = dnsProxyActive
        self.deviceOwnerOrMDMActive = deviceOwnerOrMDMActive
        self.localAIState = localAIState
    }

    public func toFlags(hasPolicy: Bool) -> [String: Any] {
        var flags: [String: Any] = [
            "local_ai_state": localAIState,
        ]
        if !hasPolicy {
            flags["network_filter_active"] = false
            flags["dns_proxy_active"] = false
        } else {
            if let networkFilterActive {
                flags["network_filter_active"] = networkFilterActive
            }
            if let dnsProxyActive {
                flags["dns_proxy_active"] = dnsProxyActive
            }
        }
        if let deviceOwnerOrMDMActive {
            flags["device_owner_or_mdm_active"] = deviceOwnerOrMDMActive
        }
        return flags
    }
}

/// Telemetry counters matching `TelemetryCounters` in `vigil-core`.
public struct VigilCounts: Equatable, Sendable {
    public let dnsQueriesTotal: UInt64
    public let dnsBlocked: UInt64
    public let sniBlocked: UInt64
    public let bypassAttemptsBlocked: UInt64

    public init(
        dnsQueriesTotal: UInt64 = 0,
        dnsBlocked: UInt64 = 0,
        sniBlocked: UInt64 = 0,
        bypassAttemptsBlocked: UInt64 = 0
    ) {
        self.dnsQueriesTotal = dnsQueriesTotal
        self.dnsBlocked = dnsBlocked
        self.sniBlocked = sniBlocked
        self.bypassAttemptsBlocked = bypassAttemptsBlocked
    }

    public func toJSONObject() -> [String: Any] {
        [
            "dns_queries_total": dnsQueriesTotal,
            "dns_blocked": dnsBlocked,
            "sni_blocked": sniBlocked,
            "bypass_attempts_blocked": bypassAttemptsBlocked,
        ]
    }

    public static func fromJSONObject(_ dict: [String: Any]) throws -> VigilCounts {
        guard let dnsTotal = VigilFFI.jsonUInt64(dict["dns_queries_total"]),
              let dnsBlocked = VigilFFI.jsonUInt64(dict["dns_blocked"]),
              let sniBlocked = VigilFFI.jsonUInt64(dict["sni_blocked"]),
              let bypassBlocked = VigilFFI.jsonUInt64(dict["bypass_attempts_blocked"])
        else {
            throw VigilStoreError.damaged
        }
        return VigilCounts(
            dnsQueriesTotal: dnsTotal,
            dnsBlocked: dnsBlocked,
            sniBlocked: sniBlocked,
            bypassAttemptsBlocked: bypassBlocked
        )
    }

    public static func + (lhs: VigilCounts, rhs: VigilCounts) -> VigilCounts {
        VigilCounts(
            dnsQueriesTotal: lhs.dnsQueriesTotal &+ rhs.dnsQueriesTotal,
            dnsBlocked: lhs.dnsBlocked &+ rhs.dnsBlocked,
            sniBlocked: lhs.sniBlocked &+ rhs.sniBlocked,
            bypassAttemptsBlocked: lhs.bypassAttemptsBlocked &+ rhs.bypassAttemptsBlocked
        )
    }

    public static func - (lhs: VigilCounts, rhs: VigilCounts) -> VigilCounts {
        VigilCounts(
            dnsQueriesTotal: lhs.dnsQueriesTotal >= rhs.dnsQueriesTotal ? lhs.dnsQueriesTotal - rhs.dnsQueriesTotal : 0,
            dnsBlocked: lhs.dnsBlocked >= rhs.dnsBlocked ? lhs.dnsBlocked - rhs.dnsBlocked : 0,
            sniBlocked: lhs.sniBlocked >= rhs.sniBlocked ? lhs.sniBlocked - rhs.sniBlocked : 0,
            bypassAttemptsBlocked: lhs.bypassAttemptsBlocked >= rhs.bypassAttemptsBlocked
                ? lhs.bypassAttemptsBlocked - rhs.bypassAttemptsBlocked
                : 0
        )
    }
}

/// Platform facts supplied by the host app (or test doubles in SwiftPM tests).
public protocol VigilDeviceFacts: Sendable {
    /// Seconds on a monotonic clock that keeps counting during sleep.
    func monotonicSecs() -> UInt64
    /// Identifier for the current OS boot session, or empty string if unreadable.
    func bootID() -> String
    /// Current wall clock in Unix seconds.
    func wallUnixSecs() -> UInt64
    func platform() -> String
    func deviceName() -> String
    func osVersion() -> String
    func clientVersion() -> String
    func protectionTier() -> String
    func measureHealth() -> VigilMeasuredHealth
    func pause(secs: UInt64)
}

/// OS teardown invoked ONLY by `VigilDeviceClient` after `vigil_ffi_verify_release` accepts a co-signed release.
public protocol VigilDeviceReleaseHandler: Sendable {
    /// Remove Screen Time shields and disable network filter/tunnel configurations.
    func removeProtections() throws
    /// Delete non-proof local data (device key, journal, events, blocklists).
    func forgetLocalData()
}

/// Default release handler for Apple platforms: lifts `ManagedSettings` shields (on iOS) and clears
/// local device key / journal / events / blocklists. Invoked exclusively after Rust verifies a release.
public final class VigilAppleReleaseHandler: VigilDeviceReleaseHandler, @unchecked Sendable {
    private let key: VigilDeviceKey
    private let journal: VigilJournal
    private let events: VigilEventQueue
    private let lists: VigilLists
    private let extraTeardown: @Sendable () throws -> Void

    public init(
        key: VigilDeviceKey,
        journal: VigilJournal,
        events: VigilEventQueue,
        lists: VigilLists,
        extraTeardown: @escaping @Sendable () throws -> Void = {}
    ) {
        self.key = key
        self.journal = journal
        self.events = events
        self.lists = lists
        self.extraTeardown = extraTeardown
    }

    public func removeProtections() throws {
        VigilFamilyControlsBridge.clearShieldsAfterVerifiedRelease()
        try extraTeardown()
    }

    public func forgetLocalData() {
        try? key.delete()
        journal.clearAll()
        events.clearAll()
        lists.deleteAll()
    }
}

/// Observable snapshot of client state for the iOS app UI.
public struct VigilClientStatus: Equatable, Sendable {
    public let enrolled: Bool
    public let released: Bool
    public let ended: Bool
    public let endReported: Bool
    public let endNotCounted: Bool
    public let deviceID: String?
    public let deviceShortIDHex: String?
    public let serverURL: String?
    public let moderatorName: String
    public let policyVersion: UInt64?
    public let hasVerifiedPolicy: Bool
    public let lastContactUnixSecs: UInt64?
    public let clockTampered: Bool
    public let clockVerified: Bool
    public let offlinePauseLeftSecs: UInt64?
    public let lastError: String?

    public init(
        enrolled: Bool,
        released: Bool,
        ended: Bool,
        endReported: Bool,
        endNotCounted: Bool,
        deviceID: String?,
        deviceShortIDHex: String?,
        serverURL: String?,
        moderatorName: String,
        policyVersion: UInt64?,
        hasVerifiedPolicy: Bool,
        lastContactUnixSecs: UInt64?,
        clockTampered: Bool,
        clockVerified: Bool,
        offlinePauseLeftSecs: UInt64? = nil,
        lastError: String?
    ) {
        self.enrolled = enrolled
        self.released = released
        self.ended = ended
        self.endReported = endReported
        self.endNotCounted = endNotCounted
        self.deviceID = deviceID
        self.deviceShortIDHex = deviceShortIDHex
        self.serverURL = serverURL
        self.moderatorName = moderatorName
        self.policyVersion = policyVersion
        self.hasVerifiedPolicy = hasVerifiedPolicy
        self.lastContactUnixSecs = lastContactUnixSecs
        self.clockTampered = clockTampered
        self.clockVerified = clockVerified
        self.offlinePauseLeftSecs = offlinePauseLeftSecs
        self.lastError = lastError
    }
}

public enum VigilClientError: Error, LocalizedError, Equatable, Sendable {
    case alreadyEnrolled
    case notEnrolled
    case serverRefusedEnrollment(Int)
    case transportUnavailable(String)
    case incompleteFFIAnswer

    public var errorDescription: String? {
        switch self {
        case .alreadyEnrolled:
            return "This device is already enrolled with a pinned moderator key."
        case .notEnrolled:
            return "This device is not enrolled yet."
        case .serverRefusedEnrollment(let status):
            return "The server refused enrollment with HTTP status \(status)."
        case .transportUnavailable(let reason):
            return "Could not reach the Vigil server: \(reason)."
        case .incompleteFFIAnswer:
            return "The rule checker returned an incomplete response."
        }
    }
}

/// Verified policy produced exclusively by `vigil_ffi_verify_policy`.
public struct VigilVerifiedPolicy: Sendable {
    public let envelopeJSON: String
    public let policyJSON: String
    public let version: UInt64
    public let sha256Hex: String
    public let heartbeatIntervalSecs: UInt64
    public let listToFetch: String?
}

/// Verified grant produced exclusively by `vigil_ffi_verify_grant`.
public struct VigilVerifiedGrant: Sendable {
    public let id: String
    public let envelopeJSON: String
    public let grantJSON: String
}

/// Coordinates enrollment, policy/blocklist/grant/release sync, signed heartbeats, trusted time,
/// and journal backfill for Apple clients using `vigil-ffi`.
public final class VigilDeviceClient: @unchecked Sendable {
    public static let defaultIntervalSecs: UInt64 = 900
    public static let shortestWaitSecs: UInt64 = 60
    public static let longestRetrySecs: UInt64 = 300

    private static let policyPath = "/api/v1/policy/latest"
    private static let grantsPath = "/api/v1/grants/active"
    private static let releasePath = "/api/v1/release/sync"
    private static let eventsPath = "/api/v1/events"
    private static let listPathPrefix = "/api/v1/device/category-lists/"
    private static let releasedDeviceAnswer = "device is unenrolled"
    private static let finalReportAttempts = 4
    private static let maxHolderChanges = 4
    private static let maxHeartbeatsPerRun = 8
    private static let maxJournalBatchesPerRun = 32
    private static let maxFinalReportBatches = 32
    private static let daySecs: UInt64 = 86_400
    private static let maxRunSecs: UInt64 = 15

    private static let keptAfterRelease = [
        "high_water_unix_ts",
        "confirmed_unix_ts",
        "device_id",
        "holders",
        "release",
        "ended",
        "end_reported",
    ]

    private let runLock = NSLock()
    let stateLock = NSLock()

    private let store: VigilJSONStore
    private let key: VigilDeviceKey
    private let transport: VigilHTTPTransport
    let facts: VigilDeviceFacts
    let events: VigilEventQueue
    private let lists: VigilLists
    private let journal: VigilJournal
    let policyStore: VigilPolicyStore
    private let releaseHandler: VigilDeviceReleaseHandler
    let ffi: VigilFFI
    let log: @Sendable (String) -> Void
    private var _accessRequests: VigilAccessRequests!

    /// Access requests manager for asking the moderator for a pause or website and viewing verified answers.
    public var accessRequests: VigilAccessRequests { _accessRequests }

    var savedState: [String: Any]?
    private var waitingPolicy: VigilVerifiedPolicy?
    private var refusedPolicyText: String?
    private var reportedMissingList: (version: UInt64, reportedAt: UInt64)?
    private var countersGone: VigilCounts?
    private var serverReadsGrantUses = false
    private var serverReadsCategories = false
    private var unsavedUses: Set<String> = []
    private var usesUnreadable = false
    private var failures = 0
    private var reportedProblem: String?
    var released = false
    private var storedPolicyRefused = false
    private var lastErrorMessage: String?

    public init(
        store: VigilJSONStore,
        key: VigilDeviceKey,
        transport: VigilHTTPTransport,
        facts: VigilDeviceFacts,
        events: VigilEventQueue,
        lists: VigilLists,
        journal: VigilJournal,
        requestStore: VigilJSONStore? = nil,
        awaitedAnswersStore: VigilJSONStore? = nil,
        policyStore: VigilPolicyStore = .shared,
        releaseHandler: VigilDeviceReleaseHandler? = nil,
        ffi: VigilFFI = .shared,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.store = store
        self.key = key
        self.transport = transport
        self.facts = facts
        self.events = events
        self.lists = lists
        self.journal = journal
        self.policyStore = policyStore
        self.releaseHandler = releaseHandler ?? VigilAppleReleaseHandler(
            key: key,
            journal: journal,
            events: events,
            lists: lists
        )
        self.ffi = ffi
        self.log = log
        let reqStore = requestStore ?? VigilJSONStore(fileStore: VigilInMemoryFileStore())
        let ansStore = awaitedAnswersStore ?? VigilJSONStore(fileStore: VigilInMemoryFileStore())
        self._accessRequests = VigilAccessRequests(
            store: reqStore,
            answersStore: ansStore,
            send: { [weak self] path, body in
                self?.sendSigned(path: path, body: body)
            },
            policyStore: policyStore,
            wallUnixSecs: { facts.wallUnixSecs() },
            ffi: ffi,
            log: log
        )
    }

    /// Convenience initializer wiring everything to a `VigilSharedContainer`.
    public convenience init(
        container: VigilSharedContainer,
        key: VigilDeviceKey,
        transport: VigilHTTPTransport = VigilURLSessionTransport(),
        facts: VigilDeviceFacts,
        policyStore: VigilPolicyStore = .shared,
        releaseHandler: VigilDeviceReleaseHandler? = nil,
        ffi: VigilFFI = .shared,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        let events = VigilEventQueue(store: container.eventsStore, ffi: ffi, nowUnixSecs: { facts.wallUnixSecs() })
        let lists = VigilLists(folderURL: container.listsDirectoryURL, ffi: ffi)
        let journal = VigilJournal(store: container.journalStore, key: key, events: events, ffi: ffi, log: log)
        self.init(
            store: container.stateStore,
            key: key,
            transport: transport,
            facts: facts,
            events: events,
            lists: lists,
            journal: journal,
            requestStore: container.requestStore,
            awaitedAnswersStore: container.awaitedAnswersStore,
            policyStore: policyStore,
            releaseHandler: releaseHandler,
            ffi: ffi,
            log: log
        )
    }

    /// Current client status for display in the app UI.
    public func status() -> VigilClientStatus {
        stateLock.lock()
        defer { stateLock.unlock() }

        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        let state = savedState
        let policy = policyStore.currentPolicy()
        let clockInfo = policyStore.clockStatus()
        let ended = VigilFFI.jsonBool(state?["ended"]) ?? false
        let endReported = VigilFFI.jsonBool(state?["end_reported"]) ?? false
        let endNotCounted = VigilFFI.jsonBool(state?["end_not_counted"]) ?? false
        let enrolled = state != nil && !ended

        let offlineLeft = state.flatMap { offlineOpeningLeftSecsLocked(state: $0) }

        return VigilClientStatus(
            enrolled: enrolled,
            released: released,
            ended: ended,
            endReported: endReported,
            endNotCounted: endNotCounted,
            deviceID: VigilFFI.jsonString(state?["device_id"]),
            deviceShortIDHex: VigilFFI.jsonString(state?["device_short_id_hex"]),
            serverURL: VigilFFI.jsonString(state?["server_url"]),
            moderatorName: VigilFFI.jsonString(state?["moderator_name"]) ?? "",
            policyVersion: policy?.version,
            hasVerifiedPolicy: policy != nil,
            lastContactUnixSecs: VigilFFI.jsonUInt64(state?["last_contact_unix_ts"]),
            clockTampered: clockInfo.clockTampered,
            clockVerified: clockInfo.clockVerified,
            offlinePauseLeftSecs: offlineLeft,
            lastError: lastErrorMessage
        )
    }

    /// Send a signed device request (`GET` when `body` is `nil`, `POST` otherwise).
    /// Returns `nil` when the device is not enrolled or has been released.
    public func sendSigned(path: String, body: Data?) -> VigilHTTPResponse? {
        let method = body == nil ? "GET" : "POST"
        let bodyB64 = body?.base64EncodedString() ?? ""
        let serverURL: String
        let deviceID: String
        let devicePkB64: String

        stateLock.lock()
        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        guard let state = savedState,
              !(VigilFFI.jsonBool(state["ended"]) ?? false),
              !released,
              let url = VigilFFI.jsonString(state["server_url"]),
              let id = VigilFFI.jsonString(state["device_id"]),
              let pk = VigilFFI.jsonString(state["device_pk_b64"])
        else {
            stateLock.unlock()
            return nil
        }
        serverURL = url
        deviceID = id
        devicePkB64 = pk
        stateLock.unlock()

        let headers: [String: String]
        do {
            headers = try buildSignedHeaders(
                method: method,
                path: path,
                bodyB64: bodyB64,
                wallUnixSecs: facts.wallUnixSecs(),
                deviceID: deviceID,
                devicePkB64: devicePkB64
            )
        } catch {
            log("could not sign request: \(String(describing: type(of: error)))")
            return nil
        }
        return transport.send(
            serverURL: serverURL,
            path: path,
            method: method,
            headers: headers,
            body: body
        )
    }

    /// Prepare and persist a new access request for the moderator (pause or website).
    public func prepareAndQueueAccessRequest(askedFor: VigilAskedFor, secs: UInt64, reason: String) throws {
        try accessRequests.ask(askedFor: askedFor, secs: secs, reason: reason)
    }

    /// Try to send any waiting access request. Returns `true` when it reached the server.
    @discardableResult
    public func sendWaitingAccessRequest(byItself: Bool = false) -> Bool {
        accessRequests.sendWaiting(byItself: byItself)
    }

    /// Fetch the device's access requests from the server and evaluate outcomes against locally verified grants.
    public func refreshAccessRequests() {
        accessRequests.refresh()
    }

    /// Discard any waiting unsent access request and erase its reason from disk.
    public func discardWaitingAccessRequest() {
        accessRequests.discard()
    }

    /// Current access-request state for the UI (asks no server).
    public func shownAccessRequests() -> VigilAccessRequestsShown {
        accessRequests.shown()
    }

    /// Clear the "sent" indicator after the user has seen it.
    public func forgetAccessRequestArrival() {
        accessRequests.forgetArrival()
    }

    /// Load and verify the stored policy without touching the network.
    public func enforceStored() {
        stateLock.lock()
        defer { stateLock.unlock() }
        do {
            _ = try resumeStoredLocked()
        } catch {
            log("no stored policy: \(String(describing: type(of: error)))")
        }
    }

    /// Validate keys with Rust, generate/persist the Keychain device key, enroll with the server,
    /// verify the server's enrollment answer against the pinned moderator key, and save pinned state.
    ///
    /// On any refusal or error before verification succeeds, nothing is pinned or saved.
    @discardableResult
    public func enroll(with config: VigilEnrollmentConfig) throws -> VigilClientStatus {
        runLock.lock()
        defer { runLock.unlock() }

        stateLock.lock()
        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        let alreadyActive = savedState != nil && !(VigilFFI.jsonBool(savedState?["ended"]) ?? false)
        stateLock.unlock()

        if alreadyActive {
            events.add(
                kind: "UNINSTALL_ATTEMPT",
                severity: "HIGH_TAMPER",
                detail: "Refused to replace the pinned moderator key and server settings"
            )
            throw VigilClientError.alreadyEnrolled
        }

        // 1. Validate the moderator public key with Rust before creating or saving anything.
        _ = try ffi.validateModeratorKey(config.moderatorPkB64)

        // 2. Ensure the device Ed25519 key exists in the Keychain.
        let devicePkB64 = try key.createIfMissing()

        // 3. Have Rust validate release holders, threshold, and build the enrollment body.
        let prepareReq: [String: Any] = [
            "enrollment_token": config.enrollmentToken,
            "device_name": config.deviceName ?? facts.deviceName(),
            "platform": facts.platform(),
            "device_pk_b64": devicePkB64,
            "protection_tier": facts.protectionTier(),
            "moderator_pk_b64": config.moderatorPkB64,
            "release_holder_pks_b64": config.holderKeys,
            "release_threshold": config.releaseThreshold,
        ]
        let prepared = try VigilFFI.dataOf(
            try ffi.prepareEnrollment(requestJSON: try VigilFFI.encodeJSON(prepareReq))
        )
        if VigilFFI.jsonBool(prepared["only_one_holder"]) == true {
            log("only one key holder is pinned; nobody can release this device until another holder is added")
        }
        guard let path = VigilFFI.jsonString(prepared["path"]),
              let bodyB64 = VigilFFI.jsonString(prepared["body_b64"]),
              let body = Data(base64Encoded: bodyB64),
              let holders = prepared["holders"] as? [String: Any]
        else {
            throw VigilClientError.incompleteFFIAnswer
        }

        // 4. POST enrollment without device headers.
        let askedAt = facts.monotonicSecs()
        let response = transport.send(
            serverURL: config.serverURL,
            path: path,
            method: "POST",
            headers: [:],
            body: body
        )
        let answerBody: Data
        switch response {
        case .notConnected(let reason), .noAnswer(let reason):
            throw VigilClientError.transportUnavailable(reason)
        case .answer(let status, let data):
            guard (200...299).contains(status) else {
                throw VigilClientError.serverRefusedEnrollment(status)
            }
            answerBody = data
        }

        guard let answerObject = (try? JSONSerialization.jsonObject(with: answerBody)) as? [String: Any] else {
            throw VigilFFIError.decodingFailed("invalid enrollment answer JSON")
        }

        // 5. Verify the server's enrollment answer against the pinned moderator key.
        let answeredAfter = facts.monotonicSecs() >= askedAt ? facts.monotonicSecs() - askedAt : 0
        let verifyReq: [String: Any] = [
            "answer": answerObject,
            "moderator_pk_b64": config.moderatorPkB64,
            "asked_at_monotonic_secs": askedAt,
            "answered_after_secs": answeredAfter,
            "wall_unix_ts": facts.wallUnixSecs(),
        ]
        let enrolled = try policyStore.useClock { _ in
            try VigilFFI.dataOf(try ffi.verifyEnrollment(requestJSON: try VigilFFI.encodeJSON(verifyReq)))
        }

        guard let deviceID = VigilFFI.jsonString(enrolled["device_id"]),
              let userID = VigilFFI.jsonString(enrolled["user_id"]),
              let serverPkB64 = VigilFFI.jsonString(enrolled["server_pk_b64"]),
              let offlineSecretB64 = VigilFFI.jsonString(enrolled["offline_secret_b64"]),
              let shortIDHex = VigilFFI.jsonString(enrolled["device_short_id_hex"]),
              let trustedNow = VigilFFI.jsonUInt64(enrolled["trusted_now"]),
              let highWater = VigilFFI.jsonUInt64(enrolled["high_water_unix_ts"]),
              let confirmed = VigilFFI.jsonUInt64(enrolled["confirmed_unix_ts"]),
              let useReports = enrolled["use_reports"] as? [String: Any]
        else {
            throw VigilClientError.incompleteFFIAnswer
        }

        let initialState: [String: Any] = [
            "server_url": config.serverURL,
            "moderator_pk_b64": config.moderatorPkB64,
            "moderator_name": config.moderatorName,
            "holders": holders,
            "device_pk_b64": devicePkB64,
            "device_id": deviceID,
            "user_id": userID,
            "server_pk_b64": serverPkB64,
            "offline_secret_b64": offlineSecretB64,
            "device_short_id_hex": shortIDHex,
            "last_seq": UInt64(0),
            "grant_uses": [String: Any](),
            "use_reports": useReports,
            "counters": VigilCounts().toJSONObject(),
            "high_water_unix_ts": highWater,
            "confirmed_unix_ts": confirmed,
            "last_contact_unix_ts": trustedNow,
        ]

        // 6. Persist pinned state before anything else (the enrollment token is consumed now).
        stateLock.lock()
        do {
            try store.save(initialState)
            holdLocked(initialState)
            released = false
            lastErrorMessage = nil
        } catch {
            stateLock.unlock()
            throw error
        }
        stateLock.unlock()

        reportClock(enrolled)
        if let initialPolicy = enrolled["initial_policy"] as? [String: Any] {
            _ = takePolicy(envelope: initialPolicy, trustedNow: trustedNow)
        }
        return status()
    }

    /// Run one full sync cycle: resume state, send heartbeats, sync policy/lists/grants/releases,
    /// report denied categories, and upload the on-device journal.
    ///
    /// Returns recommended seconds until the next sync, or `nil` when not enrolled or after a
    /// verified release has been fully completed and reported.
    @discardableResult
    public func syncOnce() -> UInt64? {
        runLock.lock()
        defer { runLock.unlock() }

        do {
            stateLock.lock()
            let hasState: Bool
            if savedState == nil {
                hasState = try resumeStoredLocked()
            } else {
                hasState = true
            }
            let isReleased = released
            stateLock.unlock()

            guard hasState else { return nil }
            if isReleased {
                return finishRelease()
            }
            _ = accessRequests.sendWaiting(byItself: true)
            takeArrivedList()
            let wait = try sendHeartbeats()
            lastErrorMessage = nil
            return wait
        } catch let notYet as VigilNotYetError {
            log(notYet.message)
            lastErrorMessage = notYet.message
            return retrySecs()
        } catch let refusal as VigilFFIRefusal {
            lastErrorMessage = refusal.message
            if let kind = refusal.tamperKind {
                report(kind: kind, severity: refusal.tamperSeverity, detail: refusal.message)
            } else {
                reportProblem(refusal.message)
            }
            return retrySecs()
        } catch {
            let name = String(describing: type(of: error))
            lastErrorMessage = name
            reportProblem(name)
            return retrySecs()
        }
    }

    /// Begin the use of a single-use grant (`vigil_ffi_begin_grant_use`) and save `grant_uses`
    /// before returning `true`. Returns `false` on any refusal or storage error (fail closed).
    public func beginGrantUse(grantID: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }

        guard let state = savedState,
              let grant = policyStore.verifiedGrant(id: grantID),
              let snap = policyStore.snapshot(),
              let moderatorPk = VigilFFI.jsonString(state["moderator_pk_b64"]),
              let deviceID = VigilFFI.jsonString(state["device_id"]),
              let grantUses = state["grant_uses"] as? [String: Any],
              let envelopeData = grant.envelopeJSON.data(using: .utf8),
              let envelopeObj = try? JSONSerialization.jsonObject(with: envelopeData)
        else {
            return false
        }

        do {
            let req: [String: Any] = [
                "envelope": envelopeObj,
                "moderator_pk_b64": moderatorPk,
                "device_id": deviceID,
                "grant_uses": grantUses,
                "trusted_now": snap.trustedNow,
                "clock_tampered": snap.clockTampered,
            ]
            let data = try VigilFFI.dataOf(
                try ffi.beginGrantUse(requestJSON: try VigilFFI.encodeJSON(req))
            )
            guard let updatedUses = data["grant_uses"] as? [String: Any] else {
                return false
            }
            try changeLocked { current in
                var next = current
                next["grant_uses"] = updatedUses
                return next
            }
            unsavedUses.remove(grantID)
            return true
        } catch let refusal as VigilFFIRefusal {
            log("the use of a grant did not begin: \(refusal.code ?? refusal.message)")
            if refusal.code == nil, unsavedUses.insert(grantID).inserted {
                report(
                    kind: "FIREWALL_RULE_TAMPER",
                    severity: "HIGH_TAMPER",
                    detail: "The use of an approval could not be saved, so it opened nothing: \(refusal.message)"
                )
            }
            return false
        } catch {
            log("the use of a grant did not begin: \(String(describing: type(of: error)))")
            if unsavedUses.insert(grantID).inserted {
                report(
                    kind: "FIREWALL_RULE_TAMPER",
                    severity: "HIGH_TAMPER",
                    detail: "The use of an approval could not be saved, so it opened nothing: \(String(describing: type(of: error)))"
                )
            }
            return false
        }
    }

    // MARK: - Internal sync lifecycle

    func resumeStoredLocked() throws -> Bool {
        guard let loaded = try store.load() else { return false }
        let highWater = VigilFFI.jsonUInt64(loaded["high_water_unix_ts"]) ?? 0
        let confirmed = VigilFFI.jsonUInt64(loaded["confirmed_unix_ts"]) ?? 0
        let reading = try policyStore.useClock { _ in
            let req: [String: Any] = [
                "high_water_unix_ts": highWater,
                "confirmed_unix_ts": confirmed,
                "monotonic_secs": facts.monotonicSecs(),
                "wall_unix_ts": facts.wallUnixSecs(),
            ]
            return try VigilFFI.dataOf(try ffi.resumeClock(requestJSON: try VigilFFI.encodeJSON(req)))
        }
        released = loaded["release"] != nil && savedReleaseCountsLocked(loaded)
        holdLocked(loaded)
        reportClock(reading)
        enforceStoredPolicyLocked()
        return true
    }

    private func savedReleaseCountsLocked(_ state: [String: Any]) -> Bool {
        guard let saved = state["release"] as? [String: Any],
              let envelope = saved["envelope"],
              let acceptedAt = VigilFFI.jsonUInt64(saved["accepted_at"])
        else {
            return false
        }
        do {
            let req = try cosignedRequest(state: state, entry: envelope, trustedNow: acceptedAt)
            _ = try VigilFFI.dataOf(try ffi.verifyRelease(requestJSON: req))
            return true
        } catch let refusal as VigilFFIRefusal {
            report(
                kind: "POLICY_ROLLBACK_ATTEMPT",
                severity: "HIGH_TAMPER",
                detail: "The saved release does not count: \(refusal.message)"
            )
            return false
        } catch {
            report(
                kind: "POLICY_ROLLBACK_ATTEMPT",
                severity: "HIGH_TAMPER",
                detail: "The saved release does not count: \(String(describing: type(of: error)))"
            )
            return false
        }
    }

    private func sendHeartbeats() throws -> UInt64? {
        let beganAt = facts.monotonicSecs()
        for _ in 0..<Self.maxHeartbeatsPerRun {
            let wait = try sendHeartbeat()
            stateLock.lock()
            let isReleased = released
            stateLock.unlock()
            if isReleased {
                reportEnd()
                return finishRelease()
            }
            if let wait {
                return wait
            }
            let elapsed = facts.monotonicSecs() >= beganAt ? facts.monotonicSecs() - beganAt : 0
            if elapsed >= Self.maxRunSecs {
                return Self.shortestWaitSecs
            }
        }
        return Self.shortestWaitSecs
    }

    private func sendHeartbeat() throws -> UInt64? {
        let health = facts.measureHealth()
        let askedAt = facts.monotonicSecs()
        let wallUnixSecs = facts.wallUnixSecs()

        let reading = try policyStore.useClock { clock in
            guard let clock else {
                throw VigilClientError.incompleteFFIAnswer
            }
            let req: [String: Any] = [
                "clock": clock,
                "monotonic_secs": askedAt,
                "wall_unix_ts": wallUnixSecs,
            ]
            return try VigilFFI.dataOf(try ffi.checkClock(requestJSON: try VigilFFI.encodeJSON(req)))
        }
        reportClock(reading)

        stateLock.lock()
        enforceStoredPolicyLocked()
        stateLock.unlock()

        let policy = policyStore.currentPolicy()
        let reportedAt = VigilFFI.jsonUInt64(reading["trusted_now"]) ?? wallUnixSecs
        let grantUses = serverReadsGrantUses ? reportGrantUses(trustedNow: reportedAt) : nil
        let batch = try events.nextBatch()

        // Append unjournaled events and heartbeat_tick to the signed journal before sending.
        let owner = try journalOwner()
        try journal.write(owner: owner, wallUnixSecs: wallUnixSecs, monotonicSecs: askedAt)

        let gone = countersGone ?? VigilCounts()
        let currentCounters = try updateTimesAndReadCounters(reading: reading)

        var heartbeatObj = try buildHeartbeatPayload(
            monotonicSecs: askedAt,
            wallUnixSecs: wallUnixSecs,
            policy: policy,
            health: health,
            counters: currentCounters - gone,
            batch: batch
        )
        if let grantUses {
            heartbeatObj["one_use_grants"] = grantUses
        }

        guard let clockObj = reading["clock"] as? [String: Any] else {
            throw VigilClientError.incompleteFFIAnswer
        }
        let lastSeq = try readState { VigilFFI.jsonUInt64($0["last_seq"]) ?? 0 }
        let prepareReq: [String: Any] = [
            "last_seq": lastSeq,
            "clock": clockObj,
            "heartbeat": heartbeatObj,
        ]
        let prepared = try VigilFFI.dataOf(
            try ffi.prepareHeartbeat(requestJSON: try VigilFFI.encodeJSON(prepareReq))
        )
        guard let seq = VigilFFI.jsonUInt64(prepared["seq"]),
              let payloadJSON = VigilFFI.jsonString(prepared["payload_json"])
        else {
            throw VigilClientError.incompleteFFIAnswer
        }

        let devicePkB64 = try readStateString("device_pk_b64")
        let signatureB64 = try signPrepared(prepared)
        let finishReq: [String: Any] = [
            "payload_json": payloadJSON,
            "device_pk_b64": devicePkB64,
            "signature_b64": signatureB64,
        ]
        let finished = try VigilFFI.dataOf(
            try ffi.finishHeartbeat(requestJSON: try VigilFFI.encodeJSON(finishReq))
        )
        guard let path = VigilFFI.jsonString(finished["path"]),
              let bodyB64 = VigilFFI.jsonString(finished["body_b64"]),
              let bodyData = Data(base64Encoded: bodyB64)
        else {
            throw VigilClientError.incompleteFFIAnswer
        }

        let headers = try signedHeaders(method: "POST", path: path, bodyB64: bodyB64, wallUnixSecs: wallUnixSecs)

        // Persist `last_seq` BEFORE sending so the sequence number is never reused on crash.
        try changeState { current in
            var next = current
            next["last_seq"] = seq
            return next
        }

        let serverURL = try readStateString("server_url")
        let reply = transport.send(
            serverURL: serverURL,
            path: path,
            method: "POST",
            headers: headers,
            body: bodyData
        )

        let answered: [String: Any]
        stateLock.lock()
        do {
            answered = try verifyAnswerLocked(
                reply: reply,
                sentBodyB64: bodyB64,
                askedAt: askedAt,
                policy: policy,
                usesReportedAt: grantUses != nil ? reportedAt : nil
            )
        } catch {
            stateLock.unlock()
            settleFailedHeartbeat(seq: seq, reply: reply)
            serverReadsGrantUses = false
            throw error
        }

        reportFindings(answered)
        let acknowledged = VigilFFI.jsonBool(answered["acknowledged"]) ?? false
        do {
            try changeLocked { current in
                var next = Self.withTimes(of: answered, in: current)
                if let updatedGrantUses = answered["grant_uses"] as? [String: Any] {
                    next["grant_uses"] = updatedGrantUses
                }
                if let updatedRecord = answered["answer_record"] as? [String: Any] {
                    next["answer_record"] = updatedRecord
                }
                if let updatedUseReports = answered["use_reports"] as? [String: Any] {
                    next["use_reports"] = updatedUseReports
                }
                if acknowledged {
                    next["counters"] = gone.toJSONObject()
                    if let trustedNow = VigilFFI.jsonUInt64(answered["trusted_now"]) {
                        next["last_contact_unix_ts"] = trustedNow
                    }
                }
                return next
            }
        } catch {
            stateLock.unlock()
            throw error
        }
        stateLock.unlock()

        serverReadsGrantUses = VigilFFI.jsonBool(answered["reads_grant_uses"]) ?? false
        serverReadsCategories = VigilFFI.jsonBool(answered["reads_category_reports"]) ?? false
        countersGone = acknowledged ? nil : (try? readCounters())
        if !acknowledged {
            events.keepAfterRefusal(batch)
        } else {
            events.forget(batch)
            reportedProblem = nil
            failures = 0
        }
        reportClock(answered)

        let answeredTrustedNow = VigilFFI.jsonUInt64(answered["trusted_now"]) ?? wallUnixSecs
        let shouldFetchPolicy = VigilFFI.jsonBool(answered["fetch_policy"]) ?? false
        let policyChanged = shouldFetchPolicy && fetchPolicy(trustedNow: answeredTrustedNow)
        fetchMissingList()

        if VigilFFI.jsonBool(answered["fetch_grants"]) == true {
            fetchGrants(trustedNow: answeredTrustedNow)
        }

        let highWater = VigilFFI.jsonUInt64(answered["high_water_unix_ts"]) ?? answeredTrustedNow
        syncRelease(trustedNow: highWater)
        stateLock.lock()
        let becameReleased = released
        stateLock.unlock()
        if becameReleased {
            return Self.shortestWaitSecs
        }

        reportCategories()
        if acknowledged {
            sendJournal(beganAt: askedAt)
        }

        let wasVerified = VigilFFI.jsonBool(reading["clock_verified"]) ?? false
        let nowVerified = VigilFFI.jsonBool(answered["clock_verified"]) ?? false
        let clockWasSettled = !wasVerified && nowVerified
        let more = acknowledged
            ? (clockWasSettled || policyChanged || !events.isEmpty)
            : batch.moreAfterRefusal
        if more {
            return nil
        }
        let nextWait = VigilFFI.jsonUInt64(answered["next_heartbeat_sec"]) ?? Self.defaultIntervalSecs
        return max(nextWait, Self.shortestWaitSecs)
    }

    private func reportGrantUses(trustedNow: UInt64) -> [String: Any]? {
        stateLock.lock()
        defer { stateLock.unlock() }

        guard let state = savedState,
              let grantUses = state["grant_uses"] as? [String: Any]
        else {
            return nil
        }
        let storedReports = state["use_reports"]
        let grantObjects: [Any] = policyStore.verifiedGrants().compactMap { grant in
            guard let data = grant.grantJSON.data(using: .utf8) else { return nil }
            return try? JSONSerialization.jsonObject(with: data)
        }
        var req: [String: Any] = [
            "grant_uses": grantUses,
            "grants": grantObjects,
            "not_saved": Array(unsavedUses).sorted(),
            "trusted_now": trustedNow,
        ]
        if let storedReports, !(storedReports is NSNull) {
            req["use_reports"] = storedReports
        }

        do {
            let data = try VigilFFI.dataOf(
                try ffi.reportGrantUses(requestJSON: try VigilFFI.encodeJSON(req))
            )
            usesUnreadable = false
            if let nextReports = data["use_reports"] as? [String: Any] {
                let prevJSON = storedReports.flatMap { try? VigilFFI.encodeJSON($0) }
                let nextJSON = try? VigilFFI.encodeJSON(nextReports)
                if nextJSON != prevJSON {
                    try? changeLocked { current in
                        var next = current
                        next["use_reports"] = nextReports
                        return next
                    }
                }
            }
            return data["one_use_grants"] as? [String: Any]
        } catch {
            if !usesUnreadable {
                report(
                    kind: "FIREWALL_RULE_TAMPER",
                    severity: "HIGH_TAMPER",
                    detail: "It cannot be read whether approvals were used: \(String(describing: type(of: error)))"
                )
            }
            usesUnreadable = true
            return nil
        }
    }

    private func reportCategories() {
        guard let snap = policyStore.snapshot(),
              let policyData = snap.policyJSON.data(using: .utf8),
              let policyObj = try? JSONSerialization.jsonObject(with: policyData)
        else {
            return
        }
        do {
            var req: [String: Any] = [
                "policy": policyObj,
                "reads_category_reports": serverReadsCategories,
            ]
            if let listPath = snap.listsBlkPath {
                req["lists_blk_path"] = listPath
            }
            if let reported = try readState({ $0["categories_reported"] as? [String: Any] }) {
                req["reported"] = reported
            }
            let data = try VigilFFI.dataOf(
                try ffi.checkCategories(requestJSON: try VigilFFI.encodeJSON(req))
            )
            guard let kind = VigilFFI.jsonString(data["tamper_kind"]),
                  let severity = VigilFFI.jsonString(data["tamper_severity"]),
                  let metadata = data["tamper_metadata"] as? [String: Any]
            else {
                return
            }
            let metadataJSON = try VigilFFI.encodeJSON(metadata)
            if events.add(
                kind: kind,
                severity: severity,
                detail: "Vigil checked whether the denied categories are blocked",
                metadataJSON: metadataJSON
            ) {
                try? changeState { current in
                    var next = current
                    next["categories_reported"] = metadata
                    return next
                }
            }
        } catch let refusal as VigilFFIRefusal {
            log("the denied categories were not checked: \(refusal.code ?? refusal.message)")
        } catch {
            log("the denied categories were not checked: \(String(describing: type(of: error)))")
        }
    }

    private func sendJournal(beganAt: UInt64) {
        guard let owner = try? journalOwner() else { return }
        for _ in 0..<Self.maxJournalBatchesPerRun {
            guard let upload = journal.nextUpload(owner: owner) else { return }
            let answer: (status: Int, body: Data)
            do {
                answer = try postSigned(path: upload.path, body: upload.body)
            } catch let notYet as VigilNotYetError {
                log("could not send the journal: \(notYet.message)")
                return
            } catch {
                log("could not send the journal: \(String(describing: type(of: error)))")
                return
            }
            if !(200...299).contains(answer.status) {
                log("the server did not take the journal: status \(answer.status)")
            }
            let bodyText = String(data: answer.body, encoding: .utf8) ?? ""
            let complete = journal.settle(owner: owner, upload: upload, status: answer.status, answerBody: bodyText)
            let elapsed = facts.monotonicSecs() >= beganAt ? facts.monotonicSecs() - beganAt : 0
            if !complete || elapsed >= Self.maxRunSecs {
                return
            }
        }
    }

    private func fetchPolicy(trustedNow: UInt64) -> Bool {
        guard let serverURL = try? readStateString("server_url"),
              let headers = try? signedHeaders(method: "GET", path: Self.policyPath, bodyB64: "", wallUnixSecs: facts.wallUnixSecs())
        else {
            return false
        }
        let reply = transport.send(
            serverURL: serverURL,
            path: Self.policyPath,
            method: "GET",
            headers: headers,
            body: nil
        )
        guard case .answer(let status, let body) = reply,
              status == 200,
              let envelope = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        else {
            log("could not fetch the newer policy")
            return false
        }
        return takePolicy(envelope: envelope, trustedNow: trustedNow)
    }

    private func fetchMissingList() {
        let target: VigilVerifiedPolicy?
        if let waitingPolicy {
            target = waitingPolicy
        } else if policyStore.lacksList() {
            target = policyStore.currentPolicy()
        } else {
            target = nil
        }
        guard let policy = target, let digest = policy.listToFetch else { return }
        if lists.pathOf(digest: digest) != nil {
            takeArrivedList()
            return
        }
        reportMissingListIfDue(policy: policy, digest: digest)
        let path = Self.listPathPrefix + digest
        guard let serverURL = try? readStateString("server_url"),
              let headers = try? signedHeaders(method: "GET", path: path, bodyB64: "", wallUnixSecs: facts.wallUnixSecs())
        else {
            return
        }
        if lists.fetch(digest: digest, serverURL: serverURL, path: path, headers: headers, transport: transport) {
            takeArrivedList()
        }
    }

    private func reportMissingListIfDue(policy: VigilVerifiedPolicy, digest: String) {
        guard let failure = lists.failure(for: digest), failure.attempts >= 2 else { return }
        let now = facts.monotonicSecs()
        if let prev = reportedMissingList,
           prev.version == policy.version,
           now >= prev.reportedAt,
           now - prev.reportedAt < Self.daySecs
        {
            return
        }
        reportedMissingList = (policy.version, now)
        report(
            kind: "FIREWALL_RULE_TAMPER",
            severity: "HIGH_TAMPER",
            detail: "blocklist_missing: policy version \(policy.version) has no list (\(failure.problem))"
        )
    }

    private func takeArrivedList() {
        if let next = waitingPolicy,
           let digest = next.listToFetch,
           lists.pathOf(digest: digest) != nil,
           let data = next.envelopeJSON.data(using: .utf8),
           let envelope = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            waitingPolicy = nil
            let now = policyStore.snapshot()?.trustedNow
            _ = takePolicy(envelope: envelope, trustedNow: now)
        } else if policyStore.lacksList(), let active = policyStore.currentPolicy() {
            enforce(policy: active)
        }
    }

    private func fetchGrants(trustedNow: UInt64) {
        guard let serverURL = try? readStateString("server_url"),
              let headers = try? signedHeaders(method: "GET", path: Self.grantsPath, bodyB64: "", wallUnixSecs: facts.wallUnixSecs())
        else {
            return
        }
        let reply = transport.send(
            serverURL: serverURL,
            path: Self.grantsPath,
            method: "GET",
            headers: headers,
            body: nil
        )
        guard case .answer(let status, let body) = reply,
              status == 200,
              let root = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
              let envelopes = root["grants"] as? [Any]
        else {
            log("could not fetch the grants")
            return
        }

        stateLock.lock()
        guard let state = savedState,
              let moderatorPk = VigilFFI.jsonString(state["moderator_pk_b64"]),
              let deviceID = VigilFFI.jsonString(state["device_id"]),
              let grantUses = state["grant_uses"] as? [String: Any]
        else {
            stateLock.unlock()
            return
        }

        let reported = reportedBeforeLocked(state: state, name: "refused_grants")
        var refused = Set<String>()
        var verified: [VigilVerifiedGrant] = []
        var verifiedEnvelopes: [Any] = []

        for envelope in envelopes {
            do {
                let grant = try Self.verifyGrant(
                    ffi: ffi,
                    envelope: envelope,
                    moderatorPkB64: moderatorPk,
                    deviceID: deviceID,
                    grantUses: grantUses,
                    trustedNow: trustedNow
                )
                verified.append(grant)
                verifiedEnvelopes.append(envelope)
            } catch let refusal as VigilFFIRefusal {
                log("a grant does not apply: \(refusal.code ?? refusal.message)")
                if refusal.tamperKind != nil {
                    noteRefusal(what: "a grant", refusal: refusal, reported: reported, refused: &refused)
                }
            } catch {
                log("a grant could not be verified: \(String(describing: type(of: error)))")
            }
        }

        try? changeLocked { current in
            var next = current
            if refused != reported {
                next["refused_grants"] = Array(refused).sorted()
            }
            next["grant_envelopes"] = verifiedEnvelopes
            return next
        }
        policyStore.useGrants(verified)
        stateLock.unlock()

        _ = reportGrantUses(trustedNow: trustedNow)
    }

    private func syncRelease(trustedNow: UInt64) {
        let reported: Set<String>
        stateLock.lock()
        reported = savedState.map { reportedBeforeLocked(state: $0, name: "refused_releases") } ?? []
        stateLock.unlock()

        var refused = Set<String>()
        for _ in 0..<Self.maxHolderChanges {
            guard let answer = askForRelease() else {
                refused.formUnion(reported)
                break
            }
            if let changeEntry = answer["key_holder_change"], !(changeEntry is NSNull),
               let verified = checkCosigned(
                   what: "a change of the key holders",
                   entry: changeEntry,
                   trustedNow: trustedNow,
                   reported: reported,
                   refused: &refused,
                   verify: { try ffi.verifyKeyHolderChange(requestJSON: $0) }
               ),
               let newHolders = verified["holders"] as? [String: Any]
            {
                try? changeState { current in
                    var next = current
                    next["holders"] = newHolders
                    return next
                }
                log("the keys that can release this device changed")
                continue
            }
            if let releaseEntry = answer["release"], !(releaseEntry is NSNull),
               let verified = checkCosigned(
                   what: "a release",
                   entry: releaseEntry,
                   trustedNow: trustedNow,
                   reported: reported,
                   refused: &refused,
                   verify: { try ffi.verifyRelease(requestJSON: $0) }
               ),
               let releaseObj = verified["release"] as? [String: Any],
               let releaseID = VigilFFI.jsonString(releaseObj["release_id"])
            {
                acceptRelease(releaseID: releaseID, envelope: releaseEntry, trustedNow: trustedNow)
                return
            }
            break
        }
        if refused != reported {
            try? changeState { current in
                var next = current
                next["refused_releases"] = Array(refused).sorted()
                return next
            }
        }
    }

    private func acceptRelease(releaseID: String, envelope: Any, trustedNow: UInt64) {
        let eventID = "evt_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let proof: [String: Any] = [
            "envelope": envelope,
            "accepted_at": trustedNow,
            "release_id": releaseID,
            "event_id": eventID,
        ]
        stateLock.lock()
        try? changeLocked { current in
            var next = current
            next["release"] = proof
            return next
        }
        released = true
        stateLock.unlock()
        log("enough key holders released this device")
    }

    private func reportEnd() {
        let beganAt = facts.monotonicSecs()
        for attempt in 0..<Self.finalReportAttempts {
            if attempt > 0 {
                facts.pause(secs: UInt64(1) << UInt64(attempt - 1))
            }
            let elapsed = facts.monotonicSecs() >= beganAt ? facts.monotonicSecs() - beganAt : 0
            if sendFinalReport() || elapsed >= Self.maxRunSecs {
                return
            }
        }
    }

    private func finishRelease() -> UInt64? {
        let alreadyEnded = (try? readState { VigilFFI.jsonBool($0["ended"]) ?? false }) ?? false
        if !alreadyEnded && !endProtections() {
            return Self.shortestWaitSecs
        }
        if !sendFinalReport() {
            return Self.defaultIntervalSecs
        }
        let endNotCounted = (try? readState { VigilFFI.jsonBool($0["end_not_counted"]) ?? false }) ?? false
        if endNotCounted {
            return nil
        }
        try? changeState { current in
            var kept: [String: Any] = [:]
            for name in Self.keptAfterRelease {
                if let value = current[name] {
                    kept[name] = value
                }
            }
            return kept
        }
        releaseHandler.forgetLocalData()
        return nil
    }

    private func endProtections() -> Bool {
        do {
            try releaseHandler.removeProtections()
        } catch {
            log("Vigil has not ended yet: \(String(describing: type(of: error)))")
            return false
        }
        try? changeState { current in
            var next = current
            next["ended"] = true
            next.removeValue(forKey: "policy")
            next.removeValue(forKey: "grant_envelopes")
            next.removeValue(forKey: Self.offlineCodesStateKey)
            return next
        }
        accessRequests.end()
        policyStore.stopEnforcing()
        log("Vigil has ended on this device")
        return true
    }

    private func sendFinalReport() -> Bool {
        let alreadyDone = (try? readState {
            (VigilFFI.jsonBool($0["end_reported"]) ?? false)
                || (VigilFFI.jsonBool($0["end_not_counted"]) ?? false)
        }) ?? false
        if alreadyDone { return true }

        var counted = true
        var finished = false
        do {
            for _ in 0..<Self.maxFinalReportBatches {
                let batch = try events.nextBatch()
                let isLast = batch.events.count < VigilEventQueue.maxBatch
                var sent = batch.events.map { $0.toWireObject() }
                if isLast {
                    sent.append(try finalEvent())
                }
                let body = try JSONSerialization.data(withJSONObject: ["events": sent], options: [.sortedKeys])
                let reply = try postSigned(path: Self.eventsPath, body: body)
                let bodyText = String(data: reply.body, encoding: .utf8) ?? ""
                let hasReleased = reply.status == 403 && bodyText.contains(Self.releasedDeviceAnswer)
                if !(200...299).contains(reply.status) && !hasReleased {
                    throw VigilNotYetError("the server answered with status \(reply.status)")
                }
                if isLast && !hasReleased,
                   let parsed = (try? JSONSerialization.jsonObject(with: reply.body)) as? [String: Any],
                   VigilFFI.jsonBool(parsed["release_counted"]) == false
                {
                    counted = false
                }
                events.forget(batch)
                if isLast || hasReleased {
                    finished = true
                    break
                }
            }
        } catch {
            log("the server does not know of the release yet: \(String(describing: type(of: error)))")
            return false
        }
        guard finished else { return false }

        try? changeState { current in
            var next = current
            next[counted ? "end_reported" : "end_not_counted"] = true
            return next
        }
        return true
    }

    private func finalEvent() throws -> [String: Any] {
        try readState { state in
            guard let release = state["release"] as? [String: Any],
                  let eventID = VigilFFI.jsonString(release["event_id"]),
                  let acceptedAt = VigilFFI.jsonUInt64(release["accepted_at"]),
                  let releaseID = VigilFFI.jsonString(release["release_id"])
            else {
                throw VigilStoreError.damaged
            }
            return [
                "event_id": eventID,
                "ts": acceptedAt,
                "severity": "INFO",
                "kind": "CLEAN_UNENROLL",
                "metadata": [
                    "mechanism": "cosigned_release",
                    "release_id": releaseID,
                ],
            ]
        }
    }

    private func askForRelease() -> [String: Any]? {
        guard let holdersObj = try? readState({ $0["holders"] as? [String: Any] }),
              JSONSerialization.isValidJSONObject(holdersObj),
              let body = try? JSONSerialization.data(withJSONObject: holdersObj, options: [.sortedKeys])
        else {
            return nil
        }
        let reply: (status: Int, body: Data)
        do {
            reply = try postSigned(path: Self.releasePath, body: body)
        } catch {
            log("could not ask for a release")
            return nil
        }
        guard reply.status == 200,
              let parsed = (try? JSONSerialization.jsonObject(with: reply.body)) as? [String: Any]
        else {
            return nil
        }
        return parsed
    }

    private func checkCosigned(
        what: String,
        entry: Any,
        trustedNow: UInt64,
        reported: Set<String>,
        refused: inout Set<String>,
        verify: (String) throws -> String
    ) -> [String: Any]? {
        do {
            let req = try readState { try cosignedRequest(state: $0, entry: entry, trustedNow: trustedNow) }
            return try VigilFFI.dataOf(try verify(req))
        } catch let refusal as VigilFFIRefusal {
            log("\(what) does not count: \(refusal.message)")
            if refusal.code != "not_in_force" {
                noteRefusal(what: what, refusal: refusal, reported: reported, refused: &refused)
            }
            return nil
        } catch {
            log("\(what) could not be checked: \(String(describing: type(of: error)))")
            return nil
        }
    }

    private func cosignedRequest(state: [String: Any], entry: Any, trustedNow: UInt64) throws -> String {
        guard let holders = state["holders"],
              let deviceID = VigilFFI.jsonString(state["device_id"])
        else {
            throw VigilStoreError.damaged
        }
        return try VigilFFI.encodeJSON([
            "envelope": entry,
            "holders": holders,
            "device_id": deviceID,
            "trusted_now": trustedNow,
        ])
    }

    private func postSigned(path: String, body: Data) throws -> (status: Int, body: Data) {
        let headers = try signedHeaders(
            method: "POST",
            path: path,
            bodyB64: body.base64EncodedString(),
            wallUnixSecs: facts.wallUnixSecs()
        )
        let serverURL = try readStateString("server_url")
        return try answerOf(
            transport.send(serverURL: serverURL, path: path, method: "POST", headers: headers, body: body)
        )
    }

    private func answerOf(_ reply: VigilHTTPResponse) throws -> (status: Int, body: Data) {
        switch reply {
        case .notConnected(let reason):
            throw VigilNotYetError("no connection: \(reason)")
        case .noAnswer(let reason):
            throw VigilNotYetError("no answer: \(reason)")
        case .answer(let status, let body):
            return (status, body)
        }
    }

    private func buildHeartbeatPayload(
        monotonicSecs: UInt64,
        wallUnixSecs: UInt64,
        policy: VigilVerifiedPolicy?,
        health: VigilMeasuredHealth,
        counters: VigilCounts,
        batch: VigilEventBatch
    ) throws -> [String: Any] {
        let deviceID = try readStateString("device_id")
        return [
            "device_id": deviceID,
            "device_unix_ts": wallUnixSecs,
            "monotonic_uptime_sec": monotonicSecs,
            "active_policy_version": policy?.version ?? 0,
            "active_policy_sha256": policy?.sha256Hex ?? "",
            "platform": facts.platform(),
            "os_version": facts.osVersion(),
            "client_version": facts.clientVersion(),
            "protection_tier": facts.protectionTier(),
            "health_flags": health.toFlags(hasPolicy: policy != nil),
            "counters_since_last": counters.toJSONObject(),
            "events": batch.events.map { $0.toWireObject() },
        ]
    }

    private func signedHeaders(
        method: String,
        path: String,
        bodyB64: String,
        wallUnixSecs: UInt64
    ) throws -> [String: String] {
        let deviceID = try readStateString("device_id")
        let devicePkB64 = try readStateString("device_pk_b64")
        return try buildSignedHeaders(
            method: method,
            path: path,
            bodyB64: bodyB64,
            wallUnixSecs: wallUnixSecs,
            deviceID: deviceID,
            devicePkB64: devicePkB64
        )
    }

    private func buildSignedHeaders(
        method: String,
        path: String,
        bodyB64: String,
        wallUnixSecs: UInt64,
        deviceID: String,
        devicePkB64: String
    ) throws -> [String: String] {
        var req: [String: Any] = [
            "method": method,
            "path": path,
            "timestamp": wallUnixSecs,
            "body_b64": bodyB64,
        ]
        let prepared = try VigilFFI.dataOf(
            try ffi.prepareDeviceRequest(requestJSON: try VigilFFI.encodeJSON(req))
        )
        let signature = try signPrepared(prepared)
        req["device_id"] = deviceID
        req["device_pk_b64"] = devicePkB64
        req["signature_b64"] = signature
        let finished = try VigilFFI.dataOf(
            try ffi.finishDeviceRequest(requestJSON: try VigilFFI.encodeJSON(req))
        )
        guard let rawHeaders = finished["headers"] as? [String: Any] else {
            throw VigilClientError.incompleteFFIAnswer
        }
        var headers: [String: String] = [:]
        for (k, v) in rawHeaders {
            if let s = v as? String {
                headers[k] = s
            }
        }
        return headers
    }

    private func verifyAnswerLocked(
        reply: VigilHTTPResponse,
        sentBodyB64: String,
        askedAt: UInt64,
        policy: VigilVerifiedPolicy?,
        usesReportedAt: UInt64?
    ) throws -> [String: Any] {
        let answer = try answerOf(reply)
        guard answer.status == 200 else {
            throw VigilNotYetError("the server answered with status \(answer.status)")
        }
        guard let bodyObj = (try? JSONSerialization.jsonObject(with: answer.body)) as? [String: Any] else {
            throw VigilNotYetError("the answer cannot be read")
        }
        guard let state = savedState,
              let deviceID = VigilFFI.jsonString(state["device_id"]),
              let serverPkB64 = VigilFFI.jsonString(state["server_pk_b64"]),
              let grantUses = state["grant_uses"] as? [String: Any]
        else {
            throw VigilStoreError.damaged
        }
        let answeredAfter = facts.monotonicSecs() >= askedAt ? facts.monotonicSecs() - askedAt : 0
        return try policyStore.useClock { clock in
            guard let clock else {
                throw VigilClientError.incompleteFFIAnswer
            }
            var req: [String: Any] = [
                "answer": bodyObj,
                "device_id": deviceID,
                "server_pk_b64": serverPkB64,
                "clock": clock,
                "asked_at_monotonic_secs": askedAt,
                "answered_after_secs": answeredAfter,
                "wall_unix_ts": facts.wallUnixSecs(),
                "active_policy_version": policy?.version ?? 0,
                "heartbeat_interval_sec": policy?.heartbeatIntervalSecs ?? Self.defaultIntervalSecs,
                "grant_uses": grantUses,
                "request_body_b64": sentBodyB64,
                "answer_record": (state["answer_record"] as? [String: Any]) ?? [String: Any](),
            ]
            if let usesReportedAt, let useReports = state["use_reports"] as? [String: Any] {
                req["use_report"] = [
                    "use_reports": useReports,
                    "trusted_now": usesReportedAt,
                ]
            }
            return try VigilFFI.dataOf(
                try ffi.verifyHeartbeatAnswer(requestJSON: try VigilFFI.encodeJSON(req))
            )
        }
    }

    private func settleFailedHeartbeat(seq: UInt64, reply: VigilHTTPResponse) {
        let connected: Bool
        if case .notConnected = reply {
            connected = false
        } else {
            connected = true
        }
        var req: [String: Any] = [
            "seq": seq,
            "connected": connected,
        ]
        if case .answer(let status, _) = reply {
            req["status"] = status
        }
        guard let reqJSON = try? VigilFFI.encodeJSON(req),
              let raw = try? ffi.settleFailedHeartbeat(requestJSON: reqJSON),
              let data = try? VigilFFI.dataOf(raw),
              let nextSeq = VigilFFI.jsonUInt64(data["last_seq"])
        else {
            return
        }
        try? changeState { current in
            var next = current
            next["last_seq"] = nextSeq
            return next
        }
    }

    private func enforceStoredPolicyLocked() {
        guard policyStore.currentPolicy() == nil,
              let state = savedState,
              let stored = state["policy"] as? [String: Any],
              let envelope = stored["envelope"] as? [String: Any]
        else {
            return
        }
        do {
            let pins = try policyPinsLocked(state: state)
            let verified = try Self.verifyPolicy(
                ffi: ffi,
                envelope: envelope,
                moderatorPkB64: pins.moderatorPkB64,
                userID: pins.userID,
                deviceID: pins.deviceID,
                lastVersion: pins.lastVersion,
                lastSha256Hex: pins.lastSha256Hex,
                trustedNow: nil
            )
            enforce(policy: verified)
            storedPolicyRefused = false
        } catch let refusal as VigilFFIRefusal {
            if !storedPolicyRefused {
                report(kind: "POLICY_ROLLBACK_ATTEMPT", severity: "HIGH_TAMPER", detail: "Refused a policy: \(refusal.message)")
            }
            storedPolicyRefused = true
        } catch {
            log("could not verify stored policy: \(String(describing: type(of: error)))")
        }
    }

    private func takePolicy(envelope: [String: Any], trustedNow: UInt64?) -> Bool {
        let verified: VigilVerifiedPolicy
        do {
            let pins = try readState { try policyPinsLocked(state: $0) }
            verified = try Self.verifyPolicy(
                ffi: ffi,
                envelope: envelope,
                moderatorPkB64: pins.moderatorPkB64,
                userID: pins.userID,
                deviceID: pins.deviceID,
                lastVersion: pins.lastVersion,
                lastSha256Hex: pins.lastSha256Hex,
                trustedNow: trustedNow
            )
        } catch let refusal as VigilFFIRefusal {
            let text = (try? VigilFFI.encodeJSON(envelope)) ?? ""
            if refusal.code == "not_in_force" {
                log(refusal.message)
            } else if text != refusedPolicyText {
                refusedPolicyText = text
                report(kind: "POLICY_ROLLBACK_ATTEMPT", severity: "HIGH_TAMPER", detail: "Refused a policy: \(refusal.message)")
            }
            return false
        } catch {
            log("policy verification error: \(String(describing: type(of: error)))")
            return false
        }

        let hasAll = verified.listToFetch == nil || lists.pathOf(digest: verified.listToFetch!) != nil
        if !hasAll && policyStore.currentPolicy() != nil && !policyStore.lacksList() {
            waitingPolicy = verified
            return false
        }

        let storedPolicy: [String: Any] = [
            "envelope": envelope,
            "version": verified.version,
            "sha256_hex": verified.sha256Hex,
        ]
        do {
            try changeState { current in
                var next = current
                next["policy"] = storedPolicy
                return next
            }
        } catch {
            return false
        }
        waitingPolicy = nil
        enforce(policy: verified)
        lists.keepOnly(verified.listToFetch.map { [$0] } ?? [])
        return true
    }

    private func enforce(policy: VigilVerifiedPolicy) {
        let listPath = policy.listToFetch.flatMap { lists.pathOf(digest: $0) }
        policyStore.enforce(policy: policy, listPath: listPath)
    }

    private struct PolicyPins {
        let moderatorPkB64: String
        let userID: String
        let deviceID: String
        let lastVersion: UInt64
        let lastSha256Hex: String?
    }

    private func policyPinsLocked(state: [String: Any]) throws -> PolicyPins {
        guard let moderatorPk = VigilFFI.jsonString(state["moderator_pk_b64"]),
              let userID = VigilFFI.jsonString(state["user_id"]),
              let deviceID = VigilFFI.jsonString(state["device_id"])
        else {
            throw VigilStoreError.damaged
        }
        let stored = state["policy"] as? [String: Any]
        let storedVersion = VigilFFI.jsonUInt64(stored?["version"]) ?? 0
        let storedSha = VigilFFI.jsonString(stored?["sha256_hex"])
        return PolicyPins(
            moderatorPkB64: moderatorPk,
            userID: userID,
            deviceID: deviceID,
            lastVersion: waitingPolicy?.version ?? storedVersion,
            lastSha256Hex: waitingPolicy?.sha256Hex ?? storedSha
        )
    }

    static func verifyPolicy(
        ffi: VigilFFI,
        envelope: [String: Any],
        moderatorPkB64: String,
        userID: String,
        deviceID: String,
        lastVersion: UInt64,
        lastSha256Hex: String?,
        trustedNow: UInt64?
    ) throws -> VigilVerifiedPolicy {
        var req: [String: Any] = [
            "envelope": envelope,
            "moderator_pk_b64": moderatorPkB64,
            "user_id": userID,
            "device_id": deviceID,
            "last_applied_version": lastVersion,
        ]
        if let lastSha256Hex {
            req["last_applied_sha256"] = lastSha256Hex
        }
        if let trustedNow {
            req["trusted_now"] = trustedNow
        }
        let data = try VigilFFI.dataOf(
            try ffi.verifyPolicy(requestJSON: try VigilFFI.encodeJSON(req))
        )
        guard let policyObj = data["policy"] as? [String: Any],
              let version = VigilFFI.jsonUInt64(policyObj["policy_version"]),
              let sha256Hex = VigilFFI.jsonString(data["payload_sha256_hex"]),
              !sha256Hex.isEmpty
        else {
            throw VigilClientError.incompleteFFIAnswer
        }
        let enforcement = policyObj["enforcement"] as? [String: Any]
        let interval = VigilFFI.jsonUInt64(enforcement?["heartbeat_interval_sec"]) ?? defaultIntervalSecs
        return VigilVerifiedPolicy(
            envelopeJSON: try VigilFFI.encodeJSON(envelope),
            policyJSON: try VigilFFI.encodeJSON(policyObj),
            version: version,
            sha256Hex: sha256Hex,
            heartbeatIntervalSecs: interval,
            listToFetch: VigilFFI.jsonString(data["list_to_fetch"])
        )
    }

    static func verifyGrant(
        ffi: VigilFFI,
        envelope: Any,
        moderatorPkB64: String,
        deviceID: String,
        grantUses: [String: Any],
        trustedNow: UInt64
    ) throws -> VigilVerifiedGrant {
        let req: [String: Any] = [
            "envelope": envelope,
            "moderator_pk_b64": moderatorPkB64,
            "device_id": deviceID,
            "grant_uses": grantUses,
            "trusted_now": trustedNow,
        ]
        let data = try VigilFFI.dataOf(
            try ffi.verifyGrant(requestJSON: try VigilFFI.encodeJSON(req))
        )
        guard let grantObj = data["grant"] as? [String: Any],
              let grantID = VigilFFI.jsonString(grantObj["grant_id"])
        else {
            throw VigilClientError.incompleteFFIAnswer
        }
        return VigilVerifiedGrant(
            id: grantID,
            envelopeJSON: try VigilFFI.encodeJSON(envelope),
            grantJSON: try VigilFFI.encodeJSON(grantObj)
        )
    }

    // MARK: - Helpers

    private func retrySecs() -> UInt64 {
        failures += 1
        let shift = UInt64(min(failures - 1, 3))
        return min(Self.shortestWaitSecs << shift, Self.longestRetrySecs)
    }

    private func reportProblem(_ problem: String) {
        guard problem != reportedProblem else { return }
        reportedProblem = problem
        report(
            kind: "FIREWALL_RULE_TAMPER",
            severity: "HIGH_TAMPER",
            detail: "The device could not report to its server: \(problem)"
        )
    }

    private func reportClock(_ reading: [String: Any]) {
        guard let kind = VigilFFI.jsonString(reading["tamper_kind"]) else { return }
        let severity = VigilFFI.jsonString(reading["tamper_severity"])
        let detail: String
        if let meta = reading["tamper_metadata"], !(meta is NSNull),
           JSONSerialization.isValidJSONObject(meta),
           let encoded = try? VigilFFI.encodeJSON(meta)
        {
            detail = encoded
        } else {
            detail = kind
        }
        report(kind: kind, severity: severity, detail: detail)
    }

    private func reportFindings(_ answered: [String: Any]) {
        guard let findings = answered["findings"] as? [[String: Any]] else { return }
        for finding in findings {
            reportClock(finding)
        }
    }

    private func report(kind: String, severity: String?, detail: String) {
        log(detail)
        events.add(kind: kind, severity: severity ?? "HIGH_TAMPER", detail: detail)
    }

    private func reportedBeforeLocked(state: [String: Any], name: String) -> Set<String> {
        let items = (state[name] as? [String]) ?? []
        return Set(items)
    }

    private func noteRefusal(
        what: String,
        refusal: VigilFFIRefusal,
        reported: Set<String>,
        refused: inout Set<String>
    ) {
        let metaText = refusal.tamperMetadataJSON
            ?? (try? VigilFFI.encodeJSON(["error": refusal.message]))
            ?? "{}"
        guard refused.insert(metaText).inserted, !reported.contains(metaText) else { return }
        events.add(
            kind: refusal.tamperKind ?? "POLICY_ROLLBACK_ATTEMPT",
            severity: refusal.tamperSeverity ?? "HIGH_TAMPER",
            detail: "Refused \(what): \(refusal.message)",
            metadataJSON: metaText
        )
    }

    private func signPrepared(_ prepared: [String: Any]) throws -> String {
        guard let messageB64 = VigilFFI.jsonString(prepared["message_b64"]),
              let message = Data(base64Encoded: messageB64)
        else {
            throw VigilClientError.incompleteFFIAnswer
        }
        let signature = try key.sign(message)
        return signature.base64EncodedString()
    }

    private func journalOwner() throws -> VigilJournalOwner {
        try readState { state in
            guard let deviceID = VigilFFI.jsonString(state["device_id"]),
                  let devicePk = VigilFFI.jsonString(state["device_pk_b64"])
            else {
                throw VigilStoreError.damaged
            }
            return VigilJournalOwner(deviceID: deviceID, devicePkB64: devicePk)
        }
    }

    private func updateTimesAndReadCounters(reading: [String: Any]) throws -> VigilCounts {
        var result = VigilCounts()
        try changeState { current in
            var next = Self.withTimes(of: reading, in: current)
            let existing = try VigilCounts.fromJSONObject((current["counters"] as? [String: Any]) ?? [:])
            next["counters"] = existing.toJSONObject()
            result = existing
            return next
        }
        return result
    }

    private func readCounters() throws -> VigilCounts {
        try readState { state in
            try VigilCounts.fromJSONObject((state["counters"] as? [String: Any]) ?? [:])
        }
    }

    private func readStateString(_ key: String) throws -> String {
        try readState { state in
            guard let value = VigilFFI.jsonString(state[key]) else {
                throw VigilStoreError.damaged
            }
            return value
        }
    }

    private func readState<T>(_ read: ([String: Any]) throws -> T) throws -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let state = savedState else {
            throw VigilClientError.notEnrolled
        }
        return try read(state)
    }

    private func changeState(_ edit: ([String: Any]) throws -> [String: Any]) throws {
        stateLock.lock()
        defer { stateLock.unlock() }
        try changeLocked(edit)
    }

    func changeLocked(_ edit: ([String: Any]) throws -> [String: Any]) throws {
        guard let state = savedState else {
            throw VigilClientError.notEnrolled
        }
        let next = try edit(state)
        try store.save(next)
        holdLocked(next)
    }

    private func holdLocked(_ state: [String: Any]) {
        savedState = state
        if let grantUses = state["grant_uses"] as? [String: Any],
           let encoded = try? VigilFFI.encodeJSON(grantUses)
        {
            policyStore.useGrantUsesJSON(encoded)
        } else {
            policyStore.useGrantUsesJSON(nil)
        }
        let offlineSection = state[Self.offlineCodesStateKey] as? [String: Any]
        policyStore.useOfflineOpening(offlineSection?["opening"] as? [String: Any])
    }

    private static func withTimes(of reading: [String: Any], in state: [String: Any]) -> [String: Any] {
        var next = state
        if let highWater = VigilFFI.jsonUInt64(reading["high_water_unix_ts"]) {
            next["high_water_unix_ts"] = highWater
        }
        if let confirmed = VigilFFI.jsonUInt64(reading["confirmed_unix_ts"]) {
            next["confirmed_unix_ts"] = confirmed
        }
        return next
    }

    private struct VigilNotYetError: Error {
        let message: String
        init(_ message: String) { self.message = message }
    }
}
