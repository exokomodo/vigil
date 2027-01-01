// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Device access requests to the moderator (pause or website, with reason) and
// locally verified request outcomes through `vigil-ffi`.
//
// Asking opens nothing. A request is shown as approved ONLY when a locally verified
// moderator-signed grant matches it in `VigilPolicyStore`. Reasons are kept on disk
// only until the server receives or the user drops the request, and never enter logs or events.

import Foundation

/// What the user asks their ally for.
public enum VigilAskedFor: Equatable, Sendable {
    case pause
    case site(address: String, wholeSite: Bool = false)
    case app(name: String)

    func toJSONObject() -> [String: Any] {
        switch self {
        case .pause:
            return ["kind": "pause"]
        case .site(let address, let wholeSite):
            return [
                "kind": "site",
                "address": address,
                "whole_site": wholeSite,
            ]
        case .app(let name):
            return [
                "kind": "app",
                "name": name,
            ]
        }
    }
}

/// Subject of a listed access request or verified grant as described by Rust (`Subject` in `vigil-core`).
public enum VigilRequestSubject: Equatable, Sendable {
    case pause
    case site(String)
    case wholeSite(String)
    case app(String)
    case other

    static func parse(_ dict: [String: Any]?) -> VigilRequestSubject {
        guard let dict, let kind = VigilFFI.jsonString(dict["kind"]) else {
            return .other
        }
        switch kind {
        case "pause":
            return .pause
        case "site":
            if let name = VigilFFI.jsonString(dict["name"]) {
                return .site(name)
            }
            return .other
        case "whole_site":
            if let name = VigilFFI.jsonString(dict["name"]) {
                return .wholeSite(name)
            }
            return .other
        case "app":
            if let name = VigilFFI.jsonString(dict["name"]) {
                return .app(name)
            }
            return .other
        default:
            return .other
        }
    }
}

/// Verified state of a request as judged by `vigil_ffi_show_access_requests`.
/// A request is `.approved` ONLY when a locally verified moderator-signed grant matches it.
public enum VigilAccessRequestState: Equatable, Sendable {
    case waiting
    case refused
    case expired
    case over
    case approvalMissing
    case unknown
    case approved(
        opens: VigilRequestSubject,
        differs: Bool,
        beginsAt: UInt64?,
        endsAt: UInt64,
        waitsForUse: Bool
    )
}

/// One access request shown in the Ask screen. Contains no user reason.
public struct VigilShownAccessRequest: Identifiable, Equatable, Sendable {
    public let id: String
    public let askedFor: VigilRequestSubject
    public let askedSecs: UInt64
    public let askedAt: UInt64
    public let state: VigilAccessRequestState

    public init(
        id: String,
        askedFor: VigilRequestSubject,
        askedSecs: UInt64,
        askedAt: UInt64,
        state: VigilAccessRequestState
    ) {
        self.id = id
        self.askedFor = askedFor
        self.askedSecs = askedSecs
        self.askedAt = askedAt
        self.state = state
    }

    static func parse(_ dict: [String: Any]) -> VigilShownAccessRequest? {
        guard let id = VigilFFI.jsonString(dict["id"]),
              let askedSecs = VigilFFI.jsonUInt64(dict["asked_secs"]),
              let askedAt = VigilFFI.jsonUInt64(dict["asked_at"]),
              let stateStr = VigilFFI.jsonString(dict["state"])
        else {
            return nil
        }
        let askedFor = VigilRequestSubject.parse(dict["asked_for"] as? [String: Any])
        let state: VigilAccessRequestState
        switch stateStr {
        case "waiting":
            state = .waiting
        case "refused":
            state = .refused
        case "expired":
            state = .expired
        case "over":
            state = .over
        case "approval_missing":
            state = .approvalMissing
        case "approved":
            guard let endsAt = VigilFFI.jsonUInt64(dict["ends_at"]) else {
                state = .unknown
                break
            }
            let opens = VigilRequestSubject.parse(dict["opens"] as? [String: Any])
            let differs = VigilFFI.jsonBool(dict["differs"]) ?? false
            let beginsAt = VigilFFI.jsonUInt64(dict["begins_at"])
            let waitsForUse = VigilFFI.jsonBool(dict["waits_for_use"]) ?? false
            state = .approved(
                opens: opens,
                differs: differs,
                beginsAt: beginsAt,
                endsAt: endsAt,
                waitsForUse: waitsForUse
            )
        default:
            state = .unknown
        }
        return VigilShownAccessRequest(
            id: id,
            askedFor: askedFor,
            askedSecs: askedSecs,
            askedAt: askedAt,
            state: state
        )
    }
}

/// Request that has not yet been confirmed by the server. Contains no user reason.
public struct VigilWaitingAccessRequest: Equatable, Sendable {
    /// `SendResult` from `vigil-core` (`"not_reached"`, `"no_answer"`, `"too_many"`, `"refused"`),
    /// `VigilAccessRequests.unreadableResult` if the local file is damaged, or `nil` while sending.
    public let result: String?
    /// Whether the device retries sending it automatically.
    public let triesAgain: Bool

    public init(result: String?, triesAgain: Bool) {
        self.result = result
        self.triesAgain = triesAgain
    }
}

/// Snapshot of access-request state for the Ask screen.
public struct VigilAccessRequestsShown: Equatable, Sendable {
    public let waiting: VigilWaitingAccessRequest?
    /// Requests listed by the server, newest first, or `nil` when not known (never defaulted to empty).
    public let listed: [VigilShownAccessRequest]?
    /// Whether `listed` came from the most recent server query.
    public let isCurrent: Bool
    /// Whether a request has reached the server since `forgetArrival()`.
    public let hasArrived: Bool

    public init(
        waiting: VigilWaitingAccessRequest?,
        listed: [VigilShownAccessRequest]?,
        isCurrent: Bool,
        hasArrived: Bool
    ) {
        self.waiting = waiting
        self.listed = listed
        self.isCurrent = isCurrent
        self.hasArrived = hasArrived
    }
}

/// Manages queued access requests, signed submission, server listing, and Rust-verified state display.
public final class VigilAccessRequests: @unchecked Sendable {
    public static let path = "/api/v1/access-requests"
    public static let unreadableResult = "unreadable"

    private static let noAnswerResult = "no_answer"
    private static let firstTryKey = "first_try_at"
    private static let awaitedKey = "awaited"
    private static let listedFields = ["id", "requested_scope", "requested_ttl_s", "status", "grant_id", "created_at"]

    /// Serializes network operations. Never acquired by `ask` or `shown`.
    /// Lock ordering: always `sendingLock` before `requestLock`.
    private let sendingLock = NSLock()
    /// Protects in-memory request state and store reads/writes.
    private let requestLock = NSLock()

    private let store: VigilJSONStore
    private let answersStore: VigilJSONStore
    private let send: @Sendable (_ path: String, _ body: Data?) -> VigilHTTPResponse?
    private let policyStore: VigilPolicyStore
    private let wallUnixSecs: @Sendable () -> UInt64
    private let ffi: VigilFFI
    private let onAnswered: @Sendable (VigilShownAccessRequest) -> Void
    private let log: @Sendable (String) -> Void

    private var kept: [String: Any]?
    private var listedRaw: [[String: Any]]?
    private var isCurrent = false
    private var awaitedIDs: [String]?
    private var isSending = false
    private var hasArrived = false

    public init(
        store: VigilJSONStore,
        answersStore: VigilJSONStore,
        send: @escaping @Sendable (_ path: String, _ body: Data?) -> VigilHTTPResponse?,
        policyStore: VigilPolicyStore = .shared,
        wallUnixSecs: @escaping @Sendable () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) },
        ffi: VigilFFI = .shared,
        onAnswered: @escaping @Sendable (VigilShownAccessRequest) -> Void = { _ in },
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.store = store
        self.answersStore = answersStore
        self.send = send
        self.policyStore = policyStore
        self.wallUnixSecs = wallUnixSecs
        self.ffi = ffi
        self.onAnswered = onAnswered
        self.log = log
    }

    /// Whether a request waits on disk to reach the server.
    public func isWaiting() -> Bool {
        requestLock.lock()
        defer { requestLock.unlock() }
        return waitingLocked() != nil
    }

    /// Whether any request awaits an answer from the ally.
    public func isAwaiting() -> Bool {
        requestLock.lock()
        defer { requestLock.unlock() }
        return !awaitedLocked().isEmpty
    }

    /// Validate and prepare a request via `vigil_ffi_prepare_access_request` and persist it until sent.
    /// Throws `VigilFFIRefusal` with a Rust error code when invalid, or `VigilStoreError` if storage fails.
    public func ask(askedFor: VigilAskedFor, secs: UInt64, reason: String) throws {
        let prepareReq: [String: Any] = [
            "asked_for": askedFor.toJSONObject(),
            "secs": secs,
            "reason": reason,
        ]
        let prepared = try VigilFFI.dataOf(
            try ffi.prepareAccessRequest(requestJSON: try VigilFFI.encodeJSON(prepareReq))
        )
        guard let requestBody = prepared["request"] as? [String: Any] else {
            throw VigilClientError.incompleteFFIAnswer
        }

        requestLock.lock()
        defer { requestLock.unlock() }
        guard waitingLocked() == nil else {
            throw VigilFFIRefusal(message: "Another request is waiting to be sent.", code: "already_waiting")
        }
        try keepLocked(["request": requestBody])
        hasArrived = false
    }

    /// Try to send the waiting request. When `byItself` is `true`, skips requests the server refused.
    /// Returns `true` when a waiting request has now reached the server.
    @discardableResult
    public func sendWaiting(byItself: Bool) -> Bool {
        sendingLock.lock()
        defer { sendingLock.unlock() }

        let waited = isWaiting()
        trySendingLocked(byItself: byItself)
        return waited && !isWaiting()
    }

    /// Query the server (`GET /api/v1/access-requests`) for the latest list of device requests.
    public func refresh() {
        sendingLock.lock()
        defer { sendingLock.unlock() }
        refreshLocked()
    }

    /// Discard any waiting unsent request, erasing its reason from disk.
    public func discard() {
        sendingLock.lock()
        defer { sendingLock.unlock() }
        discardLocked()
    }

    /// Clear waiting requests and awaited IDs when Vigil ends on this device.
    public func end() {
        sendingLock.lock()
        defer { sendingLock.unlock() }
        discardLocked()
        requestLock.lock()
        let hasAwaited = !awaitedLocked().isEmpty
        if hasAwaited {
            awaitLocked([])
        }
        requestLock.unlock()
    }

    /// Clear the "sent" arrival indicator once the user has seen it or left the screen.
    public func forgetArrival() {
        requestLock.lock()
        hasArrived = false
        requestLock.unlock()
    }

    /// Snapshot of what is known right now (asks no server).
    public func shown() -> VigilAccessRequestsShown {
        requestLock.lock()
        let waits: VigilWaitingAccessRequest? = waitingLocked().map { entry in
            let res = isSending ? nil : VigilFFI.jsonString(entry["result"])
            let retries = VigilFFI.jsonBool(entry["try_again"]) ?? true
            return VigilWaitingAccessRequest(result: res, triesAgain: retries)
        }
        let rawList = listedRaw
        let current = isCurrent
        let arrived = hasArrived
        requestLock.unlock()

        let shownList: [VigilShownAccessRequest]?
        if let rawList {
            do {
                let data = try showInRust(list: rawList, unconfirmed: nil, awaited: nil)
                let items = (data["requests"] as? [[String: Any]]) ?? []
                shownList = items.compactMap { VigilShownAccessRequest.parse($0) }
            } catch {
                log("the requests cannot be shown: \(String(describing: type(of: error)))")
                shownList = nil
            }
        } else {
            shownList = nil
        }

        return VigilAccessRequestsShown(
            waiting: waits,
            listed: shownList,
            isCurrent: current && shownList != nil,
            hasArrived: arrived
        )
    }

    // MARK: - Internal network helpers (caller holds `sendingLock`, NOT `requestLock`)

    private func trySendingLocked(byItself: Bool) {
        requestLock.lock()
        let waits = waitingLocked()
        requestLock.unlock()

        guard let waits else { return }
        guard let requestBody = waits["request"] as? [String: Any] else {
            // Damaged file placeholder (`unreadable`) has no `request` payload; user must drop it.
            return
        }
        let triesAgain = VigilFFI.jsonBool(waits["try_again"]) ?? true
        if byItself && !triesAgain {
            return
        }

        var unknownSince: UInt64?
        if let firstTry = VigilFFI.jsonUInt64(waits[Self.firstTryKey]) {
            let isThere = lookForLocked(requestBody: requestBody, firstTryAt: firstTry)
            if isThere == true {
                arrive()
                return
            }
            if isThere == nil {
                if byItself {
                    return
                }
                unknownSince = firstTry
            }
        }
        sendOnceLocked(requestBody: requestBody, unknownSince: unknownSince)
    }

    private func sendOnceLocked(requestBody: [String: Any], unknownSince: UInt64?) {
        let nowState = currentNow()
        let tried: [String: Any] = [
            "request": requestBody,
            Self.firstTryKey: unknownSince ?? nowState.trustedNow,
            "result": Self.noAnswerResult,
        ]
        requestLock.lock()
        do {
            try keepLocked(tried)
            isSending = true
        } catch {
            requestLock.unlock()
            log("a request could not be saved before sending: \(String(describing: type(of: error)))")
            return
        }
        requestLock.unlock()

        defer {
            requestLock.lock()
            isSending = false
            requestLock.unlock()
        }

        settleLocked(tried: tried, requestBody: requestBody, isUnknown: unknownSince != nil)
    }

    private func settleLocked(tried: [String: Any], requestBody: [String: Any], isUnknown: Bool) {
        guard let bodyData = try? JSONSerialization.data(withJSONObject: requestBody, options: [.sortedKeys]) else {
            log("a request could not be encoded")
            return
        }
        let reply = send(Self.path, bodyData) ?? .notConnected("not enrolled")
        let connected: Bool
        let status: Int?
        let answerBody: Data?
        switch reply {
        case .notConnected:
            connected = false
            status = nil
            answerBody = nil
        case .noAnswer:
            connected = true
            status = nil
            answerBody = nil
        case .answer(let code, let data):
            connected = true
            status = code
            answerBody = data
        }

        var settleReq: [String: Any] = ["connected": connected]
        if let status {
            settleReq["status"] = status
        }
        let settled: [String: Any]
        do {
            let raw = try ffi.settleAccessRequest(requestJSON: try VigilFFI.encodeJSON(settleReq))
            settled = try VigilFFI.dataOf(raw)
        } catch {
            log("a request could not be settled: \(String(describing: type(of: error)))")
            return
        }

        let result = VigilFFI.jsonString(settled["result"]) ?? "refused"
        let tryAgain = VigilFFI.jsonBool(settled["try_again"]) ?? false
        if result != "sent" {
            var next = tried
            next["try_again"] = tryAgain
            if !isUnknown {
                next["result"] = result
            }
            if VigilFFI.jsonString(next["result"]) != Self.noAnswerResult {
                next.removeValue(forKey: Self.firstTryKey)
            }
            requestLock.lock()
            try? keepLocked(next)
            requestLock.unlock()
            return
        }

        arrive()

        var sentRecord: [String: Any]?
        if let answerBody,
           let parsed = (try? JSONSerialization.jsonObject(with: answerBody)) as? [String: Any]
        {
            sentRecord = Self.withoutReason(parsed)
        }

        requestLock.lock()
        if let sentRecord {
            listedRaw = [sentRecord] + (listedRaw ?? [])
            if let id = VigilFFI.jsonString(sentRecord["id"]) {
                let currentAwaited = awaitedLocked()
                if !currentAwaited.contains(id) {
                    awaitLocked(currentAwaited + [id])
                }
            }
        }
        isCurrent = isCurrent && sentRecord != nil
        requestLock.unlock()

        refreshLocked()
    }

    private func refreshLocked() {
        var found: [[String: Any]]?
        if let reply = send(Self.path, nil),
           case .answer(let status, let data) = reply,
           status == 200,
           let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           let list = root["requests"] as? [[String: Any]]
        {
            found = list
        }

        requestLock.lock()
        isCurrent = found != nil
        if let found {
            listedRaw = found
        }
        requestLock.unlock()

        if let found {
            tellAnswersLocked(list: found)
        }
    }

    private func tellAnswersLocked(list: [[String: Any]]) {
        requestLock.lock()
        let before = awaitedLocked()
        requestLock.unlock()

        do {
            let shownData = try showInRust(list: list, unconfirmed: nil, awaited: before)
            guard let news = shownData["news"] as? [String: Any] else { return }
            let answeredIDs = Set((news["answered"] as? [String]) ?? [])
            let nextAwaited = (news["awaited"] as? [String]) ?? []
            let items = ((shownData["requests"] as? [[String: Any]]) ?? [])
                .compactMap { VigilShownAccessRequest.parse($0) }
            for item in items where answeredIDs.contains(item.id) {
                onAnswered(item)
            }
            if nextAwaited != before {
                requestLock.lock()
                awaitLocked(nextAwaited)
                requestLock.unlock()
            }
        } catch {
            log("answers could not be checked: \(String(describing: type(of: error)))")
        }
    }

    private func lookForLocked(requestBody: [String: Any], firstTryAt: UInt64) -> Bool? {
        refreshLocked()
        requestLock.lock()
        let list = isCurrent ? listedRaw : nil
        requestLock.unlock()

        guard let list,
              let scope = VigilFFI.jsonString(requestBody["requested_scope"]),
              let ttl = VigilFFI.jsonUInt64(requestBody["requested_ttl_s"])
        else {
            return nil
        }
        let unconfirmed: [String: Any] = [
            "requested_scope": scope,
            "requested_ttl_s": ttl,
            Self.firstTryKey: firstTryAt,
        ]
        guard let shownData = try? showInRust(list: list, unconfirmed: unconfirmed, awaited: nil) else {
            return nil
        }
        return VigilFFI.jsonBool(shownData["has_arrived"])
    }

    private func discardLocked() {
        requestLock.lock()
        defer { requestLock.unlock() }
        guard waitingLocked() != nil else { return }
        do {
            try keepLocked([:])
        } catch {
            log("a request was not dropped: \(String(describing: type(of: error)))")
        }
    }

    private func arrive() {
        requestLock.lock()
        defer { requestLock.unlock() }
        try? keepLocked([:])
        hasArrived = true
    }

    // MARK: - Rust bridge & state helpers

    private struct NowContext {
        let grants: [Any]
        let grantUses: [String: Any]?
        let trustedNow: UInt64
        let clockTampered: Bool
    }

    /// Without a verified policy there is no trusted time to judge a grant by, so no approval is shown.
    private func currentNow() -> NowContext {
        guard let snap = policyStore.snapshot() else {
            return NowContext(
                grants: [],
                grantUses: nil,
                trustedNow: wallUnixSecs(),
                clockTampered: true
            )
        }
        let grantsArray: [Any]
        if let data = snap.grantsJSON.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [Any]
        {
            grantsArray = parsed
        } else {
            grantsArray = []
        }
        let usesObj: [String: Any]?
        if let usesJSON = snap.grantUsesJSON,
           let data = usesJSON.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            usesObj = parsed
        } else {
            usesObj = nil
        }
        return NowContext(
            grants: grantsArray,
            grantUses: usesObj,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
    }

    private func showInRust(
        list: [[String: Any]],
        unconfirmed: [String: Any]?,
        awaited: [String]?
    ) throws -> [String: Any] {
        let now = currentNow()
        var req: [String: Any] = [
            "requests": list,
            "grants": now.grants,
            "trusted_now": now.trustedNow,
            "clock_tampered": now.clockTampered,
        ]
        if let grantUses = now.grantUses {
            req["grant_uses"] = grantUses
        }
        if let unconfirmed {
            req["unconfirmed"] = unconfirmed
        }
        if let awaited {
            req["awaited"] = awaited
        }
        let raw = try ffi.showAccessRequests(requestJSON: try VigilFFI.encodeJSON(req))
        return try VigilFFI.dataOf(raw)
    }

    private func waitingLocked() -> [String: Any]? {
        let saved: [String: Any]
        if let existing = kept {
            saved = existing
        } else {
            do {
                saved = (try store.load()) ?? [:]
            } catch {
                log("the waiting request cannot be read: \(String(describing: type(of: error)))")
                saved = ["result": Self.unreadableResult, "try_again": false]
            }
            kept = saved
        }
        return saved.isEmpty ? nil : saved
    }

    private func keepLocked(_ next: [String: Any]) throws {
        try store.save(next)
        kept = next
    }

    private func awaitedLocked() -> [String] {
        if let existing = awaitedIDs {
            return existing
        }
        let loaded: [String]
        do {
            let obj = try answersStore.load()
            loaded = (obj?[Self.awaitedKey] as? [String]) ?? []
        } catch {
            log("awaited request IDs cannot be read: \(String(describing: type(of: error)))")
            loaded = []
        }
        awaitedIDs = loaded
        return loaded
    }

    private func awaitLocked(_ ids: [String]) {
        awaitedIDs = ids
        do {
            try answersStore.save([Self.awaitedKey: ids])
        } catch {
            log("awaited request IDs were not saved: \(String(describing: type(of: error)))")
        }
    }

    private static func withoutReason(_ record: [String: Any]) -> [String: Any] {
        var kept: [String: Any] = [:]
        for field in listedFields {
            if let value = record[field], !(value is NSNull) {
                kept[field] = value
            }
        }
        return kept
    }
}
