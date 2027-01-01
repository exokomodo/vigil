// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// On-device hash-chained signed journal (`vigil-ffi/src/journal.rs`).
// Rust builds, links, compacts, and validates every entry; Swift signs with `VigilDeviceKey`
// and persists atomically in the shared App Group container. Never starts a fresh journal
// over a damaged one.

import Foundation

/// Device identity and public key owning the journal chain.
public struct VigilJournalOwner: Sendable {
    public let deviceID: String
    public let devicePkB64: String

    public init(deviceID: String, devicePkB64: String) {
        self.deviceID = deviceID
        self.devicePkB64 = devicePkB64
    }
}

/// Prepared batch of oldest unacknowledged journal entries ready to POST to `/api/v1/journal`.
public struct VigilJournalUpload: Sendable {
    public let path: String
    public let body: Data
    public let lastSeq: UInt64

    public init(path: String, body: Data, lastSeq: UInt64) {
        self.path = path
        self.body = body
        self.lastSeq = lastSeq
    }
}

/// Manages the signed device journal via `vigil-ffi`.
public final class VigilJournal: @unchecked Sendable {
    /// Above 256 KiB, Rust compacts unsent usage samples while preserving tamper events and ticks.
    public static let defaultMaxBytes: UInt64 = 256 * 1024
    private static let eventsAtOnce = 50

    private let lock = NSLock()
    private let store: VigilJSONStore
    private let key: VigilDeviceKey
    private let events: VigilEventQueue
    private let ffi: VigilFFI
    private let maxBytes: UInt64
    private let log: @Sendable (String) -> Void

    private var reportedFailure: String?

    public init(
        store: VigilJSONStore,
        key: VigilDeviceKey,
        events: VigilEventQueue,
        ffi: VigilFFI = .shared,
        maxBytes: UInt64 = VigilJournal.defaultMaxBytes,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.store = store
        self.key = key
        self.events = events
        self.ffi = ffi
        self.maxBytes = maxBytes
        self.log = log
    }

    /// Append any unjournaled tamper events and a `heartbeat_tick` to the journal on disk.
    /// Throws only if the device signing key cannot sign (which also fails the heartbeat).
    public func write(
        owner: VigilJournalOwner,
        wallUnixSecs: UInt64,
        monotonicSecs: UInt64
    ) throws {
        lock.lock()
        defer { lock.unlock() }

        let unjournaled = events.unjournaled()
        var index = 0
        while index < unjournaled.count {
            let end = min(index + Self.eventsAtOnce, unjournaled.count)
            let chunk = Array(unjournaled[index..<end])
            let records: [[String: Any]] = chunk.map { event in
                [
                    "type": "tamper_event",
                    "event": event.toWireObject(),
                ]
            }
            guard try appendLocked(owner: owner, wallUnixSecs: wallUnixSecs, records: records) else {
                return
            }
            events.markJournaled(chunk)
            index = end
        }

        let tick: [String: Any] = [
            "type": "heartbeat_tick",
            "monotonic_uptime_sec": monotonicSecs,
        ]
        if try appendLocked(owner: owner, wallUnixSecs: wallUnixSecs, records: [tick]) {
            reportedFailure = nil
        }
    }

    /// Return the oldest entries the server has not yet acknowledged, saving the sent marker first.
    public func nextUpload(owner: VigilJournalOwner) -> VigilJournalUpload? {
        lock.lock()
        defer { lock.unlock() }

        return guardedLocked {
            let req = try baseRequestLocked(owner: owner)
            let raw = try ffi.nextJournalUpload(requestJSON: try VigilFFI.encodeJSON(req))
            let data = try saveLocked(raw)
            guard let upload = data["upload"] as? [String: Any],
                  let path = VigilFFI.jsonString(upload["path"]),
                  let bodyB64 = VigilFFI.jsonString(upload["body_b64"]),
                  let body = Data(base64Encoded: bodyB64),
                  let lastSeq = VigilFFI.jsonUInt64(upload["last_seq"])
            else {
                return nil
            }
            return VigilJournalUpload(path: path, body: body, lastSeq: lastSeq)
        } ?? nil
    }

    /// Settle an upload with the server's HTTP status and body. Returns `true` if another batch may follow.
    public func settle(
        owner: VigilJournalOwner,
        upload: VigilJournalUpload,
        status: Int,
        answerBody: String
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        return guardedLocked {
            var req = try baseRequestLocked(owner: owner)
            req["last_seq"] = upload.lastSeq
            req["status"] = status
            req["answer"] = answerBody
            let raw = try ffi.settleJournalUpload(requestJSON: try VigilFFI.encodeJSON(req))
            let data = try saveLocked(raw)
            return VigilFFI.jsonBool(data["complete"]) ?? false
        } ?? false
    }

    /// Delete the stored journal (called only after a Rust-verified release finishes).
    public func clearAll() {
        lock.lock()
        defer { lock.unlock() }
        try? store.delete()
        reportedFailure = nil
    }

    private func appendLocked(
        owner: VigilJournalOwner,
        wallUnixSecs: UInt64,
        records: [[String: Any]]
    ) throws -> Bool {
        guard let draft: [String: Any] = guardedLocked({
            var req = try baseRequestLocked(owner: owner)
            req["records"] = records
            req["ts"] = wallUnixSecs
            req["max_bytes"] = maxBytes
            let raw = try ffi.prepareJournalEntries(requestJSON: try VigilFFI.encodeJSON(req))
            return try VigilFFI.dataOf(raw)
        }) else {
            return false
        }

        guard let draftJSON = VigilFFI.jsonString(draft["draft_json"]),
              let messages = draft["messages_b64"] as? [String]
        else {
            reportLocked("journal draft was incomplete")
            return false
        }

        // Signing failure propagates: without the device key, the heartbeat also cannot be signed.
        var signatures: [String] = []
        signatures.reserveCapacity(messages.count)
        for msgB64 in messages {
            guard let msgData = Data(base64Encoded: msgB64) else {
                reportLocked("invalid base64 journal signing message")
                return false
            }
            let sig = try key.sign(msgData)
            signatures.append(sig.base64EncodedString())
        }

        let finished: [String: Any]? = guardedLocked {
            var req = try baseRequestLocked(owner: owner)
            req["draft_json"] = draftJSON
            req["signatures_b64"] = signatures
            let raw = try ffi.finishJournalEntries(requestJSON: try VigilFFI.encodeJSON(req))
            return try saveLocked(raw)
        }
        return finished != nil
    }

    private func baseRequestLocked(owner: VigilJournalOwner) throws -> [String: Any] {
        var req: [String: Any] = [
            "device_id": owner.deviceID,
            "device_pk_b64": owner.devicePkB64,
        ]
        if let stored = try store.load() {
            if let text = VigilFFI.jsonString(stored["journal"]) {
                req["journal"] = text
            } else {
                // Present file without a journal string is damaged; pass empty so Rust flags `journal_unusable`.
                req["journal"] = ""
            }
        }
        return req
    }

    private func saveLocked(_ rawResponse: String) throws -> [String: Any] {
        let data = try VigilFFI.dataOf(rawResponse)
        guard let journalText = VigilFFI.jsonString(data["journal"]) else {
            throw VigilFFIError.decodingFailed("missing journal text")
        }
        try store.save(["journal": journalText])
        return data
    }

    private func guardedLocked<T>(_ step: () throws -> T) -> T? {
        do {
            return try step()
        } catch let refusal as VigilFFIRefusal {
            reportLocked(refusal.message)
            return nil
        } catch {
            reportLocked(String(describing: type(of: error)))
            return nil
        }
    }

    private func reportLocked(_ problem: String) {
        log("the journal was not used: \(problem)")
        guard problem != reportedFailure else { return }
        reportedFailure = problem
        events.add(
            kind: "FIREWALL_RULE_TAMPER",
            severity: "HIGH_TAMPER",
            detail: "The journal of this device cannot be used: \(problem)"
        )
    }
}
