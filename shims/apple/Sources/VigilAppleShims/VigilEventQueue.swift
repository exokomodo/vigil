// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Bounded local queue for tamper and accountability telemetry, persisted in the shared App Group
// container so both the container app and network extensions can queue events.
// Evicts mildest entries (INFO, then WARN) first and counts dropped events.

import Foundation
import os

/// One event waiting to be sent to `vigil-server`. Keeps the same `id` across retries.
public struct VigilQueuedEvent: Equatable, Sendable {
    public let key: String
    public let id: String
    public let unixSecs: UInt64
    public let kind: String
    public let severity: String
    public let detail: String
    public let count: UInt64
    public let metadataJSON: String?

    public init(
        key: String,
        id: String,
        unixSecs: UInt64,
        kind: String,
        severity: String,
        detail: String,
        count: UInt64,
        metadataJSON: String? = nil
    ) {
        self.key = key
        self.id = id
        self.unixSecs = unixSecs
        self.kind = kind
        self.severity = severity
        self.detail = detail
        self.count = count
        self.metadataJSON = metadataJSON
    }

    /// Format this event for a heartbeat, journal entry, or `/api/v1/events` upload.
    public func toWireObject() -> [String: Any] {
        var meta: [String: Any] = [:]
        if let metadataJSON,
           let data = metadataJSON.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            meta = parsed
        }
        meta["detail"] = detail
        meta["count"] = count
        return [
            "event_id": id,
            "ts": unixSecs,
            "severity": severity,
            "kind": kind,
            "metadata": meta,
        ]
    }
}

/// A batch of events selected by `vigil_ffi_choose_reports` for the next heartbeat.
public struct VigilEventBatch: Sendable {
    public let events: [VigilQueuedEvent]
    public let moreAfterRefusal: Bool
    public let orderAfterRefusalJSON: String

    public init(events: [VigilQueuedEvent], moreAfterRefusal: Bool, orderAfterRefusalJSON: String) {
        self.events = events
        self.moreAfterRefusal = moreAfterRefusal
        self.orderAfterRefusalJSON = orderAfterRefusalJSON
    }
}

/// Thread-safe, bounded telemetry queue backed by `VigilJSONStore`.
public final class VigilEventQueue: @unchecked Sendable {
    public static let maxEntries = 500
    public static let maxBatch = 250
    private static let maxDetailChars = 512
    private static let evictedFirst = ["INFO", "WARN"]
    private static let severities = ["INFO", "WARN", "HIGH_TAMPER", "CRITICAL_DEADMAN"]
    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "events")

    private struct EventKey: Hashable {
        let unixSecs: UInt64
        let kind: String
        let severity: String
        let detail: String
        let metadataJSON: String?
    }

    private struct Entry {
        var unixSecs: UInt64
        var kind: String
        var severity: String
        var detail: String
        var metadataJSON: String?
        var count: UInt64
        var journaled: Bool
    }

    private let lock = NSLock()
    private let store: VigilJSONStore
    private let ffi: VigilFFI
    private let nowUnixSecs: @Sendable () -> UInt64

    /// Ordered keys (oldest first) paired with their entries.
    private var orderedKeys: [String] = []
    private var entries: [String: Entry] = [:]
    private var droppedCounts: [String: UInt64] = [:]

    /// Same-second deduplication index.
    private var currentKeys: [EventKey: String] = [:]
    private var currentUnixSecs: UInt64 = 0

    /// Send order returned by `vigil_ffi_choose_reports` (in-memory only).
    private var orderObject: [String: Any]?
    private var removedPlaces: [Int] = []

    public init(
        store: VigilJSONStore,
        ffi: VigilFFI = .shared,
        nowUnixSecs: @escaping @Sendable () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) }
    ) {
        self.store = store
        self.ffi = ffi
        self.nowUnixSecs = nowUnixSecs
        lock.lock()
        loadLocked()
        lock.unlock()
    }

    /// Add an event to the queue and persist it to disk. Returns `true` if persisted cleanly.
    @discardableResult
    public func add(
        kind: String,
        severity: String,
        detail: String,
        metadataJSON: String? = nil
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        let ts = nowUnixSecs()
        let truncatedDetail = String(detail.prefix(Self.maxDetailChars))
        let eventKey = EventKey(
            unixSecs: ts,
            kind: kind,
            severity: severity,
            detail: truncatedDetail,
            metadataJSON: metadataJSON
        )
        if ts != currentUnixSecs {
            currentKeys.removeAll()
            currentUnixSecs = ts
        }

        var key = currentKeys[eventKey]
        if key == nil || entries[key!] == nil {
            key = newKey(ts: ts)
            currentKeys[eventKey] = key
        }
        let targetKey = key!
        if var existing = entries[targetKey] {
            existing.count += 1
            entries[targetKey] = existing
        } else {
            orderedKeys.append(targetKey)
            entries[targetKey] = Entry(
                unixSecs: ts,
                kind: kind,
                severity: severity,
                detail: truncatedDetail,
                metadataJSON: metadataJSON,
                count: 1,
                journaled: false
            )
        }

        while orderedKeys.count > Self.maxEntries {
            guard let evictedKey = keyToEvictLocked(),
                  let evicted = removeLocked(key: evictedKey)
            else {
                break
            }
            let dropKey = "\(evicted.severity)_\(evicted.kind)"
            droppedCounts[dropKey, default: 0] += evicted.count
        }

        return saveLocked()
    }

    /// Select the next batch of events via `vigil_ffi_choose_reports`. Events remain queued until `forget`.
    public func nextBatch() throws -> VigilEventBatch {
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        currentKeys.removeAll()
        queueDroppedCountsLocked()

        var req: [String: Any] = [
            "removed": removedPlaces,
            "len": orderedKeys.count,
            "room": Self.maxBatch,
        ]
        if let orderObject {
            req["order"] = orderObject
        }
        let raw = try ffi.chooseReports(requestJSON: try VigilFFI.encodeJSON(req))
        let data = try VigilFFI.dataOf(raw)
        orderObject = data["order"] as? [String: Any]
        removedPlaces.removeAll()

        let places = (data["places"] as? [Any])?.compactMap { VigilFFI.jsonInt($0) } ?? []
        let chosenEvents: [VigilQueuedEvent] = places.compactMap { index in
            guard index >= 0, index < orderedKeys.count else { return nil }
            return queuedLocked(key: orderedKeys[index])
        }
        let moreAfterRefusal = VigilFFI.jsonBool(data["more_after_refusal"]) ?? false
        let orderAfterRefusalJSON: String
        if let nextOrder = data["order_after_refusal"],
           let encoded = try? VigilFFI.encodeJSON(nextOrder)
        {
            orderAfterRefusalJSON = encoded
        } else {
            orderAfterRefusalJSON = "{}"
        }
        return VigilEventBatch(
            events: chosenEvents,
            moreAfterRefusal: moreAfterRefusal,
            orderAfterRefusalJSON: orderAfterRefusalJSON
        )
    }

    /// Return events that have not yet been written to the device journal, oldest first.
    public func unjournaled() -> [VigilQueuedEvent] {
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        currentKeys.removeAll()
        return orderedKeys.compactMap { key in
            guard let entry = entries[key], !entry.journaled else { return nil }
            return queuedLocked(key: key)
        }
    }

    /// Mark events as recorded in the on-device journal.
    public func markJournaled(_ events: [VigilQueuedEvent]) {
        guard !events.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        var changed = false
        for event in events {
            if var entry = entries[event.key], !entry.journaled {
                entry.journaled = true
                entries[event.key] = entry
                changed = true
            }
        }
        if changed {
            _ = saveLocked()
        }
    }

    /// Remove events that the server confirmed in an acknowledged heartbeat or final report.
    public func forget(_ batch: VigilEventBatch) {
        guard !batch.events.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        for event in batch.events {
            _ = removeLocked(key: event.key)
        }
        _ = saveLocked()
    }

    /// Retain a batch whose heartbeat answer was not acknowledged due to server time refusal.
    public func keepAfterRefusal(_ batch: VigilEventBatch) {
        lock.lock()
        defer { lock.unlock() }

        if let data = batch.orderAfterRefusalJSON.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            orderObject = parsed
        }
    }

    /// Whether the queue has no pending events (and no pending dropped counts).
    public var isEmpty: Bool {
        lock.lock()
        defer { lock.unlock() }

        loadLocked()
        return orderedKeys.isEmpty && droppedCounts.isEmpty
    }

    /// Delete all persisted events (called only after a Rust-verified release is complete).
    public func clearAll() {
        lock.lock()
        defer { lock.unlock() }

        orderedKeys.removeAll()
        entries.removeAll()
        droppedCounts.removeAll()
        currentKeys.removeAll()
        orderObject = nil
        removedPlaces.removeAll()
        try? store.delete()
    }

    private func queuedLocked(key: String) -> VigilQueuedEvent {
        let entry = entries[key]!
        let readable = !entry.kind.isEmpty && !entry.severity.isEmpty
        let idSuffix = key.split(separator: "_").last.map(String.init) ?? key
        return VigilQueuedEvent(
            key: key,
            id: "evt_\(idSuffix.replacingOccurrences(of: "-", with: ""))",
            unixSecs: entry.unixSecs,
            kind: readable ? entry.kind : "FIREWALL_RULE_TAMPER",
            severity: readable ? entry.severity : "HIGH_TAMPER",
            detail: readable ? entry.detail : "An event in the queue could not be read",
            count: entry.count,
            metadataJSON: entry.metadataJSON
        )
    }

    private func queueDroppedCountsLocked() {
        guard !droppedCounts.isEmpty else { return }
        let ts = nowUnixSecs()
        for (dropKey, count) in droppedCounts.sorted(by: { $0.key < $1.key }) {
            let matchedSeverity = Self.severities.first { dropKey.hasPrefix("\($0)_") }
            let severity = matchedSeverity ?? ""
            let kind: String
            if let matchedSeverity {
                kind = String(dropKey.dropFirst(matchedSeverity.count + 1))
            } else {
                kind = ""
            }
            let key = newKey(ts: ts)
            orderedKeys.append(key)
            entries[key] = Entry(
                unixSecs: ts,
                kind: kind,
                severity: severity,
                detail: "events_dropped_from_full_queue",
                metadataJSON: nil,
                count: max(1, count),
                journaled: false
            )
        }
        droppedCounts.removeAll()
        _ = saveLocked()
    }

    private func keyToEvictLocked() -> String? {
        var candidates: [String] = []
        for severity in Self.evictedFirst {
            let matching = orderedKeys.filter { entries[$0]?.severity == severity }
            if !matching.isEmpty {
                candidates = matching
                break
            }
        }
        if candidates.isEmpty {
            candidates = orderedKeys
        }
        guard !candidates.isEmpty else { return nil }
        var perKind: [String: Int] = [:]
        for key in candidates {
            let kind = entries[key]?.kind ?? ""
            perKind[kind, default: 0] += 1
        }
        let mostFrequentKind = perKind.max { lhs, rhs in
            if lhs.value != rhs.value { return lhs.value < rhs.value }
            return lhs.key > rhs.key
        }?.key
        return candidates.first { entries[$0]?.kind == mostFrequentKind } ?? candidates.first
    }

    private func removeLocked(key: String) -> Entry? {
        guard let index = orderedKeys.firstIndex(of: key) else { return nil }
        if orderObject != nil {
            removedPlaces.append(index)
        }
        orderedKeys.remove(at: index)
        return entries.removeValue(forKey: key)
    }

    private func newKey(ts: UInt64) -> String {
        let uuid = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        return "event_\(ts)_\(uuid)"
    }

    private func loadLocked() {
        let loaded: [String: Any]?
        do {
            loaded = try store.load()
        } catch {
            Self.log.error("Could not read persisted event queue")
            return
        }
        guard let loaded else { return }

        var parsedEntries: [String: Entry] = [:]
        if let rawEntries = loaded["entries"] as? [String: Any] {
            for (key, value) in rawEntries {
                let dict = value as? [String: Any] ?? [:]
                let entry = Entry(
                    unixSecs: VigilFFI.jsonUInt64(dict["ts"]) ?? 0,
                    kind: VigilFFI.jsonString(dict["kind"]) ?? "",
                    severity: VigilFFI.jsonString(dict["severity"]) ?? "",
                    detail: VigilFFI.jsonString(dict["detail"]) ?? "",
                    metadataJSON: VigilFFI.jsonString(dict["metadata"]),
                    count: VigilFFI.jsonUInt64(dict["count"]) ?? 1,
                    journaled: VigilFFI.jsonBool(dict["journaled"]) ?? false
                )
                parsedEntries[key] = entry
            }
        }
        let sortedKeys = parsedEntries.keys.sorted { lhs, rhs in
            let leftTS = parsedEntries[lhs]?.unixSecs ?? 0
            let rightTS = parsedEntries[rhs]?.unixSecs ?? 0
            if leftTS != rightTS { return leftTS < rightTS }
            return lhs < rhs
        }
        var parsedDropped: [String: UInt64] = [:]
        if let rawDropped = loaded["dropped"] as? [String: Any] {
            for (key, value) in rawDropped {
                if let count = VigilFFI.jsonUInt64(value), count > 0 {
                    parsedDropped[key] = count
                }
            }
        }
        self.entries = parsedEntries
        self.orderedKeys = sortedKeys
        self.droppedCounts = parsedDropped
    }

    private func saveLocked() -> Bool {
        var encodedEntries: [String: Any] = [:]
        for key in orderedKeys {
            guard let entry = entries[key] else { continue }
            var dict: [String: Any] = [
                "ts": entry.unixSecs,
                "kind": entry.kind,
                "severity": entry.severity,
                "detail": entry.detail,
                "count": entry.count,
            ]
            if let metadataJSON = entry.metadataJSON {
                dict["metadata"] = metadataJSON
            }
            if entry.journaled {
                dict["journaled"] = true
            }
            encodedEntries[key] = dict
        }
        let payload: [String: Any] = [
            "entries": encodedEntries,
            "dropped": droppedCounts,
        ]
        do {
            try store.save(payload)
            return true
        } catch {
            Self.log.error("Could not store event queue")
            return false
        }
    }
}
