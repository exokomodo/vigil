// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Minimal Swift FFI wrapper calling `vigil_ffi_*` in Rust (`crates/vigil-ffi`).
// Contains zero duplicated policy, cryptography, DNS, SNI, or QUIC logic.

import CoreFoundation
import CVigilFFI
import Foundation

public enum VigilFFIError: Error, LocalizedError {
    case encodingFailed
    case nullResponse
    case decodingFailed(String)
    case coreRejected(String)

    public var errorDescription: String? {
        switch self {
        case .encodingFailed:
            return "Failed to encode JSON request for vigil-ffi"
        case .nullResponse:
            return "vigil-ffi returned a null response pointer"
        case .decodingFailed(let detail):
            return "Failed to decode vigil-ffi response JSON: \(detail)"
        case .coreRejected(let message):
            return message
        }
    }
}

/// Structured refusal returned by `vigil-ffi` when `ok` is `false`.
public struct VigilFFIRefusal: Error, LocalizedError, Sendable {
    public let message: String
    public let code: String?
    public let tamperKind: String?
    public let tamperSeverity: String?
    public let tamperMetadataJSON: String?

    public init(
        message: String,
        code: String? = nil,
        tamperKind: String? = nil,
        tamperSeverity: String? = nil,
        tamperMetadataJSON: String? = nil
    ) {
        self.message = message
        self.code = code
        self.tamperKind = tamperKind
        self.tamperSeverity = tamperSeverity
        self.tamperMetadataJSON = tamperMetadataJSON
    }

    public var errorDescription: String? { message }
}

public struct VigilDNSDecision: Decodable, Sendable {
    public let action: String
    public let queriedDomain: String?
    public let reason: String
    public let responsePacketB64: String?
    /// What to send to a DNS server. Without it, nothing may be sent.
    public let forwardPacketB64: String?
    public let echStripped: Bool
    public let tamperKind: String?
    public let tamperSeverity: String?
    /// ID of a single-use grant that would open what is blocked, once its use has begun and is saved.
    public let grantToBegin: String?

    enum CodingKeys: String, CodingKey {
        case action
        case queriedDomain = "queried_domain"
        case reason
        case responsePacketB64 = "response_packet_b64"
        case forwardPacketB64 = "forward_packet_b64"
        case echStripped = "ech_stripped"
        case tamperKind = "tamper_kind"
        case tamperSeverity = "tamper_severity"
        case grantToBegin = "grant_to_begin"
    }
}

public struct VigilSNIDecision: Decodable, Sendable {
    public let action: String
    public let sni: String?
    public let isQuicInitial: Bool
    public let reason: String
    public let tamperKind: String?
    public let tamperSeverity: String?
    /// ID of a single-use grant that would open what is blocked, once its use has begun and is saved.
    public let grantToBegin: String?
    /// "no_name" or "unreadable" if no rule for a site could decide. Nothing counts these connections here yet.
    public let unnamed: String?

    enum CodingKeys: String, CodingKey {
        case action
        case sni
        case unnamed
        case isQuicInitial = "is_quic_initial"
        case reason
        case tamperKind = "tamper_kind"
        case tamperSeverity = "tamper_severity"
        case grantToBegin = "grant_to_begin"
    }
}

public struct VigilURLDecision: Decodable, Sendable {
    public let allowed: Bool
    public let host: String
    public let normalizedPath: String
    public let reason: String
    public let tamperKind: String?
    public let tamperSeverity: String?
    /// ID of a single-use grant that would open what is blocked, once its use has begun and is saved.
    public let grantToBegin: String?

    enum CodingKeys: String, CodingKey {
        case allowed
        case host
        case normalizedPath = "normalized_path"
        case reason
        case tamperKind = "tamper_kind"
        case tamperSeverity = "tamper_severity"
        case grantToBegin = "grant_to_begin"
    }
}

public struct VigilBlocklistDecision: Decodable, Sendable {
    public let matched: Bool
    public let blocked: Bool
    public let matchedCategories: [String]
    public let blockedCategory: String?
    public let payloadSha256: String
    public let entryCount: Int

    enum CodingKeys: String, CodingKey {
        case matched
        case blocked
        case matchedCategories = "matched_categories"
        case blockedCategory = "blocked_category"
        case payloadSha256 = "payload_sha256"
        case entryCount = "entry_count"
    }
}

/// A moderator public key that Rust has accepted.
public struct VigilModeratorKey: Decodable, Sendable {
    public let moderatorKeyID: String

    enum CodingKeys: String, CodingKey {
        case moderatorKeyID = "moderator_key_id"
    }
}

private struct FFIEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: String?
}

/// Thread-safe C ABI marshaler without state of its own, delegating every decision to `vigil-core`.
public final class VigilFFI: Sendable {
    public static let shared = VigilFFI()

    private init() {}

    public func verifyPolicy(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_policy)
    }

    /// Check a moderator public key with Rust. Throws when the key is not valid.
    ///
    /// Nothing in this package stores a key yet. Code that does must call this first, and must report
    /// an error and store nothing.
    public func validateModeratorKey(_ moderatorPkB64: String) throws -> VigilModeratorKey {
        let req = "{\"moderator_pk_b64\":\(Self.jsonStringLiteral(moderatorPkB64))}"
        return try invokeDecoded(req, fn: vigil_ffi_validate_moderator_key)
    }

    /// With `query`, `packet` is what came back for that query, and `responsePacketB64` is the whole answer to give.
    /// The TCP `relay` of the same tunnel, if there is one, remembers the addresses in it.
    public func evaluateDNSPacket(
        policyJSON: String,
        grantsJSON: String = "[]",
        grantUsesJSON: String? = nil,
        offlineOpeningJSON: String? = nil,
        packet: Data,
        query: Data? = nil,
        relay: UInt64? = nil,
        listsBlkB64: String? = nil,
        listsBlkPath: String? = nil,
        trustedNow: UInt64,
        clockTampered: Bool = false
    ) throws -> VigilDNSDecision {
        var fields: [String] = [
            "\"policy\":\(policyJSON)",
            "\"grants\":\(grantsJSON)",
            "\"packet_b64\":\"\(packet.base64EncodedString())\"",
            "\"trusted_now\":\(trustedNow)",
            "\"clock_tampered\":\(clockTampered)",
        ]
        if let listsBlkB64 {
            fields.append("\"lists_blk_b64\":\(Self.jsonStringLiteral(listsBlkB64))")
        }
        if let listsBlkPath {
            fields.append("\"lists_blk_path\":\(Self.jsonStringLiteral(listsBlkPath))")
        }
        if let grantUsesJSON {
            fields.append("\"grant_uses\":\(grantUsesJSON)")
        }
        if let offlineOpeningJSON {
            fields.append("\"offline_opening\":\(offlineOpeningJSON)")
        }
        if let query {
            fields.append("\"query_b64\":\"\(query.base64EncodedString())\"")
        }
        if let relay {
            fields.append("\"relay\":\(relay)")
        }
        let req = "{\(fields.joined(separator: ","))}"
        return try invokeDecoded(req, fn: vigil_ffi_evaluate_dns_packet)
    }

    public func evaluateSNI(
        policyJSON: String,
        grantsJSON: String = "[]",
        grantUsesJSON: String? = nil,
        offlineOpeningJSON: String? = nil,
        payload: Data? = nil,
        hostname: String? = nil,
        dstIP: String? = nil,
        dstPort: UInt16 = 443,
        isUDP: Bool = false,
        listsBlkB64: String? = nil,
        listsBlkPath: String? = nil,
        trustedNow: UInt64,
        clockTampered: Bool = false
    ) throws -> VigilSNIDecision {
        var fields: [String] = [
            "\"policy\":\(policyJSON)",
            "\"grants\":\(grantsJSON)",
            "\"dst_port\":\(dstPort)",
            "\"is_udp\":\(isUDP)",
            "\"trusted_now\":\(trustedNow)",
            "\"clock_tampered\":\(clockTampered)",
        ]
        if let payload {
            fields.append("\"payload_b64\":\"\(payload.base64EncodedString())\"")
        }
        if let hostname {
            fields.append("\"hostname\":\(Self.jsonStringLiteral(hostname))")
        }
        if let dstIP {
            fields.append("\"dst_ip\":\(Self.jsonStringLiteral(dstIP))")
        }
        if let listsBlkB64 {
            fields.append("\"lists_blk_b64\":\(Self.jsonStringLiteral(listsBlkB64))")
        }
        if let listsBlkPath {
            fields.append("\"lists_blk_path\":\(Self.jsonStringLiteral(listsBlkPath))")
        }
        if let grantUsesJSON {
            fields.append("\"grant_uses\":\(grantUsesJSON)")
        }
        if let offlineOpeningJSON {
            fields.append("\"offline_opening\":\(offlineOpeningJSON)")
        }
        let req = "{\(fields.joined(separator: ","))}"
        return try invokeDecoded(req, fn: vigil_ffi_evaluate_sni)
    }

    public func evaluateBlocklist(
        listsBlkB64: String,
        domain: String,
        denyCategories: [String] = [],
        expectedSha256: String? = nil
    ) throws -> VigilBlocklistDecision {
        let catsEncoded = denyCategories
            .map { Self.jsonStringLiteral($0) }
            .joined(separator: ",")
        var fields: [String] = [
            "\"lists_blk_b64\":\(Self.jsonStringLiteral(listsBlkB64))",
            "\"domain\":\(Self.jsonStringLiteral(domain))",
            "\"deny_categories\":[\(catsEncoded)]",
        ]
        if let expectedSha256 {
            fields.append("\"expected_sha256\":\(Self.jsonStringLiteral(expectedSha256))")
        }
        let req = "{\(fields.joined(separator: ","))}"
        return try invokeDecoded(req, fn: vigil_ffi_evaluate_blocklist)
    }

    public func evaluateURL(
        policyJSON: String,
        grantsJSON: String = "[]",
        grantUsesJSON: String? = nil,
        offlineOpeningJSON: String? = nil,
        url: String,
        listsBlkB64: String? = nil,
        listsBlkPath: String? = nil,
        trustedNow: UInt64,
        clockTampered: Bool = false
    ) throws -> VigilURLDecision {
        var fields: [String] = [
            "\"policy\":\(policyJSON)",
            "\"grants\":\(grantsJSON)",
            "\"url\":\(Self.jsonStringLiteral(url))",
            "\"trusted_now\":\(trustedNow)",
            "\"clock_tampered\":\(clockTampered)",
        ]
        if let listsBlkB64 {
            fields.append("\"lists_blk_b64\":\(Self.jsonStringLiteral(listsBlkB64))")
        }
        if let listsBlkPath {
            fields.append("\"lists_blk_path\":\(Self.jsonStringLiteral(listsBlkPath))")
        }
        if let grantUsesJSON {
            fields.append("\"grant_uses\":\(grantUsesJSON)")
        }
        if let offlineOpeningJSON {
            fields.append("\"offline_opening\":\(offlineOpeningJSON)")
        }
        let req = "{\(fields.joined(separator: ","))}"
        return try invokeDecoded(req, fn: vigil_ffi_evaluate_url)
    }

    public func checkAntiBypass(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_check_antibypass)
    }

    /// Check a downloaded `lists.blk` file against the digest that the verified policy names, before it is kept.
    public func verifyBlocklistFile(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_blocklist_file)
    }

    /// Say which denied categories the list of the policy does not block, if that has to be reported now.
    public func checkCategories(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_check_categories)
    }

    /// Make the next offline challenge. Save `issued_counter` of the answer before the challenge is shown.
    public func issueOfflineChallenge(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_issue_offline_challenge)
    }

    /// Count the try of an offline code. Save the answer before the code is checked.
    public func beginOfflineTry(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_begin_offline_try)
    }

    /// Check an offline code. Save the answer and queue its event before anything opens.
    public func redeemOfflineCode(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_redeem_offline_code)
    }

    /// Say how long what an offline code opened still lasts.
    public func showOfflineOpening(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_show_offline_opening)
    }

    public func verifyOfflineResponse(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_offline_response)
    }

    public func verifyRelease(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_release)
    }

    public func verifyKeyHolderChange(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_key_holder_change)
    }

    // Device client. `vigil_ffi.h` lists the fields of each request and answer.

    /// Start trusted time again when the app or the device starts, before anything else about time.
    public func resumeClock(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_resume_clock)
    }

    /// Look at both clocks just before a heartbeat, and only then.
    public func checkClock(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_check_clock)
    }

    /// Look at both clocks for a decision that depends on time.
    public func peekClock(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_peek_clock)
    }

    /// Check the keys to pin and build the enrollment request. Nothing is sent, so the token is not used up.
    public func prepareEnrollment(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_prepare_enrollment)
    }

    /// Check the server's answer against the pinned moderator key. On an error, pin and save nothing.
    public func verifyEnrollment(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_enrollment)
    }

    /// Get the bytes that the device key has to sign for a request. Every request after enrollment needs it.
    public func prepareDeviceRequest(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_prepare_device_request)
    }

    /// Check the signature and get the headers to send.
    public func finishDeviceRequest(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_finish_device_request)
    }

    /// Number a heartbeat and get the bytes that the device key has to sign for it.
    public func prepareHeartbeat(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_prepare_heartbeat)
    }

    /// Check the signature and get the body, which then goes out as a signed device request.
    public func finishHeartbeat(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_finish_heartbeat)
    }

    /// Get the last_seq to save after a heartbeat without a verified answer.
    public func settleFailedHeartbeat(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_settle_failed_heartbeat)
    }

    /// Get which of the events that wait go into the next heartbeat.
    public func chooseReports(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_choose_reports)
    }

    /// Get which events of Android to read. Only the Android app has a use for this and the next two.
    public func planAndroidUsage(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_plan_android_usage)
    }

    /// Count the time in apps since the last call.
    public func collectAndroidUsage(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_collect_android_usage)
    }

    /// Take over what the answer to a heartbeat says about its usage.
    public func settleAndroidUsage(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_settle_android_usage)
    }

    /// Make entries of the device journal, and get what the device key has to sign for each.
    public func prepareJournalEntries(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_prepare_journal_entries)
    }

    /// Check the signatures and get the journal with the entries, to save before anything is sent.
    public func finishJournalEntries(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_finish_journal_entries)
    }

    /// Get the oldest journal entries that the server has not acknowledged.
    public func nextJournalUpload(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_next_journal_upload)
    }

    /// Take the journal entries out that the server acknowledged.
    public func settleJournalUpload(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_settle_journal_upload)
    }

    /// Say whether the number of other users and profiles on an Android phone has to be reported.
    public func checkOtherProfiles(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_check_other_profiles)
    }

    /// Name the apps that an Android phone has to look at. Only the Android app has a use for this and the next one.
    public func listAppsToCheck(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_list_apps_to_check)
    }

    /// Say which apps an Android phone has to suspend and which to open again.
    public func checkApps(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_check_apps)
    }

    /// Add to the number of connections to addresses that no DNS answer named, and say once a day what to report.
    public func countUnnamedConnections(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_count_unnamed_connections)
    }

    /// Make the body of a request to the moderator from what a person asks for.
    public func prepareAccessRequest(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_prepare_access_request)
    }

    /// Say what a try to send a request came to.
    public func settleAccessRequest(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_settle_access_request)
    }

    /// Say how things stand with the requests that the server lists. Only a verified grant makes one approved.
    public func showAccessRequests(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_show_access_requests)
    }

    /// Check that the pinned server signed the answer for this device, and take over its time.
    public func verifyHeartbeatAnswer(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_heartbeat_answer)
    }

    /// Check that the pinned moderator signed a grant for this device, and that it is not over or used up.
    public func verifyGrant(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_verify_grant)
    }

    /// Begin the use of a grant, or go on with it. The same checks are made again, and it must be valid now.
    public func beginGrantUse(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_begin_grant_use)
    }

    /// Say what a heartbeat reports about the grants for one use: whether each was used, and when its use ends.
    public func reportGrantUses(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_report_grant_uses)
    }

    // The relay of a VPN tunnel. No Apple shim uses it yet. `vigil_ffi.h` says how.

    /// Start a relay.
    public func startRelay(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_start)
    }

    /// Wait for the next connection that needs a decision.
    public func nextRelayQuestion(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_next_question)
    }

    /// Decide on a connection and tell the relay.
    public func decideRelayed(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_decide)
    }

    /// Refuse a connection, because there is no policy to decide by.
    public func refuseRelayed(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_refuse)
    }

    /// Have all open connections decided on again.
    public func recheckRelay(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_recheck)
    }

    /// Get what the relay does now, in numbers.
    public func relayStatus(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_status)
    }

    /// End a relay and all its connections.
    public func stopRelay(requestJSON: String) throws -> String {
        return try invokeRaw(requestJSON, fn: vigil_ffi_relay_stop)
    }

    /// Hand over a packet that an app sent. Returns false if there is no such relay.
    public func relayPacketFromApp(relay: UInt64, packet: Data) -> Bool {
        return packet.withUnsafeBytes { bytes in
            vigil_ffi_relay_packet_from_app(
                relay, bytes.bindMemory(to: UInt8.self).baseAddress, UInt32(bytes.count)) == 0
        }
    }

    /// Wait for the next packet for the apps. Empty if none came in time, and `nil` if there is no such relay.
    public func nextRelayPacket(relay: UInt64, mtu: Int, timeoutMs: UInt32) -> Data? {
        var buffer = Data(count: mtu)
        let length = buffer.withUnsafeMutableBytes { bytes in
            vigil_ffi_relay_next_packet(
                relay, bytes.bindMemory(to: UInt8.self).baseAddress, UInt32(bytes.count), timeoutMs)
        }
        return length < 0 ? nil : buffer.prefix(Int(length))
    }

    private func invokeRaw(
        _ requestJSON: String,
        fn: (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    ) throws -> String {
        let rawPtr: UnsafeMutablePointer<CChar>? = requestJSON.withCString { cStr in
            fn(cStr)
        }
        guard let ptr = rawPtr else {
            throw VigilFFIError.nullResponse
        }
        defer { vigil_ffi_string_free(ptr) }
        return String(cString: ptr)
    }

    private func invokeDecoded<T: Decodable>(
        _ requestJSON: String,
        fn: (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    ) throws -> T {
        let raw = try invokeRaw(requestJSON, fn: fn)
        guard let data = raw.data(using: .utf8) else {
            throw VigilFFIError.decodingFailed("non-UTF-8 response")
        }
        let env: FFIEnvelope<T>
        do {
            env = try JSONDecoder().decode(FFIEnvelope<T>.self, from: data)
        } catch {
            throw VigilFFIError.decodingFailed(error.localizedDescription)
        }
        if env.ok, let decoded = env.data {
            return decoded
        }
        throw VigilFFIError.coreRejected(env.error ?? "unknown vigil-ffi error")
    }

    /// Parse a `vigil-ffi` JSON envelope, returning its `data` object or throwing `VigilFFIRefusal`.
    public static func dataOf(_ rawJSON: String) throws -> [String: Any] {
        guard let data = rawJSON.data(using: .utf8),
              let envelope = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            throw VigilFFIError.decodingFailed("invalid JSON envelope")
        }
        if jsonBool(envelope["ok"]) == true {
            guard let payload = envelope["data"] as? [String: Any] else {
                throw VigilFFIError.decodingFailed("missing data object")
            }
            return payload
        }
        let message = (envelope["error"] as? String) ?? "unknown vigil-ffi error"
        let code = jsonString(envelope["code"])
        let tamperKind = jsonString(envelope["tamper_kind"])
        let tamperSeverity = jsonString(envelope["tamper_severity"])
        var tamperMetadataJSON: String?
        if let metadata = envelope["tamper_metadata"], !(metadata is NSNull),
           JSONSerialization.isValidJSONObject(metadata),
           let encoded = try? JSONSerialization.data(withJSONObject: metadata, options: [.sortedKeys]),
           let text = String(data: encoded, encoding: .utf8)
        {
            tamperMetadataJSON = text
        }
        throw VigilFFIRefusal(
            message: message,
            code: code,
            tamperKind: tamperKind,
            tamperSeverity: tamperSeverity,
            tamperMetadataJSON: tamperMetadataJSON
        )
    }

    /// Encode a Foundation JSON object (dictionary or array) to a UTF-8 JSON string.
    public static func encodeJSON(_ object: Any) throws -> String {
        guard JSONSerialization.isValidJSONObject(object) else {
            throw VigilFFIError.encodingFailed
        }
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard let text = String(data: data, encoding: .utf8) else {
            throw VigilFFIError.encodingFailed
        }
        return text
    }

    static func jsonString(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        return str
    }

    static func jsonBool(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) == CFBooleanGetTypeID()
        else {
            return nil
        }
        return number.boolValue
    }

    static func jsonUInt64(_ value: Any?) -> UInt64? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID()
        else {
            return nil
        }
        return number.int64Value >= 0 ? number.uint64Value : nil
    }

    static func jsonInt(_ value: Any?) -> Int? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID()
        else {
            return nil
        }
        return number.intValue
    }

    static func jsonStringLiteral(_ value: String) -> String {
        if let encoded = try? JSONSerialization.data(withJSONObject: [value]),
           let arrayStr = String(data: encoded, encoding: .utf8),
           arrayStr.count >= 2
        {
            return String(arrayStr.dropFirst().dropLast())
        }
        return "\"\""
    }
}
