// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Test doubles for `VigilDeviceClient` unit tests. Uses real CryptoKit Ed25519 keys
// and the real `libvigil_ffi` library so every signature, policy, grant, clock, journal,
// and release check is verified end to end in Rust.

import CryptoKit
import Foundation

@testable import VigilAppleShims

private func sha256Bytes(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
}

private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// Real Ed25519 signer for test servers, moderators, and release key holders.
final class TestSigner: @unchecked Sendable {
    let privateKey: Curve25519.Signing.PrivateKey

    init() {
        self.privateKey = Curve25519.Signing.PrivateKey()
    }

    var publicKeyB64: String {
        privateKey.publicKey.rawRepresentation.vigilBase64URLEncodedString()
    }

    var moderatorKeyID: String {
        let digest = sha256Bytes(privateKey.publicKey.rawRepresentation).prefix(12)
        return "modkey_" + Data(digest).vigilBase64URLEncodedString()
    }

    func sign(_ message: Data) -> Data {
        // Ed25519 signing on a valid CryptoKit key never fails.
        return (try? privateKey.signature(for: message)) ?? Data()
    }

    func signServerTime(unixSecs: UInt64, policyVersion: UInt64, deviceID: String) -> String {
        let msg = "exokomodo-vigil:server-time:v1\n\(deviceID)\n\(unixSecs)\n\(policyVersion)"
        return sign(Data(msg.utf8)).vigilBase64URLEncodedString()
    }

    func signHeartbeatAnswer(answerWithoutSig: [String: Any], requestBody: Data, deviceID: String) -> String {
        let canonical = (try? JSONSerialization.data(
            withJSONObject: answerWithoutSig,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )) ?? Data()
        let msg = "exokomodo-vigil:heartbeat-answer:v1\n\(deviceID)\n\(sha256Hex(requestBody))\n\(sha256Hex(canonical))"
        return sign(Data(msg.utf8)).vigilBase64URLEncodedString()
    }

    func signEnvelope(kind: String, payloadJCS: String) -> [String: Any] {
        var message = Data("exokomodo-vigil:\(kind):v1\n".utf8)
        message.append(sha256Bytes(Data(payloadJCS.utf8)))
        return [
            "moderator_key_id": moderatorKeyID,
            "payload_jcs": payloadJCS,
            "signature_ed25519": sign(message).vigilBase64URLEncodedString(),
        ]
    }

    func signPolicy(
        version: UInt64,
        userID: String = TestConstants.userID,
        deviceID: String? = nil,
        denyDomain: String = "blocked.example.test",
        list: TestBlocklist? = nil,
        deniesAdultWithoutList: Bool = false,
        beginsAt: UInt64 = TestConstants.baseNow,
        expiresAt: UInt64? = nil,
        heartbeatIntervalSecs: UInt64 = 900
    ) -> [String: Any] {
        let exp = expiresAt ?? (beginsAt + 86_400)
        var parts: [String] = []
        if let list {
            parts.append("\"categories\":{\"deny\":[\"adult\"],\"list_bundle_sha256\":\"\(list.digest)\"}")
        } else if deniesAdultWithoutList {
            parts.append("\"categories\":{\"deny\":[\"adult\"]}")
        }
        if let deviceID {
            parts.append("\"device_id\":\"\(deviceID)\"")
        }
        parts.append("\"domains\":{\"deny\":[\"\(denyDomain)\"]}")
        parts.append("\"enforcement\":{\"heartbeat_interval_sec\":\(heartbeatIntervalSecs)}")
        parts.append("\"expires_at\":\(exp)")
        parts.append("\"issued_at\":\(TestConstants.baseNow)")
        parts.append("\"not_before\":\(beginsAt)")
        parts.append("\"policy_id\":\"pol_test_\(version)\"")
        parts.append("\"policy_version\":\(version)")
        parts.append("\"user_id\":\"\(userID)\"")
        let payloadJCS = "{\(parts.joined(separator: ","))}"
        return signEnvelope(kind: "policy", payloadJCS: payloadJCS)
    }

    func signGrant(
        id: String,
        scope: String = "allow_domain",
        domain: String? = "blocked.example.test",
        singleUse: Bool = false,
        beginsAt: UInt64 = TestConstants.baseNow,
        secs: UInt64 = 3_600,
        deviceID: String = TestConstants.deviceID
    ) -> [String: Any] {
        let scopeValue = domain.map { ",\"value\":\"\($0)\"" } ?? ""
        let payloadJCS = "{\"device_id\":\"\(deviceID)\",\"expires_at\":\(beginsAt + secs),"
            + "\"grant_id\":\"\(id)\",\"issued_by_moderator_id\":\"mod_test\","
            + "\"not_before\":\(beginsAt),\"reason\":\"test\","
            + "\"scope\":{\"type\":\"\(scope)\"\(scopeValue)},\"single_use\":\(singleUse ? "true" : "false")}"
        return signEnvelope(kind: "grant", payloadJCS: payloadJCS)
    }

    func signRelease(
        others: [TestSigner],
        releaseID: String = "rel_test_01",
        deviceID: String = TestConstants.deviceID,
        holdersVersion: UInt64 = 1,
        threshold: Int = 2,
        beginsAt: UInt64 = TestConstants.baseNow,
        secs: UInt64 = 7 * 86_400
    ) -> [String: Any] {
        let payloadJCS = "{\"device_id\":\"\(deviceID)\",\"expires_at\":\(beginsAt + secs),"
            + "\"holders_version\":\(holdersVersion),\"not_before\":\(beginsAt),"
            + "\"reason\":\"test\",\"release_id\":\"\(releaseID)\",\"threshold\":\(threshold)}"
        return cosigned(kind: "release", payloadJCS: payloadJCS, signers: [self] + others)
    }

    func signHolderChange(
        newHolders: [TestSigner],
        others: [TestSigner],
        deviceID: String = TestConstants.deviceID,
        version: UInt64 = 2,
        threshold: Int = 2,
        beginsAt: UInt64 = TestConstants.baseNow
    ) -> [String: Any] {
        let holdersJSON = "[\(newHolders.map { "\"\($0.publicKeyB64)\"" }.joined(separator: ","))]"
        let payloadJCS = "{\"device_id\":\"\(deviceID)\",\"expires_at\":\(beginsAt + 7 * 86_400),"
            + "\"holders\":\(holdersJSON),\"not_before\":\(beginsAt),"
            + "\"reason\":\"test\",\"threshold\":\(threshold),\"version\":\(version)}"
        return cosigned(kind: "key-holders", payloadJCS: payloadJCS, signers: [self] + others)
    }

    private func cosigned(kind: String, payloadJCS: String, signers: [TestSigner]) -> [String: Any] {
        let sigs: [[String: Any]] = signers.map { signer in
            var env = signer.signEnvelope(kind: kind, payloadJCS: payloadJCS)
            env.removeValue(forKey: "payload_jcs")
            return env
        }
        return [
            "payload_jcs": payloadJCS,
            "signatures": sigs,
        ]
    }
}

/// Builds a valid `VBLK0001` compiled binary blocklist with one domain in category `adult`.
struct TestBlocklist {
    let bytes: Data
    let digest: String
    var path: String { "/api/v1/device/category-lists/\(digest)" }

    init(site: String) {
        let reversedName = Data(site.split(separator: ".").reversed().joined(separator: ".").utf8)
        let category = Data("adult".utf8)
        let entriesOffset = UInt32(64 + 1 + category.count)

        var payload = Data()
        payload.append(UInt8(category.count))
        payload.append(category)
        appendLE(UInt32(0), to: &payload)
        payload.append(UInt8(reversedName.count))
        payload.append(UInt8(0))
        appendLE(UInt64(1), to: &payload)
        payload.append(reversedName)

        let payloadHash = sha256Bytes(payload)

        var header = Data("VBLK0001".utf8)
        appendLE(UInt16(1), to: &header)
        appendLE(UInt16(0), to: &header)
        appendLE(UInt32(1), to: &header)
        appendLE(UInt32(64), to: &header)
        appendLE(entriesOffset, to: &header)
        appendLE(entriesOffset + 14, to: &header)
        appendLE(UInt32(0), to: &header)

        var all = Data()
        all.append(header)
        all.append(payloadHash)
        all.append(payload)

        self.bytes = all
        self.digest = sha256Hex(payload)
    }
}

private func appendLE<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
}

enum TestConstants {
    static let baseNow: UInt64 = 1_797_533_700
    static let deviceID = "dev_01IOSTEST"
    static let userID = "usr_01IOSTEST"
    static let serverURL = "https://vigil.example.test"
}

final class TestFacts: VigilDeviceFacts, @unchecked Sendable {
    private let lock = NSLock()
    private var _monotonic: UInt64 = 1_000
    private var _bootName: String = "boot-1"
    private var _wall: UInt64 = TestConstants.baseNow
    private var _health = VigilMeasuredHealth(
        networkFilterActive: false,
        dnsProxyActive: false,
        deviceOwnerOrMDMActive: nil
    )

    var monotonic: UInt64 {
        get { lock.lock(); defer { lock.unlock() }; return _monotonic }
        set { lock.lock(); defer { lock.unlock() }; _monotonic = newValue }
    }

    var bootName: String {
        get { lock.lock(); defer { lock.unlock() }; return _bootName }
        set { lock.lock(); defer { lock.unlock() }; _bootName = newValue }
    }

    var wall: UInt64 {
        get { lock.lock(); defer { lock.unlock() }; return _wall }
        set { lock.lock(); defer { lock.unlock() }; _wall = newValue }
    }

    var health: VigilMeasuredHealth {
        get { lock.lock(); defer { lock.unlock() }; return _health }
        set { lock.lock(); defer { lock.unlock() }; _health = newValue }
    }

    func advance(secs: UInt64) {
        lock.lock()
        _monotonic += secs
        _wall += secs
        lock.unlock()
    }

    func monotonicSecs() -> UInt64 { monotonic }
    func bootID() -> String { bootName }
    func wallUnixSecs() -> UInt64 { wall }
    func platform() -> String { "ios" }
    func deviceName() -> String { "Test iPhone" }
    func osVersion() -> String { "18.0" }
    func clientVersion() -> String { "0.1.0" }
    func protectionTier() -> String { "TIER_1_STANDARD" }
    func measureHealth() -> VigilMeasuredHealth { health }
    func pause(secs: UInt64) { advance(secs: secs) }
}

final class TestLogBox: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String] = []

    func append(_ line: String) {
        lock.lock()
        entries.append(line)
        lock.unlock()
    }

    var lines: [String] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}

final class TestReleaseHandler: VigilDeviceReleaseHandler, @unchecked Sendable {
    private let lock = NSLock()
    private var _removedProtections = 0
    private var _forgotLocalData = 0
    var failRemoval = false

    var removedProtectionsCount: Int { lock.lock(); defer { lock.unlock() }; return _removedProtections }
    var forgotLocalDataCount: Int { lock.lock(); defer { lock.unlock() }; return _forgotLocalData }

    func removeProtections() throws {
        lock.lock()
        defer { lock.unlock() }
        if failRemoval {
            throw VigilStoreError.writeFailed("injected teardown error")
        }
        _removedProtections += 1
    }

    func forgetLocalData() {
        lock.lock()
        defer { lock.unlock() }
        _forgotLocalData += 1
    }
}

struct RecordedRequest: @unchecked Sendable {
    let method: String
    let path: String
    let headers: [String: String]
    let body: [String: Any]
    let rawBody: Data

    var events: [[String: Any]] {
        (body["events"] as? [[String: Any]]) ?? []
    }
}

/// Stand-in `vigil-server` implementing `VigilHTTPTransport` with real Ed25519 signatures.
final class TestServer: VigilHTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    let serverSigner = TestSigner()
    let facts: TestFacts

    var enrolledModeratorPk: String
    var initialPolicy: [String: Any]?
    var latestPolicy: [String: Any]?
    var handedOutPolicy: [String: Any]?
    var grants: [[String: Any]] = []
    var files: [String: Data] = [:]
    var releaseOffer: [String: Any]?
    var holderChangeOffer: [String: Any]?
    var readsGrantUses = false
    var readsCategories = false
    var signsAnswers = true
    var serverWallOverride: UInt64?
    var queuedResponses: [() -> VigilHTTPResponse] = []
    var journalStatusOverride: Int?

    var received: [RecordedRequest] = []
    var journalBatches: [[[String: Any]]] = []
    var eventReports: [[[String: Any]]] = []
    var accessRequests: [[String: Any]] = []
    var unenrolled = false

    init(facts: TestFacts, moderatorPk: String) {
        self.facts = facts
        self.enrolledModeratorPk = moderatorPk
    }

    var heartbeats: [RecordedRequest] {
        lock.lock()
        defer { lock.unlock() }
        return received.filter { $0.path == "/api/v1/heartbeat" }
    }

    func send(
        serverURL: String,
        path: String,
        method: String,
        headers: [String: String],
        body: Data?
    ) -> VigilHTTPResponse {
        lock.lock()
        defer { lock.unlock() }

        let parsedBody = body.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        let recorded = RecordedRequest(
            method: method,
            path: path,
            headers: headers,
            body: parsedBody,
            rawBody: body ?? Data()
        )

        if path == "/api/v1/release/sync" {
            let response: [String: Any] = [
                "release": releaseOffer ?? NSNull(),
                "key_holder_change": holderChangeOffer ?? NSNull(),
            ]
            // Clear one-shot holder change once delivered so loops terminate naturally unless set again.
            if holderChangeOffer != nil {
                holderChangeOffer = nil
            }
            let data = (try? JSONSerialization.data(withJSONObject: response, options: [.sortedKeys])) ?? Data()
            return .answer(status: 200, body: data)
        }

        if path == "/api/v1/journal" {
            let entries = (parsedBody["entries"] as? [[String: Any]]) ?? []
            journalBatches.append(entries)
            let lastSeq = entries.last.flatMap { VigilFFI.jsonUInt64($0["seq"]) } ?? 0
            if let override = journalStatusOverride {
                return .answer(status: override, body: Data())
            }
            let resp = (try? JSONSerialization.data(withJSONObject: ["last_seq": lastSeq])) ?? Data()
            return .answer(status: 200, body: resp)
        }

        if path == "/api/v1/events" {
            if unenrolled {
                return .answer(status: 403, body: Data("{\"error\":\"device is unenrolled\"}".utf8))
            }
            let events = (parsedBody["events"] as? [[String: Any]]) ?? []
            eventReports.append(events)
            if events.contains(where: { ($0["kind"] as? String) == "CLEAN_UNENROLL" }) {
                unenrolled = true
            }
            return .answer(status: 200, body: Data("{}".utf8))
        }

        received.append(recorded)
        if !queuedResponses.isEmpty {
            let next = queuedResponses.removeFirst()
            lock.unlock()
            let response = next()
            lock.lock()
            return response
        }

        switch path {
        case "/api/v1/enroll":
            return enrollmentResponseLocked()
        case "/api/v1/policy/latest":
            guard let policy = handedOutPolicy ?? latestPolicy,
                  let data = try? JSONSerialization.data(withJSONObject: policy, options: [.sortedKeys])
            else {
                return .answer(status: 404, body: Data())
            }
            return .answer(status: 200, body: data)
        case "/api/v1/grants/active":
            let data = (try? JSONSerialization.data(withJSONObject: ["grants": grants], options: [.sortedKeys])) ?? Data()
            return .answer(status: 200, body: data)
        case "/api/v1/access-requests":
            if method == "POST" {
                let id = "req_\(accessRequests.count + 1)"
                let record: [String: Any] = [
                    "id": id,
                    "device_id": TestConstants.deviceID,
                    "user_id": TestConstants.userID,
                    "requested_scope": (parsedBody["requested_scope"] as? String) ?? "",
                    "requested_ttl_s": VigilFFI.jsonUInt64(parsedBody["requested_ttl_s"]) ?? 0,
                    "user_reason": (parsedBody["user_reason"] as? String) ?? "",
                    "status": "pending",
                    "grant_id": NSNull(),
                    "approved_until": NSNull(),
                    "created_at": serverWallOverride ?? facts.wall,
                ]
                accessRequests.insert(record, at: 0)
                let data = (try? JSONSerialization.data(withJSONObject: record, options: [.sortedKeys])) ?? Data()
                return .answer(status: 201, body: data)
            } else {
                let listed: [[String: Any]] = accessRequests.map { item in
                    [
                        "id": item["id"] ?? "",
                        "requested_scope": item["requested_scope"] ?? "",
                        "requested_ttl_s": item["requested_ttl_s"] ?? 0,
                        "status": item["status"] ?? "pending",
                        "grant_id": item["grant_id"] ?? NSNull(),
                        "approved_until": item["approved_until"] ?? NSNull(),
                        "created_at": item["created_at"] ?? 0,
                    ]
                }
                let data = (try? JSONSerialization.data(withJSONObject: ["requests": listed], options: [.sortedKeys])) ?? Data()
                return .answer(status: 200, body: data)
            }
        case "/api/v1/heartbeat":
            if parsedBody["one_use_grants"] != nil && !readsGrantUses {
                return .answer(status: 422, body: Data())
            }
            return makeHeartbeatAnswerLocked(
                requestBody: body ?? Data(),
                signedBy: serverSigner,
                unixSecs: serverWallOverride ?? facts.wall
            )
        default:
            return .answer(status: 404, body: Data())
        }
    }

    func download(
        serverURL: String,
        path: String,
        headers: [String: String],
        into destinationURL: URL
    ) -> VigilHTTPResponse {
        lock.lock()
        defer { lock.unlock() }
        received.append(RecordedRequest(method: "GET", path: path, headers: headers, body: [:], rawBody: Data()))
        guard let content = files[path] else {
            return .answer(status: 404, body: Data())
        }
        do {
            try content.write(to: destinationURL, options: [.atomic])
            return .answer(status: 200, body: Data())
        } catch {
            return .noAnswer("could not write file")
        }
    }

    func makeHeartbeatAnswer(
        signedBy: TestSigner? = nil,
        unixSecs: UInt64? = nil,
        requestBody: Data = Data()
    ) -> VigilHTTPResponse {
        lock.lock()
        defer { lock.unlock() }
        return makeHeartbeatAnswerLocked(
            requestBody: requestBody,
            signedBy: signedBy ?? serverSigner,
            unixSecs: unixSecs ?? serverWallOverride ?? facts.wall
        )
    }

    private func versionOf(_ envelope: [String: Any]?) -> UInt64 {
        guard let jcs = envelope?["payload_jcs"] as? String,
              let data = jcs.data(using: .utf8),
              let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let version = VigilFFI.jsonUInt64(parsed["policy_version"])
        else {
            return 0
        }
        return version
    }

    private func enrollmentResponseLocked() -> VigilHTTPResponse {
        let version = versionOf(initialPolicy)
        let offlineSecret = Data(repeating: 7, count: 32).vigilBase64URLEncodedString()
        let obj: [String: Any] = [
            "device_id": TestConstants.deviceID,
            "user_id": TestConstants.userID,
            "moderator_pk_b64": enrolledModeratorPk,
            "moderator_key_id": "unused",
            "server_pk_b64": serverSigner.publicKeyB64,
            "offline_secret_b64": offlineSecret,
            "initial_policy": initialPolicy ?? NSNull(),
            "server_unix_ts": facts.wall,
            "server_time_sig_ed25519": serverSigner.signServerTime(
                unixSecs: facts.wall,
                policyVersion: version,
                deviceID: TestConstants.deviceID
            ),
        ]
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return .answer(status: 201, body: data)
    }

    private func makeHeartbeatAnswerLocked(
        requestBody: Data,
        signedBy: TestSigner,
        unixSecs: UInt64
    ) -> VigilHTTPResponse {
        let latestVersion = versionOf(latestPolicy)
        var obj: [String: Any] = [
            "server_unix_ts": unixSecs,
            "latest_policy_version": latestVersion,
            "pending_grant_ids": grants.indices.map { "grt_\($0)" },
            "server_time_sig_ed25519": signedBy.signServerTime(
                unixSecs: unixSecs,
                policyVersion: latestVersion,
                deviceID: TestConstants.deviceID
            ),
        ]
        if readsGrantUses {
            obj["reads_grant_uses"] = true
        }
        if readsCategories {
            obj["reads_category_reports"] = true
        }
        if signsAnswers {
            obj["answer_sig_ed25519"] = signedBy.signHeartbeatAnswer(
                answerWithoutSig: obj,
                requestBody: requestBody,
                deviceID: TestConstants.deviceID
            )
        }
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return .answer(status: 200, body: data)
    }
}

/// Build a minimal standard DNS query packet for `domain` (A record).
func makeTestDNSQuery(domain: String) -> Data {
    var packet = Data([0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    for label in domain.split(separator: ".") {
        let bytes = Data(label.utf8)
        packet.append(UInt8(bytes.count))
        packet.append(bytes)
    }
    packet.append(0x00)
    packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
    return packet
}

/// Compute the moderator's offline response code for `challenge`, matching `compute_response_code`
/// in `vigil-core` (for tests only; production code never computes or verifies offline HMACs in Swift).
func computeTestOfflineCode(
    challenge: String,
    action: UInt8,
    deviceID: String = TestConstants.deviceID,
    secretByte: UInt8 = 7
) -> String {
    let key = SymmetricKey(data: Data(repeating: secretByte, count: 32))
    let canonical = challenge.replacingOccurrences(of: "-", with: "")
    var message = Data("exokomodo-vigil-v1-offline\(deviceID)\(canonical)".utf8)
    message.append(action)
    let mac = Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
    var bits: UInt64 = 0
    for byte in mac.prefix(5) {
        bits = (bits << 8) | UInt64(byte)
    }
    let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    var encoded = ""
    encoded.reserveCapacity(8)
    for shift in stride(from: 35, through: 0, by: -5) {
        let index = Int((bits >> UInt64(shift)) & 0x1F)
        encoded.append(alphabet[index])
    }
    return "\(action)-\(encoded.prefix(4))-\(encoded.dropFirst(4))"
}
