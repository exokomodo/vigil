// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

@testable import VigilAppleShims

final class VigilAccessRequestsTests: XCTestCase {
    private static let sampleReason = "Need documentation for bicycle repair"

    private var tempDir: URL!
    private var container: VigilSharedContainer!
    private var moderator: TestSigner!
    private var holder2: TestSigner!
    private var facts: TestFacts!
    private var server: TestServer!
    private var deviceKey: VigilInMemoryDeviceKey!
    private var policyStore: VigilPolicyStore!
    private var releaseHandler: TestReleaseHandler!
    private var logBox: TestLogBox!
    private var client: VigilDeviceClient!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vigil-ios-requests-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        container = VigilSharedContainer(directoryURL: tempDir)
        moderator = TestSigner()
        holder2 = TestSigner()
        facts = TestFacts()
        server = TestServer(facts: facts, moderatorPk: moderator.publicKeyB64)
        deviceKey = VigilInMemoryDeviceKey()
        releaseHandler = TestReleaseHandler()
        logBox = TestLogBox()
        startApp()
        try enrollDevice()
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
        try super.tearDownWithError()
    }

    private func startApp() {
        let testFacts = facts!
        let testLogs = logBox!
        policyStore = VigilPolicyStore(
            monotonicSecs: { testFacts.monotonicSecs() },
            wallUnixSecs: { testFacts.wallUnixSecs() },
            bootID: { testFacts.bootID() }
        )
        client = VigilDeviceClient(
            container: container,
            key: deviceKey,
            transport: server,
            facts: facts,
            policyStore: policyStore,
            releaseHandler: releaseHandler,
            log: { line in testLogs.append(line) }
        )
        client.enforceStored()
    }

    private func enrollDevice() throws {
        let policy = moderator.signPolicy(version: 1, denyDomain: "denied.example.test")
        server.initialPolicy = policy
        server.latestPolicy = policy
        let config = VigilEnrollmentConfig(
            serverURL: TestConstants.serverURL,
            enrollmentToken: "enr_ask_test",
            moderatorPkB64: moderator.publicKeyB64,
            releaseHolders: [holder2.publicKeyB64],
            releaseThreshold: 2,
            deviceName: "Test iPhone",
            moderatorName: "Jordan"
        )
        _ = try client.enroll(with: config)
        _ = client.syncOnce()
        server.received.removeAll()
    }

    private func isSiteAllowed(_ domain: String = "denied.example.test") throws -> Bool {
        let snap = try XCTUnwrap(policyStore.snapshot())
        let decision = try VigilFFI.shared.evaluateDNSPacket(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            offlineOpeningJSON: snap.offlineOpeningJSON,
            packet: makeTestDNSQuery(domain: domain),
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        return decision.action == "allow"
    }

    private func sentPostRequests() -> [RecordedRequest] {
        server.received.filter { $0.path == VigilAccessRequests.path && $0.method == "POST" }
    }

    // MARK: - Signed Submission & Verified Approval

    func testSubmitsSignedSiteRequestAndOnlyVerifiedGrantShowsApproved() throws {
        try client.prepareAndQueueAccessRequest(
            askedFor: .site(address: "https://denied.example.test/private/page?q=secret", wholeSite: false),
            secs: 3_600,
            reason: Self.sampleReason
        )
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: false))

        let post = try XCTUnwrap(sentPostRequests().first)
        XCTAssertEqual(Set(post.headers.keys), ["X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"])
        XCTAssertEqual(post.body["requested_scope"] as? String, "domain:denied.example.test")
        XCTAssertEqual(VigilFFI.jsonUInt64(post.body["requested_ttl_s"]), 3_600)
        XCTAssertEqual(post.body["user_reason"] as? String, Self.sampleReason)

        let initialShown = client.shownAccessRequests()
        XCTAssertNil(initialShown.waiting)
        XCTAssertTrue(initialShown.hasArrived)
        XCTAssertEqual(initialShown.listed?.first?.state, .waiting)
        XCTAssertFalse(try isSiteAllowed())

        // Server claims "approved", but device does not hold a verified grant yet -> `.approvalMissing`.
        server.accessRequests[0]["status"] = "approved"
        server.accessRequests[0]["grant_id"] = "grt_site_1"
        server.accessRequests[0]["approved_until"] = TestConstants.baseNow + 600
        client.refreshAccessRequests()
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .approvalMissing)
        XCTAssertFalse(try isSiteAllowed())

        // Deliver a real moderator-signed grant via heartbeat sync -> now `.approved` and site opens.
        server.grants = [moderator.signGrant(id: "grt_site_1", domain: "denied.example.test", secs: 600)]
        _ = client.syncOnce()
        let approved = try XCTUnwrap(client.shownAccessRequests().listed?.first)
        XCTAssertEqual(
            approved.state,
            .approved(
                opens: .site("denied.example.test"),
                differs: false,
                beginsAt: nil,
                endsAt: TestConstants.baseNow + 600,
                waitsForUse: false
            )
        )
        XCTAssertTrue(try isSiteAllowed())

        // Once the grant expires, state becomes `.over` and site is blocked again.
        facts.advance(secs: 610)
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .over)
        XCTAssertFalse(try isSiteAllowed())
    }

    func testSubmitsPauseAndWholeSiteRequestsAndHeartbeatsContinueDuringPause() throws {
        // Whole-site request.
        try client.prepareAndQueueAccessRequest(
            askedFor: .site(address: "www.denied.example.test", wholeSite: true),
            secs: 14_400,
            reason: Self.sampleReason
        )
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: false))
        XCTAssertEqual(sentPostRequests().last?.body["requested_scope"] as? String, "domain:*.denied.example.test")

        // Pause request.
        try client.prepareAndQueueAccessRequest(
            askedFor: .pause,
            secs: 3_600,
            reason: Self.sampleReason
        )
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: false))
        XCTAssertEqual(sentPostRequests().last?.body["requested_scope"] as? String, "pause_filtering")

        // Moderator approves pause -> site opens and heartbeats keep running.
        server.accessRequests[0]["status"] = "approved"
        server.accessRequests[0]["grant_id"] = "grt_pause_1"
        server.accessRequests[0]["approved_until"] = TestConstants.baseNow + 3_600
        server.grants = [moderator.signGrant(id: "grt_pause_1", scope: "pause_filtering", domain: nil, secs: 3_600)]

        let heartbeatsBefore = server.heartbeats.count
        _ = client.syncOnce()
        client.refreshAccessRequests()
        XCTAssertTrue(try isSiteAllowed())
        if case .approved(let opens, _, _, _, _) = client.shownAccessRequests().listed?.first?.state {
            XCTAssertEqual(opens, .pause)
        } else {
            XCTFail("Expected approved pause request")
        }

        facts.advance(secs: 900)
        _ = client.syncOnce()
        XCTAssertEqual(server.heartbeats.count, heartbeatsBefore + 2)
    }

    // MARK: - Grant Refusals & Outcomes (Denied, Expired, Unknown, Clock Tampered)

    func testForgedOtherDeviceOrExpiredGrantNeverShowsApproved() throws {
        try client.prepareAndQueueAccessRequest(
            askedFor: .site(address: "denied.example.test"),
            secs: 3_600,
            reason: Self.sampleReason
        )
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: false))

        server.accessRequests[0]["status"] = "approved"
        server.accessRequests[0]["grant_id"] = "grt_bad"
        server.accessRequests[0]["approved_until"] = TestConstants.baseNow + 3_600

        let invalidGrants = [
            TestSigner().signGrant(id: "grt_bad", domain: "denied.example.test"),
            moderator.signGrant(id: "grt_bad", domain: "denied.example.test", deviceID: "dev_other"),
            moderator.signGrant(id: "grt_bad", domain: "denied.example.test", beginsAt: TestConstants.baseNow - 900, secs: 600),
        ]
        for grant in invalidGrants {
            server.grants = [grant]
            _ = client.syncOnce()
            client.refreshAccessRequests()
            XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .approvalMissing)
            XCTAssertFalse(try isSiteAllowed())
        }
    }

    func testDeniedExpiredUnknownAndClockTamperedStates() throws {
        // Before any refresh or when server fails, listed is nil (never falsely empty).
        XCTAssertNil(client.shownAccessRequests().listed)
        XCTAssertFalse(client.shownAccessRequests().isCurrent)

        server.queuedResponses.append { .notConnected("offline") }
        client.refreshAccessRequests()
        XCTAssertNil(client.shownAccessRequests().listed)
        XCTAssertFalse(client.shownAccessRequests().isCurrent)

        try client.prepareAndQueueAccessRequest(
            askedFor: .pause,
            secs: 900,
            reason: Self.sampleReason
        )
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: false))

        // Denied.
        server.accessRequests[0]["status"] = "denied"
        client.refreshAccessRequests()
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .refused)

        // Expired.
        server.accessRequests[0]["status"] = "expired"
        client.refreshAccessRequests()
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .expired)

        // Unknown server status.
        server.accessRequests[0]["status"] = "unrecognized_status"
        client.refreshAccessRequests()
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .unknown)

        // Approved grant while device clock is tampered -> `.unknown` (never `.approved`).
        server.accessRequests[0]["status"] = "approved"
        server.accessRequests[0]["grant_id"] = "grt_clock_test"
        server.grants = [moderator.signGrant(id: "grt_clock_test", scope: "pause_filtering", domain: nil, secs: 900)]
        _ = client.syncOnce()
        facts.monotonic += 60
        facts.wall -= 3_600
        client.refreshAccessRequests()
        XCTAssertEqual(client.shownAccessRequests().listed?.first?.state, .unknown)
    }

    // MARK: - Validation Refusals

    func testInvalidInputsAreRefusedBeforeSavingOrSending() throws {
        let cases: [(VigilAskedFor, UInt64, String, String)] = [
            (.site(address: "example.com"), 3_600, "   ", "no_reason"),
            (.site(address: "not a site"), 3_600, Self.sampleReason, "not_a_website"),
            (.site(address: "github.io", wholeSite: true), 3_600, Self.sampleReason, "shared_domain"),
            (.pause, 7 * 86_400, Self.sampleReason, "time"),
        ]
        for (asked, secs, reason, expectedCode) in cases {
            XCTAssertThrowsError(try client.prepareAndQueueAccessRequest(askedFor: asked, secs: secs, reason: reason)) { error in
                let refusal = error as? VigilFFIRefusal
                XCTAssertEqual(refusal?.code, expectedCode)
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: container.requestFileURL.path))
        XCTAssertNil(client.shownAccessRequests().waiting)
        XCTAssertTrue(server.received.isEmpty)
    }

    // MARK: - Offline Queuing, Deduplication, Rate Limits, Discard, and Privacy

    func testOfflineRetryNoAnswerDeduplicationDiscardAndReasonErasure() throws {
        // 1. Offline queuing -> survives restart and sends automatically via `syncOnce()`.
        server.queuedResponses.append { .notConnected("offline") }
        try client.prepareAndQueueAccessRequest(
            askedFor: .site(address: "denied.example.test"),
            secs: 3_600,
            reason: Self.sampleReason
        )
        XCTAssertFalse(client.sendWaitingAccessRequest(byItself: false))
        XCTAssertEqual(client.shownAccessRequests().waiting?.result, "not_reached")
        XCTAssertEqual(client.shownAccessRequests().waiting?.triesAgain, true)

        startApp()
        XCTAssertEqual(client.shownAccessRequests().waiting?.result, "not_reached")
        _ = client.syncOnce()
        XCTAssertNil(client.shownAccessRequests().waiting)
        XCTAssertEqual(server.accessRequests.count, 1)

        // Reason must be gone from disk once sent, and absent from logs & heartbeat events.
        let requestFileText = (try? String(contentsOf: container.requestFileURL, encoding: .utf8)) ?? ""
        XCTAssertFalse(requestFileText.contains(Self.sampleReason))
        XCTAssertTrue(logBox.lines.allSatisfy { !$0.contains(Self.sampleReason) })

        // 2. `no_answer` when server actually saved it -> next retry finds it via GET and does not duplicate.
        let testServer = server!
        server.queuedResponses.append {
            let record: [String: Any] = [
                "id": "req_lost_reply",
                "device_id": TestConstants.deviceID,
                "user_id": TestConstants.userID,
                "requested_scope": "pause_filtering",
                "requested_ttl_s": UInt64(900),
                "status": "pending",
                "grant_id": NSNull(),
                "approved_until": NSNull(),
                "created_at": TestConstants.baseNow,
            ]
            testServer.accessRequests.insert(record, at: 0)
            return .noAnswer("connection reset")
        }
        try client.prepareAndQueueAccessRequest(askedFor: .pause, secs: 900, reason: Self.sampleReason)
        XCTAssertFalse(client.sendWaitingAccessRequest(byItself: false))
        XCTAssertEqual(client.shownAccessRequests().waiting?.result, "no_answer")
        let countBeforeCheck = server.accessRequests.count
        XCTAssertTrue(client.sendWaitingAccessRequest(byItself: true))
        XCTAssertNil(client.shownAccessRequests().waiting)
        XCTAssertEqual(server.accessRequests.count, countBeforeCheck)

        // 3. Server 422 refusal -> not retried automatically; user can discard and reason is erased.
        server.queuedResponses.append { .answer(status: 422, body: Data()) }
        try client.prepareAndQueueAccessRequest(askedFor: .pause, secs: 900, reason: Self.sampleReason)
        XCTAssertFalse(client.sendWaitingAccessRequest(byItself: false))
        XCTAssertEqual(client.shownAccessRequests().waiting?.result, "refused")
        XCTAssertEqual(client.shownAccessRequests().waiting?.triesAgain, false)

        let postsBeforeAuto = sentPostRequests().count
        XCTAssertFalse(client.sendWaitingAccessRequest(byItself: true))
        XCTAssertEqual(sentPostRequests().count, postsBeforeAuto)

        client.discardWaitingAccessRequest()
        XCTAssertNil(client.shownAccessRequests().waiting)
        let afterDiscardText = (try? String(contentsOf: container.requestFileURL, encoding: .utf8)) ?? ""
        XCTAssertFalse(afterDiscardText.contains(Self.sampleReason))
    }
}
