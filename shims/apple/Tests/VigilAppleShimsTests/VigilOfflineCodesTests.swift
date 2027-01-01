// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

@testable import VigilAppleShims

final class VigilOfflineCodesTests: XCTestCase {
    private static let actionCaptive15m: UInt8 = 1
    private static let actionPause1h: UInt8 = 2
    private static let actionPause24h: UInt8 = 3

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
            .appendingPathComponent("vigil-ios-offline-tests-\(UUID().uuidString)", isDirectory: true)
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
            enrollmentToken: "enr_offline_test",
            moderatorPkB64: moderator.publicKeyB64,
            releaseHolders: [holder2.publicKeyB64],
            releaseThreshold: 2,
            deviceName: "Test iPhone",
            moderatorName: "Jordan"
        )
        _ = try client.enroll(with: config)
        _ = client.syncOnce()
    }

    private func isSiteAllowed(using store: VigilPolicyStore, domain: String = "denied.example.test") throws -> Bool {
        let snap = try XCTUnwrap(store.snapshot())
        let dns = try VigilFFI.shared.evaluateDNSPacket(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            offlineOpeningJSON: snap.offlineOpeningJSON,
            packet: makeTestDNSQuery(domain: domain),
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        let sni = try VigilFFI.shared.evaluateSNI(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            offlineOpeningJSON: snap.offlineOpeningJSON,
            hostname: domain,
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        let url = try VigilFFI.shared.evaluateURL(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            offlineOpeningJSON: snap.offlineOpeningJSON,
            url: "https://\(domain)/",
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        XCTAssertEqual(dns.action == "allow", sni.action == "allow")
        XCTAssertEqual(dns.action == "allow", url.allowed)
        return dns.action == "allow"
    }

    private func rebootDevice(monotonic: UInt64) {
        facts.bootName += "-next"
        facts.monotonic = monotonic
        startApp()
    }

    // MARK: - Challenge Generation & Persistence

    func testChallengePersistsAcrossAppRestartAndNewChallengeAdvancesCounter() throws {
        try enrollDevice()

        let first = try XCTUnwrap(client.offlineChallenge())
        XCTAssertEqual(first.count, 24) // 5 groups of 4 chars + 4 hyphens

        // Restarting the app keeps the same challenge so the user can finish a call.
        startApp()
        XCTAssertEqual(client.offlineChallenge(), first)

        // Requesting a new challenge advances the monotonic counter and persists it.
        let second = try XCTUnwrap(client.offlineChallenge(issueNew: true))
        XCTAssertNotEqual(first, second)
        startApp()
        XCTAssertEqual(client.offlineChallenge(), second)

        // A code computed for the superseded first challenge is refused against the second.
        let codeForFirst = computeTestOfflineCode(challenge: first, action: Self.actionPause1h)
        XCTAssertEqual(client.redeemOfflineCode(codeForFirst), .refused(code: "wrong_code"))
    }

    // MARK: - Valid Redemption, Extension Pause, Expiry, and Heartbeat Continuity

    func testValidCodeActivatesPauseAcrossProcessesQueuesEventAndHeartbeatsContinue() throws {
        try enrollDevice()
        XCTAssertFalse(try isSiteAllowed(using: policyStore))

        // Simulate a separate Network Extension process reading from the shared App Group container.
        let testFacts = facts!
        let extensionStore = VigilPolicyStore(
            monotonicSecs: { testFacts.monotonicSecs() },
            wallUnixSecs: { testFacts.wallUnixSecs() },
            bootID: { testFacts.bootID() }
        )
        extensionStore.configureSharedContainer(container)
        XCTAssertFalse(try isSiteAllowed(using: extensionStore))

        // Go offline and redeem a 15-minute offline pause code.
        for _ in 0..<5 {
            server.queuedResponses.append { .notConnected("offline") }
        }
        let challenge = try XCTUnwrap(client.offlineChallenge())
        let code = computeTestOfflineCode(challenge: challenge, action: Self.actionCaptive15m)
        XCTAssertEqual(client.redeemOfflineCode(code), .accepted(leftSecs: 900))
        XCTAssertEqual(client.offlineOpeningLeftSecs(), 900)
        XCTAssertEqual(client.status().offlinePauseLeftSecs, 900)

        // Both the container app and the separate Network Extension honor the offline pause.
        XCTAssertTrue(try isSiteAllowed(using: policyStore))
        XCTAssertTrue(try isSiteAllowed(using: extensionStore))

        // Heartbeats and event delivery continue WHILE the offline pause is active (Invariant #6).
        server.queuedResponses.removeAll()
        let beforeHeartbeats = server.heartbeats.count
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertGreaterThan(server.heartbeats.count, beforeHeartbeats)
        XCTAssertTrue(try isSiteAllowed(using: policyStore))
        XCTAssertTrue(try isSiteAllowed(using: extensionStore))

        let deliveredEvents = server.heartbeats.dropFirst(beforeHeartbeats).flatMap { $0.events }
        let offlineEvent = try XCTUnwrap(deliveredEvents.first { ($0["kind"] as? String) == "OFFLINE_UNLOCK_USED" })
        XCTAssertEqual(offlineEvent["severity"] as? String, "WARN")
        let metadata = try XCTUnwrap(offlineEvent["metadata"] as? [String: Any])
        XCTAssertEqual(metadata["action"] as? String, "captive_15m")
        XCTAssertEqual(VigilFFI.jsonUInt64(metadata["action_code"]), 1)
        XCTAssertEqual(VigilFFI.jsonUInt64(metadata["challenge_counter"]), 1)

        // Still active at 899s total; ends immediately at 900s.
        facts.advance(secs: 839)
        XCTAssertEqual(client.offlineOpeningLeftSecs(), 1)
        XCTAssertTrue(try isSiteAllowed(using: extensionStore))

        facts.advance(secs: 1)
        XCTAssertNil(client.offlineOpeningLeftSecs())
        XCTAssertFalse(try isSiteAllowed(using: policyStore))
        XCTAssertFalse(try isSiteAllowed(using: extensionStore))
    }

    // MARK: - Wrong, Replayed, and Other-Device Refusals

    func testWrongReplayedAndOtherDeviceCodesAreRefusedWithoutLeakingInput() throws {
        try enrollDevice()
        let challenge = try XCTUnwrap(client.offlineChallenge())
        let rightCode = computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h)

        let badInputs = [
            "2-0000-0000",
            "secret-typed-words",
            computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h, deviceID: "dev_other"),
            computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h, secretByte: 99),
        ]
        for wrong in badInputs {
            XCTAssertEqual(client.redeemOfflineCode(wrong), .refused(code: "wrong_code"))
            XCTAssertFalse(try isSiteAllowed(using: policyStore))
        }
        // Wrong attempts keep the same challenge active.
        XCTAssertEqual(client.offlineChallenge(), challenge)

        // Redeem the valid code once.
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .accepted(leftSecs: 3_600))
        facts.advance(secs: 3_600)
        XCTAssertFalse(try isSiteAllowed(using: policyStore))

        // Immediate replay before issuing a new challenge is refused.
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .refused(code: "no_challenge"))

        // Issuing the next challenge refuses the old code as wrong_code.
        let nextChallenge = try XCTUnwrap(client.offlineChallenge())
        XCTAssertNotEqual(nextChallenge, challenge)
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .refused(code: "wrong_code"))

        // Restoring an already-consumed challenge on disk is caught as `used_up` by Rust replay floor.
        var tamperedState = try XCTUnwrap(container.stateStore.load())
        var offlineSection = (tamperedState["offline_codes"] as? [String: Any]) ?? [:]
        offlineSection["challenge"] = challenge
        tamperedState["offline_codes"] = offlineSection
        try container.stateStore.save(tamperedState)
        startApp()
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .refused(code: "used_up"))
        XCTAssertFalse(try isSiteAllowed(using: policyStore))

        // Logs must never quote user-typed code text or the challenge.
        XCTAssertTrue(logBox.lines.allSatisfy { !$0.contains("secret-typed-words") && !$0.contains(rightCode) && !$0.contains(challenge) })
    }

    // MARK: - Hourly Rate Limit

    func testRateLimitLocksOutAfterFiveWrongCodesAcrossRestartsAndReboots() throws {
        try enrollDevice()
        let challenge = try XCTUnwrap(client.offlineChallenge())
        let rightCode = computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h)

        for _ in 0..<5 {
            XCTAssertEqual(client.redeemOfflineCode("2-0000-0000"), .refused(code: "wrong_code"))
        }
        // Sixth try is rate-limited even with the valid code.
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .rateLimited(waitSecs: 3_600))
        XCTAssertFalse(try isSiteAllowed(using: policyStore))

        // Persists across app restart and counts down accurately.
        startApp()
        facts.advance(secs: 600)
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .rateLimited(waitSecs: 3_000))

        // Persists across device reboot (monotonic clock restarts at 10 -> full 3600s wait).
        rebootDevice(monotonic: 10)
        XCTAssertEqual(client.redeemOfflineCode(rightCode), .rateLimited(waitSecs: 3_600))
        XCTAssertFalse(try isSiteAllowed(using: policyStore))
    }

    // MARK: - Clock Tamper & Boot Identity Checks

    func testClockTamperedDeviceRefusesOfflineCodeWithoutOpening() throws {
        try enrollDevice()
        let challenge = try XCTUnwrap(client.offlineChallenge())
        let rightCode = computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h)

        // Roll wall clock back 1 hour while monotonic advances.
        facts.monotonic += 60
        facts.wall -= 3_600

        XCTAssertEqual(client.redeemOfflineCode(rightCode), .refused(code: "clock_tampered"))
        XCTAssertNil(client.offlineOpeningLeftSecs())
        XCTAssertFalse(try isSiteAllowed(using: policyStore))

        let queued = try VigilEventQueue(store: container.eventsStore).nextBatch().events
        XCTAssertFalse(queued.contains(where: { $0.kind == "OFFLINE_UNLOCK_USED" }))
    }

    func testUnknownBootIdentityRefusesOfflineCode() throws {
        try enrollDevice()
        facts.bootName = ""
        let challenge = try XCTUnwrap(client.offlineChallenge())
        let rightCode = computeTestOfflineCode(challenge: challenge, action: Self.actionPause1h)

        XCTAssertEqual(client.redeemOfflineCode(rightCode), .refused(code: "start_unknown"))
        XCTAssertFalse(try isSiteAllowed(using: policyStore))
    }

    // MARK: - Reboot Expiry, Non-Shortening, and Grant Isolation

    func testRebootEndsActivePauseAndSecondCodeNeverShortensFirst() throws {
        try enrollDevice()

        // Redeem 1-hour pause, advance 60s, then redeem 15-minute pause -> remains 3540s.
        let c1 = try XCTUnwrap(client.offlineChallenge())
        XCTAssertEqual(client.redeemOfflineCode(computeTestOfflineCode(challenge: c1, action: Self.actionPause1h)), .accepted(leftSecs: 3_600))
        facts.advance(secs: 60)

        let c2 = try XCTUnwrap(client.offlineChallenge())
        XCTAssertEqual(client.redeemOfflineCode(computeTestOfflineCode(challenge: c2, action: Self.actionCaptive15m)), .accepted(leftSecs: 3_540))
        XCTAssertEqual(client.offlineOpeningLeftSecs(), 3_540)

        // Reboot ends the pause immediately, even if the new monotonic clock is large.
        rebootDevice(monotonic: 500_000)
        XCTAssertNil(client.offlineOpeningLeftSecs())
        XCTAssertFalse(try isSiteAllowed(using: policyStore))
    }

    func testOfflinePauseIsSeparateFromGrantsAndUnaffectedByServerGrantSync() throws {
        try enrollDevice()
        let challenge = try XCTUnwrap(client.offlineChallenge())
        XCTAssertEqual(client.redeemOfflineCode(computeTestOfflineCode(challenge: challenge, action: Self.actionPause24h)), .accepted(leftSecs: 86_400))

        // Syncing grants from the server never mixes offline openings into verifiedGrants or clears them.
        server.grants = [moderator.signGrant(id: "grt_other", domain: "other.example.test", secs: 600)]
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(policyStore.verifiedGrants().map { $0.id }, ["grt_other"])
        XCTAssertTrue(try isSiteAllowed(using: policyStore))

        // Clearing server grants leaves the active offline pause intact while heartbeats continue.
        server.grants = []
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertTrue(try isSiteAllowed(using: policyStore))
    }

    func testUnenrolledDeviceHasNoChallengeAndRefusesRedemption() throws {
        XCTAssertNil(client.offlineChallenge())
        XCTAssertEqual(client.redeemOfflineCode("2-0000-0000"), .refused(code: "not_enrolled"))
        let queued = try VigilEventQueue(store: container.eventsStore).nextBatch().events
        XCTAssertTrue(queued.isEmpty)
    }
}
