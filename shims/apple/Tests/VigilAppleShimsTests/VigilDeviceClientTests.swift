// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

@testable import VigilAppleShims

final class VigilDeviceClientTests: XCTestCase {
    private var tempDir: URL!
    private var container: VigilSharedContainer!
    private var moderator: TestSigner!
    private var holder2: TestSigner!
    private var holder3: TestSigner!
    private var facts: TestFacts!
    private var server: TestServer!
    private var deviceKey: VigilInMemoryDeviceKey!
    private var policyStore: VigilPolicyStore!
    private var releaseHandler: TestReleaseHandler!
    private var client: VigilDeviceClient!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vigil-ios-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        container = VigilSharedContainer(directoryURL: tempDir)
        moderator = TestSigner()
        holder2 = TestSigner()
        holder3 = TestSigner()
        facts = TestFacts()
        server = TestServer(facts: facts, moderatorPk: moderator.publicKeyB64)
        deviceKey = VigilInMemoryDeviceKey()
        releaseHandler = TestReleaseHandler()
        makeClient()
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
        try super.tearDownWithError()
    }

    private func makeClient() {
        let testFacts = facts!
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
            releaseHandler: releaseHandler
        )
    }

    private func enrollmentConfig(
        moderatorPk: String? = nil,
        holders: [String]? = nil,
        threshold: Int = 2
    ) -> VigilEnrollmentConfig {
        VigilEnrollmentConfig(
            serverURL: TestConstants.serverURL,
            enrollmentToken: "enr_test_token_01",
            moderatorPkB64: moderatorPk ?? moderator.publicKeyB64,
            releaseHolders: holders ?? [holder2.publicKeyB64],
            releaseThreshold: threshold,
            deviceName: "Test iPhone",
            moderatorName: "Jordan"
        )
    }

    // MARK: - Enrollment & Refusals

    func testEnrollsAndSendsSignedHeartbeatWithMeasuredHealth() throws {
        let initialPolicy = moderator.signPolicy(version: 1)
        server.initialPolicy = initialPolicy
        server.latestPolicy = initialPolicy

        let status = try client.enroll(with: enrollmentConfig())
        XCTAssertTrue(status.enrolled)
        XCTAssertEqual(status.deviceID, TestConstants.deviceID)
        XCTAssertEqual(status.policyVersion, 1)
        XCTAssertEqual(status.lastContactUnixSecs, TestConstants.baseNow)
        XCTAssertTrue(FileManager.default.fileExists(atPath: container.stateFileURL.path))

        facts.advance(secs: 60)
        let wait = client.syncOnce()
        XCTAssertEqual(wait, 900)

        let hb = try XCTUnwrap(server.heartbeats.last)
        XCTAssertEqual(hb.body["platform"] as? String, "ios")
        XCTAssertEqual(VigilFFI.jsonUInt64(hb.body["seq"]), 1)
        XCTAssertEqual(VigilFFI.jsonUInt64(hb.body["active_policy_version"]), 1)
        XCTAssertNotNil(hb.headers["X-Device-Signature"])

        // Unmeasured `device_owner_or_mdm_active` (nil) must be omitted so server shows Unknown.
        let healthFlags = try XCTUnwrap(hb.body["health_flags"] as? [String: Any])
        XCTAssertNil(healthFlags["device_owner_or_mdm_active"])
        XCTAssertEqual(VigilFFI.jsonBool(healthFlags["network_filter_active"]), false)
        XCTAssertEqual(VigilFFI.jsonBool(healthFlags["dns_proxy_active"]), false)
        XCTAssertEqual(healthFlags["local_ai_state"] as? String, "disabled")
    }

    func testRefusesInvalidModeratorKeyWithoutCreatingDeviceKeyOrSavingState() {
        XCTAssertThrowsError(try client.enroll(with: enrollmentConfig(moderatorPk: "not-a-valid-key")))
        XCTAssertNil(deviceKey.publicKeyB64)
        XCTAssertFalse(FileManager.default.fileExists(atPath: container.stateFileURL.path))
        XCTAssertTrue(server.received.isEmpty)
    }

    func testRefusesEnrollmentAnswerNamingDifferentModeratorKey() {
        server.enrolledModeratorPk = TestSigner().publicKeyB64
        XCTAssertThrowsError(try client.enroll(with: enrollmentConfig()))
        XCTAssertFalse(FileManager.default.fileExists(atPath: container.stateFileURL.path))
    }

    func testRefusesReEnrollmentOnceModeratorKeyIsPinned() throws {
        _ = try client.enroll(with: enrollmentConfig())
        XCTAssertThrowsError(try client.enroll(with: enrollmentConfig())) { error in
            XCTAssertEqual(error as? VigilClientError, .alreadyEnrolled)
        }
        let queued = try VigilEventQueue(store: container.eventsStore).nextBatch().events
        XCTAssertTrue(queued.contains(where: { $0.kind == "UNINSTALL_ATTEMPT" }))
    }

    // MARK: - Policy, Rollback, Blocklist, and Categories

    func testFetchesNewerPolicyAndRefusesForgedOrRollbackPolicy() throws {
        let v1 = moderator.signPolicy(version: 1)
        server.initialPolicy = v1
        server.latestPolicy = v1
        _ = try client.enroll(with: enrollmentConfig())

        // Server advertises v2, but hands out a policy signed by a stranger -> refused and reported.
        let v2 = moderator.signPolicy(version: 2, denyDomain: "news.example.test")
        let forged = TestSigner().signPolicy(version: 2)
        server.latestPolicy = v2
        server.handedOutPolicy = forged

        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 1)

        // Now hand out the genuine v2 -> accepted and persisted.
        server.handedOutPolicy = nil
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 2)

        let reportedKinds = server.heartbeats.flatMap { $0.events }.compactMap { $0["kind"] as? String }
        XCTAssertTrue(reportedKinds.contains("POLICY_ROLLBACK_ATTEMPT"))
    }

    func testRefusesNewerPolicyForAnotherUserOrDeviceWithItsOwnCode() throws {
        let v5 = moderator.signPolicy(version: 5, deviceID: TestConstants.deviceID)
        server.initialPolicy = v5
        server.latestPolicy = v5
        _ = try client.enroll(with: enrollmentConfig())
        XCTAssertEqual(client.status().policyVersion, 5)

        let cases: [(policy: [String: Any], code: String)] = [
            (moderator.signPolicy(version: 6, userID: "usr_01OTHER"), "another_user"),
            (moderator.signPolicy(version: 6, userID: "usr_01OTHER", deviceID: TestConstants.deviceID), "another_user"),
            (moderator.signPolicy(version: 6, deviceID: "dev_01OTHER"), "another_device"),
        ]
        for (index, refused) in cases.enumerated() {
            server.latestPolicy = refused.policy
            let before = server.heartbeats.count
            facts.advance(secs: 60)
            _ = client.syncOnce()
            facts.advance(secs: 60)
            _ = client.syncOnce()
            XCTAssertEqual(client.status().policyVersion, 5, "case \(index)")
            XCTAssertEqual(try storedPolicyVersion(), 5, "case \(index)")
            XCTAssertEqual(try refusalCode(of: refused.policy), refused.code, "case \(index)")
            let reported = server.heartbeats.dropFirst(before).flatMap { $0.events }
                .compactMap { $0["kind"] as? String }
            XCTAssertEqual(reported.filter { $0 == "POLICY_ROLLBACK_ATTEMPT" }.count, 1, "case \(index)")
        }

        // A policy for all of the user's devices is still taken.
        server.latestPolicy = moderator.signPolicy(version: 6)
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 6)
    }

    func testRefusesOlderPolicyAfterRestartBecauseVersionInForceWasSaved() throws {
        let v5 = moderator.signPolicy(version: 5)
        server.initialPolicy = v5
        server.latestPolicy = v5
        _ = try client.enroll(with: enrollmentConfig())
        XCTAssertEqual(client.status().policyVersion, 5)

        // A new process knows only what was saved in the shared container.
        makeClient()
        client.enforceStored()
        XCTAssertEqual(client.status().policyVersion, 5)

        // The server says there is something newer and hands out an older, correctly signed policy.
        server.latestPolicy = moderator.signPolicy(version: 6)
        server.handedOutPolicy = moderator.signPolicy(version: 4, denyDomain: "nothing.example.test")
        facts.advance(secs: 60)
        _ = client.syncOnce()
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 5)
        XCTAssertEqual(try storedPolicyVersion(), 5)
        XCTAssertEqual(try refusalCode(of: server.handedOutPolicy!), "rollback")
        let reported = server.heartbeats.flatMap { $0.events }.compactMap { $0["kind"] as? String }
        XCTAssertEqual(reported.filter { $0 == "POLICY_ROLLBACK_ATTEMPT" }.count, 1)

        // And again after a second restart.
        makeClient()
        client.enforceStored()
        XCTAssertEqual(client.status().policyVersion, 5)
    }

    func testRefusesPolicyByAnotherKeyOrOutsideItsValidityWithItsOwnCode() throws {
        _ = try client.enroll(with: enrollmentConfig())
        let now = TestConstants.baseNow
        XCTAssertEqual(try refusalCode(of: TestSigner().signPolicy(version: 2), trustedNow: now), "wrong_key")
        let over = moderator.signPolicy(version: 2, beginsAt: now - 7_200, expiresAt: now - 3_600)
        XCTAssertEqual(try refusalCode(of: over, trustedNow: now), "not_in_force")
    }

    func testNetworkExtensionStoreRefusesSavedPolicyForAnotherUser() throws {
        server.initialPolicy = moderator.signPolicy(version: 1)
        server.latestPolicy = server.initialPolicy
        _ = try client.enroll(with: enrollmentConfig())
        facts.advance(secs: 60)
        _ = client.syncOnce()

        let testFacts = facts!
        let freshStore = { () -> VigilPolicyStore in
            let store = VigilPolicyStore(
                monotonicSecs: { testFacts.monotonicSecs() },
                wallUnixSecs: { testFacts.wallUnixSecs() }
            )
            store.configureSharedContainer(self.container)
            return store
        }
        XCTAssertNotNil(freshStore().snapshot())

        // Someone puts a correctly signed policy for another user into the shared state.
        var state = try XCTUnwrap(try container.stateStore.load())
        var policy = try XCTUnwrap(state["policy"] as? [String: Any])
        policy["envelope"] = moderator.signPolicy(version: 1, userID: "usr_01OTHER")
        policy.removeValue(forKey: "sha256_hex")
        state["policy"] = policy
        try container.stateStore.save(state)
        XCTAssertNil(freshStore().snapshot())
    }

    private func storedPolicyVersion() throws -> UInt64? {
        let state = try XCTUnwrap(try container.stateStore.load())
        return VigilFFI.jsonUInt64((state["policy"] as? [String: Any])?["version"])
    }

    /// The code with which Rust refuses `envelope` against what the saved state pins.
    private func refusalCode(of envelope: [String: Any], trustedNow: UInt64? = nil) throws -> String? {
        let state = try XCTUnwrap(try container.stateStore.load())
        let stored = state["policy"] as? [String: Any]
        do {
            _ = try VigilDeviceClient.verifyPolicy(
                ffi: .shared,
                envelope: envelope,
                moderatorPkB64: try XCTUnwrap(VigilFFI.jsonString(state["moderator_pk_b64"])),
                userID: try XCTUnwrap(VigilFFI.jsonString(state["user_id"])),
                deviceID: try XCTUnwrap(VigilFFI.jsonString(state["device_id"])),
                lastVersion: VigilFFI.jsonUInt64(stored?["version"]) ?? 0,
                lastSha256Hex: VigilFFI.jsonString(stored?["sha256_hex"]),
                trustedNow: trustedNow
            )
            return nil
        } catch let refusal as VigilFFIRefusal {
            return refusal.code
        }
    }

    func testDownloadsVerifiesBlocklistAndActivatesWaitingPolicy() throws {
        let v1 = moderator.signPolicy(version: 1)
        server.initialPolicy = v1
        server.latestPolicy = v1
        _ = try client.enroll(with: enrollmentConfig())

        let list = TestBlocklist(site: "adult.example.test")
        let v2WithList = moderator.signPolicy(version: 2, list: list)
        server.latestPolicy = v2WithList

        // First attempt: list is missing (404) -> v1 stays enforced, v2 waits.
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 1)

        // Second attempt: corrupted bytes -> refused by vigil_ffi_verify_blocklist_file.
        server.files[list.path] = Data("not-a-valid-blocklist".utf8)
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 1)

        // Third attempt: genuine list -> verified, stored, and v2 activates.
        server.files[list.path] = list.bytes
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(client.status().policyVersion, 2)
        let snap = try XCTUnwrap(policyStore.snapshot())
        XCTAssertNotNil(snap.listsBlkPath)
    }

    // MARK: - Grants & Single-Use Grant Reporting

    func testVerifiesGrantsAndBeginsSingleUseGrant() throws {
        let v1 = moderator.signPolicy(version: 1, denyDomain: "blocked.example.test")
        server.initialPolicy = v1
        server.latestPolicy = v1
        server.readsGrantUses = true
        _ = try client.enroll(with: enrollmentConfig())

        let validGrant = moderator.signGrant(id: "grt_one_use", domain: "blocked.example.test", singleUse: true)
        let forgedGrant = TestSigner().signGrant(id: "grt_forged", domain: "blocked.example.test")
        server.grants = [validGrant, forgedGrant]

        facts.advance(secs: 60)
        _ = client.syncOnce()

        XCTAssertEqual(policyStore.verifiedGrants().map { $0.id }, ["grt_one_use"])
        XCTAssertTrue(client.beginGrantUse(grantID: "grt_one_use"))

        // Next heartbeat reports `one_use_grants` once server advertised `reads_grant_uses`.
        facts.advance(secs: 60)
        _ = client.syncOnce()
        let lastHB = try XCTUnwrap(server.heartbeats.last)
        let oneUse = try XCTUnwrap(lastHB.body["one_use_grants"] as? [String: Any])
        XCTAssertNotNil(oneUse["grt_one_use"])
    }

    // MARK: - Heartbeat Failure, Clock Tamper, and Journal Backfill

    func testDisconnectedHeartbeatRollsBackSeqAndRetainsJournalForBackfill() throws {
        let v1 = moderator.signPolicy(version: 1)
        server.initialPolicy = v1
        server.latestPolicy = v1
        _ = try client.enroll(with: enrollmentConfig())

        // Disconnect on first heartbeat -> seq settles back to 0, journal retains the offline tick.
        server.queuedResponses.append { .notConnected("offline") }
        facts.advance(secs: 60)
        let retryWait = client.syncOnce()
        XCTAssertEqual(retryWait, VigilDeviceClient.shortestWaitSecs)
        XCTAssertTrue(server.journalBatches.isEmpty)

        // Reconnect -> heartbeat succeeds with seq 1, and journal backfills both ticks.
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(VigilFFI.jsonUInt64(server.heartbeats.last?.body["seq"]), 1)
        XCTAssertFalse(server.journalBatches.isEmpty)
        let uploadedSeqs = server.journalBatches.flatMap { $0 }.compactMap { VigilFFI.jsonUInt64($0["seq"]) }
        XCTAssertEqual(uploadedSeqs, [1, 2])
    }

    func testWrongServerKeyRefusesHeartbeatAnswerAndKeepsLastContactUnchanged() throws {
        _ = try client.enroll(with: enrollmentConfig())
        let enrolledContact = client.status().lastContactUnixSecs

        facts.advance(secs: 120)
        let stranger = TestSigner()
        let testServer = server!
        server.queuedResponses.append {
            testServer.makeHeartbeatAnswer(signedBy: stranger)
        }
        _ = client.syncOnce()
        XCTAssertEqual(client.status().lastContactUnixSecs, enrolledContact)
    }

    func testDamagedJournalIsPreservedAndReportedWithoutResetting() throws {
        _ = try client.enroll(with: enrollmentConfig())
        try container.journalStore.save(["journal": "corrupted-journal-text"])

        facts.advance(secs: 60)
        _ = client.syncOnce()

        // Damaged journal text stays intact on disk; client reports FIREWALL_RULE_TAMPER.
        let stored = try XCTUnwrap(container.journalStore.load())
        XCTAssertEqual(stored["journal"] as? String, "corrupted-journal-text")
        let kinds = server.heartbeats.flatMap { $0.events }.compactMap { $0["kind"] as? String }
        XCTAssertTrue(kinds.contains("FIREWALL_RULE_TAMPER"))
    }

    func testWallClockRollbackRaisesClockTamper() throws {
        _ = try client.enroll(with: enrollmentConfig())
        // Move monotonic forward and keep the server on real time, but roll the device wall clock back 1 hour.
        facts.monotonic += 60
        facts.wall -= 3_600
        server.serverWallOverride = TestConstants.baseNow + 60

        _ = client.syncOnce()
        let kinds = server.heartbeats.flatMap { $0.events }.compactMap { $0["kind"] as? String }
        XCTAssertTrue(kinds.contains("CLOCK_TAMPER"))
    }

    func testRepeatedPastServerTimeTerminatesBoundedAndReportsClockTamper() throws {
        _ = try client.enroll(with: enrollmentConfig())
        facts.monotonic += 60
        facts.wall -= 3_600
        // Server also serves a rolled-back clock; syncOnce must stay bounded and never spin forever.
        server.serverWallOverride = TestConstants.baseNow - 3_600

        let wait = client.syncOnce()
        XCTAssertNotNil(wait)
        XCTAssertLessThanOrEqual(server.heartbeats.count, 8)
        let kinds = server.heartbeats.flatMap { $0.events }.compactMap { $0["kind"] as? String }
        XCTAssertTrue(kinds.contains("CLOCK_TAMPER"))
    }

    // MARK: - Co-Signed Release & Key-Holder Changes

    func testSingleSignatureReleaseIsRefusedAndCosignedReleaseEndsProtection() throws {
        let v1 = moderator.signPolicy(version: 1)
        server.initialPolicy = v1
        server.latestPolicy = v1
        _ = try client.enroll(with: enrollmentConfig())

        // Single signature (moderator alone, threshold 2) must be refused.
        server.releaseOffer = moderator.signRelease(others: [], releaseID: "rel_single", threshold: 2)
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(releaseHandler.removedProtectionsCount, 0)
        XCTAssertFalse(client.status().ended)

        // Holder change missing the new holder's own signature must be refused (`NewHolderDidNotSign`).
        server.holderChangeOffer = moderator.signHolderChange(
            newHolders: [moderator, holder3],
            others: [holder2],
            version: 2,
            threshold: 2
        )
        server.releaseOffer = nil
        facts.advance(secs: 60)
        _ = client.syncOnce()
        XCTAssertEqual(releaseHandler.removedProtectionsCount, 0)
        XCTAssertFalse(client.status().ended)

        // Co-signed holder change rotating holder2 -> holder3 (signed by current holders AND new holder3),
        // then co-signed release by moderator + holder3.
        server.holderChangeOffer = moderator.signHolderChange(
            newHolders: [moderator, holder3],
            others: [holder2, holder3],
            version: 2,
            threshold: 2
        )
        server.releaseOffer = moderator.signRelease(
            others: [holder3],
            releaseID: "rel_cosigned",
            holdersVersion: 2,
            threshold: 2
        )
        facts.advance(secs: 60)
        let afterRelease = client.syncOnce()
        XCTAssertNil(afterRelease)
        XCTAssertEqual(releaseHandler.removedProtectionsCount, 1)
        XCTAssertEqual(releaseHandler.forgotLocalDataCount, 1)
        XCTAssertTrue(client.status().ended)
        XCTAssertTrue(client.status().endReported)
        XCTAssertNil(policyStore.snapshot())
        XCTAssertTrue(server.unenrolled)
    }

    // MARK: - Fail-Closed Network Extension Shared Store Loading

    func testSharedPolicyStoreFailsClosedWhenMissingOrCorruptedAndLoadsVerifiedPolicyAcrossProcesses() throws {
        // Fresh store simulating a separate Network Extension process.
        let testFacts = facts!
        let extStore = VigilPolicyStore(
            monotonicSecs: { testFacts.monotonicSecs() },
            wallUnixSecs: { testFacts.wallUnixSecs() }
        )
        extStore.configureSharedContainer(container)

        // 1. Missing state file -> nil (fail closed).
        XCTAssertNil(extStore.snapshot())

        // 2. Corrupted state file -> nil (fail closed).
        try Data("{not valid json".utf8).write(to: container.stateFileURL, options: [.atomic])
        XCTAssertNil(extStore.snapshot())
        try FileManager.default.removeItem(at: container.stateFileURL)

        // 3. Real enrollment writes verified policy + list into shared container.
        let list = TestBlocklist(site: "adult.example.test")
        let v1 = moderator.signPolicy(version: 1, denyDomain: "denied.example.test", list: list)
        server.files[list.path] = list.bytes
        server.initialPolicy = v1
        server.latestPolicy = v1
        _ = try client.enroll(with: enrollmentConfig())
        facts.advance(secs: 60)
        _ = client.syncOnce()

        // Extension store loads & verifies policy + list directly from shared App Group directory.
        let snap = try XCTUnwrap(extStore.snapshot())
        XCTAssertNotNil(snap.listsBlkPath)

        // Evaluate real DNS queries through VigilFFI using the extension's loaded snapshot.
        let deniedDecision = try VigilFFI.shared.evaluateDNSPacket(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            packet: makeTestDNSQuery(domain: "denied.example.test"),
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        XCTAssertEqual(deniedDecision.action, "block")

        let categoryDecision = try VigilFFI.shared.evaluateDNSPacket(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            packet: makeTestDNSQuery(domain: "adult.example.test"),
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        XCTAssertEqual(categoryDecision.action, "block")

        let allowedDecision = try VigilFFI.shared.evaluateDNSPacket(
            policyJSON: snap.policyJSON,
            grantsJSON: snap.grantsJSON,
            grantUsesJSON: snap.grantUsesJSON,
            packet: makeTestDNSQuery(domain: "safe.example.test"),
            listsBlkPath: snap.listsBlkPath,
            trustedNow: snap.trustedNow,
            clockTampered: snap.clockTampered
        )
        XCTAssertEqual(allowedDecision.action, "allow")

        // 4. Tampering with the saved policy envelope on disk makes extension fail closed (nil).
        var tamperedState = try XCTUnwrap(container.stateStore.load())
        var tamperedPolicy = try XCTUnwrap(tamperedState["policy"] as? [String: Any])
        tamperedPolicy["envelope"] = TestSigner().signPolicy(version: 1, denyDomain: "none.test")
        tamperedState["policy"] = tamperedPolicy
        try container.stateStore.save(tamperedState)

        XCTAssertNil(extStore.snapshot())
    }

    // MARK: - Storage & Event Queue Eviction

    func testJSONStoreThrowsDamagedErrorOnCorruptFileWithoutReturningNil() throws {
        let mem = VigilInMemoryFileStore(initialData: Data("corrupt-secret-xyz".utf8))
        let jsonStore = VigilJSONStore(fileStore: mem)
        XCTAssertThrowsError(try jsonStore.load()) { error in
            XCTAssertEqual(error as? VigilStoreError, .damaged)
            XCTAssertFalse(error.localizedDescription.contains("corrupt-secret-xyz"))
        }
    }

    func testEventQueueEvictsMildestFirstAndTracksDroppedCounts() throws {
        let testFacts = facts!
        let memStore = VigilJSONStore(fileStore: VigilInMemoryFileStore())
        let queue = VigilEventQueue(store: memStore, nowUnixSecs: { testFacts.wallUnixSecs() })

        queue.add(kind: "VPN_LOCKDOWN_REVOKED", severity: "HIGH_TAMPER", detail: "critical")
        for i in 0..<(VigilEventQueue.maxEntries + 5) {
            testFacts.advance(secs: 1)
            queue.add(kind: "BYPASS_DOH_ATTEMPT", severity: "INFO", detail: "info \(i)")
        }

        // First batch + remaining must retain the HIGH_TAMPER event and emit dropped count.
        var allEvents: [VigilQueuedEvent] = []
        while !queue.isEmpty {
            let batch = try queue.nextBatch()
            allEvents.append(contentsOf: batch.events)
            queue.forget(batch)
        }
        XCTAssertTrue(allEvents.contains(where: { $0.kind == "VPN_LOCKDOWN_REVOKED" && $0.severity == "HIGH_TAMPER" }))
        XCTAssertTrue(allEvents.contains(where: { $0.detail == "events_dropped_from_full_queue" }))
    }
}
