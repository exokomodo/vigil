// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class VigilDeviceClientTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val phone = TestUsageSource(facts)
    private val key = TestKey()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private var settings: VigilProvisioningExtras? = VigilProvisioningExtras(
        serverUrl = "https://vigil.example.test",
        enrollmentToken = "token",
        moderatorPkB64 = Kat.moderatorPk,
        expectedTier = "TIER_2_HARDENED",
    )
    private val file by lazy { File(folder.root, "device-state.json") }
    private val ally = TestAlly()
    private var arrivals = 0
    private lateinit var client: VigilDeviceClient

    @Before
    fun startTheApp() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilRuntimeState.clear()
        VigilLiveCounters.handOver { }
        restart()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        // Downloads run at once here, and in the app on a thread of their own.
        val lists = VigilLists(folder.root, server, { it() }) { arrivals += 1 }
        val usage = VigilUsage(VigilStateStore(File(folder.root, "usage.json")), phone, events) { }
        val appBlocks = noAppBlocks(folder.root, events)
        client = VigilDeviceClient(
            { settings }, VigilStateStore(file), key, server, facts, events, lists, usage,
            journalIn(folder.root, key, events), appBlocks, TestPhoneRelease(),
        ) { }
    }

    private fun state() = JSONObject(file.readText())

    private fun kinds() = events.nextBatch().events.map { it.kind }

    private fun enroll(policy: JSONObject? = null) {
        server.initialPolicy = policy
        client.run()
        assertEquals(Kat.deviceId, state().getString("device_id"))
        server.received.clear()
        facts.pass(900)
    }

    // Enrollment

    @Test
    fun `it enrolls with the settings of the code and then sends a heartbeat`() {
        assertEquals(900L, client.run())
        assertEquals(listOf("/api/v1/enroll", "/api/v1/heartbeat"), server.received.map { it.path })
        val asked = server.received.first()
        assertTrue(asked.headers.isEmpty())
        assertEquals("token", asked.body.getString("enrollment_token"))
        assertEquals("android", asked.body.getString("platform"))
        assertEquals(key.publicKey, asked.body.getString("device_pk_b64"))
        assertEquals(1L, state().getLong("last_seq"))
        assertEquals(server.key.publicKey, state().getString("server_pk_b64"))
        val holders = state().getJSONObject("holders").getJSONArray("holders")
        assertEquals(listOf(Kat.moderatorPk), holders.toList())
    }

    @Test
    fun `without settings there is nothing to do`() {
        settings = null
        assertNull(client.run())
        assertTrue(server.received.isEmpty())
        assertFalse(file.exists())
    }

    @Test
    fun `it saves nothing if the server names another moderator`() {
        server.enrolledModeratorPk = TestKey().publicKey
        client.run()
        assertFalse(file.exists())
        assertEquals(listOf("FIREWALL_RULE_TAMPER"), kinds())
    }

    @Test
    fun `it tries again if the server cannot be reached or refuses, and reports the refusal once`() {
        server.next += { VigilReply.NotConnected("test") }
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(events.isEmpty())
        repeat(2) {
            server.next += { VigilReply.Answer(401, "") }
            client.run()
            facts.pass(300)
        }
        assertEquals(1, kinds().size)
        assertFalse(file.exists())
        client.run()
        assertTrue(file.exists())
    }

    // Last contact

    @Test
    fun `the last contact is the last answer that counted, also after a restart`() {
        assertNull(client.lastContactUnixSecs())
        enroll()
        val contact = Kat.now
        assertEquals(contact, client.lastContactUnixSecs())
        restart()
        assertEquals(contact, client.lastContactUnixSecs())
        server.next += { VigilReply.NoAnswer("test") }
        client.run()
        server.next += { server.heartbeatAnswer(signedBy = TestKey()) }
        client.run()
        assertEquals(contact, client.lastContactUnixSecs())
        facts.pass(60)
        client.run()
        assertEquals(facts.wall, client.lastContactUnixSecs())
    }

    @Test
    fun `the time to measure the health does not count as the wait for the answer`() {
        enroll()
        facts.measuring = { facts.pass(5) }
        client.run()
        val sent = server.heartbeats.first().body
        assertEquals(Kat.now + 905, sent.getLong("device_unix_ts"))
        assertEquals(1_905L, sent.getLong("monotonic_uptime_sec"))
    }

    // Policy

    @Test
    fun `it enforces the signed policy, also after a restart without a connection`() {
        enroll(Kat.accepted("image search"))
        assertEquals(7L, VigilRuntimeState.policy()?.version)
        restart()
        client.enforceStored()
        assertEquals(7L, VigilRuntimeState.policy()?.version)
        assertTrue(server.received.isEmpty())
        server.next += { VigilReply.NotConnected("test") }
        client.run()
        assertEquals(7L, VigilRuntimeState.policy()?.version)
        assertEquals(7L, server.heartbeats.last().body.getLong("active_policy_version"))
    }

    /** Run the client, and [meanwhile] on another thread while the server does not answer. */
    private fun whileTheServerIsSilent(meanwhile: () -> Unit) {
        val asked = CountDownLatch(1)
        val answer = CountDownLatch(1)
        server.next += {
            asked.countDown()
            answer.await()
            VigilReply.NoAnswer("test")
        }
        val threads = Executors.newFixedThreadPool(2)
        try {
            val run = threads.submit { client.run() }
            assertTrue(asked.await(10, TimeUnit.SECONDS))
            threads.submit(meanwhile).get(10, TimeUnit.SECONDS)
            assertFalse(run.isDone)
            answer.countDown()
            run.get(10, TimeUnit.SECONDS)
        } finally {
            answer.countDown()
            threads.shutdown()
        }
    }

    @Test
    fun `the filter gets the stored policy while a request has no answer`() {
        enroll(Kat.accepted("image search"))
        restart()
        whileTheServerIsSilent {
            client.enforceStored()
            assertEquals(7L, VigilRuntimeState.policy()?.version)
        }
        assertEquals(1, server.heartbeats.size)
    }

    @Test
    fun `the filter does not wait for the enrollment`() {
        server.initialPolicy = Kat.accepted("image search")
        whileTheServerIsSilent {
            client.enforceStored()
            assertNull(VigilRuntimeState.snapshot())
        }
        client.run()
        assertEquals(7L, VigilRuntimeState.policy()?.version)
    }

    @Test
    fun `it never applies or stores a policy that Rust refuses`() {
        val refused = listOf("changed after signing", "signed by a stranger", "signed as a grant").map(Kat::refused) +
            Kat.accepted("for another device")
        for (policy in refused) {
            file.delete()
            restart()
            server.initialPolicy = policy
            client.run()
            assertNull(VigilRuntimeState.snapshot())
            assertFalse(state().has("policy"))
            val heartbeat = server.heartbeats.last { it.events.isNotEmpty() }
            assertEquals(listOf("POLICY_ROLLBACK_ATTEMPT"), heartbeat.events.map { it.getString("kind") })
            assertEquals(0L, heartbeat.body.getLong("active_policy_version"))
            val flags = heartbeat.body.getJSONObject("health_flags")
            assertFalse(flags.getBoolean("network_filter_active"))
            server.received.clear()
        }
    }

    @Test
    fun `a stored policy that was changed is refused and reported once`() {
        enroll(Kat.accepted("image search"))
        val changed = state()
        changed.getJSONObject("policy").put("envelope", Kat.refused("changed after signing"))
        file.writeText(changed.toString())
        restart()
        repeat(3) {
            client.run()
            facts.pass(900)
        }
        assertNull(VigilRuntimeState.snapshot())
        val reported = server.heartbeats.flatMap { it.events }.map { it.getString("kind") }
        assertEquals(1, reported.count { it == "POLICY_ROLLBACK_ATTEMPT" })
    }

    // A newer policy and its list

    private fun enrollWithAlly(policy: JSONObject? = ally.policy(1)) {
        settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        server.enrolledModeratorPk = ally.publicKey
        server.policy = policy
        enroll(policy)
    }

    private fun inForce() = VigilRuntimeState.policy()?.version

    /** What the server was told, a line for each event. */
    private fun reported() = server.heartbeats.flatMap { it.events }
        .map { it.getString("kind") + " " + it.getJSONObject("metadata").getString("detail") }

    private fun reasonFor(domain: String): String {
        val now = VigilRuntimeState.snapshot()!!
        val data = VigilNative.dataOf(
            VigilNative.evaluateSni(
                policyJson = now.policyJson,
                hostname = domain,
                listPath = now.listPath,
                trustedNow = now.trustedNowUnixSecs,
                clockTampered = now.clockTampered,
            ),
        )
        return data.getString("reason")
    }

    @Test
    fun `a newer policy is fetched, stored and reported in a second heartbeat`() {
        enrollWithAlly()
        server.policy = ally.policy(2, deny = "denied.test")
        client.run()
        assertEquals(
            listOf("/api/v1/heartbeat", "/api/v1/policy/latest", "/api/v1/heartbeat"),
            server.received.map { it.path },
        )
        assertEquals(setOf("X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"), server.received[1].headers.keys)
        assertEquals(listOf(1L, 2L), server.heartbeats.map { it.body.getLong("active_policy_version") })
        assertEquals("explicit_deny", reasonFor("denied.test"))
        restart()
        client.enforceStored()
        assertEquals(2L, inForce())
    }

    @Test
    fun `a newer policy that Rust refuses changes nothing and is reported once`() {
        val stranger = TestAlly()
        val changed = ally.policy(2).apply { put("payload_jcs", getString("payload_jcs").replace("none", "evil")) }
        for (refused in listOf(ally.policy(2, signedBy = stranger), stranger.policy(2), changed)) {
            file.delete()
            restart()
            enrollWithAlly()
            val before = state().getJSONObject("policy").toString()
            server.policy = refused
            repeat(3) {
                client.run()
                facts.pass(900)
            }
            assertEquals(1L, inForce())
            assertEquals(before, state().getJSONObject("policy").toString())
            assertEquals(1, reported().count { it.startsWith("POLICY_ROLLBACK_ATTEMPT") })
            server.received.clear()
        }
    }

    @Test
    fun `the server cannot put an older policy in place of the one in force`() {
        enrollWithAlly(ally.policy(5))
        // It says that there is a newer one, and hands out an old one.
        server.policy = ally.policy(6)
        server.handedOut = ally.policy(4)
        client.run()
        assertEquals(5L, inForce())
        assertTrue(reported().single().startsWith("POLICY_ROLLBACK_ATTEMPT"))
    }

    @Test
    fun `a newer policy for another user or another device is refused with its own code, and changes nothing`() {
        enrollWithAlly(ally.policy(5, deviceId = Kat.deviceId))
        for ((refused, code) in listOf(
            ally.policy(6, userId = "usr_01OTHER") to "another_user",
            ally.policy(6, userId = "usr_01OTHER", deviceId = Kat.deviceId) to "another_user",
            ally.policy(6, deviceId = "dev_01OTHER") to "another_device",
        )) {
            server.policy = refused
            server.received.clear()
            client.run()
            assertEquals(5L, inForce())
            assertEquals(5L, state().getJSONObject("policy").getLong("version"))
            assertEquals(code, refusalOf(refused)?.code)
            assertTrue(reported().single().startsWith("POLICY_ROLLBACK_ATTEMPT"))
            facts.pass(900)
        }
        // The policy for all of the user's devices is still taken.
        server.policy = ally.policy(6)
        client.run()
        assertEquals(6L, inForce())
    }

    @Test
    fun `an older policy is refused after a restart, because the version in force was saved`() {
        enrollWithAlly(ally.policy(5))
        restart()
        client.enforceStored()
        assertEquals(5L, inForce())
        // A fresh process knows nothing but what it saved, and the server says there is something newer.
        server.policy = ally.policy(6)
        server.handedOut = ally.policy(4)
        client.run()
        assertEquals(5L, inForce())
        assertEquals(5L, state().getJSONObject("policy").getLong("version"))
        assertTrue(reported().single().startsWith("POLICY_ROLLBACK_ATTEMPT"))
        assertEquals("rollback", refusalOf(ally.policy(4))?.code)
        restart()
        client.enforceStored()
        assertEquals(5L, inForce())
    }

    /** Why Rust refuses [policy] against what the saved state pins. */
    private fun refusalOf(policy: JSONObject) =
        runCatching { VigilRuntimeState.verify(pinsOfState(), policy, Kat.now) }.exceptionOrNull() as? VigilRefusal

    /** What the saved state pins, as the client builds it. */
    private fun pinsOfState(): VigilPolicyPins {
        val saved = state()
        val policy = saved.getJSONObject("policy")
        return VigilPolicyPins(
            moderatorPkB64 = saved.getString("moderator_pk_b64"),
            userId = saved.getString("user_id"),
            deviceId = saved.getString("device_id"),
            lastVersion = policy.getLong("version"),
            lastSha256Hex = policy.getString("sha256_hex"),
        )
    }

    @Test
    fun `a policy that has not begun is not applied before that, and is no tampering`() {
        enrollWithAlly()
        server.policy = ally.policy(2, beginsAt = Kat.now + 1_500)
        client.run()
        assertEquals(1L, inForce())
        facts.pass(900)
        client.run()
        assertEquals(2L, inForce())
        assertTrue(reported().isEmpty())
    }

    @Test
    fun `without an answer about the policy the one in force stays, and it asks again`() {
        enrollWithAlly()
        server.policy = ally.policy(2)
        for (failure in listOf(VigilReply.NoAnswer("test"), VigilReply.Answer(500, ""), VigilReply.Answer(200, "<"))) {
            server.next += { server.heartbeatAnswer() }
            server.next += { failure }
            assertEquals(900L, client.run())
            assertEquals(1L, inForce())
            facts.pass(900)
        }
        client.run()
        assertEquals(2L, inForce())
    }

    @Test
    fun `a stored policy whose time is over stays in force after a restart`() {
        enrollWithAlly()
        facts.pass(200_000)
        restart()
        client.enforceStored()
        assertEquals(1L, inForce())
    }

    @Test
    fun `a new policy waits for its list, and the old one stays meanwhile`() {
        enrollWithAlly()
        val list = TestList("listed.test")
        server.policy = ally.policy(2, list)
        repeat(3) {
            client.run()
            assertEquals(1L, inForce())
            assertEquals(1L, state().getJSONObject("policy").getLong("version"))
            facts.pass(900)
        }
        // Shown as missing after the second failure, and no more that day.
        assertEquals(
            listOf("FIREWALL_RULE_TAMPER blocklist_missing: policy version 2 has no list (not_delivered)"),
            reported(),
        )

        server.files[list.path] = list.bytes
        client.run()
        assertEquals(1, arrivals)
        assertEquals(1L, inForce())
        // As the arrival makes the app do.
        client.run()
        assertEquals(2L, inForce())
        assertEquals("category_deny:adult", reasonFor("listed.test"))
        assertEquals("default_allow", reasonFor("undecided.test"))
        assertEquals(2L, server.heartbeats.last().body.getLong("active_policy_version"))

        restart()
        client.enforceStored()
        assertEquals("category_deny:adult", reasonFor("listed.test"))
    }

    @Test
    fun `a wrong or damaged list is never used`() {
        enrollWithAlly()
        val list = TestList("listed.test")
        server.policy = ally.policy(2, list)
        val damaged = list.bytes.clone().also { it[it.size - 1] = 'x'.code.toByte() }
        for ((bytes, problem) in listOf(
            TestList("other.test").bytes to "different",
            damaged to "damaged",
            list.bytes.copyOf(70) to "damaged",
            ByteArray(0) to "damaged",
        )) {
            restart()
            server.received.clear()
            server.files[list.path] = bytes
            repeat(3) {
                client.run()
                facts.pass(900)
            }
            assertEquals(1L, inForce())
            assertEquals(0, arrivals)
            assertTrue(folder.root.list()!!.none { it.startsWith("category-list") })
            assertEquals(1, reported().count { it.endsWith("blocklist_missing: policy version 2 has no list ($problem)") })
        }
    }

    @Test
    fun `the first policy does not wait, and blocks what only the list can decide`() {
        val list = TestList("listed.test")
        enrollWithAlly(ally.policy(1, list))
        assertEquals(1L, inForce())
        assertEquals("blocklist_missing", reasonFor("undecided.test"))
        server.files[list.path] = list.bytes
        client.run()
        client.run()
        assertEquals("default_allow", reasonFor("undecided.test"))
        assertEquals("category_deny:adult", reasonFor("listed.test"))

        // A file that was damaged later is not used either, and is fetched again.
        val kept = folder.root.listFiles()!!.single { it.name.startsWith("category-list") }
        kept.writeBytes(ByteArray(100))
        restart()
        client.enforceStored()
        assertNull(VigilRuntimeState.snapshot()!!.listPath)
        client.run()
        client.run()
        assertEquals("category_deny:adult", reasonFor("listed.test"))
    }

    @Test
    fun `while one policy waits the server cannot offer an older one, and a newer one takes its place`() {
        enrollWithAlly()
        val list = TestList("listed.test")
        server.policy = ally.policy(5, list)
        client.run()
        server.handedOut = ally.policy(4)
        client.run()
        assertEquals(1L, inForce())
        // The list did not come either, and that has a line of its own.
        val (refused, missing) = reported().partition { it.startsWith("POLICY_ROLLBACK_ATTEMPT") }
        assertEquals(1, refused.size)
        assertEquals(
            listOf("FIREWALL_RULE_TAMPER blocklist_missing: policy version 5 has no list (not_delivered)"),
            missing,
        )
        server.handedOut = null
        server.policy = ally.policy(6)
        client.run()
        assertEquals(6L, inForce())
    }

    /** What the server was told about the denied categories: the kind, the version, the list and what is not blocked. */
    private fun categoryReports() = server.heartbeats.flatMap { it.events }
        .filter { it.getString("kind").startsWith("CATEGOR") }
        .map {
            val report = it.getJSONObject("metadata")
            listOf(it.getString("kind"), report.getLong("policy_version"), report.getString("list"), report.getJSONArray("not_blocked").toString())
        }

    @Test
    fun `whether denied categories are blocked is reported once for each policy and list`() {
        enrollWithAlly(ally.policy(1, deniesAdult = true))
        repeat(2) { client.run() }
        // This server could be one that does not know these reports.
        assertEquals(emptyList<Any>(), categoryReports())

        server.readsCategories = true
        client.run()
        val expected = mutableListOf(listOf("CATEGORY_NOT_BLOCKED", 1L, "not_named", "[\"adult\"]"))
        assertEquals(expected, categoryReports())
        client.run()
        restart()
        client.enforceStored()
        client.run()
        assertEquals(expected, categoryReports())

        val list = TestList("listed.test")
        server.files[list.path] = list.bytes
        server.policy = ally.policy(2, list)
        repeat(3) { client.run() }
        assertEquals(2L, inForce())
        // The list has only a made-up site, so it is in use and lacks the well-known ones.
        expected += listOf("CATEGORY_NOT_BLOCKED", 2L, "in_use", "[]")
        assertEquals(expected, categoryReports())

        // Nothing is denied any more.
        server.policy = ally.policy(3)
        repeat(2) { client.run() }
        expected += listOf("CATEGORIES_CHECKED", 3L, "not_named", "[]")
        assertEquals(expected, categoryReports())
    }

    @Test
    fun `a list that cannot be used is reported as that, and again once it is there`() {
        server.readsCategories = true
        val list = TestList("listed.test")
        enrollWithAlly(ally.policy(1, list))
        client.run()
        server.files[list.path] = list.bytes
        repeat(3) { client.run() }
        assertEquals(
            listOf("CATEGORY_NOT_BLOCKED", 1L, "in_use", "[]"),
            categoryReports().last(),
        )

        val kept = folder.root.listFiles()!!.single { it.name.startsWith("category-list") }
        kept.delete()
        server.files.clear()
        restart()
        client.enforceStored()
        repeat(2) { client.run() }
        assertEquals(listOf("CATEGORIES_CHECKED", 1L, "unusable", "[]"), categoryReports().last())
    }

    @Test
    fun `lists that no policy needs are removed`() {
        val first = TestList("first.test")
        val second = TestList("second.test")
        for (list in listOf(first, second)) server.files[list.path] = list.bytes
        enrollWithAlly(ally.policy(1, first))
        client.run()
        server.policy = ally.policy(2, second)
        repeat(2) { client.run() }
        assertEquals(2L, inForce())
        val kept = folder.root.list()!!.filter { it.startsWith("category-list") }
        assertEquals(listOf("category-list-${second.digest}.blk"), kept)
    }

    // Heartbeats

    @Test
    fun `a heartbeat is signed and carries what was measured, counted and queued`() {
        enroll(Kat.accepted("image search"))
        VigilLiveCounters.count(VigilCounts.DNS_QUERIES)
        VigilLiveCounters.count(VigilCounts.DNS_QUERIES)
        VigilLiveCounters.count(VigilCounts.DNS_BLOCKED)
        events.add("VPN_LOCKDOWN_REVOKED", "HIGH_TAMPER", "test")
        client.run()

        val sent = server.heartbeats.single()
        assertEquals(setOf("X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"), sent.headers.keys)
        assertEquals(64, Base64.getUrlDecoder().decode(sent.body.getString("signature_ed25519")).size)
        assertEquals(facts.monotonic, sent.body.getLong("monotonic_uptime_sec"))
        assertEquals(
            mapOf(
                "dns_queries_total" to 2,
                "dns_blocked" to 1,
                "sni_blocked" to 0,
                "bypass_attempts_blocked" to 0,
            ),
            sent.body.getJSONObject("counters_since_last").toMap(),
        )
        assertEquals("VPN_LOCKDOWN_REVOKED", sent.events.single().getString("kind"))
        val flags = sent.body.getJSONObject("health_flags")
        assertTrue(flags.getBoolean("network_filter_active"))
        assertTrue(flags.getBoolean("clock_verified"))
        assertTrue(flags.getBoolean("dns_proxy_active"))
        assertTrue(events.isEmpty())
    }

    @Test
    fun `after a restart the clock is not verified until the server answered, and a second heartbeat says so`() {
        enroll()
        restart()
        client.run()
        val verified = server.heartbeats.map { it.body.getJSONObject("health_flags").getBoolean("clock_verified") }
        assertEquals(listOf(false, true), verified)
        assertEquals(listOf(2L, 3L), server.heartbeats.map { it.seq })
    }

    @Test
    fun `without a good answer it keeps events and counters, and Rust chooses the next number`() {
        enroll()
        events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        VigilLiveCounters.count(VigilCounts.SNI_BLOCKED)
        val failures = listOf<Pair<() -> VigilReply, Boolean>>(
            { VigilReply.NotConnected("test") } to false,
            { VigilReply.Answer(401, "") } to false,
            { VigilReply.NoAnswer("test") } to true,
            { VigilReply.Answer(500, "") } to true,
            { VigilReply.Answer(200, "<html>") } to true,
            { server.heartbeatAnswer(signedBy = TestKey()) } to true,
        )
        var seq = 1L
        val waits = mutableListOf<Long>()
        for ((failure, used) in failures) {
            server.next += failure
            waits += client.run()!!
            assertEquals(seq + 1, server.heartbeats.last().seq)
            if (used) seq += 1
            assertEquals(seq, state().getLong("last_seq"))
            facts.pass(300)
        }
        assertEquals(listOf(60L, 120L, 240L, 300L, 300L, 300L), waits)
        // Also if the app was ended in between.
        restart()
        server.received.clear()
        client.run()
        val sent = server.heartbeats.first()
        assertEquals(1, sent.body.getJSONObject("counters_since_last").getInt("sni_blocked"))
        assertTrue(sent.events.any { it.getString("kind") == "SAFE_MODE_BOOT" })
        assertTrue(events.isEmpty())
        val last = server.heartbeats.last()
        assertEquals(0, last.body.getJSONObject("counters_since_last").getInt("sni_blocked"))
    }

    @Test
    fun `an answer from before the request confirms nothing`() {
        enroll()
        events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        server.next += { server.heartbeatAnswer(unixSecs = facts.wall - 600) }
        client.run()
        assertTrue(kinds().containsAll(listOf("SAFE_MODE_BOOT", "CLOCK_TAMPER")))
    }

    @Test
    fun `a signed answer to another heartbeat is refused, and so is one that was changed`() {
        server.signsAnswers = true
        client.run()
        val before = state()
        events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        server.next += { server.heartbeatAnswer(requestBody = "{}".toByteArray()) }
        server.next += { server.heartbeatAnswer { put("next_heartbeat_sec", 60) } }
        repeat(2) {
            facts.pass(60)
            client.run()
            assertTrue("SAFE_MODE_BOOT" in kinds())
            assertEquals(before.getJSONObject("answer_record").toString(), state().getJSONObject("answer_record").toString())
        }
        facts.pass(60)
        client.run()
        assertEquals(emptyList<String>(), kinds())
    }

    @Test
    fun `trusted time waits for a server that was set back, which is reported and not forgotten`() {
        server.signsAnswers = true
        facts.pass(600)
        client.run()
        facts.pass(60)
        val reached = state().getLong("high_water_unix_ts")
        repeat(2) { server.next += { server.heartbeatAnswer(unixSecs = facts.wall - 200) } }
        client.run()
        assertTrue(state().getLong("high_water_unix_ts") >= reached)
        val followed = state().getJSONObject("answer_record").getLong("followed_back_secs")
        assertTrue("$followed", followed in 150..200)
        val reports = server.heartbeats.flatMap { it.events }.filter { it.getString("kind") == "CLOCK_TAMPER" }
        assertEquals(1, reports.size)
        restart()
        facts.pass(60)
        client.run()
        assertEquals(followed, state().getJSONObject("answer_record").getLong("followed_back_secs"))
    }

    @Test
    fun `a server that stops signing its answers is reported once`() {
        server.signsAnswers = true
        client.run()
        server.signsAnswers = false
        repeat(3) {
            facts.pass(60)
            client.run()
        }
        val reports = server.heartbeats.flatMap { it.events }.filter { it.getString("kind") == "CLOCK_TAMPER" }
        assertEquals(1, reports.size)
    }

    @Test
    fun `after such an answer the other events go out, and no counter is added up twice`() {
        enroll()
        val most = VigilEventQueue.MAX_BATCH
        repeat(most + 5) { events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        repeat(3) { VigilLiveCounters.count(VigilCounts.SNI_BLOCKED) }
        repeat(2) { server.next += { server.heartbeatAnswer(unixSecs = facts.wall - 600) } }
        assertEquals("nothing is left that never went out", 900L, client.run())
        val counted = { server.heartbeats.map { it.body.getJSONObject("counters_since_last").getInt("sni_blocked") } }
        assertEquals(listOf(3, 0), counted())
        val sent = server.heartbeats.flatMap { it.events }.map { it.getJSONObject("metadata").getString("detail") }.toSet()
        assertTrue(sent.containsAll((0 until most + 5).map { "test $it" }))

        // Once an answer counts, what the server may not have goes out again, and then it is over.
        facts.pass(900)
        VigilLiveCounters.count(VigilCounts.SNI_BLOCKED)
        client.run()
        assertTrue(events.isEmpty())
        assertEquals(listOf(3, 0, 1, 3), counted().take(4))
        assertEquals(0, state().getJSONObject("counters").getInt("sni_blocked"))
    }

    @Test
    fun `a changed wall clock is reported in the same heartbeat, and the filter is told`() {
        enroll(Kat.accepted("image search"))
        facts.wall += 86_400
        server.next += { VigilReply.NoAnswer("test") }
        client.run()
        val sent = server.heartbeats.first()
        assertEquals(listOf("CLOCK_TAMPER"), sent.events.map { it.getString("kind") })
        assertFalse(sent.body.getJSONObject("health_flags").getBoolean("clock_verified"))
        assertTrue(VigilRuntimeState.snapshot()!!.clockTampered)
    }

    @Test
    fun `each decision looks at the clock, and a heartbeat reports a change that was undone by then`() {
        enroll(Kat.accepted("image search"))
        assertFalse(VigilRuntimeState.snapshot()!!.clockTampered)
        val before = VigilRuntimeState.snapshot()!!.trustedNowUnixSecs
        facts.wall += 86_400
        val decision = VigilRuntimeState.snapshot()!!
        assertTrue(decision.clockTampered)
        assertEquals(before, decision.trustedNowUnixSecs)
        facts.wall -= 86_400
        client.run()
        assertEquals(listOf("CLOCK_TAMPER"), server.heartbeats.first().events.map { it.getString("kind") })
        assertFalse(VigilRuntimeState.snapshot()!!.clockTampered)
    }

    @Test
    fun `more events than fit in one heartbeat follow at once`() {
        enroll()
        repeat(VigilEventQueue.MAX_BATCH + 1) { events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        client.run()
        assertEquals(listOf(VigilEventQueue.MAX_BATCH, 1), server.heartbeats.map { it.events.size })
    }

    @Test
    fun `the server can ask for the next heartbeat sooner`() {
        enroll()
        server.next += { server.heartbeatAnswer { put("next_heartbeat_sec", 60) } }
        assertEquals(60L, client.run())
        facts.pass(60)
        server.next += { server.heartbeatAnswer { put("next_heartbeat_sec", 86_400) } }
        assertEquals(900L, client.run())
    }

    // What this phone cannot do any more

    @Test
    fun `it sends nothing if the number cannot be saved`() {
        enroll()
        val before = file.readText()
        // The file that would replace the state cannot be written.
        assertTrue(File(file.path + ".next").mkdir())
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(server.received.isEmpty())
        assertEquals(before, file.readText())
        assertEquals(listOf("FIREWALL_RULE_TAMPER"), kinds())
    }

    @Test
    fun `state that cannot be read is reported, and it does not enroll again`() {
        enroll()
        file.writeText("{\"offline_secret_b64\":\"c2VjcmV0")
        val damaged = file.readText()
        restart()
        client.enforceStored()
        assertNull(VigilRuntimeState.snapshot())
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(server.received.isEmpty())
        assertEquals(damaged, file.readText())
        val event = events.nextBatch().events.single()
        assertFalse(event.detail.contains("c2VjcmV0"))
    }

    @Test
    fun `without its key it sends nothing and makes no new one`() {
        enroll()
        key.gone = true
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(server.received.isEmpty())
        assertEquals(key.publicKey, state().getString("device_pk_b64"))
        assertEquals(1, kinds().size)
    }

    @Test
    fun `a signature by another key never leaves the device`() {
        enroll()
        val changed = state().put("device_pk_b64", TestKey().publicKey)
        file.writeText(changed.toString())
        restart()
        client.run()
        assertTrue(server.received.isEmpty())
    }

    @Test
    fun `health that was not measured is unknown and never good`() {
        fun flags(tunnel: Boolean?, locked: Boolean?, policy: Boolean, dns: Boolean? = null) =
            VigilMeasuredHealth(tunnel, locked, null, dns).toFlags(policy)
        for (tunnel in listOf(true, false, null)) {
            for (locked in listOf(true, false, null)) {
                for (policy in listOf(true, false)) {
                    val flags = flags(tunnel, locked, policy)
                    val filters = flags.opt("network_filter_active")
                    assertEquals(tunnel == true && locked == true && policy, filters == true)
                    assertEquals(tunnel == false || locked == false || !policy, filters == false)
                    for (dns in listOf(true, false, null)) {
                        val answers = flags(tunnel, locked, policy, dns).opt("dns_proxy_active")
                        assertEquals(tunnel == true && policy && dns == true, answers == true)
                        assertEquals(tunnel == false || !policy || (tunnel == true && dns == false), answers == false)
                    }
                    assertFalse(flags.has("device_owner_or_mdm_active"))
                }
            }
        }
    }

    @Test
    fun `Rust knows every kind of event that the app reports`() {
        enroll()
        val kinds = File(System.getProperty("vigil.sources")!!).walk().filter { it.isFile }
            .flatMap { Regex("\"([A-Z]+_[A-Z_]+)\"").findAll(it.readText()) }
            .map { it.groupValues[1] }
            .filterNot { it in setOf("HIGH_TAMPER", "CRITICAL_DEADMAN", "BYPASS_") || it.startsWith("TIER_") }
            .toSet()
        assertTrue("SAFE_MODE_BOOT" in kinds)
        kinds.forEach { events.add(it, "HIGH_TAMPER", "test") }
        client.run()
        assertEquals(kinds, server.heartbeats.first().events.map { it.getString("kind") }.toSet())
    }
}
