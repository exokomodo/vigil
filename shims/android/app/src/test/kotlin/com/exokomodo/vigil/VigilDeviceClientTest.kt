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
import org.junit.Assert.assertNotEquals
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
    private val key = TestKey()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private var settings: VigilProvisioningExtras? = VigilProvisioningExtras(
        serverUrl = "https://vigil.example.test",
        enrollmentToken = "token",
        moderatorPkB64 = Kat.moderatorPk,
        expectedTier = "TIER_2_HARDENED",
    )
    private val file by lazy { File(folder.root, "device-state.json") }
    private lateinit var client: VigilDeviceClient

    @Before
    fun startTheApp() {
        VigilRuntimeState.elapsedRealtimeMs = { facts.monotonic * 1_000L }
        VigilRuntimeState.clear()
        VigilLiveCounters.handOver { }
        restart()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        client = VigilDeviceClient({ settings }, VigilStateStore(file), key, server, facts, events) { }
    }

    private fun state() = JSONObject(file.readText())

    private fun kinds() = events.nextBatch().map { it.kind }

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

    // Policy

    @Test
    fun `it enforces the signed policy, also after a restart without a connection`() {
        enroll(Kat.accepted("image search"))
        assertEquals(7L, VigilRuntimeState.snapshot()?.version)
        restart()
        client.enforceStored()
        assertEquals(7L, VigilRuntimeState.snapshot()?.version)
        assertTrue(server.received.isEmpty())
        server.next += { VigilReply.NotConnected("test") }
        client.run()
        assertEquals(7L, VigilRuntimeState.snapshot()?.version)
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
            assertEquals(7L, VigilRuntimeState.snapshot()?.version)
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
        assertEquals(7L, VigilRuntimeState.snapshot()?.version)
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
        assertFalse("not measured, so left out", flags.has("dns_proxy_active"))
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
        val event = events.nextBatch().single()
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
        fun flags(tunnel: Boolean?, locked: Boolean?, policy: Boolean) =
            VigilMeasuredHealth(tunnel, locked, null).toFlags(policy)
        for (tunnel in listOf(true, false, null)) {
            for (locked in listOf(true, false, null)) {
                for (policy in listOf(true, false)) {
                    val flags = flags(tunnel, locked, policy)
                    val filters = flags.opt("network_filter_active")
                    assertEquals(tunnel == true && locked == true && policy, filters == true)
                    assertEquals(tunnel == false || locked == false || !policy, filters == false)
                    assertNotEquals(true, flags.opt("dns_proxy_active"))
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
