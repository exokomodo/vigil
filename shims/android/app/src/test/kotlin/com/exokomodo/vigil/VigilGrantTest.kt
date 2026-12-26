// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.ByteArrayOutputStream
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Grants, from the server to the decisions of the VPN service. */
class VigilGrantTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val ally = TestAlly()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val file by lazy { File(folder.root, "device-state.json") }
    private val errors = mutableListOf<String>()
    private val decisions = VigilDecisions(
        beginGrantUse = { client.beginGrantUse(it) },
        onError = { operation, message -> errors += "$operation $message" },
        onFinding = { events.add(it.kind, it.severity, it.reason) },
    )
    private lateinit var client: VigilDeviceClient

    @Before
    fun enroll() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        restart()
        server.enrolledModeratorPk = ally.publicKey
        server.policy = ally.policy(1, deny = "denied.test")
        server.initialPolicy = server.policy
        client.run()
        assertEquals(1L, VigilRuntimeState.policy()?.version)
        server.received.clear()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        val settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        client = VigilDeviceClient(
            { settings },
            VigilStateStore(file),
            key,
            server,
            facts,
            events,
            VigilLists(folder.root, server, { it() }) { },
        ) { }
    }

    private fun state() = JSONObject(file.readText())

    private fun uses() = state().getJSONObject("grant_uses")

    /** Hand out these grants with the next heartbeat. */
    private fun give(vararg grants: Any) {
        server.grants = grants.toList()
        client.run()
    }

    private fun query(domain: String): ByteArray {
        val packet = ByteArrayOutputStream()
        packet.write(byteArrayOf(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in domain.split('.')) {
            packet.write(label.length)
            packet.write(label.toByteArray())
        }
        packet.write(byteArrayOf(0, 0, 1, 0, 1))
        return packet.toByteArray()
    }

    private fun actionFor(domain: String): String? =
        decisions.dns(VigilRuntimeState.snapshot()!!, query(domain))?.getString("action")

    private fun refusals() = server.heartbeats.flatMap { it.events }
        .filter { it.getString("kind") == "POLICY_ROLLBACK_ATTEMPT" }
        .map { it.getJSONObject("metadata") }

    @Test
    fun `a grant is fetched with a signed request and opens its site until it ends`() {
        assertEquals("block", actionFor("denied.test"))
        give(ally.grant("grt_1", secs = 600))
        val asked = server.received.single { it.path == "/api/v1/grants/active" }
        assertEquals(setOf("X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"), asked.headers.keys)
        assertEquals("allow", actionFor("denied.test"))
        facts.pass(610)
        assertEquals("block", actionFor("denied.test"))
        assertTrue(refusals().isEmpty())
        assertTrue(errors.isEmpty())
    }

    @Test
    fun `a grant of another key, for a release or that was changed opens nothing, and the server learns which it was`() {
        val stranger = TestAlly()
        val changed = ally.grant("grt_changed", domain = "other.test")
            .apply { put("payload_jcs", getString("payload_jcs").replace("other", "denied")) }
        val refused = listOf(
            stranger.grant("grt_stranger"),
            ally.grant("grt_disguised", signedBy = stranger),
            ally.grant("grt_release", scope = "unenroll", domain = null),
            changed,
            "not a grant",
        )
        give(*refused.toTypedArray(), ally.grant("grt_good", domain = "good.test"))
        repeat(2) {
            assertEquals("block", actionFor("denied.test"))
            facts.pass(900)
            restart()
            client.run()
        }
        assertEquals(refused.size, refusals().size)
        assertTrue(refusals().all { it.getString("reason") == "grant_not_applied" && it.has("detail") })
        val digests = refusals().mapNotNull { it.stringOrNull("grant_payload_sha256") }
        assertEquals(4, digests.toSet().size)
    }

    @Test
    fun `one refused grant does not hold back the others`() {
        give(TestAlly().grant("grt_stranger"), ally.grant("grt_1"))
        assertEquals("allow", actionFor("denied.test"))
    }

    @Test
    fun `a grant for another device or one that is over opens nothing, and is no tampering`() {
        give(ally.grant("grt_other", deviceId = "dev_other"), ally.grant("grt_old", beginsAt = Kat.now - 900, secs = 600))
        assertEquals("block", actionFor("denied.test"))
        assertTrue(refusals().isEmpty())
    }

    @Test
    fun `a grant that has not begun opens nothing before that`() {
        give(ally.grant("grt_1", beginsAt = Kat.now + 600), ally.grant("grt_2", beginsAt = Kat.now + 600, singleUse = true))
        assertEquals("block", actionFor("denied.test"))
        assertTrue(uses().isEmpty)
        facts.pass(610)
        assertEquals("allow", actionFor("denied.test"))
        assertTrue(uses().isEmpty)
    }

    @Test
    fun `a single use begins when it is needed, is saved first, and works once`() {
        give(ally.grant("grt_1", singleUse = true))
        assertEquals("allow", actionFor("free.test"))
        assertTrue(uses().isEmpty)
        facts.pass(60)
        assertEquals("allow", actionFor("denied.test"))
        val endsAt = VigilRuntimeState.snapshot()!!.trustedNowUnixSecs + 3_600
        assertEquals(endsAt, uses().getLong("grt_1"))

        // Neither a restart nor the same grant again makes it longer.
        facts.pass(1_800)
        restart()
        client.enforceStored()
        assertEquals("block", actionFor("denied.test"))
        client.run()
        assertEquals("allow", actionFor("denied.test"))
        assertEquals(endsAt, uses().getLong("grt_1"))
        facts.pass(1_810)
        assertEquals("block", actionFor("denied.test"))
        client.run()
        assertEquals("block", actionFor("denied.test"))
        assertEquals(endsAt, uses().getLong("grt_1"))
        assertTrue(refusals().isEmpty())
    }

    @Test
    fun `a use that cannot be saved does not begin`() {
        give(ally.grant("grt_1", singleUse = true))
        // A folder with something in it is where the next state would be written.
        val next = File(file.path + ".next").apply { mkdirs() }
        File(next, "in the way").writeText("")
        assertEquals("block", actionFor("denied.test"))
        assertTrue(uses().isEmpty)
        next.deleteRecursively()
        assertEquals("allow", actionFor("denied.test"))
        assertEquals(1, uses().length())
    }

    @Test
    fun `no grant applies if the uses cannot be read, and the policy and the heartbeats go on`() {
        give(ally.grant("grt_1"), ally.grant("grt_2", singleUse = true))
        for (unreadable in listOf<Any?>(JSONObject().put("grt_2", "soon"), "none", null)) {
            val state = state()
            state.remove("grant_uses")
            file.writeText(state.putOpt("grant_uses", unreadable).toString())
            restart()
            server.received.clear()
            client.run()
            assertEquals("block", actionFor("denied.test"))
            assertEquals("allow", actionFor("free.test"))
            assertEquals(1, server.heartbeats.size)
            // Not replaced by an empty record, which would make a used grant look new.
            assertEquals(unreadable?.toString(), state().opt("grant_uses")?.toString())
        }
        assertTrue(errors.isEmpty())
    }

    @Test
    fun `no use begins while the clock counts as tampered with`() {
        give(ally.grant("grt_1", singleUse = true))
        facts.wall += 86_400
        assertEquals("block", actionFor("denied.test"))
        assertTrue(uses().isEmpty)
    }

    @Test
    fun `a use begins while a heartbeat has no answer, and the answer does not undo it`() {
        give(ally.grant("grt_1", singleUse = true))
        facts.pass(900)
        server.next += {
            assertEquals("allow", actionOnAnotherThread("denied.test"))
            server.heartbeatAnswer()
        }
        client.run()
        assertEquals(1, uses().length())
        assertEquals("allow", actionFor("denied.test"))
    }

    private fun actionOnAnotherThread(domain: String): String? {
        var action: String? = null
        Thread { action = actionFor(domain) }.apply { start() }.join(10_000)
        return action
    }

    @Test
    fun `without an answer about the grants those that run go on`() {
        give(ally.grant("grt_1"))
        for (failure in listOf(VigilReply.NoAnswer("test"), VigilReply.Answer(500, ""), VigilReply.Answer(200, "{}"))) {
            facts.pass(900)
            server.next += { server.heartbeatAnswer() }
            server.next += { failure }
            client.run()
            assertEquals("allow", actionFor("denied.test"))
        }
    }

    @Test
    fun `a pause opens sites, and heartbeats, events and counters go on`() {
        give(ally.grant("grt_pause", scope = "pause_filtering", domain = null, secs = 7_200))
        server.received.clear()
        repeat(3) {
            facts.pass(900)
            assertEquals("allow", actionFor("denied.test"))
            // A way around the filter stays blocked and is reported.
            val around = decisions.connection(VigilRuntimeState.snapshot()!!, ByteArray(0), "192.0.2.1", 853, false)
            assertEquals("block", around!!.getString("action"))
            events.add("VPN_LOCKDOWN_REVOKED", "HIGH_TAMPER", "test")
            assertEquals(900L, client.run())
        }
        val beats = server.heartbeats
        assertTrue(beats.size >= 3)
        assertEquals(beats.map { it.seq }, beats.map { it.seq }.sorted().distinct())
        val counted = beats.map { it.body.getJSONObject("counters_since_last") }
        assertEquals(3L, counted.sumOf { it.getLong(VigilCounts.DNS_QUERIES) })
        assertEquals(3L, counted.sumOf { it.getLong(VigilCounts.BYPASS_BLOCKED) })
        val kinds = beats.flatMap { it.events }.map { it.getString("kind") }
        assertEquals(3, kinds.count { it == "VPN_LOCKDOWN_REVOKED" })
        assertEquals(3, kinds.count { it.startsWith("BYPASS_") })
        assertTrue(beats.all { it.body.getJSONObject("health_flags").getBoolean("network_filter_active") })
    }

    @Test
    fun `without a decision the traffic is dropped and the error passed on`() {
        assertNull(decisions.dns(VigilRuntimeState.snapshot()!!, byteArrayOf(1)))
        assertTrue(errors.single().startsWith("DNS_QUERY"))
    }

    // Bounded reports

    @Test
    fun `repeats of a report are counted, and none is lost`() {
        val sent = mutableListOf<String>()
        val ends = ArrayDeque<() -> Unit>()
        val limiter = VigilReportLimiter<Unit, String>({ ends += it }) { _, key, count, last -> sent += "$key $count $last" }
        repeat(1_000) { limiter.report(Unit, "missing", "name $it") }
        limiter.report(Unit, "other", "once")
        assertEquals(listOf("missing 1 name 0", "other 1 once"), sent)
        repeat(2) { ends.removeFirst()() }
        assertEquals("missing 999 name 999", sent.last())
        assertEquals(3, sent.size)
        // The interval after a quiet one begins with a report at once.
        ends.removeFirst()()
        assertFalse(ends.isNotEmpty())
        limiter.report(Unit, "missing", "again")
        assertEquals("missing 1 again", sent.last())
    }

    @Test
    fun `names that a missing list blocks are one finding`() {
        server.policy = ally.policy(2, TestList("listed.test"))
        server.initialPolicy = server.policy
        file.delete()
        restart()
        client.run()
        val findings = mutableListOf<VigilFinding>()
        val decisions = VigilDecisions({ false }, { _, _ -> }, { findings += it })
        repeat(3) { decisions.dns(VigilRuntimeState.snapshot()!!, query("name$it.test")) }
        assertEquals(3, findings.size)
        assertEquals("blocklist_missing", findings.toSet().single().reason)
    }
}
