// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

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
            VigilUsage(VigilStateStore(File(folder.root, "usage.json")), TestUsageSource(facts), events) { },
            journalIn(folder.root, key, events),
            noAppBlocks(folder.root, events),
            TestPhoneRelease(),
        ) { }
    }

    private fun state() = JSONObject(file.readText())

    private fun uses() = state().getJSONObject("grant_uses")

    /** Hand out these grants with the next heartbeat. */
    private fun give(vararg grants: Any) {
        server.grants = grants.toList()
        client.run()
    }

    private fun actionFor(domain: String): String? =
        decisions.dns(VigilRuntimeState.snapshot()!!, dnsQuery(domain))?.getString("action")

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

    // Whether a grant for one use was used

    /** What the last heartbeat said about it, as text, or `null` if it said nothing. */
    private fun reportedUses(): String? = server.heartbeats.last().body.opt("one_use_grants")?.toString()

    private fun beat(secs: Long = 900) {
        facts.pass(secs)
        client.run()
    }

    private fun useProblems() = server.heartbeats.flatMap { it.events }
        .filter { it.getString("kind") == "FIREWALL_RULE_TAMPER" }
        .map { it.getJSONObject("metadata").getString("detail") }
        .filter { "approval" in it }

    /** Runs [then] while the state cannot be saved, because a folder is where the next one would be written. */
    private fun withoutSaving(then: () -> Unit) {
        val next = File(file.path + ".next").apply { mkdirs() }
        File(next, "in the way").writeText("")
        then()
        next.deleteRecursively()
    }

    @Test
    fun `the server hears whether a grant for one use was used, and nothing else about it`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true), ally.grant("grt_many", domain = "many.test"))
        beat()
        assertEquals("{\"grt_1\":null}", reportedUses())
        assertEquals("allow", actionFor("denied.test"))
        beat()
        assertEquals("{\"grt_1\":${uses().getLong("grt_1")}}", reportedUses())
        // Also once the use is over, after a restart, and when the server does not hand it out any more.
        server.grants = emptyList()
        facts.pass(3_600)
        restart()
        client.run()
        beat()
        assertEquals("{\"grt_1\":${uses().getLong("grt_1")}}", reportedUses())
        assertTrue(server.heartbeats.flatMap { it.events }.isEmpty())
    }

    @Test
    fun `a grant is named until a heartbeat after its end was accepted`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true, secs = 1_000))
        beat()
        assertEquals("{\"grt_1\":null}", reportedUses())
        server.grants = emptyList()
        server.next += { VigilReply.NoAnswer("test") }
        beat()
        restart()
        val before = server.heartbeats.size
        client.run()
        assertFalse("a client that started asks first what the server reads", server.heartbeats[before].body.has("one_use_grants"))
        assertEquals("{\"grt_1\":null}", reportedUses())
        assertTrue(state().getJSONObject("use_reports").getJSONObject("grants").isEmpty)
        beat()
        assertNull(reportedUses())
    }

    @Test
    fun `a server that does not read uses is not told, also when it replaced one that does`() {
        give(ally.grant("grt_1", singleUse = true))
        repeat(2) { beat() }
        assertTrue(server.heartbeats.none { it.body.has("one_use_grants") })
        server.readsGrantUses = true
        repeat(2) { beat() }
        assertEquals("{\"grt_1\":null}", reportedUses())
        server.readsGrantUses = false
        beat()
        val refused = server.heartbeats.size
        repeat(3) {
            facts.pass(900)
            assertEquals("the server took it", 900L, client.run())
        }
        val after = server.heartbeats.drop(refused)
        assertEquals(3, after.size)
        assertTrue(after.none { it.body.has("one_use_grants") })
    }

    @Test
    fun `an answer without the word stops the reports, without a refused heartbeat`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true))
        beat()
        server.next += {
            server.readsGrantUses = false
            server.heartbeatAnswer()
        }
        repeat(2) { beat() }
        assertNull(reportedUses())
    }

    @Test
    fun `a use that cannot be saved is unknown and not unused, and is reported once`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true), ally.grant("grt_2", singleUse = true, domain = "other.test"))
        withoutSaving { repeat(3) { assertEquals("block", actionFor("denied.test")) } }
        repeat(2) { beat() }
        assertEquals("{\"grt_2\":null}", reportedUses())
        assertEquals(1, useProblems().size)
        assertFalse("denied.test" in useProblems().single() || "grt_1" in useProblems().single())
        // Nor after a restart.
        restart()
        repeat(2) { beat() }
        assertEquals("{\"grt_2\":null}", reportedUses())
        assertEquals("allow", actionFor("denied.test"))
        beat()
        val said = JSONObject(reportedUses()!!)
        assertEquals(uses().getLong("grt_1"), said.getLong("grt_1"))
        assertTrue(said.isNull("grt_2"))
    }

    @Test
    fun `a use that is refused because of the clock is unused, and no problem of the app`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true))
        facts.wall += 86_400
        assertEquals("block", actionFor("denied.test"))
        facts.wall -= 86_400
        repeat(2) { beat() }
        assertEquals("{\"grt_1\":null}", reportedUses())
        assertTrue(useProblems().isEmpty())
    }

    @Test
    fun `after an update, a grant that began before is unknown until it is used`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true))
        val old = state()
        old.remove("use_reports")
        file.writeText(old.toString())
        restart()
        server.grants += ally.grant("grt_later", singleUse = true, domain = "other.test", beginsAt = facts.wall + 5_000)
        repeat(2) { beat() }
        assertEquals("{\"grt_later\":null}", reportedUses())
        assertTrue(useProblems().isEmpty())
        assertEquals("allow", actionFor("denied.test"))
        beat()
        assertEquals(uses().getLong("grt_1"), JSONObject(reportedUses()!!).getLong("grt_1"))
    }

    @Test
    fun `a list of reports that cannot be read is reported, and a grant from before is named only once it is used`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true), ally.grant("grt_unused", singleUse = true, domain = "other.test"))
        assertEquals("allow", actionFor("denied.test"))
        for (unreadable in listOf<Any>("none", JSONObject().put("grants", "soon"))) {
            facts.pass(200)
            file.writeText(state().put("use_reports", unreadable).toString())
            restart()
            server.received.clear()
            client.run()
            beat(60)
            assertEquals("{\"grt_1\":${uses().getLong("grt_1")}}", reportedUses())
            assertEquals(1, useProblems().size)
        }
    }

    @Test
    fun `uses that cannot be read are reported once and never as unused`() {
        server.readsGrantUses = true
        give(ally.grant("grt_1", singleUse = true))
        assertEquals("allow", actionFor("denied.test"))
        file.writeText(state().put("grant_uses", "none").toString())
        restart()
        server.received.clear()
        repeat(3) { beat() }
        assertTrue(server.heartbeats.none { it.body.has("one_use_grants") })
        assertEquals(1, server.heartbeats.flatMap { it.events }.map { it.getString("event_id") to it.getJSONObject("metadata").getString("detail") }
            .distinct().count { "approval" in it.second })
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
        repeat(3) { decisions.dns(VigilRuntimeState.snapshot()!!, dnsQuery("name$it.test")) }
        assertEquals(3, findings.size)
        assertEquals("blocklist_missing", findings.toSet().single().reason)
    }
}
