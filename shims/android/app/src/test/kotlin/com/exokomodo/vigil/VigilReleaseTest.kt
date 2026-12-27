// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Which keys can release the phone, and what it makes of what the server hands over. */
class VigilReleaseTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val ally = TestAlly()
    private val second = TestAlly()
    private val stranger = TestAlly()
    private val file by lazy { File(folder.root, "device-state.json") }
    private val phone = TestPhoneRelease()
    private val apps = TestPhoneApps()
    private lateinit var blocks: VigilAppBlocks
    private val logged = mutableListOf<String>()
    private var settings = settings(second.publicKey)
    private lateinit var client: VigilDeviceClient

    private fun settings(holders: String, threshold: String = "2") = VigilProvisioningExtras(
        "https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED", holders, threshold,
    )

    @Before
    fun startTheApp() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        server.enrolledModeratorPk = ally.publicKey
        restart()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        val lists = VigilLists(folder.root, server, { it() }) { }
        val usage = VigilUsage(VigilStateStore(File(folder.root, "usage.json")), TestUsageSource(facts), events) { }
        blocks = VigilAppBlocks(VigilStateStore(File(folder.root, "blocked-apps.json")), apps, { false }, events) { }
        client = VigilDeviceClient(
            { settings }, VigilStateStore(file), key, server, facts, events, lists, usage,
            journalIn(folder.root, key, events), blocks, phone,
        ) { logged += it }
    }

    private fun enroll() {
        client.run()
        server.received.clear()
        server.releaseRequests.clear()
        logged.clear()
        facts.pass(900)
    }

    private fun holders() = JSONObject(file.readText()).getJSONObject("holders")

    private fun keys() = holders().getJSONArray("holders").toList()

    private fun runs(times: Int = 1) = repeat(times) {
        client.run()
        facts.pass(900)
    }

    /** The reasons that the server was told. */
    private fun refusals() = server.heartbeats.flatMap { it.events }
        .filter { it.getString("kind") == "POLICY_ROLLBACK_ATTEMPT" }
        .map { it.getJSONObject("metadata").getString("reason") }

    private fun releaseCounted() = phone.done.isNotEmpty() || client.isReleased()

    // Pinning

    @Test
    fun `it pins the holders and the threshold of the code, and tells the server`() {
        val third = TestAlly()
        settings = settings("${second.publicKey}, ${third.publicKey}", "3")
        client.run()
        val all = listOf(ally, second, third).map { it.publicKey }
        assertEquals(all, keys())
        assertEquals(3, holders().getInt("threshold"))
        val asked = server.releaseRequests.single()
        assertEquals(all, asked.body.getJSONArray("holders").toList())
        assertEquals(setOf("X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"), asked.headers.keys)
    }

    @Test
    fun `holders that Rust refuses stop the enrollment before anything is sent`() {
        val refused = listOf(
            settings("no key"),
            settings(ally.publicKey),
            settings("${second.publicKey},${second.publicKey}"),
            settings(second.publicKey, "1"),
            settings(second.publicKey, "3"),
            settings(second.publicKey, "many"),
            settings(second.publicKey, ""),
        )
        for (code in refused) {
            settings = code
            client.run()
            assertTrue(server.received.isEmpty())
            assertFalse(file.exists())
        }
    }

    @Test
    fun `another code is told from the same one`() {
        val pinned = settings(second.publicKey)
        assertTrue(pinned.pinsTheSameAs(settings(" ${second.publicKey} ")))
        assertFalse(pinned.pinsTheSameAs(settings("")))
        assertFalse(pinned.pinsTheSameAs(settings("${second.publicKey},${stranger.publicKey}")))
        assertFalse(pinned.pinsTheSameAs(settings(second.publicKey, "3")))
        assertFalse(pinned.pinsTheSameAs(pinned.copy(moderatorPkB64 = stranger.publicKey)))
        assertFalse(pinned.pinsTheSameAs(pinned.copy(serverUrl = "https://other.example.test")))
        assertTrue(pinned.pinsTheSameAs(pinned.copy(enrollmentToken = "other")))
    }

    // Releases

    @Test
    fun `it accepts no other release, and reports each once, also after a restart`() {
        enroll()
        val good = ally.release(second)
        val twice = ally.release(ally)
        val renamed = ally.release(ally).apply {
            val other = good.getJSONArray("signatures").getJSONObject(1).getString("moderator_key_id")
            getJSONArray("signatures").getJSONObject(1).put("moderator_key_id", other)
        }
        val changed = JSONObject(good.toString())
            .put("payload_jcs", ally.release(second, secs = 86_401).getString("payload_jcs"))
        val refused = listOf(
            ally.release(),
            twice,
            renamed,
            ally.release(stranger),
            stranger.release(TestAlly(), id = "rel_strangers"),
            ally.release(second, stranger),
            changed,
            ally.release(second, deviceId = "dev_other"),
            ally.release(second, threshold = 1),
            ally.release(second, threshold = 3),
            ally.release(second, holdersVersion = 2),
            ally.release(second, secs = 15 * 86_400),
            JSONObject().put("payload_jcs", good.getString("payload_jcs")),
            "nothing",
        )
        for ((place, release) in refused.withIndex()) {
            server.releaseAnswer = { server.releaseOffer(release) }
            runs(2)
            restart()
            runs()
            assertEquals("case $place", place + 1, refusals().size)
        }
        assertEquals(setOf("release_not_applied"), refusals().toSet())
        assertFalse(releaseCounted())
        assertTrue(phone.deviceOwner)
        assertTrue(server.reports.isEmpty())

        // The same phone takes the right one, so the refusals above were not for another reason.
        server.releaseAnswer = { server.releaseOffer(good) }
        runs()
        assertTrue(releaseCounted())
    }

    @Test
    fun `one that is early or over does not count and is no tampering`() {
        enroll()
        for (release in listOf(
            ally.release(second, beginsAt = Kat.now - 86_400, secs = 86_400),
            ally.release(second, beginsAt = Kat.now + 86_400),
        )) {
            server.releaseAnswer = { server.releaseOffer(release) }
            runs()
        }
        assertEquals(2, logged.count { it.startsWith("a release does not count: valid from") })
        assertFalse(releaseCounted())
        assertTrue(refusals().isEmpty())
    }

    @Test
    fun `setting the clock back does not bring back a release that is over`() {
        enroll()
        val release = ally.release(second, secs = 1_000)
        facts.pass(2_000)
        server.releaseAnswer = { server.releaseOffer() }
        runs()
        // Now the phone and the server both say that it is earlier.
        facts.wall = Kat.now + 10
        server.releaseAnswer = { server.releaseOffer(release) }
        runs()
        assertTrue(logged.any { it.startsWith("a release does not count: valid from") })
        assertFalse(releaseCounted())
    }

    @Test
    fun `nothing, an old server and no answer change nothing`() {
        enroll()
        val pinned = keys()
        for (reply in listOf(
            VigilReply.Answer(200, "{}"),
            VigilReply.Answer(200, "no JSON"),
            VigilReply.Answer(404, ""),
            VigilReply.Answer(500, ""),
            VigilReply.NoAnswer("test"),
            server.releaseOffer(),
        )) {
            server.releaseAnswer = { reply }
            assertNotNull(client.run())
            facts.pass(900)
        }
        assertEquals(6, server.heartbeats.size)
        assertEquals(pinned, keys())
        assertTrue(refusals().isEmpty())
        assertFalse(releaseCounted())
    }

    // Changes of the holders

    @Test
    fun `a phone with one holder gets others from that holder, and then waits 14 days for a release`() {
        settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        enroll()
        assertEquals(listOf(ally.publicKey), keys())
        // Another code changes nothing that is pinned.
        settings = settings(second.publicKey)
        server.releaseAnswer = { server.releaseOffer(ally.release(second)) }
        runs()
        assertEquals(listOf(ally.publicKey), keys())
        assertEquals(1, refusals().size)

        val change = ally.holderChange(listOf(ally, second), second)
        server.releaseAnswer = {
            val version = server.releaseRequests.last().body.getInt("version")
            server.releaseOffer(ally.release(second, holdersVersion = 2), change.takeIf { version == 1 })
        }
        runs()
        assertEquals(listOf(ally.publicKey, second.publicKey), keys())
        assertTrue(logged.any { "one key alone changed the key holders" in it })
        assertEquals(1, refusals().size)
        restart()
        runs()
        assertFalse(releaseCounted())

        facts.pass(14 * 86_400)
        val later = ally.release(second, holdersVersion = 2, beginsAt = facts.wall)
        server.releaseAnswer = { server.releaseOffer(later) }
        runs()
        assertTrue(releaseCounted())
    }

    @Test
    fun `the holders change only with enough signatures and never go back`() {
        enroll()
        val pinned = keys()
        val next = listOf(ally, stranger)
        val refused = listOf(
            ally.holderChange(next, stranger),
            ally.holderChange(next, second),
            ally.holderChange(next, second, stranger, version = 3),
            ally.holderChange(next, second, stranger, threshold = 1),
            ally.holderChange(listOf(ally), second),
        )
        for ((place, change) in refused.withIndex()) {
            server.releaseAnswer = { server.releaseOffer(change = change) }
            runs(2)
            assertEquals("case $place", pinned, keys())
            assertEquals(place + 1, refusals().size)
        }
        assertEquals(setOf("key_holder_change_not_applied"), refusals().toSet())

        // The former holders can no longer release it, and the same change does not count twice.
        val change = ally.holderChange(next, second, stranger)
        server.releaseAnswer = { server.releaseOffer(ally.release(second), change) }
        runs()
        assertEquals(next.map { it.publicKey }, keys())
        assertEquals(2, holders().getInt("version"))
        assertFalse(releaseCounted())
    }

    // The end

    private fun offerRelease() {
        server.releaseAnswer = { server.releaseOffer(ally.release(second)) }
    }

    private fun state() = JSONObject(file.readText())

    private fun finalReports() = server.reports.flatten().filter { it.getString("kind") == "CLEAN_UNENROLL" }

    /** Nothing of Vigil is left on the phone but the proof that it ended. */
    private fun assertEnded() {
        assertTrue(client.hasEnded())
        assertTrue(client.isEndReported())
        assertFalse(phone.deviceOwner)
        assertNull(VigilRuntimeState.policy())
        assertEquals("forget", phone.done.last())
        assertEquals(
            setOf("high_water_unix_ts", "confirmed_unix_ts", "device_id", "holders", "release", "ended", "end_reported"),
            state().keys().asSequence().toSet(),
        )
        val report = finalReports().map { it.toString() }.toSet().single().let(::JSONObject)
        assertEquals("INFO", report.getString("severity"))
        val metadata = report.getJSONObject("metadata")
        assertEquals("cosigned_release", metadata.getString("mechanism"))
        assertEquals("rel_test", metadata.getString("release_id"))
        assertEquals(2, metadata.length())
    }

    @Test
    fun `after a valid release the report goes out first, then everything ends, and the app stays quiet`() {
        apps.install("com.example.game")
        apps.setSuspended(listOf("com.example.game"), true)
        enroll()
        offerRelease()
        events.add("FIREWALL_RULE_TAMPER", "WARN", "earlier")
        server.reportAnswer = {
            assertTrue(phone.done.isEmpty())
            assertFalse(apps.isOpen("com.example.game"))
            server.reportAnswer = null
            VigilReply.NoAnswer("test")
        }
        phone.before = { if (it == "locks") assertTrue(apps.isOpen("com.example.game")) }
        assertNull(client.run())
        assertEquals(listOf("locks", "vpn", "forget"), phone.done)
        assertEnded()
        assertEquals("CLEAN_UNENROLL", server.reports.single().last().getString("kind"))

        // Also after a restart, nothing is asked, sent or enrolled.
        server.received.clear()
        server.releaseRequests.clear()
        repeat(2) {
            restart()
            assertNull(client.run())
        }
        assertTrue(server.received.isEmpty() && server.releaseRequests.isEmpty())
        assertEnded()
    }

    @Test
    fun `what waited goes out before the report, however much it is`() {
        enroll()
        server.next += { VigilReply.Answer(500, "") }
        repeat(VigilEventQueue.MAX_BATCH * 2) { events.add("FIREWALL_RULE_TAMPER", "WARN", "event $it") }
        offerRelease()
        // The release comes with the first answer that counts, and that heartbeat took one batch.
        runs()
        runs()
        assertEquals(listOf(VigilEventQueue.MAX_BATCH, 1), server.reports.map { it.size })
        assertEquals("CLEAN_UNENROLL", server.reports.last().single().getString("kind"))
        assertEnded()
    }

    @Test
    fun `without a server everything ends all the same, and the report goes out later`() {
        enroll()
        offerRelease()
        var asked = 0
        server.reportAnswer = {
            asked += 1
            VigilReply.NotConnected("test")
        }
        val before = facts.monotonic
        assertEquals(VigilDeviceClient.DEFAULT_INTERVAL_SECS, client.run())
        // Four tries with 1, 2 and 4 seconds between them, and one after the end.
        assertEquals(5, asked)
        assertEquals(7L, facts.monotonic - before)
        assertEquals(listOf("locks", "vpn"), phone.done)
        assertTrue(client.hasEnded())
        assertFalse(client.isEndReported())
        assertNull(VigilRuntimeState.policy())

        restart()
        assertTrue(client.hasEnded())
        assertEquals(VigilDeviceClient.DEFAULT_INTERVAL_SECS, client.run())
        assertEquals(listOf("locks", "vpn"), phone.done)
        server.reportAnswer = null
        assertNull(client.run())
        assertEnded()
    }

    @Test
    fun `a report whose answer was lost counts once the server says that the device is released`() {
        enroll()
        offerRelease()
        // Another refusal is no confirmation.
        server.reportAnswer = { VigilReply.Answer(403, "{\"error\":\"unknown device\"}") }
        client.run()
        assertFalse(client.isEndReported())
        server.reportAnswer = {
            server.reportAnswer = null
            server.send("", "/api/v1/events", emptyMap(), lastReport())
            VigilReply.NoAnswer("test")
        }
        client.run()
        assertTrue(server.unenrolled)
        assertFalse(client.isEndReported())
        assertNull(client.run())
        assertEnded()
    }

    @Test
    fun `a report that the server does not count is not sent again, and the key and the state stay`() {
        enroll()
        offerRelease()
        server.reportAnswer = { VigilReply.Answer(500, "{\"release_counted\":false}") }
        assertNotNull(client.run())
        assertFalse(client.isEndNotCounted())

        var asked = 0
        server.reportAnswer = {
            asked += 1
            VigilReply.Answer(200, "{\"release_counted\":false}")
        }
        repeat(2) {
            assertNull(client.run())
            assertTrue(client.hasEnded())
            assertTrue(client.isEndNotCounted())
            assertFalse(client.isEndReported())
            assertFalse(phone.deviceOwner)
            assertEquals(listOf("locks", "vpn"), phone.done)
            assertTrue(state().has("server_url"))
            restart()
        }
        assertEquals(1, asked)
        assertEquals(1, logged.count { it == "the server did not count the release; the ally has to be told" })
    }

    @Test
    fun `a report counts if the server says so, or says nothing about it`() {
        for (answer in listOf("{\"release_counted\":true}", "{\"ingested\":1}", "no JSON")) {
            file.delete()
            phone.done.clear()
            phone.deviceOwner = true
            server.releaseAnswer = { server.releaseOffer() }
            facts.wall = Kat.now
            restart()
            enroll()
            offerRelease()
            server.reportAnswer = { VigilReply.Answer(200, answer) }
            repeat(2) {
                assertNull(answer, client.run())
                assertTrue(answer, client.isEndReported())
                assertFalse(answer, client.isEndNotCounted())
                assertEquals("forget", phone.done.last())
                restart()
            }
        }
    }

    /** The final report as the phone sends it. */
    private fun lastReport(): ByteArray {
        val release = state().getJSONObject("release")
        val metadata = JSONObject().put("mechanism", "cosigned_release").put("release_id", release.getString("release_id"))
        val event = JSONObject().put("event_id", release.getString("event_id")).put("kind", "CLEAN_UNENROLL")
            .put("severity", "INFO").put("ts", release.getLong("accepted_at")).put("metadata", metadata)
        return JSONObject().put("events", JSONArray(listOf(event))).toString().toByteArray()
    }

    @Test
    fun `the end goes on after the app was killed at any step`() {
        for (step in listOf("report", "locks", "vpn", "forget")) {
            file.delete()
            phone.done.clear()
            phone.deviceOwner = true
            phone.before = {}
            server.reports.clear()
            server.unenrolled = false
            facts.wall = Kat.now
            server.releaseAnswer = { server.releaseOffer() }
            restart()
            enroll()
            offerRelease()
            if (step == "report") {
                server.reportAnswer = {
                    server.reportAnswer = null
                    throw TestKill()
                }
            } else {
                phone.before = { if (it == step) throw TestKill() }
            }
            assertThrows(TestKill::class.java) { client.run() }
            phone.before = {}
            restart()
            assertTrue(step, client.isReleased())
            assertNull(step, client.run())
            assertEnded()
        }
    }

    @Test
    fun `it stays Device Owner and tries again if the VPN lock or the apps cannot be opened`() {
        enroll()
        offerRelease()
        phone.before = { if (it == "locks") throw IllegalStateException("the VPN lock is still in place") }
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(phone.deviceOwner)
        assertTrue(client.isReleased())
        assertFalse(client.hasEnded())
        phone.before = {}
        apps.givesSuspended = false
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(phone.deviceOwner)
        apps.givesSuspended = true
        assertNull(client.run())
        assertEnded()
    }

    @Test
    fun `a saved release is checked again, and a changed one ends nothing`() {
        enroll()
        offerRelease()
        phone.before = { throw TestKill() }
        assertThrows(TestKill::class.java) { client.run() }
        phone.before = {}
        val saved = state()
        server.releaseAnswer = { server.releaseOffer() }
        val changes = listOf<(JSONObject) -> Unit>(
            { it.put("release", JSONObject()) },
            { it.getJSONObject("release").put("envelope", ally.release()) },
            { it.getJSONObject("release").put("envelope", ally.release(stranger)) },
            { it.getJSONObject("release").put("accepted_at", Kat.now + 30 * 86_400) },
            { it.put("device_id", "dev_other") },
            { it.remove("release") },
        )
        for ((place, change) in changes.withIndex()) {
            val changed = JSONObject(saved.toString()).also(change).put("ended", true)
            file.writeText(changed.toString())
            restart()
            assertFalse("case $place", client.isReleased())
            assertFalse(client.hasEnded())
            client.run()
            assertTrue(phone.deviceOwner)
            assertTrue(phone.done.isEmpty())
        }
        file.writeText("damaged")
        restart()
        assertFalse(client.isReleased())
        client.run()
        assertTrue(phone.deviceOwner)

        file.writeText(saved.toString())
        restart()
        assertTrue(client.isReleased())
        assertNull(client.run())
        assertEnded()
    }

    @Test
    fun `neither the server alone nor a pause ends anything`() {
        enroll()
        server.reportAnswer = { VigilReply.Answer(403, "device is unenrolled") }
        for (status in listOf(401, 403, 404, 410)) {
            server.next += { VigilReply.Answer(status, "device is unenrolled") }
            runs()
        }
        server.grants = listOf(
            ally.grant("grt_pause", scope = "pause_filtering", domain = null, beginsAt = facts.wall),
            ally.grant("grt_release", scope = "unenroll", domain = null, beginsAt = facts.wall),
        )
        runs(2)
        assertFalse(client.isReleased())
        assertFalse(client.hasEnded())
        assertTrue(phone.deviceOwner)
        assertTrue(phone.done.isEmpty())
        assertTrue(server.reports.isEmpty())
    }
}
