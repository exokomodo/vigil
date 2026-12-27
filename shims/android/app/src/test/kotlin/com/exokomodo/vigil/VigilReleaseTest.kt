// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
        client = VigilDeviceClient(
            { settings }, VigilStateStore(file), key, server, facts, events, lists, usage, noAppBlocks(folder.root, events),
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

    private fun releaseCounted() = logged.any { it.startsWith("enough key holders signed") }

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
    fun `it accepts what two pinned holders signed`() {
        enroll()
        server.releaseAnswer = { server.releaseOffer(ally.release(second)) }
        runs()
        assertTrue(releaseCounted())
        assertTrue(refusals().isEmpty())
        // It goes on as before, and does not tell the server that it was released.
        runs()
        assertEquals(2, server.heartbeats.size)
        assertTrue(server.heartbeats.flatMap { it.events }.none { it.getString("kind") == "CLEAN_UNENROLL" })
    }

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
}
