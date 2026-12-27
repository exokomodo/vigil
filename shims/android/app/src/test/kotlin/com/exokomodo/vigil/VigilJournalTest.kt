// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.json.JSONObject
import org.junit.After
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

/** The journal, in the client and alone, with the real Rust library. */
class VigilJournalTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val phone = TestUsageSource(facts)
    private val file by lazy { File(folder.root, "journal.json") }
    private val settings = VigilProvisioningExtras("https://vigil.example.test", "token", Kat.moderatorPk, "TIER_2_HARDENED")
    private lateinit var client: VigilDeviceClient

    @Before
    fun startTheApp() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        server.usageVersion = 2
        restart()
        client.run()
        facts.pass(900)
        server.received.clear()
        server.journals.clear()
    }

    @After
    fun forget() = VigilRuntimeState.clear()

    private fun restart(maxBytes: Long = VigilJournal.MAX_BYTES) {
        VigilRuntimeState.clear()
        client = VigilDeviceClient(
            { settings },
            VigilStateStore(File(folder.root, "device-state.json")),
            key,
            server,
            facts,
            events,
            VigilLists(folder.root, server, { it() }) { },
            VigilUsage(VigilStateStore(File(folder.root, "usage.json")), phone, events) { },
            VigilJournal(VigilStateStore(file), key, events, { }, maxBytes),
            noAppBlocks(folder.root, events),
            TestPhoneRelease(),
        ) { }
    }

    /** The entries on disk. The first line is not one. */
    private fun stored(): List<JSONObject> =
        JSONObject(file.readText()).getString("journal").trim().lines().drop(1).map(::JSONObject)

    private fun List<JSONObject>.types() = map { it.getJSONObject("record").getString("type") }

    private fun List<JSONObject>.seqs() = map { it.getLong("seq") }

    private fun assertChained(entries: List<JSONObject>) {
        for ((before, after) in entries.zipWithNext()) {
            assertEquals(before.getLong("seq") + 1, after.getLong("seq"))
            assertEquals(before.getString("entry_hash"), after.getString("prev_hash"))
        }
    }

    private fun offline(times: Int, meanwhile: (Int) -> Unit = { }) = repeat(times) {
        meanwhile(it)
        server.next += { VigilReply.NotConnected("test") }
        client.run()
        facts.pass(300)
    }

    @Test
    fun `everything is on disk before the heartbeat goes out`() {
        events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        phone.open("org.game")
        facts.pass(60)
        var before = emptyList<JSONObject>()
        server.next += {
            before = stored()
            server.heartbeatAnswer()
        }
        client.run()
        assertEquals(listOf("tamper_event", "usage_sample", "heartbeat_tick"), before.types())
        val sent = server.heartbeats.first().events.single()
        assertTrue(before.first().getJSONObject("record").getJSONObject("event").similar(sent))
        val arrived = server.journals.first()
        assertEquals(before.size, arrived.size)
        assertTrue(before.zip(arrived).all { (kept, got) -> kept.similar(got) })
        assertTrue(stored().isEmpty())
    }

    @Test
    fun `what was recorded offline is sent in order once the server answers, also after a restart`() {
        offline(3) { events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        assertTrue(server.journals.isEmpty())
        restart()
        client.run()
        val sent = server.journals.flatten()
        assertChained(sent)
        val each = listOf("tamper_event", "heartbeat_tick")
        // After a restart, a second heartbeat follows once the time is confirmed.
        assertEquals(each + each + each + "heartbeat_tick" + "heartbeat_tick", sent.types().filter { it != "usage_sample" })
        val details = sent.mapNotNull { it.getJSONObject("record").optJSONObject("event") }
            .map { it.getJSONObject("metadata").getString("detail") }
        assertEquals(listOf("test 0", "test 1", "test 2"), details)
        assertTrue(stored().isEmpty())
    }

    @Test
    fun `entries stay until the server says that it has them`() {
        val refusals = listOf(
            VigilReply.NotConnected("test"),
            VigilReply.NoAnswer("test"),
            VigilReply.Answer(500, ""),
            VigilReply.Answer(409, ""),
            VigilReply.Answer(200, "<"),
        )
        for (refusal in refusals) {
            server.journalAnswer = { refusal }
            assertEquals(900L, client.run())
            facts.pass(900)
        }
        val kept = stored().seqs()
        assertEquals(refusals.size, stored().types().count { it == "heartbeat_tick" })
        assertChained(stored())
        server.journalAnswer = { VigilReply.Answer(200, JSONObject().put("last_seq", kept[2]).toString()) }
        client.run()
        assertEquals(kept.drop(3), stored().seqs().take(kept.size - 3))
        assertChained(stored())
        assertTrue(events.isEmpty())
    }

    @Test
    fun `a heartbeat whose answer does not count sends no journal`() {
        server.next += { server.heartbeatAnswer(signedBy = TestKey()) }
        client.run()
        assertTrue(server.journals.isEmpty())
        assertTrue("heartbeat_tick" in stored().types())
    }

    @Test
    fun `usage that was never sent is merged above the limit, and nothing else is given up`() {
        restart(maxBytes = 1)
        phone.open("org.game")
        offline(5) { events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        val kept = stored()
        assertChained(kept)
        assertEquals(mapOf("tamper_event" to 5, "heartbeat_tick" to 5, "usage_sample" to 1), kept.types().groupingBy { it }.eachCount())
        client.run()
        assertChained(server.journals.flatten())
        assertTrue(stored().isEmpty())
    }

    @Test
    fun `a damaged journal is reported once, stays as it is, and stops no heartbeat`() {
        offline(1)
        val damaged = file.readText().replace("heartbeat_tick", "heartbeat_tock")
        for (text in listOf(damaged, "<")) {
            file.writeText(text)
            restart()
            server.received.clear()
            repeat(3) {
                client.run()
                facts.pass(900)
            }
            val reported = server.heartbeats.flatMap { it.events }.map { it.getJSONObject("metadata").getString("detail") }
            assertEquals(1, reported.count { it.startsWith("The journal of this phone cannot be used") })
            assertEquals(text, file.readText())
        }
        assertTrue(server.journals.isEmpty())
    }

    @Test
    fun `many events are written a part at a time, each once`() {
        repeat(120) { events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        var signed = 0
        val journal = VigilJournal(
            VigilStateStore(File(folder.root, "many.json")),
            object : VigilDeviceKey by key {
                override fun sign(message: ByteArray): ByteArray {
                    signed += 1
                    if (signed == 60) throw TestKill()
                    return key.sign(message)
                }
            },
            events,
            { },
        )
        val owner = VigilJournal.Owner(Kat.deviceId, key.publicKey)
        val write = { journal.write(owner, facts.wall, facts.monotonic, null, ::plain) }
        assertThrows(TestKill::class.java) { write() }
        assertEquals(70, events.unjournaled().size)
        write()
        assertEquals(121L, journal.nextUpload(owner)?.lastSeq)
    }

    private fun plain(event: VigilQueuedEvent) =
        JSONObject().put("event_id", event.id).put("ts", event.unixSecs).put("severity", event.severity)
            .put("kind", event.kind).put("metadata", JSONObject())

    @Test
    fun `a server without a journal gets a new one, unless it had entries of this one`() {
        offline(1)
        server.journalAnswer = { VigilReply.Answer(404, "") }
        client.run()
        // The enrollment sent the first entry, and the server took it.
        val kept = stored()
        assertTrue(kept.isNotEmpty())
        assertEquals(2L, kept.first().getLong("seq"))
        assertChained(kept)
    }

    @Test
    fun `a journal that cannot be saved keeps the events for the next time`() {
        val blocker = File(file.path + ".next").apply { mkdir() }
        events.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        offline(3)
        assertTrue(stored().isEmpty())
        // The second is the report, once.
        assertEquals(listOf("SAFE_MODE_BOOT", "FIREWALL_RULE_TAMPER"), events.unjournaled().map { it.kind })
        blocker.delete()
        offline(1)
        assertTrue(events.unjournaled().isEmpty())
        assertEquals(listOf("tamper_event", "tamper_event", "heartbeat_tick"), stored().types().filter { it != "usage_sample" })
    }

    @Test
    fun `an entry signed with another key is never stored`() {
        val journal = VigilJournal(VigilStateStore(File(folder.root, "other.json")), TestKey(), events, { })
        val owner = VigilJournal.Owner(Kat.deviceId, key.publicKey)
        journal.write(owner, facts.wall, facts.monotonic, null) { JSONObject() }
        assertFalse(File(folder.root, "other.json").exists())
        assertNull(journal.nextUpload(owner))
        assertNotNull(events.unjournaled().singleOrNull())
    }
}
