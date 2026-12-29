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

/** Time in apps, from Android's events to the heartbeats that the server gets. */
class VigilUsageTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val phone = TestUsageSource(facts)
    private val key = TestKey()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val file by lazy { File(folder.root, "usage.json") }
    private lateinit var client: VigilDeviceClient

    @Before
    fun startTheApp() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        restart()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        val settings = VigilProvisioningExtras("https://vigil.example.test", "token", Kat.moderatorPk, "TIER_2_HARDENED")
        client = VigilDeviceClient(
            { settings },
            VigilStateStore(File(folder.root, "device-state.json")),
            key,
            server,
            facts,
            events,
            VigilLists(folder.root, server, { it() }) { },
            VigilUsage(VigilStateStore(file), phone, events) { },
            journalIn(folder.root, key, events),
            noAppBlocks(folder.root, events),
            TestPhoneRelease(),
        ) { }
    }

    /** Have the app send what is due, and return the usage in its first heartbeat. */
    private fun heartbeat(): JSONObject? {
        val before = server.heartbeats.size
        client.run()
        return server.heartbeats[before].body.optJSONObject("usage")
    }

    private fun enroll() {
        server.usageVersion = 2
        heartbeat()
        facts.pass(60)
    }

    /** The time in this app that the server has by now: the highest total of each hour, whatever it answered. */
    private fun stored(app: String): Long =
        server.heartbeats.mapNotNull { it.body.optJSONObject("usage") }
            .flatMap { usage -> usage.getJSONArray("records").let { all -> (0 until all.length()).map(all::getJSONObject) } }
            .filter { it.getJSONObject("attributes").getString("vigil.app.id") == app }
            .groupBy({ it.getLong("start_unix_ts") }, { it.getLong("foreground_seconds") })
            .values.sumOf { it.max() }

    private fun secondsOf(usage: JSONObject?, app: String): Long {
        val records = usage!!.getJSONArray("records")
        return (0 until records.length()).map(records::getJSONObject)
            .filter { it.getJSONObject("attributes").getString("vigil.app.id") == app }
            .sumOf { it.getLong("foreground_seconds") }
    }

    private fun unreadIn(usage: JSONObject?): Long {
        val hours = usage!!.getJSONArray("hours")
        return (0 until hours.length()).sumOf { hours.getJSONObject(it).getLong("unread_seconds") }
    }

    private fun problems() = server.heartbeats.flatMap { it.events }
        .filter { it.getString("kind") == "USAGE_NOT_MEASURED" }
        .map { it.getJSONObject("metadata").getString("problem") + " " + it.getString("severity") }

    @Test
    fun `time in an app reaches a server that reads it`() {
        client.run()
        assertFalse(server.heartbeats.last().body.has("usage"))
        server.usageVersion = 2
        heartbeat()
        phone.open("org.example.reader")
        facts.pass(300)
        phone.close("org.example.reader")
        phone.open("com.bitwarden.app")
        facts.pass(60)
        val usage = heartbeat()
        assertEquals(300L, secondsOf(usage, "org.example.reader"))
        assertEquals(60L, secondsOf(usage, "vigil.sensitive"))
        assertFalse(usage.toString().contains("bitwarden"))
        assertTrue(problems().isEmpty())
    }

    @Test
    fun `what no answer confirmed is sent again after a restart and never twice as much`() {
        enroll()
        phone.open("org.example.reader")
        facts.pass(300)
        server.next += { VigilReply.NoAnswer("test") }
        client.run()
        assertEquals(300L, stored("org.example.reader"))
        restart()
        facts.pass(60)
        // The server may be another one now, so the first heartbeat only asks. The next one follows at once.
        assertNull(heartbeat())
        assertEquals(360L, stored("org.example.reader"))

        // A time from before the request does not count as an answer.
        facts.pass(60)
        server.next += { server.heartbeatAnswer(unixSecs = facts.wall - 5_000) }
        heartbeat()
        assertEquals(420L, stored("org.example.reader"))
        facts.pass(4_000)
        heartbeat()
        heartbeat()
        assertEquals(4_420L, stored("org.example.reader"))
    }

    @Test
    fun `without usage access the time is unknown and the ally is told`() {
        phone.access = false
        enroll()
        phone.open("org.example.secret")
        facts.pass(300)
        val usage = heartbeat()
        assertEquals(0, usage!!.getJSONArray("records").length())
        assertTrue(unreadIn(usage) >= 300)
        assertEquals(listOf("access_missing WARN"), problems())

        phone.access = true
        facts.pass(60)
        assertFalse(heartbeat().toString().contains("secret"))
        phone.access = false
        facts.pass(60)
        heartbeat()
        assertEquals(listOf("access_missing WARN", "access_removed HIGH_TAMPER"), problems())
    }

    @Test
    fun `a damaged file is reported and heartbeats go on`() {
        for (damage in listOf("{", "{\"last\":\"text\"}")) {
            enroll()
            file.writeText(damage)
            facts.pass(60)
            heartbeat()
            phone.open("org.example.reader")
            facts.pass(60)
            assertEquals(60L, secondsOf(heartbeat(), "org.example.reader"))
            facts.pass(4_000)
        }
        assertEquals(List(2) { "record_lost HIGH_TAMPER" }, problems())
    }

    @Test
    fun `a phone that fails to answer does not stop the heartbeat`() {
        val broken = object : VigilUsageSource by phone {
            override fun bootCount(): Int = throw IllegalStateException("org.example.secret")
        }
        val usage = VigilUsage(VigilStateStore(file), broken, events) { }
        repeat(2) { assertNull(usage.collect(facts.wall, true)) }
        usage.settle(null)
        val waiting = events.nextBatch().events
        assertEquals(listOf("USAGE_NOT_MEASURED"), waiting.map { it.kind })
        assertFalse(waiting.single().detail.contains("secret"))
    }

    @Test
    fun `a report is in the queue even if the state cannot be saved`() {
        phone.access = false
        val later = File(folder.root, "later")
        val usage = VigilUsage(VigilStateStore(File(later, "usage.json")), phone, events) { }
        fun waiting() = events.nextBatch().events.map { it.metadata?.getString("problem") }
        assertNull(usage.collect(facts.wall, true))
        assertEquals(listOf("access_missing", "not_readable"), waiting())

        assertTrue(later.mkdir())
        facts.pass(60)
        usage.collect(facts.wall, true)
        usage.settle(JSONObject().put("acknowledged", true).put("usage_schema_version", 2))
        facts.pass(60)
        assertEquals(60L, unreadIn(usage.collect(facts.wall, true)))
        assertEquals(listOf("access_missing", "not_readable", "access_missing"), waiting())
    }
}
