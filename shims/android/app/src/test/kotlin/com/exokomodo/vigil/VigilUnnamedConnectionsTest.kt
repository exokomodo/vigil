// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

private const val DAY_SECS = 24 * 3_600L

/** From the number of the relay to the events that wait for the server, with the real `vigil-ffi`. */
class VigilUnnamedConnectionsTest {
    @get:Rule
    val folder = TemporaryFolder()

    private var now: Long? = Kat.now
    private var waiting = VigilUnnamedCount()

    /** The queue takes equal events of one second for one. */
    private var wallSecs = 1_000L
    private val events = VigilEventQueue(TestPreferences()) { wallSecs }
    private val file by lazy { File(folder.root, "unnamed-connections.json") }
    private lateinit var unnamed: VigilUnnamedConnections

    @Before
    fun restart() {
        unnamed = VigilUnnamedConnections(
            VigilStateStore(file),
            { waiting.also { waiting = VigilUnnamedCount() } },
            { now },
            events,
        ) { }
    }

    private fun check(connections: Long, at: Long?) {
        // The three numbers must not get mixed up.
        waiting = VigilUnnamedCount(connections, 10 * connections, 100 * connections)
        now = at
        wallSecs += 300
        unnamed.check()
    }

    /** The metadata of the events so far. */
    private fun reported(): List<String> = events.nextBatch().events.map { event ->
        assertEquals("UNNAMED_CONNECTIONS", event.kind)
        assertEquals("INFO", event.severity)
        val numbers = event.metadata!!
        assertEquals(numbers.length() == 0, event.detail.contains("could not be counted"))
        assertTrue(numbers.keySet().all { it in setOf("connections", "udp", "unreadable", "days") })
        if (numbers.length() == 0) return@map "unknown"
        assertEquals(10 * numbers.getLong("connections"), numbers.getLong("udp"))
        assertEquals(100 * numbers.getLong("connections"), numbers.getLong("unreadable"))
        "${numbers.get("connections")} in ${numbers.get("days")}"
    }

    @Test
    fun `a day gives one number, also across a restart`() {
        check(2, Kat.now)
        restart()
        check(1, Kat.now + 600)
        assertEquals(emptyList<String>(), reported())
        check(4, Kat.now + DAY_SECS)
        check(9, Kat.now + DAY_SECS + 600)
        assertEquals(listOf("7 in 1"), reported())
    }

    @Test
    fun `a day without any is reported too`() {
        check(0, Kat.now)
        check(0, Kat.now + DAY_SECS)
        assertEquals(listOf("0 in 1"), reported())
    }

    @Test
    fun `without a trusted time nothing is lost`() {
        check(0, Kat.now)
        check(3, null)
        check(1, Kat.now + DAY_SECS)
        assertEquals(listOf("4 in 1"), reported())
    }

    @Test
    fun `a file that cannot be used makes the number unknown once, and a new count begins`() {
        for (damaged in listOf("not JSON", "{\"connections\":\"x\"}")) {
            file.writeText(damaged)
            restart()
            check(1, Kat.now)
            check(1, Kat.now)
        }
        assertEquals(listOf("unknown", "unknown"), reported())
        check(1, Kat.now + DAY_SECS)
        assertEquals("3 in 1", reported().last())
    }
}
