// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** From the number that Android gives to the events that wait for the server, with the real `vigil-ffi`. */
class VigilOtherProfilesTest {
    @get:Rule
    val folder = TemporaryFolder()

    private var now = 1_000L
    private val events = VigilEventQueue(TestPreferences()) { now }
    private val file by lazy { File(folder.root, "other-profiles.json") }

    /** What Android says. `null` stands for a call that throws. */
    private var count: Int? = 0
    private lateinit var profiles: VigilOtherProfiles

    @Before
    fun restart() {
        profiles = VigilOtherProfiles(
            VigilStateStore(file),
            { count ?: throw SecurityException("no") },
            events,
        ) { }
    }

    private fun check(vararg counts: Int?) = counts.forEach {
        count = it
        now += 300
        profiles.check()
    }

    /** The numbers in the events so far, with `null` where the number is missing. */
    private fun reported(): List<Int?> = events.nextBatch().events.map { event ->
        assertEquals("OTHER_PROFILE_FOUND", event.kind)
        assertEquals("HIGH_TAMPER", event.severity)
        val number = event.metadata?.opt("other_profiles") as Int?
        assertEquals(number == null, event.detail.contains("could not be checked"))
        assertTrue(event.metadata!!.keySet().all { it == "other_profiles" })
        number
    }

    @Test
    fun `those at the first check and each later rise are reported`() {
        check(1, 1, 2, 1, 2)
        assertEquals(listOf(1, 2, 2), reported())
    }

    @Test
    fun `nothing is reported without any`() {
        check(0, 0)
        assertTrue(reported().isEmpty())
    }

    @Test
    fun `one failure is let pass, and more are reported once and never as zero`() {
        check(0, null, 0)
        assertTrue(reported().isEmpty())
        check(null, null, null)
        assertEquals(listOf(null), reported())
        check(0, 1)
        assertEquals(listOf(null, 1), reported())
    }

    @Test
    fun `a restart neither repeats a report nor forgets a failure`() {
        check(1, null)
        restart()
        check(null)
        restart()
        check(null, 1)
        assertEquals(listOf(1, null), reported())
    }

    @Test
    fun `a report is in the queue even if the number cannot be saved, and is not repeated each time`() {
        val blocked = File(folder.root, "other-profiles.json.next").apply { mkdir() }
        check(1, 1)
        assertFalse(file.exists())
        assertEquals(listOf(1), reported())
        blocked.delete()
        restart()
        check(1)
        assertEquals(listOf(1, 1), reported())
        restart()
        check(1)
        assertEquals(listOf(1, 1), reported())
    }

    @Test
    fun `a damaged file leads to a new first check`() {
        check(1)
        file.writeText("not JSON")
        restart()
        check(1)
        assertEquals(listOf(1, 1), reported())
    }

    @Test
    fun `a file that Rust does not take is reported and replaced`() {
        file.writeText("{\"known\":\"x\"}")
        check(1, 1)
        assertEquals(listOf(null, 1), reported())
    }
}
