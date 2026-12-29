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

class VigilDeviceOwnerLocksTest {
    /** Stands in for Android. */
    private val inPlace = mutableSetOf<String>()
    private val setCalls = mutableListOf<String>()
    private val ignored = mutableSetOf<String>()
    private val refused = mutableSetOf<String>()
    private val reports = mutableListOf<String>()
    private lateinit var keeper: VigilLockKeeper

    @get:Rule
    val folder = TemporaryFolder()

    @Before
    fun restart() {
        keeper = VigilLockKeeper(VigilStateStore(File(folder.root, "locks.json")), { }) { reports += it }
    }

    private fun lock(name: String) = VigilLock(
        name,
        name.hashCode(),
        { name in inPlace },
        {
            setCalls += name
            if (name in refused) throw SecurityException("no")
            if (name !in ignored) inPlace += name
        },
    )

    private fun setMissing() = keeper.setMissing(listOf("vpn", "no_add_user", "no_add_private_profile").map(::lock))

    @Test
    fun `only a lock that is missing is set, and again if it goes missing`() {
        inPlace += "vpn"
        assertTrue(setMissing())
        assertEquals(listOf("no_add_user", "no_add_private_profile"), setCalls)
        setCalls.clear()
        assertTrue(setMissing())
        assertTrue(setCalls.isEmpty())
        inPlace -= "no_add_private_profile"
        assertTrue(reports.isEmpty())
        assertTrue(setMissing())
        assertEquals(listOf("no_add_private_profile"), setCalls)
        assertEquals(listOf("Device Owner locks were no longer in place: no_add_private_profile"), reports)
    }

    @Test
    fun `after a release each lock is lifted, and none is set again`() {
        assertTrue(setMissing())
        setCalls.clear()
        val locks = listOf("vpn", "no_add_user", "stuck").map { name ->
            VigilLock(name, 0, { name == "stuck" || name in inPlace }, { setCalls += name }, {
                if (name == "vpn") throw SecurityException("no")
                inPlace -= name
            })
        } + VigilLock("only_a_setting", 0, { true }, { })
        assertEquals(listOf("vpn", "stuck"), keeper.lift(locks))
        assertFalse("no_add_user" in inPlace)
        assertFalse(setMissing())
        assertTrue(setCalls.isEmpty())
        assertTrue(reports.isEmpty())
    }

    @Test
    fun `a lock that Android refuses is reported and does not stop the others`() {
        refused += "vpn"
        assertFalse(setMissing())
        assertEquals(setOf("no_add_user", "no_add_private_profile"), inPlace)
        assertEquals(listOf("Device Owner locks are not in place: vpn (SecurityException)"), reports)
    }

    @Test
    fun `a lock that Android ignores without an error is reported`() {
        ignored += "no_add_private_profile"
        assertFalse(setMissing())
        assertEquals(listOf("Device Owner locks are not in place: no_add_private_profile (not kept)"), reports)
    }

    @Test
    fun `a removed lock is reported after a restart, and one that an update brings is not`() {
        keeper.setMissing(listOf("vpn", "no_add_user").map(::lock))
        restart()
        inPlace -= "vpn"
        assertTrue(setMissing())
        assertEquals(listOf("Device Owner locks were no longer in place: vpn"), reports)
        restart()
        assertTrue(setMissing())
        assertEquals(1, reports.size)
    }

    @Test
    fun `a removed lock that cannot be set again is reported once as removed`() {
        assertTrue(setMissing())
        ignored += "vpn"
        inPlace -= "vpn"
        repeat(3) { assertFalse(setMissing()) }
        assertEquals(
            listOf("Device Owner locks were no longer in place: vpn", "Device Owner locks are not in place: vpn (not kept)"),
            reports,
        )
    }

    @Test
    fun `a failure is tried each time, and reported when it is new`() {
        ignored += "vpn"
        repeat(3) { assertFalse(setMissing()) }
        assertEquals(3, setCalls.count { it == "vpn" })
        assertEquals(1, reports.size)
        ignored += "no_add_user"
        inPlace -= "no_add_user"
        assertFalse(setMissing())
        val failures = { reports.filter { "are not in place" in it } }
        assertEquals(2, failures().size)
        ignored.clear()
        assertTrue(setMissing())
        ignored += "vpn"
        inPlace -= "vpn"
        assertFalse(setMissing())
        assertEquals(3, failures().size)
    }

    @Test
    fun `each lock is measured, and one that cannot be read hides no other`() {
        fun lock(text: Int, isInPlace: () -> Boolean) = VigilLock("lock", text, isInPlace, { error("nothing is set") })
        val fine = lock(1) { true }
        val unreadable = lock(2) { error("no answer") }
        val missing = lock(3) { false }
        assertEquals(true, VigilMeasuredLocks.of(listOf(fine)).areAllInPlace)
        assertEquals(null, VigilMeasuredLocks.of(listOf(fine, unreadable)).areAllInPlace)
        val all = VigilMeasuredLocks.of(listOf(fine, unreadable, missing))
        assertEquals(mapOf(1 to true, 2 to null, 3 to false), all.inPlace)
        assertEquals(false, all.areAllInPlace)
        assertEquals(false, VigilMeasuredLocks(false, emptyMap()).areAllInPlace)
    }

    @Test
    fun `a lock that cannot be read is set, and reported if it still cannot be read`() {
        var sets = 0
        val unreadable = VigilLock("vpn", 0, { error("no answer") }, { sets++ })
        assertFalse(keeper.setMissing(listOf(unreadable)))
        assertEquals(1, sets)
        assertEquals(listOf("Device Owner locks are not in place: vpn (IllegalStateException)"), reports)
    }
}
