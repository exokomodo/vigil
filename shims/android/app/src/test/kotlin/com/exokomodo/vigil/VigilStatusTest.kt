// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VigilStatusTest {
    private val states = listOf(true, false, null)

    /** With [filterLock] as the lock on the VPN and [otherLock] as one of the others. */
    private fun health(
        tunnel: Boolean? = true,
        lockedDown: Boolean? = true,
        filterLock: Boolean? = true,
        otherLock: Boolean? = true,
        dns: Boolean? = true,
    ) = VigilMeasuredHealth(
        tunnel,
        lockedDown,
        VigilMeasuredLocks(true, mapOf(R.string.lock_filter to filterLock, R.string.lock_users to otherLock)),
        dns,
    )

    private fun withLocks(locks: VigilMeasuredLocks?) = VigilMeasuredHealth(true, true, locks, true)

    private fun protection(health: VigilMeasuredHealth, hasPolicy: Boolean = true) =
        protectionOf(isSetUp = true, isReleased = false, health, hasPolicy)

    /** What the screen names for [health], with the steps. */
    private fun assertGaps(
        health: VigilMeasuredHealth,
        missing: List<Int> = emptyList(),
        unknown: List<Int> = emptyList(),
        steps: List<Int>,
        hasPolicy: Boolean = true,
    ) {
        val gaps = gapsOf(health, hasPolicy)
        assertEquals(missing, gaps.missing)
        assertEquals(unknown, gaps.unknown)
        assertEquals(steps, gaps.steps)
    }

    @Test
    fun `the screen says what the heartbeat says, and names a part whenever something is wrong`() {
        val locks = listOf(null, VigilMeasuredLocks(false, emptyMap())) + states.flatMap { one ->
            states.map { VigilMeasuredLocks(true, mapOf(R.string.lock_filter to one, R.string.lock_users to it)) }
        }
        for (tunnel in states) for (lockedDown in states) for (lock in locks) for (hasPolicy in listOf(true, false)) {
            val health = VigilMeasuredHealth(tunnel, lockedDown, lock, null)
            val flags = health.toFlags(hasPolicy)
            val reported = listOf("network_filter_active", "device_owner_or_mdm_active").map(flags::opt)
            val expected = when {
                false in reported -> VigilProtection.NOT_PROTECTED
                null in reported -> VigilProtection.UNKNOWN
                else -> VigilProtection.PROTECTED
            }
            assertEquals(expected, protection(health, hasPolicy))
            val gaps = gapsOf(health, hasPolicy)
            assertEquals(expected == VigilProtection.NOT_PROTECTED, gaps.missing.isNotEmpty())
            assertEquals(expected == VigilProtection.PROTECTED, (gaps.missing + gaps.unknown).isEmpty())
            assertEquals(expected == VigilProtection.PROTECTED, gaps.steps.isEmpty())
            assertTrue(gaps.missing.intersect(gaps.unknown.toSet()).isEmpty())
        }
    }

    @Test
    fun `each missing part is named with its own step`() {
        assertGaps(health(tunnel = false), listOf(R.string.part_filter), steps = listOf(R.string.step_filter))
        assertGaps(health(), listOf(R.string.part_rules), steps = listOf(R.string.step_rules), hasPolicy = false)
        val filterLock = listOf(R.string.lock_filter)
        assertGaps(health(lockedDown = false), filterLock, steps = listOf(R.string.step_locks))
        assertGaps(health(filterLock = false), filterLock, steps = listOf(R.string.step_locks))
        assertGaps(health(otherLock = false), listOf(R.string.lock_users), steps = listOf(R.string.step_locks))
        assertGaps(
            withLocks(VigilMeasuredLocks(false, emptyMap())),
            listOf(R.string.part_manager),
            steps = listOf(R.string.step_manager),
        )
    }

    @Test
    fun `each part that Android does not tell about is named as not known`() {
        val steps = listOf(R.string.step_unknown)
        assertGaps(health(tunnel = null), unknown = listOf(R.string.part_filter), steps = steps)
        assertGaps(health(lockedDown = null), unknown = listOf(R.string.lock_filter), steps = steps)
        assertGaps(health(filterLock = null), unknown = listOf(R.string.lock_filter), steps = steps)
        assertGaps(health(otherLock = null), unknown = listOf(R.string.lock_users), steps = steps)
        assertGaps(withLocks(null), unknown = listOf(R.string.part_manager), steps = steps)
    }

    @Test
    fun `a filter that does not run is not taken for a missing lock`() {
        // Android's answer about the lock comes from the service, and there is none.
        val stopped = health(tunnel = false, lockedDown = false)
        assertGaps(stopped, listOf(R.string.part_filter), steps = listOf(R.string.step_filter))
        assertGaps(
            health(tunnel = false, lockedDown = false, filterLock = false, otherLock = null),
            listOf(R.string.part_filter, R.string.lock_filter),
            listOf(R.string.lock_users),
            listOf(R.string.step_filter, R.string.step_locks, R.string.step_unknown),
        )
    }

    @Test
    fun `without the right to manage the phone only a new setup helps the filter and the locks`() {
        val health = VigilMeasuredHealth(true, false, VigilMeasuredLocks(false, emptyMap()), true)
        assertGaps(health, listOf(R.string.part_manager, R.string.lock_filter), steps = listOf(R.string.step_manager))
        val stopped = VigilMeasuredHealth(false, false, VigilMeasuredLocks(false, emptyMap()), true)
        assertGaps(stopped, listOf(R.string.part_filter, R.string.part_manager), steps = listOf(R.string.step_manager))
    }

    @Test
    fun `a DNS server that does not answer takes away no protection`() {
        for (dns in listOf(false, null)) {
            assertEquals(VigilProtection.PROTECTED, protection(health(dns = dns)))
        }
    }

    @Test
    fun `a phone that was never set up is not protected, whatever else is measured`() {
        assertEquals(VigilProtection.NOT_SET_UP, protectionOf(isSetUp = false, isReleased = false, health(), true))
    }

    @Test
    fun `a released phone does not say that its locks come back`() {
        assertEquals(VigilProtection.ENDING, protectionOf(isSetUp = true, isReleased = true, health(otherLock = false), true))
    }

    @Test
    fun `apps that can be opened and apps nobody knows about are named, and nothing else`() {
        fun text(apps: VigilAppBlockStatus, protection: VigilProtection = VigilProtection.PROTECTED, rules: Boolean = true) =
            appsTextOf(protection, rules, apps)
        assertEquals(R.string.status_apps_open, text(VigilAppBlockStatus.NOT_BLOCKED))
        assertEquals(R.string.status_apps_unknown, text(VigilAppBlockStatus.UNKNOWN))
        assertNull(text(VigilAppBlockStatus.IN_PLACE))
        assertNull(text(VigilAppBlockStatus.NO_RULES))
        assertNull(text(VigilAppBlockStatus.UNKNOWN, rules = false))
        assertNull(text(VigilAppBlockStatus.UNKNOWN, VigilProtection.ENDING))
        assertNull(text(VigilAppBlockStatus.UNKNOWN, VigilProtection.NOT_SET_UP))
    }

    @Test
    fun `each state has a text of its own`() {
        assertEquals(VigilProtection.entries.size, VigilProtection.entries.map { it.text }.toSet().size)
    }

    @Test
    fun `the filter can be tried again whenever it is set up and does not work`() {
        val states = listOf(VigilFilterState.STARTING, VigilFilterState.STUCK, VigilFilterState.NO_RULES)
        assertEquals(states, VigilFilterState.entries.filter { it.canTryAgain })
    }

    @Test
    fun `a tap that did not help does not say for ever that Vigil is trying`() {
        assertEquals(R.string.filter_trying, triedTextOf(0))
        assertEquals(R.string.filter_trying, triedTextOf(4_999))
        assertEquals(R.string.filter_tried, triedTextOf(5_000))
    }

    private fun settings(key: String, name: String) =
        VigilProvisioningExtras("https://vigil.example.test", "token", key, "TIER_2_HARDENED", moderatorName = name)

    @Test
    fun `the ally is the name in the setup code, with the ID of the pinned key`() {
        val ally = allyOf(settings(Kat.moderatorPk, "Sam"))!!
        assertEquals("Sam", ally.name)
        assertTrue(ally.keyId!!.startsWith("modkey_"))
        assertNotEquals(ally.keyId, allyOf(settings(TestAlly().publicKey, "Sam"))!!.keyId)
    }

    @Test
    fun `an ally without a name still has a key, and a key that Rust refuses has no ID`() {
        val unnamed = allyOf(settings(Kat.moderatorPk, ""))!!
        assertNull(unnamed.name)
        assertTrue(unnamed.keyId!!.startsWith("modkey_"))
        assertNull(allyOf(settings("no key", "Sam"))!!.keyId)
        assertNull(allyOf(null))
    }

    @Test
    fun `another name in a second code does not count as other keys`() {
        assertTrue(settings(Kat.moderatorPk, "Sam").pinsTheSameAs(settings(Kat.moderatorPk, "Alex")))
    }
}
