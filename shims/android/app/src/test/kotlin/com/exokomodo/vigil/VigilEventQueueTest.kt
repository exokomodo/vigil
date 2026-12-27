// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VigilEventQueueTest {
    private val prefs = TestPreferences()
    private val queue = VigilEventQueue(prefs) { 1_000L }

    @Test
    fun `an event keeps its ID until the server has it, also after a restart`() {
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        val sent = queue.nextBatch().events.single()
        assertTrue(Regex("evt_[0-9a-f]{32}").matches(sent.id))
        val restarted = VigilEventQueue(prefs) { 2_000L }
        assertEquals(sent.id, restarted.nextBatch().events.single().id)
        restarted.forget(restarted.nextBatch())
        assertTrue(restarted.isEmpty())
        assertTrue(prefs.values.isEmpty())
    }

    @Test
    fun `a repeat after an entry was sent is an event of its own`() {
        repeat(2) { queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test") }
        val sent = queue.nextBatch()
        assertEquals(listOf(2L), sent.events.map { it.count })
        queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test")
        queue.forget(sent)
        val later = queue.nextBatch().events.single()
        assertEquals(1L, later.count)
        assertNotEquals(sent.events.single().id, later.id)
    }

    @Test
    fun `what a full queue gave up is counted and sent`() {
        repeat(VigilEventQueue.MAX_ENTRIES + 3) { queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test $it") }
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        var total = 0L
        var dropped = 0L
        while (true) {
            val batch = queue.nextBatch()
            if (batch.events.isEmpty()) break
            total += batch.events.sumOf { it.count }
            dropped += batch.events.filter { it.detail == "events_dropped_from_full_queue" }.sumOf { it.count }
            assertTrue(batch.events.all { it.kind == "SAFE_MODE_BOOT" || it.severity == "WARN" })
            queue.forget(batch)
        }
        assertEquals(VigilEventQueue.MAX_ENTRIES + 4L, total)
        assertEquals(4L, dropped)
    }

    @Test
    fun `the journal gets each event once, also after a restart, and it stays for the heartbeat`() {
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        val first = queue.unjournaled()
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        queue.markJournaled(first)
        val restarted = VigilEventQueue(prefs) { 2_000L }
        val second = restarted.unjournaled().single()
        assertEquals(1L, second.count)
        assertNotEquals(first.single().id, second.id)
        assertEquals(setOf(first.single().id, second.id), restarted.nextBatch().events.map { it.id }.toSet())
    }

    @Test
    fun `an entry that cannot be read is still reported`() {
        prefs.values["event_1_00000000-0000-0000-0000-000000000000"] = "not JSON"
        val event = queue.nextBatch().events.single()
        assertEquals("HIGH_TAMPER", event.severity)
        assertEquals("FIREWALL_RULE_TAMPER", event.kind)
    }

    @Test
    fun `after a refused answer what never went out is next, and nothing is lost or sent twice for good`() {
        val most = VigilEventQueue.MAX_BATCH
        repeat(most + 10) { queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test $it") }
        val refused = queue.nextBatch()
        assertTrue(refused.moreAfterRefusal)
        queue.keepAfterRefusal(refused)
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test ${most + 10}")

        val second = queue.nextBatch()
        assertFalse(second.moreAfterRefusal)
        val new = second.events.map { it.id } - refused.events.map { it.id }.toSet()
        assertEquals(11, new.size)
        queue.forget(second)
        val third = queue.nextBatch()
        assertEquals(11, third.events.size)
        assertTrue(refused.events.map { it.id }.containsAll(third.events.map { it.id }))
        queue.forget(third)
        assertTrue(queue.isEmpty())
    }

    @Test
    fun `an entry that makes room in a full queue does not change whose turn it is`() {
        repeat(VigilEventQueue.MAX_ENTRIES) { queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test $it") }
        val refused = queue.nextBatch()
        queue.keepAfterRefusal(refused)
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        val gone = refused.events.map { it.id }.toSet()
        assertTrue(queue.nextBatch().events.none { it.id in gone })
    }
}
