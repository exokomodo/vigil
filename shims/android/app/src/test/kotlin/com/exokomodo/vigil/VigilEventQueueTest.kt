// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VigilEventQueueTest {
    private val prefs = TestPreferences()
    private val queue = VigilEventQueue(prefs) { 1_000L }

    @Test
    fun `an event keeps its ID until the server has it, also after a restart`() {
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        val sent = queue.nextBatch().single()
        assertTrue(Regex("evt_[0-9a-f]{32}").matches(sent.id))
        val restarted = VigilEventQueue(prefs) { 2_000L }
        assertEquals(sent.id, restarted.nextBatch().single().id)
        restarted.forget(restarted.nextBatch())
        assertTrue(restarted.isEmpty())
        assertTrue(prefs.values.isEmpty())
    }

    @Test
    fun `a repeat after an entry was sent is an event of its own`() {
        repeat(2) { queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test") }
        val sent = queue.nextBatch()
        assertEquals(listOf(2L), sent.map { it.count })
        queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test")
        queue.forget(sent)
        val later = queue.nextBatch().single()
        assertEquals(1L, later.count)
        assertNotEquals(sent.single().id, later.id)
    }

    @Test
    fun `what a full queue gave up is counted and sent`() {
        repeat(VigilEventQueue.MAX_ENTRIES + 3) { queue.add("BYPASS_DOH_ATTEMPT", "WARN", "test $it") }
        queue.add("SAFE_MODE_BOOT", "HIGH_TAMPER", "test")
        var total = 0L
        var dropped = 0L
        while (true) {
            val batch = queue.nextBatch()
            if (batch.isEmpty()) break
            total += batch.sumOf { it.count }
            dropped += batch.filter { it.detail == "events_dropped_from_full_queue" }.sumOf { it.count }
            assertTrue(batch.all { it.kind == "SAFE_MODE_BOOT" || it.severity == "WARN" })
            queue.forget(batch)
        }
        assertEquals(VigilEventQueue.MAX_ENTRIES + 4L, total)
        assertEquals(4L, dropped)
    }

    @Test
    fun `an entry that cannot be read is still reported`() {
        prefs.values["event_1_00000000-0000-0000-0000-000000000000"] = "not JSON"
        val event = queue.nextBatch().single()
        assertEquals("HIGH_TAMPER", event.severity)
        assertEquals("FIREWALL_RULE_TAMPER", event.kind)
    }
}
