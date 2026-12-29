// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import com.exokomodo.vigil.VigilFilterState.NOT_SET_UP
import com.exokomodo.vigil.VigilFilterState.NO_RULES
import com.exokomodo.vigil.VigilFilterState.STARTING
import com.exokomodo.vigil.VigilFilterState.STUCK
import com.exokomodo.vigil.VigilFilterState.WORKING
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class VigilFilterWatchTest {
    private var now = 50_000L
    private var carries: Boolean? = true
    private var lacksRules = false
    private var due: Pair<Long, () -> Unit>? = null
    private val shown = mutableListOf<VigilFilterState>()
    private val watch = VigilFilterWatch(
        { now },
        { carries },
        { lacksRules },
        { ms, task ->
            assertNull("two checks are waiting", due)
            due = now + ms to task
        },
        { shown += it },
    )

    /** Let time pass, with the checks that come due in it. */
    private fun pass(ms: Long) {
        val end = now + ms
        while (true) {
            val (at, task) = due?.takeIf { it.first <= end } ?: break
            due = null
            now = at
            task()
        }
        now = end
    }

    @Test
    fun `a filter that works is looked at once, and takes away a notice from before`() {
        watch.check()
        assertEquals(listOf(WORKING), shown)
        assertNull(due)
    }

    @Test
    fun `a short start shows nothing`() {
        carries = false
        watch.check()
        pass(4_000)
        carries = true
        pass(10_000)
        assertEquals(listOf(WORKING), shown)
        assertNull(due)
    }

    @Test
    fun `a filter that does not work is shown once, then as stuck, until it works`() {
        carries = false
        watch.check()
        assertEquals(STARTING, watch.state())
        pass(179_000)
        // As from a heartbeat meanwhile.
        watch.check()
        assertEquals(listOf(STARTING), shown)
        pass(6_000)
        assertEquals(STUCK, watch.state())
        carries = true
        pass(5_000)
        assertEquals(listOf(STARTING, STUCK, WORKING), shown)
    }

    @Test
    fun `missing rules are named as the reason, after the same moment, for as long as they are`() {
        carries = false
        lacksRules = true
        watch.check()
        pass(4_000)
        assertEquals(emptyList<VigilFilterState>(), shown)
        pass(200_000)
        assertEquals(listOf(NO_RULES), shown)
        lacksRules = false
        pass(5_000)
        assertEquals(listOf(NO_RULES, STUCK), shown)
    }

    @Test
    fun `the minutes count from the last failure`() {
        carries = false
        watch.check()
        pass(170_000)
        carries = true
        pass(5_000)
        carries = false
        watch.check()
        pass(20_000)
        assertEquals(STARTING, watch.state())
    }

    @Test
    fun `a phone that is not set up is not told of a failure`() {
        carries = null
        watch.check()
        pass(600_000)
        assertEquals(listOf(NOT_SET_UP), shown)
    }
}
