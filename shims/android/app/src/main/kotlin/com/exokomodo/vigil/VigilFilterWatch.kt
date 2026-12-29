// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What the user is told about the filter, and when. Nothing here uses an Android class, so the tests run it.

package com.exokomodo.vigil

internal enum class VigilFilterState {
    /** Allowed traffic gets out. */
    WORKING,

    /** Nothing gets out, and that began lately. */
    STARTING,

    /** Nothing has got out for minutes. */
    STUCK,

    /** Nothing gets out, because the filter runs without rules from the ally. */
    NO_RULES,

    /** Vigil is not set up to filter this phone. */
    NOT_SET_UP,
}

/** Follows whether the filter carries traffic, and has the user told when it does not. */
internal class VigilFilterWatch(
    private val monotonicMs: () -> Long,
    /** Whether the filter carries traffic. `null` if it is not set up. */
    private val carriesTraffic: () -> Boolean?,
    /** Whether the filter runs and only has no rules. */
    private val lacksRules: () -> Boolean,
    /** Runs a task after so many milliseconds. */
    private val later: (Long, () -> Unit) -> Unit,
    /** Is told of each state that is new, and always of the first one, because a notice can be left from before. */
    private val show: (VigilFilterState) -> Unit,
) {
    private var failingSince: Long? = null
    private var shown: VigilFilterState? = null
    private var waiting = false

    @Synchronized
    fun state(): VigilFilterState {
        val carries = carriesTraffic()
        if (carries != false) {
            failingSince = null
            return if (carries == true) VigilFilterState.WORKING else VigilFilterState.NOT_SET_UP
        }
        val failingForMs = failingForMs()
        return when {
            lacksRules() -> VigilFilterState.NO_RULES
            failingForMs < STUCK_AFTER_MS -> VigilFilterState.STARTING
            else -> VigilFilterState.STUCK
        }
    }

    /** Look now, and again until the filter works. */
    @Synchronized
    fun check() {
        val state = state()
        // Each start takes a moment, and nobody needs a notice for that.
        val tooSoon = failingSince != null && failingForMs() < SHOWN_AFTER_MS
        if (state != shown && !tooSoon) {
            shown = state
            show(state)
        }
        if (failingSince != null && !waiting) {
            waiting = true
            later(AGAIN_AFTER_MS, ::checkAgain)
        }
    }

    @Synchronized
    private fun checkAgain() {
        waiting = false
        check()
    }

    private fun failingForMs(): Long {
        val now = monotonicMs()
        return now - (failingSince ?: now.also { failingSince = it })
    }

    internal companion object {
        const val AGAIN_AFTER_MS = 5_000L
        const val SHOWN_AFTER_MS = 5_000L
        const val STUCK_AFTER_MS = 180_000L
    }
}
