// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What the start screen says about the protection and the ally. Nothing here uses an Android class, so the tests run it.

package com.exokomodo.vigil

/** Whether this phone is protected, with the [text] that says so. */
internal enum class VigilProtection(val text: Int) {
    PROTECTED(R.string.status_protected),
    NOT_PROTECTED(R.string.status_not_protected),

    /** Android did not say whether all parts are in place. */
    UNKNOWN(R.string.status_unknown),
    NOT_SET_UP(R.string.status_not_set_up),

    /** A release was accepted, and Vigil still has to end. */
    ENDING(R.string.status_ending),
}

/**
 * Goes by what the heartbeat reports too. DNS does not count: without answers, sites do not open, but nothing gets
 * around the filter.
 */
internal fun protectionOf(
    isSetUp: Boolean,
    isReleased: Boolean,
    health: VigilMeasuredHealth,
    hasPolicy: Boolean,
): VigilProtection {
    val parts = listOf(health.filters(hasPolicy), health.locks?.areAllInPlace)
    return when {
        isReleased -> VigilProtection.ENDING
        !isSetUp -> VigilProtection.NOT_SET_UP
        false in parts -> VigilProtection.NOT_PROTECTED
        null in parts -> VigilProtection.UNKNOWN
        else -> VigilProtection.PROTECTED
    }
}

/** The parts of the protection that are not known to be in place, and what the user can do. All are texts. */
internal class VigilGaps(
    val missing: List<Int>,
    /** Android does not say whether these are in place. */
    val unknown: List<Int>,
    val steps: List<Int>,
)

/** Which parts are behind the answer of [protectionOf], from the same measurements. */
internal fun gapsOf(health: VigilMeasuredHealth, hasPolicy: Boolean): VigilGaps {
    val locks = health.locks
    // A filter that does not run cannot say whether it is locked, but the lock itself can still be read.
    val filterIsLocked = if (health.tunnelRunning == false) true else health.lockedDown
    val lockStates = locks?.inPlace.orEmpty().toMutableMap()
    lockStates[R.string.lock_filter] = both(filterIsLocked, lockStates.getOrDefault(R.string.lock_filter, true))
    val parts = mapOf(
        R.string.part_filter to health.tunnelRunning,
        R.string.part_rules to hasPolicy,
        R.string.part_manager to locks?.isDeviceOwner,
    )
    val missingLocks = lockStates.filterValues { it == false }.keys
    val missing = parts.filterValues { it == false }.keys + missingLocks
    val unknown = (parts + lockStates).filterValues { it == null }.keys
    // Without that right, Vigil can neither start the filter nor set a lock, so only a new setup helps.
    val manages = R.string.part_manager !in missing
    val steps = listOfNotNull(
        R.string.step_filter.takeIf { manages && R.string.part_filter in missing },
        R.string.step_rules.takeIf { R.string.part_rules in missing },
        R.string.step_manager.takeIf { !manages },
        R.string.step_locks.takeIf { manages && missingLocks.isNotEmpty() },
        R.string.step_unknown.takeIf { unknown.isNotEmpty() },
    )
    return VigilGaps(missing.toList(), unknown.toList(), steps)
}

private fun both(one: Boolean?, other: Boolean?): Boolean? = when {
    one == false || other == false -> false
    one == null || other == null -> null
    else -> true
}

/** What to say about the apps that the ally's rules block, or `null` if there is nothing to say. */
internal fun appsTextOf(protection: VigilProtection, hasPolicy: Boolean, apps: VigilAppBlockStatus): Int? = when {
    // Without rules nobody can say which apps they block, and the missing rules are named already.
    !hasPolicy || protection == VigilProtection.NOT_SET_UP || protection == VigilProtection.ENDING -> null
    apps == VigilAppBlockStatus.NOT_BLOCKED -> R.string.status_apps_open
    apps == VigilAppBlockStatus.UNKNOWN -> R.string.status_apps_unknown
    else -> null
}

/** Whether the user can have the filter started again. */
internal val VigilFilterState.canTryAgain: Boolean
    get() = this != VigilFilterState.WORKING && this != VigilFilterState.NOT_SET_UP

/** What stands at the button that tries the filter again, [sinceMs] after a tap that has not helped yet. */
internal fun triedTextOf(sinceMs: Long): Int =
    if (sinceMs < TRYING_MS) R.string.filter_trying else R.string.filter_tried

private const val TRYING_MS = 5_000L

/** The moderator whose key this phone pinned. */
internal class VigilAlly(
    /** From the setup code, or `null` if it had none. */
    val name: String?,
    /** What the key is called in signed rules, or `null` if Rust did not say. */
    val keyId: String?,
)

/** The ally whom [settings] name, or `null` when the phone was never set up. */
internal fun allyOf(settings: VigilProvisioningExtras?): VigilAlly? {
    if (settings == null) return null
    val keyId = runCatching {
        VigilNative.dataOf(VigilNative.validateModeratorKey(settings.moderatorPkB64)).stringOrNull("moderator_key_id")
    }.getOrNull()
    return VigilAlly(settings.moderatorName.ifEmpty { null }, keyId)
}
