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
}

/**
 * Goes by what the heartbeat reports too. DNS does not count: without answers, sites do not open, but nothing gets
 * around the filter.
 */
internal fun protectionOf(isSetUp: Boolean, health: VigilMeasuredHealth, hasPolicy: Boolean): VigilProtection {
    val parts = listOf(health.filters(hasPolicy), health.deviceOwnerLocks)
    return when {
        !isSetUp -> VigilProtection.NOT_SET_UP
        false in parts -> VigilProtection.NOT_PROTECTED
        null in parts -> VigilProtection.UNKNOWN
        else -> VigilProtection.PROTECTED
    }
}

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
