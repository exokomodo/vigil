// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Sets the Device Owner locks that are missing, and says which ones Android does not keep.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/** One lock that a Device Owner sets. All functions may throw. */
internal class VigilLock(
    val name: String,
    /** What the start screen calls it. */
    val text: Int,
    val isInPlace: () -> Boolean,
    val set: () -> Unit,
    /** Takes it off after a release. `null` for one that Android takes off itself, or that is only a setting. */
    val lift: (() -> Unit)? = null,
)

/** What Android says about the locks of a Device Owner. The heartbeat and the start screen both go by this. */
internal class VigilMeasuredLocks(
    val isDeviceOwner: Boolean,
    /** Whether each lock is in place, by its [VigilLock.text]. `null` if Android does not say. */
    val inPlace: Map<Int, Boolean?>,
) {
    /** Whether this app is Device Owner and each lock is in place. One that is missing counts more than one that is not known. */
    val areAllInPlace: Boolean?
        get() = when {
            !isDeviceOwner || false in inPlace.values -> false
            null in inPlace.values -> null
            else -> true
        }

    internal companion object {
        /** Read back each of [locks]. One that cannot be read does not hide the others. */
        fun of(locks: List<VigilLock>) =
            VigilMeasuredLocks(true, locks.associate { it.text to runCatching(it.isInPlace).getOrNull() })
    }
}

/**
 * Sets locks, and reports those that fail and those that were removed.
 *
 * Android ignores some calls without an error, so each lock is read back after it was set. One that
 * fails does not keep the others from being set. [store] has the names of those that were in place, so
 * that a removed one can be told from a new one after a restart or an update.
 */
internal class VigilLockKeeper(
    private val store: VigilStateStore,
    private val log: (String) -> Unit,
    private val report: (detail: String) -> Unit,
) {
    private var reported = emptyList<String>()

    /** Also here, so that a file that cannot be written does not lead to the same report each time. */
    private var known: Set<String>? = null

    /** No lock is set any more, not even by a call that was waiting. */
    private var lifted = false

    /**
     * Set each of [locks] that is missing. Returns whether all are in place.
     *
     * The same failures are reported once, until something about them changes or the app restarts.
     */
    @Synchronized
    fun setMissing(locks: List<VigilLock>): Boolean {
        if (lifted) return false
        val before = known ?: saved()
        val missing = locks.filterNot { runCatching(it.isInPlace).getOrDefault(false) }
        val removed = missing.map { it.name }.filter { it in before }
        if (removed.isNotEmpty()) {
            report("Device Owner locks were no longer in place: ${removed.joinToString()}")
        }
        val failed = missing.mapNotNull { lock -> failure(lock)?.let { lock.name to it } }.toMap()
        val details = failed.map { (name, reason) -> "$name ($reason)" }
        if (failed.isNotEmpty() && details != reported) {
            report("Device Owner locks are not in place: ${details.joinToString()}")
        }
        reported = details
        remember(before, locks.map { it.name }.toSet() - failed.keys)
        return failed.isEmpty()
    }

    /**
     * Take off [locks] for good, and return the names of those that Android still has. One that fails does not keep
     * the others on. Only for a device that is released.
     */
    @Synchronized
    fun lift(locks: List<VigilLock>): List<String> {
        lifted = true
        return locks.filter { lock ->
            val lift = lock.lift ?: return@filter false
            runCatching {
                lift()
                lock.isInPlace()
            }.getOrDefault(true)
        }.map { it.name }
    }

    /** Set [lock]. Returns `null` once it is in place. */
    private fun failure(lock: VigilLock): String? =
        runCatching {
            lock.set()
            if (lock.isInPlace()) null else "not kept"
        }.getOrElse { it.javaClass.simpleName }

    private fun saved(): Set<String> =
        try {
            val names = store.load()?.optJSONArray("in_place") ?: JSONArray()
            (0 until names.length()).map(names::optString).toSet()
        } catch (failure: IOException) {
            log("the names of the locks cannot be read: ${failure.javaClass.simpleName}")
            emptySet()
        }

    /** After the reports, because this says that they were made. */
    private fun remember(before: Set<String>, inPlace: Set<String>) {
        known = inPlace
        if (inPlace == before) return
        try {
            store.save(JSONObject().put("in_place", JSONArray(inPlace.sorted())))
        } catch (failure: IOException) {
            log("the names of the locks were not saved: ${failure.javaClass.simpleName}")
        }
    }
}
