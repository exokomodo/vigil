// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Other users and profiles on this phone. Android counts them, and Rust decides what is reported.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the phone.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONObject

/** Hands the number to Rust before each heartbeat, and keeps in [store] what Rust returns. */
internal class VigilOtherProfiles(
    private val store: VigilStateStore,
    /** How many there are. Throws if Android does not say. */
    private val count: () -> Int,
    private val events: VigilEventQueue,
    private val log: (String) -> Unit,
) {
    /** Also here, so that a file that cannot be written does not lead to the same report each time. */
    private var state: JSONObject? = null

    private var failureReported = false

    fun check() {
        try {
            checkOrThrow()
            failureReported = false
        } catch (failure: Exception) {
            report(failure)
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            report(failure)
        }
    }

    private fun checkOrThrow() {
        val request = JSONObject().putOpt("state", state ?: saved())
        try {
            request.put("count", count())
        } catch (failure: Exception) {
            log("other profiles were not counted: ${failure.javaClass.simpleName}")
        }
        val checked = VigilNative.dataOf(VigilNative.checkOtherProfiles(request.toString()))
        // Before the state is saved, because that says that it was reported. Twice is better than never.
        checked.stringOrNull("tamper_kind")?.let { kind ->
            val metadata = checked.getJSONObject("tamper_metadata")
            val detail = if (metadata.has("other_profiles")) FOUND else NOT_CHECKED
            events.add(kind, checked.getString("tamper_severity"), detail, metadata)
        }
        val next = checked.getJSONObject("state")
        val changed = next.toString() != state?.toString()
        state = next
        if (changed) {
            try {
                store.save(next)
            } catch (failure: IOException) {
                // After a restart, what is there then is reported again.
                log("the number of other profiles was not saved: ${failure.javaClass.simpleName}")
            }
        }
    }

    /** Without a file that can be read this is a first check, which reports all that are there. */
    private fun saved(): JSONObject? =
        try {
            store.load()
        } catch (failure: IOException) {
            log("the number of other profiles cannot be read: ${failure.javaClass.simpleName}")
            null
        }

    /** Rust gave no answer, so nobody knows whether there are any. */
    private fun report(failure: Throwable) {
        log("other profiles were not checked: ${failure.javaClass.simpleName}")
        // The file can hold JSON that Rust does not take. The next check begins again.
        state = JSONObject()
        if (failureReported) return
        failureReported = true
        events.add("OTHER_PROFILE_FOUND", "HIGH_TAMPER", NOT_CHECKED, JSONObject())
    }

    private companion object {
        const val FOUND = "This phone has another user or profile, which Vigil does not cover"
        const val NOT_CHECKED = "This phone could not be checked for other users and profiles"
    }
}
