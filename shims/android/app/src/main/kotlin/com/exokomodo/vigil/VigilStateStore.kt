// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The one file with what this device pinned and counted.

package com.exokomodo.vigil

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import org.json.JSONException
import org.json.JSONObject

/**
 * The state of the device in [file], which is always replaced as a whole.
 *
 * `SharedPreferences` does not do for this: it gives an empty set for a file that it cannot read, and
 * the device would then look like one that never enrolled.
 */
internal class VigilStateStore(private val file: File) {
    private val next = File(file.path + ".next")

    /** The state, or `null` if the device never saved one. Throws [IOException] if it cannot be read. */
    fun load(): JSONObject? {
        if (!file.exists()) return null
        return try {
            JSONObject(file.readText())
        } catch (_: JSONException) {
            // The cause can quote the file, which has a secret in it.
            throw IOException("the state file is damaged")
        }
    }

    /** Replace the state. When this returns, it is on disk. */
    fun save(state: JSONObject) {
        FileOutputStream(next).use { out ->
            out.write(state.toString().toByteArray())
            out.fd.sync()
        }
        Files.move(next.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        // Without this, a power cut can bring the state before this one back. That is no reason to go on as if nothing
        // was saved, so a file system that cannot do it is left at that.
        try {
            FileChannel.open(file.toPath().toAbsolutePath().parent, StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
        }
    }
}
