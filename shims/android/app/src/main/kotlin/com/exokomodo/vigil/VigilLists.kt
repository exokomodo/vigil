// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The compiled blocklists on this phone. Each is a file named after its digest.

package com.exokomodo.vigil

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Keeps the lists that policies name in [folder], and fetches one that is missing.
 *
 * [inBackground] runs a download, which can take minutes, and [arrived] is called on that thread when one
 * ended with a list that can be used.
 */
internal class VigilLists(
    private val folder: File,
    private val transport: VigilTransport,
    private val inBackground: (() -> Unit) -> Unit,
    private val arrived: () -> Unit,
) {
    /** Why the list with [digest] is not here, after so many attempts in a row. */
    class Failure(val digest: String, val attempts: Int, val problem: String)

    /** Digests of the files that Rust has checked since the app started. */
    private val checked = HashSet<String>()
    private var downloading = false
    private var failure: Failure? = null

    /** The file with the list that has this digest, or `null` when it is not here or damaged. */
    @Synchronized
    fun pathOf(digest: String): String? {
        val file = fileOf(digest)
        if (!file.exists()) return null
        if (digest !in checked) {
            if (problemWith(file, digest) != null) return null
            checked += digest
        }
        return file.path
    }

    /** The last failure to fetch the list with this digest, or `null` if there was none. */
    @Synchronized
    fun failure(digest: String): Failure? = failure?.takeIf { it.digest == digest }

    /** Fetch the list with this digest, unless a download is running. */
    fun fetch(digest: String, serverUrl: String, path: String, headers: Map<String, String>) {
        synchronized(this) {
            if (downloading) return
            downloading = true
        }
        try {
            inBackground { finish(digest, runCatching { download(digest, serverUrl, path, headers) }) }
        } catch (refused: RuntimeException) {
            finish(digest, Result.failure(refused))
        }
    }

    /** Remove the lists that no policy needs any more. */
    @Synchronized
    fun keepOnly(digests: Set<String>) {
        folder.listFiles { _, name -> name.startsWith(PREFIX) && name.endsWith(SUFFIX) }
            ?.filter { it.name.removePrefix(PREFIX).removeSuffix(SUFFIX) !in digests }
            ?.forEach { it.delete() }
        checked.retainAll(digests)
    }

    private fun finish(digest: String, result: Result<String?>) {
        val problem = result.getOrElse { "not_saved" }
        synchronized(this) {
            downloading = false
            failure = problem?.let { Failure(digest, attempts = (failure(digest)?.attempts ?: 0) + 1, it) }
        }
        if (problem == null) arrived()
    }

    /** Returns what went wrong, or `null` when the list is in its place. */
    private fun download(digest: String, serverUrl: String, path: String, headers: Map<String, String>): String? {
        val part = File(folder, "$PREFIX$PART")
        try {
            val reply = transport.download(serverUrl, path, headers, part)
            if ((reply as? VigilReply.Answer)?.status != 200) return "not_delivered"
            problemWith(part, digest)?.let { return it }
            Files.move(part.toPath(), fileOf(digest).toPath(), StandardCopyOption.REPLACE_EXISTING)
            return null
        } finally {
            part.delete()
        }
    }

    /** Why Rust does not accept [file] as the list with this digest, or `null` if it does. */
    private fun problemWith(file: File, digest: String): String? =
        try {
            VigilNative.dataOf(VigilNative.verifyBlocklistFile(file.path, digest))
            null
        } catch (refusal: VigilRefusal) {
            refusal.code ?: "unreadable"
        }

    private fun fileOf(digest: String) = File(folder, "$PREFIX$digest$SUFFIX")

    private companion object {
        const val PREFIX = "category-list-"
        const val SUFFIX = ".blk"
        const val PART = "new.part"
    }
}
