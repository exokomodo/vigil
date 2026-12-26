// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

/** Sends requests with the HTTP client that comes with Android. The manifest forbids plain `http`. */
internal class VigilHttpTransport : VigilTransport {
    override fun send(
        serverUrl: String,
        path: String,
        headers: Map<String, String>,
        body: ByteArray?,
    ): VigilReply = exchange(serverUrl, path, headers, body, READ_TIMEOUT_MS) { connection ->
        val status = connection.responseCode
        val stream = if (status < 400) connection.inputStream else connection.errorStream
        val answer = ByteArrayOutputStream()
        stream?.use { copy(it, answer, MAX_ANSWER_BYTES) }
        val length = connection.contentLengthLong
        if (length >= 0 && stream != null && answer.size().toLong() != length) {
            throw IOException("the answer was cut short")
        }
        VigilReply.Answer(status, String(answer.toByteArray()))
    }

    override fun download(serverUrl: String, path: String, headers: Map<String, String>, into: File): VigilReply =
        exchange(serverUrl, path, headers, null, STALL_TIMEOUT_MS) { connection ->
            val status = connection.responseCode
            // One that was cut short does not pass the check of its digest.
            if (status == HttpURLConnection.HTTP_OK) {
                connection.inputStream.use { stream ->
                    into.outputStream().use { copy(stream, it, MAX_DOWNLOAD_BYTES, DOWNLOAD_NANOS) }
                }
            }
            VigilReply.Answer(status, "")
        }

    private fun exchange(
        serverUrl: String,
        path: String,
        headers: Map<String, String>,
        body: ByteArray?,
        readTimeoutMs: Int,
        read: (HttpURLConnection) -> VigilReply,
    ): VigilReply {
        val connection = try {
            (URL(serverUrl.trimEnd('/') + path).openConnection() as HttpURLConnection).apply {
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                if (body != null) {
                    requestMethod = "POST"
                    doOutput = true
                    // Without this, the client may send a request again by itself, and a heartbeat that arrives
                    // twice looks like a replay.
                    setFixedLengthStreamingMode(body.size)
                    setRequestProperty("Content-Type", "application/json")
                }
                setRequestProperty("Connection", "close")
                headers.forEach(::setRequestProperty)
                connect()
            }
        } catch (failure: IOException) {
            return VigilReply.NotConnected(failure.javaClass.simpleName)
        }
        return try {
            body?.let { bytes -> connection.outputStream.use { it.write(bytes) } }
            read(connection)
        } catch (failure: IOException) {
            VigilReply.NoAnswer(failure.javaClass.simpleName)
        } finally {
            connection.disconnect()
        }
    }

    private fun copy(from: InputStream, into: OutputStream, most: Long, nanos: Long = Long.MAX_VALUE) {
        val beganAt = System.nanoTime()
        val buffer = ByteArray(65_536)
        var copied = 0L
        while (true) {
            val length = from.read(buffer)
            if (length < 0) return
            copied += length
            if (copied > most) throw IOException("the answer is too long")
            if (System.nanoTime() - beganAt > nanos) throw IOException("the answer takes too long")
            into.write(buffer, 0, length)
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 10_000
        const val READ_TIMEOUT_MS = 15_000
        const val MAX_ANSWER_BYTES = 4L * 1024 * 1024

        // As on Linux.
        const val STALL_TIMEOUT_MS = 30_000
        const val DOWNLOAD_NANOS = 600_000_000_000L
        const val MAX_DOWNLOAD_BYTES = 64L * 1024 * 1024
    }
}
