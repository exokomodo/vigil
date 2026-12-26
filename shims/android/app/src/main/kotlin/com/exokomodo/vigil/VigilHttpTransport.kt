// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/** Sends requests with the HTTP client that comes with Android. The manifest forbids plain `http`. */
internal class VigilHttpTransport : VigilTransport {
    override fun post(
        serverUrl: String,
        path: String,
        headers: Map<String, String>,
        body: ByteArray,
    ): VigilReply {
        val connection = try {
            (URL(serverUrl.trimEnd('/') + path).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = false
                doOutput = true
                // Without this, the client may send a request again by itself, and a heartbeat that arrives
                // twice looks like a replay.
                setFixedLengthStreamingMode(body.size)
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("Connection", "close")
                headers.forEach(::setRequestProperty)
                connect()
            }
        } catch (failure: IOException) {
            return VigilReply.NotConnected(failure.javaClass.simpleName)
        }
        return try {
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val stream = if (status < 400) connection.inputStream else connection.errorStream
            val answer = stream?.use(::readLimited) ?: ByteArray(0)
            val length = connection.contentLengthLong
            if (length >= 0 && stream != null && answer.size.toLong() != length) {
                throw IOException("the answer was cut short")
            }
            VigilReply.Answer(status, String(answer))
        } catch (failure: IOException) {
            VigilReply.NoAnswer(failure.javaClass.simpleName)
        } finally {
            connection.disconnect()
        }
    }

    private fun readLimited(stream: InputStream): ByteArray {
        val body = ByteArrayOutputStream()
        val buffer = ByteArray(8_192)
        while (true) {
            val length = stream.read(buffer)
            if (length < 0) return body.toByteArray()
            body.write(buffer, 0, length)
            if (body.size() > MAX_ANSWER_BYTES) throw IOException("the answer is too long")
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 10_000
        const val READ_TIMEOUT_MS = 15_000
        const val MAX_ANSWER_BYTES = 4 * 1024 * 1024
    }
}
