// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Which failure it is decides whether a sequence number may be used again. */
class VigilHttpTransportTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val loopback = InetAddress.getLoopbackAddress()

    /** Answers one request with [answer], or hangs up without one, and returns the reply and how often it was asked. */
    private fun ask(
        answer: String?,
        endOfRequest: String = "{\"seq\":1}",
        send: (String) -> VigilReply = { url ->
            VigilHttpTransport().send(url, "/api/v1/heartbeat", emptyMap(), "{\"seq\":1}".toByteArray())
        },
    ): Pair<VigilReply, Int> {
        var asked = 0
        ServerSocket(0, 5, loopback).use { server ->
            val answering = thread {
                runCatching {
                    while (true) {
                        server.accept().use { socket ->
                            asked += 1
                            val request = ByteArray(4_096)
                            var text = ""
                            while (!text.endsWith(endOfRequest)) {
                                text += String(request, 0, socket.getInputStream().read(request))
                            }
                            answer?.let { socket.getOutputStream().write(it.toByteArray()) }
                        }
                    }
                }
            }
            val reply = send("http://${loopback.hostAddress}:${server.localPort}/")
            server.close()
            answering.join()
            return reply to asked
        }
    }

    @Test
    fun `an answer has its status and body, and a redirect is not followed`() {
        for ((status, body) in listOf(200 to "good", 409 to "conflict", 307 to "")) {
            val (reply, asked) = ask(
                "HTTP/1.1 $status Test\r\nLocation: /elsewhere\r\nContent-Length: ${body.length}\r\n\r\n$body",
            )
            reply as VigilReply.Answer
            assertEquals(status to body, reply.status to reply.body)
            assertEquals(1, asked)
        }
    }

    @Test
    fun `a connection that ends without an answer counts as one, and nothing is sent twice`() {
        val (reply, asked) = ask(null)
        assertTrue(reply is VigilReply.NoAnswer)
        assertEquals(1, asked)
    }

    @Test
    fun `an answer that is cut short is none`() {
        assertTrue(ask("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}").first is VigilReply.NoAnswer)
    }

    @Test
    fun `a port where nobody listens is no connection`() {
        val port = ServerSocket(0, 1, loopback).use { it.localPort }
        val reply = VigilHttpTransport().send("http://${loopback.hostAddress}:$port", "/", emptyMap(), ByteArray(1))
        assertTrue(reply is VigilReply.NotConnected)
    }

    @Test
    fun `a download goes to the file, and one that was refused leaves none`() {
        val file = File(folder.root, "list")
        val get = { url: String -> VigilHttpTransport().download(url, "/list", mapOf("X-Test" to "1"), file) }
        val refused = ask("HTTP/1.1 404 Test\r\nContent-Length: 4\r\n\r\nnone", "\r\n\r\n", get).first
        assertEquals(404, (refused as VigilReply.Answer).status)
        assertFalse(file.exists())
        val reply = ask("HTTP/1.1 200 Test\r\nContent-Length: 4\r\n\r\nlist", "\r\n\r\n", get).first
        assertEquals(200, (reply as VigilReply.Answer).status)
        assertEquals("list", file.readText())
    }
}
