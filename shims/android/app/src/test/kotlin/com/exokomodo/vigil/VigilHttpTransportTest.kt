// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which failure it is decides whether a sequence number may be used again. */
class VigilHttpTransportTest {
    private val loopback = InetAddress.getLoopbackAddress()

    /** Answers one request with [answer], or hangs up without one, and returns the reply and how often it was asked. */
    private fun ask(answer: String?): Pair<VigilReply, Int> {
        var asked = 0
        ServerSocket(0, 5, loopback).use { server ->
            val answering = thread {
                runCatching {
                    while (true) {
                        server.accept().use { socket ->
                            asked += 1
                            val request = ByteArray(4_096)
                            var text = ""
                            while (!text.endsWith("{\"seq\":1}")) {
                                text += String(request, 0, socket.getInputStream().read(request))
                            }
                            answer?.let { socket.getOutputStream().write(it.toByteArray()) }
                        }
                    }
                }
            }
            val url = "http://${loopback.hostAddress}:${server.localPort}/"
            val reply = VigilHttpTransport().post(url, "/api/v1/heartbeat", emptyMap(), "{\"seq\":1}".toByteArray())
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
        val reply = VigilHttpTransport().post("http://${loopback.hostAddress}:$port", "/", emptyMap(), ByteArray(1))
        assertTrue(reply is VigilReply.NotConnected)
    }
}
