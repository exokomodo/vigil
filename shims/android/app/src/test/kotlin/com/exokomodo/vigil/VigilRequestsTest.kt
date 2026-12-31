// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Requests to the ally, from what the user types to what the phone shows about the answer. */
class VigilRequestsTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val ally = TestAlly()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val file by lazy { File(folder.root, "request.json") }
    private val awaited by lazy { File(folder.root, "awaited-answers.json") }
    private val logged = mutableListOf<String>()
    private val told = mutableListOf<JSONObject>()
    private lateinit var client: VigilDeviceClient
    private lateinit var requests: VigilRequests

    @Before
    fun enroll() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        restart()
        server.enrolledModeratorPk = ally.publicKey
        server.policy = ally.policy(1, deny = "denied.test")
        server.initialPolicy = server.policy
        client.run()
        server.received.clear()
    }

    private fun restart() {
        VigilRuntimeState.clear()
        val settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        client = VigilDeviceClient(
            { settings },
            VigilStateStore(File(folder.root, "device-state.json")),
            key,
            server,
            facts,
            events,
            VigilLists(folder.root, server, { it() }) { },
            VigilUsage(VigilStateStore(File(folder.root, "usage.json")), TestUsageSource(facts), events) { },
            journalIn(folder.root, key, events),
            noAppBlocks(folder.root, events),
            TestPhoneRelease(),
        ) { logged += it }
        requests = newRequests()
    }

    private fun newRequests() =
        VigilRequests(
            VigilStateStore(file),
            VigilStateStore(awaited),
            { path, body -> client.sendSigned(path, body) },
            { told += it },
        ) { logged += it }

    /** What the user was told since the last call. */
    private fun news(): List<VigilAnswer?> = told.map(::answerOf).also { told.clear() }

    private fun site(address: String = "https://denied.test/page") = JSONObject().put("kind", "site").put("address", address)

    private fun ask() = requests.ask(site(), 3_600, REASON)

    private fun askAndSend() {
        ask()
        requests.sendWaiting(byItself = false)
    }

    private fun sent() = server.received.filter { it.path == REQUESTS_PATH && it.body.length() > 0 }

    private fun state(): JSONObject = requests.shown().listed!!.first()

    private fun approve(grant: JSONObject, id: String) {
        server.requests[0].put("status", "approved").put("grant_id", id)
        server.grants = listOf(grant)
        requests.refresh()
    }

    private fun isOpen(): Boolean {
        val decisions = VigilDecisions({ client.beginGrantUse(it) }, { _, _ -> }, { })
        return decisions.dns(VigilRuntimeState.snapshot()!!, dnsQuery("denied.test"))?.getString("action") == "allow"
    }

    @Test
    fun `a request goes out signed, and only the ally's grant opens the site`() {
        askAndSend()
        val request = sent().single()
        assertEquals(setOf("X-Device-Id", "X-Device-Timestamp", "X-Device-Signature"), request.headers.keys)
        assertEquals("domain:denied.test", request.body.getString("requested_scope"))
        assertEquals(REASON, request.body.getString("user_reason"))
        assertNull(requests.shown().waiting)
        assertEquals("waiting", state().getString("state"))
        client.run()
        assertFalse(isOpen())

        approve(ally.grant("grt_1", secs = 600), "grt_1")
        // The server says so, and the phone has no grant yet.
        assertEquals("approval_missing", state().getString("state"))
        assertFalse(isOpen())
        client.run()
        assertEquals("approved", state().getString("state"))
        assertEquals(Kat.now + 600, state().getLong("ends_at"))
        assertTrue(isOpen())
        facts.pass(610)
        assertEquals("over", state().getString("state"))
        assertFalse(isOpen())
    }

    @Test
    fun `an approval by a stranger, for another device or that is over is not shown as one`() {
        askAndSend()
        for (grant in listOf(
            ally.grant("grt_1", signedBy = TestAlly()),
            ally.grant("grt_1", deviceId = "dev_other"),
            ally.grant("grt_1", beginsAt = Kat.now - 900, secs = 600),
        )) {
            approve(grant, "grt_1")
            client.run()
            assertEquals("approval_missing", state().getString("state"))
            assertFalse(isOpen())
        }
    }

    @Test
    fun `a refusal by the ally is shown`() {
        askAndSend()
        server.requests[0].put("status", "denied")
        requests.refresh()
        assertEquals("refused", state().getString("state"))
    }

    @Test
    fun `the user is told once of each answer, also after a restart, and of a yes only with its grant`() {
        assertFalse(requests.isAwaiting())
        askAndSend()
        assertTrue(requests.isAwaiting())
        requests.refresh()
        assertEquals(emptyList<VigilAnswer>(), news())

        restart()
        client.run()
        assertTrue(requests.isAwaiting())
        approve(ally.grant("grt_1", secs = 600), "grt_1")
        // Nothing is open yet.
        assertEquals(emptyList<VigilAnswer>(), news())
        assertTrue(requests.isAwaiting())
        client.run()
        requests.refresh()
        assertEquals(listOf(VigilAnswer.YES), news())
        assertFalse(requests.isAwaiting())
        requests.refresh()
        restart()
        client.run()
        requests.refresh()
        facts.pass(610)
        requests.refresh()
        assertEquals(emptyList<VigilAnswer>(), news())

        for ((status, answer) in listOf("denied" to VigilAnswer.NO, "expired" to VigilAnswer.NONE)) {
            askAndSend()
            server.requests[0].put("status", status)
            requests.refresh()
            requests.refresh()
            assertEquals(listOf(answer), news())
        }
    }

    @Test
    fun `the user is told of a yes that came too late`() {
        askAndSend()
        server.requests[0].put("status", "approved").put("grant_id", "grt_1").put("approved_until", Kat.now + 600)
        facts.pass(610)
        requests.refresh()
        assertEquals(listOf(VigilAnswer.YES_AND_OVER), news())
    }

    @Test
    fun `without a list nobody is told anything, and the phone goes on waiting`() {
        // The request arrives, and the server does not list it right after that.
        server.next += {
            server.send("", REQUESTS_PATH, emptyMap(), sent().last().body.toString().toByteArray())
                .also { server.next += { VigilReply.Answer(500, "") } }
        }
        askAndSend()
        restart()
        client.run()
        assertTrue(requests.isAwaiting())
        server.requests[0].put("status", "denied")
        server.next += { VigilReply.NotConnected("test") }
        requests.refresh()
        assertEquals(emptyList<VigilAnswer>(), news())
        assertTrue(requests.isAwaiting())
        requests.refresh()
        assertEquals(listOf(VigilAnswer.NO), news())
    }

    @Test
    fun `what waits for an answer is kept as IDs only, and a damaged file is replaced`() {
        askAndSend()
        assertEquals("""{"awaited":["req_1"]}""", awaited.readText())
        awaited.writeText("not json")
        requests = newRequests()
        assertFalse(requests.isAwaiting())
        requests.refresh()
        assertTrue(requests.isAwaiting())
        server.requests[0].put("status", "denied")
        requests.refresh()
        assertEquals(listOf(VigilAnswer.NO), news())

        askAndSend()
        requests.end()
        assertFalse(requests.isAwaiting())
        assertFalse("req_" in awaited.readText())
    }

    @Test
    fun `what cannot be asked is refused before anything is saved or sent`() {
        for ((askedFor, reason, code) in listOf(
            Triple(site(), " ", "no_reason"),
            Triple(site("words"), REASON, "not_a_website"),
            Triple(site("github.io").put("whole_site", true), REASON, "shared_domain"),
            Triple(JSONObject().put("kind", "app").put("name", "category:games"), REASON, "not_an_app"),
        )) {
            val refusal = runCatching { requests.ask(askedFor, 3_600, reason) }.exceptionOrNull() as VigilRefusal
            assertEquals(code, refusal.code)
        }
        assertFalse(file.exists())
        assertNull(requests.shown().waiting)
        requests.sendWaiting(byItself = false)
        assertTrue(server.received.isEmpty())
    }

    @Test
    fun `without a connection the request stays, also after a restart, and goes out once by itself`() {
        server.next += { VigilReply.NotConnected("test") }
        askAndSend()
        assertEquals("not_reached", requests.shown().waiting?.result)
        server.next += { VigilReply.NotConnected("test") }
        assertFalse(requests.sendWaiting(byItself = true))
        assertTrue(requests.shown().waiting!!.triesAgain)
        restart()
        client.run()
        server.received.clear()
        assertEquals("not_reached", requests.shown().waiting?.result)
        // Once, so that only one heartbeat follows.
        assertEquals(listOf(true, false), List(2) { requests.sendWaiting(byItself = true) })
        assertEquals(1, sent().size)
        assertEquals(REASON, sent().single().body.getString("user_reason"))
        assertNull(requests.shown().waiting)
    }

    @Test
    fun `after no answer the phone looks at the list first, so the ally does not get it twice`() {
        // It arrived, and only the answer was lost.
        server.next += {
            server.send("", REQUESTS_PATH, emptyMap(), sent().last().body.toString().toByteArray())
            VigilReply.NoAnswer("test")
        }
        askAndSend()
        assertEquals("no_answer", requests.shown().waiting?.result)
        assertEquals(1, server.requests.size)
        requests.sendWaiting(byItself = true)
        assertNull(requests.shown().waiting)
        assertEquals(1, server.requests.size)
        assertEquals("waiting", state().getString("state"))
    }

    @Test
    fun `after no answer a request that did not arrive is sent again, and only by the user if nobody can tell`() {
        server.next += { VigilReply.NoAnswer("test") }
        askAndSend()
        // An older server does not list them.
        server.next += { VigilReply.Answer(405, "") }
        requests.sendWaiting(byItself = true)
        assertEquals("no_answer", requests.shown().waiting?.result)
        assertTrue(server.requests.isEmpty())
        requests.sendWaiting(byItself = true)
        assertNull(requests.shown().waiting)
        assertEquals(1, server.requests.size)

        server.next += { VigilReply.NoAnswer("test") }
        askAndSend()
        server.next += { VigilReply.Answer(405, "") }
        requests.sendWaiting(byItself = false)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun `a first try that arrived is still found after more tries that nobody can tell about`() {
        val later = listOf(VigilReply.NoAnswer("test"), VigilReply.NotConnected("test"), VigilReply.Answer(429, ""))
        for ((place, reply) in later.withIndex()) {
            server.next += {
                server.send("", REQUESTS_PATH, emptyMap(), sent().last().body.toString().toByteArray())
                VigilReply.NoAnswer("test")
            }
            askAndSend()
            facts.pass(3_600)
            // The list cannot be read, and the user sends it again.
            server.next += { VigilReply.Answer(405, "") }
            server.next += { reply }
            requests.sendWaiting(byItself = false)
            assertEquals("no_answer", requests.shown().waiting?.result)
            facts.pass(3_600)
            requests.sendWaiting(byItself = true)
            assertNull(requests.shown().waiting)
            assertEquals(place + 1, server.requests.size)
        }
    }

    @Test
    fun `what the server refuses stays with the user and is not sent again by itself`() {
        server.next += { VigilReply.Answer(422, "") }
        askAndSend()
        assertEquals("refused", requests.shown().waiting?.result)
        assertFalse(requests.shown().waiting!!.triesAgain)
        requests.sendWaiting(byItself = true)
        assertEquals(1, sent().size)
        requests.sendWaiting(byItself = false)
        assertEquals(1, server.requests.size)
    }

    @Test
    fun `too many requests are kept for later`() {
        server.next += { VigilReply.Answer(429, "") }
        askAndSend()
        assertEquals("too_many", requests.shown().waiting?.result)
        requests.sendWaiting(byItself = true)
        assertNull(requests.shown().waiting)
    }

    @Test
    fun `a list that cannot be fetched is not taken for an empty one`() {
        assertNull(requests.shown().listed)
        assertFalse(requests.shown().isCurrent)
        for (reply in listOf(VigilReply.NotConnected("test"), VigilReply.Answer(200, "{}"), VigilReply.Answer(500, ""))) {
            server.next += { reply }
            requests.refresh()
            assertNull(requests.shown().listed)
        }
        requests.refresh()
        assertEquals(0, requests.shown().listed?.size)
        assertTrue(requests.shown().isCurrent)

        askAndSend()
        server.next += { VigilReply.NoAnswer("test") }
        requests.refresh()
        // What was known stays, and is no longer called current.
        assertEquals("waiting", state().getString("state"))
        assertFalse(requests.shown().isCurrent)
    }

    @Test
    fun `the reason is on the phone only until the server has it, and never in the log or an event`() {
        server.next += { VigilReply.NotConnected("test") }
        askAndSend()
        assertTrue(REASON in file.readText())
        requests.sendWaiting(byItself = true)
        val onDisk = folder.root.walk().filter { it.isFile }.map { it.readText() }.toList()
        assertTrue(onDisk.none { REASON in it || "domain:denied.test" in it })
        assertTrue(requests.shown().listed!!.none { REASON in it.toString() })

        server.next += { VigilReply.Answer(422, "") }
        askAndSend()
        requests.discard()
        assertFalse(REASON in file.readText())
        assertNull(requests.shown().waiting)

        client.run()
        val reported = server.heartbeats.flatMap { it.events }.toString() + events.nextBatch().events.map { it.detail }
        assertTrue((logged + reported).none { REASON in it || "denied.test" in it })
    }

    @Test
    fun `a request is called sent once the server has it, and never because it was dropped`() {
        server.next += { VigilReply.NotConnected("test") }
        askAndSend()
        assertFalse(requests.shown().hasArrived)
        requests.discard()
        assertNull(requests.shown().waiting)
        assertFalse(requests.shown().hasArrived)

        askAndSend()
        assertTrue(requests.shown().hasArrived)
        requests.forgetArrival()
        assertFalse(requests.shown().hasArrived)

        // It arrived, only the answer was lost, and the phone finds it on the list later.
        server.next += {
            server.send("", REQUESTS_PATH, emptyMap(), sent().last().body.toString().toByteArray())
            VigilReply.NoAnswer("test")
        }
        askAndSend()
        assertFalse(requests.shown().hasArrived)
        requests.sendWaiting(byItself = true)
        assertTrue(requests.shown().hasArrived)

        // The next one has not arrived only because the last one did.
        ask()
        assertFalse(requests.shown().hasArrived)
    }

    @Test
    fun `a request that arrived without an answer is still listed after the user dropped it`() {
        server.next += {
            server.send("", REQUESTS_PATH, emptyMap(), sent().last().body.toString().toByteArray())
            VigilReply.NoAnswer("test")
        }
        askAndSend()
        requests.discard()
        requests.refresh()
        assertEquals("waiting", state().getString("state"))
        assertTrue(requests.isAwaiting())
    }

    @Test
    fun `a damaged file is shown as lost and can be dropped`() {
        file.writeText("not json")
        assertEquals(VigilRequests.UNREADABLE, requests.shown().waiting?.result)
        requests.sendWaiting(byItself = false)
        assertTrue(server.received.isEmpty())
        requests.discard()
        assertNull(requests.shown().waiting)
        askAndSend()
        assertEquals(1, sent().size)
    }

    @Test
    fun `heartbeats go on while a request waits and during an approved pause`() {
        server.next += { VigilReply.NotConnected("test") }
        requests.ask(JSONObject().put("kind", "pause"), 3_600, REASON)
        requests.sendWaiting(byItself = false)
        client.run()
        assertEquals(1, server.heartbeats.size)
        requests.sendWaiting(byItself = true)
        approve(ally.grant("grt_1", scope = "pause_filtering", domain = null, secs = 3_600), "grt_1")
        client.run()
        assertTrue(isOpen())
        assertEquals("pause", state().getJSONObject("opens").getString("kind"))
        facts.pass(900)
        client.run()
        assertEquals(3, server.heartbeats.size)
    }

    @Test
    fun `a phone that is not enrolled sends nothing and keeps the request`() {
        val fresh = VigilRequests(VigilStateStore(file), VigilStateStore(awaited), { _, _ -> null }, { told += it }) { }
        fresh.ask(site(), 3_600, REASON)
        fresh.sendWaiting(byItself = false)
        assertNotNull(fresh.shown().waiting)
        assertTrue(server.received.isEmpty())
    }

    private companion object {
        const val REASON = "Parts for the bicycle"
    }
}
