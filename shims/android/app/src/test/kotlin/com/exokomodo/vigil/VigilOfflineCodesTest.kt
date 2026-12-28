// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import java.math.BigInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Codes that the ally gives over the telephone, on a phone without a network. Rust is the real library. */
class VigilOfflineCodesTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val ally = TestAlly()
    private val apps = TestPhoneApps().apply { install(GAME) }
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val logged = mutableListOf<String>()
    private val stateFile by lazy { File(folder.root, "device-state.json") }
    private lateinit var client: VigilDeviceClient

    @Before
    fun enroll() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        startApp()
        server.enrolledModeratorPk = ally.publicKey
        server.policy = ally.policy(1, deny = "denied.test", apps = "{\"deny\":[\"$GAME\"]}")
        server.initialPolicy = server.policy
        client.run()
        assertTrue(isClosed())
    }

    /** As after Android ended the app. */
    private fun startApp() {
        VigilRuntimeState.clear()
        val settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        client = VigilDeviceClient(
            { settings },
            VigilStateStore(stateFile),
            key,
            server,
            facts,
            events,
            VigilLists(folder.root, server, { it() }) { },
            VigilUsage(VigilStateStore(File(folder.root, "usage.json")), TestUsageSource(facts), events) { },
            journalIn(folder.root, key, events),
            VigilAppBlocks(VigilStateStore(File(folder.root, "blocked-apps.json")), apps, { client.beginGrantUse(it) }, events) { },
            TestPhoneRelease(),
        ) { logged += it }
        client.enforceStored()
    }

    private fun restartPhone(monotonic: Long) {
        facts.bootName += "1"
        facts.monotonic = monotonic
        startApp()
    }

    private fun goOffline(tries: Int = 20) = repeat(tries) { server.next += { VigilReply.NotConnected("test") } }

    private val codes get() = client.offlineCodes

    /** What the ally reads out for the [challenge], as `compute_response_code` in `vigil-core` makes it. */
    private fun codeFor(challenge: String, action: Int, deviceId: String = Kat.deviceId, secret: Byte = 7): String {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(ByteArray(32) { secret }, "HmacSHA256")) }
        mac.update("exokomodo-vigil-v1-offline$deviceId${challenge.replace("-", "")}".toByteArray())
        mac.update(action.toByte())
        val tag = BigInteger(1, mac.doFinal().copyOf(5))
        val text = (7 downTo 0).map { ALPHABET[tag.shiftRight(it * 5).toInt() and 31] }.joinToString("")
        return "$action-${text.take(4)}-${text.drop(4)}"
    }

    private fun use(action: Int) = codes.redeem(codeFor(codes.challenge()!!, action))

    private fun siteIsOpen(): Boolean {
        val decisions = VigilDecisions({ client.beginGrantUse(it) }, { what, _ -> error(what) }, { })
        return decisions.dns(VigilRuntimeState.snapshot()!!, dnsQuery("denied.test"))?.getString("action") == "allow"
    }

    private fun isOpen() = siteIsOpen() && apps.isOpen(GAME)

    private fun isClosed() = !siteIsOpen() && !apps.isOpen(GAME)

    private fun refusalOf(result: VigilCodeResult) = (result as VigilCodeResult.Refused).code

    @Test
    fun `a code opens sites and apps without a connection for as long as it says, and reports go on`() {
        goOffline()
        assertEquals(VigilCodeResult.Accepted, use(CAPTIVE_15M))
        assertTrue(siteIsOpen())
        assertEquals(900L, codes.leftSecs())
        client.run()
        assertTrue(isOpen())

        facts.pass(880)
        // The next look at the apps comes in time, also while the server is out of reach.
        assertEquals(VigilDeviceClient.SHORTEST_WAIT_SECS, client.run())
        assertTrue(isOpen())
        facts.pass(20)
        assertFalse(siteIsOpen())
        assertNull(codes.leftSecs())
        client.run()
        assertTrue(isClosed())

        server.next.clear()
        val before = server.heartbeats.size
        client.run()
        assertTrue(server.heartbeats.size > before)
        val used = server.heartbeats.drop(before).flatMap { it.events }.single { it.getString("kind") == "OFFLINE_UNLOCK_USED" }
        assertEquals("captive_15m", used.getJSONObject("metadata").getString("action"))
        assertEquals("WARN", used.getString("severity"))
    }

    @Test
    fun `a wrong code, one for another phone and one that was used open nothing`() {
        val challenge = codes.challenge()!!
        val right = codeFor(challenge, PAUSE_1H)
        for (wrong in listOf(
            "2-0000-0000",
            "some words",
            codeFor(challenge, PAUSE_1H, deviceId = "dev_other"),
            codeFor(challenge, PAUSE_1H, secret = 8),
        )) {
            assertEquals("wrong_code", refusalOf(codes.redeem(wrong)))
            assertTrue(isClosed())
        }
        // A wrong one does not use up the challenge.
        assertEquals(challenge, codes.challenge())
        assertEquals(VigilCodeResult.Accepted, codes.redeem(right))
        facts.pass(3_600)
        assertNull(refusalOf(codes.redeem(right)))
        assertNotEquals(challenge, codes.challenge())
        assertEquals("wrong_code", refusalOf(codes.redeem(right)))
        assertFalse(siteIsOpen())
        assertTrue(logged.none { "some words" in it || right in it || challenge in it })
    }

    @Test
    fun `after five wrong codes the right one has to wait, also after a restart of the app and of the phone`() {
        assertNotNull(codes.challenge())
        repeat(5) { assertEquals("wrong_code", refusalOf(codes.redeem("2-0000-0000"))) }
        assertEquals(3_600L, (use(PAUSE_1H) as VigilCodeResult.Wait).secs)
        startApp()
        facts.pass(600)
        assertEquals(3_000L, (use(PAUSE_1H) as VigilCodeResult.Wait).secs)
        // The clock begins again, so nobody knows how long the phone was off.
        restartPhone(monotonic = 10)
        assertEquals(3_600L, (use(PAUSE_1H) as VigilCodeResult.Wait).secs)
        assertTrue(isClosed())
    }

    @Test
    fun `a restart of the app changes nothing, and a restart of the phone closes everything`() {
        for (monotonic in listOf(10L, 1_000_000L)) {
            assertEquals(VigilCodeResult.Accepted, use(PAUSE_24H))
            facts.pass(600)
            startApp()
            assertEquals(86_400L - 600, codes.leftSecs())
            assertTrue(siteIsOpen())
            restartPhone(monotonic)
            assertNull(codes.leftSecs())
            assertFalse(siteIsOpen())
            client.run()
            assertTrue(isClosed())
        }
    }

    @Test
    fun `it is no grant, and what the server says about grants does not touch it`() {
        assertEquals(VigilCodeResult.Accepted, use(PAUSE_1H))
        server.grants = listOf(ally.grant("grt_1", domain = "other.test", secs = 600))
        client.run()
        assertEquals(listOf("grt_1"), VigilRuntimeState.grants().map { it.id })
        assertTrue(isOpen())
        server.grants = emptyList()
        server.policy = ally.policy(2, deny = "denied.test", apps = "{\"deny\":[\"$GAME\"]}")
        client.run()
        assertEquals(2L, VigilRuntimeState.policy()?.version)
        assertTrue(isOpen())
        facts.pass(3_600)
        client.run()
        assertTrue(isClosed())
    }

    @Test
    fun `the clock that the user can set does not count`() {
        goOffline()
        facts.wall -= 86_400
        assertEquals(VigilCodeResult.Accepted, use(CAPTIVE_15M))
        assertTrue(VigilRuntimeState.snapshot()!!.clockTampered)
        assertTrue(siteIsOpen())
        facts.wall -= 86_400
        facts.monotonic += 899
        assertTrue(siteIsOpen())
        facts.monotonic += 1
        assertFalse(siteIsOpen())
    }

    @Test
    fun `without knowing which start of the phone this is, nothing opens`() {
        facts.bootName = ""
        assertEquals("start_unknown", refusalOf(use(PAUSE_1H)))
        assertTrue(isClosed())
        facts.bootName = "4"
        assertEquals(VigilCodeResult.Accepted, use(PAUSE_1H))
        facts.bootName = ""
        startApp()
        assertFalse(siteIsOpen())
    }

    @Test
    fun `a second code never shortens the first`() {
        assertEquals(VigilCodeResult.Accepted, use(PAUSE_1H))
        facts.pass(60)
        assertEquals(VigilCodeResult.Accepted, use(CAPTIVE_15M))
        assertEquals(3_540L, codes.leftSecs())
    }

    @Test
    fun `a challenge stays until it was used, and none comes twice`() {
        val first = codes.challenge()
        startApp()
        assertEquals(first, codes.challenge())
        val seen = mutableSetOf(first)
        repeat(3) {
            assertEquals(VigilCodeResult.Accepted, use(CAPTIVE_15M))
            assertTrue(seen.add(codes.challenge()))
        }
    }

    @Test
    fun `what cannot be read opens nothing and does not stand in the way`() {
        assertEquals(VigilCodeResult.Accepted, use(PAUSE_1H))
        val state = org.json.JSONObject(stateFile.readText())
        state.getJSONObject(VigilOfflineCodes.NAME).getJSONObject("opening").put("action", "open_all")
        stateFile.writeText(state.toString())
        startApp()
        assertFalse(siteIsOpen())
        assertEquals(VigilCodeResult.Accepted, use(PAUSE_1H))
        assertTrue(siteIsOpen())
    }

    @Test
    fun `nothing opens if it cannot be saved`() {
        val challenge = codes.challenge()!!
        val before = stateFile.readText()
        // A folder in the place of the file that is written first.
        val blocked = File(folder.root, "device-state.json.next").apply { mkdirs() }
        File(blocked, "in the way").writeText("")
        assertNull(refusalOf(codes.redeem(codeFor(challenge, PAUSE_1H))))
        assertEquals(before, stateFile.readText())
        assertTrue(isClosed())
        assertNull(codes.leftSecs())
    }

    @Test
    fun `a phone that is not enrolled has no challenge`() {
        stateFile.delete()
        startApp()
        assertNull(codes.challenge())
        assertNull(refusalOf(codes.redeem("2-0000-0000")))
        assertEquals(0, JSONArray(events.nextBatch().events.filter { it.kind == "OFFLINE_UNLOCK_USED" }).length())
    }

    private companion object {
        const val GAME = "com.example.game"
        const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        const val CAPTIVE_15M = 1
        const val PAUSE_1H = 2
        const val PAUSE_24H = 3
    }
}
