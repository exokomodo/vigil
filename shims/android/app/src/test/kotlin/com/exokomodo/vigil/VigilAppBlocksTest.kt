// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** From a signed policy to the apps that Android suspends and the events for the server, with the real `vigil-ffi`. */
class VigilAppBlocksTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val facts = TestFacts()
    private val server = TestServer(facts)
    private val key = TestKey()
    private val ally = TestAlly()
    private val phone = TestPhoneApps()
    private val log = mutableListOf<String>()
    private val events = VigilEventQueue(TestPreferences()) { facts.wall }
    private val file by lazy { File(folder.root, "blocked-apps.json") }
    private lateinit var blocks: VigilAppBlocks
    private lateinit var client: VigilDeviceClient

    @Before
    fun enroll() {
        VigilRuntimeState.monotonicSecs = { facts.monotonic }
        VigilRuntimeState.wallUnixSecs = { facts.wall }
        VigilLiveCounters.handOver { }
        phone.install(BET, GAME, OTHER)
        restart()
        server.enrolledModeratorPk = ally.publicKey
        server.policy = ally.policy(1, apps = NEVER)
        server.initialPolicy = server.policy
    }

    private fun restart() {
        VigilRuntimeState.clear()
        val settings = VigilProvisioningExtras("https://vigil.example.test", "token", ally.publicKey, "TIER_2_HARDENED")
        blocks = VigilAppBlocks(VigilStateStore(file), phone, { client.beginGrantUse(it) }, events) { log += it }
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
            blocks,
            TestPhoneRelease(),
        ) { log += it }
    }

    /** Run the client, and return what its heartbeats said about apps, such as `APPS_BLOCKED [named] []`. */
    private fun run(): List<String> {
        server.received.clear()
        client.run()
        facts.pass(300)
        val sent = server.heartbeats.flatMap { heartbeat ->
            val all = heartbeat.body.getJSONArray("events")
            (0 until all.length()).map(all::getJSONObject)
        }
        val reports = sent.filter { it.getString("kind").startsWith("APP") }
        for (report in reports) {
            assertEquals(if (report.getString("kind") == "APPS_BLOCKED") "INFO" else "WARN", report.getString("severity"))
        }
        return reports.map { report ->
            val metadata = report.getJSONObject("metadata")
            val lists = listOf("blocked", "not_blocked").map { name ->
                metadata.optJSONArray(name)?.toList()?.joinToString(",", "[", "]") ?: "?"
            }
            "${report.getString("kind")} ${lists[0]} ${lists[1]}"
        }
    }

    private fun assertNoNames() {
        val texts = server.received.map { it.body.toString() } + log
        for (name in listOf(BET, GAME, OTHER)) assertTrue(texts.none { name in it })
    }

    @Test
    fun `apps are suspended with the first policy and reported once without names`() {
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
        assertNoNames()
        assertFalse(phone.isOpen(BET))
        assertFalse(phone.isOpen(GAME))
        assertTrue(phone.isOpen(OTHER))
        assertEquals(emptyList<String>(), run())
        restart()
        assertEquals(emptyList<String>(), run())
    }

    @Test
    fun `denying the websites suspends nothing and says nothing about apps`() {
        server.initialPolicy = ally.policy(1, deny = "bet.test")
        server.policy = server.initialPolicy
        assertEquals(emptyList<String>(), run())
        assertTrue(phone.isOpen(BET))
    }

    @Test
    fun `an app that is installed later is suspended at once and reported with the next heartbeat`() {
        phone.installed.remove(BET)
        assertEquals(listOf("APPS_BLOCKED [named] []"), run())
        phone.install(BET)
        blocks.check()
        assertFalse(phone.isOpen(BET))
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
    }

    @Test
    fun `a new policy opens apps again also after a restart and with a damaged file`() {
        for ((version, damage) in listOf<() -> Unit>(
            { },
            { file.writeText("not JSON") },
            { file.writeText("{\"ours\":3}") },
            { file.delete() },
        ).withIndex()) {
            server.policy = ally.policy(2L * version + 1, apps = NEVER)
            run()
            assertFalse(phone.isOpen(BET))
            damage()
            restart()
            server.policy = ally.policy(2L * version + 2)
            run()
            assertTrue(phone.isOpen(BET))
            assertTrue(phone.isOpen(GAME))
        }
    }

    @Test
    fun `what others suspended stays suspended`() {
        phone.installed.getValue(OTHER) += "somebody else"
        run()
        server.policy = ally.policy(2)
        run()
        assertTrue(phone.isOpen(GAME))
        assertFalse(phone.isOpen(OTHER))
    }

    @Test
    fun `it is saved which apps will be suspended before that happens`() {
        var seen = emptyList<Any>()
        phone.beforeChange = { names, _ ->
            seen = JSONObject(file.readText()).getJSONArray("ours").toList()
            assertEquals(names, seen)
        }
        run()
        assertEquals(listOf(BET, GAME), seen)
    }

    @Test
    fun `nothing is suspended that cannot be remembered and that is reported once`() {
        val blocked = File(folder.root, "blocked-apps.json.next").apply { mkdir() }
        assertEquals(listOf("APP_NOT_BLOCKED [] [gambling,named]"), run())
        assertTrue(phone.isOpen(BET))
        assertEquals(emptyList<String>(), run())
        blocked.delete()
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
        assertFalse(phone.isOpen(BET))
    }

    @Test
    fun `an app that somebody else opened is reported and suspended again`() {
        run()
        phone.installed.getValue(BET).clear()
        assertEquals(
            listOf("APP_NOT_BLOCKED [named] [gambling]", "APPS_BLOCKED [gambling,named] []"),
            run(),
        )
        assertFalse(phone.isOpen(BET))
    }

    @Test
    fun `a pause opens apps at once and they are suspended when it ends`() {
        run()
        server.grants = listOf(ally.grant("grt_1", "pause_filtering", null, beginsAt = facts.wall, secs = 400))
        server.received.clear()
        assertEquals("the next run comes when the pause ends", 403L, client.run())
        assertTrue(phone.isOpen(BET))
        assertTrue(phone.isOpen(GAME))
        facts.pass(403)
        server.grants = emptyList()
        assertEquals(900L, client.run())
        assertFalse(phone.isOpen(BET))
        assertFalse(phone.isOpen(GAME))
    }

    @Test
    fun `a grant opens only its app and a single use begins when it arrives`() {
        run()
        server.grants = listOf(ally.grant("grt_1", "allow_app", GAME, singleUse = true, beginsAt = facts.wall))
        run()
        assertTrue(phone.isOpen(GAME))
        assertFalse(phone.isOpen(BET))
        facts.pass(3_600)
        run()
        assertFalse(phone.isOpen(GAME))
    }

    /** The next full hour from now on, so that it lies ahead. */
    private fun nextHour(): Long = (facts.wall / 3_600 + 1) * 3_600

    /** A policy that blocks the game with a limit and gambling apps with a curfew, for an hour from [begin] on. */
    private fun hourPolicy(version: Long, begin: Long): JSONObject {
        fun clock(secs: Long) = "%02d:%02d".format(secs / 3_600 % 24, secs / 60 % 60)
        val window = "\"block_end_local\":\"${clock(begin + 3_600)}\",\"block_start_local\":\"${clock(begin)}\"," +
            "\"days\":[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\",\"sat\",\"sun\"]"
        return ally.policy(
            version,
            apps = "{\"deny\":[],\"limits\":[{\"apps\":[\"$GAME\"],\"blocked_schedules\":[{$window}],\"id\":\"hour\"," +
                "\"mode\":\"strict\"}],\"schedules\":[{\"apps\":[\"category:gambling\"],$window,\"id\":\"curfew\"," +
                "\"timezone\":\"UTC\"}]}",
        )
    }

    @Test
    fun `apps close when their hours begin and open when they end`() {
        val begin = nextHour()
        server.policy = hourPolicy(1, begin)
        server.initialPolicy = server.policy
        facts.pass(begin - 300 - facts.wall)
        run()
        assertTrue(phone.isOpen(BET))
        // The alarm comes for the beginning, and not only for the next heartbeat.
        facts.pass(begin - 100 - facts.wall)
        val wait = checkNotNull(client.run())
        assertTrue("$wait", wait in 100L..105L)
        facts.pass(wait)
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
        assertFalse(phone.isOpen(BET))
        assertFalse(phone.isOpen(GAME))
        assertTrue(phone.isOpen(OTHER))
        assertNoNames()
        facts.pass(begin + 3_603 - facts.wall)
        assertEquals(listOf("APPS_BLOCKED [] []"), run())
        assertTrue(phone.isOpen(BET))
        assertTrue(phone.isOpen(GAME))
    }

    @Test
    fun `a new time zone counts at the next check and an unknown one closes and is reported`() {
        val begin = nextHour() + 2 * 3_600
        server.policy = hourPolicy(1, begin)
        server.initialPolicy = server.policy
        run()
        assertTrue(phone.isOpen(GAME))
        phone.utcOffsetMin = (begin - facts.wall).toInt() / 60 + 1
        blocks.check()
        assertFalse(phone.isOpen(GAME))
        phone.utcOffsetMin = 0
        blocks.check()
        assertTrue(phone.isOpen(GAME))
        run()
        phone.utcOffsetMin = null
        assertEquals(listOf("APP_NOT_BLOCKED ? ?"), run() + run())
        assertFalse(phone.isOpen(GAME))
        assertFalse(phone.isOpen(BET))
        assertEquals(emptyList<String>(), run())
    }

    @Test
    fun `after a restart without a connection nothing opens by the clock of the phone`() {
        val begin = facts.wall / 3_600 * 3_600
        server.policy = hourPolicy(1, begin)
        server.initialPolicy = server.policy
        run()
        assertFalse(phone.isOpen(GAME))
        restart()
        // By the clock of the phone the hour is over, and there is no server to confirm that.
        facts.wall += 2 * 3_600
        repeat(3) {
            server.next += { VigilReply.NotConnected("test") }
            client.run()
            facts.pass(60)
            assertFalse(phone.isOpen(GAME))
        }
        run()
        assertTrue(phone.isOpen(GAME))
        assertTrue(phone.isOpen(BET))
    }

    @Test
    fun `an app that the phone needs stays open and is reported`() {
        phone.roles["launcher"] = listOf(GAME)
        assertEquals(listOf("APP_NOT_BLOCKED [gambling] [named]"), run())
        assertTrue(phone.isOpen(GAME))
    }

    @Test
    fun `without an answer about a role nothing is suspended`() {
        val all = phone.roles.toMap()
        val reports = all.keys.flatMap { role ->
            phone.roles.putAll(all)
            phone.roles.remove(role)
            val sent = run()
            assertTrue(role, phone.isOpen(BET))
            assertTrue(role, phone.isOpen(GAME))
            assertNoNames()
            sent
        }
        assertEquals("told once", listOf("APP_NOT_BLOCKED [] [gambling,named]"), reports)
        phone.roles.putAll(all)
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
    }

    @Test
    fun `an app that Android refuses or does not tell about is reported and never counts as blocked`() {
        phone.refused += BET
        assertEquals(listOf("APP_NOT_BLOCKED [named] [gambling]"), run())
        phone.refused.clear()
        phone.silent += BET
        assertEquals(emptyList<String>(), run())
        assertEquals(listOf("APP_NOT_BLOCKED ? ?"), run())
        phone.silent.clear()
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
    }

    @Test
    fun `if Android does not say what is suspended that is reported once and tried again`() {
        phone.givesSuspended = false
        assertEquals(listOf("APP_NOT_BLOCKED ? ?"), run())
        assertEquals(emptyList<String>(), run())
        phone.givesSuspended = true
        assertEquals(listOf("APPS_BLOCKED [gambling,named] []"), run())
    }

    @Test
    fun `without a policy nothing happens`() {
        assertEquals(null, blocks.check())
        assertTrue(phone.isOpen(BET))
        assertTrue(events.isEmpty())
    }

    private fun JSONArray.toList(): List<Any> = (0 until length()).map(::get)

    private companion object {
        const val BET = "com.draftkings.sportsbook"
        const val GAME = "org.example.game"
        const val OTHER = "org.example.other"

        /** Blocks gambling apps at every hour, and the game by name. */
        const val NEVER = "{\"deny\":[\"$GAME\"],\"schedules\":[{\"apps\":[\"category:gambling\"]," +
            "\"block_end_local\":\"00:00\",\"block_start_local\":\"00:00\"," +
            "\"days\":[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\",\"sat\",\"sun\"]," +
            "\"id\":\"never\",\"timezone\":\"Europe/Oslo\"}]}"
    }
}
