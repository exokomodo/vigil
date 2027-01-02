// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Stand-ins for the phone and the server. Rust is the real library.

package com.exokomodo.vigil

import android.content.SharedPreferences
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** Keys, policies and names that `vigil-core` tests with too. */
internal object Kat {
    private val json = JSONObject(File(System.getProperty("vigil.testdata")!!).readText()).getJSONObject("examples")
    val now: Long = json.getLong("now")
    val moderatorPk: String = json.getString("ally_public_key")
    val deviceId: String = json.getString("device_id")
    const val USER_ID = "usr_01TEST"

    fun accepted(name: String): JSONObject = json.getJSONObject("policy_accepted").getJSONObject(name)

    fun refused(name: String): JSONObject = json.getJSONObject("policy_refused").getJSONObject(name)
}

/** An Ed25519 key that Java keeps in memory, for the device or the server. */
internal class TestKey : VigilDeviceKey {
    private val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    var gone = false

    val publicKey: String get() = ed25519PublicKeyB64(pair.public)

    override fun createIfMissing(): String = publicKey

    override fun sign(message: ByteArray): ByteArray {
        check(!gone) { "the key is gone" }
        return sign(pair.private, message)
    }

    private fun sign(key: PrivateKey, message: ByteArray): ByteArray =
        Signature.getInstance("Ed25519").run {
            initSign(key)
            update(message)
            sign()
        }

    /** As `sign_server_time` in `vigil-core` does. */
    fun signTime(unixSecs: Long, policyVersion: Long, deviceId: String = Kat.deviceId): String {
        val message = "exokomodo-vigil:server-time:v1\n$deviceId\n$unixSecs\n$policyVersion"
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sign(message.toByteArray()))
    }
}

/** A moderator who signs policies of their own. */
internal class TestAlly {
    private val key = TestKey()
    val publicKey: String get() = key.publicKey

    /** Canonical JSON, so the fields are in order. */
    fun policy(
        version: Long,
        list: TestList? = null,
        signedBy: TestAlly = this,
        beginsAt: Long = Kat.now,
        deny: String = "none.test",
        /** The section `apps`, in canonical form. */
        apps: String? = null,
        /** Deny a category without a list. */
        deniesAdult: Boolean = false,
        userId: String = Kat.USER_ID,
        /** The one device that the policy is for, or `null` for all of the user's devices. */
        deviceId: String? = null,
    ): JSONObject {
        val named = list?.let { ",\"list_bundle_sha256\":\"${it.digest}\"" }.orEmpty()
        val categories = if (list != null || deniesAdult) "\"categories\":{\"deny\":[\"adult\"]$named}," else ""
        val device = deviceId?.let { "\"device_id\":\"$it\"," }.orEmpty()
        val payload = "{${apps?.let { "\"apps\":$it," }.orEmpty()}$categories$device\"domains\":{\"deny\":[\"$deny\"]},\"expires_at\":${beginsAt + 86_400}," +
            "\"issued_at\":${Kat.now},\"not_before\":$beginsAt,\"policy_id\":\"pol_test\"," +
            "\"policy_version\":$version,\"user_id\":\"$userId\"}"
        return envelope("policy", payload, signedBy)
    }

    /** A release of the phone by this ally and [others]. */
    fun release(
        vararg others: TestAlly,
        id: String = "rel_test",
        deviceId: String = Kat.deviceId,
        holdersVersion: Long = 1,
        threshold: Int = 2,
        beginsAt: Long = Kat.now,
        secs: Long = 7 * 86_400,
    ): JSONObject =
        cosigned(
            "release",
            "{\"device_id\":\"$deviceId\",\"expires_at\":${beginsAt + secs},\"holders_version\":$holdersVersion," +
                "\"not_before\":$beginsAt,\"reason\":\"test\",\"release_id\":\"$id\",\"threshold\":$threshold}",
            listOf(this) + others,
        )

    /** A change to [holders], signed by this ally and [others]. */
    fun holderChange(holders: List<TestAlly>, vararg others: TestAlly, version: Long = 2, threshold: Int = 2): JSONObject =
        cosigned(
            "key-holders",
            "{\"device_id\":\"${Kat.deviceId}\",\"expires_at\":${Kat.now + 7 * 86_400}," +
                "\"holders\":${JSONArray(holders.map { it.publicKey })},\"not_before\":${Kat.now}," +
                "\"reason\":\"test\",\"threshold\":$threshold,\"version\":$version}",
            listOf(this) + others,
        )

    private fun cosigned(kind: String, payload: String, signers: List<TestAlly>): JSONObject {
        val signatures = signers.map { signer ->
            val signed = envelope(kind, payload, signer)
            signed.remove("payload_jcs")
            signed
        }
        return JSONObject().put("payload_jcs", payload).put("signatures", JSONArray(signatures))
    }

    /** A grant that begins at [Kat.now] and lasts [secs]. */
    fun grant(
        id: String,
        scope: String = "allow_domain",
        domain: String? = "denied.test",
        singleUse: Boolean = false,
        beginsAt: Long = Kat.now,
        secs: Long = 86_400,
        deviceId: String = Kat.deviceId,
        signedBy: TestAlly = this,
    ): JSONObject {
        val value = domain?.let { ",\"value\":\"$it\"" }.orEmpty()
        val payload = "{\"device_id\":\"$deviceId\",\"expires_at\":${beginsAt + secs},\"grant_id\":\"$id\"," +
            "\"issued_by_moderator_id\":\"mod_test\",\"not_before\":$beginsAt,\"reason\":\"test\"," +
            "\"scope\":{\"type\":\"$scope\"$value},\"single_use\":$singleUse}"
        return envelope("grant", payload, signedBy)
    }

    private fun envelope(kind: String, payload: String, signedBy: TestAlly): JSONObject {
        val message = "exokomodo-vigil:$kind:v1\n".toByteArray() + sha256(payload.toByteArray())
        val url = Base64.getUrlEncoder().withoutPadding()
        val keyId = sha256(Base64.getUrlDecoder().decode(signedBy.publicKey)).copyOf(12)
        return JSONObject()
            .put("moderator_key_id", "modkey_" + url.encodeToString(keyId))
            .put("payload_jcs", payload)
            .put("signature_ed25519", url.encodeToString(signedBy.key.sign(message)))
    }
}

/** A compiled list that has one site for the category `adult`. */
internal class TestList(site: String) {
    val bytes: ByteArray
    val digest: String
    val path: String get() = "/api/v1/device/category-lists/$digest"

    init {
        val name = site.split('.').reversed().joinToString(".").toByteArray()
        val category = "adult".toByteArray()
        val entries = 64 + 1 + category.size
        val payload = little(1 + category.size + 14 + name.size) {
            put(category.size.toByte()).put(category)
            putInt(0).put(name.size.toByte()).put(0).putLong(1).put(name)
        }
        val header = little(32) {
            put("VBLK0001".toByteArray())
            putShort(1).putShort(0).putInt(1).putInt(64).putInt(entries).putInt(entries + 14).putInt(0)
        }
        bytes = header + sha256(payload) + payload
        digest = sha256(payload).joinToString("") { "%02x".format(it) }
    }

    private fun little(size: Int, fill: ByteBuffer.() -> Unit): ByteArray =
        ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(fill).array()
}

private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

/** A phone whose two clocks a test moves. */
internal class TestFacts : VigilDeviceFacts {
    var monotonic = 1_000L
    var wall = Kat.now
    var bootName = "4"
    var measured = VigilMeasuredHealth(tunnelRunning = true, lockedDown = true, locks = VigilMeasuredLocks(true, emptyMap()), dnsAnswers = true)

    fun pass(secs: Long) {
        monotonic += secs
        wall += secs
    }

    override fun monotonicSecs() = monotonic
    override fun boot() = bootName
    override fun wallUnixSecs() = wall
    override fun deviceName() = "phone"
    override fun osVersion() = "14"
    override fun clientVersion() = "0.1.0"
    override fun protectionTier() = "TIER_2_HARDENED"

    /** Runs while the health is measured, which can take seconds. */
    var measuring: () -> Unit = {}

    override fun health(): VigilMeasuredHealth {
        measuring()
        return measured
    }

    override fun pause(secs: Long) = pass(secs)
}

/** What Android keeps about the use of apps. A test adds events as they would happen now. */
internal class TestUsageSource(private val facts: TestFacts) : VigilUsageSource {
    var access: Boolean? = true
    var boots = 1
    private val events = mutableListOf<JSONObject>()

    override fun wallMs() = facts.wall * 1_000
    override fun monotonicMs() = facts.monotonic * 1_000
    override fun bootCount() = boots
    override fun utcOffsetMin() = 0
    override fun hasAccess() = access

    /** As Android does, an empty list without access. */
    override fun events(fromMs: Long, untilMs: Long, types: Set<Int>): JSONArray? =
        JSONArray(
            events.filter {
                access == true && it.getInt("type") in types && it.getLong("time_ms") in fromMs until untilMs
            },
        )

    fun open(name: String) = add(1, name)

    /** Android pauses what is closed, and stops it once it cannot be seen. */
    fun close(name: String) {
        add(2, name)
        add(23, name)
    }

    private fun add(type: Int, name: String) {
        events += JSONObject().put("type", type).put("time_ms", wallMs()).put("package", name).put("class", "Main")
    }
}

/** A request as the server got it. */
internal class Received(val path: String, val headers: Map<String, String>, val body: JSONObject) {
    val seq: Long get() = body.getLong("seq")
    val events: List<JSONObject> get() = body.getJSONArray("events").let { all -> all.indices.map(all::getJSONObject) }
}

private val JSONArray.indices get() = 0 until length()

private fun hex(bytes: ByteArray) = sha256(bytes).joinToString("") { "%02x".format(it) }

/** What `vigil-server` signs of a whole answer. None of its fields has an object in it, so sorting them is enough. */
private fun TestKey.signAnswer(answer: JSONObject, requestBody: ByteArray): String {
    val content = answer.keys().asSequence().sorted().joinToString(",", "{", "}") { name ->
        val value = answer.get(name)
        "\"$name\":" + if (value is String) JSONObject.quote(value) else value.toString()
    }
    val message = "exokomodo-vigil:heartbeat-answer:v1\n${Kat.deviceId}\n" +
        hex(requestBody) + "\n" + hex(content.toByteArray())
    return Base64.getUrlEncoder().withoutPadding().encodeToString(sign(message.toByteArray()))
}

internal const val REQUESTS_PATH = "/api/v1/access-requests"

/** Answers like `vigil-server`, unless [next] has an answer of its own. */
internal class TestServer(private val facts: TestFacts) : VigilTransport {
    val key = TestKey()
    val received = mutableListOf<Received>()
    val heartbeats get() = received.filter { it.path == "/api/v1/heartbeat" }
    var initialPolicy: JSONObject? = null
    var enrolledModeratorPk = Kat.moderatorPk
    val next = ArrayDeque<() -> VigilReply>()

    /** What the phone sent when it asked for a release, which is not in [received]. */
    val releaseRequests = mutableListOf<Received>()

    /** The events that came outside a heartbeat, a list for each request. */
    val reports = mutableListOf<List<JSONObject>>()

    /** What it answers to those, if not what a server does. */
    var reportAnswer: (() -> VigilReply)? = null

    /** The entries of each journal request, which is not in [received]. */
    val journals = mutableListOf<List<JSONObject>>()

    /** What it answers to those, given the number of the last entry. */
    var journalAnswer: (Long) -> VigilReply = { VigilReply.Answer(200, JSONObject().put("last_seq", it).toString()) }

    /** The server took the report of a release, and takes nothing more. */
    var unenrolled = false

    /** What it answers then, whether that is right or not. */
    var releaseAnswer: () -> VigilReply = { releaseOffer() }

    fun releaseOffer(release: Any? = null, change: Any? = null): VigilReply = VigilReply.Answer(
        200,
        JSONObject()
            .put("release", release ?: JSONObject.NULL)
            .put("key_holder_change", change ?: JSONObject.NULL)
            .toString(),
    )

    /** What the server has for this device, and the lists by the path that it gives them out at. */
    var policy: JSONObject? = null

    /** What it hands out in place of the policy that it talks about. */
    var handedOut: JSONObject? = null

    /** The usage reports that it reads. An older one says nothing about them. */
    var usageVersion: Int? = null

    /** Whether it reads whether grants for one use were used. An older one refuses a heartbeat that says so. */
    var readsGrantUses = false

    /** Whether it reads reports about denied categories. An older one says nothing about them. */
    var readsCategories = false
    var readsLimits = false

    /** Whether it signs its whole answer to a heartbeat. An older one does not. */
    var signsAnswers = false
    private var lastBody = ByteArray(0)

    /** The requests to the ally that it has, newest first, as it lists them. */
    val requests = mutableListOf<JSONObject>()

    private fun listRequests() = VigilReply.Answer(200, JSONObject().put("requests", JSONArray(requests)).toString())

    private fun takeRequest(request: Received): VigilReply {
        val listed = JSONObject()
            .put("id", "req_${requests.size + 1}")
            .put("requested_scope", request.body.getString("requested_scope"))
            .put("requested_ttl_s", request.body.getLong("requested_ttl_s"))
            .put("status", "pending")
            .put("grant_id", JSONObject.NULL)
            .put("created_at", facts.wall)
        requests.add(0, listed)
        // The answer to a new request has the reason too, and the list does not.
        val answer = JSONObject(listed.toString()).put("user_reason", request.body.getString("user_reason"))
        return VigilReply.Answer(201, answer.toString())
    }

    /** The grants that run, as it hands them out. */
    var grants: List<Any> = emptyList()
    val files = HashMap<String, ByteArray>()

    override fun send(serverUrl: String, path: String, headers: Map<String, String>, body: ByteArray?): VigilReply {
        val request = Received(path, headers, body?.let { JSONObject(String(it)) } ?: JSONObject())
        if (path == "/api/v1/release/sync") {
            releaseRequests += request
            return releaseAnswer()
        }
        if (path == "/api/v1/journal") {
            val entries = request.body.getJSONArray("entries").let { all -> all.indices.map(all::getJSONObject) }
            journals += entries
            return journalAnswer(entries.last().getLong("seq"))
        }
        if (path == "/api/v1/events") return takeReport(request)
        received += request
        lastBody = body ?: ByteArray(0)
        next.removeFirstOrNull()?.let { return it() }
        return when (path) {
            "/api/v1/enroll" -> VigilReply.Answer(201, enrollment().toString())
            REQUESTS_PATH -> if (body == null) listRequests() else takeRequest(request)
            "/api/v1/policy/latest" ->
                (handedOut ?: policy)?.let { VigilReply.Answer(200, it.toString()) } ?: VigilReply.Answer(404, "")
            "/api/v1/grants/active" ->
                VigilReply.Answer(200, JSONObject().put("grants", JSONArray(grants)).toString())
            else -> if (request.body.has("one_use_grants") && !readsGrantUses) VigilReply.Answer(422, "") else heartbeatAnswer()
        }
    }

    private fun takeReport(request: Received): VigilReply {
        reportAnswer?.let { return it() }
        if (unenrolled) return VigilReply.Answer(403, "{\"error\":\"device is unenrolled; enroll it again to report\"}")
        reports += request.events
        unenrolled = request.events.any { it.getString("kind") == "CLEAN_UNENROLL" }
        return VigilReply.Answer(200, "{}")
    }

    override fun download(serverUrl: String, path: String, headers: Map<String, String>, into: File): VigilReply {
        received += Received(path, headers, JSONObject())
        val file = files[path] ?: return VigilReply.Answer(404, "")
        into.writeBytes(file)
        return VigilReply.Answer(200, "")
    }

    private fun versionOf(envelope: JSONObject?): Long =
        envelope?.let { JSONObject(it.getString("payload_jcs")).optLong("policy_version") } ?: 0L

    private fun enrollment(): JSONObject {
        val version = versionOf(initialPolicy)
        return JSONObject()
            .put("device_id", Kat.deviceId)
            .put("user_id", Kat.USER_ID)
            .put("moderator_pk_b64", enrolledModeratorPk)
            .put("moderator_key_id", "unused")
            .put("server_pk_b64", key.publicKey)
            .put("offline_secret_b64", Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 7 }))
            .put("initial_policy", initialPolicy ?: JSONObject.NULL)
            .put("server_unix_ts", facts.wall)
            .put("server_time_sig_ed25519", key.signTime(facts.wall, version))
    }

    fun heartbeatAnswer(
        signedBy: TestKey = key,
        unixSecs: Long = facts.wall,
        requestBody: ByteArray = lastBody,
        change: JSONObject.() -> Unit = {},
    ): VigilReply = VigilReply.Answer(
        200,
        JSONObject()
            .put("server_unix_ts", unixSecs)
            .put("latest_policy_version", versionOf(policy))
            .put("pending_grant_ids", JSONArray(grants.indices.map { "grt_$it" }))
            .put("server_time_sig_ed25519", signedBy.signTime(unixSecs, versionOf(policy)))
            .putOpt("usage_schema_version", usageVersion)
            .apply { if (readsGrantUses) put("reads_grant_uses", true) }
            .apply { if (readsLimits) put("reads_limit_reports", true) }
            .apply { if (readsCategories) put("reads_category_reports", true) }
            .apply { if (signsAnswers) put("answer_sig_ed25519", signedBy.signAnswer(this, requestBody)) }
            .apply(change)
            .toString(),
    )
}

/** Apps on a phone, and who suspended each. */
internal class TestPhoneApps : VigilPhoneApps {
    val installed = HashMap<String, MutableSet<String>>()
    val roles = mutableMapOf(
        "phone" to listOf("com.example.dialer"),
        "messages" to emptyList(),
        "launcher" to listOf("com.example.home"),
        "keyboards" to listOf("com.example.keys"),
        "settings" to listOf("com.android.settings"),
        "accessibility" to emptyList(),
    )

    /** Android refuses these. */
    val refused = mutableSetOf<String>()

    /** Apps flagged `FLAG_SYSTEM` in addition to `com.android.*`. */
    val system = mutableSetOf<String>()

    /** Apps flagged `FLAG_SYSTEM | FLAG_PERSISTENT`. */
    val persistent = mutableSetOf<String>()

    /** Android gives no answer about these. */
    val silent = mutableSetOf<String>()
    var givesSuspended = true

    /** Runs before each change, with the names and whether to suspend. */
    var beforeChange: (List<String>, Boolean) -> Unit = { _, _ -> }

    fun install(vararg names: String) = names.forEach { installed[it] = mutableSetOf() }

    fun isOpen(name: String) = installed.getValue(name).isEmpty()

    override fun state(name: String): VigilAppState {
        if (name in silent) throw SecurityException("no")
        val by = installed[name] ?: return VigilAppState.ABSENT
        return if (by.isEmpty()) VigilAppState.OPEN else VigilAppState.SUSPENDED
    }

    override fun isSystem(name: String): Boolean = name in system || name.startsWith("com.android.")

    override fun isPersistent(name: String): Boolean = name in persistent

    override fun suspended(): List<String> {
        if (!givesSuspended) throw SecurityException("no")
        return installed.filterValues { it.isNotEmpty() }.keys.toList()
    }

    override fun holders(role: String): List<String> = roles[role] ?: throw IllegalStateException(role)

    /** `null` if Android does not say. */
    var utcOffsetMin: Int? = 0

    override fun utcOffsetMin(unixSecs: Long): Int = utcOffsetMin ?: throw IllegalStateException("no")

    override fun setSuspended(names: List<String>, suspended: Boolean) {
        beforeChange(names, suspended)
        for (name in names - refused) {
            if (suspended) installed.getValue(name) += "vigil" else installed.getValue(name) -= "vigil"
        }
    }
}

/** As if Android had ended the app. Nothing in the app catches this. */
internal class TestKill : Throwable()

/** The parts of a phone that end with a release. */
internal class TestPhoneRelease : VigilPhoneRelease {
    var deviceOwner = true
    val done = mutableListOf<String>()

    /** Runs before each step, with its name. */
    var before: (String) -> Unit = {}

    private fun step(name: String) {
        before(name)
        done += name
    }

    override fun isDeviceOwner() = deviceOwner

    override fun giveUpDeviceOwner() {
        check(deviceOwner) { "not Device Owner" }
        step("locks")
        deviceOwner = false
    }

    override fun endVpn() = step("vpn")

    override fun forget() = step("forget")
}

/** No app is installed, and the policies of these tests block none. */
internal fun noAppBlocks(folder: File, events: VigilEventQueue) =
    VigilAppBlocks(VigilStateStore(File(folder, "blocked-apps.json")), TestPhoneApps(), { false }, events) { }

internal fun journalIn(folder: File, key: VigilDeviceKey, events: VigilEventQueue) =
    VigilJournal(VigilStateStore(File(folder, "journal.json")), key, events, { })

/** Preferences in memory. */
internal class TestPreferences : SharedPreferences {
    val values = HashMap<String, Any?>()

    override fun getAll(): MutableMap<String, *> = HashMap(values)
    override fun getLong(key: String, default: Long): Long = values[key] as Long? ?: default
    override fun edit(): SharedPreferences.Editor = Editor()

    override fun contains(key: String) = values.containsKey(key)
    override fun getString(key: String, default: String?) = values[key] as String? ?: default
    override fun getStringSet(key: String, default: MutableSet<String>?) = throw UnsupportedOperationException()
    override fun getInt(key: String, default: Int) = throw UnsupportedOperationException()
    override fun getFloat(key: String, default: Float) = throw UnsupportedOperationException()
    override fun getBoolean(key: String, default: Boolean) = throw UnsupportedOperationException()
    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) = Unit
    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) = Unit

    private inner class Editor : SharedPreferences.Editor {
        private val changes = mutableListOf<() -> Unit>()

        private fun change(run: () -> Unit): SharedPreferences.Editor = apply { changes += run }

        override fun putString(key: String, value: String?) = change { values[key] = value }
        override fun putLong(key: String, value: Long) = change { values[key] = value }
        override fun remove(key: String) = change { values.remove(key) }
        override fun clear() = change { values.clear() }
        override fun putStringSet(key: String, set: MutableSet<String>?) = throw UnsupportedOperationException()
        override fun putInt(key: String, value: Int) = throw UnsupportedOperationException()
        override fun putFloat(key: String, value: Float) = throw UnsupportedOperationException()
        override fun putBoolean(key: String, value: Boolean) = throw UnsupportedOperationException()
        override fun apply() = changes.forEach { it() }
        override fun commit(): Boolean {
            apply()
            return true
        }
    }
}

/** A name as it is in a DNS message. */
internal fun dnsName(domain: String): ByteArray {
    val name = ByteArrayOutputStream()
    for (label in domain.split('.')) {
        name.write(label.length)
        name.write(label.toByteArray())
    }
    name.write(0)
    return name.toByteArray()
}

/** A query for an IPv4 address, or for another [type]. */
internal fun dnsQuery(domain: String, type: Int = 1): ByteArray =
    byteArrayOf(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + dnsName(domain) + byteArrayOf(0, type.toByte(), 0, 1)
