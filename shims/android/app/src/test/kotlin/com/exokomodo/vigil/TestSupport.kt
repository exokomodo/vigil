// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Stand-ins for the phone and the server. Rust is the real library.

package com.exokomodo.vigil

import android.content.SharedPreferences
import java.io.File
import java.security.KeyPairGenerator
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

/** A phone whose two clocks a test moves. */
internal class TestFacts : VigilDeviceFacts {
    var monotonic = 1_000L
    var wall = Kat.now
    var measured = VigilMeasuredHealth(tunnelRunning = true, lockedDown = true, deviceOwnerLocks = true)

    fun pass(secs: Long) {
        monotonic += secs
        wall += secs
    }

    override fun monotonicSecs() = monotonic
    override fun wallUnixSecs() = wall
    override fun deviceName() = "phone"
    override fun osVersion() = "14"
    override fun clientVersion() = "0.1.0"
    override fun protectionTier() = "TIER_2_HARDENED"
    override fun health() = measured
}

/** A request as the server got it. */
internal class Received(val path: String, val headers: Map<String, String>, val body: JSONObject) {
    val seq: Long get() = body.getLong("seq")
    val events: List<JSONObject> get() = body.getJSONArray("events").let { all -> all.indices.map(all::getJSONObject) }
}

private val JSONArray.indices get() = 0 until length()

/** Answers like `vigil-server`, unless [next] has an answer of its own. */
internal class TestServer(private val facts: TestFacts) : VigilTransport {
    val key = TestKey()
    val received = mutableListOf<Received>()
    val heartbeats get() = received.filter { it.path == "/api/v1/heartbeat" }
    var initialPolicy: JSONObject? = null
    var enrolledModeratorPk = Kat.moderatorPk
    val next = ArrayDeque<() -> VigilReply>()

    override fun post(serverUrl: String, path: String, headers: Map<String, String>, body: ByteArray): VigilReply {
        received += Received(path, headers, JSONObject(String(body)))
        next.removeFirstOrNull()?.let { return it() }
        return if (path == "/api/v1/enroll") VigilReply.Answer(201, enrollment().toString()) else heartbeatAnswer()
    }

    private fun enrollment(): JSONObject {
        val version = initialPolicy?.let { JSONObject(it.getString("payload_jcs")).optLong("policy_version") } ?: 0L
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
        change: JSONObject.() -> Unit = {},
    ): VigilReply = VigilReply.Answer(
        200,
        JSONObject()
            .put("server_unix_ts", unixSecs)
            .put("latest_policy_version", 0L)
            .put("pending_grant_ids", JSONArray())
            .put("server_time_sig_ed25519", signedBy.signTime(unixSecs, 0L))
            .apply(change)
            .toString(),
    )
}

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
