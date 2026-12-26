// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Android Device Owner QR factory-reset extra parser and ADB `dpm set-device-owner`
// verification helper (Design 0001 Section 2.4 & Section 4.6).

package com.exokomodo.vigil

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.PersistableBundle

/** Parsed provisioning extras emitted by `vigilctl android-qr`. */
data class VigilProvisioningExtras(
    val serverUrl: String,
    val enrollmentToken: String,
    val moderatorPkB64: String,
    val expectedTier: String,
)

/** Current verified Android protection tier and lock posture. */
data class AndroidPostureStatus(
    val isDeviceOwner: Boolean,
    val alwaysOnVpnActive: Boolean,
    val alwaysOnVpnLockdown: Boolean,
    val protectionTier: String,
    val adbSetupCommand: String,
)

object VigilProvisioning {
    const val EXTRA_SERVER_URL = "vigil_server_url"
    const val EXTRA_ENROLLMENT_TOKEN = "vigil_enrollment_token"
    const val EXTRA_MODERATOR_PK_B64 = "vigil_moderator_pk_b64"
    const val EXTRA_EXPECTED_TIER = "vigil_expected_tier"

    private const val PREFS_NAME = "vigil_bootstrap"

    /** Exact one-time ADB command for provisioning Device Owner on a fresh account-free device. */
    const val ADB_SET_DEVICE_OWNER_CMD =
        "adb shell dpm set-device-owner com.exokomodo.vigil/.VigilDeviceAdminReceiver"

    /** Parse `EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE` delivered during Android QR provisioning. */
    fun parseProvisioningIntent(intent: Intent?): VigilProvisioningExtras? {
        val bundle = intent?.getParcelableExtra<PersistableBundle>(
            DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
        ) ?: return null
        return parseAdminExtrasBundle(bundle)
    }

    /** Extract Vigil enrollment parameters from a `PersistableBundle`. */
    fun parseAdminExtrasBundle(bundle: PersistableBundle): VigilProvisioningExtras? {
        val serverUrl = bundle.getString(EXTRA_SERVER_URL)?.trim().orEmpty()
        val enrollmentToken = bundle.getString(EXTRA_ENROLLMENT_TOKEN)?.trim().orEmpty()
        val moderatorPkB64 = bundle.getString(EXTRA_MODERATOR_PK_B64)?.trim().orEmpty()
        val expectedTier = bundle.getString(EXTRA_EXPECTED_TIER)?.trim().orEmpty()
            .ifEmpty { "TIER_2_HARDENED" }

        if (serverUrl.isEmpty() || enrollmentToken.isEmpty() || moderatorPkB64.isEmpty()) {
            return null
        }
        return VigilProvisioningExtras(
            serverUrl = serverUrl,
            enrollmentToken = enrollmentToken,
            moderatorPkB64 = moderatorPkB64,
            expectedTier = expectedTier,
        )
    }

    /**
     * Persist QR-delivered bootstrap configuration into private app storage prior to enrollment.
     *
     * This pins the moderator key, so it succeeds once. A later call changes nothing. With the same
     * server and key it returns `true`, because Android delivers the settings more than once. With
     * others it is reported and returns `false`. Replacing the key needs a statement signed by the
     * pinned one, which `vigil-ffi` cannot verify yet.
     *
     * Rust checks the key first, and the phone has to make its own key. When one of them fails,
     * nothing is stored, that is reported and `false` is returned.
     */
    @Synchronized
    internal fun persistBootstrapConfig(context: Context, extras: VigilProvisioningExtras): Boolean {
        val prefs = prefs(context)
        if (prefs.contains(EXTRA_MODERATOR_PK_B64)) {
            val pinned = savedSettings(context)
            if (pinned?.moderatorPkB64 == extras.moderatorPkB64 && pinned.serverUrl == extras.serverUrl) {
                return true
            }
            // The nearest kind that `TamperEventKind` knows.
            VigilTelemetryBridge.emit(
                context = context,
                kind = "UNINSTALL_ATTEMPT",
                severity = "HIGH_TAMPER",
                detail = "Refused to replace the pinned moderator key and server settings",
            )
            return false
        }
        val problem = moderatorKeyProblem(extras.moderatorPkB64) ?: deviceKeyProblem()
        if (problem != null) {
            VigilTelemetryBridge.emit(
                context = context,
                kind = "FIREWALL_RULE_TAMPER",
                severity = "HIGH_TAMPER",
                detail = "Refused the settings from provisioning: $problem",
            )
            return false
        }
        val saved = prefs.edit()
            .putString(EXTRA_SERVER_URL, extras.serverUrl)
            .putString(EXTRA_ENROLLMENT_TOKEN, extras.enrollmentToken)
            .putString(EXTRA_MODERATOR_PK_B64, extras.moderatorPkB64)
            .putString(EXTRA_EXPECTED_TIER, extras.expectedTier)
            .commit()
        if (!saved) {
            VigilTelemetryBridge.emit(
                context = context,
                kind = "FIREWALL_RULE_TAMPER",
                severity = "HIGH_TAMPER",
                detail = "Could not store the moderator key, so no policy can be verified",
            )
        }
        return saved
    }

    /** Why [moderatorPkB64] must not be pinned, or `null` when Rust accepts it. */
    private fun moderatorKeyProblem(moderatorPkB64: String): String? {
        val response = runCatching { VigilNative.validateModeratorKey(moderatorPkB64) }
            .getOrElse { return "it could not be checked (${it.javaClass.simpleName})" }
        val isValid = response.optBoolean("ok", false) &&
            response.optJSONObject("data")?.optBoolean("valid", false) == true
        return if (isValid) null else response.stringOrNull("error") ?: "no reason given"
    }

    /** Why this phone cannot enroll, or `null` when it has a key. A phone without one must not be locked. */
    private fun deviceKeyProblem(): String? =
        runCatching { VigilKeystoreKey.createIfMissing() }
            .exceptionOrNull()
            ?.let { "this phone cannot make an Ed25519 key (${it.javaClass.simpleName})" }

    /**
     * Take the settings that Android delivers at the end of the setup, lock the phone and enroll.
     *
     * Returns `false` when there are none that can be used. That is reported, and nothing is locked.
     */
    internal fun complete(context: Context, intent: Intent): Boolean {
        val extras = parseProvisioningIntent(intent)
        if (extras == null) {
            // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be put in place.
            VigilTelemetryBridge.emit(
                context = context,
                kind = "FIREWALL_RULE_TAMPER",
                severity = "HIGH_TAMPER",
                detail = "Provisioning delivered no usable Vigil settings",
            )
        }
        val saved = extras != null && persistBootstrapConfig(context, extras)
        VigilDeviceAdminReceiver.applyTier2HardeningLocks(context)
        if (saved) {
            VigilHeartbeatReceiver.runNow(context)
        }
        return saved
    }

    /** What [persistBootstrapConfig] stored, or `null` when the app was never provisioned. */
    internal fun savedSettings(context: Context): VigilProvisioningExtras? {
        val prefs = prefs(context)
        return VigilProvisioningExtras(
            serverUrl = prefs.getString(EXTRA_SERVER_URL, null) ?: return null,
            enrollmentToken = prefs.getString(EXTRA_ENROLLMENT_TOKEN, null) ?: return null,
            moderatorPkB64 = prefs.getString(EXTRA_MODERATOR_PK_B64, null) ?: return null,
            expectedTier = prefs.getString(EXTRA_EXPECTED_TIER, null) ?: return null,
        )
    }

    /** The moderator key pinned at provisioning, or `null` when the device was never provisioned. */
    internal fun pinnedModeratorPk(context: Context): String? =
        prefs(context).getString(EXTRA_MODERATOR_PK_B64, null)

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Verify whether ADB `dpm set-device-owner` or QR provisioning succeeded and report posture. */
    fun inspectDeviceOwnerPosture(context: Context): AndroidPostureStatus {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admin = VigilDeviceAdminReceiver.componentName(context)
        val isDo = dpm.isDeviceOwnerApp(context.packageName)
        val alwaysOnPkg = if (isDo) dpm.getAlwaysOnVpnPackage(admin) else null
        val alwaysOnActive = alwaysOnPkg == context.packageName
        val lockdown = if (isDo) dpm.isAlwaysOnVpnLockdownEnabled(admin) else false
        val tier = if (isDo && alwaysOnActive && lockdown) {
            "TIER_2_HARDENED"
        } else {
            "TIER_1_STANDARD"
        }

        return AndroidPostureStatus(
            isDeviceOwner = isDo,
            alwaysOnVpnActive = alwaysOnActive,
            alwaysOnVpnLockdown = lockdown,
            protectionTier = tier,
            adbSetupCommand = ADB_SET_DEVICE_OWNER_CMD,
        )
    }
}
