// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Android Device Owner QR factory-reset extra parser and ADB `dpm set-device-owner`
// verification helper (Design 0001 Section 2.4 & Section 4.6).

package com.exokomodo.vigil

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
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

    /** Persist QR-delivered bootstrap configuration into private app storage prior to enrollment. */
    fun persistBootstrapConfig(context: Context, extras: VigilProvisioningExtras) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(EXTRA_SERVER_URL, extras.serverUrl)
            .putString(EXTRA_ENROLLMENT_TOKEN, extras.enrollmentToken)
            .putString(EXTRA_MODERATOR_PK_B64, extras.moderatorPkB64)
            .putString(EXTRA_EXPECTED_TIER, extras.expectedTier)
            .apply()
    }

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
