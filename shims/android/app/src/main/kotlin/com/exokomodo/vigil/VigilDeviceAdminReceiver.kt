// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Android Tier 2 Device Owner (`DeviceAdminReceiver`) shim.
// Enforces Always-On Lockdown VPN, Private DNS lock, uninstall block, Safe Mode block,
// ADB debugging lock, date/time lock, and secondary-user lock per Design 0001 Section 2.4.
//
// Clean teardown (`clearDeviceOwnerApp`) is gated strictly on cryptographic verification
// in Rust (`VigilNative`) of a Moderator `UnenrollGrant` or offline break-glass action code `9`.

package com.exokomodo.vigil

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.UserManager

class VigilDeviceAdminReceiver : DeviceAdminReceiver() {

    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        super.onProfileProvisioningComplete(context, intent)
        val extras = VigilProvisioning.parseProvisioningIntent(intent)
        if (extras != null) {
            VigilProvisioning.persistBootstrapConfig(context, extras)
        }
        applyTier2HardeningLocks(context)
    }

    override fun onEnabled(context: Context, intent: Intent) {
        super.onEnabled(context, intent)
        applyTier2HardeningLocks(context)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == Intent.ACTION_BOOT_COMPLETED ||
            intent.action == Intent.ACTION_LOCKED_BOOT_COMPLETED
        ) {
            if (context.packageManager.isSafeMode) {
                VigilTelemetryBridge.emit(
                    context = context,
                    kind = "SAFE_MODE_BOOT",
                    severity = "HIGH_TAMPER",
                    detail = "Android device booted into Safe Mode",
                )
            }
            applyTier2HardeningLocks(context)
        }
    }

    companion object {
        const val OFFLINE_ACTION_CLEAN_UNENROLL = 9

        /** Hardened Tier 2 Device Owner user restrictions (Design 0001 Section 2.4). */
        val TIER2_USER_RESTRICTIONS: List<String> = listOf(
            UserManager.DISALLOW_CONFIG_PRIVATE_DNS,
            UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY,
            UserManager.DISALLOW_SAFE_BOOT,
            UserManager.DISALLOW_DEBUGGING_FEATURES,
            UserManager.DISALLOW_CONFIG_VPN,
            UserManager.DISALLOW_CONFIG_DATE_TIME,
            UserManager.DISALLOW_ADD_USER,
        )

        fun componentName(context: Context): ComponentName =
            ComponentName(context.applicationContext, VigilDeviceAdminReceiver::class.java)

        /**
         * Apply all Tier 2 Device Owner locks idempotently.
         * Returns `true` when this package is the active Device Owner and all locks succeeded.
         */
        fun applyTier2HardeningLocks(context: Context): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admin = componentName(context)
            if (!dpm.isDeviceOwnerApp(context.packageName)) {
                return false
            }

            // 1. Lock Always-On VPN with lockdownEnabled = true ("Block connections without VPN").
            dpm.setAlwaysOnVpnPackage(admin, context.packageName, true)

            // 2. Prevent uninstallation of Vigil by the Protected User.
            dpm.setUninstallBlocked(admin, context.packageName, true)

            // 3. Enforce all Tier 2 OS user restrictions.
            for (restriction in TIER2_USER_RESTRICTIONS) {
                dpm.addUserRestriction(admin, restriction)
            }

            // 4. Enforce automatic network time so wall-clock edits cannot defeat curfews/grants.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                dpm.setAutoTimeEnabled(admin, true)
            }
            return true
        }

        /**
         * Cleanly release all Tier 2 Device Owner locks and call `clearDeviceOwnerApp`
         * ONLY after `VigilNative.verifyOfflineResponse` confirms action code `9` (`clean_unenroll`).
         */
        fun performVerifiedOfflineUnenroll(
            context: Context,
            deviceId: String,
            deviceShortIdHex: String,
            offlineSecretEncoded: String,
            challenge: String,
            responseCode: String,
            lastConsumedCounter: Long,
            nowSecs: Long,
        ): Boolean {
            val result = VigilNative.verifyOfflineResponse(
                deviceId = deviceId,
                deviceShortIdHex = deviceShortIdHex,
                offlineSecretEncoded = offlineSecretEncoded,
                challenge = challenge,
                responseCode = responseCode,
                lastConsumedCounter = lastConsumedCounter,
                nowSecs = nowSecs,
            )
            if (!result.optBoolean("ok", false)) {
                return false
            }
            val data = result.optJSONObject("data") ?: return false
            if (!data.optBoolean("valid", false) ||
                data.optInt("action_code", -1) != OFFLINE_ACTION_CLEAN_UNENROLL
            ) {
                return false
            }
            return clearAllLocksAndDeviceOwner(context, reason = "offline_action_9_clean_unenroll")
        }

        /**
         * Cleanly release all Tier 2 Device Owner locks and call `clearDeviceOwnerApp`
         * after a Moderator-signed online `UnenrollGrant` has been verified by Rust.
         */
        fun performVerifiedOnlineGrantUnenroll(context: Context, grantId: String): Boolean {
            require(grantId.isNotBlank()) { "verified UnenrollGrant ID is required" }
            return clearAllLocksAndDeviceOwner(context, reason = "online_unenroll_grant:$grantId")
        }

        @Suppress("DEPRECATION")
        private fun clearAllLocksAndDeviceOwner(context: Context, reason: String): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admin = componentName(context)
            if (!dpm.isDeviceOwnerApp(context.packageName)) {
                return false
            }

            // Emit final CLEAN_UNENROLL audit event prior to clearing Device Owner privileges.
            VigilTelemetryBridge.emit(
                context = context,
                kind = "CLEAN_UNENROLL",
                severity = "INFO",
                detail = reason,
            )

            dpm.setAlwaysOnVpnPackage(admin, null, false)
            dpm.setUninstallBlocked(admin, context.packageName, false)
            for (restriction in TIER2_USER_RESTRICTIONS) {
                dpm.clearUserRestriction(admin, restriction)
            }
            dpm.clearDeviceOwnerApp(context.packageName)
            return true
        }
    }
}
