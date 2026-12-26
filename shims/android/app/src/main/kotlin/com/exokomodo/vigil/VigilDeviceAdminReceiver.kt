// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Android Tier 2 Device Owner (`DeviceAdminReceiver`) shim.
// Enforces Always-On Lockdown VPN, Private DNS lock, uninstall block, Safe Mode block,
// ADB debugging lock, date/time lock, and secondary-user lock per Design 0001 Section 2.4.
//
// This shim only applies locks. It cannot release the device.

package com.exokomodo.vigil

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.UserManager

class VigilDeviceAdminReceiver : DeviceAdminReceiver() {

    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        super.onProfileProvisioningComplete(context, intent)
        VigilProvisioning.complete(context, intent)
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
         *
         * Without a pinned moderator key no policy can be verified and nobody can authorize a
         * release, so no lock is applied and that is reported. Locks already in place are kept.
         */
        fun applyTier2HardeningLocks(context: Context): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admin = componentName(context)
            if (!dpm.isDeviceOwnerApp(context.packageName)) {
                return false
            }
            if (VigilProvisioning.pinnedModeratorPk(context).isNullOrEmpty()) {
                VigilTelemetryBridge.emit(
                    context = context,
                    kind = "FIREWALL_RULE_TAMPER",
                    severity = "HIGH_TAMPER",
                    detail = "Device Owner locks were not applied because no moderator key is pinned",
                )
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
            dpm.setAutoTimeEnabled(admin, true)
            return true
        }

        /** Whether this app is Device Owner and Android has every lock that [applyTier2HardeningLocks] sets. */
        internal fun areTier2LocksInPlace(context: Context): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admin = componentName(context)
            if (!dpm.isDeviceOwnerApp(context.packageName)) {
                return false
            }
            val restrictions = dpm.getUserRestrictions(admin)
            return dpm.getAlwaysOnVpnPackage(admin) == context.packageName &&
                dpm.isAlwaysOnVpnLockdownEnabled(admin) &&
                dpm.isUninstallBlocked(admin, context.packageName) &&
                dpm.getAutoTimeEnabled(admin) &&
                TIER2_USER_RESTRICTIONS.all { restrictions.getBoolean(it) }
        }

        // There is no release function here. Releasing the device or dropping a lock requires a
        // release that `VigilNative.verifyRelease` accepted for the key holders pinned on this device.
        // This app does not ask for one yet.
    }
}
