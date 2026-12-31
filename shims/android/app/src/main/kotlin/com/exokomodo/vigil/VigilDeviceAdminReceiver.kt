// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Android Tier 2 Device Owner (`DeviceAdminReceiver`) shim.
// Enforces Always-On Lockdown VPN, Private DNS lock, uninstall block, Safe Mode block,
// ADB debugging lock, date/time lock, and locks on additional users and profiles per Design 0001 Section 2.4.
//
// It takes them off only for `VigilPhoneRelease`, after a release that Rust accepted.

package com.exokomodo.vigil

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.util.Log
import java.io.File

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
        /** Hardened Tier 2 Device Owner user restrictions (Design 0001 Section 2.4), with what the start screen calls them. */
        private val TIER2_USER_RESTRICTIONS: Map<String, Int> = mapOf(
            UserManager.DISALLOW_CONFIG_PRIVATE_DNS to R.string.lock_private_dns,
            UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY to R.string.lock_unknown_sources,
            UserManager.DISALLOW_SAFE_BOOT to R.string.lock_safe_boot,
            UserManager.DISALLOW_DEBUGGING_FEATURES to R.string.lock_debugging,
            UserManager.DISALLOW_CONFIG_VPN to R.string.lock_vpn_settings,
            UserManager.DISALLOW_CONFIG_DATE_TIME to R.string.lock_date_time,
            UserManager.DISALLOW_ADD_USER to R.string.lock_users,
        ) + if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            mapOf(UserManager.DISALLOW_ADD_PRIVATE_PROFILE to R.string.lock_private_space)
        } else {
            emptyMap()
        }

        /**
         * Restrictions that Android sets itself on a phone with a Device Owner. The app sets them only if they are
         * missing. The SDK has no constant for the second one.
         */
        @Suppress("DEPRECATION")
        private val ANDROID_USER_RESTRICTIONS: Map<String, Int> = mapOf(
            UserManager.DISALLOW_ADD_MANAGED_PROFILE to R.string.lock_work_profile,
            "no_add_clone_profile" to R.string.lock_app_copies,
        )

        private const val ALWAYS_ON_VPN = "always_on_vpn"

        @Volatile
        private var keeper: VigilLockKeeper? = null

        fun componentName(context: Context): ComponentName =
            ComponentName(context.applicationContext, VigilDeviceAdminReceiver::class.java)

        /**
         * Set all Tier 2 Device Owner locks that are missing.
         * Returns `true` when this package is the active Device Owner and all locks are in place.
         *
         * A lock that cannot be set is reported. Without a pinned moderator key no policy can be verified
         * and nobody can authorize a release, so no lock is set and that is reported. Locks already in
         * place are kept. A phone that was released gets none.
         */
        fun applyTier2HardeningLocks(context: Context): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (!dpm.isDeviceOwnerApp(context.packageName)) {
                return false
            }
            if (VigilProvisioning.pinnedModeratorPk(context).isNullOrEmpty()) {
                reportLocks(context, "Device Owner locks were not applied because no moderator key is pinned")
                return false
            }
            if (VigilHeartbeatReceiver.isReleased(context)) {
                return false
            }
            val areSet = keeper(context.applicationContext).setMissing(tier2Locks(context, dpm))
            explainBlocks(context, dpm)
            return areSet
        }

        /** What Android says when somebody taps a closed app or a locked setting. It goes away with Device Owner. */
        private fun explainBlocks(context: Context, dpm: DevicePolicyManager) {
            val admin = componentName(context)
            val short = context.getString(R.string.support_short)
            val long = context.getString(R.string.support_long)
            if (dpm.getShortSupportMessage(admin)?.toString() != short) dpm.setShortSupportMessage(admin, short)
            if (dpm.getLongSupportMessage(admin)?.toString() != long) dpm.setLongSupportMessage(admin, long)
        }

        /** Whether this app is Device Owner, and which of the locks that [applyTier2HardeningLocks] sets Android has. */
        internal fun measureTier2Locks(context: Context): VigilMeasuredLocks {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            // Only a Device Owner may ask about them.
            if (!dpm.isDeviceOwnerApp(context.packageName)) return VigilMeasuredLocks(false, emptyMap())
            return VigilMeasuredLocks.of(tier2Locks(context, dpm))
        }

        /** Whether this app is Device Owner, which Android requires for [countOtherProfiles]. */
        internal fun isDeviceOwner(context: Context): Boolean =
            context.getSystemService(DevicePolicyManager::class.java).isDeviceOwnerApp(context.packageName)

        /** Whether this app is Device Owner and Android is set to keep its VPN on. */
        internal fun isAlwaysOnVpn(context: Context): Boolean =
            isDeviceOwner(context) && context.getSystemService(DevicePolicyManager::class.java)
                .getAlwaysOnVpnPackage(componentName(context)) == context.packageName

        /**
         * How many users and profiles this phone has besides the user that this app runs in. Throws if Android does
         * not say.
         *
         * The first list has all but the system user and work profiles, and the second has the work profile of this
         * user. Neither says what they are, and an app that keeps a second copy of its data itself is in none.
         */
        internal fun countOtherProfiles(context: Context): Int {
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            val users = context.getSystemService(UserManager::class.java)
            val all = dpm.getSecondaryUsers(componentName(context)) + users.userProfiles
            return (all.toSet() - Process.myUserHandle()).size
        }

        private fun tier2Locks(context: Context, dpm: DevicePolicyManager): List<VigilLock> {
            val admin = componentName(context)
            val users = context.getSystemService(UserManager::class.java)
            return listOf(
                // "Block connections without VPN" is on.
                VigilLock(
                    ALWAYS_ON_VPN,
                    R.string.lock_filter,
                    {
                        dpm.getAlwaysOnVpnPackage(admin) == context.packageName &&
                            dpm.isAlwaysOnVpnLockdownEnabled(admin)
                    },
                    { dpm.setAlwaysOnVpnPackage(admin, context.packageName, true) },
                    { dpm.setAlwaysOnVpnPackage(admin, null, false) },
                ),
                VigilLock(
                    "uninstall_blocked",
                    R.string.lock_uninstall,
                    { dpm.isUninstallBlocked(admin, context.packageName) },
                    { dpm.setUninstallBlocked(admin, context.packageName, true) },
                    { dpm.setUninstallBlocked(admin, context.packageName, false) },
                ),
                // Automatic network time, so that wall-clock edits cannot defeat curfews and grants.
                VigilLock(
                    "auto_time",
                    R.string.lock_auto_time,
                    { dpm.getAutoTimeEnabled(admin) },
                    { dpm.setAutoTimeEnabled(admin, true) },
                ),
            ) + TIER2_USER_RESTRICTIONS.map { (restriction, text) ->
                VigilLock(
                    restriction,
                    text,
                    { dpm.getUserRestrictions(admin).getBoolean(restriction) },
                    { dpm.addUserRestriction(admin, restriction) },
                    { dpm.clearUserRestriction(admin, restriction) },
                )
            } + ANDROID_USER_RESTRICTIONS.map { (restriction, text) ->
                VigilLock(
                    restriction,
                    text,
                    { users.hasUserRestriction(restriction) },
                    { dpm.addUserRestriction(admin, restriction) },
                )
            }
        }

        @Synchronized
        private fun keeper(app: Context): VigilLockKeeper =
            keeper ?: VigilLockKeeper(
                VigilStateStore(File(app.filesDir, "device-owner-locks.json")),
                { Log.w("VigilClient", it) },
            ) { reportLocks(app, it) }.also { keeper = it }

        /** With the nearest kind that `TamperEventKind` knows. */
        private fun reportLocks(context: Context, detail: String) {
            VigilTelemetryBridge.emit(context, "FIREWALL_RULE_TAMPER", "HIGH_TAMPER", detail)
        }

        /**
         * Take off the locks and give up Device Owner. Only [VigilAndroidRelease] calls this, for a release that Rust
         * accepted for the key holders pinned on this device.
         *
         * Android takes off the restrictions itself when there is no Device Owner any more, but not the VPN lock, and
         * then nobody could. So it throws if that one is still there, and this app stays Device Owner.
         */
        internal fun giveUpDeviceOwner(context: Context) {
            val app = context.applicationContext
            val dpm = app.getSystemService(DevicePolicyManager::class.java)
            val left = keeper(app).lift(tier2Locks(app, dpm))
            if (left.isNotEmpty()) Log.w("VigilClient", "locks still in place: ${left.joinToString()}")
            check(ALWAYS_ON_VPN !in left) { "the VPN lock is still in place" }
            @Suppress("DEPRECATION") // The one function for this. Google keeps it for tests, and it works for all.
            dpm.clearDeviceOwnerApp(app.packageName)
        }
    }
}
