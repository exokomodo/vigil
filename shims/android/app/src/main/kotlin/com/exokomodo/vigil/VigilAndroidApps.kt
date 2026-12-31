// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Android's side of blocked apps: whether one is there, which apps the phone needs, and suspending.

package com.exokomodo.vigil

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import java.util.TimeZone

internal class VigilAndroidApps(private val context: Context) : VigilPhoneApps {
    private val policies = context.getSystemService(DevicePolicyManager::class.java)
    private val packages = context.packageManager
    private val admin = VigilDeviceAdminReceiver.componentName(context)

    /** A Device Owner gets an answer about each installed app, also about one that is hidden from other apps. */
    override fun state(name: String): VigilAppState =
        try {
            if (policies.isPackageSuspended(admin, name)) VigilAppState.SUSPENDED else VigilAppState.OPEN
        } catch (_: PackageManager.NameNotFoundException) {
            VigilAppState.ABSENT
        }

    override fun isSystem(name: String): Boolean? = hasFlags(name, ApplicationInfo.FLAG_SYSTEM)

    override fun isPersistent(name: String): Boolean? =
        hasFlags(name, ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_PERSISTENT)

    override fun suspended(): List<String> =
        packages.getInstalledApplications(0).filter { it.has(ApplicationInfo.FLAG_SUSPENDED) }.map { it.packageName }

    override fun holders(role: String): List<String> = when (role) {
        // A tablet has no app for these two, and Android then says `null`.
        "phone" -> listOfNotNull(context.getSystemService(TelecomManager::class.java)?.defaultDialerPackage)
        "messages" -> listOfNotNull(Telephony.Sms.getDefaultSmsPackage(context))
        "launcher" -> homeScreens()
        "keyboards" ->
            context.getSystemService(InputMethodManager::class.java).enabledInputMethodList.map { it.packageName }
        "settings" -> listOf(opens(Intent(Settings.ACTION_SETTINGS)))
        "accessibility" ->
            context.getSystemService(AccessibilityManager::class.java)
                .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .map { it.resolveInfo.serviceInfo.packageName }
        else -> throw IllegalArgumentException("no such role")
    }

    override fun utcOffsetMin(unixSecs: Long): Int = TimeZone.getDefault().getOffset(unixSecs * 1_000L) / 60_000

    override fun setSuspended(names: List<String>, suspended: Boolean) {
        // It returns those that did not change. They are looked at again anyway.
        policies.setPackagesSuspended(admin, names.toTypedArray(), suspended)
    }

    private fun homeScreens(): List<String> {
        val home = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val chosen = opens(home)
        // Android itself, which asks the user, as long as there are several and none was chosen.
        if (chosen != "android") return listOf(chosen)
        return packages.queryIntentActivities(home, PackageManager.MATCH_DEFAULT_ONLY).map { it.activityInfo.packageName }
    }

    private fun opens(intent: Intent): String =
        checkNotNull(packages.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)).activityInfo.packageName

    private fun hasFlags(name: String, mask: Int): Boolean? =
        try {
            packages.getApplicationInfo(name, 0).flags and mask == mask
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }

    private fun ApplicationInfo.has(flag: Int): Boolean = flags and flag != 0
}
