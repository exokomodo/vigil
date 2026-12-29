// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Tells the user that the filter is not running, in a notification and on the start screen.

package com.exokomodo.vigil

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log

/**
 * One notification that stays while the filter does not carry traffic.
 *
 * It can show on the lock screen, so its texts name no app and no website. The ally learns nothing from here.
 */
internal object VigilFilterNotice {
    private const val CHANNEL = "filter"
    private const val ID = 1

    private val main = Handler(Looper.getMainLooper())
    private var watch: VigilFilterWatch? = null

    /** Look at the filter now, and again until it works. */
    fun check(context: Context) = watch(context.applicationContext).check()

    fun state(context: Context): VigilFilterState = watch(context.applicationContext).state()

    @Synchronized
    private fun watch(app: Context): VigilFilterWatch = watch ?: VigilFilterWatch(
        SystemClock::elapsedRealtime,
        { if (VigilVpnService.carriesTraffic()) true else false.takeIf { VigilDeviceAdminReceiver.isAlwaysOnVpn(app) } },
        { VigilVpnService.isTunnelRunning() && VigilRuntimeState.policy() == null },
        { ms, task -> main.postDelayed(task, ms) },
        { show(app, it) },
    ).also { watch = it }

    private fun show(app: Context, state: VigilFilterState) {
        val notifications = app.getSystemService(NotificationManager::class.java)
        val text = when (state) {
            VigilFilterState.WORKING, VigilFilterState.NOT_SET_UP -> return notifications.cancel(ID)
            VigilFilterState.STARTING -> R.string.filter_starting_notice
            VigilFilterState.STUCK -> R.string.filter_stuck
            VigilFilterState.NO_RULES -> R.string.filter_no_rules
        }
        allowNotifications(app)
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, app.getString(R.string.filter_title), NotificationManager.IMPORTANCE_DEFAULT),
        )
        val open = PendingIntent.getActivity(
            app,
            0,
            Intent(app, VigilUsageAccessActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        notifications.notify(
            ID,
            Notification.Builder(app, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(app.getString(R.string.filter_no_internet))
                .setContentText(app.getString(text))
                .setStyle(Notification.BigTextStyle().bigText(app.getString(text)))
                .setContentIntent(open)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build(),
        )
    }

    /** Without this, Android shows no notification until the user allowed it. A Device Owner may allow its own. */
    fun allowNotifications(app: Context) {
        val permission = Manifest.permission.POST_NOTIFICATIONS
        if (app.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) return
        val allowed = VigilDeviceAdminReceiver.isDeviceOwner(app) &&
            app.getSystemService(DevicePolicyManager::class.java).setPermissionGrantState(
                VigilDeviceAdminReceiver.componentName(app),
                app.packageName,
                permission,
                DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED,
            )
        if (!allowed) Log.w("VigilClient", "Android does not let Vigil show notifications")
    }
}
