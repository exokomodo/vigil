// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Tells the user that the daily time for an app on the screen is nearly used up, or that it is.

package com.exokomodo.vigil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import org.json.JSONObject

/** What a notification says about a daily budget. */
internal enum class VigilBudgetText(val title: Int, val text: Int) {
    ENDS_SOON(R.string.budget_soon, R.string.budget_soon_text),
    ENDS_SOON_ONLY_TOLD(R.string.budget_soon, R.string.budget_only_told),
    USED_UP(R.string.budget_used_up, R.string.budget_used_up_text),
    USED_UP_ONLY_TOLD(R.string.budget_used_up, R.string.budget_only_told),
}

/** By a [notice] of `vigil_ffi_check_apps`. `null` for one that this version does not know. */
internal fun budgetTextOf(notice: JSONObject): VigilBudgetText? {
    val closes = notice.getBoolean("closes")
    return when (notice.getString("kind")) {
        "ends_soon" -> if (closes) VigilBudgetText.ENDS_SOON else VigilBudgetText.ENDS_SOON_ONLY_TOLD
        "used_up" -> if (closes) VigilBudgetText.USED_UP else VigilBudgetText.USED_UP_ONLY_TOLD
        else -> null
    }
}

/** One notification, which the next one replaces. Others can see it, so it does not name the app. */
internal object VigilBudgetNotice {
    private const val CHANNEL = "budgets"
    private const val ID = 3

    fun show(context: Context, notice: JSONObject) {
        val said = budgetTextOf(notice) ?: return
        val app = context.applicationContext
        VigilFilterNotice.allowNotifications(app)
        val notifications = app.getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, app.getString(R.string.budget_channel), NotificationManager.IMPORTANCE_HIGH),
        )
        val minutes = notice.getLong("minutes_left").toInt()
        val text = app.getString(said.text)
        notifications.notify(
            ID,
            Notification.Builder(app, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(app.getString(said.title, minutes))
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .build(),
        )
    }
}
