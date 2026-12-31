// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Tells the user that the daily time for an app on the screen is nearly used up, or that it is, and
// what a limit says about how often it opens.

package com.exokomodo.vigil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import org.json.JSONObject

/** What a notification says about a limit. */
internal enum class VigilBudgetText(
    val title: Int,
    val text: Int,
    /** Whether the app is closed now, so that the ally can be asked for it. */
    val isClosed: Boolean = false,
) {
    ENDS_SOON(R.string.budget_soon, R.string.budget_soon_text),
    ENDS_SOON_ONLY_TOLD(R.string.budget_soon, R.string.budget_only_told),
    USED_UP(R.string.budget_used_up, R.string.budget_used_up_text, isClosed = true),
    USED_UP_ONLY_TOLD(R.string.budget_used_up, R.string.budget_only_told),
    LAST_OPEN(R.string.opens_last, R.string.opens_last_text),
    LAST_OPEN_ONLY_TOLD(R.string.opens_last, R.string.budget_only_told),
    TOO_MANY_OPENS(R.string.opens_used_up, R.string.budget_used_up_text, isClosed = true),
    TOO_MANY_OPENS_ONLY_TOLD(R.string.opens_used_up, R.string.budget_only_told),
    TOO_SOON(R.string.opens_too_soon, R.string.opens_too_soon_text, isClosed = true),
    TOO_SOON_ONLY_TOLD(R.string.opens_too_soon, R.string.budget_only_told),
}

/** By a [notice] of `vigil_ffi_check_apps`. `null` for one that this version does not know. */
internal fun budgetTextOf(notice: JSONObject): VigilBudgetText? {
    val closes = notice.getBoolean("closes")
    return when (notice.getString("kind")) {
        "ends_soon" -> if (closes) VigilBudgetText.ENDS_SOON else VigilBudgetText.ENDS_SOON_ONLY_TOLD
        "used_up" -> if (closes) VigilBudgetText.USED_UP else VigilBudgetText.USED_UP_ONLY_TOLD
        "last_open" -> if (closes) VigilBudgetText.LAST_OPEN else VigilBudgetText.LAST_OPEN_ONLY_TOLD
        "too_many_opens" -> if (closes) VigilBudgetText.TOO_MANY_OPENS else VigilBudgetText.TOO_MANY_OPENS_ONLY_TOLD
        "too_soon" -> if (closes) VigilBudgetText.TOO_SOON else VigilBudgetText.TOO_SOON_ONLY_TOLD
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
                .setSmallIcon(R.drawable.ic_notice)
                .setContentTitle(app.getString(said.title, minutes))
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(askPage(app, forAnApp = said.isClosed))
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .build(),
        )
    }
}
