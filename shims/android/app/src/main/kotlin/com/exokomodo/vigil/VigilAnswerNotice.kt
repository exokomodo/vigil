// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Tells the user that the ally answered, in a notification that leads to the page with the requests.

package com.exokomodo.vigil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.TaskStackBuilder
import android.content.Context
import android.content.Intent
import org.json.JSONObject

/** What a notification says about a request that was answered. */
internal enum class VigilAnswer(val title: Int, val text: Int) {
    YES(R.string.answer_yes, R.string.answer_yes_text),
    YES_AND_OVER(R.string.answer_yes, R.string.answer_over_text),
    NO(R.string.answer_no, R.string.answer_no_text),
    NONE(R.string.answer_none, R.string.answer_none_text),
}

/** By the `state` of [request] from `vigil-core`. `null` if there is no answer to tell of. */
internal fun answerOf(request: JSONObject): VigilAnswer? = when (request.getString("state")) {
    "approved" -> VigilAnswer.YES
    "over" -> VigilAnswer.YES_AND_OVER
    "refused" -> VigilAnswer.NO
    "expired" -> VigilAnswer.NONE
    else -> null
}

/**
 * One notification for each request that was answered.
 *
 * Others can see it, so it does not say what was asked for.
 */
internal object VigilAnswerNotice {
    private const val CHANNEL = "answers"
    private const val ID = 2

    /** Whether the user looks at the page with the requests, which shows the answers itself. */
    @Volatile
    var isPageOpen = false

    fun show(context: Context, request: JSONObject) {
        val answer = answerOf(request) ?: return
        if (isPageOpen) return
        val app = context.applicationContext
        VigilFilterNotice.allowNotifications(app)
        val notifications = app.getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, app.getString(R.string.answer_channel), NotificationManager.IMPORTANCE_DEFAULT),
        )
        val open = TaskStackBuilder.create(app)
            .addNextIntentWithParentStack(Intent(app, VigilAskActivity::class.java))
            .getPendingIntent(0, PendingIntent.FLAG_IMMUTABLE)
        val text = app.getString(answer.text)
        val notice = Notification.Builder(app, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle(app.getString(answer.title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
        if (answer == VigilAnswer.YES) {
            // It would be wrong once the time is over.
            VigilRuntimeState.snapshot()?.trustedNowUnixSecs?.let { now ->
                notice.setTimeoutAfter((request.getLong("ends_at") - now).coerceAtLeast(1) * 1_000L)
            }
        }
        notifications.notify(request.getString("id"), ID, notice.build())
    }

    /** Take all of them away. */
    fun clear(context: Context) {
        val notifications = context.getSystemService(NotificationManager::class.java)
        for (shown in notifications.activeNotifications) {
            if (shown.id == ID) notifications.cancel(shown.tag, ID)
        }
    }
}
