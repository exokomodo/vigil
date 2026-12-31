// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Android's side of time in apps: the events, the access to them, and the page that asks the user for it.

package com.exokomodo.vigil

import android.app.Activity
import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.text.format.DateUtils
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.TextView
import java.util.TimeZone
import org.json.JSONArray
import org.json.JSONObject

internal class VigilAndroidUsageSource(private val context: Context) : VigilUsageSource {
    override fun wallMs(): Long = System.currentTimeMillis()

    override fun monotonicMs(): Long = SystemClock.elapsedRealtime()

    override fun bootCount(): Int = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT)

    override fun utcOffsetMin(): Int = TimeZone.getDefault().getOffset(wallMs()) / 60_000

    override fun hasAccess(): Boolean? =
        try {
            hasUsageAccess(context)
        } catch (failure: RuntimeException) {
            Log.w("VigilClient", "usage access not known: ${failure.javaClass.simpleName}")
            null
        }

    override fun events(fromMs: Long, untilMs: Long, types: Set<Int>): JSONArray? {
        val events = try {
            context.getSystemService(UsageStatsManager::class.java).queryEvents(fromMs, untilMs)
        } catch (failure: RuntimeException) {
            Log.w("VigilClient", "no usage events: ${failure.javaClass.simpleName}")
            null
        } ?: return null
        val found = JSONArray()
        val categories = HashMap<String, Int?>()
        val event = UsageEvents.Event()
        while (events.getNextEvent(event)) {
            if (event.eventType !in types) continue
            val name = event.packageName.orEmpty()
            found.put(
                JSONObject()
                    .put("type", event.eventType)
                    .put("time_ms", event.timeStamp)
                    .put("package", name)
                    .put("class", event.className.orEmpty())
                    .putOpt("category", categories.getOrPut(name) { categoryOf(name) }),
            )
        }
        return found
    }

    /** What the app or its store says that it is. `null` for one that was removed or that Android does not show us. */
    private fun categoryOf(name: String): Int? =
        try {
            context.packageManager.getApplicationInfo(name, 0).category
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
}

private fun hasUsageAccess(context: Context): Boolean {
    val mode = context.getSystemService(AppOpsManager::class.java)
        .unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
    if (mode != AppOpsManager.MODE_DEFAULT) return mode == AppOpsManager.MODE_ALLOWED
    return context.checkSelfPermission(android.Manifest.permission.PACKAGE_USAGE_STATS) ==
        PackageManager.PERMISSION_GRANTED
}

/**
 * The start screen. Says whether the phone is protected, when it last reached its server, who the ally is, whether the
 * filter runs and what does not work with it.
 *
 * Only explanations are folded away. What is missing, not known or off always stands on the page.
 *
 * It also says what Vigil counts and who sees it, and leads to the setting. Only the user can turn that on: Android has no way
 * for a Device Owner to do it.
 */
class VigilUsageAccessActivity : Activity() {
    /** The rows that the user opened or closed. */
    private val folds = mutableMapOf<Int, Boolean>()

    /** When the user last tapped "Try the filter again", until the filter works. */
    private var triedAtMs: Long? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.usage_access)
        for ((row, text) in FOLDED) {
            savedInstanceState?.getBundle(FOLDS)?.let { if (it.containsKey("$row")) folds[row] = it.getBoolean("$row") }
            findViewById<View>(row).setOnClickListener {
                folds[row] = !it.isActivated
                showFold(row, text)
            }
        }
        findViewById<Button>(R.id.open_settings).setOnClickListener { openSettings() }
        findViewById<Button>(R.id.try_again).setOnClickListener {
            VigilVpnService.tryAgain(this)
            triedAtMs = SystemClock.elapsedRealtime()
            showFilter()
        }
        findViewById<Button>(R.id.remove).setOnClickListener { openAppPage() }
        findViewById<Button>(R.id.ask).setOnClickListener {
            startActivity(Intent(this, VigilAskActivity::class.java))
        }
        findViewById<Button>(R.id.offline_code).setOnClickListener {
            startActivity(Intent(this, VigilOfflineCodeActivity::class.java))
        }
    }

    override fun onResume() {
        super.onResume()
        showNow.run()
        showAlly()
        val allowed = hasUsageAccess(this)
        setNewText(R.id.state, getString(if (allowed) R.string.usage_on else R.string.usage_off))
        show(R.id.open_settings, !allowed)
        FOLDED.forEach(::showFold)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBundle(FOLDS, Bundle().apply { folds.forEach { (row, isOpen) -> putBoolean("$row", isOpen) } })
    }

    /** Who has not allowed usage access yet reads first what it is for. */
    private fun showFold(row: Int, text: Int) {
        val isOpen = folds[row] ?: (row == R.id.explanation_row && !hasUsageAccess(this))
        show(text, isOpen)
        findViewById<View>(row).apply {
            isActivated = isOpen
            stateDescription = getString(if (isOpen) R.string.fold_open else R.string.fold_closed)
        }
    }

    override fun onPause() {
        window.decorView.removeCallbacks(showNow)
        super.onPause()
    }

    /** Shows how things are, and again every second while this page is in front. */
    private val showNow = object : Runnable {
        override fun run() {
            val ended = VigilHeartbeatReceiver.hasEnded(this@VigilUsageAccessActivity)
            show(R.id.ended, ended)
            show(R.id.not_ended, !ended)
            if (ended) {
                showEnd()
            } else {
                showStatus()
                showFilter()
            }
            window.decorView.postDelayed(this, 1_000L)
        }
    }

    private fun showEnd() {
        val next = when {
            VigilHeartbeatReceiver.isEndReported(this) -> R.string.ended_remove
            VigilHeartbeatReceiver.isEndNotCounted(this) -> R.string.ended_not_counted
            else -> R.string.ended_unreported
        }
        setNewText(R.id.ended_next, getString(next))
        show(R.id.remove, next != R.string.ended_unreported)
    }

    private fun showStatus() {
        // DNS is not asked about here, because that can take seconds.
        val health = VigilAndroidFacts(this).health(dnsAnswers = null)
        val hasPolicy = VigilRuntimeState.policy() != null
        val isSetUp = VigilProvisioning.pinnedModeratorPk(this) != null
        val protection = protectionOf(isSetUp, VigilHeartbeatReceiver.isReleased(this), health, hasPolicy)
        setNewText(R.id.protection, getString(protection.text))
        val gaps = gapsOf(health, hasPolicy)
            .takeIf { protection == VigilProtection.NOT_PROTECTED || protection == VigilProtection.UNKNOWN }
        val apps = appsTextOf(protection, hasPolicy, VigilHeartbeatReceiver.appBlockStatus())
        val details = listOfNotNull(
            gaps?.let { listOfParts(R.string.status_missing, it.missing) },
            gaps?.let { listOfParts(R.string.status_not_known, it.unknown) },
            gaps?.let { listOfParts(R.string.status_steps, it.steps) },
            apps?.let(::getString),
        )
        setNewText(R.id.gaps, details.joinToString("\n\n"))
        show(R.id.gaps, details.isNotEmpty())
        show(R.id.ask, protection != VigilProtection.NOT_SET_UP)
        show(R.id.offline_code, protection != VigilProtection.NOT_SET_UP)
        val contact = VigilHeartbeatReceiver.lastContactUnixSecs(this)?.let {
            val format = DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_YEAR or DateUtils.FORMAT_SHOW_TIME
            getString(R.string.status_last_contact, DateUtils.formatDateTime(this, it * 1_000L, format))
        }
        setNewText(R.id.last_contact, contact ?: getString(R.string.status_no_contact))
    }

    /** [heading] with [parts] below it, or `null` if there are none. */
    private fun listOfParts(heading: Int, parts: List<Int>): String? =
        parts.takeIf { it.isNotEmpty() }?.joinToString("", getString(heading)) { "\n• ${getString(it)}" }

    /** Only once each time the page comes to the front, because it does not change. */
    private fun showAlly() {
        val ally = allyOf(VigilProvisioning.savedSettings(this))
        show(R.id.ally, ally != null)
        show(R.id.details_row, false)
        if (ally == null) return
        val name = ally.name?.let { getString(R.string.status_ally, it) } ?: getString(R.string.status_ally_unnamed)
        val key = ally.keyId
        // A key that cannot be named is not a detail.
        setNewText(R.id.ally, if (key != null) name else "$name\n${getString(R.string.status_ally_no_key)}")
        show(R.id.details_row, key != null)
        if (key != null) setNewText(R.id.details, getString(R.string.status_ally_key, key))
    }

    private fun showFilter() {
        val state = VigilFilterNotice.state(this)
        val text = when (state) {
            VigilFilterState.WORKING -> R.string.filter_working
            VigilFilterState.STARTING -> R.string.filter_starting
            VigilFilterState.STUCK -> R.string.filter_stuck
            VigilFilterState.NO_RULES -> R.string.filter_no_rules
            VigilFilterState.NOT_SET_UP -> R.string.filter_not_set_up
        }
        setNewText(R.id.filter_state, getString(text))
        show(R.id.try_again, state.canTryAgain)
        if (!state.canTryAgain) triedAtMs = null
        val tried = triedAtMs?.let { triedTextOf(SystemClock.elapsedRealtime() - it) }
        // Shown before it gets its text, so that a screen reader is told of the text.
        show(R.id.try_state, tried != null)
        setNewText(R.id.try_state, tried?.let(::getString).orEmpty())
    }

    private fun show(view: Int, visible: Boolean) {
        findViewById<View>(view).visibility = if (visible) View.VISIBLE else View.GONE
    }

    /** Only a new text, or a screen reader would read it out each time. */
    private fun setNewText(view: Int, text: String) {
        val shown = findViewById<TextView>(view)
        if (shown.text.toString() != text) shown.text = text
    }

    /** Android's page about this app, which has the button to remove it. */
    private fun openAppPage() {
        val page = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))
        try {
            startActivity(page)
        } catch (_: ActivityNotFoundException) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun openSettings() {
        val list = Settings.ACTION_USAGE_ACCESS_SETTINGS
        val ours = Intent(list).setData(Uri.fromParts("package", packageName, null))
        // Not every phone has the page for one app, and Android does not promise the list of all either.
        for (page in listOf(ours, Intent(list), Intent(Settings.ACTION_SETTINGS))) {
            try {
                return startActivity(page)
            } catch (_: ActivityNotFoundException) {
                continue
            }
        }
        setNewText(R.id.state, getString(R.string.usage_no_setting))
    }

    private companion object {
        const val FOLDS = "folds"

        /** Each row with the text that it opens. */
        val FOLDED = mapOf(
            R.id.limits_row to R.id.limits,
            R.id.explanation_row to R.id.explanation,
            R.id.details_row to R.id.details,
        )
    }
}
