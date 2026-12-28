// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The page where the user asks the ally for a site, an app or a pause, and sees how each request stands.

package com.exokomodo.vigil

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.SystemClock
import android.text.format.DateUtils
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioGroup
import android.widget.Spinner
import android.widget.TextView
import java.io.IOException
import org.json.JSONObject

/**
 * Asks, and shows how things stand. Nothing here opens anything.
 *
 * What is typed stays in the fields until the request is on disk, so a refusal costs the user no words.
 */
class VigilAskActivity : Activity() {
    private lateinit var requests: VigilRequests

    /** The apps in the list to choose from, in its order. */
    private var apps: List<String> = emptyList()

    /** When to ask the server again, in milliseconds since the start of the phone. */
    private var askServerAt = 0L

    /** Whether the server was asked since the page is open. */
    private var wasAsked = false

    /** The approvals for which this page had a heartbeat sent, because the phone does not have them yet. */
    private val fetched = mutableSetOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.ask)
        requests = VigilHeartbeatReceiver.requests(this)
        what().setOnCheckedChangeListener { _, _ ->
            // What was wrong before may be about a field that is gone now.
            setNewText(R.id.said, "")
            showParts()
        }
        findViewById<Button>(R.id.send).setOnClickListener { ask() }
        findViewById<Button>(R.id.again).setOnClickListener { send(byItself = false) }
        findViewById<Button>(R.id.drop).setOnClickListener { inBackground { requests.discard() } }
        findViewById<Button>(R.id.refresh).setOnClickListener { askServer() }
        showParts()
    }

    override fun onResume() {
        super.onResume()
        VigilAnswerNotice.isPageOpen = true
        VigilAnswerNotice.clear(this)
        findApps()
        // In case the app ended before the first try.
        if (requests.isWaiting()) send(byItself = true)
        askServerAt = 0L
        showNow.run()
    }

    override fun onPause() {
        VigilAnswerNotice.isPageOpen = false
        window.decorView.removeCallbacks(showNow)
        super.onPause()
    }

    /** Shows how things are, and again every second while this page is in front. */
    private val showNow = object : Runnable {
        override fun run() {
            if (VigilHeartbeatReceiver.isReleased(this@VigilAskActivity)) return finish()
            if (SystemClock.elapsedRealtime() >= askServerAt) askServer()
            showRequests()
            window.decorView.postDelayed(this, 1_000L)
        }
    }

    private fun askServer() {
        askServerAt = SystemClock.elapsedRealtime() + ASK_SERVER_EACH_MS
        inBackground {
            requests.refresh()
            runOnUiThread { wasAsked = true }
        }
    }

    private fun send(byItself: Boolean) = inBackground {
        if (requests.sendWaiting(byItself)) VigilHeartbeatReceiver.runNow(this)
    }

    private fun inBackground(task: () -> Unit) {
        VigilHeartbeatReceiver.asks.execute(task)
    }

    private fun what(): RadioGroup = findViewById(R.id.what)

    /** Only the fields for what is chosen, and only the times that it can last. */
    private fun showParts() {
        val chosen = what().checkedRadioButtonId
        show(R.id.site_part, chosen == R.id.what_site)
        show(R.id.app_part, chosen == R.id.what_app)
        val times = resources.getStringArray(R.array.ask_times).toList()
        val offered = if (chosen == R.id.what_pause) times.dropLast(1) else times
        val time = findViewById<Spinner>(R.id.time)
        if (time.adapter?.count == offered.size) return
        val before = time.selectedItemPosition.takeIf { it in offered.indices } ?: ONE_HOUR
        fill(time, offered)
        time.setSelection(before)
    }

    private fun findApps() {
        inBackground {
            val closed = VigilHeartbeatReceiver.closedApps(this)
            val named = closed.orEmpty().map { it to nameOf(this, it) }.sortedBy { it.second.lowercase() }
            runOnUiThread { showApps(named, isKnown = closed != null) }
        }
    }

    private fun showApps(named: List<Pair<String, String>>, isKnown: Boolean) {
        val spinner = findViewById<Spinner>(R.id.app)
        val names = named.map { it.first }
        if (names != apps) {
            val before = apps.getOrNull(spinner.selectedItemPosition)
            apps = names
            fill(spinner, named.map { it.second })
            spinner.setSelection(names.indexOf(before).coerceAtLeast(0))
        }
        show(R.id.app, names.isNotEmpty())
        show(R.id.no_app, names.isEmpty())
        setNewText(R.id.no_app, getString(if (isKnown) R.string.ask_no_app else R.string.ask_apps_unknown))
    }

    private fun fill(spinner: Spinner, items: List<String>) {
        spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, items).apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
    }

    private fun ask() {
        val askedFor = when (what().checkedRadioButtonId) {
            R.id.what_pause -> JSONObject().put("kind", "pause")
            R.id.what_app -> {
                val app = apps.getOrNull(findViewById<Spinner>(R.id.app).selectedItemPosition)
                    ?: return setNewText(R.id.said, getString(R.string.ask_no_app))
                JSONObject().put("kind", "app").put("name", app)
            }
            else -> JSONObject()
                .put("kind", "site")
                .put("address", findViewById<EditText>(R.id.address).text.toString())
                .put("whole_site", findViewById<CheckBox>(R.id.whole_site).isChecked)
        }
        val secs = resources.getIntArray(R.array.ask_seconds)[findViewById<Spinner>(R.id.time).selectedItemPosition]
        val reason = findViewById<EditText>(R.id.reason)
        val said = try {
            requests.ask(askedFor, secs.toLong(), reason.text.toString())
            reason.text.clear()
            findViewById<EditText>(R.id.address).text.clear()
            findViewById<CheckBox>(R.id.whole_site).isChecked = false
            send(byItself = false)
            R.string.ask_saved
        } catch (refusal: VigilRefusal) {
            ERRORS[refusal.code] ?: R.string.ask_error_other
        } catch (_: IOException) {
            R.string.ask_error_other
        }
        setNewText(R.id.said, getString(said))
        showRequests()
    }

    private fun showRequests() {
        val shown = requests.shown()
        val waiting = shown.waiting
        show(R.id.form, waiting == null)
        show(R.id.waiting, waiting != null)
        if (waiting != null) {
            val text = if (waiting.result == null) R.string.ask_waiting_sending else WAITING[waiting.result]
            setNewText(R.id.waiting_state, getString(text ?: R.string.ask_waiting_refused))
            show(R.id.again, waiting.result != null && waiting.result != VigilRequests.UNREADABLE)
            show(R.id.drop, waiting.result != null)
        }
        // "Sending" is over once the request is with the server, or once the page says why it is not.
        val saidSending = findViewById<TextView>(R.id.said).text.toString() == getString(R.string.ask_saved)
        if (saidSending && (waiting == null || waiting.result != null)) setNewText(R.id.said, "")
        showList(shown)
    }

    private fun showList(shown: VigilRequestsShown) {
        val listed = shown.listed
        val state = when {
            shown.isCurrent && listed?.isEmpty() == true -> R.string.ask_list_none
            shown.isCurrent -> null
            !wasAsked -> R.string.ask_list_looking
            listed == null -> R.string.ask_list_unknown
            else -> R.string.ask_list_old
        }
        setNewText(R.id.list_state, state?.let(::getString).orEmpty())
        show(R.id.list_state, state != null)
        val list = findViewById<LinearLayout>(R.id.list)
        val texts = listed.orEmpty().map { textOf(it) }
        while (list.childCount > texts.size) list.removeViewAt(list.childCount - 1)
        while (list.childCount < texts.size) list.addView(newItem())
        texts.forEachIndexed { place, text -> setNewText(list.getChildAt(place) as TextView, text) }
        for (request in listed.orEmpty()) {
            // A heartbeat brings the approval. Once for each, because the server may have none to give.
            if (request.getString("state") == "approval_missing" && fetched.add(request.getString("id"))) {
                VigilHeartbeatReceiver.runNow(this)
            }
        }
    }

    private fun newItem() = TextView(this).apply {
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = (ITEM_MARGIN_DP * resources.displayMetrics.density).toInt() }
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }

    private fun textOf(request: JSONObject): String = getString(
        R.string.ask_item,
        subject(request.getJSONObject("asked_for")),
        duration(request.getLong("asked_secs")),
        time(request.getLong("asked_at")),
        stateOf(request),
    )

    private fun stateOf(request: JSONObject): String = when (request.getString("state")) {
        "waiting" -> getString(R.string.ask_state_waiting)
        "refused" -> getString(R.string.ask_state_refused)
        "expired" -> getString(R.string.ask_state_expired)
        "over" -> getString(R.string.ask_state_over)
        "approval_missing" -> getString(R.string.ask_state_missing)
        "approved" -> approval(request)
        else -> getString(R.string.ask_state_unknown)
    }

    private fun approval(request: JSONObject): String {
        val until = time(request.getLong("ends_at"))
        val text = when {
            !request.isNull("begins_at") ->
                getString(R.string.ask_state_begins, time(request.getLong("begins_at")), until)
            request.getBoolean("waits_for_use") -> getString(R.string.ask_state_one_use, until)
            else -> getString(R.string.ask_state_approved, until)
        }
        if (!request.getBoolean("differs")) return text
        return text + "\n" + getString(R.string.ask_state_differs, subject(request.getJSONObject("opens")))
    }

    private fun subject(subject: JSONObject): String = when (subject.getString("kind")) {
        "pause" -> getString(R.string.ask_subject_pause)
        "site" -> subject.getString("name")
        "whole_site" -> getString(R.string.ask_subject_whole_site, subject.getString("name"))
        "app" -> nameOf(this, subject.getString("name"))
        else -> getString(R.string.ask_subject_other)
    }

    private fun duration(secs: Long): String {
        val place = resources.getIntArray(R.array.ask_seconds).indexOf(secs.toInt())
        // The console and other clients can ask for other times.
        return resources.getStringArray(R.array.ask_times).getOrNull(place) ?: DateUtils.formatElapsedTime(secs)
    }

    private fun time(unixSecs: Long): String =
        DateUtils.formatDateTime(this, unixSecs * 1_000L, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME)

    private fun show(view: Int, visible: Boolean) {
        findViewById<View>(view).visibility = if (visible) View.VISIBLE else View.GONE
    }

    private fun setNewText(view: Int, text: String) = setNewText(findViewById<TextView>(view), text)

    /** Only a new text, or a screen reader would read it out each time. */
    private fun setNewText(view: TextView, text: String) {
        if (view.text.toString() != text) view.text = text
    }

    private companion object {
        /** Often enough to see an answer soon, and far below what the server takes from one device. */
        const val ASK_SERVER_EACH_MS = 20_000L
        const val ITEM_MARGIN_DP = 16

        /** The place in `ask_times` that is chosen at first. */
        const val ONE_HOUR = 1

        /** By the code of `AccessRequestError` in `vigil-core`. */
        val ERRORS = mapOf(
            "no_reason" to R.string.ask_error_no_reason,
            "reason_too_long" to R.string.ask_error_reason_too_long,
            "key_in_reason" to R.string.ask_error_key_in_reason,
            "not_a_website" to R.string.ask_error_not_a_website,
            "shared_domain" to R.string.ask_error_shared_domain,
        )

        /** By `SendResult` in `vigil-core`. */
        val WAITING = mapOf(
            "not_reached" to R.string.ask_waiting_not_reached,
            "no_answer" to R.string.ask_waiting_no_answer,
            "too_many" to R.string.ask_waiting_too_many,
            "refused" to R.string.ask_waiting_refused,
            VigilRequests.UNREADABLE to R.string.ask_waiting_unreadable,
        )

        /** What the phone calls the app, or its package name if it is not here. */
        fun nameOf(context: Context, app: String): String =
            try {
                val packages = context.packageManager
                packages.getApplicationLabel(packages.getApplicationInfo(app, 0)).toString()
            } catch (_: PackageManager.NameNotFoundException) {
                app
            }
    }
}
