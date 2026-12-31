// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The page where the user asks the ally for a site, an app or a pause, and sees how each request stands.

package com.exokomodo.vigil

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.app.TaskStackBuilder
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Rect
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
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import java.io.IOException
import org.json.JSONObject

private const val FOR_AN_APP = "for_an_app"

/** Opens the page from a notification. With [forAnApp], the one that asks for an app that Vigil closed is chosen. */
internal fun askPage(app: Context, forAnApp: Boolean = false): PendingIntent =
    TaskStackBuilder.create(app)
        .addNextIntentWithParentStack(Intent(app, VigilAskActivity::class.java).putExtra(FOR_AN_APP, forAnApp))
        // Android tells two of them apart by this number, and not by what is in them.
        .getPendingIntent(if (forAnApp) 1 else 0, PendingIntent.FLAG_IMMUTABLE)

/**
 * Asks, and shows how things stand. Nothing here opens anything.
 *
 * What is typed stays in the fields until the request is on disk, so a refusal costs the user no words.
 */
class VigilAskActivity : Activity() {
    private lateinit var requests: VigilRequests

    /** The apps in the list to choose from, in its order. */
    private var apps: List<String> = emptyList()

    /** Whether Vigil could say which apps it keeps closed. */
    private var areAppsKnown = false

    /** Whether Android made this page anew, for example because the phone was turned. */
    private var isMadeAnew = false

    /** The question whether to drop a request, while it is open. */
    private var question: AlertDialog? = null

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
            clearErrors()
            showParts()
        }
        findViewById<Button>(R.id.send).setOnClickListener { ask() }
        findViewById<Button>(R.id.again).setOnClickListener { send(byItself = false) }
        findViewById<Button>(R.id.drop).setOnClickListener { askToDrop() }
        findViewById<Button>(R.id.refresh).setOnClickListener { askServer() }
        showParts()
        isMadeAnew = savedInstanceState != null
        if (!isMadeAnew && intent.getBooleanExtra(FOR_AN_APP, false)) what().check(R.id.what_app)
    }

    override fun onStart() {
        super.onStart()
        if (!isMadeAnew) requests.forgetArrival()
        isMadeAnew = false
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
        question?.dismiss()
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

    private fun askToDrop() {
        question = AlertDialog.Builder(this)
            .setTitle(R.string.ask_drop_title)
            .setMessage(R.string.ask_drop_text)
            .setNegativeButton(R.string.ask_drop_keep, null)
            .setPositiveButton(R.string.ask_drop_yes) { _, _ -> drop() }
            .show()
    }

    private fun drop() {
        // It can take seconds, because it waits for what is asked of the server now.
        enableWaiting(false)
        inBackground {
            requests.discard()
            runOnUiThread {
                enableWaiting(true)
                showRequests()
            }
        }
    }

    private fun enableWaiting(enabled: Boolean) {
        findViewById<View>(R.id.again).isEnabled = enabled
        findViewById<View>(R.id.drop).isEnabled = enabled
    }

    private fun inBackground(task: () -> Unit) {
        VigilHeartbeatReceiver.asks.execute(task)
    }

    private fun what(): RadioGroup = findViewById(R.id.what)

    private fun address(): EditText = findViewById(R.id.address)

    private fun reason(): EditText = findViewById(R.id.reason)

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
        areAppsKnown = isKnown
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
        setNewText(R.id.no_app, getString(noApp()))
    }

    private fun noApp(): Int = if (areAppsKnown) R.string.ask_no_app else R.string.ask_apps_unknown

    private fun fill(spinner: Spinner, items: List<String>) {
        spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, items).apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
    }

    private fun ask() {
        clearErrors()
        val askedFor = when (what().checkedRadioButtonId) {
            R.id.what_pause -> JSONObject().put("kind", "pause")
            R.id.what_app -> {
                val app = apps.getOrNull(findViewById<Spinner>(R.id.app).selectedItemPosition)
                    ?: return sayError(noApp())
                JSONObject().put("kind", "app").put("name", app)
            }
            else -> JSONObject()
                .put("kind", "site")
                .put("address", address().text.toString())
                .put("whole_site", findViewById<CheckBox>(R.id.whole_site).isChecked)
        }
        val secs = resources.getIntArray(R.array.ask_seconds)[findViewById<Spinner>(R.id.time).selectedItemPosition]
        try {
            requests.ask(askedFor, secs.toLong(), reason().text.toString())
            reason().text.clear()
            address().text.clear()
            findViewById<CheckBox>(R.id.whole_site).isChecked = false
            send(byItself = false)
        } catch (refusal: VigilRefusal) {
            sayError(ERRORS[refusal.code] ?: R.string.ask_error_other)
        } catch (_: IOException) {
            sayError(R.string.ask_error_other)
        }
        showRequests()
    }

    /**
     * Above the field that has to change, or below the button if there is none. Either way it is scrolled to.
     *
     * Not with `setError`: its bubble covers what is below the field, and with large text it does not show at all.
     */
    private fun sayError(text: Int) {
        val (place, field) = when (text) {
            R.string.ask_error_no_reason, R.string.ask_error_reason_too_long, R.string.ask_error_key_in_reason ->
                R.id.reason_error to reason()
            R.string.ask_error_not_a_website, R.string.ask_error_shared_domain -> R.id.address_error to address()
            else -> R.id.said to null
        }
        show(place, true)
        setNewText(place, getString(text))
        field?.requestFocus()
        val said = findViewById<TextView>(place)
        // Once it has its new height.
        said.post {
            said.requestRectangleOnScreen(Rect(0, 0, said.width, said.height + (field?.height ?: 0)), true)
        }
    }

    private fun clearErrors() {
        for (place in listOf(R.id.address_error, R.id.reason_error, R.id.said)) {
            setNewText(place, "")
            show(place, false)
        }
    }

    private fun showRequests() {
        val shown = requests.shown()
        val waiting = shown.waiting
        show(R.id.form, waiting == null)
        show(R.id.waiting, waiting != null)
        if (waiting != null) {
            val isSending = waiting.result == null
            val title = when (waiting.result) {
                null -> R.string.ask_waiting_sending_title
                "no_answer" -> R.string.ask_waiting_unknown_title
                else -> R.string.ask_waiting_title
            }
            setNewText(R.id.waiting_title, getString(title))
            val text = if (isSending) R.string.ask_waiting_sending else WAITING[waiting.result]
            setNewText(R.id.waiting_state, getString(text ?: R.string.ask_waiting_refused))
            show(R.id.again, !isSending && waiting.result != VigilRequests.UNREADABLE)
            show(R.id.drop, !isSending)
        }
        showList(shown)
        showArrival(shown)
    }

    /** At the top, until the page is left or the ally has answered. The list of requests goes there too. */
    private fun showArrival(shown: VigilRequestsShown) {
        val awaitsAnswer = shown.listed.orEmpty().any { it.getString("state") == "waiting" }
        if (awaitsAnswer) moveListUp()
        val isSaid = shown.waiting == null && shown.hasArrived && (awaitsAnswer || !shown.isCurrent)
        val isNew = isSaid && findViewById<View>(R.id.sent).visibility != View.VISIBLE
        show(R.id.sent, isSaid)
        if (isNew) findViewById<ScrollView>(R.id.page).scrollTo(0, 0)
    }

    /** It stays there also after the answer, or the answer would jump away from who reads it. Never while somebody types. */
    private fun moveListUp() {
        val content = findViewById<LinearLayout>(R.id.content)
        val form = findViewById<View>(R.id.form)
        val part = findViewById<View>(R.id.requests)
        if (content.indexOfChild(part) < content.indexOfChild(form) || form.hasFocus()) return
        content.removeView(part)
        content.addView(part, content.indexOfChild(form))
    }

    private fun showList(shown: VigilRequestsShown) {
        val listed = shown.listed
        val state = when {
            shown.isCurrent && listed?.isEmpty() == true -> R.string.ask_list_none
            shown.isCurrent -> null
            !wasAsked -> R.string.ask_list_looking
            listed.isNullOrEmpty() -> R.string.ask_list_unknown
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
