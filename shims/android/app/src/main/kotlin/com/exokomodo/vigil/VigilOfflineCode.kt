// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The page where the user types a code from the ally when this phone has no network.

package com.exokomodo.vigil

import android.app.Activity
import android.icu.text.MeasureFormat
import android.icu.util.Measure
import android.icu.util.MeasureUnit
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import java.util.Locale

/** Shows what to read out to the ally, takes the code, and says how long what it opened lasts. It asks no server. */
class VigilOfflineCodeActivity : Activity() {
    private var challenge: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.offline_code)
        findViewById<Button>(R.id.use).setOnClickListener { use() }
    }

    override fun onResume() {
        super.onResume()
        findChallenge()
        showNow.run()
    }

    override fun onPause() {
        window.decorView.removeCallbacks(showNow)
        super.onPause()
    }

    /** Shows how things are, and again every second while this page is in front. */
    private val showNow = object : Runnable {
        override fun run() {
            if (VigilHeartbeatReceiver.isReleased(this@VigilOfflineCodeActivity)) return finish()
            inBackground {
                val left = VigilHeartbeatReceiver.offlineCodes(this@VigilOfflineCodeActivity).leftSecs()
                runOnUiThread { showOpen(left) }
            }
            window.decorView.postDelayed(this, 1_000L)
        }
    }

    private fun inBackground(task: () -> Unit) {
        VigilHeartbeatReceiver.codes.execute(task)
    }

    private fun findChallenge() {
        inBackground {
            val found = VigilHeartbeatReceiver.offlineCodes(this).challenge()
            runOnUiThread { showChallenge(found) }
        }
    }

    private fun showChallenge(found: String?) {
        challenge = found
        val view = findViewById<TextView>(R.id.challenge)
        setNewText(view, found?.replace("-", "-$MAY_BREAK") ?: getString(R.string.code_no_challenge))
        // One by one, or a screen reader would try to read them as words.
        view.contentDescription = found?.filter { it != '-' }?.toList()?.joinToString(" ")
        findViewById<View>(R.id.use).isEnabled = found != null
    }

    private fun use() {
        val field = findViewById<EditText>(R.id.code)
        val typed = field.text.toString()
        if (typed.isBlank()) return say(getString(R.string.code_missing))
        val button = findViewById<View>(R.id.use)
        button.isEnabled = false
        inBackground {
            val result = VigilHeartbeatReceiver.offlineCodes(this).redeem(typed)
            if (result == VigilCodeResult.Accepted) VigilHeartbeatReceiver.followOfflineCode(applicationContext)
            runOnUiThread {
                button.isEnabled = challenge != null
                if (result == VigilCodeResult.Accepted) field.text.clear()
                say(textOf(result))
                findChallenge()
            }
        }
    }

    private fun textOf(result: VigilCodeResult): String = when (result) {
        VigilCodeResult.Accepted -> getString(R.string.code_accepted)
        is VigilCodeResult.Wait -> getString(R.string.code_wait, duration(result.secs))
        is VigilCodeResult.Refused -> getString(
            when (result.code) {
                "wrong_code" -> R.string.code_wrong
                "start_unknown" -> R.string.code_start_unknown
                else -> R.string.code_not_checked
            },
        )
    }

    private fun showOpen(leftSecs: Long?) {
        val open = findViewById<TextView>(R.id.open)
        open.visibility = if (leftSecs == null) View.GONE else View.VISIBLE
        if (leftSecs != null) return setNewText(open, getString(R.string.code_open, duration(leftSecs)))
        val said = findViewById<TextView>(R.id.said).text.toString()
        if (said == getString(R.string.code_accepted)) say(getString(R.string.code_over))
    }

    /** In hours and minutes, rounded up, so that it changes once a minute. */
    private fun duration(secs: Long): String {
        val minutes = (secs + 59) / 60
        val parts = listOf(
            Measure(minutes / 60, MeasureUnit.HOUR),
            Measure(minutes % 60, MeasureUnit.MINUTE),
        ).filter { it.number.toLong() > 0 }
        return MeasureFormat.getInstance(Locale.getDefault(), MeasureFormat.FormatWidth.WIDE)
            .formatMeasures(*parts.toTypedArray())
    }

    private fun say(text: String) = setNewText(findViewById(R.id.said), text)

    /** Only a new text, or a screen reader would read it out each time. */
    private fun setNewText(view: TextView, text: String) {
        if (view.text.toString() != text) view.text = text
    }

    private companion object {
        /** A space without width. Android breaks no line between a dash and a digit, and would cut a group in two instead. */
        const val MAY_BREAK = '\u200B'
    }
}
