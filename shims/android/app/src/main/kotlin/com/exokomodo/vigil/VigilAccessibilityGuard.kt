// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Optional Android `AccessibilityService` + `UsageStatsManager` curfew and
// settings-tamper guard (Design 0001 Section 2.4).
//
// Emits `ACCESSIBILITY_REVOKED`, `SAFE_MODE_BOOT`, and `UNINSTALL_ATTEMPT` telemetry
// without persisting or uploading any raw screen content or screenshots.

package com.exokomodo.vigil

import android.accessibilityservice.AccessibilityService
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.view.accessibility.AccessibilityEvent

class VigilAccessibilityGuard : AccessibilityService() {

    companion object {
        private val SETTINGS_PACKAGES = setOf(
            "com.android.settings",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
        )

        /**
         * Query `UsageStatsManager` for the most recently foregrounded application package
         * within the past `windowMs` milliseconds (used for curfew schedule checks).
         *
         * `null` means that the answer is unknown, for example because usage access was revoked. A
         * caller must never read it as "no app is in use".
         */
        fun queryRecentForegroundPackage(context: Context, windowMs: Long = 60_000L): String? {
            val usageStats = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
                ?: return null
            val now = System.currentTimeMillis()
            val stats = usageStats.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY,
                now - windowMs,
                now,
            ) ?: return null
            return stats.maxByOrNull { it.lastTimeUsed }?.packageName
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        if (packageManager.isSafeMode) {
            VigilTelemetryBridge.emit(
                context = this,
                kind = "SAFE_MODE_BOOT",
                severity = "HIGH_TAMPER",
                detail = "AccessibilityGuard detected Android Safe Mode boot",
            )
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val pkg = event?.packageName?.toString()?.trim().orEmpty()
        if (pkg.isEmpty()) return

        // Detect attempts to navigate to Device Admin / Accessibility / App Info uninstall screens
        // on Tier 1 devices (on Tier 2 Device Owner, OS restrictions already block these outright).
        if (pkg in SETTINGS_PACKAGES) {
            val cls = event?.className?.toString().orEmpty()
            if (cls.contains("DeviceAdmin", ignoreCase = true) ||
                cls.contains("Accessibility", ignoreCase = true) ||
                cls.contains("Uninstaller", ignoreCase = true)
            ) {
                VigilTelemetryBridge.emit(
                    context = this,
                    kind = "UNINSTALL_ATTEMPT",
                    severity = "HIGH_TAMPER",
                    detail = "Sensitive protection settings screen opened: $pkg/$cls",
                )
            }
        }
    }

    override fun onInterrupt() {
        VigilTelemetryBridge.emit(
            context = this,
            kind = "ACCESSIBILITY_REVOKED",
            severity = "HIGH_TAMPER",
            detail = "VigilAccessibilityGuard interrupted by system",
        )
    }

    override fun onUnbind(intent: Intent?): Boolean {
        VigilTelemetryBridge.emit(
            context = this,
            kind = "ACCESSIBILITY_REVOKED",
            severity = "HIGH_TAMPER",
            detail = "VigilAccessibilityGuard unbound/disabled",
        )
        return super.onUnbind(intent)
    }
}
