// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// When the device client runs, and what it learns from Android.

package com.exokomodo.vigil

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Runs the device client after a boot, after an update of the app and at each alarm.
 *
 * The alarm is one that Android also fires while the phone sleeps, with network for a short time. It
 * can come late then: Android lets about 9 minutes pass between two of them. Otherwise it is exact.
 */
class VigilHeartbeatReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext
        // First, so that the next one comes even if the app is killed during this one.
        schedule(app, VigilDeviceClient.DEFAULT_INTERVAL_SECS)
        // In case Android did not start it again. See VigilKeepRunningService.
        VigilVpnService.startIfMissing(app)
        VigilFilterNotice.check(app)
        val pending = goAsync()
        worker.execute {
            try {
                // Also after an update of the app, which can bring new locks. Without a key there is nothing to keep.
                if (VigilProvisioning.pinnedModeratorPk(app) != null) {
                    VigilDeviceAdminReceiver.applyTier2HardeningLocks(app)
                    if (VigilDeviceAdminReceiver.isDeviceOwner(app)) {
                        otherProfiles(app).check()
                    }
                }
                unnamedConnections(app).check()
                schedule(app, client(app).run())
                followRequests(app)
            } finally {
                pending.finish()
            }
        }
    }

    internal companion object {
        /** What the device pinned and counted. After a release, it says that Vigil has ended. */
        const val STATE_FILE = "device-state.json"

        private val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "vigil-client") }

        /** A list can take minutes, longer than a broadcast may run. The VPN service keeps the app alive meanwhile. */
        private val downloads = Executors.newSingleThreadExecutor { task -> Thread(task, "vigil-lists") }

        /** Not the thread of the client, which can wait for the server for a while. */
        private val installs = Executors.newSingleThreadExecutor { task -> Thread(task, "vigil-installs") }

        @Volatile
        private var client: VigilDeviceClient? = null

        @Volatile
        private var appBlocks: VigilAppBlocks? = null

        @Volatile
        private var usage: VigilUsage? = null

        /** Its delays stand still while the phone sleeps, when no app is in use. So a daily budget never wakes the phone. */
        private val budgetTimer = Handler(Looper.getMainLooper())

        @Volatile
        private var otherProfiles: VigilOtherProfiles? = null

        /** For [requests], which can wait for the server for a while. */
        val asks: ExecutorService = Executors.newSingleThreadExecutor { task -> Thread(task, "vigil-requests") }

        @Volatile
        private var requests: VigilRequests? = null

        /** For [offlineCodes]. Not [asks], which can wait for a server that is out of reach. */
        val codes: ExecutorService = Executors.newSingleThreadExecutor { task -> Thread(task, "vigil-codes") }

        @Volatile
        private var unnamedConnections: VigilUnnamedConnections? = null

        /** Run the client now. */
        fun runNow(context: Context) {
            context.sendBroadcast(Intent(context, VigilHeartbeatReceiver::class.java))
        }

        /** Enforce the stored policy if there is one. For a thread that may wait. */
        fun enforceStored(context: Context) {
            client(context.applicationContext).enforceStored()
        }

        /** Whether a release that Rust accepted is on this phone. No lock is set then. */
        fun isReleased(context: Context): Boolean = client(context.applicationContext).isReleased()

        /** Whether Vigil has ended on this phone after a release. */
        fun hasEnded(context: Context): Boolean = client(context.applicationContext).hasEnded()

        /** Whether the server knows that it has. */
        fun isEndReported(context: Context): Boolean = client(context.applicationContext).isEndReported()

        /** Whether the server answered that the release does not count. */
        fun isEndNotCounted(context: Context): Boolean = client(context.applicationContext).isEndNotCounted()

        /** When the server last answered a heartbeat of this phone, or `null` if that is not known. */
        fun lastContactUnixSecs(context: Context): Long? = client(context.applicationContext).lastContactUnixSecs()

        /** Begin the use of a single-use grant. Returns whether it applies now. For a thread that may wait. */
        fun beginGrantUse(context: Context, id: String): Boolean =
            client(context.applicationContext).beginGrantUse(id)

        /** The codes that the ally gives when there is no network. For a thread that may wait. */
        fun offlineCodes(context: Context): VigilOfflineCodes {
            val client = client(context.applicationContext)
            client.enforceStored()
            return client.offlineCodes
        }

        /** Open the apps that a code opened, then report it. That has to wait for a network, and the apps do not. */
        fun followOfflineCode(app: Context) {
            installs.execute { appBlocks(app).check() }
            runNow(app)
        }

        /** Run the client in [secs] seconds, instead of whenever it was due. `null` ends that. */
        private fun schedule(context: Context, secs: Long?) {
            val alarms = context.getSystemService(AlarmManager::class.java)
            val alarm = PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, VigilHeartbeatReceiver::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            if (secs == null) {
                alarms.cancel(alarm)
                return
            }
            alarms.setExactAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + secs * 1_000L,
                alarm,
            )
        }

        @Synchronized
        private fun client(app: Context): VigilDeviceClient =
            client ?: newClient(app).also { client = it }

        private fun otherProfiles(app: Context): VigilOtherProfiles =
            otherProfiles ?: VigilOtherProfiles(
                VigilStateStore(File(app.filesDir, "other-profiles.json")),
                { VigilDeviceAdminReceiver.countOtherProfiles(app) },
                VigilTelemetryBridge.queue(app),
                ::logWarning,
            ).also { otherProfiles = it }

        private fun unnamedConnections(app: Context): VigilUnnamedConnections =
            unnamedConnections ?: VigilUnnamedConnections(
                VigilStateStore(File(app.filesDir, "unnamed-connections.json")),
                VigilVpnService::takeUnnamedConnections,
                { VigilRuntimeState.snapshot()?.trustedNowUnixSecs },
                VigilTelemetryBridge.queue(app),
                ::logWarning,
            ).also { unnamedConnections = it }

        /** What the user asks the ally for. */
        @Synchronized
        fun requests(context: Context): VigilRequests {
            val app = context.applicationContext
            return requests ?: VigilRequests(
                VigilStateStore(File(app.filesDir, "request.json")),
                VigilStateStore(File(app.filesDir, "awaited-answers.json")),
                { path, body -> client(app).sendSigned(path, body) },
                { VigilAnswerNotice.show(app, it) },
                ::logWarning,
            ).also { requests = it }
        }

        /** After a heartbeat, because an approval counts only once its grant is here. */
        private fun followRequests(app: Context) {
            val requests = requests(app)
            if (isReleased(app)) {
                requests.end()
                VigilAnswerNotice.clear(app)
                return
            }
            if (requests.sendWaiting(byItself = true)) runNow(app)
            if (requests.isAwaiting()) requests.refresh()
        }

        /** The apps that Vigil keeps closed, or `null` if that is not known. For a thread that may wait. */
        fun closedApps(context: Context): List<String>? = appBlocks(context.applicationContext).closed()

        /** What the ally sees about the blocked apps, by the last check. For any thread. */
        fun appBlockStatus(): VigilAppBlockStatus = appBlocks?.status ?: VigilAppBlockStatus.UNKNOWN

        private fun logWarning(message: String) {
            Log.w("VigilClient", message)
        }

        @Synchronized
        private fun usage(app: Context): VigilUsage =
            usage ?: VigilUsage(
                VigilStateStore(File(app.filesDir, "usage.json")),
                VigilAndroidUsageSource(app),
                VigilTelemetryBridge.queue(app),
                ::logWarning,
            ).also { usage = it }

        /** Check the daily budgets after [secs] seconds in which the phone was awake. The next heartbeat does it too. */
        private fun checkBudgets(app: Context, secs: Long?) {
            budgetTimer.removeCallbacksAndMessages(null)
            if (secs == null) return
            budgetTimer.postDelayed(
                {
                    installs.execute {
                        enforceStored(app)
                        appBlocks(app).check()
                    }
                },
                secs * 1_000L,
            )
        }

        @Synchronized
        private fun appBlocks(app: Context): VigilAppBlocks =
            appBlocks ?: VigilAppBlocks(
                VigilStateStore(File(app.filesDir, "blocked-apps.json")),
                VigilAndroidApps(app),
                { beginGrantUse(app, it) },
                VigilTelemetryBridge.queue(app),
                { now -> usage(app).measure(now.trustedNowUnixSecs, now.clockConfirmed) },
                { VigilBudgetNotice.show(app, it) },
                { checkBudgets(app, it) },
                ::logWarning,
            ).also {
                appBlocks = it
                checkAfterInstalls(app, it)
                checkAfterTimeZone(app, it)
            }

        /**
         * Check when an app was installed or updated. Android tells only an app that runs, and the VPN service keeps
         * this one running. The next heartbeat finds what was missed.
         */
        private fun checkAfterInstalls(app: Context, blocks: VigilAppBlocks) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    installs.execute {
                        enforceStored(app)
                        blocks.check()
                    }
                }
            }
            val installed = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") }
            app.registerReceiver(receiver, installed, Context.RECEIVER_NOT_EXPORTED)
        }

        /** Blocked hours go by local time. The heartbeat that follows says when to check again. */
        private fun checkAfterTimeZone(app: Context, blocks: VigilAppBlocks) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    installs.execute {
                        enforceStored(app)
                        blocks.check()
                    }
                    runNow(app)
                }
            }
            app.registerReceiver(receiver, IntentFilter(Intent.ACTION_TIMEZONE_CHANGED), Context.RECEIVER_NOT_EXPORTED)
        }

        private fun newClient(app: Context): VigilDeviceClient {
            val transport = VigilHttpTransport()
            val events = VigilTelemetryBridge.queue(app)
            return VigilDeviceClient(
                settings = { VigilProvisioning.savedSettings(app) },
                store = VigilStateStore(File(app.filesDir, STATE_FILE)),
                key = VigilKeystoreKey,
                transport = transport,
                facts = VigilAndroidFacts(app),
                events = events,
                lists = VigilLists(app.filesDir, transport, { downloads.execute(it) }) { runNow(app) },
                usage = usage(app),
                journal = VigilJournal(
                    VigilStateStore(File(app.filesDir, "journal.json")),
                    VigilKeystoreKey,
                    events,
                    ::logWarning,
                ),
                appBlocks = appBlocks(app),
                phone = VigilAndroidRelease(app),
                log = ::logWarning,
            )
        }
    }
}

internal class VigilAndroidFacts(private val context: Context) : VigilDeviceFacts {
    override fun monotonicSecs(): Long = SystemClock.elapsedRealtime() / 1_000L

    override fun boot(): String =
        measured { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT).toString() }.orEmpty()

    override fun wallUnixSecs(): Long = System.currentTimeMillis() / 1_000L

    override fun deviceName(): String = Build.MODEL

    override fun osVersion(): String = Build.VERSION.RELEASE

    override fun clientVersion(): String =
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "unknown"

    override fun protectionTier(): String = VigilProvisioning.inspectDeviceOwnerPosture(context).protectionTier

    override fun health() = health(VigilVpnService.dnsAnswers())

    /** With [dnsAnswers] measured already, because that can take seconds. */
    fun health(dnsAnswers: Boolean?) = VigilMeasuredHealth(
        tunnelRunning = VigilVpnService.isTunnelRunning(),
        lockedDown = measured { VigilVpnService.isLockedDown() },
        locks = measured { VigilDeviceAdminReceiver.measureTier2Locks(context) },
        dnsAnswers = dnsAnswers,
    )

    override fun pause(secs: Long) = Thread.sleep(secs * 1_000L)

    /** `null` when Android does not say. */
    private fun <T> measured(measure: () -> T): T? =
        runCatching(measure).onFailure { Log.w("VigilClient", "not measured: ${it.javaClass.simpleName}") }.getOrNull()
}
