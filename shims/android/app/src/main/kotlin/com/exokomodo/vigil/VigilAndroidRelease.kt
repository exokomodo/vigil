// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Android's side of the end after a release: the VPN, the locks, Device Owner and what the app stored.

package com.exokomodo.vigil

import android.content.Context

internal class VigilAndroidRelease(private val context: Context) : VigilPhoneRelease {
    override fun isDeviceOwner(): Boolean = VigilDeviceAdminReceiver.isDeviceOwner(context)

    override fun giveUpDeviceOwner() = VigilDeviceAdminReceiver.giveUpDeviceOwner(context)

    override fun endVpn() {
        VigilVpnService.end(context)
        VigilFilterNotice.check(context)
    }

    override fun forget() {
        val kept = VigilHeartbeatReceiver.STATE_FILE
        context.filesDir.listFiles { file -> file.isFile && file.name != kept }?.forEach { it.delete() }
        VigilTelemetryBridge.forget(context)
        VigilProvisioning.forget(context)
        VigilKeystoreKey.delete()
    }
}
