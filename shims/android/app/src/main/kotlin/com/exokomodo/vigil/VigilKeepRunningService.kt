// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Brings the VPN service back after Android ended the app.

package com.exokomodo.vigil

import android.app.admin.DeviceAdminService

/**
 * Android keeps this service of a Device Owner bound, and starts it again when the app's process has ended.
 *
 * It does not do that reliably for the VPN service. When the process ends, the tunnel goes first, and Android lets go
 * of the VPN service before it looks for services to start again.
 */
class VigilKeepRunningService : DeviceAdminService() {
    override fun onCreate() {
        super.onCreate()
        VigilVpnService.startIfMissing(this)
        VigilFilterNotice.check(this)
    }
}
