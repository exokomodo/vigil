// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import DeviceActivity
import os

/// iOS calls this when a registered interval starts. Nothing registers one yet: the times have to come from a
/// verified policy, as `VigilFamilyControlsBridge` explains. So this shields nothing, and says so in the log.
final class VigilActivityMonitor: DeviceActivityMonitor {
    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "activity")

    override func intervalDidStart(for activity: DeviceActivityName) {
        super.intervalDidStart(for: activity)
        Self.log.fault("An interval started that Vigil did not register. Nothing was shielded.")
    }
}
