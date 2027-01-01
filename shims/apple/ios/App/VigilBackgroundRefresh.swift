// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Background refresh scheduling (`BGAppRefreshTask`) for iOS heartbeats and policy sync.
// iOS decides when to actually run a scheduled refresh; see `docs/architecture/platforms.md`.

import BackgroundTasks
import Foundation
import os
import VigilAppleShims

final class VigilBackgroundRefresh: @unchecked Sendable {
    static let shared = VigilBackgroundRefresh()

    private static let log = Logger(subsystem: "com.exokomodo.vigil", category: "background")
    private static let minEarliestBeginSecs: UInt64 = 900

    private let lock = NSLock()
    private var isRegistered = false
    private let workerQueue = DispatchQueue(label: "com.exokomodo.vigil.heartbeat.bg", qos: .utility)

    var taskIdentifier: String {
        let bundleID = Bundle.main.bundleIdentifier ?? "com.exokomodo.vigil"
        return "\(bundleID).heartbeat"
    }

    private init() {}

    /// Register the `BGAppRefreshTask` handler once at app launch.
    func register(clientProvider: @escaping @Sendable () -> VigilDeviceClient?) {
        lock.lock()
        guard !isRegistered else {
            lock.unlock()
            return
        }
        isRegistered = true
        lock.unlock()

        let id = taskIdentifier
        BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: nil) { [weak self] task in
            guard let self, let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self.handle(refreshTask, clientProvider: clientProvider)
        }
    }

    /// Ask iOS to wake the app for the next heartbeat after at least `waitSeconds`.
    /// iOS treats `earliestBeginDate` as a floor only and may delay execution significantly.
    func scheduleNext(afterSeconds waitSeconds: UInt64) {
        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        let delay = max(waitSeconds, Self.minEarliestBeginSecs)
        request.earliestBeginDate = Date(timeIntervalSinceNow: TimeInterval(delay))
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            Self.log.error("Could not schedule background refresh: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Cancel any pending background refresh (for example after a verified release).
    func cancelPending() {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: taskIdentifier)
    }

    private final class CompletionOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        private let task: BGAppRefreshTask

        init(_ task: BGAppRefreshTask) {
            self.task = task
        }

        func finish(success: Bool) {
            lock.lock()
            let shouldComplete = !done
            done = true
            lock.unlock()
            if shouldComplete {
                task.setTaskCompleted(success: success)
            }
        }
    }

    private func handle(
        _ task: BGAppRefreshTask,
        clientProvider: @escaping @Sendable () -> VigilDeviceClient?
    ) {
        let completion = CompletionOnce(task)

        task.expirationHandler = {
            Self.log.notice("iOS expired the Vigil background refresh task before sync finished.")
            completion.finish(success: false)
        }

        workerQueue.async { [weak self] in
            guard let self else {
                completion.finish(success: false)
                return
            }
            guard let client = clientProvider() else {
                completion.finish(success: true)
                return
            }
            if let nextWait = client.syncOnce() {
                self.scheduleNext(afterSeconds: nextWait)
            } else {
                self.cancelPending()
            }
            completion.finish(success: true)
        }
    }
}
