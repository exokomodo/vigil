// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Tells vigil-daemon every few seconds which app is in front, because a system service cannot ask. It sends the bundle ID
// and the process ID, never the title of a window, and needs no permission. Everything else, also whether anybody uses the
// Mac, is decided in `crates/vigil-daemon/src/mac_front.rs`.

#if canImport(AppKit)
import AppKit

/// Where the daemon listens. `LAUNCH_SCRIPT` in `crates/vigil-daemon/src/macos.rs` has the same path.
let defaultForegroundSocket = "/var/run/vigil-foreground.sock"

final class FrontReporter {
    /// The daemon believes a report for 20 seconds.
    private static let interval: TimeInterval = 5
    private static let patienceSeconds = 3

    private let socketPath: String
    /// Not the main queue, so that a daemon that does not answer never holds up the app or its end.
    private let queue = DispatchQueue(label: "com.exokomodo.vigil.menubar.front", qos: .utility)
    private var timer: Timer?
    private var activity: NSObjectProtocol?
    private var isSending = false

    init(socketPath: String) {
        self.socketPath = socketPath
        // Without this, macOS slows down the timer of an app that shows no window. The Mac may still go to sleep.
        activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep,
            reason: "Says which app is in front"
        )
        let timer = Timer(timeInterval: Self.interval, repeats: true) { [weak self] _ in
            self?.tell()
        }
        // Also while a menu is open.
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
        tell()
    }

    /// Runs on the main thread, as does everything that touches `isSending`.
    private func tell() {
        guard !isSending, let report = Self.report() else { return }
        isSending = true
        let path = socketPath
        queue.async { [weak self] in
            // Nothing to do if it fails: without a report, the daemon says that the time is not measured.
            Self.send(report, to: path)
            DispatchQueue.main.async { self?.isSending = false }
        }
    }

    /// `SessionReport` in `crates/vigil-daemon/src/usage.rs` as JSON.
    private static func report() -> Data? {
        var front: Any = "unknown"
        if let app = NSWorkspace.shared.frontmostApplication, app.processIdentifier > 0 {
            front = [
                "window": [
                    "pid": Int(app.processIdentifier),
                    "class": app.bundleIdentifier ?? NSNull(),
                ] as [String: Any],
            ]
        }
        return try? JSONSerialization.data(withJSONObject: ["session": "console", "front": front])
    }

    private static func send(_ report: Data, to path: String) {
        let connection = socket(AF_UNIX, SOCK_STREAM, 0)
        guard connection >= 0 else { return }
        defer { close(connection) }
        var on: Int32 = 1
        var patience = timeval(tv_sec: patienceSeconds, tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        guard setsockopt(connection, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &patience, size) == 0,
              setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &patience, size) == 0
        else { return }

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let name = Array(path.utf8)
        guard name.count < MemoryLayout.size(ofValue: address.sun_path) else { return }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: name) }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(connection, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0,
              report.withUnsafeBytes({ write(connection, $0.baseAddress, $0.count) }) == report.count,
              shutdown(connection, SHUT_WR) == 0
        else { return }
        // The daemon hangs up when it has read the report. Before that it could not see whose it is.
        var answer: UInt8 = 0
        _ = read(connection, &answer, 1)
    }
}
#endif
