// Asks a running app to quit, for macos.bash: `quit-app <process ID>`.
//
// The app gets the ordinary request, which it could refuse or put off. It is not a signal, and nothing ends the app if
// it does not follow. Ends with 0 once the request was sent.

import AppKit

guard CommandLine.arguments.count == 2, let pid = pid_t(CommandLine.arguments[1]) else {
    fputs("usage: quit-app <process ID>\n", stderr)
    exit(2)
}

let deadline = Date(timeIntervalSinceNow: 20)
while Date() < deadline {
    // Before that, the app cannot take the request.
    if let app = NSRunningApplication(processIdentifier: pid), app.isFinishedLaunching {
        guard app.terminate() else {
            fputs("macOS did not send the request.\n", stderr)
            exit(1)
        }
        exit(0)
    }
    RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.2))
}
fputs("macOS does not know process \(pid) as a running app.\n", stderr)
exit(1)
