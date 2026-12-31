// Whether an app has a window or a dialog on the screen, for macos.bash: `has-window <process ID>`.
//
// Ends with 0 if so and with 1 if not. The item in the menu bar does not count. It reads who owns which window and how
// large it is, which needs no permission, and never what is in it.

import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2, let pid = Int(CommandLine.arguments[1]) else {
    fputs("usage: has-window <process ID>\n", stderr)
    exit(2)
}

let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
let found = windows.contains { window in
    let bounds = window[kCGWindowBounds as String] as? [String: Any]
    let height = (bounds?["Height"] as? NSNumber)?.doubleValue ?? 0
    return (window[kCGWindowOwnerPID as String] as? NSNumber)?.intValue == pid && height > 60
}
exit(found ? 0 : 1)
