// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin macOS menu bar companion (`vigil-menubar`).
// Delegates 100% of posture evaluation, policy status, and remediation guidance
// to `vigil-daemon status --json` with zero duplicated filtering or crypto logic.
// The words are in `Sources/VigilMenuText`. `FrontReporter.swift` tells the daemon which app is in front.
// Today's screen time comes from `vigil-daemon usage-today --picture-json`, and `ScreenTimeImages.swift` draws it.
// `OfflineCodeWindow.swift` shows the challenge of `vigil-daemon offline-code` and hands it a code on standard input.

import Foundation
#if canImport(AppKit)
import AppKit
#endif
import VigilMenuCommand
import VigilMenuText

struct LaunchOptions {
    var once: Bool = false
    var daemonBin: String?
    var portalUrl: String?
    var statusFile: String?
    var foregroundSocket: String?
    /// Where `usage-today` asks the daemon. Without it, where the daemon offers the numbers on a Mac.
    var usageSocket: String?
    /// For `scripts/e2e/macos.bash`: choose the menu item to quit right after the start, as a person does.
    var chooseQuit: Bool = false
    /// For the same test: print what the menu bar shows, each time that it is set.
    var printTitle: Bool = false
}

func parseArgs(_ args: [String]) -> LaunchOptions {
    var opts = LaunchOptions()
    var i = 1
    while i < args.count {
        let arg = args[i]
        switch arg {
        case "--once":
            opts.once = true
        case "--choose-quit":
            opts.chooseQuit = true
        case "--print-title":
            opts.printTitle = true
        case "--daemon-bin":
            if i + 1 < args.count {
                opts.daemonBin = args[i + 1]
                i += 1
            }
        case "--portal-url":
            if i + 1 < args.count {
                opts.portalUrl = args[i + 1]
                i += 1
            }
        case "--status-file":
            if i + 1 < args.count {
                opts.statusFile = args[i + 1]
                i += 1
            }
        case "--foreground-socket":
            if i + 1 < args.count {
                opts.foregroundSocket = args[i + 1]
                i += 1
            }
        case "--usage-socket":
            if i + 1 < args.count {
                opts.usageSocket = args[i + 1]
                i += 1
            }
        default:
            break
        }
        i += 1
    }
    return opts
}

func resolveDaemonExecutable(explicit: String?) -> URL? {
    let fm = FileManager.default
    if let explicit {
        let url = URL(fileURLWithPath: explicit)
        if fm.isExecutableFile(atPath: url.path) {
            return url
        }
        return nil
    }

    var candidates: [String] = []
    if let argv0 = CommandLine.arguments.first {
        let siblingDir = URL(fileURLWithPath: argv0).deletingLastPathComponent().path
        candidates.append("\(siblingDir)/vigil-daemon")
    }
    candidates.append("/usr/local/bin/vigil-daemon")
    candidates.append("/opt/homebrew/bin/vigil-daemon")
    if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
        for dir in pathEnv.split(separator: ":") {
            candidates.append("\(dir)/vigil-daemon")
        }
    }

    for candidate in candidates where fm.isExecutableFile(atPath: candidate) {
        return URL(fileURLWithPath: candidate)
    }
    return nil
}

/// Seconds that the daemon has for an answer. Without one, the last state says nothing about now.
let answerLimit: TimeInterval = 20

func fetchDaemonStatus(options: LaunchOptions) -> Result<MacosStatusReportDTO, Error> {
    guard let exeURL = resolveDaemonExecutable(explicit: options.daemonBin) else {
        let detail = options.daemonBin ?? "PATH / /usr/local/bin/vigil-daemon"
        return .failure(
            NSError(
                domain: "com.exokomodo.vigil.menubar",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Could not locate vigil-daemon (\(detail))"]
            )
        )
    }

    var args = ["status", "--json"]
    if let statusFile = options.statusFile {
        args.append(contentsOf: ["--status-file", statusFile])
    }
    if let portalUrl = options.portalUrl {
        args.append(contentsOf: ["--portal-url", portalUrl])
    }

    do {
        let answer = try runCommand(exeURL, args, limit: answerLimit)
        guard answer.exitCode == 0 else {
            let errText = String(data: answer.errors, encoding: .utf8) ?? "exit code \(answer.exitCode)"
            return .failure(
                NSError(
                    domain: "com.exokomodo.vigil.menubar",
                    code: Int(answer.exitCode),
                    userInfo: [NSLocalizedDescriptionKey: errText.trimmingCharacters(in: .whitespacesAndNewlines)]
                )
            )
        }
        let report = try JSONDecoder().decode(MacosStatusReportDTO.self, from: answer.output)
        return .success(report)
    } catch {
        return .failure(error)
    }
}

/// Seconds that `usage-today` has, as on the desktops of Linux. Without an answer the ring says "unknown" and not what it
/// said before.
let screenTimeLimit: TimeInterval = 10

func fetchScreenTime(options: LaunchOptions) -> ScreenTimeState {
    guard let exeURL = resolveDaemonExecutable(explicit: options.daemonBin) else {
        let detail = options.daemonBin ?? "PATH / /usr/local/bin/vigil-daemon"
        return readScreenTime(.noAnswer(detail: "Could not locate vigil-daemon (\(detail))"))
    }
    var args = ["usage-today", "--picture-json"]
    if let usageSocket = options.usageSocket {
        args.append(contentsOf: ["--socket", usageSocket])
    }
    do {
        let answer = try runCommand(exeURL, args, limit: screenTimeLimit)
        let errors = String(decoding: answer.errors, as: UTF8.self)
        return readScreenTime(.ended(exitCode: answer.exitCode, output: answer.output, errors: errors))
    } catch {
        return readScreenTime(.noAnswer(detail: error.localizedDescription))
    }
}

#if canImport(AppKit)
final class MenuBarController: NSObject {
    private let options: LaunchOptions
    private let statusItem: NSStatusItem
    private var consoleURL: URL?
    private var text = MenuText(.checking)
    private var state = MenuState.checking
    private var screenTime = ScreenTimeState.checking
    private var statusWindow: NSWindow?
    private var statusTextView: NSTextView?
    private var refreshTimer: Timer?
    /// Only the main thread touches them.
    private var isAsking = false
    private var isAskingScreenTime = false
    private var wakeObserver: NSObjectProtocol?
    private lazy var offlineCodeWindow: OfflineCodeWindow = OfflineCodeWindow(options: self.options) { [weak self] in
        self?.refreshStatus()
    }

    init(options: LaunchOptions) {
        self.options = options
        self.consoleURL = consoleAddress(options.portalUrl)
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        super.init()
        show(.checking)
        refreshStatus()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 30.0, repeats: true) { [weak self] _ in
            self?.refreshStatus()
        }
        // What the ring showed before sleep says nothing about now.
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            self.screenTime = .checking
            self.show(self.state)
            self.refreshStatus()
        }
        if options.chooseQuit {
            perform(#selector(askThenQuit), with: nil, afterDelay: 0)
        }
    }

    @objc func refreshStatus() {
        refreshScreenTime()
        // One question at a time. The one that runs ends in time.
        guard !isAsking else { return }
        isAsking = true
        let opts = options
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = fetchDaemonStatus(options: opts)
            DispatchQueue.main.async {
                guard let self else { return }
                self.isAsking = false
                switch result {
                case .success(let report):
                    if let address = consoleAddress(opts.portalUrl ?? report.portal_url) {
                        self.consoleURL = address
                    }
                    self.show(.answered(report))
                case .failure(let err):
                    self.show(.noAnswer(detail: err.localizedDescription))
                }
            }
        }
    }

    /// Asks beside the status, so that a status that hangs never leaves an old ring standing.
    private func refreshScreenTime() {
        guard !isAskingScreenTime else { return }
        isAskingScreenTime = true
        let opts = options
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let state = fetchScreenTime(options: opts)
            DispatchQueue.main.async {
                guard let self else { return }
                self.isAskingScreenTime = false
                self.screenTime = state
                self.show(self.state)
            }
        }
    }

    @objc func showOfflineCode() {
        offlineCodeWindow.show()
    }

    @objc func openConsole() {
        guard let consoleURL else { return }
        NSWorkspace.shared.open(consoleURL)
    }

    /// Only the menu item calls this. A restart, a shutdown and a sign-out ask the app itself to end. They never come through
    /// here, and nothing may ask or delay them: do not move this into `applicationShouldTerminate`.
    @objc func askThenQuit() {
        // The question is open already.
        guard NSApp.modalWindow == nil else { return }
        let alert = NSAlert()
        alert.messageText = QuitQuestion.title
        alert.informativeText = QuitQuestion.text
        alert.addButton(withTitle: QuitQuestion.keep)
        alert.addButton(withTitle: QuitQuestion.quit)
        // Otherwise macOS refuses a restart or a sign-out for as long as the question is open.
        alert.window.preventsApplicationTerminationWhenModal = false
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertSecondButtonReturn {
            NSApp.terminate(nil)
        }
    }

    @objc func showStatusWindow() {
        let window = statusWindow ?? makeStatusWindow()
        statusWindow = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    private func makeStatusWindow() -> NSWindow {
        // A panel, because Escape closes one.
        let window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 480, height: 400),
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Vigil"
        window.isReleasedWhenClosed = false
        window.hidesOnDeactivate = false
        window.contentMinSize = NSSize(width: 320, height: 200)
        let scrollView = NSTextView.scrollableTextView()
        if let textView = scrollView.documentView as? NSTextView {
            textView.isEditable = false
            textView.isSelectable = true
            textView.isRichText = false
            textView.textContainerInset = NSSize(width: 12, height: 12)
            textView.setAccessibilityLabel("Status of Vigil")
            statusTextView = textView
            fillStatusWindow()
            window.initialFirstResponder = textView
        }
        window.contentView = scrollView
        window.center()
        return window
    }

    /// Leaves a text that did not change alone, so that a selection in it stays.
    private func fillStatusWindow() {
        let windowText = "\(text.windowText)\n\n\(ScreenTimeText(screenTime).windowText)"
        guard let statusTextView, statusTextView.string != windowText else { return }
        statusTextView.string = windowText
        statusTextView.font = .systemFont(ofSize: NSFont.systemFontSize)
        statusTextView.textColor = .textColor
    }

    private func show(_ state: MenuState) {
        self.state = state
        text = MenuText(state)
        let timeText = ScreenTimeText(screenTime)
        statusItem.button?.title = text.title
        statusItem.button?.image = ringImage(screenTime, side: 18)
        statusItem.button?.imagePosition = .imageLeft
        statusItem.button?.setAccessibilityLabel("\(text.spokenTitle). \(timeText.spokenRing)")
        if options.printTitle {
            fputs("Shows: \(statusItem.button?.title ?? "nothing")\n", stderr)
            fputs("Ring: \(timeText.spokenRing)\n", stderr)
        }
        fillStatusWindow()

        let menu = NSMenu()
        // An item without an action is disabled. The window has the same line for the keyboard and for VoiceOver.
        menu.addItem(NSMenuItem(title: text.statusLine, action: nil, keyEquivalent: ""))
        menu.addItem(item(text.windowItem, #selector(showStatusWindow), key: "i"))
        menu.addItem(NSMenuItem.separator())
        addScreenTime(timeText, to: menu)
        menu.addItem(NSMenuItem.separator())
        if consoleURL == nil {
            menu.addItem(NSMenuItem(title: "Vigil console: address not known", action: nil, keyEquivalent: ""))
        } else {
            menu.addItem(item("Open the Vigil Console", #selector(openConsole), key: "p"))
        }
        menu.addItem(item("Check Again", #selector(refreshStatus), key: "r"))
        menu.addItem(item(OfflineCodeWords.menuItem, #selector(showOfflineCode), key: ""))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(item("Quit Vigil's Menu…", #selector(askThenQuit), key: "q"))
        statusItem.menu = menu
    }

    /// The larger chart. Its lines open the window, which has everything in words, so that their colors are not greyed out.
    private func addScreenTime(_ timeText: ScreenTimeText, to menu: NSMenu) {
        menu.addItem(NSMenuItem(title: ScreenTimeWords.heading, action: nil, keyEquivalent: ""))
        let colors: OtherShadesDTO?
        if case .known(let data) = screenTime {
            colors = data.colors
        } else {
            colors = nil
        }
        for line in timeText.lines {
            let lineItem = item(line.title, #selector(showStatusWindow), key: "")
            switch line.picture {
            case .plain:
                break
            case .ring:
                lineItem.image = ringImage(screenTime, side: 32)
            case .time(let share, let paint):
                if let colors {
                    lineItem.image = timeBarImage(share: share, paint: paint, colors: colors)
                }
            case .limit(let limit):
                if let colors {
                    lineItem.image = limitBarImage(limit, colors: colors)
                }
            }
            menu.addItem(lineItem)
        }
        if !timeText.moreLines.isEmpty {
            let more = NSMenu()
            for line in timeText.moreLines {
                more.addItem(item(line, #selector(showStatusWindow), key: ""))
            }
            let holder = NSMenuItem(title: ScreenTimeWords.more, action: nil, keyEquivalent: "")
            holder.submenu = more
            menu.addItem(holder)
        }
    }

    private func item(_ title: String, _ action: Selector, key: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.target = self
        return item
    }
}

/// The app shows no menus of its own at the top of the screen, but the keys to copy and to close work only through one.
func makeKeyboardMenu() -> NSMenu {
    let commands = NSMenu()
    commands.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    commands.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    // For the code of an offline break-glass code.
    commands.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    commands.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
    commands.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
    let holder = NSMenuItem()
    holder.submenu = commands
    let menu = NSMenu()
    menu.addItem(holder)
    return menu
}
#endif

let launchOptions = parseArgs(CommandLine.arguments)
if launchOptions.once {
    switch fetchDaemonStatus(options: launchOptions) {
    case .success(let report):
        print(formatOnceOutput(report))
        exit(0)
    case .failure(let err):
        fputs("vigil-menubar error: \(err.localizedDescription)\n", stderr)
        exit(1)
    }
} else {
    #if canImport(AppKit)
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.mainMenu = makeKeyboardMenu()
    let controller = MenuBarController(options: launchOptions)
    let reporter = FrontReporter(socketPath: launchOptions.foregroundSocket ?? defaultForegroundSocket)
    withExtendedLifetime((controller, reporter)) {
        app.run()
    }
    #else
    fputs("vigil-menubar GUI requires AppKit/macOS; pass --once for CLI output.\n", stderr)
    exit(1)
    #endif
}
