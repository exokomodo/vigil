// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin macOS menu bar companion (`vigil-menubar`).
// Delegates 100% of posture evaluation, policy status, and remediation guidance
// to `vigil-daemon status --json` with zero duplicated filtering or crypto logic.
// `FrontReporter.swift` tells the daemon which app is in front.

import Foundation
#if canImport(AppKit)
import AppKit
#endif

struct MacosPostureDTO: Codable {
    let filter_extension_active: Bool
    let dns_proxy_extension_active: Bool
    let mdm_profile_installed: Bool
    let icloud_private_relay_disabled: Bool
    let automatic_date_time_locked: Bool
    let browser_doh_policies_intact: Bool
    let xpc_bridge_healthy: Bool
    let daemon_pid: UInt32
}

struct MacosStatusReportDTO: Codable {
    let platform: String
    let tier: String
    let posture: MacosPostureDTO
    let overall_healthy: Bool
    let summary: String
    let issues: [String]
    let next_steps: [String]
    let checked_at: UInt64
    let portal_url: String?
    let policy_version: UInt64?
}

struct LaunchOptions {
    var once: Bool = false
    var daemonBin: String?
    var portalUrl: String?
    var statusFile: String?
    var foregroundSocket: String?
}

func parseArgs(_ args: [String]) -> LaunchOptions {
    var opts = LaunchOptions()
    var i = 1
    while i < args.count {
        let arg = args[i]
        switch arg {
        case "--once":
            opts.once = true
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

    let process = Process()
    process.executableURL = exeURL
    var args = ["status", "--json"]
    if let statusFile = options.statusFile {
        args.append(contentsOf: ["--status-file", statusFile])
    }
    if let portalUrl = options.portalUrl {
        args.append(contentsOf: ["--portal-url", portalUrl])
    }
    process.arguments = args

    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    process.standardOutput = stdoutPipe
    process.standardError = stderrPipe

    do {
        try process.run()
        process.waitUntilExit()
        let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        guard process.terminationStatus == 0 else {
            let errText = String(data: errData, encoding: .utf8) ?? "exit code \(process.terminationStatus)"
            return .failure(
                NSError(
                    domain: "com.exokomodo.vigil.menubar",
                    code: Int(process.terminationStatus),
                    userInfo: [NSLocalizedDescriptionKey: errText.trimmingCharacters(in: .whitespacesAndNewlines)]
                )
            )
        }
        let report = try JSONDecoder().decode(MacosStatusReportDTO.self, from: outData)
        return .success(report)
    } catch {
        return .failure(error)
    }
}

func formatOnceOutput(_ report: MacosStatusReportDTO) -> String {
    var lines: [String] = [
        "Vigil Status: \(report.summary)",
        "Platform: \(report.platform) | Tier: \(report.tier) | Healthy: \(report.overall_healthy)",
    ]
    if let portal = report.portal_url {
        lines.append("Portal: \(portal)")
    }
    if let version = report.policy_version {
        lines.append("Policy Version: v\(version)")
    }
    if !report.issues.isEmpty {
        lines.append("Issues:")
        for issue in report.issues {
            lines.append("  - \(issue)")
        }
    }
    if !report.next_steps.isEmpty {
        lines.append("Next Steps:")
        for step in report.next_steps {
            lines.append("  - \(step)")
        }
    }
    return lines.joined(separator: "\n")
}

#if canImport(AppKit)
final class MenuBarController: NSObject {
    private let options: LaunchOptions
    private let statusItem: NSStatusItem
    private var latestPortalURL: String
    private var refreshTimer: Timer?

    init(options: LaunchOptions) {
        self.options = options
        self.latestPortalURL = options.portalUrl ?? "http://127.0.0.1:8080/?tab=user"
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        super.init()
        statusItem.button?.title = "Vigil"
        buildMenu(report: nil, errorMessage: "Checking local posture...")
        refreshStatus()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 30.0, repeats: true) { [weak self] _ in
            self?.refreshStatus()
        }
    }

    @objc func refreshStatus() {
        let opts = options
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = fetchDaemonStatus(options: opts)
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let report):
                    if let portal = opts.portalUrl ?? report.portal_url {
                        self.latestPortalURL = portal
                    }
                    self.buildMenu(report: report, errorMessage: nil)
                case .failure(let err):
                    self.buildMenu(report: nil, errorMessage: err.localizedDescription)
                }
            }
        }
    }

    @objc func openPortal() {
        guard let url = URL(string: latestPortalURL) else { return }
        NSWorkspace.shared.open(url)
    }

    @objc func quitApp() {
        NSApplication.shared.terminate(nil)
    }

    private func buildMenu(report: MacosStatusReportDTO?, errorMessage: String?) {
        let menu = NSMenu()

        if let report {
            statusItem.button?.title = report.overall_healthy ? "Vigil ✓" : "Vigil !"
            let header = NSMenuItem(title: report.summary, action: nil, keyEquivalent: "")
            header.isEnabled = false
            menu.addItem(header)

            let tierItem = NSMenuItem(title: "Protection Tier: \(report.tier)", action: nil, keyEquivalent: "")
            tierItem.isEnabled = false
            menu.addItem(tierItem)

            if !report.next_steps.isEmpty {
                menu.addItem(NSMenuItem.separator())
                let stepsHeader = NSMenuItem(title: "Next Steps:", action: nil, keyEquivalent: "")
                stepsHeader.isEnabled = false
                menu.addItem(stepsHeader)
                for step in report.next_steps.prefix(4) {
                    let stepItem = NSMenuItem(title: "  • \(step)", action: nil, keyEquivalent: "")
                    stepItem.isEnabled = false
                    menu.addItem(stepItem)
                }
            }
        } else {
            statusItem.button?.title = "Vigil ?"
            let errItem = NSMenuItem(
                title: errorMessage ?? "Unable to query vigil-daemon",
                action: nil,
                keyEquivalent: ""
            )
            errItem.isEnabled = false
            menu.addItem(errItem)
        }

        menu.addItem(NSMenuItem.separator())

        let portalItem = NSMenuItem(
            title: "Open Accountability Portal",
            action: #selector(openPortal),
            keyEquivalent: "p"
        )
        portalItem.target = self
        menu.addItem(portalItem)

        let refreshItem = NSMenuItem(
            title: "Refresh Status",
            action: #selector(refreshStatus),
            keyEquivalent: "r"
        )
        refreshItem.target = self
        menu.addItem(refreshItem)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(
            title: "Quit Menu Bar Companion",
            action: #selector(quitApp),
            keyEquivalent: "q"
        )
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
    }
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
