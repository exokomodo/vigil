// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The words of the menu bar app, apart from AppKit so that tests can read them. The state and the steps come from
// `build_macos_status_report` in `crates/vigil-daemon/src/macos.rs`. Nothing here judges them or leaves any out.

import Foundation

public struct MacosPostureDTO: Codable {
    public let filter_extension_active: Bool
    public let dns_proxy_extension_active: Bool
    public let mdm_profile_installed: Bool
    public let icloud_private_relay_disabled: Bool
    public let automatic_date_time_locked: Bool
    public let browser_doh_policies_intact: Bool
    public let xpc_bridge_healthy: Bool
    public let daemon_pid: UInt32
}

public struct MacosStatusReportDTO: Codable {
    public let platform: String
    public let tier: String
    public let posture: MacosPostureDTO
    public let overall_healthy: Bool
    public let summary: String
    public let issues: [String]
    public let next_steps: [String]
    public let checked_at: UInt64
    public let portal_url: String?
    public let policy_version: UInt64?
}

/// What the app knows about the daemon.
public enum MenuState {
    /// Nothing yet, right after the start.
    case checking
    case answered(MacosStatusReportDTO)
    /// The daemon was not found, failed, or gave an answer that cannot be read. `detail` is the technical reason.
    case noAnswer(detail: String)
}

/// What the app shows and says in one state.
public struct MenuText: Equatable {
    /// In the menu bar.
    public let title: String
    /// What VoiceOver says for `title`, whose mark it may skip.
    public let spokenTitle: String
    /// The first line of the menu.
    public let statusLine: String
    /// The menu item that opens the window.
    public let windowItem: String
    /// Everything that the window shows.
    public let windowText: String

    public init(_ state: MenuState) {
        switch state {
        case .checking:
            title = "Vigil"
            spokenTitle = "Vigil: checking"
            statusLine = "Checking…"
            windowItem = "Show Status…"
            windowText = "Checking…"
        case .answered(let report):
            title = report.overall_healthy ? "Vigil ✓" : "Vigil !"
            spokenTitle = report.overall_healthy ? "Vigil: protected" : "Vigil: something is missing"
            statusLine = report.summary
            windowItem = report.overall_healthy ? "Show Status…" : "What Is Missing…"
            windowText = Self.describe(report)
        case .noAnswer(let detail):
            title = "Vigil ?"
            spokenTitle = "Vigil: not known"
            statusLine = "Not known. Vigil did not answer."
            windowItem = "What to Do…"
            windowText = """
            Not known. Vigil did not answer.

            Restart the Mac. If this stays, tell your ally.

            For the person who set this up: \(detail)
            """
        }
    }

    private static func describe(_ report: MacosStatusReportDTO) -> String {
        var parts = [report.summary]
        if !report.issues.isEmpty {
            parts.append("What is missing")
            parts.append(contentsOf: report.issues.map { "• \($0)" })
        }
        if !report.next_steps.isEmpty {
            parts.append("What to do")
            parts.append(contentsOf: report.next_steps.enumerated().map { "\($0.offset + 1). \($0.element)" })
        }
        parts.append("For the person who set this up: the protection tier is \(report.tier).")
        return parts.joined(separator: "\n\n")
    }
}

/// The address of the console, or nil if nobody gave one that can be opened.
public func consoleAddress(_ address: String?) -> URL? {
    guard let address, let url = URL(string: address), url.scheme != nil, url.host != nil else { return nil }
    return url
}

/// The one question of the app. Only the menu item asks it.
public enum QuitQuestion {
    public static let title = "Quit Vigil's menu?"
    public static let text = "While it is closed, your time in apps counts as not measured. The rest of Vigil does not stop."
    public static let keep = "Keep Open"
    public static let quit = "Quit"
}

/// What `--once` prints.
public func formatOnceOutput(_ report: MacosStatusReportDTO) -> String {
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
