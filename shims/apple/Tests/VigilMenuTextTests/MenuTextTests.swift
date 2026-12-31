// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest
import VigilMenuText

final class MenuTextTests: XCTestCase {
    private func report(healthy: Bool, summary: String, missing: Int = 0) throws -> MacosStatusReportDTO {
        let json: [String: Any] = [
            "platform": "macos",
            "tier": "TIER_1_STANDARD",
            "posture": [
                "filter_extension_active": healthy,
                "dns_proxy_extension_active": healthy,
                "mdm_profile_installed": healthy,
                "icloud_private_relay_disabled": healthy,
                "automatic_date_time_locked": healthy,
                "browser_doh_policies_intact": healthy,
                "xpc_bridge_healthy": healthy,
                "daemon_pid": 100,
            ] as [String: Any],
            "overall_healthy": healthy,
            "summary": summary,
            "issues": (0..<missing).map { "Issue \($0)." },
            "next_steps": (0..<missing).map { "Step \($0)." },
            "checked_at": 1_700_000_000,
        ]
        let data = try JSONSerialization.data(withJSONObject: json)
        return try JSONDecoder().decode(MacosStatusReportDTO.self, from: data)
    }

    func testTheWindowShowsEveryIssueAndEveryStep() throws {
        // The daemon can name seven parts, and a release that was not counted.
        let text = MenuText(.answered(try report(healthy: false, summary: "Not fully protected.", missing: 8)))
        for number in 0..<8 {
            XCTAssertTrue(text.windowText.contains("• Issue \(number)."))
            XCTAssertTrue(text.windowText.contains("\(number + 1). Step \(number)."))
        }
        XCTAssertTrue(text.windowText.hasPrefix("Not fully protected.\n"))
        XCTAssertTrue(text.windowText.contains("TIER_1_STANDARD"))
        XCTAssertEqual(text.statusLine, "Not fully protected.")
        XCTAssertEqual(text.windowItem, "What Is Missing…")
        XCTAssertEqual(text.spokenTitle, "Vigil: something is missing")
    }

    func testOnlyAHealthyReportIsCalledProtected() throws {
        let healthy = MenuText(.answered(try report(healthy: true, summary: "Protected.")))
        XCTAssertEqual(healthy.title, "Vigil ✓")
        XCTAssertEqual(healthy.spokenTitle, "Vigil: protected")

        let missing = MenuText(.answered(try report(healthy: false, summary: "Not fully protected.", missing: 1)))
        for text in [missing, MenuText(.checking), MenuText(.noAnswer(detail: "exit code 1"))] {
            XCTAssertFalse(text.title.contains("✓"))
            XCTAssertNotEqual(text.spokenTitle, healthy.spokenTitle)
        }
    }

    func testNoAnswerIsNotKnownAndSaysWhatToDo() {
        let text = MenuText(.noAnswer(detail: "Could not locate vigil-daemon"))
        XCTAssertEqual(text.title, "Vigil ?")
        XCTAssertEqual(text.spokenTitle, "Vigil: not known")
        XCTAssertEqual(text.statusLine, "Not known. Vigil did not answer.")
        XCTAssertTrue(text.windowText.contains("Restart the Mac. If this stays, tell your ally."))
        XCTAssertTrue(text.windowText.hasSuffix("For the person who set this up: Could not locate vigil-daemon"))
    }

    func testAnAddressIsNeverMadeUp() {
        XCTAssertNil(consoleAddress(nil))
        XCTAssertNil(consoleAddress(""))
        XCTAssertNil(consoleAddress("vigil"))
        XCTAssertEqual(
            consoleAddress("https://vigil.example.test/?tab=user")?.absoluteString,
            "https://vigil.example.test/?tab=user"
        )
    }
}
