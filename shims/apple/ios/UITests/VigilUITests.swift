// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

/// Starts the app and reads its first screen. The simulator runs no network extension and no Screen Time.
final class VigilUITests: XCTestCase {
    func testTheFirstScreenSaysThatNothingIsProtected() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()

        XCTAssertTrue(app.staticTexts["Vigil does not protect this device yet."].waitForExistence(timeout: 60))
        XCTAssertTrue(app.staticTexts[
            "You do not have to do anything here. Ask your ally how this device is covered until the app is finished."
        ].exists)
        // Only Rust can give this answer, so it also shows that the library runs.
        XCTAssertTrue(reading("Rule checker", "Answers, but has no rules", in: app).waitForExistence(timeout: 60))
        XCTAssertTrue(reading("Storage shared with the extensions", "Reachable", in: app).exists)
        XCTAssertTrue(reading("Keychain shared with the extensions", "Reachable, and empty", in: app).exists)
    }

    /// The one element that VoiceOver reads for a reading, with its name and its value.
    private func reading(_ name: String, _ value: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any)
            .matching(NSPredicate(format: "label BEGINSWITH %@ AND label ENDSWITH %@", name, value))
            .firstMatch
    }
}
