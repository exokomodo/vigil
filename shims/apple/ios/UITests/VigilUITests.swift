// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

/// Starts the app and reads its first screen. The simulator runs no network extension and no Screen Time.
final class VigilUITests: XCTestCase {
    func testTheFirstScreenSaysThatNothingIsProtected() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()

        XCTAssertTrue(app.staticTexts["Vigil does not protect this device yet."].waitForExistence(timeout: 60))
        // Only Rust can give this answer, so it also shows that the library runs.
        XCTAssertTrue(app.staticTexts["Answers, but has no rules"].waitForExistence(timeout: 60))
        // The app group, then the keychain group.
        XCTAssertTrue(app.staticTexts["Reachable"].exists)
        XCTAssertTrue(app.staticTexts["Reachable, and empty"].exists)
    }
}
