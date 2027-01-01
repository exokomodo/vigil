// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

@testable import VigilAppleShims

final class VigilEnrollmentConfigTests: XCTestCase {
    private let sampleModPk = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"
    private let sampleHolder2 = "1111111111111111111111111111111111111111111"

    func testParsesVigilDeepLinkURL() throws {
        let link = "vigil://enroll?server=https://vigil.example.test&token=enr_abc123"
            + "&moderator_pk=\(sampleModPk)&holders=\(sampleHolder2)&threshold=2"
            + "&device_name=Alex%20iPhone&moderator_name=Jordan"
        let config = try VigilEnrollmentConfig.parse(link)
        XCTAssertEqual(config.serverURL, "https://vigil.example.test")
        XCTAssertEqual(config.enrollmentToken, "enr_abc123")
        XCTAssertEqual(config.moderatorPkB64, sampleModPk)
        XCTAssertEqual(config.releaseHolders, [sampleHolder2])
        XCTAssertEqual(config.holderKeys, [sampleModPk, sampleHolder2])
        XCTAssertEqual(config.releaseThreshold, 2)
        XCTAssertEqual(config.deviceName, "Alex iPhone")
        XCTAssertEqual(config.moderatorName, "Jordan")
    }

    func testParsesHttpsURLDerivingOriginWhenServerParamOmitted() throws {
        let link = "https://vigil.example.test:8443/enroll?token=enr_xyz&moderator_pk=\(sampleModPk)"
        let config = try VigilEnrollmentConfig.parse(link)
        XCTAssertEqual(config.serverURL, "https://vigil.example.test:8443")
        XCTAssertEqual(config.enrollmentToken, "enr_xyz")
        XCTAssertEqual(config.releaseThreshold, 2)
    }

    func testParsesConsoleSetupVigilSettingsText() throws {
        let text = """
        VIGIL_SERVER_URL=https://vigil.example.test
        VIGIL_MODERATOR_PK=\(sampleModPk)
        VIGIL_RELEASE_HOLDERS=\(sampleHolder2)
        VIGIL_DEVICE_NAME="Alex's \\"iPhone\\""
        VIGIL_ENROLLMENT_TOKEN=enr_token_01
        """
        let config = try VigilEnrollmentConfig.parse(text)
        XCTAssertEqual(config.serverURL, "https://vigil.example.test")
        XCTAssertEqual(config.moderatorPkB64, sampleModPk)
        XCTAssertEqual(config.releaseHolders, [sampleHolder2])
        XCTAssertEqual(config.deviceName, "Alex's \"iPhone\"")
        XCTAssertEqual(config.enrollmentToken, "enr_token_01")
    }

    func testParsesFlatAndAndroidNestedJSONQRPayloads() throws {
        let flat = """
        {
          "server_url": "http://127.0.0.1:8080",
          "enrollment_token": "enr_local",
          "moderator_pk_b64": "\(sampleModPk)",
          "release_holders": ["\(sampleHolder2)"],
          "release_threshold": 2
        }
        """
        let flatConfig = try VigilEnrollmentConfig.parse(flat)
        XCTAssertEqual(flatConfig.serverURL, "http://127.0.0.1:8080")
        XCTAssertEqual(flatConfig.releaseHolders, [sampleHolder2])

        let androidQR = """
        {
          "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": {
            "vigil_server_url": "https://vigil.example.test",
            "vigil_enrollment_token": "enr_qr_01",
            "vigil_moderator_pk_b64": "\(sampleModPk)",
            "vigil_release_holders": "\(sampleHolder2)",
            "vigil_release_threshold": "2",
            "vigil_moderator_name": "Sam"
          }
        }
        """
        let qrConfig = try VigilEnrollmentConfig.parse(androidQR)
        XCTAssertEqual(qrConfig.serverURL, "https://vigil.example.test")
        XCTAssertEqual(qrConfig.enrollmentToken, "enr_qr_01")
        XCTAssertEqual(qrConfig.releaseHolders, [sampleHolder2])
        XCTAssertEqual(qrConfig.moderatorName, "Sam")
    }

    func testRejectsInsecureNonLoopbackHTTPAndMissingFields() {
        XCTAssertThrowsError(
            try VigilEnrollmentConfig.parse(
                "vigil://enroll?server=http://vigil.example.test&token=enr_1&moderator_pk=\(sampleModPk)"
            )
        ) { error in
            XCTAssertEqual(error as? VigilEnrollmentParseError, .insecureServerURL)
        }

        XCTAssertThrowsError(
            try VigilEnrollmentConfig.parse("vigil://enroll?server=https://vigil.example.test&token=enr_1")
        ) { error in
            XCTAssertEqual(error as? VigilEnrollmentParseError, .missingField("moderator_pk_b64"))
        }

        XCTAssertThrowsError(try VigilEnrollmentConfig.parse("   ")) { error in
            XCTAssertEqual(error as? VigilEnrollmentParseError, .emptyInput)
        }
    }

    func testNonNumericThresholdBecomesZeroForRustRefusal() throws {
        let link = "vigil://enroll?server=https://vigil.example.test&token=enr_1&moderator_pk=\(sampleModPk)&threshold=abc"
        let config = try VigilEnrollmentConfig.parse(link)
        XCTAssertEqual(config.releaseThreshold, 0)
    }
}
