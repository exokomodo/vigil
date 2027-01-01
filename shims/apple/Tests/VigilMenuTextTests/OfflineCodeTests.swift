// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest
import VigilMenuText

final class OfflineCodeTests: XCTestCase {
    /// As `vigil-daemon offline-code --json` prints them (`OfflineAnswer` in `crates/vigil-daemon/src/offline_code.rs`).
    private let challenge = """
    {
      "status": "challenge",
      "device_id": "dev_1",
      "challenge": "AAAA-BBBB-CCCC-DDDD-EEEE",
      "counter": 3,
      "pause": "none"
    }
    """
    private let pausedChallenge = """
    {"status":"challenge","device_id":"dev_1","challenge":"AAAA-BBBB-CCCC-DDDD-EEEE","counter":4,
     "pause":{"until":1798203600}}
    """
    private let unknownPauseChallenge = """
    {"status":"challenge","device_id":"dev_1","challenge":"AAAA-BBBB-CCCC-DDDD-EEEE","counter":5,"pause":"unknown"}
    """
    private let accepted = """
    {"status":"accepted","action":"pause_1h","action_code":2,"duration_secs":3600,"paused_until":1798203600}
    """
    private let rateLimited = """
    {"status":"rate_limited","retry_after_secs":600}
    """

    private func refused(_ code: String, _ message: String = "the daemon's words") -> String {
        "{\"status\":\"refused\",\"code\":\"\(code)\",\"message\":\"\(message)\"}"
    }

    private func read(
        _ json: String, exitCode: Int32 = 0, errors: String = "", asked: OfflineCodeQuestion = .challenge
    ) -> OfflineCodeState {
        readOfflineCode(.ended(exitCode: exitCode, output: Data(json.utf8), errors: errors), asked: asked)
    }

    private let redeem = OfflineCodeQuestion.redeem(forChallenge: "AAAA-BBBB-CCCC-DDDD-EEEE")
    private let end: (UInt64) -> String = { "at \($0)" }

    private func isUnknown(_ state: OfflineCodeState) -> Bool {
        if case .unknown = state {
            return true
        }
        return false
    }

    // MARK: What is asked

    func testTheCodeNeverGoesIntoTheArguments() {
        XCTAssertEqual(OfflineCodeQuestion.challenge.arguments, ["offline-code", "--json"])
        XCTAssertEqual(OfflineCodeQuestion.newChallenge.arguments, ["offline-code", "--new-challenge", "--json"])
        XCTAssertEqual(
            redeem.arguments,
            ["offline-code", "--code", "-", "--for-challenge=AAAA-BBBB-CCCC-DDDD-EEEE", "--json"]
        )
    }

    func testAChallengeCannotPassForAnOption() {
        let arguments = OfflineCodeQuestion.redeem(forChallenge: "--socket").arguments
        XCTAssertEqual(arguments[3], "--for-challenge=--socket")
        XCTAssertEqual(arguments.count, 5)
    }

    func testTheCodeGoesOnStandardInputAsOneLine() {
        XCTAssertEqual(offlineCodeInput("  2-ABCD-EFGH \n"), Data("2-ABCD-EFGH\n".utf8))
        XCTAssertNil(offlineCodeInput(""))
        XCTAssertNil(offlineCodeInput("   \n"))
        XCTAssertNil(offlineCodeInput("2-ABCD\nEFGH"))
    }

    // MARK: A challenge

    func testAChallengeIsReadInFull() {
        XCTAssertEqual(
            read(challenge),
            .answered(.challenge(OfflineChallenge(
                deviceId: "dev_1", challenge: "AAAA-BBBB-CCCC-DDDD-EEEE", counter: 3, pause: .notPaused
            )))
        )
        XCTAssertEqual(read(challenge, asked: .newChallenge), read(challenge))
    }

    func testTheChallengeIsShownToReadOutAndToCopy() {
        let text = OfflineChallengeText(read(challenge), endWords: end)
        XCTAssertEqual(text.challenge, "AAAA-BBBB-CCCC-DDDD-EEEE")
        XCTAssertEqual(text.deviceLine, "Device ID: dev_1")
        XCTAssertEqual(text.pauseLine, "Filtering is not paused.")
        XCTAssertEqual(text.copyText, "Vigil offline challenge: AAAA-BBBB-CCCC-DDDD-EEEE\nDevice ID: dev_1")
        XCTAssertTrue(text.headline.contains("ally"), text.headline)
        XCTAssertTrue(text.detail?.contains("3") ?? false)
    }

    func testAPauseThatRunsIsShownWithItsEnd() {
        let text = OfflineChallengeText(read(pausedChallenge), endWords: end)
        XCTAssertEqual(text.pauseLine, "Filtering is paused until at 1798203600.")
        XCTAssertEqual(text.challenge, "AAAA-BBBB-CCCC-DDDD-EEEE")
    }

    func testAPauseThatNobodyCouldTellIsNotKnown() {
        let text = OfflineChallengeText(read(unknownPauseChallenge), endWords: end)
        XCTAssertEqual(text.pauseLine, "Whether filtering is paused: not known.")
    }

    func testWhileAskingNothingIsShownOrCopied() {
        let text = OfflineChallengeText(.checking)
        XCTAssertEqual(text.headline, OfflineCodeWords.checking)
        XCTAssertNil(text.challenge)
        XCTAssertNil(text.copyText)
    }

    func testARefusedChallengeShowsNoneAndSaysWhy() {
        let text = OfflineChallengeText(read(refused("released", "Vigil has ended on this device"), exitCode: 1))
        XCTAssertNil(text.challenge)
        XCTAssertNil(text.copyText)
        XCTAssertEqual(text.headline, "No challenge")
        XCTAssertTrue(text.detail?.contains("nothing to pause") ?? false, text.detail ?? "")
        XCTAssertTrue(text.detail?.contains("released") ?? false, text.detail ?? "")
    }

    func testAnEmptyChallengeIsNotKnown() {
        let json = """
        {"status":"challenge","device_id":"dev_1","challenge":" ","counter":1,"pause":"none"}
        """
        XCTAssertTrue(isUnknown(read(json)))
        let noDevice = """
        {"status":"challenge","device_id":"","challenge":"AAAA-BBBB-CCCC-DDDD-EEEE","counter":1,"pause":"none"}
        """
        XCTAssertTrue(isUnknown(read(noDevice)))
    }

    func testAPauseStateThatIsNotOneIsNotKnown() {
        for pause in ["\"maybe\"", "{\"since\":1}", "{\"until\":1,\"also\":2}", "null", "7"] {
            let json = """
            {"status":"challenge","device_id":"dev_1","challenge":"AAAA-BBBB-CCCC-DDDD-EEEE","counter":1,"pause":\(pause)}
            """
            XCTAssertTrue(isUnknown(read(json)), pause)
        }
    }

    // MARK: A code

    func testAnAcceptedCodeSaysHowLongAndThatReportingGoesOn() {
        let state = read(accepted, asked: redeem)
        XCTAssertEqual(
            state,
            .answered(.accepted(OfflineAccepted(
                action: "pause_1h", actionCode: 2, durationSecs: 3600, pausedUntil: 1_798_203_600
            )))
        )
        let text = OfflineResultText(state, endWords: end)
        XCTAssertTrue(text.succeeded)
        XCTAssertEqual(text.headline, "Code accepted")
        XCTAssertTrue(text.body.contains("paused for 1 hour, until at 1798203600"), text.body)
        XCTAssertTrue(text.body.contains("Heartbeats, tamper checks and reports go on"), text.body)
        XCTAssertTrue(text.detail.contains("pause_1h"), text.detail)
    }

    func testTooManyWrongCodesSaysWhenToTryAgain() {
        let state = read(rateLimited, exitCode: 1, asked: redeem)
        XCTAssertEqual(state, .answered(.rateLimited(retryAfterSecs: 600)))
        let text = OfflineResultText(state)
        XCTAssertFalse(text.succeeded)
        XCTAssertEqual(text.headline, "Too many wrong codes")
        XCTAssertTrue(text.body.contains("10 minutes"), text.body)
    }

    func testEveryRefusalIsSaidInPlainWordsAndNeverAsSuccess() {
        let expected: [(String, String, String)] = [
            ("wrong_code", "Wrong code", "not right for this challenge"),
            ("clock_tampered", "The clock is not trusted", "date and time to automatic"),
            ("released", "Vigil has ended on this Mac", "nothing to pause"),
            ("unavailable", "Vigil could not check it right now", "Try again in a minute"),
            ("no_challenge", "The challenge is not the current one", "current challenge"),
            ("expired_challenge", "The challenge is not the current one", "current challenge"),
            ("replayed", "The challenge is not the current one", "used already"),
            ("other_device", "The challenge is not the current one", "another device"),
            ("invalid_challenge", "The challenge is not the current one", "could not be read"),
            ("no_counter_left", "Not accepted", "cannot make another challenge"),
            ("save_failed", "Not accepted", "nothing was paused"),
        ]
        for (code, headline, words) in expected {
            let state = read(refused(code), exitCode: 1, asked: redeem)
            XCTAssertEqual(state, .answered(.refused(code: code, message: "the daemon's words")), code)
            let text = OfflineResultText(state)
            XCTAssertFalse(text.succeeded, code)
            XCTAssertEqual(text.headline, headline, code)
            XCTAssertTrue(text.body.contains(words), "\(code): \(text.body)")
            XCTAssertTrue(text.detail.contains(code), "\(code): \(text.detail)")
            XCTAssertTrue(text.detail.contains("the daemon's words"), "\(code): \(text.detail)")
        }
    }

    func testARefusalThatTheAppDoesNotKnowKeepsTheDaemonsWords() {
        let text = OfflineResultText(read(refused("invalid_request", "the request could not be read"), exitCode: 1))
        XCTAssertFalse(text.succeeded)
        XCTAssertEqual(text.headline, "Not accepted")
        XCTAssertEqual(text.body, "Vigil said: the request could not be read.")
    }

    func testARefusalIsNeverSuccessEvenWithExitCodeZero() {
        let text = OfflineResultText(read(refused("wrong_code"), exitCode: 0, asked: redeem))
        XCTAssertFalse(text.succeeded)
        XCTAssertEqual(text.headline, "Wrong code")
    }

    // MARK: No answer

    func testACommandThatDidNotAnswerIsNotKnown() {
        let state = readOfflineCode(.noAnswer(detail: "vigil-daemon did not answer within 15 seconds"), asked: redeem)
        XCTAssertEqual(
            state,
            .unknown(reason: OfflineCodeWords.noAnswer, detail: "vigil-daemon did not answer within 15 seconds")
        )
        let result = OfflineResultText(state)
        XCTAssertFalse(result.succeeded)
        XCTAssertEqual(result.headline, "Not known whether the code worked")
        XCTAssertTrue(result.detail.contains("15 seconds"), result.detail)
        let challengeText = OfflineChallengeText(readOfflineCode(.noAnswer(detail: "gone"), asked: .challenge))
        XCTAssertNil(challengeText.challenge)
        XCTAssertNil(challengeText.copyText)
        XCTAssertEqual(challengeText.headline, "Challenge: not known")
        XCTAssertTrue(challengeText.detail?.contains("gone") ?? false)
    }

    func testAFailureWithoutJSONIsNotKnownWithTheReason() {
        let errors = "Error: no answer from the daemon at /var/run/vigil-offline.sock: Connection refused\n"
        let state = read("", exitCode: 1, errors: errors)
        XCTAssertEqual(
            state,
            .unknown(
                reason: OfflineCodeWords.noReadableAnswer,
                detail: "Error: no answer from the daemon at /var/run/vigil-offline.sock: Connection refused"
            )
        )
        XCTAssertEqual(read("", exitCode: 2), .unknown(reason: OfflineCodeWords.noReadableAnswer, detail: "exit code 2"))
    }

    func testAnswersThatCannotBeReadAreNotKnown() {
        let broken = [
            "",
            "not json",
            "{}",
            "[]",
            "{\"status\":\"maybe\"}",
            "{\"status\":\"challenge\",\"device_id\":\"dev_1\",\"counter\":1,\"pause\":\"none\"}",
            "{\"status\":\"challenge\",\"device_id\":\"dev_1\",\"challenge\":\"A\",\"counter\":-1,\"pause\":\"none\"}",
            "{\"status\":\"accepted\",\"action\":\"pause_1h\",\"action_code\":2,\"duration_secs\":3600}",
            "{\"status\":\"accepted\",\"action\":\"pause_1h\",\"action_code\":300,\"duration_secs\":1,\"paused_until\":1}",
            "{\"status\":\"rate_limited\"}",
            "{\"status\":\"refused\",\"code\":\"wrong_code\"}",
        ]
        for json in broken {
            XCTAssertTrue(isUnknown(read(json, asked: redeem)), json)
            XCTAssertFalse(OfflineResultText(read(json, asked: redeem)).succeeded, json)
            XCTAssertNil(OfflineChallengeText(read(json)).challenge, json)
        }
    }

    func testSuccessWithAFailedExitIsNotKnown() {
        XCTAssertTrue(isUnknown(read(challenge, exitCode: 1)))
        let state = read(accepted, exitCode: 1, asked: redeem)
        XCTAssertTrue(isUnknown(state))
        XCTAssertFalse(OfflineResultText(state).succeeded)
    }

    func testAnAnswerToAnotherQuestionIsNotKnown() {
        // A challenge is never taken as a code that worked, nor the other way round.
        let asChallenge = read(challenge, asked: redeem)
        XCTAssertTrue(isUnknown(asChallenge))
        XCTAssertFalse(OfflineResultText(asChallenge).succeeded)
        XCTAssertTrue(isUnknown(read(accepted, asked: .challenge)))
        XCTAssertTrue(isUnknown(read(rateLimited, exitCode: 1, asked: .newChallenge)))
    }

    // MARK: Words

    func testDurationsAreRoundedUpToWholeMinutes() {
        XCTAssertEqual(durationWords(0), "a moment")
        XCTAssertEqual(durationWords(1), "1 minute")
        XCTAssertEqual(durationWords(60), "1 minute")
        XCTAssertEqual(durationWords(61), "2 minutes")
        XCTAssertEqual(durationWords(900), "15 minutes")
        XCTAssertEqual(durationWords(3600), "1 hour")
        XCTAssertEqual(durationWords(3660), "1 hour 1 minute")
        XCTAssertEqual(durationWords(86_400), "24 hours")
        XCTAssertEqual(durationWords(5_400), "1 hour 30 minutes")
    }

    func testThePauseEndIsTheMomentTheDaemonGave() {
        let words = pauseEndWords(
            1_798_203_600, timeZone: TimeZone(identifier: "UTC")!, locale: Locale(identifier: "en_US_POSIX")
        )
        XCTAssertTrue(words.contains("2026"), words)
        XCTAssertTrue(words.contains("12") || words.contains("PM") || words.contains("AM"), words)
    }
}
