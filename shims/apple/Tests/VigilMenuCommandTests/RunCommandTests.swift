// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest
import VigilMenuCommand

final class RunCommandTests: XCTestCase {
    private func shell(_ script: String, limit: TimeInterval) throws -> CommandAnswer {
        try runCommand(URL(fileURLWithPath: "/bin/sh"), ["-c", script], limit: limit)
    }

    private func assertTakesTooLong(_ script: String, line: UInt = #line) {
        let began = Date()
        XCTAssertThrowsError(try shell(script, limit: 1), line: line) { error in
            XCTAssertEqual(error.localizedDescription, "sh did not answer within 1 seconds", line: line)
        }
        XCTAssertLessThan(Date().timeIntervalSince(began), 10, line: line)
    }

    func testAnAnswerComesWithItsExitCode() throws {
        let answer = try shell("echo fine; echo broken >&2; exit 3", limit: 30)
        XCTAssertEqual(answer.exitCode, 3)
        XCTAssertEqual(String(decoding: answer.output, as: UTF8.self), "fine\n")
        XCTAssertEqual(String(decoding: answer.errors, as: UTF8.self), "broken\n")
    }

    func testInputReachesTheCommandOnItsStandardInput() throws {
        let answer = try runCommand(
            URL(fileURLWithPath: "/bin/sh"), ["-c", "read line; echo \"got $line\""], input: Data("2-ABCD-EFGH\n".utf8),
            limit: 30
        )
        XCTAssertEqual(answer.exitCode, 0)
        XCTAssertEqual(String(decoding: answer.output, as: UTF8.self), "got 2-ABCD-EFGH\n")
    }

    func testTheInputEndsSoThatACommandReadingAllOfItEnds() throws {
        let answer = try runCommand(URL(fileURLWithPath: "/bin/cat"), [], input: Data("one\ntwo\n".utf8), limit: 30)
        XCTAssertEqual(answer.exitCode, 0)
        XCTAssertEqual(String(decoding: answer.output, as: UTF8.self), "one\ntwo\n")
    }

    func testACommandThatReadsNoneOfItsInputDoesNotEndTheApp() throws {
        // More than a pipe holds, to a command that has ended: without care, writing the rest would kill this process.
        let answer = try runCommand(
            URL(fileURLWithPath: "/bin/sh"), ["-c", "exit 4"], input: Data(count: 1_000_000), limit: 30
        )
        XCTAssertEqual(answer.exitCode, 4)
        Thread.sleep(forTimeInterval: 1)
    }

    func testAnAnswerLargerThanAPipeIsRead() throws {
        let answer = try shell("head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2", limit: 30)
        XCTAssertEqual(answer.exitCode, 0)
        XCTAssertEqual(answer.output.count, 300_000)
        XCTAssertEqual(answer.errors.count, 300_000)
    }

    func testACommandThatIgnoresTheFirstSignalDoesNotHoldUpTheApp() {
        assertTakesTooLong("trap '' TERM; while :; do sleep 1; done")
    }

    func testAPipeThatStaysOpenDoesNotHoldUpTheApp() {
        assertTakesTooLong("sleep 60 & echo fine")
    }

    func testACommandThatClosesItsOutputButGoesOnDoesNotHoldUpTheApp() {
        assertTakesTooLong("exec >/dev/null 2>&1; sleep 60")
    }

    func testWhatTheCommandStartedIsEndedToo() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        // It would write the file after 3 seconds.
        assertTakesTooLong("(sleep 3; echo late >'\(file.path)') & wait")
        Thread.sleep(forTimeInterval: 4)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }
}
