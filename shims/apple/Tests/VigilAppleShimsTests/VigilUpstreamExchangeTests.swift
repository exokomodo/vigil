// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest

@testable import VigilAppleShims

final class VigilUpstreamExchangeTests: XCTestCase {
    /// What an exchange or a reporter called back with. Callbacks come from other queues.
    private final class Recorder<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var recorded: [Value] = []

        var values: [Value] {
            lock.lock()
            defer { lock.unlock() }
            return recorded
        }

        func record(_ value: Value) {
            lock.lock()
            defer { lock.unlock() }
            recorded.append(value)
        }
    }

    func testAResolverThatNeverAnswersEndsTheExchangeOnceAndReleasesIt() {
        let ended = expectation(description: "the deadline ends the exchange")
        let outcomes = Recorder<VigilUpstreamExchange.Outcome>()
        weak var released: VigilUpstreamExchange?
        do {
            let exchange = VigilUpstreamExchange(timeout: .milliseconds(50)) { outcome in
                outcomes.record(outcome)
                ended.fulfill()
            }
            released = exchange
        }
        wait(for: [ended], timeout: 5)
        XCTAssertEqual(outcomes.values, [.timedOut])

        let isReleased = NSPredicate { _, _ in released == nil }
        wait(for: [XCTNSPredicateExpectation(predicate: isReleased, object: nil)], timeout: 5)
    }

    func testOnlyTheFirstOutcomeCounts() {
        let outcomes = Recorder<VigilUpstreamExchange.Outcome>()
        let exchange = VigilUpstreamExchange(timeout: .milliseconds(50)) { outcomes.record($0) }
        exchange.end(with: .answered(Data([1])))
        exchange.end(with: .failed("late error"))

        let deadlinePassed = expectation(description: "the deadline has passed")
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(200)) {
            deadlinePassed.fulfill()
        }
        wait(for: [deadlinePassed], timeout: 5)
        XCTAssertEqual(outcomes.values, [.answered(Data([1]))])
    }

    func testFailuresAreReportedAndRepeatsAreHeldBack() {
        let reported = expectation(description: "the first failure is reported")
        let reports = Recorder<String>()
        let reporter = VigilUpstreamFailureReporter { detail in
            reports.record(detail)
            reported.fulfill()
        }
        reporter.report(.answered(Data()))
        reporter.report(.timedOut)
        reporter.report(.failed("network is down"))
        wait(for: [reported], timeout: 5)

        XCTAssertEqual(reports.values.count, 1)
        XCTAssertTrue(reports.values[0].contains("timed out"), reports.values[0])
    }
}
