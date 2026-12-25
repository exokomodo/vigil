// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The lifetime of one query that a provider forwarded, and the report when it got no answer.

import Foundation
import os

/// One forwarded query. It ends once: with an answer, with an error or at its deadline, whichever comes
/// first. The caller releases the socket when it ends, so a resolver that never answers holds nothing.
final class VigilUpstreamExchange: @unchecked Sendable {
    enum Outcome: Equatable {
        case answered(Data)
        case failed(String)
        case timedOut
    }

    private let lock = NSLock()
    private let deadline: DispatchSourceTimer
    /// Nil once the exchange has ended.
    private var onEnd: ((Outcome) -> Void)?

    init(timeout: DispatchTimeInterval, onEnd: @escaping (Outcome) -> Void) {
        self.onEnd = onEnd
        deadline = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
        deadline.schedule(deadline: .now() + timeout)
        // The timer keeps the exchange alive until it ends, even if the system drops the socket's handlers.
        deadline.setEventHandler { self.end(with: .timedOut) }
        deadline.resume()
    }

    /// End the exchange. Does nothing if it has ended already.
    func end(with outcome: Outcome) {
        lock.lock()
        let callback = onEnd
        onEnd = nil
        lock.unlock()

        guard let callback else { return }
        deadline.cancel()
        callback(outcome)
    }
}

/// Reports queries that got no answer from the upstream resolver.
///
/// Rate-bounded by `VigilReportLimiter`: a report gives how many there were and the last reason. It goes
/// to the system log only. No `TamperEventKind` means "the resolver does not answer", and any network
/// outage causes this, so the tamper hook would raise a false alarm.
final class VigilUpstreamFailureReporter: Sendable {
    private let limiter: VigilReportLimiter<String>

    convenience init(provider: String) {
        let log = Logger(subsystem: "com.exokomodo.vigil", category: "upstream")
        self.init { detail in
            log.error("\(provider, privacy: .public) \(detail, privacy: .public)")
        }
    }

    init(send: @escaping (String) -> Void) {
        limiter = VigilReportLimiter(label: "com.exokomodo.vigil.upstream") { _, report in
            send(
                "got no answer from the upstream resolver: \(report.lastDetail) "
                    + "(queries since the last report: \(report.count))"
            )
        }
    }

    /// Report `outcome` unless it is an answer.
    func report(_ outcome: VigilUpstreamExchange.Outcome) {
        switch outcome {
        case .answered:
            return
        case .failed(let reason):
            limiter.report("upstream", detail: reason, to: nil)
        case .timedOut:
            limiter.report("upstream", detail: "timed out", to: nil)
        }
    }
}
