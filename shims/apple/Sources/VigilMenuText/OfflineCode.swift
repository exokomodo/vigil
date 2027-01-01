// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Offline break-glass codes for the menu bar app, apart from AppKit so that tests can read them. The challenge, the check
// of a code, the rate limit and the pause are all decided by the running daemon, through `vigil-daemon offline-code --json`
// (`OfflineAnswer` in `crates/vigil-daemon/src/offline_code.rs`). Nothing here checks a code or a challenge: this only
// reads the answer, says it in plain words, and says "not known" when there is no answer that can be read.

import Foundation

/// Whether filtering is paused, as the daemon says it (`PauseState` in `crates/vigil-daemon/src/state.rs`).
public enum OfflinePause: Equatable, Decodable {
    /// The daemon could not tell.
    case unknown
    case notPaused
    /// Paused until then, in Unix seconds of the daemon's trusted clock.
    case pausedUntil(UInt64)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let word = try? container.decode(String.self) {
            switch word {
            case "unknown":
                self = .unknown
            case "none":
                self = .notPaused
            default:
                throw DecodingError.dataCorruptedError(in: container, debugDescription: "no pause state \(word)")
            }
            return
        }
        let object = try container.decode([String: UInt64].self)
        guard object.count == 1, let until = object["until"] else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "no pause state")
        }
        self = .pausedUntil(until)
    }
}

/// The challenge to read to the ally.
public struct OfflineChallenge: Equatable {
    public let deviceId: String
    public let challenge: String
    public let counter: UInt32
    public let pause: OfflinePause

    public init(deviceId: String, challenge: String, counter: UInt32, pause: OfflinePause) {
        self.deviceId = deviceId
        self.challenge = challenge
        self.counter = counter
        self.pause = pause
    }
}

/// A code that the daemon accepted.
public struct OfflineAccepted: Equatable {
    public let action: String
    public let actionCode: UInt8
    public let durationSecs: UInt64
    public let pausedUntil: UInt64

    public init(action: String, actionCode: UInt8, durationSecs: UInt64, pausedUntil: UInt64) {
        self.action = action
        self.actionCode = actionCode
        self.durationSecs = durationSecs
        self.pausedUntil = pausedUntil
    }
}

/// One answer of `vigil-daemon offline-code --json`, tagged by `status`.
public enum OfflineCodeAnswer: Equatable, Decodable {
    case challenge(OfflineChallenge)
    case accepted(OfflineAccepted)
    case rateLimited(retryAfterSecs: UInt64)
    case refused(code: String, message: String)

    private enum Keys: String, CodingKey {
        case status
        case deviceId = "device_id"
        case challenge
        case counter
        case pause
        case action
        case actionCode = "action_code"
        case durationSecs = "duration_secs"
        case pausedUntil = "paused_until"
        case retryAfterSecs = "retry_after_secs"
        case code
        case message
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Keys.self)
        let status = try container.decode(String.self, forKey: .status)
        switch status {
        case "challenge":
            self = .challenge(
                OfflineChallenge(
                    deviceId: try container.decode(String.self, forKey: .deviceId),
                    challenge: try container.decode(String.self, forKey: .challenge),
                    counter: try container.decode(UInt32.self, forKey: .counter),
                    pause: try container.decode(OfflinePause.self, forKey: .pause)
                )
            )
        case "accepted":
            self = .accepted(
                OfflineAccepted(
                    action: try container.decode(String.self, forKey: .action),
                    actionCode: try container.decode(UInt8.self, forKey: .actionCode),
                    durationSecs: try container.decode(UInt64.self, forKey: .durationSecs),
                    pausedUntil: try container.decode(UInt64.self, forKey: .pausedUntil)
                )
            )
        case "rate_limited":
            self = .rateLimited(retryAfterSecs: try container.decode(UInt64.self, forKey: .retryAfterSecs))
        case "refused":
            self = .refused(
                code: try container.decode(String.self, forKey: .code),
                message: try container.decode(String.self, forKey: .message)
            )
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status, in: container, debugDescription: "no offline-code status \(status)"
            )
        }
    }

    var isSuccess: Bool {
        switch self {
        case .challenge, .accepted:
            return true
        case .rateLimited, .refused:
            return false
        }
    }
}

/// What the app asks the daemon.
public enum OfflineCodeQuestion: Equatable {
    /// The challenge that is active, or a first one.
    case challenge
    /// A challenge in place of the one that is active.
    case newChallenge
    /// Check the code for this challenge. The code itself is never here: it goes to the command on standard input, so that
    /// it never shows in the list of processes.
    case redeem(forChallenge: String)

    /// The arguments of `vigil-daemon`.
    public var arguments: [String] {
        switch self {
        case .challenge:
            return ["offline-code", "--json"]
        case .newChallenge:
            return ["offline-code", "--new-challenge", "--json"]
        case .redeem(let challenge):
            // With `=`, so that no challenge can be read as an option of its own.
            return ["offline-code", "--code", "-", "--for-challenge=\(challenge)", "--json"]
        }
    }

    fileprivate func fits(_ answer: OfflineCodeAnswer) -> Bool {
        switch (self, answer) {
        case (.challenge, .challenge), (.newChallenge, .challenge), (.redeem, .accepted):
            return true
        case (_, .refused), (.redeem, .rateLimited):
            return true
        default:
            return false
        }
    }
}

/// What goes to `vigil-daemon offline-code --code -` on standard input, or nil if nothing was typed.
public func offlineCodeInput(_ typed: String) -> Data? {
    let code = typed.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !code.isEmpty, !code.contains(where: \.isNewline) else { return nil }
    return Data("\(code)\n".utf8)
}

/// How `vigil-daemon offline-code` ended.
public enum OfflineCodeRun {
    /// It ended by itself with `exitCode`, and printed `output`. `errors` is what it wrote about a failure.
    case ended(exitCode: Int32, output: Data, errors: String)
    /// It could not be started, or did not end in time.
    case noAnswer(detail: String)
}

/// What the app knows from one question.
public enum OfflineCodeState: Equatable {
    /// Asked, and no answer yet.
    case checking
    case answered(OfflineCodeAnswer)
    /// No answer that can be read. `reason` is for the user, `detail` for the person who set this up.
    case unknown(reason: String, detail: String)
}

/// What an answer is worth. Only an answer that can be read in full, that answers the question asked, and whose exit code
/// agrees with it counts. Anything else is not known: never a challenge that was made up, and never a code that worked.
public func readOfflineCode(_ run: OfflineCodeRun, asked question: OfflineCodeQuestion) -> OfflineCodeState {
    switch run {
    case .noAnswer(let detail):
        return .unknown(reason: OfflineCodeWords.noAnswer, detail: detail)
    case .ended(let exitCode, let output, let errors):
        let errors = errors.trimmingCharacters(in: .whitespacesAndNewlines)
        let failure = errors.isEmpty ? "exit code \(exitCode)" : errors
        let answer: OfflineCodeAnswer
        do {
            answer = try JSONDecoder().decode(OfflineCodeAnswer.self, from: output)
        } catch {
            let why = exitCode == 0 ? "offline-code printed no answer that can be read: \(error)" : failure
            return .unknown(reason: OfflineCodeWords.noReadableAnswer, detail: why)
        }
        guard question.fits(answer) else {
            return .unknown(reason: OfflineCodeWords.noReadableAnswer, detail: "offline-code answered another question")
        }
        // The daemon ends with a failure after a refusal, and never after success.
        if answer.isSuccess, exitCode != 0 {
            return .unknown(reason: OfflineCodeWords.noReadableAnswer, detail: failure)
        }
        if case .challenge(let challenge) = answer,
           challenge.challenge.trimmingCharacters(in: .whitespaces).isEmpty
            || challenge.deviceId.trimmingCharacters(in: .whitespaces).isEmpty {
            return .unknown(reason: OfflineCodeWords.noReadableAnswer, detail: "offline-code printed an empty challenge")
        }
        return .answered(answer)
    }
}

public enum OfflineCodeWords {
    public static let menuItem = "Offline Break-Glass Code…"
    public static let windowTitle = "Offline Break-Glass Code"
    public static let explanation = """
    If this Mac cannot reach Vigil's server and you need filtering paused, read the challenge below to your ally. \
    They make a code for it in the Vigil console or with vigilctl. Type that code here. \
    A pause relaxes blocking only: heartbeats, tamper checks and reports go on.
    """
    public static let copyChallenge = "Copy Challenge"
    public static let newChallenge = "New Challenge"
    public static let codePlaceholder = "Code from your ally"
    public static let applyCode = "Apply Code"
    public static let checking = "Asking Vigil…"
    public static let noAnswer = "Vigil did not answer. Try again in a minute. If this stays, tell your ally."
    public static let noReadableAnswer = "Vigil gave no answer that can be read. If this stays, tell your ally."
    public static let notKnown = "Not known"
    public static let noCode = "Type the code from your ally first."
}

/// The words for a number of seconds, rounded up to whole minutes.
public func durationWords(_ seconds: UInt64) -> String {
    guard seconds > 0 else { return "a moment" }
    let minutes = seconds / 60 + (seconds % 60 == 0 ? 0 : 1)
    let hours = minutes / 60
    let rest = minutes % 60
    func count(_ number: UInt64, _ unit: String) -> String { number == 1 ? "1 \(unit)" : "\(number) \(unit)s" }
    if hours == 0 {
        return count(rest, "minute")
    }
    if rest == 0 {
        return count(hours, "hour")
    }
    return "\(count(hours, "hour")) \(count(rest, "minute"))"
}

/// The time at which a pause ends, in the words of this Mac. It only names the moment that the daemon gave.
public func pauseEndWords(_ unixSeconds: UInt64, timeZone: TimeZone = .current, locale: Locale = .current) -> String {
    let formatter = DateFormatter()
    formatter.timeZone = timeZone
    formatter.locale = locale
    formatter.dateStyle = .medium
    formatter.timeStyle = .short
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unixSeconds)))
}

/// What the top of the window shows: the challenge, or why there is none.
public struct OfflineChallengeText: Equatable {
    public let headline: String
    /// The challenge to read out, or nil if there is none.
    public let challenge: String?
    public let deviceLine: String?
    public let pauseLine: String?
    /// What to do, and for the person who set this up.
    public let detail: String?
    /// What Copy Challenge puts on the pasteboard, or nil if there is nothing to copy.
    public let copyText: String?

    public init(_ state: OfflineCodeState, endWords: (UInt64) -> String = { pauseEndWords($0) }) {
        switch state {
        case .checking:
            headline = OfflineCodeWords.checking
            challenge = nil
            deviceLine = nil
            pauseLine = nil
            detail = nil
            copyText = nil
        case .unknown(let reason, let why):
            headline = "Challenge: \(OfflineCodeWords.notKnown.lowercased())"
            challenge = nil
            deviceLine = nil
            pauseLine = nil
            detail = "\(reason)\n\nFor the person who set this up: \(why)"
            copyText = nil
        case .answered(.challenge(let answer)):
            headline = "Read this challenge and device ID to your ally"
            challenge = answer.challenge
            deviceLine = "Device ID: \(answer.deviceId)"
            pauseLine = offlinePauseLine(answer.pause, endWords: endWords)
            detail = "For the person who set this up: challenge number \(answer.counter)."
            copyText = "Vigil offline challenge: \(answer.challenge)\nDevice ID: \(answer.deviceId)"
        case .answered(let other):
            let text = OfflineResultText(.answered(other), endWords: endWords)
            headline = "No challenge"
            challenge = nil
            deviceLine = nil
            pauseLine = nil
            detail = "\(text.body)\n\n\(text.detail)"
            copyText = nil
        }
    }
}

/// One line about a pause, with "not known" when the daemon could not tell.
public func offlinePauseLine(_ pause: OfflinePause, endWords: (UInt64) -> String = { pauseEndWords($0) }) -> String {
    switch pause {
    case .unknown:
        return "Whether filtering is paused: not known."
    case .notPaused:
        return "Filtering is not paused."
    case .pausedUntil(let until):
        return "Filtering is paused until \(endWords(until))."
    }
}

/// What the window says after Apply Code.
public struct OfflineResultText: Equatable {
    public let headline: String
    public let body: String
    /// For the person who set this up.
    public let detail: String
    /// Only an accepted code.
    public let succeeded: Bool

    public init(_ state: OfflineCodeState, endWords: (UInt64) -> String = { pauseEndWords($0) }) {
        switch state {
        case .checking:
            headline = OfflineCodeWords.checking
            body = ""
            detail = ""
            succeeded = false
        case .unknown(let reason, let why):
            headline = "Not known whether the code worked"
            body = reason
            detail = "For the person who set this up: \(why)"
            succeeded = false
        case .answered(.accepted(let answer)):
            headline = "Code accepted"
            body = """
            Filtering is paused for \(durationWords(answer.durationSecs)), until \(endWords(answer.pausedUntil)). \
            Heartbeats, tamper checks and reports go on, and your ally will be told as soon as the server can be reached.
            """
            detail = "For the person who set this up: \(answer.action) (\(answer.actionCode))."
            succeeded = true
        case .answered(.challenge):
            // Never an answer to a code: `readOfflineCode` does not let one through.
            headline = "Not known whether the code worked"
            body = OfflineCodeWords.noReadableAnswer
            detail = "For the person who set this up: offline-code answered another question"
            succeeded = false
        case .answered(.rateLimited(let retryAfterSecs)):
            headline = "Too many wrong codes"
            body = "Vigil takes no more codes for now. Try again in \(durationWords(retryAfterSecs))."
            detail = "For the person who set this up: rate_limited, \(retryAfterSecs) seconds."
            succeeded = false
        case .answered(.refused(let code, let message)):
            headline = Self.refusalHeadline(code)
            body = Self.refusalBody(code, message: message)
            detail = "For the person who set this up: \(code): \(message)"
            succeeded = false
        }
    }

    private static func refusalHeadline(_ code: String) -> String {
        switch code {
        case "wrong_code":
            return "Wrong code"
        case "clock_tampered":
            return "The clock is not trusted"
        case "released":
            return "Vigil has ended on this Mac"
        case "unavailable":
            return "Vigil could not check it right now"
        case "no_challenge", "expired_challenge", "replayed", "other_device", "invalid_challenge":
            return "The challenge is not the current one"
        default:
            return "Not accepted"
        }
    }

    private static func refusalBody(_ code: String, message: String) -> String {
        switch code {
        case "wrong_code":
            return """
            That code is not right for this challenge. Check it with your ally and type it again. After 5 wrong codes \
            in an hour, Vigil waits before it takes another.
            """
        case "clock_tampered":
            return """
            The date or time of this Mac was changed, so a code cannot pause filtering until Vigil has checked the time \
            with its server. Set the date and time to automatic, and tell your ally.
            """
        case "released":
            return "Vigil no longer protects this Mac, so there is nothing to pause."
        case "unavailable":
            return "Try again in a minute. If this stays, tell your ally."
        case "no_challenge", "expired_challenge":
            return "Read the current challenge to your ally, and ask for a code for that one."
        case "replayed":
            return "This challenge was used already. Ask for a new challenge and read that one to your ally."
        case "other_device":
            return "This challenge belongs to another device. Ask for a new challenge and read that one to your ally."
        case "invalid_challenge":
            return "The challenge could not be read. Ask for a new challenge."
        case "no_counter_left":
            return "This Mac cannot make another challenge. Tell your ally."
        case "save_failed":
            return "Vigil could not save what it needs, so nothing was paused. Tell your ally."
        default:
            let words = message.trimmingCharacters(in: .whitespacesAndNewlines)
            return words.isEmpty ? "Vigil did not accept it. Tell your ally." : "Vigil said: \(words)."
        }
    }
}
