// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Runs a command that may hang, for the menu bar app. Apart from AppKit so that tests can run it.

import Foundation

public struct CommandAnswer {
    public let exitCode: Int32
    public let output: Data
    public let errors: Data
}

public struct CommandTookTooLong: LocalizedError {
    public let name: String
    public let limit: TimeInterval

    public var errorDescription: String? { "\(name) did not answer within \(Int(limit)) seconds" }
}

/// Runs `program` and waits until it has ended and nobody writes to its output any more, but no longer than `limit`
/// seconds. After that it kills the command with everything that it started, and throws `CommandTookTooLong`.
///
/// It blocks the thread that calls it, so never call it on the main one.
public func runCommand(_ program: URL, _ arguments: [String], limit: TimeInterval) throws -> CommandAnswer {
    let process = Process()
    process.executableURL = program
    process.arguments = arguments
    let output = Pipe()
    let errors = Pipe()
    process.standardOutput = output
    process.standardError = errors
    let ended = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in ended.signal() }
    defer {
        try? output.fileHandleForReading.close()
        try? errors.fileHandleForReading.close()
    }

    let deadline = DispatchTime.now() + limit
    try process.run()
    let pid = process.processIdentifier
    // Foundation gives a command a process group of its own. Asked now, because the answer is gone when the command is.
    let hasOwnGroup = getpgid(pid) == pid

    // Reading comes first: a command that fills the pipe ends only after somebody has emptied it.
    let handles = [output.fileHandleForReading, errors.fileHandleForReading]
    guard let texts = readToEnd(handles.map(\.fileDescriptor), until: deadline),
          ended.wait(timeout: deadline) == .success
    else {
        // Not SIGTERM, which a command can ignore. If the command itself has ended, something that it started still has
        // the pipe, and is in the same group.
        if hasOwnGroup {
            kill(-pid, SIGKILL)
        } else if process.isRunning {
            kill(pid, SIGKILL)
        }
        throw CommandTookTooLong(name: program.lastPathComponent, limit: limit)
    }
    return CommandAnswer(exitCode: process.terminationStatus, output: texts[0], errors: texts[1])
}

/// Everything from each of the pipes, or nil if one of them is still open at `deadline`.
private func readToEnd(_ pipes: [Int32], until deadline: DispatchTime) -> [Data]? {
    var texts = pipes.map { _ in Data() }
    // `poll` skips a negative one.
    var open = pipes.map { pollfd(fd: $0, events: Int16(POLLIN), revents: 0) }
    var buffer = [UInt8](repeating: 0, count: 65536)
    while open.contains(where: { $0.fd >= 0 }) {
        let now = DispatchTime.now()
        guard now < deadline else { return nil }
        let left = (deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000 + 1
        guard poll(&open, nfds_t(open.count), Int32(clamping: left)) > 0 else { continue }
        for index in open.indices where open[index].fd >= 0 && open[index].revents != 0 {
            let count = read(open[index].fd, &buffer, buffer.count)
            if count > 0 {
                texts[index].append(contentsOf: buffer[..<count])
            } else if count == 0 || errno != EINTR {
                open[index].fd = -1
            }
        }
    }
    return texts
}
