// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Compiled binary category blocklists (`lists.blk`) stored in the shared App Group container.
// Every list file is verified by Rust (`vigil_ffi_verify_blocklist_file`) before being kept or used.

import Foundation

/// Records why a category list download failed across attempts.
public struct VigilListFailure: Equatable, Sendable {
    public let digest: String
    public let attempts: Int
    public let problem: String

    public init(digest: String, attempts: Int, problem: String) {
        self.digest = digest
        self.attempts = attempts
        self.problem = problem
    }
}

/// Manages compiled `lists.blk` files in the shared App Group `lists/` directory.
public final class VigilLists: @unchecked Sendable {
    private static let filePrefix = "category-list-"
    private static let fileSuffix = ".blk"
    private static let partFileName = "category-list-new.part"

    private let lock = NSLock()
    private let folderURL: URL
    private let ffi: VigilFFI
    private var checkedDigests: Set<String> = []
    private var lastFailure: VigilListFailure?

    public init(folderURL: URL, ffi: VigilFFI = .shared) {
        self.folderURL = folderURL
        self.ffi = ffi
        try? FileManager.default.createDirectory(at: folderURL, withIntermediateDirectories: true)
        VigilSharedContainer.excludeFromBackup(folderURL)
    }

    /// Return the path to the verified list matching `digest`, or `nil` if absent or damaged.
    public func pathOf(digest: String) -> String? {
        lock.lock()
        defer { lock.unlock() }

        let fileURL = fileURL(for: digest)
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            checkedDigests.remove(digest)
            return nil
        }
        if !checkedDigests.contains(digest) {
            if problemWith(fileURL: fileURL, digest: digest) != nil {
                return nil
            }
            checkedDigests.insert(digest)
        }
        return fileURL.path
    }

    /// Return the most recent failure recorded for `digest`, if any.
    public func failure(for digest: String) -> VigilListFailure? {
        lock.lock()
        defer { lock.unlock() }
        return lastFailure?.digest == digest ? lastFailure : nil
    }

    /// Download and verify the list matching `digest`. Returns `true` when the verified file is in place.
    @discardableResult
    public func fetch(
        digest: String,
        serverURL: String,
        path: String,
        headers: [String: String],
        transport: VigilHTTPTransport
    ) -> Bool {
        let partURL = folderURL.appendingPathComponent(Self.partFileName, isDirectory: false)
        try? FileManager.default.createDirectory(at: folderURL, withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: partURL)
        }

        let problem: String?
        let response = transport.download(serverURL: serverURL, path: path, headers: headers, into: partURL)
        switch response {
        case .answer(let status, _) where status == 200:
            if let verifyProblem = problemWith(fileURL: partURL, digest: digest) {
                problem = verifyProblem
            } else {
                let targetURL = fileURL(for: digest)
                do {
                    if FileManager.default.fileExists(atPath: targetURL.path) {
                        try FileManager.default.removeItem(at: targetURL)
                    }
                    try FileManager.default.moveItem(at: partURL, to: targetURL)
                    VigilSharedContainer.excludeFromBackup(targetURL)
                    problem = nil
                } catch {
                    problem = "not_saved"
                }
            }
        default:
            problem = "not_delivered"
        }

        lock.lock()
        defer { lock.unlock() }
        if let problem {
            let previousAttempts = (lastFailure?.digest == digest) ? (lastFailure?.attempts ?? 0) : 0
            lastFailure = VigilListFailure(digest: digest, attempts: previousAttempts + 1, problem: problem)
            return false
        }
        checkedDigests.insert(digest)
        if lastFailure?.digest == digest {
            lastFailure = nil
        }
        return true
    }

    /// Remove list files whose digests are no longer needed by the active policy.
    public func keepOnly(_ digests: Set<String>) {
        lock.lock()
        defer { lock.unlock() }

        guard let files = try? FileManager.default.contentsOfDirectory(
            at: folderURL,
            includingPropertiesForKeys: nil
        ) else {
            return
        }
        for file in files {
            let name = file.lastPathComponent
            guard name.hasPrefix(Self.filePrefix), name.hasSuffix(Self.fileSuffix) else { continue }
            let start = name.index(name.startIndex, offsetBy: Self.filePrefix.count)
            let end = name.index(name.endIndex, offsetBy: -Self.fileSuffix.count)
            let digest = String(name[start..<end])
            if !digests.contains(digest) {
                try? FileManager.default.removeItem(at: file)
            }
        }
        checkedDigests = checkedDigests.intersection(digests)
    }

    /// Delete every stored list file (called only after a Rust-verified release).
    public func deleteAll() {
        keepOnly([])
    }

    private func problemWith(fileURL: URL, digest: String) -> String? {
        do {
            let req = try VigilFFI.encodeJSON([
                "path": fileURL.path,
                "expected_sha256": digest,
            ])
            let raw = try ffi.verifyBlocklistFile(requestJSON: req)
            _ = try VigilFFI.dataOf(raw)
            return nil
        } catch let refusal as VigilFFIRefusal {
            return refusal.code ?? "unreadable"
        } catch {
            return "unreadable"
        }
    }

    private func fileURL(for digest: String) -> URL {
        folderURL.appendingPathComponent("\(Self.filePrefix)\(digest)\(Self.fileSuffix)", isDirectory: false)
    }
}
