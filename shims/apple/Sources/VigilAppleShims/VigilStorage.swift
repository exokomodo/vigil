// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Atomic file storage in the shared App Group container, excluded from device backups.
// Missing files return `nil`; unreadable or damaged files throw (never look like an unenrolled device).

import Foundation

public enum VigilStoreError: Error, LocalizedError, Equatable, Sendable {
    case unreadable(String)
    case damaged
    case writeFailed(String)
    case containerUnavailable(String)

    public var errorDescription: String? {
        switch self {
        case .unreadable(let detail):
            return "Could not read Vigil state: \(detail)"
        case .damaged:
            return "The Vigil state file is damaged."
        case .writeFailed(let detail):
            return "Could not save Vigil state: \(detail)"
        case .containerUnavailable(let group):
            return "Shared App Group container \(group) is unavailable."
        }
    }
}

/// Binary file persistence abstraction so unit tests can inject in-memory or fault-injecting storage.
public protocol VigilFileStore: Sendable {
    /// Returns `nil` ONLY when the file does not exist. Throws on read error.
    func load() throws -> Data?
    /// Atomically replaces the stored contents.
    func save(_ data: Data) throws
    /// Removes the stored file if present.
    func delete() throws
}

/// Atomic on-disk file store with backup exclusion and first-unlock file protection on iOS.
public final class VigilAtomicFileStore: VigilFileStore, @unchecked Sendable {
    public let fileURL: URL

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func load() throws -> Data? {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }
        do {
            return try Data(contentsOf: fileURL)
        } catch {
            throw VigilStoreError.unreadable(error.localizedDescription)
        }
    }

    public func save(_ data: Data) throws {
        let dir = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            VigilSharedContainer.excludeFromBackup(dir)
            #if os(iOS)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try data.write(to: fileURL, options: [.atomic])
            #endif
            VigilSharedContainer.excludeFromBackup(fileURL)
        } catch {
            throw VigilStoreError.writeFailed(error.localizedDescription)
        }
    }

    public func delete() throws {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return
        }
        do {
            try FileManager.default.removeItem(at: fileURL)
        } catch {
            throw VigilStoreError.writeFailed(error.localizedDescription)
        }
    }
}

/// In-memory file store for unit tests, supporting optional read/write fault injection.
public final class VigilInMemoryFileStore: VigilFileStore, @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    private var shouldFailLoad = false
    private var shouldFailSave = false

    public init(initialData: Data? = nil) {
        self.data = initialData
    }

    public var failLoad: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return shouldFailLoad
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            shouldFailLoad = newValue
        }
    }

    public var failSave: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return shouldFailSave
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            shouldFailSave = newValue
        }
    }

    public func load() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if shouldFailLoad {
            throw VigilStoreError.unreadable("injected load error")
        }
        return data
    }

    public func save(_ data: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if shouldFailSave {
            throw VigilStoreError.writeFailed("injected save error")
        }
        self.data = data
    }

    public func delete() throws {
        lock.lock()
        defer { lock.unlock() }
        data = nil
    }
}

/// JSON dictionary persistence over a `VigilFileStore`. Never quotes file contents in error messages.
public final class VigilJSONStore: @unchecked Sendable {
    public let fileStore: VigilFileStore

    public init(fileStore: VigilFileStore) {
        self.fileStore = fileStore
    }

    public convenience init(fileURL: URL) {
        self.init(fileStore: VigilAtomicFileStore(fileURL: fileURL))
    }

    public func load() throws -> [String: Any]? {
        guard let data = try fileStore.load() else {
            return nil
        }
        guard let parsed = try? JSONSerialization.jsonObject(with: data),
              let object = parsed as? [String: Any]
        else {
            // Never quote the file, which holds secrets such as `offline_secret_b64`.
            throw VigilStoreError.damaged
        }
        return object
    }

    public func save(_ object: [String: Any]) throws {
        guard JSONSerialization.isValidJSONObject(object) else {
            throw VigilStoreError.writeFailed("invalid JSON object")
        }
        let data: Data
        do {
            data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        } catch {
            throw VigilStoreError.writeFailed("JSON serialization failed")
        }
        try fileStore.save(data)
    }

    public func delete() throws {
        try fileStore.delete()
    }
}

/// Shared App Group storage layout read by the iOS app and its network extensions.
public final class VigilSharedContainer: @unchecked Sendable {
    public let rootDirectory: URL
    public let stateFileURL: URL
    public let journalFileURL: URL
    public let eventsFileURL: URL
    public let requestFileURL: URL
    public let awaitedAnswersFileURL: URL
    public let listsDirectoryURL: URL

    public let stateStore: VigilJSONStore
    public let journalStore: VigilJSONStore
    public let eventsStore: VigilJSONStore
    public let requestStore: VigilJSONStore
    public let awaitedAnswersStore: VigilJSONStore

    public init(directoryURL: URL) {
        let vigilDir = directoryURL.appendingPathComponent("vigil", isDirectory: true)
        self.rootDirectory = vigilDir
        self.stateFileURL = vigilDir.appendingPathComponent("device-state.json", isDirectory: false)
        self.journalFileURL = vigilDir.appendingPathComponent("journal.json", isDirectory: false)
        self.eventsFileURL = vigilDir.appendingPathComponent("events.json", isDirectory: false)
        self.requestFileURL = vigilDir.appendingPathComponent("request.json", isDirectory: false)
        self.awaitedAnswersFileURL = vigilDir.appendingPathComponent("awaited-answers.json", isDirectory: false)
        self.listsDirectoryURL = vigilDir.appendingPathComponent("lists", isDirectory: true)
        self.stateStore = VigilJSONStore(fileURL: stateFileURL)
        self.journalStore = VigilJSONStore(fileURL: journalFileURL)
        self.eventsStore = VigilJSONStore(fileURL: eventsFileURL)
        self.requestStore = VigilJSONStore(fileURL: requestFileURL)
        self.awaitedAnswersStore = VigilJSONStore(fileURL: awaitedAnswersFileURL)

        try? FileManager.default.createDirectory(at: vigilDir, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: listsDirectoryURL, withIntermediateDirectories: true)
        Self.excludeFromBackup(vigilDir)
        Self.excludeFromBackup(listsDirectoryURL)
    }

    public convenience init(appGroupID: String) throws {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) else {
            throw VigilStoreError.containerUnavailable(appGroupID)
        }
        self.init(directoryURL: url)
    }

    /// Resolve the shared App Group container named by `VigilAppGroup` in `Bundle.main`.
    public static func fromMainBundle() throws -> VigilSharedContainer {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "VigilAppGroup") as? String,
              !group.isEmpty
        else {
            throw VigilStoreError.containerUnavailable("VigilAppGroup")
        }
        return try VigilSharedContainer(appGroupID: group)
    }

    static func excludeFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }
}
