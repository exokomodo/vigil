// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Device Ed25519 key storage for Apple platforms.
// Apple's Secure Enclave does not support Ed25519, so the key is generated with CryptoKit
// and persisted in the shared Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
// and `kSecAttrSynchronizable = false` (never backed up or synced to iCloud).

import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif

public enum VigilKeyError: Error, LocalizedError, Equatable, Sendable {
    case keyMissing
    case invalidKeyData
    case keychainError(Int32)

    public var errorDescription: String? {
        switch self {
        case .keyMissing:
            return "The device signing key is missing from the Keychain."
        case .invalidKeyData:
            return "The stored device signing key could not be decoded."
        case .keychainError(let status):
            return "Keychain operation failed with status \(status)."
        }
    }
}

/// Device Ed25519 key abstraction. Private key material never crosses the FFI boundary.
public protocol VigilDeviceKey: Sendable {
    /// Return the unpadded base64url Ed25519 public key, generating and persisting a keypair if none exists.
    func createIfMissing() throws -> String
    /// Sign `message` with Ed25519 and return the 64-byte raw signature.
    func sign(_ message: Data) throws -> Data
    /// Delete the stored device key (only after a Rust-verified release finishes).
    func delete() throws
}

extension Data {
    /// Encode bytes as unpadded base64url (RFC 4648 section 5), as `vigil-core` expects for keys and signatures.
    public func vigilBase64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decode an unpadded or padded base64url string.
    public init?(vigilBase64URLEncoded string: String) {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder != 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }
        self.init(base64Encoded: base64)
    }
}

#if canImport(Security)
/// Production device key stored in the Apple Keychain shared between the app and its extensions.
///
/// Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecAttrSynchronizable = false`
/// so background tasks and network extensions can sign after first unlock while the key is
/// excluded from device backups and iCloud Keychain sync.
public final class VigilKeychainDeviceKey: VigilDeviceKey, @unchecked Sendable {
    public static let defaultService = "com.exokomodo.vigil.device-key"
    public static let defaultAccount = "ed25519-private-key-v1"

    public let service: String
    public let account: String
    public let accessGroup: String?

    private let lock = NSLock()

    public init(
        service: String = VigilKeychainDeviceKey.defaultService,
        account: String = VigilKeychainDeviceKey.defaultAccount,
        accessGroup: String? = nil
    ) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    /// Construct a Keychain device key configured with `VigilKeychainGroup` from `Bundle.main`.
    public static func fromMainBundle() -> VigilKeychainDeviceKey {
        let group = Bundle.main.object(forInfoDictionaryKey: "VigilKeychainGroup") as? String
        return VigilKeychainDeviceKey(accessGroup: group)
    }

    public func createIfMissing() throws -> String {
        lock.lock()
        defer { lock.unlock() }

        if let existing = try loadKeyLocked() {
            return existing.publicKey.rawRepresentation.vigilBase64URLEncodedString()
        }

        let created = Curve25519.Signing.PrivateKey()
        var query = baseQuery()
        query[kSecValueData as String] = created.rawRepresentation
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VigilKeyError.keychainError(status)
        }
        return created.publicKey.rawRepresentation.vigilBase64URLEncodedString()
    }

    public func sign(_ message: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }

        guard let key = try loadKeyLocked() else {
            throw VigilKeyError.keyMissing
        }
        return try key.signature(for: message)
    }

    public func delete() throws {
        lock.lock()
        defer { lock.unlock() }

        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VigilKeyError.keychainError(status)
        }
    }

    private func loadKeyLocked() throws -> Curve25519.Signing.PrivateKey? {
        var query = baseQuery()
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw VigilKeyError.keychainError(status)
        }
        guard let raw = result as? Data else {
            throw VigilKeyError.invalidKeyData
        }
        do {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
        } catch {
            throw VigilKeyError.invalidKeyData
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
#endif

/// In-memory Ed25519 key backed by CryptoKit, used by SwiftPM unit tests without touching the macOS Keychain.
public final class VigilInMemoryDeviceKey: VigilDeviceKey, @unchecked Sendable {
    private let lock = NSLock()
    private var key: Curve25519.Signing.PrivateKey?
    private var gone = false

    public init(initialKey: Curve25519.Signing.PrivateKey? = nil) {
        self.key = initialKey
    }

    public var isGone: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return gone
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            gone = newValue
        }
    }

    public var publicKeyB64: String? {
        lock.lock()
        defer { lock.unlock() }
        return key?.publicKey.rawRepresentation.vigilBase64URLEncodedString()
    }

    public func createIfMissing() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        if gone {
            throw VigilKeyError.keyMissing
        }
        if let key {
            return key.publicKey.rawRepresentation.vigilBase64URLEncodedString()
        }
        let created = Curve25519.Signing.PrivateKey()
        key = created
        return created.publicKey.rawRepresentation.vigilBase64URLEncodedString()
    }

    public func sign(_ message: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !gone, let key else {
            throw VigilKeyError.keyMissing
        }
        return try key.signature(for: message)
    }

    public func delete() throws {
        lock.lock()
        defer { lock.unlock() }
        key = nil
    }
}
