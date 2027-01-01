// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import FamilyControls
import Foundation
import NetworkExtension
import Security
import VigilAppleShims

/// One thing that the app has read, in words. What could not be read is "Unknown", and never looks healthy.
struct Reading: Identifiable {
    let name: String
    let value: String

    var id: String { name }

    static func all(policyVersion: UInt64? = nil) async -> [Reading] {
        [
            Reading(name: "Rule checker", value: ruleChecker(policyVersion: policyVersion)),
            Reading(name: "Storage shared with the extensions", value: sharedStorage()),
            Reading(name: "Keychain shared with the extensions", value: sharedKeychain()),
            Reading(name: "Packet tunnel", value: await packetTunnel()),
            Reading(name: "Content filter", value: await contentFilter()),
        ]
    }

    static func screenTime(_ status: AuthorizationStatus) -> Reading {
        let value = switch status {
        case .notDetermined: "Not allowed: nobody was asked"
        case .denied: "Not allowed"
        case .approved: "Allowed, but not used yet"
        default: "Unknown"
        }
        return Reading(name: "Screen Time access", value: value)
    }

    /// Ask Rust about a key that cannot be valid. The refusal shows that the library is linked and answers.
    private static func ruleChecker(policyVersion: UInt64?) -> String {
        do {
            _ = try VigilFFI.shared.validateModeratorKey("")
            return "Wrong answer"
        } catch VigilFFIError.coreRejected {
            if let policyVersion {
                return "Answers, policy v\(policyVersion)"
            }
            return "Answers, but has no rules"
        } catch {
            return "No answer"
        }
    }

    private static func sharedStorage() -> String {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "VigilAppGroup") as? String,
              FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) != nil
        else {
            return "Not reachable"
        }
        return "Reachable"
    }

    private static func sharedKeychain() -> String {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "VigilKeychainGroup") as? String else {
            return "Unknown"
        }
        let status = SecItemCopyMatching(
            [kSecClass: kSecClassGenericPassword, kSecAttrAccessGroup: group] as CFDictionary, nil
        )
        return switch status {
        case errSecItemNotFound: "Reachable, and empty"
        case errSecSuccess: "Reachable"
        default: "Unknown (error \(status))"
        }
    }

    private static func packetTunnel() async -> String {
        guard let tunnels = try? await NETunnelProviderManager.loadAllFromPreferences() else {
            return "Unknown"
        }
        return tunnels.isEmpty ? "Not set up" : "Set up"
    }

    private static func contentFilter() async -> String {
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
        } catch {
            return "Unknown"
        }
        return manager.isEnabled ? "Switched on" : "Not switched on"
    }
}
