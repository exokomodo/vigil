// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Parses enrollment payloads from QR codes, console links (`vigil://enroll?...`),
// or console settings text (`setup.vigil`). Performs no cryptographic validation;
// all key and release-holder checks run in Rust via `vigil-ffi`.

import Foundation

public enum VigilEnrollmentParseError: Error, LocalizedError, Equatable, Sendable {
    case emptyInput
    case unrecognizedFormat
    case missingField(String)
    case invalidServerURL
    case insecureServerURL
    case malformedValue(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "Paste an enrollment link, QR payload, or settings text from the console."
        case .unrecognizedFormat:
            return "Could not read enrollment settings from that input."
        case .missingField(let name):
            return "Missing required enrollment field: \(name)."
        case .invalidServerURL:
            return "The server address is not a valid URL."
        case .insecureServerURL:
            return "Only HTTPS server addresses are allowed (HTTP is permitted on loopback only)."
        case .malformedValue(let name):
            return "The enrollment field \(name) is not in a valid format."
        }
    }
}

/// Parsed enrollment parameters ready to hand to `VigilFFI` (`validateModeratorKey` + `prepareEnrollment`).
public struct VigilEnrollmentConfig: Equatable, Sendable {
    public static let defaultReleaseThreshold = 2
    public static let defaultExpectedTier = "TIER_1_STANDARD"

    public let serverURL: String
    public let enrollmentToken: String
    public let moderatorPkB64: String
    /// Additional release holder public keys beyond the moderator.
    public let releaseHolders: [String]
    /// Number of release holders required to co-sign a release (checked by Rust).
    public let releaseThreshold: Int
    public let deviceName: String?
    public let expectedTier: String
    /// Display-only label for the moderator; nothing security-relevant depends on it.
    public let moderatorName: String

    public init(
        serverURL: String,
        enrollmentToken: String,
        moderatorPkB64: String,
        releaseHolders: [String] = [],
        releaseThreshold: Int = VigilEnrollmentConfig.defaultReleaseThreshold,
        deviceName: String? = nil,
        expectedTier: String = VigilEnrollmentConfig.defaultExpectedTier,
        moderatorName: String = ""
    ) {
        self.serverURL = serverURL
        self.enrollmentToken = enrollmentToken
        self.moderatorPkB64 = moderatorPkB64
        self.releaseHolders = releaseHolders
        self.releaseThreshold = releaseThreshold
        self.deviceName = deviceName
        self.expectedTier = expectedTier
        self.moderatorName = moderatorName
    }

    /// All release holder keys to pin (moderator first, followed by additional holders). Rust validates them.
    public var holderKeys: [String] {
        [moderatorPkB64] + releaseHolders
    }

    /// Whether two configs pin the exact same server and key holders.
    public func pinsTheSameAs(_ other: VigilEnrollmentConfig) -> Bool {
        serverURL == other.serverURL
            && holderKeys == other.holderKeys
            && releaseThreshold == other.releaseThreshold
    }

    /// Parse an enrollment link (`vigil://enroll?...`, `https://...?...`), JSON QR payload,
    /// or console `setup.vigil` (`KEY=VALUE`) block.
    public static func parse(_ rawInput: String) throws -> VigilEnrollmentConfig {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VigilEnrollmentParseError.emptyInput
        }
        if trimmed.hasPrefix("{") {
            return try parseJSON(trimmed)
        }
        let lower = trimmed.lowercased()
        let isSingleLine = !trimmed.contains("\n") && !trimmed.contains("\r")
        if isSingleLine && (lower.hasPrefix("vigil://") || lower.hasPrefix("https://") || lower.hasPrefix("http://")) {
            return try parseURL(trimmed)
        }
        if trimmed.contains("=") {
            return try parseKeyValueLines(trimmed)
        }
        throw VigilEnrollmentParseError.unrecognizedFormat
    }

    private static func parseURL(_ text: String) throws -> VigilEnrollmentConfig {
        guard let components = URLComponents(string: text) else {
            throw VigilEnrollmentParseError.unrecognizedFormat
        }
        var params: [String: String] = [:]
        for item in components.queryItems ?? [] {
            if let value = item.value {
                params[item.name.lowercased()] = value
            }
        }
        if params.isEmpty, let fragment = components.fragment, !fragment.isEmpty {
            var fragComponents = URLComponents()
            fragComponents.percentEncodedQuery = fragment
            for item in fragComponents.queryItems ?? [] {
                if let value = item.value {
                    params[item.name.lowercased()] = value
                }
            }
        }

        let explicitServer = firstNonEmpty(params, keys: ["server", "server_url", "vigil_server_url"])
        let rawServer: String
        if let explicitServer {
            rawServer = explicitServer
        } else if let scheme = components.scheme?.lowercased(),
                  scheme == "https" || scheme == "http",
                  let host = components.host, !host.isEmpty
        {
            rawServer = originString(scheme: scheme, host: host, port: components.port)
        } else {
            throw VigilEnrollmentParseError.missingField("server_url")
        }

        return try buildConfig(
            rawServerURL: rawServer,
            token: firstNonEmpty(params, keys: ["token", "enrollment_token", "vigil_enrollment_token"]),
            moderatorPk: firstNonEmpty(
                params,
                keys: ["moderator_pk", "moderator_pk_b64", "vigil_moderator_pk", "vigil_moderator_pk_b64"]
            ),
            rawHolders: firstNonEmpty(params, keys: ["holders", "release_holders", "vigil_release_holders"]),
            rawThreshold: firstNonEmpty(params, keys: ["threshold", "release_threshold", "vigil_release_threshold"]),
            deviceName: firstNonEmpty(params, keys: ["device_name", "vigil_device_name"]),
            expectedTier: firstNonEmpty(params, keys: ["expected_tier", "vigil_expected_tier"]),
            moderatorName: firstNonEmpty(params, keys: ["moderator_name", "vigil_moderator_name"])
        )
    }

    private static func parseJSON(_ text: String) throws -> VigilEnrollmentConfig {
        guard let data = text.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            throw VigilEnrollmentParseError.unrecognizedFormat
        }
        let source: [String: Any]
        if let nested = root["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"] as? [String: Any] {
            source = nested
        } else {
            source = root
        }
        var lowerMap: [String: Any] = [:]
        for (key, value) in source {
            lowerMap[key.lowercased()] = value
        }

        let holdersValue = lowerMap["release_holders"]
            ?? lowerMap["vigil_release_holders"]
            ?? lowerMap["holders"]
        let holdersString: String?
        if let arr = holdersValue as? [String] {
            holdersString = arr.joined(separator: ",")
        } else if let str = holdersValue as? String {
            holdersString = str
        } else {
            holdersString = nil
        }

        let thresholdValue = lowerMap["release_threshold"]
            ?? lowerMap["vigil_release_threshold"]
            ?? lowerMap["threshold"]
        let thresholdString: String?
        if let str = thresholdValue as? String {
            thresholdString = str
        } else if let intVal = VigilFFI.jsonInt(thresholdValue) {
            thresholdString = String(intVal)
        } else {
            thresholdString = nil
        }

        return try buildConfig(
            rawServerURL: firstString(lowerMap, keys: ["server_url", "vigil_server_url", "server"]),
            token: firstString(lowerMap, keys: ["enrollment_token", "vigil_enrollment_token", "token"]),
            moderatorPk: firstString(
                lowerMap,
                keys: ["moderator_pk_b64", "vigil_moderator_pk_b64", "moderator_pk", "vigil_moderator_pk"]
            ),
            rawHolders: holdersString,
            rawThreshold: thresholdString,
            deviceName: firstString(lowerMap, keys: ["device_name", "vigil_device_name"]),
            expectedTier: firstString(lowerMap, keys: ["expected_tier", "vigil_expected_tier"]),
            moderatorName: firstString(lowerMap, keys: ["moderator_name", "vigil_moderator_name"])
        )
    }

    private static func parseKeyValueLines(_ text: String) throws -> VigilEnrollmentConfig {
        var values: [String: String] = [:]
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard let eq = line.firstIndex(of: "=") else {
                throw VigilEnrollmentParseError.unrecognizedFormat
            }
            let key = String(line[..<eq]).trimmingCharacters(in: .whitespaces).uppercased()
            let rawValue = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            let unquoted = try unquoteSettingValue(rawValue, field: key)
            if values[key] != nil {
                throw VigilEnrollmentParseError.malformedValue(key)
            }
            values[key] = unquoted
        }
        return try buildConfig(
            rawServerURL: values["VIGIL_SERVER_URL"],
            token: values["VIGIL_ENROLLMENT_TOKEN"],
            moderatorPk: values["VIGIL_MODERATOR_PK"] ?? values["VIGIL_MODERATOR_PK_B64"],
            rawHolders: values["VIGIL_RELEASE_HOLDERS"],
            rawThreshold: values["VIGIL_RELEASE_THRESHOLD"],
            deviceName: values["VIGIL_DEVICE_NAME"],
            expectedTier: values["VIGIL_EXPECTED_TIER"],
            moderatorName: values["VIGIL_MODERATOR_NAME"]
        )
    }

    private static func buildConfig(
        rawServerURL: String?,
        token: String?,
        moderatorPk: String?,
        rawHolders: String?,
        rawThreshold: String?,
        deviceName: String?,
        expectedTier: String?,
        moderatorName: String?
    ) throws -> VigilEnrollmentConfig {
        guard let rawServerURL, !rawServerURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VigilEnrollmentParseError.missingField("server_url")
        }
        let serverURL = try normalizeServerURL(rawServerURL)

        let cleanToken = token?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !cleanToken.isEmpty else {
            throw VigilEnrollmentParseError.missingField("enrollment_token")
        }

        let cleanModPk = moderatorPk?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !cleanModPk.isEmpty else {
            throw VigilEnrollmentParseError.missingField("moderator_pk_b64")
        }

        let holders = (rawHolders ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        // A non-numeric explicit threshold becomes 0, which Rust refuses.
        let threshold: Int
        if let rawThreshold = rawThreshold?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawThreshold.isEmpty
        {
            threshold = Int(rawThreshold) ?? 0
        } else {
            threshold = defaultReleaseThreshold
        }

        let cleanDeviceName = deviceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalDeviceName = (cleanDeviceName?.isEmpty == false) ? cleanDeviceName : nil
        let cleanTier = expectedTier?.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalTier = (cleanTier?.isEmpty == false) ? cleanTier! : defaultExpectedTier
        let finalModName = moderatorName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        return VigilEnrollmentConfig(
            serverURL: serverURL,
            enrollmentToken: cleanToken,
            moderatorPkB64: cleanModPk,
            releaseHolders: holders,
            releaseThreshold: threshold,
            deviceName: finalDeviceName,
            expectedTier: finalTier,
            moderatorName: finalModName
        )
    }

    public static func normalizeServerURL(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty
        else {
            throw VigilEnrollmentParseError.invalidServerURL
        }
        guard components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/"
        else {
            throw VigilEnrollmentParseError.invalidServerURL
        }
        let lowerHost = host.lowercased()
        let isLoopback = lowerHost == "127.0.0.1"
            || lowerHost == "localhost"
            || lowerHost == "::1"
            || lowerHost == "[::1]"
        if scheme == "http" && !isLoopback {
            throw VigilEnrollmentParseError.insecureServerURL
        }
        guard scheme == "https" || scheme == "http" else {
            throw VigilEnrollmentParseError.invalidServerURL
        }
        return originString(scheme: scheme, host: host, port: components.port)
    }

    private static func originString(scheme: String, host: String, port: Int?) -> String {
        let formattedHost = (host.contains(":") && !host.hasPrefix("[")) ? "[\(host)]" : host
        if let port {
            return "\(scheme)://\(formattedHost):\(port)"
        }
        return "\(scheme)://\(formattedHost)"
    }

    private static func unquoteSettingValue(_ raw: String, field: String) throws -> String {
        guard raw.hasPrefix("\"") else {
            return raw
        }
        guard raw.count >= 2, raw.hasSuffix("\"") else {
            throw VigilEnrollmentParseError.malformedValue(field)
        }
        let inner = raw.dropFirst().dropLast()
        var out = ""
        var index = inner.startIndex
        while index < inner.endIndex {
            let ch = inner[index]
            if ch == "\\" {
                let next = inner.index(after: index)
                guard next < inner.endIndex else {
                    throw VigilEnrollmentParseError.malformedValue(field)
                }
                let escaped = inner[next]
                guard escaped == "\"" || escaped == "\\" || escaped == "$" || escaped == "`" else {
                    throw VigilEnrollmentParseError.malformedValue(field)
                }
                out.append(escaped)
                index = inner.index(after: next)
            } else {
                out.append(ch)
                index = inner.index(after: index)
            }
        }
        return out
    }

    private static func firstNonEmpty(_ dict: [String: String], keys: [String]) -> String? {
        for key in keys {
            if let value = dict[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                return value
            }
        }
        return nil
    }

    private static func firstString(_ dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = dict[key] as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    return trimmed
                }
            }
        }
        return nil
    }
}
