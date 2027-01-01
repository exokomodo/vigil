// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Offline break-glass codes for Apple clients, delegating all challenge generation,
// rate limiting, HMAC verification, replay protection, and pause timing to `vigil-ffi`.
//
// What an offline code opens is NOT a grant and is never placed among signed grants.
// Heartbeats, events (`OFFLINE_UNLOCK_USED`), and journal entries continue throughout.

import Foundation

/// Outcome of verifying an offline break-glass code through `vigil-ffi`.
public enum VigilOfflineCodeResult: Equatable, Sendable {
    /// The code was verified, `OFFLINE_UNLOCK_USED` was queued on disk, and the pause is active.
    case accepted(leftSecs: UInt64)
    /// Too many failed tries in the last hour. No code may be checked for `waitSecs` seconds.
    case rateLimited(waitSecs: UInt64)
    /// Nothing was opened. `code` is from `vigil-ffi` (such as `"wrong_code"`, `"used_up"`,
    /// `"other_device"`, `"start_unknown"`, `"no_try_begun"`, `"unreadable"`), or
    /// `"clock_tampered"`, `"not_enrolled"`, `"no_challenge"`, or `nil` on an unexpected error.
    case refused(code: String?)
}

/// Snapshot of offline-code state for the iOS UI.
public struct VigilOfflineCodeState: Equatable, Sendable {
    /// Current Crockford Base32 challenge formatted in groups of four, or `nil` if unavailable.
    public let challenge: String?
    /// Remaining seconds of an active offline pause, or `nil` if none is running.
    public let activeLeftSecs: UInt64?

    public init(challenge: String?, activeLeftSecs: UInt64?) {
        self.challenge = challenge
        self.activeLeftSecs = activeLeftSecs
    }
}

extension VigilDeviceClient {
    static let offlineCodesStateKey = "offline_codes"
    private static let offlineIssuedKey = "issued_counter"
    private static let offlineConsumedKey = "consumed_counter"
    private static let offlineChallengeKey = "challenge"
    private static let offlineTriesKey = "tries"
    private static let offlineOpeningKey = "opening"
    private static let offlineUnusableCodes: Set<String> = ["used_up", "other_device", "unreadable"]

    /// Current offline-code challenge and active pause countdown (if any).
    public func offlineCodeState() -> VigilOfflineCodeState {
        stateLock.lock()
        defer { stateLock.unlock() }
        let challenge = offlineChallengeLocked(issueNew: false)
        let left = savedState.flatMap { offlineOpeningLeftSecsLocked(state: $0) }
        return VigilOfflineCodeState(challenge: challenge, activeLeftSecs: left)
    }

    /// Return the persisted offline challenge, or issue and persist a new one when none exists
    /// or `issueNew` is `true`. Returns `nil` when not enrolled, released, or storage fails.
    public func offlineChallenge(issueNew: Bool = false) -> String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return offlineChallengeLocked(issueNew: issueNew)
    }

    /// Verify a moderator's offline response code against the persisted challenge via `vigil-ffi`.
    ///
    /// Persists the rate-limit attempt BEFORE checking the code, refuses when clock tampering is
    /// detected or boot identity is unknown, queues `OFFLINE_UNLOCK_USED` on disk BEFORE activating
    /// the pause, and never logs the code or challenge.
    public func redeemOfflineCode(_ code: String) -> VigilOfflineCodeResult {
        stateLock.lock()
        defer { stateLock.unlock() }

        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        guard let state = savedState,
              !(VigilFFI.jsonBool(state["ended"]) ?? false),
              !released
        else {
            return .refused(code: "not_enrolled")
        }
        guard let deviceID = VigilFFI.jsonString(state["device_id"]),
              let offlineSecretB64 = VigilFFI.jsonString(state["offline_secret_b64"])
        else {
            return .refused(code: nil)
        }

        if let clockStatus = policyStore.peekClockStatus(), clockStatus.clockTampered {
            return .refused(code: "clock_tampered")
        }

        let kept = (state[Self.offlineCodesStateKey] as? [String: Any]) ?? [:]
        guard let challenge = VigilFFI.jsonString(kept[Self.offlineChallengeKey]),
              !challenge.isEmpty
        else {
            return .refused(code: "no_challenge")
        }

        let sinceBoot = currentSinceBoot()

        // 1. Count and persist the attempt BEFORE verifying the code.
        let beginReq: [String: Any] = [
            Self.offlineTriesKey: (kept[Self.offlineTriesKey] as? [Any]) ?? [],
            "since_boot": sinceBoot,
        ]
        let begun: [String: Any]
        do {
            let raw = try ffi.beginOfflineTry(requestJSON: try VigilFFI.encodeJSON(beginReq))
            begun = try VigilFFI.dataOf(raw)
        } catch let refusal as VigilFFIRefusal {
            log("an offline code try could not begin: \(refusal.code ?? "refused")")
            return .refused(code: refusal.code)
        } catch {
            log("an offline code try could not begin: \(String(describing: type(of: error)))")
            return .refused(code: nil)
        }

        if let waitSecs = VigilFFI.jsonUInt64(begun["wait_secs"]) {
            return .rateLimited(waitSecs: waitSecs)
        }
        guard let updatedTries = begun[Self.offlineTriesKey] as? [Any] else {
            return .refused(code: nil)
        }

        var afterTry = kept
        afterTry[Self.offlineTriesKey] = updatedTries
        do {
            try changeLocked { current in
                var next = current
                next[Self.offlineCodesStateKey] = afterTry
                return next
            }
        } catch {
            log("offline code try could not be saved: \(String(describing: type(of: error)))")
            return .refused(code: nil)
        }

        // 2. Verify the code in Rust (`vigil_ffi_redeem_offline_code`).
        var redeemReq: [String: Any] = [
            "device_id": deviceID,
            "offline_secret_b64": offlineSecretB64,
            "challenge": challenge,
            "code": code,
            Self.offlineConsumedKey: VigilFFI.jsonUInt64(afterTry[Self.offlineConsumedKey]) ?? 0,
            Self.offlineTriesKey: updatedTries,
            "since_boot": sinceBoot,
        ]
        if let activeOpening = validatedOfflineOpeningLocked(state: savedState ?? state, sinceBoot: sinceBoot) {
            redeemReq[Self.offlineOpeningKey] = activeOpening
        }

        let redeemed: [String: Any]
        do {
            let raw = try ffi.redeemOfflineCode(requestJSON: try VigilFFI.encodeJSON(redeemReq))
            redeemed = try VigilFFI.dataOf(raw)
        } catch let refusal as VigilFFIRefusal {
            log("an offline code opened nothing: \(refusal.code ?? "refused")")
            if let refusalCode = refusal.code, Self.offlineUnusableCodes.contains(refusalCode) {
                forgetOfflineChallengeLocked()
            }
            return .refused(code: refusal.code)
        } catch {
            log("an offline code opened nothing: \(String(describing: type(of: error)))")
            return .refused(code: nil)
        }

        guard let consumedCounter = VigilFFI.jsonUInt64(redeemed[Self.offlineConsumedKey]),
              let nextTries = redeemed[Self.offlineTriesKey] as? [Any],
              let opening = redeemed[Self.offlineOpeningKey] as? [String: Any],
              let tamperKind = VigilFFI.jsonString(redeemed["tamper_kind"]),
              let tamperSeverity = VigilFFI.jsonString(redeemed["tamper_severity"]),
              let tamperMetadata = redeemed["tamper_metadata"] as? [String: Any],
              let metadataJSON = try? VigilFFI.encodeJSON(tamperMetadata)
        else {
            return .refused(code: nil)
        }

        // 3. Queue `OFFLINE_UNLOCK_USED` on disk BEFORE activating the pause.
        let queued = events.add(
            kind: tamperKind,
            severity: tamperSeverity,
            detail: "A code from the ally was used on this device",
            metadataJSON: metadataJSON
        )
        guard queued else {
            return .refused(code: nil)
        }

        // 4. Persist consumed counter, cleared challenge, tries, and opening (which updates `policyStore`).
        var updatedOffline = afterTry
        updatedOffline.removeValue(forKey: Self.offlineChallengeKey)
        updatedOffline[Self.offlineConsumedKey] = consumedCounter
        updatedOffline[Self.offlineTriesKey] = nextTries
        updatedOffline[Self.offlineOpeningKey] = opening

        do {
            try changeLocked { current in
                var next = current
                next[Self.offlineCodesStateKey] = updatedOffline
                return next
            }
        } catch {
            log("offline opening could not be saved: \(String(describing: type(of: error)))")
            return .refused(code: nil)
        }

        let leftSecs = showOfflineOpeningLeftSecs(opening: opening, sinceBoot: sinceBoot) ?? 0
        return .accepted(leftSecs: leftSecs)
    }

    /// Remaining seconds of an active offline pause, or `nil` if none is running or readable.
    public func offlineOpeningLeftSecs() -> UInt64? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        guard let state = savedState,
              !(VigilFFI.jsonBool(state["ended"]) ?? false),
              !released
        else {
            return nil
        }
        return offlineOpeningLeftSecsLocked(state: state)
    }

    // MARK: - Internal helpers (caller holds `stateLock`)

    private func offlineChallengeLocked(issueNew: Bool) -> String? {
        if savedState == nil {
            _ = try? resumeStoredLocked()
        }
        guard let state = savedState,
              !(VigilFFI.jsonBool(state["ended"]) ?? false),
              !released,
              let deviceID = VigilFFI.jsonString(state["device_id"])
        else {
            return nil
        }
        let kept = (state[Self.offlineCodesStateKey] as? [String: Any]) ?? [:]
        if !issueNew,
           let existing = VigilFFI.jsonString(kept[Self.offlineChallengeKey]),
           !existing.isEmpty
        {
            return existing
        }

        let req: [String: Any] = [
            "device_id": deviceID,
            "last_issued_counter": VigilFFI.jsonUInt64(kept[Self.offlineIssuedKey]) ?? 0,
        ]
        do {
            let raw = try ffi.issueOfflineChallenge(requestJSON: try VigilFFI.encodeJSON(req))
            let issued = try VigilFFI.dataOf(raw)
            guard let challenge = VigilFFI.jsonString(issued["challenge"]),
                  let issuedCounter = VigilFFI.jsonUInt64(issued["issued_counter"])
            else {
                return nil
            }
            var nextKept = kept
            nextKept[Self.offlineIssuedKey] = issuedCounter
            nextKept[Self.offlineChallengeKey] = challenge
            // Save on disk BEFORE returning the challenge so no counter is ever shown twice.
            try changeLocked { current in
                var next = current
                next[Self.offlineCodesStateKey] = nextKept
                return next
            }
            return challenge
        } catch {
            log("no challenge for an offline code: \(String(describing: type(of: error)))")
            return nil
        }
    }

    private func forgetOfflineChallengeLocked() {
        guard let state = savedState else { return }
        var kept = (state[Self.offlineCodesStateKey] as? [String: Any]) ?? [:]
        kept.removeValue(forKey: Self.offlineChallengeKey)
        try? changeLocked { current in
            var next = current
            next[Self.offlineCodesStateKey] = kept
            return next
        }
    }

    func offlineOpeningLeftSecsLocked(state: [String: Any]) -> UInt64? {
        guard !(VigilFFI.jsonBool(state["ended"]) ?? false), !released else { return nil }
        guard let kept = state[Self.offlineCodesStateKey] as? [String: Any],
              let opening = kept[Self.offlineOpeningKey] as? [String: Any]
        else {
            return nil
        }
        return showOfflineOpeningLeftSecs(opening: opening, sinceBoot: currentSinceBoot())
    }

    private func validatedOfflineOpeningLocked(
        state: [String: Any],
        sinceBoot: [String: Any]
    ) -> [String: Any]? {
        guard let kept = state[Self.offlineCodesStateKey] as? [String: Any],
              let opening = kept[Self.offlineOpeningKey] as? [String: Any],
              showOfflineOpeningLeftSecs(opening: opening, sinceBoot: sinceBoot) != nil
        else {
            return nil
        }
        return opening
    }

    private func showOfflineOpeningLeftSecs(
        opening: [String: Any],
        sinceBoot: [String: Any]
    ) -> UInt64? {
        let req: [String: Any] = [
            "offline_opening": [
                Self.offlineOpeningKey: opening,
                "since_boot": sinceBoot,
            ],
        ]
        guard let reqJSON = try? VigilFFI.encodeJSON(req),
              let raw = try? ffi.showOfflineOpening(requestJSON: reqJSON),
              let data = try? VigilFFI.dataOf(raw)
        else {
            return nil
        }
        return VigilFFI.jsonUInt64(data["left_secs"])
    }

    private func currentSinceBoot() -> [String: Any] {
        let mono = facts.monotonicSecs()
        let boot = mono == 0 ? "" : facts.bootID()
        return [
            "boot": boot,
            "secs": mono,
        ]
    }
}
