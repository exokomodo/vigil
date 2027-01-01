//! Offline break-glass challenge issuance, code redemption, and pause persistence in [`DaemonAgent`].

use vigil_core::{Challenge, GrantScope, OfflineError, UnlockGrant, device_short_id};

use super::{DaemonAgent, DaemonError};
use crate::offline_code::{OfflineAnswer, OfflineCall, OfflineQuestion};

/// Longest pause duration any offline action can open (24 hours).
const MAX_OFFLINE_PAUSE_SECS: u64 = 86_400;

impl DaemonAgent {
    /// Whether the active policy fails closed on clock tampering (default: `true`).
    fn fails_closed_on_clock_tamper(&self) -> bool {
        self.active_policy
            .as_ref()
            .is_none_or(|policy| policy.enforcement.fail_closed_on_clock_tamper)
    }

    /// Return the longest-lived active offline pause grant at the current clock high-water mark, if any.
    pub(super) fn active_offline_pause(&self) -> Option<UnlockGrant> {
        let now = self.clock.high_water_unix_ts();
        self.active_grants
            .iter()
            .filter(|grant| grant.is_offline() && grant.expires_at >= now)
            .max_by_key(|grant| grant.expires_at)
            .cloned()
    }

    /// Restore offline replay floor, rate-limit tries, and any active offline pause from saved state.
    pub(super) fn resume_offline(
        &mut self,
        offline_counter: u32,
        tries: vigil_core::OfflineTries,
        saved_pause: Option<UnlockGrant>,
        health: vigil_core::ClockHealth,
    ) {
        self.offline_counter = offline_counter;
        let verifier = self
            .offline_verifier
            .clone()
            .resuming_after(offline_counter);
        self.offline_verifier = verifier.with_tries(tries);
        self.resume_offline_pause(saved_pause, health.trusted_now());
    }

    /// Restore a persisted offline pause on daemon startup if it belongs to this device, has a bounded
    /// pause scope and duration, and has not expired at `trusted_now`.
    pub(super) fn resume_offline_pause(&mut self, saved: Option<UnlockGrant>, trusted_now: u64) {
        let Some(grant) = saved else {
            return;
        };
        let is_valid = grant.is_offline()
            && grant.device_id == self.device_id
            && matches!(
                grant.scope,
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass
            )
            && grant.expires_at.saturating_sub(grant.not_before) <= MAX_OFFLINE_PAUSE_SECS
            && grant.expires_at >= trusted_now;
        if is_valid {
            self.install_offline_opening(grant);
            self.dns_proxy.update_grants(self.active_grants.clone());
        }
    }

    /// Install an offline pause grant without shortening any longer-lived offline pause already active.
    pub(super) fn install_offline_opening(&mut self, opening: UnlockGrant) {
        let longer_existing = self
            .active_grants
            .iter()
            .filter(|grant| grant.is_offline())
            .max_by_key(|grant| grant.expires_at)
            .is_some_and(|existing| existing.expires_at > opening.expires_at);
        if !longer_existing {
            self.active_grants.retain(|grant| !grant.is_offline());
            self.active_grants.push(opening);
        }
    }

    /// Remove expired offline pause grants at `trusted_now`. Returns whether any were removed.
    pub(super) fn prune_expired_offline_pauses(&mut self, trusted_now: u64) -> bool {
        let before = self.active_grants.len();
        self.active_grants
            .retain(|grant| !grant.is_offline() || grant.expires_at >= trusted_now);
        let removed = self.active_grants.len() != before;
        if removed {
            self.dns_proxy.update_grants(self.active_grants.clone());
        }
        removed
    }

    /// Return the current pending offline challenge, or issue and persist a new one when none is pending
    /// or `issue_new` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the device is released, no counters remain, or state cannot be saved.
    pub fn current_offline_challenge(&mut self, issue_new: bool) -> Result<Challenge, DaemonError> {
        if self.released || self.unenrolled {
            return Err(DaemonError::InvalidState(
                "Vigil has ended on this device".to_owned(),
            ));
        }
        if !issue_new
            && let Some(pending) = self.pending_offline_challenge
            && pending.counter > self.offline_verifier.last_consumed_counter()
        {
            return Ok(pending);
        }
        let generated = Challenge::next(&self.device_id, self.offline_counter)?;
        let challenge = self.offline_verifier.issue_challenge(generated.nonce);
        self.offline_counter = challenge.counter;
        self.try_save(false)?;
        self.pending_offline_challenge = Some(challenge);
        Ok(challenge)
    }

    /// Handle a local `vigil-daemon offline-code` request.
    ///
    /// Returns `true` when filtering or pause state changed (so callers can refresh status snapshots).
    pub fn take_offline_call(
        &mut self,
        call: OfflineCall,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> bool {
        let OfflineCall { question, answer } = call;
        let (reply, changed) = match question {
            OfflineQuestion::Challenge { new } => (
                self.answer_offline_challenge(new, monotonic_secs, wall_unix_ts),
                false,
            ),
            OfflineQuestion::Redeem { code, challenge } => self.answer_offline_redeem(
                &code,
                challenge.as_deref(),
                monotonic_secs,
                wall_unix_ts,
            ),
        };
        let _ = answer.send(reply);
        changed
    }

    fn answer_offline_challenge(
        &mut self,
        issue_new: bool,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> OfflineAnswer {
        if self.released || self.unenrolled {
            return OfflineAnswer::refused("released", "Vigil has ended on this device");
        }
        self.follow_pause(monotonic_secs, wall_unix_ts);
        match self.current_offline_challenge(issue_new) {
            Ok(challenge) => OfflineAnswer::Challenge {
                device_id: self.device_id.clone(),
                challenge: challenge.encode(),
                counter: challenge.counter,
                pause: self.pause,
            },
            Err(DaemonError::Offline(OfflineError::NoCounterLeft)) => OfflineAnswer::refused(
                "no_counter_left",
                "this device cannot issue another offline challenge",
            ),
            Err(DaemonError::State(_)) => OfflineAnswer::refused(
                "save_failed",
                "could not save the offline challenge counter",
            ),
            Err(_) => OfflineAnswer::refused(
                "unavailable",
                "could not issue an offline challenge right now",
            ),
        }
    }

    fn answer_offline_redeem(
        &mut self,
        code: &str,
        explicit_challenge: Option<&str>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> (OfflineAnswer, bool) {
        if self.released || self.unenrolled {
            return (
                OfflineAnswer::refused("released", "Vigil has ended on this device"),
                false,
            );
        }

        let health = self.check_clock(monotonic_secs, wall_unix_ts);
        if health.is_tampered() && self.fails_closed_on_clock_tamper() {
            self.save(false);
            return (
                OfflineAnswer::refused(
                    "clock_tampered",
                    "the system clock is not trusted, so an offline code cannot pause filtering \
                     until the clock is verified with the server",
                ),
                false,
            );
        }

        let target = match self.resolve_offline_challenge(explicit_challenge) {
            Ok(challenge) => challenge,
            Err(refusal) => return (refusal, false),
        };

        let trusted_now = health.trusted_now();
        match self.redeem_offline_code(&target, code, trusted_now, monotonic_secs) {
            Ok(action) => {
                self.follow_pause(monotonic_secs, wall_unix_ts);
                let duration_secs = action.pause().0;
                let paused_until = self
                    .paused_until(trusted_now)
                    .unwrap_or_else(|| trusted_now.saturating_add(duration_secs));
                tracing::info!(
                    action = action.name(),
                    counter = target.counter,
                    paused_until,
                    "offline break-glass code accepted"
                );
                (
                    OfflineAnswer::Accepted {
                        action: action.name().to_owned(),
                        action_code: action.code(),
                        duration_secs,
                        paused_until,
                    },
                    true,
                )
            }
            Err(err) => (self.offline_error_to_answer(&err), false),
        }
    }

    fn resolve_offline_challenge(
        &mut self,
        explicit_challenge: Option<&str>,
    ) -> Result<Challenge, OfflineAnswer> {
        let Some(explicit) = explicit_challenge else {
            return self
                .pending_offline_challenge
                .filter(|c| c.counter > self.offline_verifier.last_consumed_counter())
                .ok_or_else(|| {
                    OfflineAnswer::refused(
                        "no_challenge",
                        "no offline challenge is active; run `vigil-daemon offline-code` first",
                    )
                });
        };

        let parsed = Challenge::parse(explicit).map_err(|_| {
            OfflineAnswer::refused(
                "invalid_challenge",
                "the offline challenge format is invalid",
            )
        })?;
        if parsed.device_short_id != device_short_id(&self.device_id) {
            return Err(OfflineAnswer::refused(
                "other_device",
                "this offline challenge belongs to another device",
            ));
        }
        if parsed.counter <= self.offline_verifier.last_consumed_counter() {
            return Err(OfflineAnswer::refused(
                "replayed",
                "this offline challenge has already been used",
            ));
        }
        if self.pending_offline_challenge != Some(parsed) {
            return Err(OfflineAnswer::refused(
                "expired_challenge",
                "this offline challenge is no longer active; run `vigil-daemon offline-code` to \
                 see the current challenge",
            ));
        }
        Ok(parsed)
    }

    fn offline_error_to_answer(&mut self, err: &DaemonError) -> OfflineAnswer {
        match err {
            DaemonError::Offline(OfflineError::RateLimited { retry_after_secs }) => {
                tracing::warn!(retry_after_secs, "offline code rate limited");
                OfflineAnswer::RateLimited {
                    retry_after_secs: *retry_after_secs,
                }
            }
            DaemonError::Offline(OfflineError::ReplayDetected { .. }) => {
                self.pending_offline_challenge = None;
                OfflineAnswer::refused("replayed", "this offline challenge has already been used")
            }
            DaemonError::Offline(OfflineError::DeviceMismatch) => {
                self.pending_offline_challenge = None;
                OfflineAnswer::refused(
                    "other_device",
                    "this offline challenge belongs to another device",
                )
            }
            DaemonError::Offline(
                OfflineError::InvalidResponseCode
                | OfflineError::InvalidResponseFormat(_)
                | OfflineError::InvalidActionCode(_),
            ) => {
                tracing::warn!("offline code refused: invalid response code");
                OfflineAnswer::refused(
                    "wrong_code",
                    "the offline code is not valid for this challenge",
                )
            }
            DaemonError::State(_) => OfflineAnswer::refused(
                "save_failed",
                "could not save daemon state, so filtering was not paused",
            ),
            _ => OfflineAnswer::refused("unavailable", "the offline code could not be verified"),
        }
    }
}
