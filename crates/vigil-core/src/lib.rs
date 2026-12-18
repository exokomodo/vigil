//! Core cryptographic, policy evaluation, offline challenge-response, and
//! clock-tamper verification primitives for Vigil.

pub mod clock;
pub mod crypto;
pub mod jcs;
pub mod offline;
pub mod policy;

pub use clock::{ClockGuard, ClockHealth, ClockTamperReason, DEFAULT_MAX_WALL_DRIFT_SECS};
pub use crypto::{
    CryptoError, GRANT_DOMAIN_PREFIX, ModeratorKeypair, ModeratorPublicKey, POLICY_DOMAIN_PREFIX,
    PolicyRollbackError, PolicyVersionGuard, SignedEnvelope, VerifiedGrant, VerifiedPolicy,
    sign_grant, sign_policy, verify_grant, verify_policy,
};
pub use jcs::{
    JcsError, canonicalize_json_str, canonicalize_value, to_canonical_bytes, to_canonical_string,
};
pub use offline::{
    Challenge, DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR, OFFLINE_DOMAIN, OfflineAction, OfflineError,
    OfflineSecret, OfflineVerifier, RATE_LIMIT_WINDOW_SECS, compute_response_code,
    derive_offline_secret,
};
pub use policy::{
    AntiBypassConfig, AppSchedule, AppsConfig, CategoriesConfig, Decision, DecisionReason,
    DomainsConfig, EnforcementConfig, GrantScope, KeywordsConfig, LocalAiConfig, LocalTimeContext,
    PolicyBundle, PolicyEvaluator, PolicyLayer, ProtectionTier, SafeSearchConfig, SafeSearchLevel,
    UnlockGrant, Weekday, merge_policy_layers, normalize_domain,
};
