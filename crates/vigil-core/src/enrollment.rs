//! What a device sends to enroll, and what it checks in the server's answer before it pins anything.

use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, ModeratorPublicKey, SignedEnvelope};
use crate::offline::{OfflineError, OfflineSecret};
use crate::policy::{PolicyBundle, ProtectionTier};
use crate::protocol::{DevicePublicKey, ServerPublicKey, verify_server_time};
use crate::release::ReleaseKeyHolders;

/// Why a device does not enroll.
#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    /// The moderator that the device pins could not take part in its release.
    #[error("the pinned moderator is not among the release key holders")]
    ModeratorNotAHolder,

    /// A key is not valid, the server answered for another moderator, or it did not sign its time for this
    /// device.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// The secret for offline codes cannot be read.
    #[error(transparent)]
    Offline(#[from] OfflineError),
}

/// Check that the moderator whose key the device pins is one of its release key holders. This has to come before
/// the enrollment token is used up.
///
/// # Errors
///
/// Returns [`EnrollmentError::ModeratorNotAHolder`] if it is not.
pub fn check_release_holders(
    holders: &ReleaseKeyHolders,
    pinned_moderator: &ModeratorPublicKey,
) -> Result<(), EnrollmentError> {
    if holders.keys().contains(pinned_moderator) {
        Ok(())
    } else {
        Err(EnrollmentError::ModeratorNotAHolder)
    }
}

/// Body of `POST /api/v1/enroll`. Not `Debug`, so that the token cannot be printed.
#[derive(Clone, Serialize)]
pub struct EnrollmentRequest {
    enrollment_token: String,
    device_name: String,
    platform: String,
    device_pk_b64: String,
    protection_tier: ProtectionTier,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    enforces_unlisted_sites: bool,
}

impl EnrollmentRequest {
    /// A request for the device that holds the private key of `device_key`.
    #[must_use]
    pub fn new(
        enrollment_token: String,
        device_name: String,
        platform: String,
        device_key: &DevicePublicKey,
        protection_tier: ProtectionTier,
    ) -> Self {
        Self {
            enrollment_token,
            device_name,
            platform,
            device_pk_b64: device_key.to_base64url(),
            protection_tier,
            enforces_unlisted_sites: false,
        }
    }

    /// Say that this device enforces `unlisted_sites`. The server then lets it enroll while the rules have that
    /// section, so only a client that applies such rules may say it.
    #[must_use]
    pub const fn enforcing_unlisted_sites(mut self) -> Self {
        self.enforces_unlisted_sites = true;
        self
    }
}

/// The server's answer, as received. Not `Debug`, so that the offline secret cannot be printed.
#[derive(Clone, Deserialize)]
pub struct EnrollmentAnswer {
    device_id: String,
    user_id: String,
    moderator_pk_b64: String,
    server_pk_b64: String,
    offline_secret_b64: String,
    initial_policy: Option<SignedEnvelope>,
    server_unix_ts: u64,
    server_time_sig_ed25519: String,
}

/// What an enrolled device has to save. The token is used up, so it saves this before it does anything else.
#[derive(Clone)]
pub struct Enrollment {
    /// Device ID that the server assigned.
    pub device_id: String,
    /// The user the device belongs to.
    pub user_id: String,
    /// The key that signs the server's time from now on.
    pub server_key: ServerPublicKey,
    /// Secret for offline codes.
    pub offline_secret: OfflineSecret,
    /// The first policy, if there is one. **It is not verified yet.** It goes through
    /// [`crate::PolicyVersionGuard::verify_and_apply`] like every later one.
    pub initial_policy: Option<SignedEnvelope>,
    /// The time that the server signed for this device.
    pub server_unix_ts: u64,
}

impl EnrollmentAnswer {
    /// Check that the server answered for the moderator whose key the device was given by another route, and that
    /// it signed its time for this device ID with the key that it names.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError`] if one of them is not so, or a key or the secret cannot be read. The device
    /// must then pin and save nothing.
    pub fn verify(
        self,
        pinned_moderator: &ModeratorPublicKey,
    ) -> Result<Enrollment, EnrollmentError> {
        let moderator = ModeratorPublicKey::from_base64url(&self.moderator_pk_b64)?;
        if moderator != *pinned_moderator {
            return Err(EnrollmentError::Crypto(CryptoError::KeyIdMismatch {
                envelope_key_id: moderator.key_id().to_owned(),
                expected_key_id: pinned_moderator.key_id().to_owned(),
            }));
        }
        let server_key = ServerPublicKey::from_base64url(&self.server_pk_b64)?;
        // Only to check the signature of the time, which covers this number. Nothing is applied from it.
        let initial_version = self
            .initial_policy
            .as_ref()
            .and_then(|policy| serde_json::from_str::<PolicyBundle>(&policy.payload_jcs).ok())
            .map_or(0, |policy| policy.policy_version);
        verify_server_time(
            &server_key,
            &self.device_id,
            self.server_unix_ts,
            initial_version,
            &self.server_time_sig_ed25519,
        )?;
        Ok(Enrollment {
            offline_secret: OfflineSecret::parse_encoded(&self.offline_secret_b64)?,
            device_id: self.device_id,
            user_id: self.user_id,
            server_key,
            initial_policy: self.initial_policy,
            server_unix_ts: self.server_unix_ts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ModeratorKeypair;
    use crate::protocol::DeviceKeypair;
    use crate::protocol::{ServerKeypair, sign_server_time};

    const NOW: u64 = 1_797_532_800;

    fn answer(
        moderator: &ModeratorKeypair,
        named_server: &ServerKeypair,
        signer: &ServerKeypair,
        signed_for: &str,
        signed_version: u64,
    ) -> EnrollmentAnswer {
        EnrollmentAnswer {
            device_id: "dev_enroll".to_owned(),
            user_id: "usr_enroll".to_owned(),
            moderator_pk_b64: moderator.public_key().to_base64url(),
            server_pk_b64: named_server.public_key().to_base64url(),
            offline_secret_b64: OfflineSecret::from_bytes([7; 32]).to_base64url(),
            initial_policy: None,
            server_unix_ts: NOW,
            server_time_sig_ed25519: sign_server_time(signer, signed_for, NOW, signed_version),
        }
    }

    #[test]
    fn a_request_claims_to_enforce_unlisted_sites_only_if_the_client_says_so() {
        let request = EnrollmentRequest::new(
            String::new(),
            "laptop".to_owned(),
            "linux".to_owned(),
            DeviceKeypair::generate().public_key(),
            ProtectionTier::default(),
        );
        let claim = |request: EnrollmentRequest| {
            let sent = serde_json::to_value(request).expect("json");
            sent.get("enforces_unlisted_sites").cloned()
        };
        assert_eq!(claim(request.clone()), None);
        assert_eq!(claim(request.enforcing_unlisted_sites()), Some(true.into()));
    }

    #[test]
    fn an_answer_is_accepted_only_for_the_pinned_moderator_and_this_device() {
        let moderator = ModeratorKeypair::generate();
        let other_moderator = ModeratorKeypair::generate();
        let server = ServerKeypair::generate();
        let other_server = ServerKeypair::generate();
        let pinned = moderator.public_key();

        let accepted = answer(&moderator, &server, &server, "dev_enroll", 0).verify(pinned);
        let Ok(enrolled) = accepted else {
            panic!("a good answer was refused");
        };
        assert_eq!(enrolled.device_id, "dev_enroll");
        assert_eq!(&enrolled.server_key, server.public_key());

        let refused = answer(&other_moderator, &server, &server, "dev_enroll", 0).verify(pinned);
        assert!(matches!(
            refused.err(),
            Some(EnrollmentError::Crypto(CryptoError::KeyIdMismatch { .. }))
        ));
        for refused in [
            answer(&moderator, &server, &other_server, "dev_enroll", 0),
            answer(&moderator, &server, &server, "dev_other", 0),
            answer(&moderator, &server, &server, "dev_enroll", 4),
        ] {
            assert!(matches!(
                refused.verify(pinned).err(),
                Some(EnrollmentError::Crypto(CryptoError::InvalidSignature))
            ));
        }
        let mut no_secret = answer(&moderator, &server, &server, "dev_enroll", 0);
        no_secret.offline_secret_b64.clear();
        assert!(matches!(
            no_secret.verify(pinned).err(),
            Some(EnrollmentError::Offline(_))
        ));
    }

    #[test]
    fn the_pinned_moderator_has_to_be_a_release_key_holder() {
        let pinned = ModeratorKeypair::generate().public_key().clone();
        let holders = ReleaseKeyHolders::from_single_key(pinned.clone());
        assert!(check_release_holders(&holders, &pinned).is_ok());
        let other = ModeratorKeypair::generate();
        assert!(matches!(
            check_release_holders(&holders, other.public_key()),
            Err(EnrollmentError::ModeratorNotAHolder)
        ));
    }
}
