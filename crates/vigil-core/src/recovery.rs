//! Challenges with which a moderator who forgot their password proves that they have their signing key.
//!
//! The signature has a domain prefix of its own, so it can never stand for a policy, a grant or a
//! release, and none of those can stand for it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    CryptoError, ModeratorKeypair, ModeratorPublicKey, sign_domain_separated,
    verify_payload_signature,
};
use crate::jcs::{JcsError, to_canonical_string};

/// Domain separation prefix for signed recovery challenges.
pub const RECOVERY_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:recovery:v1\n";

/// Start of the text form of a challenge.
pub const RECOVERY_CHALLENGE_TEXT_PREFIX: &str = "vigil_recovery_v1_";

/// Longest email address in a challenge, in bytes.
pub const MAX_RECOVERY_EMAIL_LEN: usize = 320;

/// Why the text of a recovery challenge cannot be used. Messages never repeat the text.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// The text is not a recovery challenge.
    #[error(
        "this is not a recovery challenge; copy the whole text that starts with {RECOVERY_CHALLENGE_TEXT_PREFIX}"
    )]
    NotAChallenge,

    /// The signature does not fit the challenge and the key.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A one-time challenge from the server. What it holds is shown to the moderator before they sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryChallenge {
    /// Random, and made in a way that lets the server recognize its own challenges.
    pub challenge_id: String,
    /// Email address of the account to recover.
    pub email: String,
    /// When the server made the challenge (Unix seconds).
    pub issued_at: u64,
    /// First second at which the server no longer accepts it.
    pub expires_at: u64,
}

impl RecoveryChallenge {
    /// The one-line text that the server hands out and `vigilctl sign-recovery` takes.
    ///
    /// # Errors
    ///
    /// Returns [`JcsError`] if canonicalization fails.
    pub fn to_text(&self) -> Result<String, JcsError> {
        let payload = URL_SAFE_NO_PAD.encode(to_canonical_string(self)?);
        Ok(format!("{RECOVERY_CHALLENGE_TEXT_PREFIX}{payload}"))
    }

    /// Read the text form.
    ///
    /// # Errors
    ///
    /// Returns [`RecoveryError::NotAChallenge`] if `text` is anything else.
    pub fn parse(text: &str) -> Result<Self, RecoveryError> {
        let payload = text
            .trim()
            .strip_prefix(RECOVERY_CHALLENGE_TEXT_PREFIX)
            .and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok())
            .ok_or(RecoveryError::NotAChallenge)?;
        serde_json::from_slice(&payload).map_err(|_| RecoveryError::NotAChallenge)
    }

    /// Sign the challenge with the key of the account.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if canonicalization fails.
    pub fn sign(&self, keypair: &ModeratorKeypair) -> Result<String, CryptoError> {
        let payload = to_canonical_string(self)?;
        Ok(sign_domain_separated(
            RECOVERY_DOMAIN_PREFIX,
            &payload,
            keypair,
        ))
    }

    /// Check that the holder of `public_key` signed this challenge. Whether it is still valid, and whether
    /// it was used before, is for the server to check.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if the signature is malformed or was made with another key, for another
    /// challenge or for another kind of message.
    pub fn verify(
        &self,
        signature_ed25519: &str,
        public_key: &ModeratorPublicKey,
    ) -> Result<(), CryptoError> {
        let payload = to_canonical_string(self)?;
        verify_payload_signature(
            &payload,
            signature_ed25519.trim(),
            RECOVERY_DOMAIN_PREFIX,
            public_key,
        )
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{GRANT_DOMAIN_PREFIX, POLICY_DOMAIN_PREFIX};
    use crate::release::{KEY_HOLDERS_DOMAIN_PREFIX, RELEASE_DOMAIN_PREFIX};

    fn challenge() -> RecoveryChallenge {
        RecoveryChallenge {
            challenge_id: "Y2hhbGxlbmdl".to_owned(),
            email: "ally@example.test".to_owned(),
            issued_at: 1_797_600_000,
            expires_at: 1_797_600_600,
        }
    }

    #[test]
    fn a_challenge_survives_its_text_form_and_the_signature_verifies() {
        let keypair = ModeratorKeypair::generate();
        let text = challenge().to_text().expect("text");
        let read = RecoveryChallenge::parse(&format!(" {text}\n")).expect("parse");
        assert_eq!(read, challenge());
        let signature = read.sign(&keypair).expect("sign");
        challenge()
            .verify(&signature, keypair.public_key())
            .expect("verify");
    }

    #[test]
    fn known_answer_text_and_signature() {
        let keypair = ModeratorKeypair::from_secret_bytes(&[7; 32]);
        assert_eq!(
            challenge().to_text().expect("text"),
            "vigil_recovery_v1_eyJjaGFsbGVuZ2VfaWQiOiJZMmhoYkd4bGJtZGwiLCJlbWFpbCI6ImFsbHlAZXhhbXBsZS50ZXN0IiwiZXhwaXJlc19hdCI6MTc5NzYwMDYwMCwiaXNzdWVkX2F0IjoxNzk3NjAwMDAwfQ"
        );
        assert_eq!(
            challenge().sign(&keypair).expect("sign"),
            "KyXOuejmAIzJ7lvcLWfsHiHWU7RLS9PzSzKrzle1T497lBmK6Px4_ih8dQVUSe0fQ-ZLmPt5WStMuestohwZBA"
        );
    }

    #[test]
    fn a_changed_challenge_or_another_key_is_refused() {
        let keypair = ModeratorKeypair::generate();
        let signature = challenge().sign(&keypair).expect("sign");
        let changes: [fn(&mut RecoveryChallenge); 4] = [
            |c| c.challenge_id.push('A'),
            |c| c.email = "other@example.test".to_owned(),
            |c| c.issued_at += 1,
            |c| c.expires_at += 1,
        ];
        for change in changes {
            let mut altered = challenge();
            change(&mut altered);
            assert!(altered.verify(&signature, keypair.public_key()).is_err());
        }
        let other = ModeratorKeypair::generate();
        assert!(challenge().verify(&signature, other.public_key()).is_err());
        assert!(challenge().verify("", keypair.public_key()).is_err());
    }

    #[test]
    fn no_signature_of_another_kind_of_message_is_accepted_or_the_other_way_round() {
        let keypair = ModeratorKeypair::generate();
        let payload = to_canonical_string(&challenge()).expect("payload");
        let recovery = challenge().sign(&keypair).expect("sign");
        for prefix in [
            POLICY_DOMAIN_PREFIX,
            GRANT_DOMAIN_PREFIX,
            RELEASE_DOMAIN_PREFIX,
            KEY_HOLDERS_DOMAIN_PREFIX,
        ] {
            let other = sign_domain_separated(prefix, &payload, &keypair);
            assert!(challenge().verify(&other, keypair.public_key()).is_err());
            let key = keypair.public_key();
            assert!(verify_payload_signature(&payload, &recovery, prefix, key).is_err());
        }
    }

    #[test]
    fn text_that_is_not_a_challenge_is_refused_without_being_repeated() {
        let json = URL_SAFE_NO_PAD.encode("{\"email\":\"ally@example.test\"}");
        for text in [
            String::new(),
            "not-a-challenge".to_owned(),
            RECOVERY_CHALLENGE_TEXT_PREFIX.to_owned(),
            format!("{RECOVERY_CHALLENGE_TEXT_PREFIX}***"),
            format!("{RECOVERY_CHALLENGE_TEXT_PREFIX}{json}"),
        ] {
            let error = RecoveryChallenge::parse(&text).expect_err("not a challenge");
            assert!(text.len() < 8 || !error.to_string().contains(&json));
        }
    }
}
