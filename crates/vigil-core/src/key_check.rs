//! Key check-ups, in which a moderator proves that they still have their signing key.
//!
//! The server hands out a challenge, and the moderator signs it. The signature has a domain prefix of its
//! own, so it approves nothing: it can never stand for a policy, a grant or a release, and none of those can
//! stand for it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    CryptoError, ModeratorKeypair, ModeratorPublicKey, sign_domain_separated,
    verify_payload_signature,
};
use crate::jcs::{JcsError, to_canonical_string};

/// Domain separation prefix for signed key check-ups.
pub const KEY_CHECK_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:key-check:v1\n";

/// Start of the text form of a challenge.
pub const KEY_CHECK_TEXT_PREFIX: &str = "vigil_key_check_v1_";

/// How long a check-up counts (90 days). After that, the key is overdue for the next one.
pub const KEY_CHECK_INTERVAL_SECS: u64 = 90 * 86_400;

/// Why a key check-up is refused.
#[derive(Debug, thiserror::Error)]
pub enum KeyCheckError {
    /// The text is not a challenge. The text is not repeated, because it could be a key.
    #[error(
        "this is not a key check-up; copy the whole text that starts with {KEY_CHECK_TEXT_PREFIX}"
    )]
    NotAChallenge,

    /// The challenge asks for another key.
    #[error("this check-up is for the key {expected:?}, and this is the key {actual}")]
    AnotherKey {
        /// Identifier of the key in the challenge.
        expected: String,
        /// Identifier of the key that was given.
        actual: String,
    },

    /// The challenge is not valid yet or not any more.
    #[error("this check-up is valid from {issued_at} until {expires_at}, and it is {now}")]
    OutsideValidity {
        /// When the server made the challenge.
        issued_at: u64,
        /// First second at which it is not accepted.
        expires_at: u64,
        /// Time of the check.
        now: u64,
    },

    /// The signature does not fit the challenge and the key.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// What a moderator signs to prove that they have their key. The server accepts each challenge once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCheckChallenge {
    /// Random identifier.
    pub challenge_id: String,
    /// Account of the moderator.
    pub moderator_id: String,
    /// The key to prove.
    pub moderator_key_id: String,
    /// Public key of the server that asks. Another server does not accept the answer.
    pub server_pk_b64: String,
    /// When the server made the challenge (Unix seconds).
    pub issued_at: u64,
    /// First second at which the server no longer accepts it.
    pub expires_at: u64,
}

impl KeyCheckChallenge {
    /// The one-line text that the server hands out and `vigilctl prove-key` takes.
    ///
    /// # Errors
    ///
    /// Returns [`JcsError`] if canonicalization fails.
    pub fn to_text(&self) -> Result<String, JcsError> {
        let payload = URL_SAFE_NO_PAD.encode(to_canonical_string(self)?);
        Ok(format!("{KEY_CHECK_TEXT_PREFIX}{payload}"))
    }

    /// Read the text form.
    ///
    /// # Errors
    ///
    /// Returns [`KeyCheckError::NotAChallenge`] if `text` is anything else.
    pub fn parse(text: &str) -> Result<Self, KeyCheckError> {
        let payload = text
            .trim()
            .strip_prefix(KEY_CHECK_TEXT_PREFIX)
            .and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok())
            .ok_or(KeyCheckError::NotAChallenge)?;
        serde_json::from_slice(&payload).map_err(|_| KeyCheckError::NotAChallenge)
    }

    /// Sign the challenge, if it asks for this key. Whether it is still valid is for the server to say, which
    /// has the clock that counts.
    ///
    /// # Errors
    ///
    /// Returns [`KeyCheckError::AnotherKey`] if the challenge is for another key.
    pub fn sign(&self, keypair: &ModeratorKeypair) -> Result<String, KeyCheckError> {
        self.check_key(keypair.public_key())?;
        let payload = to_canonical_string(self).map_err(CryptoError::from)?;
        Ok(sign_domain_separated(
            KEY_CHECK_DOMAIN_PREFIX,
            &payload,
            keypair,
        ))
    }

    /// Check that the holder of `public_key` signed this challenge, and that it is valid at `now`. Whether
    /// it was used before is for the server to know.
    ///
    /// # Errors
    ///
    /// Returns [`KeyCheckError`] if the challenge is for another key or outside its validity, or if the
    /// signature was made with another key, for another challenge or for another kind of message.
    pub fn verify(
        &self,
        signature_ed25519: &str,
        public_key: &ModeratorPublicKey,
        now: u64,
    ) -> Result<(), KeyCheckError> {
        self.check_key(public_key)?;
        if now < self.issued_at || now >= self.expires_at {
            return Err(KeyCheckError::OutsideValidity {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
                now,
            });
        }
        let payload = to_canonical_string(self).map_err(CryptoError::from)?;
        verify_payload_signature(
            &payload,
            signature_ed25519.trim(),
            KEY_CHECK_DOMAIN_PREFIX,
            public_key,
        )?;
        Ok(())
    }

    fn check_key(&self, key: &ModeratorPublicKey) -> Result<(), KeyCheckError> {
        if self.moderator_key_id != key.key_id() {
            return Err(KeyCheckError::AnotherKey {
                expected: self.moderator_key_id.clone(),
                actual: key.key_id().to_owned(),
            });
        }
        Ok(())
    }
}

/// What the last check-up of a key says about it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCheckState {
    /// The key was never proven, so nobody knows whether its holder has it.
    NeverChecked,
    /// The last proof is too old to rely on.
    Overdue,
    /// The key was proven within [`KEY_CHECK_INTERVAL_SECS`].
    Proven,
}

impl KeyCheckState {
    /// The state at `now` of a key that was last proven at `last_proven_at`. A proof from the future says
    /// that a clock was wrong, so it does not count as recent.
    #[must_use]
    pub fn at(last_proven_at: Option<u64>, now: u64) -> Self {
        let Some(proven_at) = last_proven_at else {
            return Self::NeverChecked;
        };
        match now.checked_sub(proven_at) {
            Some(age) if age < KEY_CHECK_INTERVAL_SECS => Self::Proven,
            _ => Self::Overdue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{GRANT_DOMAIN_PREFIX, POLICY_DOMAIN_PREFIX};
    use crate::release::{KEY_HOLDERS_DOMAIN_PREFIX, RELEASE_DOMAIN_PREFIX};

    const T0: u64 = 1_797_600_000;

    fn challenge(key: &ModeratorPublicKey) -> KeyCheckChallenge {
        KeyCheckChallenge {
            challenge_id: "kch_1".to_owned(),
            moderator_id: "mod_ally".to_owned(),
            moderator_key_id: key.key_id().to_owned(),
            server_pk_b64: "c2VydmVy".to_owned(),
            issued_at: T0,
            expires_at: T0 + 3_600,
        }
    }

    #[test]
    fn a_challenge_survives_its_text_form_and_the_signature_verifies() {
        let keypair = ModeratorKeypair::generate();
        let asked = challenge(keypair.public_key());
        let text = asked.to_text().expect("text");
        let read = KeyCheckChallenge::parse(&format!(" {text}\n")).expect("parse");
        assert_eq!(read, asked);
        let signature = read.sign(&keypair).expect("sign");
        asked
            .verify(&format!("{signature}\n"), keypair.public_key(), T0 + 3_599)
            .expect("verify");
    }

    #[test]
    fn the_signed_message_is_the_documented_one() {
        let keypair = ModeratorKeypair::generate();
        let asked = challenge(keypair.public_key());
        let payload = format!(
            r#"{{"challenge_id":"kch_1","expires_at":1797603600,"issued_at":1797600000,"moderator_id":"mod_ally","moderator_key_id":"{}","server_pk_b64":"c2VydmVy"}}"#,
            keypair.key_id()
        );
        let signature =
            sign_domain_separated(b"exokomodo-vigil:key-check:v1\n", &payload, &keypair);
        asked
            .verify(&signature, keypair.public_key(), T0)
            .expect("verify");
    }

    #[test]
    fn other_text_is_not_a_challenge() {
        let keypair = ModeratorKeypair::generate();
        let text = challenge(keypair.public_key()).to_text().expect("text");
        let with = |json: &str| format!("{KEY_CHECK_TEXT_PREFIX}{}", URL_SAFE_NO_PAD.encode(json));
        for other in [
            String::new(),
            KEY_CHECK_TEXT_PREFIX.to_owned(),
            text[..text.len() - 6].to_owned(),
            text.replace("key_check", "recovery"),
            with("{}"),
            with(r#"{"release_id":"rel_1"}"#),
            crate::key_text::moderator_key_text(&keypair).to_string(),
        ] {
            let refused = KeyCheckChallenge::parse(&other).expect_err("refused");
            assert!(matches!(refused, KeyCheckError::NotAChallenge));
        }
    }

    #[test]
    fn a_change_of_any_field_voids_the_signature() {
        let keypair = ModeratorKeypair::generate();
        let asked = challenge(keypair.public_key());
        let signature = asked.sign(&keypair).expect("sign");
        let changes: [fn(&mut KeyCheckChallenge); 5] = [
            |c| c.challenge_id.push('2'),
            |c| c.moderator_id.push('2'),
            |c| c.server_pk_b64.push('2'),
            |c| c.issued_at -= 1,
            |c| c.expires_at += 1,
        ];
        for change in changes {
            let mut other = asked.clone();
            change(&mut other);
            assert!(matches!(
                other.verify(&signature, keypair.public_key(), T0),
                Err(KeyCheckError::Crypto(CryptoError::InvalidSignature))
            ));
        }
    }

    #[test]
    fn another_key_neither_signs_nor_verifies() {
        let [keypair, other] = [(); 2].map(|()| ModeratorKeypair::generate());
        let asked = challenge(keypair.public_key());
        assert!(matches!(
            asked.sign(&other),
            Err(KeyCheckError::AnotherKey { .. })
        ));
        let signature = asked.sign(&keypair).expect("sign");
        assert!(matches!(
            asked.verify(&signature, other.public_key(), T0),
            Err(KeyCheckError::AnotherKey { .. })
        ));
        let payload = to_canonical_string(&asked).expect("payload");
        let forged = sign_domain_separated(KEY_CHECK_DOMAIN_PREFIX, &payload, &other);
        for signature in [forged.as_str(), "", "not base64!", "AAAA"] {
            assert!(matches!(
                asked.verify(signature, keypair.public_key(), T0),
                Err(KeyCheckError::Crypto(_))
            ));
        }
    }

    #[test]
    fn a_challenge_counts_only_within_its_time() {
        let keypair = ModeratorKeypair::generate();
        let asked = challenge(keypair.public_key());
        let signature = asked.sign(&keypair).expect("sign");
        for now in [T0 - 1, T0 + 3_600, u64::MAX] {
            assert!(matches!(
                asked.verify(&signature, keypair.public_key(), now),
                Err(KeyCheckError::OutsideValidity { .. })
            ));
        }
    }

    #[test]
    fn domain_separation_prevents_cross_type_replay() {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        let asked = challenge(key);
        let payload = to_canonical_string(&asked).expect("payload");
        let signature = asked.sign(&keypair).expect("sign");
        for prefix in [
            POLICY_DOMAIN_PREFIX,
            GRANT_DOMAIN_PREFIX,
            RELEASE_DOMAIN_PREFIX,
            KEY_HOLDERS_DOMAIN_PREFIX,
        ] {
            assert!(verify_payload_signature(&payload, &signature, prefix, key).is_err());
            let other = sign_domain_separated(prefix, &payload, &keypair);
            assert!(asked.verify(&other, key, T0).is_err());
        }
    }

    #[test]
    fn only_a_recent_proof_counts() {
        use KeyCheckState::{NeverChecked, Overdue, Proven};
        for (last_proven_at, state) in [
            (None, NeverChecked),
            (Some(T0), Proven),
            (Some(T0 + 1 - KEY_CHECK_INTERVAL_SECS), Proven),
            (Some(T0 - KEY_CHECK_INTERVAL_SECS), Overdue),
            (Some(0), Overdue),
            (Some(T0 + 1), Overdue),
        ] {
            assert_eq!(
                KeyCheckState::at(last_proven_at, T0),
                state,
                "{last_proven_at:?}"
            );
        }
    }
}
