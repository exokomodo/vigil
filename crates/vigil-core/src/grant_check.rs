//! Whether a device takes a grant that the server handed over, and whether the grant can still be used.

use sha2::{Digest, Sha256};

use crate::crypto::{
    CryptoError, ModeratorPublicKey, SignedEnvelope, VerifiedGrant, hex_encode, verify_grant,
};
use crate::grant_use::{GrantUse, GrantUses, records_use};
use crate::policy::{GrantScope, UnlockGrant};

/// Why a device does not apply a grant.
#[derive(Debug, thiserror::Error)]
pub enum GrantRefusal {
    /// What arrived is not a signed envelope. The text does not say more, because the cause can quote what arrived.
    #[error("not a signed envelope")]
    NotAnEnvelope(serde_json::Error),

    /// The pinned moderator did not sign it.
    #[error(transparent)]
    NotSigned(CryptoError),

    /// The moderator signed it, and this version cannot read it, for example because its scope is new.
    #[error("{source}")]
    Unreadable {
        /// ID in the grant, or nothing if it has none.
        grant_id: String,
        /// What could not be read.
        source: CryptoError,
    },

    /// It would release the device. One signature releases nothing.
    #[error("a release needs the signatures of several key holders")]
    SingleSignatureRelease {
        /// ID of the grant.
        grant_id: String,
    },

    /// The moderator signed it for another device. That is not a sign of tampering.
    #[error("the grant is for another device")]
    AnotherDevice,
}

impl GrantRefusal {
    /// ID of a refused grant that the moderator did sign. `None` if the signature is not known to be good, because
    /// then nothing in the grant is to be read.
    #[must_use]
    pub fn signed_grant_id(&self) -> Option<&str> {
        match self {
            Self::Unreadable { grant_id, .. } | Self::SingleSignatureRelease { grant_id } => {
                Some(grant_id)
            }
            Self::NotAnEnvelope(_) | Self::NotSigned(_) | Self::AnotherDevice => None,
        }
    }

    /// The metadata of the event that reports the refusal of `entry`, or `None` if there is nothing to report.
    ///
    /// The digest of the payload says which text it was, because without a good signature nothing in it can be
    /// believed, not even its ID.
    ///
    /// No event kind names this. `POLICY_ROLLBACK_ATTEMPT` is the closest: rules arrived that the device refused.
    #[must_use]
    pub fn report(&self, entry: &serde_json::Value) -> Option<serde_json::Value> {
        if matches!(self, Self::AnotherDevice) {
            return None;
        }
        let grant_id = self.signed_grant_id();
        let payload_sha256 = payload_sha256_hex(entry);
        Some(serde_json::json!({
            "reason": "grant_not_applied",
            "signed_by_moderator": grant_id.is_some(),
            "grant_id": grant_id,
            "grant_payload_sha256": payload_sha256,
            "error": self.to_string(),
        }))
    }
}

/// Check a grant as the server handed it over: the pinned moderator signed it, for this device, and it is not a
/// release. Whether it is valid now is for [`check_grant_usable`] and the policy evaluator.
///
/// # Errors
///
/// Returns [`GrantRefusal`] if the device must not apply it.
pub fn check_device_grant(
    entry: &serde_json::Value,
    pinned_moderator: &ModeratorPublicKey,
    device_id: &str,
) -> Result<(VerifiedGrant, SignedEnvelope), GrantRefusal> {
    let envelope: SignedEnvelope =
        serde_json::from_value(entry.clone()).map_err(GrantRefusal::NotAnEnvelope)?;
    let verified = match verify_grant(&envelope, pinned_moderator) {
        Ok(verified) => verified,
        // `verify_grant` reads the payload last, so this error means that everything before it was right.
        Err(source @ CryptoError::InvalidPayloadJson(_)) => {
            return Err(GrantRefusal::Unreadable {
                grant_id: grant_id_in(&envelope.payload_jcs),
                source,
            });
        }
        Err(err) => return Err(GrantRefusal::NotSigned(err)),
    };
    if verified.grant.scope == GrantScope::Unenroll {
        return Err(GrantRefusal::SingleSignatureRelease {
            grant_id: verified.grant.grant_id,
        });
    }
    if verified.grant.device_id != device_id {
        return Err(GrantRefusal::AnotherDevice);
    }
    Ok((verified, envelope))
}

/// The digest of the payload that `entry` says it has, whether a signature is good or not.
pub(crate) fn payload_sha256_hex(entry: &serde_json::Value) -> Option<String> {
    let payload = entry.get("payload_jcs")?.as_str()?;
    Some(hex_encode(&Sha256::digest(payload.as_bytes())))
}

fn grant_id_in(signed_payload: &str) -> String {
    serde_json::from_str::<serde_json::Value>(signed_payload)
        .ok()
        .and_then(|payload| Some(payload.get("grant_id")?.as_str()?.to_owned()))
        .unwrap_or_default()
}

/// Why a grant that the device took cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantNotUsable {
    /// It starts later.
    #[error("the grant is not valid before {not_before}")]
    NotYetValid {
        /// Start of its validity (Unix seconds).
        not_before: u64,
    },

    /// It is over.
    #[error("the grant expired at {expires_at}")]
    Expired {
        /// End of its validity (Unix seconds).
        expires_at: u64,
    },

    /// It was for a single use, and that is over.
    #[error("the single use of the grant ended at {ended_at}")]
    AlreadyUsed {
        /// End of the use (Unix seconds).
        ended_at: u64,
    },
}

/// Check that `grant` can be used at `now`, with the uses that the device has begun.
///
/// # Errors
///
/// Returns [`GrantNotUsable`] if it cannot.
pub fn check_grant_usable(
    grant: &UnlockGrant,
    uses: &GrantUses,
    now: u64,
) -> Result<(), GrantNotUsable> {
    if now > grant.expires_at {
        return Err(GrantNotUsable::Expired {
            expires_at: grant.expires_at,
        });
    }
    if records_use(grant)
        && uses.of(grant, now) == GrantUse::Spent
        && let Some(ended_at) = uses.ends_at(&grant.grant_id)
    {
        return Err(GrantNotUsable::AlreadyUsed { ended_at });
    }
    if now < grant.not_before {
        return Err(GrantNotUsable::NotYetValid {
            not_before: grant.not_before,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ModeratorKeypair, sign_grant, sign_policy};
    use crate::grant_use::SINGLE_USE_SECS;
    use crate::jcs::to_canonical_string;
    use crate::profiles::{StarterProfileKind, build_starter_policy};

    const NOW: u64 = 1_797_532_800;

    fn grant(scope: GrantScope) -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_check".to_owned(),
            device_id: "dev_check".to_owned(),
            issued_by_moderator_id: "mod_check".to_owned(),
            scope,
            reason: String::new(),
            not_before: NOW,
            expires_at: NOW + 10 * SINGLE_USE_SECS,
            single_use: true,
        }
    }

    fn site() -> UnlockGrant {
        grant(GrantScope::AllowDomain("docs.example.test".to_owned()))
    }

    fn entry(grant: &UnlockGrant, signer: &ModeratorKeypair) -> serde_json::Value {
        serde_json::json!(sign_grant(grant, signer).expect("sign grant"))
    }

    #[test]
    fn a_grant_needs_the_pinned_moderator_and_this_device() {
        let moderator = ModeratorKeypair::generate();
        let pinned = moderator.public_key();
        let good = entry(&site(), &moderator);
        let (verified, _) = check_device_grant(&good, pinned, "dev_check").expect("accepted");
        assert_eq!(verified.grant, site());

        let other = check_device_grant(&good, pinned, "dev_other").expect_err("another device");
        assert!(matches!(other, GrantRefusal::AnotherDevice));
        assert_eq!(other.report(&good), None);

        let stranger = entry(&site(), &ModeratorKeypair::generate());
        // The key ID is not signed, so it may name the pinned key.
        let mut disguised = stranger.clone();
        disguised["moderator_key_id"] = moderator.key_id().into();
        let mut changed = good.clone();
        changed["payload_jcs"] = to_canonical_string(&UnlockGrant {
            expires_at: u64::from(u32::MAX),
            ..site()
        })
        .expect("canonical")
        .into();
        for refused in [stranger, disguised, changed] {
            let refusal = check_device_grant(&refused, pinned, "dev_check").expect_err("refused");
            assert!(matches!(refusal, GrantRefusal::NotSigned(_)));
            let report = refusal.report(&refused).expect("reported");
            assert_eq!(report["signed_by_moderator"], false);
            assert_eq!(report["grant_id"], serde_json::Value::Null);
            let payload = refused["payload_jcs"].as_str().expect("payload");
            let digest = hex_encode(&Sha256::digest(payload.as_bytes()));
            assert_eq!(report["grant_payload_sha256"], digest);
        }
        let empty = serde_json::json!({});
        let refusal = check_device_grant(&empty, pinned, "dev_check").expect_err("no envelope");
        assert!(matches!(refusal, GrantRefusal::NotAnEnvelope(_)));
        let report = refusal.report(&empty).expect("reported");
        assert_eq!(report["grant_payload_sha256"], serde_json::Value::Null);
    }

    #[test]
    fn a_grant_that_releases_or_cannot_be_read_is_reported_with_its_id() {
        let moderator = ModeratorKeypair::generate();
        let release = entry(&grant(GrantScope::Unenroll), &moderator);
        let refusal = check_device_grant(&release, moderator.public_key(), "dev_check")
            .expect_err("one signature releases nothing");
        assert_eq!(refusal.signed_grant_id(), Some("grt_check"));
        assert_eq!(
            refusal.report(&release).expect("reported")["grant_id"],
            "grt_check"
        );

        let mut unknown = serde_json::json!(site());
        unknown["scope"] = serde_json::json!({ "type": "from_the_future" });
        let payload_jcs = to_canonical_string(&unknown).expect("canonical");
        let signature = crate::crypto::sign_domain_separated(
            crate::crypto::GRANT_DOMAIN_PREFIX,
            &payload_jcs,
            &moderator,
        );
        let envelope = serde_json::json!({
            "payload_jcs": payload_jcs,
            "moderator_key_id": moderator.key_id(),
            "signature_ed25519": signature,
        });
        let refusal = check_device_grant(&envelope, moderator.public_key(), "dev_check")
            .expect_err("a scope this version does not know");
        assert!(matches!(refusal, GrantRefusal::Unreadable { .. }));
        assert_eq!(refusal.signed_grant_id(), Some("grt_check"));
    }

    #[test]
    fn a_signed_policy_is_not_a_grant() {
        let moderator = ModeratorKeypair::generate();
        let policy = build_starter_policy(
            StarterProfileKind::Standard,
            "pol_check",
            "usr_check",
            None,
            NOW,
            60,
        );
        let envelope = serde_json::json!(sign_policy(&policy, &moderator).expect("sign policy"));
        assert!(matches!(
            check_device_grant(&envelope, moderator.public_key(), "dev_check"),
            Err(GrantRefusal::NotSigned(CryptoError::InvalidSignature))
        ));
    }

    #[test]
    fn a_grant_works_only_in_its_window_and_for_one_use() {
        let grant = site();
        let mut uses = GrantUses::default();
        assert_eq!(
            check_grant_usable(&grant, &uses, NOW - 1),
            Err(GrantNotUsable::NotYetValid { not_before: NOW })
        );
        for now in [NOW, grant.expires_at] {
            assert_eq!(check_grant_usable(&grant, &uses, now), Ok(()));
        }
        assert_eq!(
            check_grant_usable(&grant, &uses, grant.expires_at + 1),
            Err(GrantNotUsable::Expired {
                expires_at: grant.expires_at
            })
        );
        uses.begin(&grant, NOW);
        let ended_at = NOW + SINGLE_USE_SECS;
        assert_eq!(check_grant_usable(&grant, &uses, ended_at), Ok(()));
        let refused = Err(GrantNotUsable::AlreadyUsed { ended_at });
        assert_eq!(check_grant_usable(&grant, &uses, ended_at + 1), refused);

        let many = UnlockGrant {
            single_use: false,
            ..grant
        };
        assert_eq!(check_grant_usable(&many, &uses, ended_at + 1), Ok(()));
    }
}
