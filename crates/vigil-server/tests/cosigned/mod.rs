//! Releases signed by several key holders, and devices that report which key holders they pinned.

#![allow(dead_code)]

use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, CosignedKind, KeyHolderChange, MIN_RELEASE_THRESHOLD, ModeratorKeypair,
    ReleaseGrant, ReleaseKeyHolders,
};
use vigil_server::db::{Database, DbError, QuorumApprovalRecord, QuorumRequestRecord};

/// The set that a device pins at enrollment.
pub fn holders(keys: &[&ModeratorKeypair], threshold: u32) -> ReleaseKeyHolders {
    let keys = keys.iter().map(|k| k.public_key().clone()).collect();
    ReleaseKeyHolders::at_enrollment(keys, threshold).expect("key holders")
}

/// Store `holders` as if the device had reported them.
pub fn report_holders(db: &Database, device: &str, holders: &ReleaseKeyHolders, now: u64) {
    db.in_transaction(|tx| {
        tx.record_reported_holders(device, holders, now)?;
        Ok::<_, DbError>(())
    })
    .expect("report key holders");
}

/// A release under the first version of the key holders.
pub fn release(device: &str, window: (u64, u64)) -> ReleaseGrant {
    ReleaseGrant {
        release_id: format!("rel_{}", Uuid::new_v4().simple()),
        device_id: device.to_owned(),
        holders_version: 1,
        threshold: MIN_RELEASE_THRESHOLD,
        reason: "test".to_owned(),
        not_before: window.0,
        expires_at: window.1,
    }
}

/// The second version of the key holders.
pub fn change(
    device: &str,
    keys: &[&ModeratorKeypair],
    threshold: u32,
    window: (u64, u64),
) -> KeyHolderChange {
    KeyHolderChange {
        device_id: device.to_owned(),
        version: 2,
        threshold,
        holders: keys.iter().map(|k| k.public_key().to_base64url()).collect(),
        reason: "test".to_owned(),
        not_before: window.0,
        expires_at: window.1,
    }
}

/// `release` with the signature of every one of `keys`.
pub fn sign_all(release: &ReleaseGrant, keys: &[&ModeratorKeypair]) -> CosignedEnvelope {
    let mut envelope = release.sign(keys[0]).expect("sign");
    for key in &keys[1..] {
        envelope
            .add_signature(CosignedKind::Release, key)
            .expect("sign");
    }
    envelope
}

/// A request in which each of `signers` signed `release`. Returns its ID, which follows from the release.
pub fn store_release(
    db: &Database,
    user: &str,
    release: &ReleaseGrant,
    signers: &[(&str, &ModeratorKeypair)],
    status: &str,
    now: u64,
) -> String {
    let id = format!("qrm_{}", release.release_id);
    db.create_quorum_request(&QuorumRequestRecord {
        id: id.clone(),
        device_id: release.device_id.clone(),
        user_id: user.to_owned(),
        action: "unenroll".to_owned(),
        reason: release.reason.clone(),
        requested_by: signers[0].0.to_owned(),
        required_approvals: release.threshold,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: now,
        expires_at: now + 86_400,
        resolved_at: None,
    })
    .expect("request");
    for (moderator, key) in signers {
        let envelope = release.sign(key).expect("sign");
        db.add_quorum_approval(&QuorumApprovalRecord {
            quorum_id: id.clone(),
            moderator_id: (*moderator).to_owned(),
            moderator_key_id: key.key_id().to_owned(),
            grant_payload_jcs: Some(envelope.payload_jcs),
            signature_b64: Some(envelope.signatures[0].signature_ed25519.clone()),
            approved_at: now,
        })
        .expect("signature");
    }
    if status != "pending" {
        db.resolve_quorum_request(&id, status, None, now)
            .expect("resolve");
    }
    id
}

/// The moderators that [`approve_release`] adds.
pub const SIGNERS: [&str; 2] = ["mod_signer_1", "mod_signer_2"];

/// Register two moderators for `user`, whose keys `device` pinned.
pub fn add_signers(db: &Database, user: &str, device: &str, now: u64) -> [ModeratorKeypair; 2] {
    let keys = SIGNERS.map(|id| {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        let password = uuid::Uuid::new_v4().to_string();
        db.create_moderator(
            id,
            id,
            id,
            &password,
            &key.to_base64url(),
            key.key_id(),
            now,
        )
        .expect("moderator");
        db.assign_moderator(id, user, "quorum_cosigner", now)
            .expect("assign");
        keypair
    });
    report_holders(db, device, &holders(&[&keys[0], &keys[1]], 2), now);
    keys
}

/// Store `release` as signed by two moderators whom the device trusts.
pub fn approve_release(db: &Database, user: &str, release: &ReleaseGrant, now: u64) {
    let keys = add_signers(db, user, &release.device_id, now);
    let signers = [(SIGNERS[0], &keys[0]), (SIGNERS[1], &keys[1])];
    store_release(db, user, release, &signers, "approved", now);
}
