//! What `web/tests/sign-holders.test.mjs` checks the page at `/holders-sign` against: changes of the key holders that a
//! device takes over, and the ones that it refuses.

use serde_json::{Value, json};
use vigil_core::{
    CosignedEnvelope, CosignedKind, KeyHolderChange, ModeratorKeypair, ReleaseError,
    ReleaseKeyHolders, moderator_key_text, verify_key_holder_change,
};

const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_laptop";
const KIND: CosignedKind = CosignedKind::KeyHolders;

fn key(byte: u8) -> ModeratorKeypair {
    ModeratorKeypair::from_secret_bytes(&[byte; 32])
}

/// The set that a device has after `version - 1` changes.
fn present(version: u64, threshold: u32, keys: &[&ModeratorKeypair]) -> ReleaseKeyHolders {
    serde_json::from_value(json!({
        "version": version,
        "threshold": threshold,
        "holders": texts(keys),
        "release_not_before": 0,
    }))
    .expect("holders")
}

fn texts(keys: &[&ModeratorKeypair]) -> Vec<String> {
    keys.iter()
        .map(|key| key.public_key().to_base64url())
        .collect()
}

fn change(
    version: u64,
    threshold: u32,
    keys: &[&ModeratorKeypair],
    reason: &str,
) -> KeyHolderChange {
    KeyHolderChange {
        device_id: DEVICE.to_owned(),
        version,
        threshold,
        holders: texts(keys),
        reason: reason.to_owned(),
        // The times that `vigilctl sign-key-holders` gives it, if nothing else is asked for.
        not_before: T0 - 300,
        expires_at: T0 + 3 * 86_400,
    }
}

fn sign_all(change: &KeyHolderChange, signers: &[&ModeratorKeypair]) -> CosignedEnvelope {
    let mut envelope = change.sign(signers[0]).expect("signed");
    for signer in &signers[1..] {
        envelope.add_signature(KIND, signer).expect("cosigned");
    }
    envelope
}

/// A change with the envelope after each signature. The device takes over only the last one.
fn signed(
    holders: &ReleaseKeyHolders,
    change: &KeyHolderChange,
    signers: &[&ModeratorKeypair],
) -> Value {
    let envelopes: Vec<_> = (1..=signers.len())
        .map(|n| sign_all(change, &signers[..n]))
        .collect();
    let (complete, early) = envelopes.split_last().expect("a signature");
    for envelope in early {
        assert!(matches!(
            verify_key_holder_change(envelope, holders, DEVICE, T0),
            Err(ReleaseError::NotEnoughSignatures { .. } | ReleaseError::NewHolderDidNotSign(_))
        ));
    }
    let after = verify_key_holder_change(complete, holders, DEVICE, T0).expect("verified");
    assert_eq!(after.version(), change.version);
    json!({
        "present": holders,
        "threshold": change.threshold,
        "holders": change.holders,
        "reason": change.reason,
        "signers": signers.iter().map(|key| key.key_id()).collect::<Vec<_>>(),
        "envelopes": envelopes,
        // Whether the device then waits before it accepts a release.
        "waits": after.release_not_before() > 0,
    })
}

/// Why vigil-core refuses a change, in a word.
fn refusal(envelope: &CosignedEnvelope, holders: &ReleaseKeyHolders) -> &'static str {
    match verify_key_holder_change(envelope, holders, DEVICE, T0) {
        Err(ReleaseError::DuplicateSigner(_)) => "duplicate_signer",
        Err(ReleaseError::UnknownSigner(_)) => "unknown_signer",
        Err(ReleaseError::DeviceMismatch) => "other_device",
        Err(ReleaseError::VersionMismatch { .. }) => "other_version",
        Err(ReleaseError::OutsideValidity { .. }) => "outside_validity",
        Err(ReleaseError::ValidTooLong) => "valid_too_long",
        Err(ReleaseError::InvalidHolders(_)) => "invalid_holders",
        Err(ReleaseError::NewHolderDidNotSign(_)) => "added_key_did_not_sign",
        Err(ReleaseError::NotEnoughSignatures { .. }) => "not_enough_signatures",
        Err(ReleaseError::Crypto(_)) => "signature_or_text",
        Err(_) => "something_else",
        Ok(_) => "not_refused",
    }
}

fn known_changes() -> Value {
    let [a, b, c, d] = [0x11, 0x22, 0x33, 0x44].map(key);
    let two = present(1, 2, &[&a, &b]);
    let adds = change(2, 2, &[&a, &b, &c], "Kim helps now too");
    let everybody = [&a, &b, &c];

    let varied = |vary: &dyn Fn(&mut KeyHolderChange)| {
        let mut other = adds.clone();
        vary(&mut other);
        sign_all(&other, &everybody)
    };
    let complete = sign_all(&adds, &everybody);
    let mut twice = complete.clone();
    twice.signatures.push(twice.signatures[0].clone());
    let mut reworded = complete.clone();
    reworded.payload_jcs = reworded
        .payload_jcs
        .replace("Kim helps now too", "Kim helps now");
    let mut swapped = complete.clone();
    swapped.signatures[2]
        .signature_ed25519
        .clone_from(&complete.signatures[0].signature_ed25519);
    let mut spaced = complete.clone();
    spaced.payload_jcs.push(' ');
    let refused: Vec<Value> = [
        ("the same key signed twice", twice),
        ("the text was changed after it was signed", reworded),
        ("the signature of the added key is that of another", swapped),
        ("the text is not written as vigil-core writes it", spaced),
        (
            "a key that is in neither set signed too",
            sign_all(&adds, &[&a, &b, &c, &d]),
        ),
        (
            "it is for another device",
            varied(&|c| "dev_phone".clone_into(&mut c.device_id)),
        ),
        ("the version is the present one", varied(&|c| c.version = 1)),
        ("a version is left out", varied(&|c| c.version = 3)),
        ("it has expired", varied(&|c| c.expires_at = T0 - 1)),
        (
            "it is not valid yet",
            varied(&|c| {
                c.not_before = T0 + 3_600;
            }),
        ),
        (
            "it is valid for too long",
            varied(&|c| c.expires_at = c.not_before + 14 * 86_400 + 1),
        ),
        ("one signature would be enough", varied(&|c| c.threshold = 1)),
        (
            "more signatures are needed than there are keys",
            varied(&|c| c.threshold = 4),
        ),
        (
            "a key is in the new set twice",
            varied(&|c| c.holders.push(c.holders[0].clone())),
        ),
        ("the added key did not sign", sign_all(&adds, &[&a, &b])),
        ("one present key holder did not sign", sign_all(&adds, &[&a, &c])),
    ]
    .into_iter()
    .map(|(what, envelope)| {
        json!({ "what": what, "refusal": refusal(&envelope, &two), "envelope": envelope })
    })
    .collect();

    let keys = [&a, &b, &c, &d].map(|key| {
        json!({
            "key_text": *moderator_key_text(key),
            "public_key": key.public_key().to_base64url(),
            "key_id": key.key_id(),
        })
    });
    json!({
        "about": "The changes that the page at /holders-sign signs. The keys are public, so never use them.",
        "now": T0,
        "device_id": DEVICE,
        "user_id": "usr_sam",
        "keys": keys,
        "signed": [
            signed(&two, &adds, &everybody),
            signed(
                &present(7, 2, &[&a, &b, &c]),
                &change(8, 3, &[&a, &c, &d], "Sam's \"old\" ally: \\ <b> \u{f8} \u{1f642}"),
                &[&b, &d, &a],
            ),
            signed(&present(1, 2, &[&a]), &change(2, 2, &[&a, &b], "\u{5b66}\u{6821}"), &[&a, &b]),
        ],
        "refused": refused,
    })
}

#[test]
fn the_page_for_the_key_holders_signs_what_vigil_core_signs() {
    let known = known_changes();
    let refused = known["refused"].as_array().expect("a list");
    assert!(
        refused.iter().all(|case| !["not_refused", "something_else"]
            .contains(&case["refusal"].as_str().expect("text"))),
        "vigil-core takes one of the changes that it should refuse"
    );
    let stored: Value =
        serde_json::from_str(include_str!("../testdata/holders_sign_kat.json")).expect("json");
    assert!(
        known == stored,
        "holders_sign_kat.json should be:\n{known:#}"
    );
}
