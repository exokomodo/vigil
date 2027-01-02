//! A stand-in for an Apple MDM push certificate: a P-256 key and a self-signed certificate whose subject has the
//! topic in its `UID`, as Apple's have, both as PEM.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_USER_ID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(u8::try_from(len).expect("short"));
    } else {
        let bytes = u16::try_from(len).expect("under 64 KiB").to_be_bytes();
        out.extend([0x82, bytes[0], bytes[1]]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// A push certificate and its key.
pub struct PushCertificateFiles {
    /// The certificate, as PEM.
    pub certificate_pem: String,
    /// Its PKCS #8 key, as PEM.
    pub key_pem: String,
}

/// A certificate for `topic` that ends at `not_after`, a `GeneralizedTime` such as `20280101000000Z`. Without a
/// topic, the subject has a common name only.
pub fn push_certificate(topic: Option<&str>, not_after: &str) -> PushCertificateFiles {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("key");
    let mut attributes = vec![tlv(
        0x31,
        &seq(&[&tlv(0x06, OID_COMMON_NAME), &tlv(0x0C, b"APSP:test")]),
    )];
    if let Some(topic) = topic {
        attributes.push(tlv(
            0x31,
            &seq(&[&tlv(0x06, OID_USER_ID), &tlv(0x0C, topic.as_bytes())]),
        ));
    }
    let name = tlv(0x30, &attributes.concat());
    let algorithm = seq(&[&tlv(0x06, OID_ECDSA_SHA256)]);
    let public_key = [&[0][..], key.public_key().as_ref()].concat();
    let spki = seq(&[
        &seq(&[&tlv(0x06, OID_EC_PUBLIC_KEY), &tlv(0x06, OID_P256)]),
        &tlv(0x03, &public_key),
    ]);
    let validity = seq(&[
        &tlv(0x17, b"260101000000Z"),
        &tlv(0x18, not_after.as_bytes()),
    ]);
    let tbs = seq(&[
        &tlv(0xA0, &tlv(0x02, &[0x02])),
        &tlv(0x02, &[0x01]),
        &algorithm,
        &name,
        &validity,
        &name,
        &spki,
    ]);
    let signature = key.sign(&rng, &tbs).expect("sign");
    let certificate = seq(&[
        &tbs,
        &algorithm,
        &tlv(0x03, &[&[0][..], signature.as_ref()].concat()),
    ]);
    PushCertificateFiles {
        certificate_pem: pem("CERTIFICATE", &certificate),
        key_pem: pem("PRIVATE KEY", pkcs8.as_ref()),
    }
}
