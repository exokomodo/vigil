//! An Apple device's identity for tests: a P-256 key, a self-signed certificate, and the CMS detached
//! signature that the device puts in `Mdm-Signature`. Shared by the tests that send MDM requests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// Name of the header that carries the signature.
pub const MDM_SIGNATURE: &str = "Mdm-Signature";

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

/// A device identity that signs MDM request bodies.
pub struct MdmSigner {
    key: EcdsaKeyPair,
    rng: SystemRandom,
    name: Vec<u8>,
    serial: Vec<u8>,
    certificate: Vec<u8>,
}

impl MdmSigner {
    /// A new key and certificate.
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .expect("key");
        let name = seq(&[&tlv(
            0x31,
            &seq(&[&tlv(0x06, OID_COMMON_NAME), &tlv(0x0C, b"device")]),
        )]);
        let serial = tlv(0x02, &[0x01]);
        let algorithm = seq(&[&tlv(0x06, OID_ECDSA_SHA256)]);
        let public_key = [&[0][..], key.public_key().as_ref()].concat();
        let spki = seq(&[
            &seq(&[&tlv(0x06, OID_EC_PUBLIC_KEY), &tlv(0x06, OID_P256)]),
            &tlv(0x03, &public_key),
        ]);
        let validity = seq(&[&tlv(0x17, b"260101000000Z"), &tlv(0x17, b"360101000000Z")]);
        let tbs = seq(&[
            &tlv(0xA0, &tlv(0x02, &[0x02])),
            &serial,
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
        Self {
            key,
            rng,
            name,
            serial,
            certificate,
        }
    }

    /// The DER CMS `SignedData` over `body`, with signed attributes.
    pub fn signature_der(&self, body: &[u8]) -> Vec<u8> {
        let body_digest = digest::digest(&digest::SHA256, body);
        let attrs = [
            seq(&[
                &tlv(0x06, OID_CONTENT_TYPE),
                &tlv(0x31, &tlv(0x06, OID_DATA)),
            ]),
            seq(&[
                &tlv(0x06, OID_MESSAGE_DIGEST),
                &tlv(0x31, &tlv(0x04, body_digest.as_ref())),
            ]),
        ]
        .concat();
        let signature = self.key.sign(&self.rng, &tlv(0x31, &attrs)).expect("sign");
        let signer_info = seq(&[
            &tlv(0x02, &[0x01]),
            &seq(&[&self.name, &self.serial]),
            &seq(&[&tlv(0x06, OID_SHA256)]),
            &tlv(0xA0, &attrs),
            &seq(&[&tlv(0x06, OID_ECDSA_SHA256)]),
            &tlv(0x04, signature.as_ref()),
        ]);
        let signed_data = seq(&[
            &tlv(0x02, &[0x01]),
            &tlv(0x31, &seq(&[&tlv(0x06, OID_SHA256)])),
            &seq(&[&tlv(0x06, OID_DATA)]),
            &tlv(0xA0, &self.certificate),
            &tlv(0x31, &signer_info),
        ]);
        seq(&[&tlv(0x06, OID_SIGNED_DATA), &tlv(0xA0, &signed_data)])
    }

    /// The `Mdm-Signature` header value for `body`.
    pub fn sign(&self, body: &[u8]) -> String {
        STANDARD.encode(self.signature_der(body))
    }
}
