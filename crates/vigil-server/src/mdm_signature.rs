//! Verification of the `Mdm-Signature` header that an Apple device sends with each check-in and connect
//! request when its profile sets `SignMessage`.
//!
//! The header holds a base64 CMS `SignedData` (RFC 5652) with detached content: the raw request body. It
//! carries the device's identity certificate, and the signature is checked against the key in that
//! certificate. Nothing here decides whether the certificate is the right one. The caller pins the
//! fingerprint that [`verify_mdm_signature`] returns to the enrollment secret.
//!
//! Only the parts of CMS that Apple devices send are read: one signer, identified by issuer and serial
//! number, with RSA PKCS #1 v1.5 or ECDSA (P-256, P-384) and SHA-256, SHA-384 or SHA-512. Anything else is
//! refused. The outer layers may use BER indefinite lengths, as Apple's encoder does.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

/// Name of the HTTP header that carries the signature.
pub const MDM_SIGNATURE_HEADER: &str = "mdm-signature";

/// Why an `Mdm-Signature` was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MdmSignatureError {
    /// The request has no `Mdm-Signature` header.
    #[error("missing Mdm-Signature header")]
    Missing,
    /// The header is not a CMS signature in a form this server reads.
    #[error("Mdm-Signature is not a readable CMS signature")]
    Malformed,
    /// The signature uses an algorithm or key this server does not accept.
    #[error("Mdm-Signature uses an unsupported algorithm")]
    Unsupported,
    /// The signature does not match the body or the certificate's key.
    #[error("Mdm-Signature does not match the request")]
    Invalid,
}

impl MdmSignatureError {
    /// The reason recorded in an `MDM_REQUEST_REFUSED` audit entry.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "signature_missing",
            Self::Malformed | Self::Unsupported | Self::Invalid => "signature_invalid",
        }
    }
}

pub(crate) const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;
pub(crate) const TAG_CONTEXT_0: u8 = 0xA0;
const TAG_CONTEXT_1: u8 = 0xA1;

const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

/// Deepest nesting of indefinite-length values that is followed, so that a crafted header cannot exhaust
/// the stack.
const MAX_DEPTH: u8 = 16;

/// Verify `header`, the value of `Mdm-Signature`, as a signature over `body`.
///
/// Returns the SHA-256 fingerprint of the signer's certificate, in lowercase hexadecimal.
///
/// # Errors
///
/// Returns [`MdmSignatureError`] if the header is absent, unreadable, uses an unsupported algorithm, or does
/// not verify.
pub fn verify_mdm_signature(
    header: Option<&[u8]>,
    body: &[u8],
) -> Result<String, MdmSignatureError> {
    let header = header.ok_or(MdmSignatureError::Missing)?;
    let compact: Vec<u8> = header
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(MdmSignatureError::Missing);
    }
    let der = STANDARD
        .decode(compact)
        .map_err(|_| MdmSignatureError::Malformed)?;
    let signed = parse_signed_data(&der)?;
    let certificate = signed
        .certificates
        .into_iter()
        .find(|cert| cert.issuer == signed.signer.issuer && cert.serial == signed.signer.serial)
        .ok_or(MdmSignatureError::Malformed)?;

    let hash = Hash::from_oid(signed.signer.digest_algorithm)?;
    let message: Vec<u8> = match signed.signer.signed_attrs {
        Some(attrs) => {
            check_signed_attributes(attrs, &digest::digest(hash.digest(), body))?;
            // The signature covers the attributes encoded as a SET, not with the implicit [0] tag.
            let mut encoded = attrs.raw.to_vec();
            encoded[0] = TAG_SET;
            encoded
        }
        None => body.to_vec(),
    };
    let algorithm =
        verification_algorithm(&certificate.key, signed.signer.signature_algorithm, hash)?;
    UnparsedPublicKey::new(algorithm, certificate.key.bytes)
        .verify(&message, signed.signer.signature)
        .map_err(|_| MdmSignatureError::Invalid)?;

    let fingerprint = digest::digest(&digest::SHA256, certificate.raw);
    Ok(fingerprint
        .as_ref()
        .iter()
        .fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        }))
}

struct SignedData<'a> {
    certificates: Vec<Certificate<'a>>,
    signer: SignerInfo<'a>,
}

struct SignerInfo<'a> {
    issuer: &'a [u8],
    serial: &'a [u8],
    digest_algorithm: &'a [u8],
    signed_attrs: Option<Tlv<'a>>,
    signature_algorithm: &'a [u8],
    signature: &'a [u8],
}

struct Certificate<'a> {
    raw: &'a [u8],
    issuer: &'a [u8],
    serial: &'a [u8],
    key: PublicKey<'a>,
}

struct PublicKey<'a> {
    kind: KeyKind,
    bytes: &'a [u8],
}

#[derive(Clone, Copy)]
enum KeyKind {
    Rsa,
    P256,
    P384,
}

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: &[u8]) -> Result<Self, MdmSignatureError> {
        match oid {
            OID_SHA256 => Ok(Self::Sha256),
            OID_SHA384 => Ok(Self::Sha384),
            OID_SHA512 => Ok(Self::Sha512),
            _ => Err(MdmSignatureError::Unsupported),
        }
    }

    const fn digest(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        }
    }
}

fn parse_signed_data(der: &[u8]) -> Result<SignedData<'_>, MdmSignatureError> {
    let mut top = Der::new(der, 0);
    let content_info = top.expect(TAG_SEQUENCE)?;
    top.finish()?;
    let mut content_info = content_info.children()?;
    if content_info.expect(TAG_OID)?.value != OID_SIGNED_DATA {
        return Err(MdmSignatureError::Malformed);
    }
    let mut explicit = content_info.expect(TAG_CONTEXT_0)?.children()?;
    let mut signed_data = explicit.expect(TAG_SEQUENCE)?.children()?;
    signed_data.expect(TAG_INTEGER)?;
    signed_data.expect(TAG_SET)?;
    signed_data.expect(TAG_SEQUENCE)?;
    let certificate_set = signed_data
        .optional(TAG_CONTEXT_0)?
        .ok_or(MdmSignatureError::Malformed)?;
    signed_data.optional(TAG_CONTEXT_1)?;
    let mut signer_infos = signed_data.expect(TAG_SET)?.children()?;
    let signer = signer_infos.expect(TAG_SEQUENCE)?;
    // Apple devices sign with one identity. More than one signer is not something to guess about.
    signer_infos.finish()?;

    let mut certificates = Vec::new();
    let mut set = certificate_set.children()?;
    while !set.is_empty() {
        let item = set.any()?;
        // Other certificate choices are tagged, and are not what a device signs with.
        if item.tag == TAG_SEQUENCE {
            certificates.push(parse_certificate(item)?);
        }
    }

    Ok(SignedData {
        certificates,
        signer: parse_signer_info(signer)?,
    })
}

fn parse_signer_info(signer: Tlv<'_>) -> Result<SignerInfo<'_>, MdmSignatureError> {
    let mut fields = signer.children()?;
    fields.expect(TAG_INTEGER)?;
    // A subject key identifier ([0]) is refused here, because devices name the issuer and serial number.
    let mut sid = fields.expect(TAG_SEQUENCE)?.children()?;
    let issuer = sid.expect(TAG_SEQUENCE)?.raw;
    let serial = sid.expect(TAG_INTEGER)?.raw;
    sid.finish()?;
    let digest_algorithm = algorithm_oid(fields.expect(TAG_SEQUENCE)?)?;
    let signed_attrs = fields.optional(TAG_CONTEXT_0)?;
    let signature_algorithm = algorithm_oid(fields.expect(TAG_SEQUENCE)?)?;
    let signature = fields.expect(TAG_OCTET_STRING)?.value;
    Ok(SignerInfo {
        issuer,
        serial,
        digest_algorithm,
        signed_attrs,
        signature_algorithm,
        signature,
    })
}

fn parse_certificate(cert: Tlv<'_>) -> Result<Certificate<'_>, MdmSignatureError> {
    let mut outer = cert.children()?;
    let mut tbs = outer.expect(TAG_SEQUENCE)?.children()?;
    tbs.optional(TAG_CONTEXT_0)?;
    let serial = tbs.expect(TAG_INTEGER)?.raw;
    tbs.expect(TAG_SEQUENCE)?;
    let issuer = tbs.expect(TAG_SEQUENCE)?.raw;
    tbs.expect(TAG_SEQUENCE)?;
    tbs.expect(TAG_SEQUENCE)?;
    let mut spki = tbs.expect(TAG_SEQUENCE)?.children()?;
    let mut algorithm = spki.expect(TAG_SEQUENCE)?.children()?;
    let key_oid = algorithm.expect(TAG_OID)?.value;
    let kind = match key_oid {
        OID_RSA_ENCRYPTION => KeyKind::Rsa,
        OID_EC_PUBLIC_KEY => match algorithm.expect(TAG_OID)?.value {
            OID_P256 => KeyKind::P256,
            OID_P384 => KeyKind::P384,
            _ => return Err(MdmSignatureError::Unsupported),
        },
        _ => return Err(MdmSignatureError::Unsupported),
    };
    let bit_string = spki.expect(TAG_BIT_STRING)?.value;
    let Some((0, bytes)) = bit_string.split_first() else {
        return Err(MdmSignatureError::Malformed);
    };
    Ok(Certificate {
        raw: cert.raw,
        issuer,
        serial,
        key: PublicKey { kind, bytes },
    })
}

/// The algorithm OID of an `AlgorithmIdentifier`, whose parameters are not read.
fn algorithm_oid(identifier: Tlv<'_>) -> Result<&[u8], MdmSignatureError> {
    Ok(identifier.children()?.expect(TAG_OID)?.value)
}

/// RFC 5652 requires a content type of `data` and the digest of the content when attributes are signed.
fn check_signed_attributes(
    attrs: Tlv<'_>,
    body_digest: &digest::Digest,
) -> Result<(), MdmSignatureError> {
    let mut content_type = None;
    let mut message_digest = None;
    let mut list = attrs.children()?;
    while !list.is_empty() {
        let mut attribute = list.expect(TAG_SEQUENCE)?.children()?;
        let oid = attribute.expect(TAG_OID)?.value;
        let mut values = attribute.expect(TAG_SET)?.children()?;
        let slot = match oid {
            OID_CONTENT_TYPE => (&mut content_type, TAG_OID),
            OID_MESSAGE_DIGEST => (&mut message_digest, TAG_OCTET_STRING),
            _ => continue,
        };
        let value = values.expect(slot.1)?.value;
        values.finish()?;
        if slot.0.replace(value).is_some() {
            return Err(MdmSignatureError::Malformed);
        }
    }
    if content_type != Some(OID_DATA) {
        return Err(MdmSignatureError::Malformed);
    }
    if message_digest != Some(body_digest.as_ref()) {
        return Err(MdmSignatureError::Invalid);
    }
    Ok(())
}

fn verification_algorithm(
    key: &PublicKey<'_>,
    signature_algorithm: &[u8],
    hash: Hash,
) -> Result<&'static dyn VerificationAlgorithm, MdmSignatureError> {
    let algorithm: &'static dyn VerificationAlgorithm = match (key.kind, hash, signature_algorithm)
    {
        (KeyKind::Rsa, Hash::Sha256, OID_RSA_ENCRYPTION | OID_SHA256_WITH_RSA) => {
            &signature::RSA_PKCS1_2048_8192_SHA256
        }
        (KeyKind::Rsa, Hash::Sha384, OID_RSA_ENCRYPTION | OID_SHA384_WITH_RSA) => {
            &signature::RSA_PKCS1_2048_8192_SHA384
        }
        (KeyKind::Rsa, Hash::Sha512, OID_RSA_ENCRYPTION | OID_SHA512_WITH_RSA) => {
            &signature::RSA_PKCS1_2048_8192_SHA512
        }
        (KeyKind::P256, Hash::Sha256, OID_ECDSA_SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
        (KeyKind::P256, Hash::Sha384, OID_ECDSA_SHA384) => &signature::ECDSA_P256_SHA384_ASN1,
        (KeyKind::P384, Hash::Sha256, OID_ECDSA_SHA256) => &signature::ECDSA_P384_SHA256_ASN1,
        (KeyKind::P384, Hash::Sha384, OID_ECDSA_SHA384) => &signature::ECDSA_P384_SHA384_ASN1,
        _ => return Err(MdmSignatureError::Unsupported),
    };
    Ok(algorithm)
}

/// One encoded value.
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    /// The contents, without the end-of-contents octets of an indefinite length.
    pub(crate) value: &'a [u8],
    /// The whole encoding, header included.
    raw: &'a [u8],
    depth: u8,
}

impl<'a> Tlv<'a> {
    pub(crate) fn children(self) -> Result<Der<'a>, MdmSignatureError> {
        if self.tag & 0x20 == 0 {
            return Err(MdmSignatureError::Malformed);
        }
        Ok(Der::new(self.value, self.depth + 1))
    }
}

/// A reader over a sequence of BER values. Indefinite lengths are accepted for constructed values.
pub(crate) struct Der<'a> {
    rest: &'a [u8],
    depth: u8,
}

impl<'a> Der<'a> {
    pub(crate) const fn new(bytes: &'a [u8], depth: u8) -> Self {
        Self { rest: bytes, depth }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn finish(&self) -> Result<(), MdmSignatureError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(MdmSignatureError::Malformed)
        }
    }

    pub(crate) fn any(&mut self) -> Result<Tlv<'a>, MdmSignatureError> {
        if self.depth > MAX_DEPTH {
            return Err(MdmSignatureError::Malformed);
        }
        let start = self.rest;
        let (&tag, after) = start.split_first().ok_or(MdmSignatureError::Malformed)?;
        // Multi-byte tags and end-of-contents octets do not occur where a value is expected.
        if tag & 0x1F == 0x1F || tag == 0 {
            return Err(MdmSignatureError::Malformed);
        }
        let (&first, after) = after.split_first().ok_or(MdmSignatureError::Malformed)?;
        let (value, tail) = if first == 0x80 {
            if tag & 0x20 == 0 {
                return Err(MdmSignatureError::Malformed);
            }
            let mut inner = Self::new(after, self.depth + 1);
            while !inner.rest.starts_with(&[0, 0]) {
                inner.any()?;
            }
            let used = after.len() - inner.rest.len();
            (&after[..used], &inner.rest[2..])
        } else {
            let (len, after) = if first < 0x80 {
                (usize::from(first), after)
            } else {
                let count = usize::from(first & 0x7F);
                if count > 4 {
                    return Err(MdmSignatureError::Malformed);
                }
                let (bytes, after) = after
                    .split_at_checked(count)
                    .ok_or(MdmSignatureError::Malformed)?;
                let len = bytes
                    .iter()
                    .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
                (len, after)
            };
            after
                .split_at_checked(len)
                .ok_or(MdmSignatureError::Malformed)?
        };
        self.rest = tail;
        Ok(Tlv {
            tag,
            value,
            raw: &start[..start.len() - tail.len()],
            depth: self.depth,
        })
    }

    pub(crate) fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, MdmSignatureError> {
        let tlv = self.any()?;
        if tlv.tag == tag {
            Ok(tlv)
        } else {
            Err(MdmSignatureError::Malformed)
        }
    }

    pub(crate) fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, MdmSignatureError> {
        if self.rest.first() == Some(&tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_not_a_signature() {
        let body = b"<plist/>";
        assert_eq!(
            verify_mdm_signature(None, body),
            Err(MdmSignatureError::Missing)
        );
        assert_eq!(
            verify_mdm_signature(Some(b" "), body),
            Err(MdmSignatureError::Missing)
        );
        for header in [&b"not base64!"[..], b"MAA=", b"MIAwgAAA", b"oAA="] {
            assert_eq!(
                verify_mdm_signature(Some(header), body),
                Err(MdmSignatureError::Malformed),
                "{header:?}"
            );
        }
    }

    #[test]
    fn deep_indefinite_nesting_is_refused() {
        let mut der = vec![];
        for _ in 0..200 {
            der.extend([0x30, 0x80]);
        }
        let header = STANDARD.encode(der);
        assert_eq!(
            verify_mdm_signature(Some(header.as_bytes()), b""),
            Err(MdmSignatureError::Malformed)
        );
    }
}
