//! Checks on values that a person types and that are then signed or provisioned onto a device.
//!
//! A mistake in one of these shows up only on the device, which for QR provisioning is after a factory
//! reset. A moderator public key has its own parser, `ModeratorPublicKey::from_base64url`.

use std::net::Ipv6Addr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Prefix of every device identifier that the server issues.
const DEVICE_ID_PREFIX: &str = "dev_";
const MAX_DEVICE_ID_LEN: usize = 128;
const SHA256_LEN: usize = 32;

/// Why a value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    /// Not a device identifier.
    #[error("a device ID is `dev_` followed by letters, digits, `_` or `-`")]
    DeviceId,

    /// Not a usable web address.
    #[error("expected an http:// or https:// URL with a host and no spaces")]
    Url,

    /// A download address that is not HTTPS.
    #[error("expected an https:// URL")]
    NotHttps,

    /// Not the checksum that Android provisioning reads.
    #[error(
        "expected the SHA-256 of the signing certificate in URL-safe base64 (43 characters), not hex"
    )]
    ApkChecksum,

    /// Not a SHA-256 digest in hex.
    #[error("expected a SHA-256 digest as 64 hex characters")]
    Sha256Hex,
}

/// Check the form of a device identifier. It does not show that the device exists.
///
/// # Errors
///
/// Returns [`InputError::DeviceId`].
pub fn validate_device_id(device_id: &str) -> Result<(), InputError> {
    let is_valid = device_id.len() <= MAX_DEVICE_ID_LEN
        && device_id
            .strip_prefix(DEVICE_ID_PREFIX)
            .is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            });
    if is_valid {
        Ok(())
    } else {
        Err(InputError::DeviceId)
    }
}

/// Check an `http` or `https` URL that is stored exactly as given.
///
/// The host is a name in ASCII, an IPv4 address or a bracketed IPv6 address. User information is
/// refused.
///
/// # Errors
///
/// Returns [`InputError::Url`].
pub fn validate_web_url(url: &str) -> Result<(), InputError> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InputError::Url);
    }
    let (scheme, rest) = url.split_once("://").ok_or(InputError::Url)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(InputError::Url);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (is_host_valid, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (address, after) = bracketed.split_once(']').ok_or(InputError::Url)?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return Err(InputError::Url),
        };
        (address.parse::<Ipv6Addr>().is_ok(), port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        let is_name = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        (is_name, port)
    };
    let is_port_valid = port.is_none_or(|port| {
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0)
    });
    if is_host_valid && is_port_valid {
        Ok(())
    } else {
        Err(InputError::Url)
    }
}

/// Check a URL that must be `https`.
///
/// # Errors
///
/// Returns [`InputError::Url`], or [`InputError::NotHttps`] for an `http` URL.
pub fn validate_https_url(url: &str) -> Result<(), InputError> {
    validate_web_url(url)?;
    if url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
    {
        Ok(())
    } else {
        Err(InputError::NotHttps)
    }
}

/// Check the signing certificate checksum of an Android provisioning QR code: a SHA-256 digest in
/// URL-safe base64, with or without padding.
///
/// # Errors
///
/// Returns [`InputError::ApkChecksum`].
pub fn validate_apk_checksum(checksum: &str) -> Result<(), InputError> {
    let unpadded = checksum.strip_suffix('=').unwrap_or(checksum);
    match URL_SAFE_NO_PAD.decode(unpadded) {
        Ok(digest) if digest.len() == SHA256_LEN => Ok(()),
        _ => Err(InputError::ApkChecksum),
    }
}

/// Check a SHA-256 digest in hex, such as `categories.list_bundle_sha256`.
///
/// # Errors
///
/// Returns [`InputError::Sha256Hex`].
pub fn validate_sha256_hex(digest: &str) -> Result<(), InputError> {
    let digest = digest.trim();
    if digest.len() == SHA256_LEN * 2 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(InputError::Sha256Hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ids() {
        for ok in ["dev_01MAC", "dev_0f3a9c", "dev_macos_template"] {
            assert_eq!(validate_device_id(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "dev_",
            "usr_01",
            "01MAC",
            "dev_01 MAC",
            "dev_01\n",
            "dev_<x>",
        ] {
            assert_eq!(validate_device_id(bad), Err(InputError::DeviceId), "{bad}");
        }
    }

    #[test]
    fn web_urls() {
        for ok in [
            "https://vigil.example.test",
            "http://192.168.1.10:8080/base",
            "HTTPS://[fd00::1]:443/a?b=c",
        ] {
            assert_eq!(validate_web_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "vigil.example.test",
            "https://",
            "https:///path",
            "htps://vigil.example.test",
            "https://vigil.example.test ",
            "https://vigil example.test",
            "https://vigil.example.test:0",
            "https://vigil.example.test:port",
            "https://vigil.example.test:70000",
            "https://someone@vigil.example.test",
            "https://[fd00::1",
            "https://[vigil]",
        ] {
            assert_eq!(validate_web_url(bad), Err(InputError::Url), "{bad}");
        }
        assert_eq!(
            validate_https_url("http://vigil.example.test/a.apk"),
            Err(InputError::NotHttps)
        );
        assert_eq!(
            validate_https_url("https://vigil.example.test/a.apk"),
            Ok(())
        );
    }

    #[test]
    fn digests() {
        let base64url = "A".repeat(43);
        assert_eq!(validate_apk_checksum(&base64url), Ok(()));
        assert_eq!(validate_apk_checksum(&format!("{base64url}=")), Ok(()));
        let hex = "0a".repeat(32);
        assert_eq!(validate_apk_checksum(&hex), Err(InputError::ApkChecksum));
        assert_eq!(
            validate_apk_checksum(&"A".repeat(42)),
            Err(InputError::ApkChecksum)
        );

        assert_eq!(validate_sha256_hex(&hex), Ok(()));
        assert_eq!(
            validate_sha256_hex(&"0a".repeat(31)),
            Err(InputError::Sha256Hex)
        );
        assert_eq!(
            validate_sha256_hex(&"0g".repeat(32)),
            Err(InputError::Sha256Hex)
        );
    }
}
