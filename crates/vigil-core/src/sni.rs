//! Pure-Rust TLS `ClientHello` Server Name Indication (SNI) extractor (`unsafe_code = "forbid"`).
//!
//! Safely handles fragmented TLS handshake records, incomplete TCP streams,
//! and malformed/hostile packets without panicking or reading out of bounds.

use crate::policy::normalize_domain;

/// TLS Handshake record content type (`0x16`).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// TLS `ClientHello` handshake message type (`0x01`).
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// TLS `server_name` extension type (`0x0000`).
const TLS_EXT_SERVER_NAME: u16 = 0x0000;

/// SNI `host_name` entry type (`0x00`).
const SNI_HOST_NAME_TYPE: u8 = 0x00;

/// Maximum TLS record payload length permitted by RFC 8446 / RFC 5246 (16 KiB + 2048 overhead).
const MAX_TLS_RECORD_LEN: usize = 18_432;

/// Maximum reassembled `ClientHello` handshake buffer size (64 KiB).
const MAX_CLIENT_HELLO_LEN: usize = 65_536;

/// Errors returned when inspecting malformed or non-TLS payloads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SniError {
    /// First record is not a TLS Handshake (`0x16`) record.
    #[error("not a TLS handshake record (content type 0x{0:02x})")]
    NotTlsHandshake(u8),

    /// Legacy TLS record version is invalid (expected major version `0x03`).
    #[error("unsupported TLS record version 0x{0:04x}")]
    UnsupportedTlsVersion(u16),

    /// TLS record or handshake length exceeded protocol bounds.
    #[error("TLS length exceeds maximum allowed bound")]
    LengthExceeded,

    /// Handshake message is not a `ClientHello` (`0x01`).
    #[error("TLS handshake message is not ClientHello (type 0x{0:02x})")]
    NotClientHello(u8),

    /// Structural framing error inside `ClientHello` body or extensions.
    #[error("malformed TLS ClientHello: {0}")]
    MalformedClientHello(&'static str),

    /// SNI extension contained non-ASCII/invalid hostname bytes.
    #[error("invalid SNI hostname encoding")]
    InvalidHostname,
}

/// Outcome of inspecting a byte slice for a TLS `ClientHello` SNI hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniParseResult {
    /// Successfully extracted and normalized the SNI hostname (lowercase).
    Found(String),
    /// Parsed a complete `ClientHello` that did not include a `server_name` extension.
    NoSni,
    /// Input bytes look like a valid TLS handshake prefix, but more bytes are required.
    Incomplete,
}

/// Extract the SNI `host_name` from one or more TLS records carrying a `ClientHello`.
///
/// Reassembles fragmented TLS Handshake records safely up to 64 KiB and returns
/// [`SniParseResult::Incomplete`] when the buffer ends mid-record or mid-handshake.
///
/// # Errors
///
/// Returns [`SniError`] if the input is not a TLS `ClientHello` or has malformed bounds.
pub fn extract_client_hello_sni(data: &[u8]) -> Result<SniParseResult, SniError> {
    if data.is_empty() {
        return Ok(SniParseResult::Incomplete);
    }

    let mut offset = 0usize;
    let mut handshake_buf = Vec::new();
    let mut expected_handshake_total: Option<usize> = None;

    while offset < data.len() {
        if data.len() - offset < 5 {
            // Check content type early if at least 1 byte is present.
            if data[offset] != TLS_CONTENT_TYPE_HANDSHAKE {
                return Err(SniError::NotTlsHandshake(data[offset]));
            }
            return Ok(SniParseResult::Incomplete);
        }

        let content_type = data[offset];
        if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
            return Err(SniError::NotTlsHandshake(content_type));
        }

        let version = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
        if (version >> 8) != 0x03 || (version & 0x00FF) > 0x04 {
            return Err(SniError::UnsupportedTlsVersion(version));
        }

        let record_len = usize::from(u16::from_be_bytes([data[offset + 3], data[offset + 4]]));
        if record_len == 0 || record_len > MAX_TLS_RECORD_LEN {
            return Err(SniError::LengthExceeded);
        }

        let record_start = offset + 5;
        let Some(record_end) = record_start.checked_add(record_len) else {
            return Err(SniError::LengthExceeded);
        };
        if record_end > data.len() {
            return Ok(SniParseResult::Incomplete);
        }

        if handshake_buf.len() + record_len > MAX_CLIENT_HELLO_LEN {
            return Err(SniError::LengthExceeded);
        }
        handshake_buf.extend_from_slice(&data[record_start..record_end]);
        offset = record_end;

        if expected_handshake_total.is_none() && handshake_buf.len() >= 4 {
            if handshake_buf[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return Err(SniError::NotClientHello(handshake_buf[0]));
            }
            let body_len = ((usize::from(handshake_buf[1])) << 16)
                | ((usize::from(handshake_buf[2])) << 8)
                | usize::from(handshake_buf[3]);
            let total = body_len + 4;
            if total > MAX_CLIENT_HELLO_LEN {
                return Err(SniError::LengthExceeded);
            }
            expected_handshake_total = Some(total);
        }

        if let Some(total) = expected_handshake_total
            && handshake_buf.len() >= total
        {
            return parse_client_hello_body(&handshake_buf[4..total]);
        }
    }

    Ok(SniParseResult::Incomplete)
}

/// Extract the SNI `host_name` from a raw TLS `ClientHello` handshake message
/// (without 5-byte TLS record framing — used by QUIC `CRYPTO` frames per RFC 9001).
///
/// # Errors
///
/// Returns [`SniError`] if the handshake message is not a valid `ClientHello`.
pub fn extract_handshake_sni(handshake: &[u8]) -> Result<SniParseResult, SniError> {
    if handshake.len() < 4 {
        return Ok(SniParseResult::Incomplete);
    }
    if handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(SniError::NotClientHello(handshake[0]));
    }
    let body_len = ((usize::from(handshake[1])) << 16)
        | ((usize::from(handshake[2])) << 8)
        | usize::from(handshake[3]);
    let total = body_len + 4;
    if total > MAX_CLIENT_HELLO_LEN {
        return Err(SniError::LengthExceeded);
    }
    if handshake.len() < total {
        return Ok(SniParseResult::Incomplete);
    }
    parse_client_hello_body(&handshake[4..total])
}

fn parse_client_hello_body(body: &[u8]) -> Result<SniParseResult, SniError> {
    // Minimum fixed header: client_version(2) + random(32) + session_id_len(1)
    if body.len() < 35 {
        return Err(SniError::MalformedClientHello(
            "body shorter than version + random + session_id_len",
        ));
    }

    let mut pos = 34; // skip client_version (2) + random (32)

    // Session ID
    let session_id_len = usize::from(body[pos]);
    pos += 1;
    pos = advance(pos, session_id_len, body.len(), "session_id out of bounds")?;

    // Cipher suites (2-byte length, must be non-empty and even)
    let cipher_len = read_u16(body, &mut pos, "missing cipher_suites length")?;
    if cipher_len == 0 || cipher_len % 2 != 0 {
        return Err(SniError::MalformedClientHello(
            "invalid cipher_suites length",
        ));
    }
    pos = advance(
        pos,
        usize::from(cipher_len),
        body.len(),
        "cipher_suites out of bounds",
    )?;

    // Compression methods (1-byte length, must be >= 1)
    if pos >= body.len() {
        return Err(SniError::MalformedClientHello(
            "missing compression_methods length",
        ));
    }
    let comp_len = usize::from(body[pos]);
    pos += 1;
    if comp_len == 0 {
        return Err(SniError::MalformedClientHello("empty compression_methods"));
    }
    pos = advance(
        pos,
        comp_len,
        body.len(),
        "compression_methods out of bounds",
    )?;

    // Extensions are optional if ClientHello ends cleanly here.
    if pos == body.len() {
        return Ok(SniParseResult::NoSni);
    }

    let ext_total_len = usize::from(read_u16(body, &mut pos, "missing extensions length")?);
    let ext_end = advance(
        pos,
        ext_total_len,
        body.len(),
        "extensions length exceeds ClientHello body",
    )?;
    if ext_end != body.len() {
        return Err(SniError::MalformedClientHello(
            "trailing bytes after extensions",
        ));
    }

    while pos < ext_end {
        let ext_type = read_u16(body, &mut pos, "truncated extension header")?;
        let ext_len = usize::from(read_u16(body, &mut pos, "truncated extension length")?);
        let next_pos = advance(pos, ext_len, ext_end, "extension body exceeds extensions")?;

        if ext_type == TLS_EXT_SERVER_NAME {
            return parse_sni_extension(&body[pos..next_pos]);
        }

        pos = next_pos;
    }

    Ok(SniParseResult::NoSni)
}

fn parse_sni_extension(ext_data: &[u8]) -> Result<SniParseResult, SniError> {
    let mut pos = 0usize;
    let list_len = usize::from(read_u16(ext_data, &mut pos, "truncated SNI list length")?);
    let list_end = advance(
        pos,
        list_len,
        ext_data.len(),
        "SNI list length exceeds extension",
    )?;
    if list_end != ext_data.len() {
        return Err(SniError::MalformedClientHello(
            "trailing bytes in SNI extension",
        ));
    }

    while pos < list_end {
        if pos >= list_end {
            return Err(SniError::MalformedClientHello("truncated SNI name_type"));
        }
        let name_type = ext_data[pos];
        pos += 1;
        let name_len = usize::from(read_u16(ext_data, &mut pos, "truncated SNI name length")?);
        let name_end = advance(pos, name_len, list_end, "SNI name exceeds list bounds")?;

        if name_type == SNI_HOST_NAME_TYPE {
            let raw = std::str::from_utf8(&ext_data[pos..name_end])
                .map_err(|_| SniError::InvalidHostname)?;
            if raw.is_empty()
                || raw.len() > 253
                || !raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(SniError::InvalidHostname);
            }
            return Ok(SniParseResult::Found(normalize_domain(raw)));
        }

        pos = name_end;
    }

    Ok(SniParseResult::NoSni)
}

fn read_u16(buf: &[u8], pos: &mut usize, err_msg: &'static str) -> Result<u16, SniError> {
    let end = pos
        .checked_add(2)
        .ok_or(SniError::MalformedClientHello(err_msg))?;
    if end > buf.len() {
        return Err(SniError::MalformedClientHello(err_msg));
    }
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    Ok(val)
}

fn advance(
    pos: usize,
    delta: usize,
    limit: usize,
    err_msg: &'static str,
) -> Result<usize, SniError> {
    let next = pos
        .checked_add(delta)
        .ok_or(SniError::MalformedClientHello(err_msg))?;
    if next > limit {
        return Err(SniError::MalformedClientHello(err_msg));
    }
    Ok(next)
}

/// Build a synthetic TLS `ClientHello` handshake message (exposed for tests and fixtures).
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn build_test_client_hello_handshake(sni: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(0); // session_id_len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // null compression

    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let host_len = u16::try_from(host_bytes.len()).expect("host len fits u16");
        let list_len = host_len + 3;
        let ext_len = list_len + 2;
        let total_ext_len = ext_len + 4;

        body.extend_from_slice(&total_ext_len.to_be_bytes());
        body.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        body.extend_from_slice(&ext_len.to_be_bytes());
        body.extend_from_slice(&list_len.to_be_bytes());
        body.push(SNI_HOST_NAME_TYPE);
        body.extend_from_slice(&host_len.to_be_bytes());
        body.extend_from_slice(host_bytes);
    }

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(TLS_HANDSHAKE_CLIENT_HELLO);
    let len = body.len();
    handshake.push(u8::try_from((len >> 16) & 0xFF).unwrap_or(0));
    handshake.push(u8::try_from((len >> 8) & 0xFF).unwrap_or(0));
    handshake.push(u8::try_from(len & 0xFF).unwrap_or(0));
    handshake.extend_from_slice(&body);
    handshake
}

/// Wrap raw handshake bytes into one or more TLS Handshake records of at most `chunk_size` bytes.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn wrap_tls_records(handshake: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let step = chunk_size.max(1);
    for chunk in handshake.chunks(step) {
        out.push(TLS_CONTENT_TYPE_HANDSHAKE);
        out.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record legacy version (RFC 8446)
        let len = u16::try_from(chunk.len()).expect("chunk len fits u16");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_from_single_record_client_hello() {
        let hs = build_test_client_hello_handshake(Some("Sub.Blocked-Site.Example."));
        let pkt = wrap_tls_records(&hs, 1024);

        let result = extract_client_hello_sni(&pkt).expect("extract sni");
        assert_eq!(
            result,
            SniParseResult::Found("sub.blocked-site.example".to_owned())
        );
    }

    #[test]
    fn extracts_sni_across_fragmented_tls_records() {
        let hs = build_test_client_hello_handshake(Some("fragmented.example.test"));
        // Fragment into tiny 7-byte TLS records to exercise reassembly.
        let pkt = wrap_tls_records(&hs, 7);

        let result = extract_client_hello_sni(&pkt).expect("extract fragmented sni");
        assert_eq!(
            result,
            SniParseResult::Found("fragmented.example.test".to_owned())
        );

        // Truncated at any byte boundary before completion returns Incomplete (never panics).
        for cut in 0..pkt.len() {
            let partial = extract_client_hello_sni(&pkt[..cut]).expect("partial must not error");
            assert_eq!(partial, SniParseResult::Incomplete, "failed at cut {cut}");
        }
    }

    #[test]
    fn client_hello_without_sni_returns_no_sni() {
        let hs = build_test_client_hello_handshake(None);
        let pkt = wrap_tls_records(&hs, 512);
        assert_eq!(
            extract_client_hello_sni(&pkt).expect("no sni"),
            SniParseResult::NoSni
        );
    }

    #[test]
    fn rejects_non_tls_and_malformed_packets() {
        // Plain HTTP GET is not a TLS handshake record.
        assert!(matches!(
            extract_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"),
            Err(SniError::NotTlsHandshake(b'G'))
        ));

        // Bad TLS version.
        assert!(matches!(
            extract_client_hello_sni(&[0x16, 0x05, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5]),
            Err(SniError::UnsupportedTlsVersion(0x0500))
        ));

        // ServerHello (0x02) instead of ClientHello (0x01).
        let bad_hs = vec![0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0, 0];
        assert!(matches!(
            extract_client_hello_sni(&bad_hs),
            Err(SniError::NotClientHello(0x02))
        ));

        // Corrupt SNI hostname characters (space / control byte).
        let bad_sni_hs = build_test_client_hello_handshake(Some("bad host\x00.test"));
        let bad_sni_pkt = wrap_tls_records(&bad_sni_hs, 512);
        assert!(matches!(
            extract_client_hello_sni(&bad_sni_pkt),
            Err(SniError::InvalidHostname)
        ));
    }
}
