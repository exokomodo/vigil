//! Pure-Rust Layer 2 QUIC Initial packet detection and SNI extractor (`unsafe_code = "forbid"`).
//!
//! Safely parses RFC 9000 / RFC 9369 QUIC Long Header Initial packets, derives RFC 9001
//! Initial protection keys (via HKDF-SHA256), removes AES-128-ECB header protection,
//! decrypts AES-128-GCM Initial payloads, reassembles `CRYPTO` frames (`0x06`), and
//! extracts the TLS 1.3 `ClientHello` SNI hostname via [`crate::sni::extract_handshake_sni`].
//!
//! Enables macOS `NEFilterDataProvider` and Windows WFP/proxy enforcement to detect and
//! classify QUIC/HTTP3 bypass attempts cleanly without panicking on hostile UDP datagrams.

use std::collections::BTreeMap;

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::sni::{SniParseResult, build_test_client_hello_handshake, extract_handshake_sni};

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9001 Section 5.2 Initial salt for QUIC v1.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.3 Initial salt for QUIC v2.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum QUIC Initial CRYPTO buffer reassembly limit (32 KiB).
const MAX_CRYPTO_STREAM_LEN: usize = 32_768;

/// Parsed QUIC Long Header metadata for an Initial packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicInitialHeader {
    /// Wire QUIC version (`QUIC_VERSION_1`, `QUIC_VERSION_2`, etc.).
    pub version: u32,
    /// Destination Connection ID bytes.
    pub dcid: Vec<u8>,
    /// Source Connection ID bytes.
    pub scid: Vec<u8>,
    /// Token length in bytes.
    pub token_len: usize,
    /// Byte offset where the packet number field begins.
    pub pn_offset: usize,
    /// Declared length of packet number + encrypted payload (including 16-byte AEAD tag).
    pub payload_len: usize,
}

/// Outcome of inspecting a UDP datagram for a QUIC Initial packet and optional SNI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QuicInspectResult {
    /// Datagram is not a QUIC Long Header Initial packet.
    NotQuicInitial,
    /// Valid QUIC Initial packet whose TLS `ClientHello` SNI was decrypted and extracted.
    InitialWithSni {
        /// QUIC wire version.
        version: u32,
        /// Normalized lowercase SNI hostname.
        sni: String,
    },
    /// Valid QUIC Initial packet detected, but no SNI was recovered (e.g., unknown QUIC version,
    /// fragmented/incomplete CRYPTO stream, or undecryptable payload).
    InitialWithoutSni {
        /// QUIC wire version.
        version: u32,
        /// Human-readable reason why SNI was not extracted.
        reason: String,
    },
}

impl QuicInspectResult {
    /// Returns `true` if the datagram was recognized as a QUIC Initial packet.
    #[must_use]
    pub const fn is_quic_initial(&self) -> bool {
        !matches!(self, Self::NotQuicInitial)
    }

    /// Returns the extracted normalized SNI hostname, if recovered.
    #[must_use]
    pub fn sni(&self) -> Option<&str> {
        match self {
            Self::InitialWithSni { sni, .. } => Some(sni.as_str()),
            Self::NotQuicInitial | Self::InitialWithoutSni { .. } => None,
        }
    }
}

/// Quick predicate returning `true` if `packet` begins with a structurally valid QUIC Initial
/// Long Header (RFC 9000 v1 or RFC 9369 v2).
#[must_use]
pub fn is_quic_initial_packet(packet: &[u8]) -> bool {
    parse_quic_initial_header(packet).is_some()
}

/// Parse the unencrypted Long Header prefix of a QUIC Initial packet.
#[must_use]
pub fn parse_quic_initial_header(packet: &[u8]) -> Option<QuicInitialHeader> {
    if packet.len() < 7 {
        return None;
    }

    let first = packet[0];
    // Header Form (bit 7) must be 1 (Long Header) and Fixed Bit (bit 6) must be 1.
    if (first & 0xC0) != 0xC0 {
        return None;
    }

    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let pkt_type = (first & 0x30) >> 4;
    let is_initial_type = match version {
        QUIC_VERSION_1 => pkt_type == 0x00,
        QUIC_VERSION_2 => pkt_type == 0x01,
        0 => return None, // Version Negotiation packet
        _ => pkt_type == 0x00,
    };
    if !is_initial_type {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > packet.len() {
        return None;
    }
    let dcid = packet[pos..pos + dcid_len].to_vec();
    pos += dcid_len;

    let scid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if scid_len > 20 || pos + scid_len > packet.len() {
        return None;
    }
    let scid = packet[pos..pos + scid_len].to_vec();
    pos += scid_len;

    let (token_len_u64, next_pos) = read_varint(packet, pos)?;
    let token_len = usize::try_from(token_len_u64).ok()?;
    pos = next_pos.checked_add(token_len)?;
    if pos > packet.len() {
        return None;
    }

    let (payload_len_u64, pn_offset) = read_varint(packet, pos)?;
    let payload_len = usize::try_from(payload_len_u64).ok()?;
    if payload_len < 20 {
        // Must fit at least 4 bytes for header protection sample + 16 bytes AEAD tag.
        return None;
    }

    Some(QuicInitialHeader {
        version,
        dcid,
        scid,
        token_len,
        pn_offset,
        payload_len,
    })
}

/// Inspect a UDP datagram for a QUIC Initial packet and attempt RFC 9001 Initial decryption
/// to recover the TLS 1.3 `ClientHello` SNI hostname.
#[must_use]
pub fn inspect_quic_initial(packet: &[u8]) -> QuicInspectResult {
    let Some(header) = parse_quic_initial_header(packet) else {
        return QuicInspectResult::NotQuicInitial;
    };

    let plaintext = match decrypt_initial(packet, &header) {
        Ok(plaintext) => plaintext,
        Err(reason) => {
            return QuicInspectResult::InitialWithoutSni {
                version: header.version,
                reason,
            };
        }
    };

    let crypto_stream = extract_crypto_stream(&plaintext);
    if crypto_stream.is_empty() {
        return QuicInspectResult::InitialWithoutSni {
            version: header.version,
            reason: "no CRYPTO frame found in QUIC Initial payload".to_owned(),
        };
    }

    match extract_handshake_sni(&crypto_stream) {
        Ok(SniParseResult::Found(sni)) => QuicInspectResult::InitialWithSni {
            version: header.version,
            sni,
        },
        Ok(SniParseResult::NoSni) => QuicInspectResult::InitialWithoutSni {
            version: header.version,
            reason: "TLS ClientHello inside QUIC CRYPTO contained no SNI".to_owned(),
        },
        Ok(SniParseResult::Incomplete) => QuicInspectResult::InitialWithoutSni {
            version: header.version,
            reason: "fragmented TLS ClientHello across multiple QUIC packets".to_owned(),
        },
        Err(err) => QuicInspectResult::InitialWithoutSni {
            version: header.version,
            reason: format!("malformed TLS ClientHello inside QUIC CRYPTO: {err}"),
        },
    }
}

/// Remove the protection of the Initial packet at the start of a datagram, or say why that failed.
fn decrypt_initial(packet: &[u8], header: &QuicInitialHeader) -> Result<Vec<u8>, String> {
    let packet_end = match header.pn_offset.checked_add(header.payload_len) {
        Some(end) if end <= packet.len() => end,
        _ => {
            return Err("QUIC Initial payload truncated".to_owned());
        }
    };

    if header.version != QUIC_VERSION_1 && header.version != QUIC_VERSION_2 {
        return Err(format!("unsupported QUIC version 0x{:08x}", header.version));
    }

    let Some(keys) = derive_initial_client_keys(header.version, &header.dcid) else {
        return Err("failed to derive QUIC Initial keys".to_owned());
    };

    // RFC 9001 Section 5.4.2: header protection sample starts 4 bytes after pn_offset.
    let sample_start = header.pn_offset + 4;
    let sample_end = sample_start + 16;
    if sample_end > packet_end {
        return Err("packet too short for header protection sample".to_owned());
    }

    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[sample_start..sample_end]);
    let hp_cipher = Aes128::new(&keys.hp);
    let mask = hp_cipher.encrypt_block(sample);

    let first_unprotected = packet[0] ^ (mask[0] & 0x0F);
    let pn_len = usize::from(first_unprotected & 0x03) + 1;
    let ct_start = header.pn_offset + pn_len;
    if ct_start + 16 > packet_end {
        return Err("packet too short for packet number + AEAD tag".to_owned());
    }

    let mut unprotected_header = packet[..ct_start].to_vec();
    unprotected_header[0] = first_unprotected;
    let mut packet_number: u64 = 0;
    for i in 0..pn_len {
        let b = packet[header.pn_offset + i] ^ mask[1 + i];
        unprotected_header[header.pn_offset + i] = b;
        packet_number = (packet_number << 8) | u64::from(b);
    }

    let nonce = build_quic_nonce(&keys.iv, packet_number);
    let ciphertext_and_tag = &packet[ct_start..packet_end];
    aes128_gcm_decrypt(&keys.key, &nonce, &unprotected_header, ciphertext_and_tag)
        .ok_or_else(|| "QUIC Initial AEAD authentication failed".to_owned())
}

/// The start of the TLS greeting that is spread over these datagrams, the first ones of a connection.
///
/// `None` if the first is no Initial packet, and an error if it is one that cannot be read. Later ones that do not
/// belong to the greeting are passed over.
pub(crate) fn read_crypto_stream(datagrams: &[Vec<u8>]) -> Option<Result<Vec<u8>, String>> {
    let first = datagrams.first()?;
    let header = parse_quic_initial_header(first)?;
    let mut payloads = match decrypt_initial(first, &header) {
        Ok(plaintext) => vec![plaintext],
        Err(reason) => return Some(Err(reason)),
    };
    for datagram in &datagrams[1..] {
        if let Some(next) = parse_quic_initial_header(datagram)
            && next.dcid == header.dcid
            && let Ok(plaintext) = decrypt_initial(datagram, &next)
        {
            payloads.push(plaintext);
        }
    }
    let mut chunks = BTreeMap::new();
    for payload in &payloads {
        collect_crypto_frames(payload, &mut chunks);
    }
    Some(Ok(assemble(chunks)))
}

/// Build a genuine RFC 9001 encrypted QUIC v1 Initial UDP datagram carrying a TLS `ClientHello`
/// with optional `sni` (exposed for unit and integration tests).
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn build_test_quic_initial_packet(sni: Option<&str>, dcid: &[u8]) -> Vec<u8> {
    build_test_quic_initial_part(&build_test_client_hello_handshake(sni), 0, dcid)
}

/// The same with a part of a greeting, which starts at `offset` in the whole of it.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn build_test_quic_initial_part(part: &[u8], offset: u64, dcid: &[u8]) -> Vec<u8> {
    // Encode a single CRYPTO frame (type 0x06, offset, len, data) + padding.
    let mut plaintext = Vec::with_capacity(part.len() + 64);
    plaintext.push(0x06); // CRYPTO frame
    write_varint(offset, &mut plaintext);
    write_varint(part.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(part);
    // Ensure at least 4 bytes ahead of tag for header protection sample.
    while plaintext.len() < 32 {
        plaintext.push(0x00); // PADDING
    }

    let keys =
        derive_initial_client_keys(QUIC_VERSION_1, dcid).expect("valid QUIC v1 key derivation");
    let pn: u32 = 1;
    let pn_bytes = pn.to_be_bytes(); // 4-byte packet number (pn_len = 4 -> low 2 bits = 0b11)
    let payload_len = pn_bytes.len() + plaintext.len() + 16;

    // Build unprotected Long Header
    let mut header = Vec::new();
    header.push(0xC3); // Long header (1), Fixed (1), Initial (00), Reserved (00), PN len = 4 (11)
    header.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    header.push(u8::try_from(dcid.len()).expect("dcid len fits u8"));
    header.extend_from_slice(dcid);
    header.push(0); // scid len = 0
    write_varint(0, &mut header); // token len = 0
    write_varint(payload_len as u64, &mut header);
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);

    let nonce = build_quic_nonce(&keys.iv, u64::from(pn));
    let ciphertext_and_tag = aes128_gcm_encrypt(&keys.key, &nonce, &header, &plaintext);

    // Apply RFC 9001 header protection
    let mut packet = Vec::with_capacity(header.len() + ciphertext_and_tag.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&ciphertext_and_tag);

    let sample_start = pn_offset + 4;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[sample_start..sample_start + 16]);
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);

    packet[0] ^= mask[0] & 0x0F;
    for (dst, &m) in packet[pn_offset..pn_offset + 4].iter_mut().zip(&mask[1..5]) {
        *dst ^= m;
    }

    packet
}

// ---------------------------------------------------------------------------
// QUIC varint & CRYPTO frame parser
// ---------------------------------------------------------------------------

fn read_varint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *buf.get(offset)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if offset + len > buf.len() {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[offset + 1..offset + len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, offset + len))
}

fn write_varint(value: u64, out: &mut Vec<u8>) {
    if value < (1 << 6) {
        out.push(u8::try_from(value).unwrap_or(0));
    } else if value < (1 << 14) {
        let v = u16::try_from(value).unwrap_or(0) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 30) {
        let v = u32::try_from(value).unwrap_or(0) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = value | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn extract_crypto_stream(plaintext: &[u8]) -> Vec<u8> {
    let mut chunks = BTreeMap::new();
    collect_crypto_frames(plaintext, &mut chunks);
    assemble(chunks)
}

fn collect_crypto_frames<'a>(plaintext: &'a [u8], chunks: &mut BTreeMap<u64, &'a [u8]>) {
    let mut pos = 0usize;

    while pos < plaintext.len() {
        let frame_type = plaintext[pos];
        pos += 1;

        match frame_type {
            0x00 | 0x01 => {
                // PADDING or PING
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                let Some((_, p1)) = read_varint(plaintext, pos) else {
                    break;
                };
                let Some((_, p2)) = read_varint(plaintext, p1) else {
                    break;
                };
                let Some((range_count, p3)) = read_varint(plaintext, p2) else {
                    break;
                };
                let Some((_, mut p)) = read_varint(plaintext, p3) else {
                    break;
                };
                let mut ok = true;
                for _ in 0..range_count {
                    let Some((_, pa)) = read_varint(plaintext, p) else {
                        ok = false;
                        break;
                    };
                    let Some((_, pb)) = read_varint(plaintext, pa) else {
                        ok = false;
                        break;
                    };
                    p = pb;
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, pn)) = read_varint(plaintext, p) else {
                            ok = false;
                            break;
                        };
                        p = pn;
                    }
                    if !ok {
                        break;
                    }
                }
                pos = p;
            }
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let Some((offset, p1)) = read_varint(plaintext, pos) else {
                    break;
                };
                let Some((len_u64, p2)) = read_varint(plaintext, p1) else {
                    break;
                };
                let Ok(len) = usize::try_from(len_u64) else {
                    break;
                };
                let Some(end) = p2.checked_add(len) else {
                    break;
                };
                if end > plaintext.len() {
                    break;
                }
                chunks.insert(offset, &plaintext[p2..end]);
                pos = end;
            }
            _ => {
                // Unrecognized frame in Initial packet; stop scanning safely.
                break;
            }
        }
    }
}

/// Reassemble the contiguous prefix starting at offset 0.
fn assemble(chunks: BTreeMap<u64, &[u8]>) -> Vec<u8> {
    let mut assembled = Vec::new();
    let mut cursor = 0u64;
    for (offset, data) in chunks {
        if offset > cursor {
            break;
        }
        let skip = usize::try_from(cursor - offset).unwrap_or(usize::MAX);
        if skip < data.len() {
            let slice = &data[skip..];
            let take = slice
                .len()
                .min(MAX_CRYPTO_STREAM_LEN.saturating_sub(assembled.len()));
            assembled.extend_from_slice(&slice[..take]);
            cursor = cursor.saturating_add(take as u64);
        }
    }
    assembled
}

// ---------------------------------------------------------------------------
// RFC 9001 Initial Key Derivation (HKDF-SHA256)
// ---------------------------------------------------------------------------

struct QuicInitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn derive_initial_client_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_VERSION_1 => (&QUIC_V1_INITIAL_SALT, "quic key", "quic iv", "quic hp"),
        QUIC_VERSION_2 => (
            &QUIC_V2_INITIAL_SALT,
            "quicv2 key",
            "quicv2 iv",
            "quicv2 hp",
        ),
        _ => return None,
    };

    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, "client in", &mut client_in)?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_in).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_hkdf, key_label, &mut key)?;
    hkdf_expand_label(&client_hkdf, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hkdf, hp_label, &mut hp)?;

    Some(QuicInitialKeys { key, iv, hp })
}

fn hkdf_expand_label(hk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let full_label_len = 6 + label.len();
    let out_len = u16::try_from(out.len()).ok()?;
    let label_len_u8 = u8::try_from(full_label_len).ok()?;

    let mut info = Vec::with_capacity(4 + full_label_len);
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(label_len_u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0); // empty context

    hk.expand(&info, out).ok()
}

fn build_quic_nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_be = packet_number.to_be_bytes();
    for (n, &p) in nonce[4..].iter_mut().zip(&pn_be) {
        *n ^= p;
    }
    nonce
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust AES-128 & AES-128-GCM (RFC 9001 Initial packet inspection)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for round in 1..=10 {
            let prev = rk[round - 1];
            let mut next = [0u8; 16];
            // RotWord + SubWord + Rcon on last word of previous round key
            next[0] = prev[0] ^ AES_SBOX[usize::from(prev[13])] ^ AES_RCON[round - 1];
            next[1] = prev[1] ^ AES_SBOX[usize::from(prev[14])];
            next[2] = prev[2] ^ AES_SBOX[usize::from(prev[15])];
            next[3] = prev[3] ^ AES_SBOX[usize::from(prev[12])];
            for i in 4..16 {
                next[i] = prev[i] ^ next[i - 4];
            }
            rk[round] = next;
        }
        Self { round_keys: rk }
    }

    fn encrypt_block(&self, mut state: [u8; 16]) -> [u8; 16] {
        xor_in_place(&mut state, &self.round_keys[0]);
        for round_key in &self.round_keys[1..=9] {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            xor_in_place(&mut state, round_key);
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        xor_in_place(&mut state, &self.round_keys[10]);
        state
    }
}

fn xor_in_place(dst: &mut [u8; 16], src: &[u8; 16]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = AES_SBOX[usize::from(*b)];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

const fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ t ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = y;
    for bit in 0..128 {
        if ((x >> (127 - bit)) & 1) == 1 {
            z ^= v;
        }
        if (v & 1) == 1 {
            v = (v >> 1) ^ R;
        } else {
            v >>= 1;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
    }
    let mut len_block = [0u8; 16];
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_block), h);
    y.to_be_bytes()
}

fn gctr(aes: &Aes128, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u32 = 2; // J0 uses counter=1, payload starts at counter=2
    for chunk in input.chunks(16) {
        let mut cb = [0u8; 16];
        cb[..12].copy_from_slice(nonce);
        cb[12..16].copy_from_slice(&counter.to_be_bytes());
        let ks = aes.encrypt_block(cb);
        for (idx, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[idx]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

fn aes128_gcm_encrypt(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes128::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block([0u8; 16]));
    let ciphertext = gctr(&aes, nonce, plaintext);
    let s = ghash(h, aad, &ciphertext);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut tag = aes.encrypt_block(j0);
    xor_in_place(&mut tag, &s);

    let mut out = Vec::with_capacity(ciphertext.len() + 16);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let split = ciphertext_and_tag.len() - 16;
    let ciphertext = &ciphertext_and_tag[..split];
    let provided_tag = &ciphertext_and_tag[split..];

    let aes = Aes128::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block([0u8; 16]));
    let s = ghash(h, aad, ciphertext);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut expected_tag = aes.encrypt_block(j0);
    xor_in_place(&mut expected_tag, &s);

    let mut diff = 0u8;
    for (&e, &p) in expected_tag.iter().zip(provided_tag.iter()) {
        diff |= e ^ p;
    }
    if diff != 0 {
        return None;
    }

    Some(gctr(&aes, nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_matches_fips197_test_vector() {
        // FIPS 197 Appendix B
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        assert_eq!(Aes128::new(&key).encrypt_block(pt), expected);
    }

    #[test]
    fn rfc9001_appendix_a1_initial_key_derivation_vector() {
        // RFC 9001 Appendix A.1 DCID: 0x8394c8f03e515708
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_initial_client_keys(QUIC_VERSION_1, &dcid).expect("derive keys");
        assert_eq!(
            keys.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            keys.iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            keys.hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
    }

    #[test]
    fn detects_and_extracts_sni_from_encrypted_quic_v1_initial_packet() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let pkt = build_test_quic_initial_packet(Some("Blocked-Adult.Example.Test."), &dcid);

        assert!(is_quic_initial_packet(&pkt));
        let inspected = inspect_quic_initial(&pkt);
        assert_eq!(
            inspected,
            QuicInspectResult::InitialWithSni {
                version: QUIC_VERSION_1,
                sni: "blocked-adult.example.test".to_owned(),
            }
        );
        assert_eq!(inspected.sni(), Some("blocked-adult.example.test"));
    }

    #[test]
    fn handles_quic_initial_without_sni_tampered_tag_and_non_quic_datagrams() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let no_sni_pkt = build_test_quic_initial_packet(None, &dcid);
        assert!(matches!(
            inspect_quic_initial(&no_sni_pkt),
            QuicInspectResult::InitialWithoutSni {
                version: QUIC_VERSION_1,
                ..
            }
        ));

        // Flip a ciphertext byte -> still detected as QUIC Initial (cannot bypass detection!),
        // but fails AEAD cleanly without panicking.
        let mut tampered = build_test_quic_initial_packet(Some("example.test"), &dcid);
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            inspect_quic_initial(&tampered),
            QuicInspectResult::InitialWithoutSni {
                version: QUIC_VERSION_1,
                ..
            }
        ));

        // Non-QUIC UDP payloads (e.g., DNS or random bytes) return NotQuicInitial.
        assert_eq!(
            inspect_quic_initial(b"not a quic packet"),
            QuicInspectResult::NotQuicInitial
        );
        assert_eq!(inspect_quic_initial(&[]), QuicInspectResult::NotQuicInitial);

        // Truncated prefixes never panic.
        for cut in 0..no_sni_pkt.len() {
            let _ = inspect_quic_initial(&no_sni_pkt[..cut]);
        }
    }

    #[test]
    fn rfc9369_appendix_a1_initial_key_derivation_vector() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_initial_client_keys(QUIC_VERSION_2, &dcid).expect("derive keys");
        assert_eq!(
            keys.key,
            0x8b1a_0bc1_2128_4290_a29e_0971_b5cd_045d_u128.to_be_bytes()
        );
        assert_eq!(
            keys.iv,
            [
                0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f
            ]
        );
        assert_eq!(
            keys.hp,
            0x45b9_5e15_235d_6f45_a6b1_9cbc_b029_4ba9_u128.to_be_bytes()
        );
    }
}
