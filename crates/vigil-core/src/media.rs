//! Finding images and video in text and JSON that a device or a person sent, so that they are never
//! stored.
//!
//! This recognizes how image data usually looks. Data that is encrypted, split into short pieces or
//! encoded in an unusual way passes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde_json::{Map, Value};

/// Longest run of base64 or hex characters that is not taken for binary data. An RSA-2048 signature has
/// 344, a SHA-512 digest in hex 128 and an Ed25519 signature 86.
const MAX_ENCODED_RUN: usize = 511;

/// Longest run that is not checked for the first bytes of an image. It covers an Ed25519 signature with
/// its padding, so that no key, signature or SHA-256 digest can match by chance.
const MAX_UNCHECKED_RUN: usize = 88;

/// Longest array of numbers from -128 to 255 that is not taken for binary data, unless it starts like an
/// image.
const MAX_BYTE_ARRAY: usize = 1_023;

/// Shortest line of only base64 characters that is joined to the next one.
const MIN_WRAPPED_LINE: usize = 32;

const HEADER_LEN: usize = 12;

/// What [`remove_media`] took out. It says nothing about the content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemovedMedia {
    /// How many values were replaced.
    pub values: usize,
    /// Their size as they were sent.
    pub bytes: usize,
}

impl RemovedMedia {
    /// Whether nothing was replaced.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.values == 0
    }

    /// Count `other` as well.
    pub const fn add(&mut self, other: Self) {
        self.values += other.values;
        self.bytes += other.bytes;
    }

    fn take(&mut self, bytes: usize) -> Value {
        self.add(Self { values: 1, bytes });
        serde_json::json!({ "removed": "image_data", "bytes": bytes })
    }
}

/// Whether `text` contains an image or video: a `data:` URI, or base64 or hex that starts like a common
/// image or video format.
#[must_use]
pub fn contains_image(text: &str) -> bool {
    has_media_uri(text) || encoded_runs(text).iter().any(|run| starts_like_media(run))
}

/// Whether `text` contains an image or video, or any run of base64 or hex too long to be a key, digest
/// or signature.
#[must_use]
pub fn contains_binary_data(text: &str) -> bool {
    has_media_uri(text)
        || encoded_runs(text)
            .iter()
            .any(|run| run.len() > MAX_ENCODED_RUN || starts_like_media(run))
}

/// Replace every part of `value` that is, contains or announces image data with an object that holds
/// only its size. The rest stays as it is.
///
/// This covers text for which [`contains_binary_data`] holds, image and video content types, long
/// arrays of bytes, and object keys, which are removed with their value.
#[must_use]
pub fn remove_media(value: &mut Value) -> RemovedMedia {
    let mut removed = RemovedMedia::default();
    remove_from(value, &mut removed);
    removed
}

fn remove_from(value: &mut Value, removed: &mut RemovedMedia) {
    match value {
        Value::String(text) if is_media_text(text) => *value = removed.take(text.len()),
        Value::Array(items) if is_media_array(items) => {
            *value = removed.take(value.to_string().len());
        }
        Value::Array(items) => {
            for item in items {
                remove_from(item, removed);
            }
        }
        Value::Object(fields) => {
            if fields.keys().any(|key| is_media_text(key)) {
                *fields = without_media_keys(std::mem::take(fields), removed);
            }
            for field in fields.values_mut() {
                remove_from(field, removed);
            }
        }
        _ => {}
    }
}

fn without_media_keys(
    fields: Map<String, Value>,
    removed: &mut RemovedMedia,
) -> Map<String, Value> {
    let (media, kept): (Vec<_>, Vec<_>) =
        fields.into_iter().partition(|(key, _)| is_media_text(key));
    let mut kept: Map<_, _> = kept.into_iter().collect();
    let mut number = 0;
    for (key, value) in media {
        let name = loop {
            number += 1;
            let name = format!("removed_field_{number}");
            if !kept.contains_key(&name) {
                break name;
            }
        };
        kept.insert(name, removed.take(key.len() + value.to_string().len()));
    }
    kept
}

fn is_media_text(text: &str) -> bool {
    has_media_type(text) || contains_binary_data(text)
}

fn has_media_uri(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("data:image/") || text.contains("data:video/")
}

/// Whether one of the words in `text` is an image or video content type. A path in a URL is not.
fn has_media_type(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || ",;:=\"'()<>".contains(c))
        .filter_map(|word| word.split_once('/'))
        .any(|(kind, subtype)| {
            (kind.eq_ignore_ascii_case("image") || kind.eq_ignore_ascii_case("video"))
                && !subtype.is_empty()
                && subtype
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.*".contains(&b))
        })
}

const fn is_encoded_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_')
}

/// Every run of base64 or hex characters in `text`, without padding. Lines that hold nothing else are
/// joined, because encoders wrap.
fn encoded_runs(text: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut wrapped = String::new();
    for line in text.lines() {
        let line = line.trim();
        let content = line.trim_end_matches('=');
        let is_wrapped = content.chars().all(is_encoded_char)
            && (!wrapped.is_empty() || content.len() >= MIN_WRAPPED_LINE);
        if is_wrapped {
            wrapped.push_str(content);
            continue;
        }
        runs.push(std::mem::take(&mut wrapped));
        runs.extend(
            line.split(|c| !is_encoded_char(c))
                .filter(|run| run.len() > MAX_UNCHECKED_RUN)
                .map(str::to_owned),
        );
    }
    runs.push(wrapped);
    runs
}

fn starts_like_media(run: &str) -> bool {
    run.len() > MAX_UNCHECKED_RUN
        && [decode_base64_header(run), decode_hex_header(run)]
            .into_iter()
            .flatten()
            .any(|header| is_media_header(&header))
}

fn decode_base64_header(run: &str) -> Option<[u8; HEADER_LEN]> {
    let start = run.get(..HEADER_LEN / 3 * 4)?;
    let start = start.replace('-', "+").replace('_', "/");
    STANDARD_NO_PAD.decode(start).ok()?.try_into().ok()
}

fn decode_hex_header(run: &str) -> Option<[u8; HEADER_LEN]> {
    let mut header = [0; HEADER_LEN];
    for (i, byte) in header.iter_mut().enumerate() {
        *byte = u8::from_str_radix(run.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(header)
}

/// PNG, JPEG, GIF, TIFF, WebP, `WebM`, and the family of HEIC, AVIF and MP4.
fn is_media_header(header: &[u8; HEADER_LEN]) -> bool {
    const PREFIXES: [&[u8]; 6] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF8",
        b"II*\0",
        b"MM\0*",
        b"\x1a\x45\xdf\xa3",
    ];
    PREFIXES.iter().any(|prefix| header.starts_with(prefix))
        || (header.starts_with(b"RIFF") && header.ends_with(b"WEBP"))
        || header[4..8] == *b"ftyp"
}

/// Whether `items` holds nothing but bytes, or arrays of them, and is long or starts like an image.
fn is_media_array(items: &[Value]) -> bool {
    let mut bytes = Vec::new();
    items.iter().all(|item| collect_bytes(item, &mut bytes))
        && (bytes.len() > MAX_BYTE_ARRAY
            || bytes
                .first_chunk::<HEADER_LEN>()
                .is_some_and(is_media_header))
}

fn collect_bytes(value: &Value, bytes: &mut Vec<u8>) -> bool {
    if let Value::Array(items) = value {
        return items.iter().all(|item| collect_bytes(item, bytes));
    }
    let byte = value.as_i64().and_then(|n| {
        u8::try_from(n)
            .ok()
            .or_else(|| i8::try_from(n).ok().map(i8::cast_unsigned))
    });
    bytes.extend(byte);
    byte.is_some()
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde_json::json;

    use super::*;

    const HEADERS: [&[u8]; 9] = [
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR",
        b"\xff\xd8\xff\xe0\0\x10JFIF",
        b"GIF89a\x01\0\x01\0\x80\0",
        b"II*\0\x08\0\0\0\0\0\0\0",
        b"MM\0*\0\0\0\x08\0\0\0\0",
        b"RIFF\x24\0\0\0WEBPVP8 ",
        b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81",
        b"\0\0\0\x1cftypavif",
        b"\0\0\0\x18ftypheic",
    ];

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    fn small_image(header: &[u8]) -> Vec<u8> {
        let mut image = header.to_vec();
        image.resize(120, 0x5a);
        image
    }

    fn noise(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i * 167 + i / 7) % 251).expect("byte"))
            .collect()
    }

    fn cleaned(mut value: Value) -> (Value, RemovedMedia) {
        let removed = remove_media(&mut value);
        (value, removed)
    }

    #[test]
    fn a_small_image_is_found_in_every_common_format_and_encoding() {
        for header in HEADERS {
            let image = small_image(header);
            let base64 = STANDARD.encode(&image);
            assert!(base64.len() < MAX_ENCODED_RUN);
            for text in [
                base64.clone(),
                URL_SAFE_NO_PAD.encode(&image),
                hex(&image),
                hex(&image).to_ascii_uppercase(),
                format!("shot={base64}"),
                format!("<data>\n\t{}\n\t{}\n</data>", &base64[..68], &base64[68..]),
                format!("{}\r\n{}", &base64[..76], &base64[76..]),
            ] {
                assert!(contains_image(&text), "{header:?} in {text}");
                assert!(contains_binary_data(&text));
            }
        }
        for uri in [
            "data:image/bmp;base64,Qk0=",
            "see DATA:Image/svg+xml,%3Csvg",
        ] {
            assert!(contains_image(uri), "{uri}");
        }
    }

    #[test]
    fn a_long_blob_of_any_format_is_binary_data() {
        let blob = STANDARD.encode(noise(600));
        let wrapped = blob
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).expect("ascii"))
            .collect::<Vec<_>>()
            .join("\r\n");
        for text in [blob, wrapped, hex(&noise(300))] {
            assert!(contains_binary_data(&text), "{text}");
            assert!(!contains_image(&text), "{text}");
        }
    }

    #[test]
    fn ordinary_metadata_is_left_alone() {
        let values = json!({
            "sha256": hex(&noise(32)),
            "sha512": hex(&noise(64)),
            "starts_like_a_jpeg": hex(&[&b"\xff\xd8\xff\xe0"[..], &noise(28)].concat()),
            "public_key": URL_SAFE_NO_PAD.encode(noise(32)),
            "signature": URL_SAFE_NO_PAD.encode([&b"\xff\xd8\xff\xe0"[..], &noise(60)].concat()),
            "padded_signature": STANDARD.encode([&b"GIF89a"[..], &noise(58)].concat()),
            "rsa_signature": STANDARD.encode(noise(256)),
            "digests": vec![hex(&noise(32)); 40],
            "url": format!("https://cdn.example/image/png/{}?q={}", "a-b_c/".repeat(20), "x".repeat(200)),
            "path": "/usr/share/image/logo",
            "error": "nft: Permission denied (os error 13)\nrun as root",
            "prose": "no punctuation here at all ".repeat(60),
            "lines": "a list of words\n".repeat(80),
            "mode": "metadata_only",
            "ports": [22, 53, 80, 443, 853],
            "minutes_per_slot": vec![5; 288],
            "timestamps": (0..400).map(|i| 1_797_600_000 + i).collect::<Vec<_>>(),
            "grant_id": "grn_0123456789abcdef0123456789abcdef",
            "nothing": null,
            "count": 3,
            "ok": true,
        });
        let (after, removed) = cleaned(values.clone());
        assert_eq!(after, values);
        assert!(removed.is_empty());
    }

    #[test]
    fn only_the_image_is_replaced_and_only_its_size_is_kept() {
        let image = STANDARD.encode(small_image(HEADERS[0]));
        let marker = |bytes: usize| json!({ "removed": "image_data", "bytes": bytes });
        let pixels = vec![vec![200, 30, 7]; 400];
        let pixels_len = json!(pixels).to_string().len();
        let (after, removed) = cleaned(json!({
            "target": "bad.example",
            "content_type": "image/png",
            "header": "Content-Type: video/mp4",
            "nested": [{ "body": image, "kept": 1 }],
            "pixels": pixels,
            "signed_bytes": [[-1, -40, -1], [-32, 0, 16, 74, 70, 73, 70, 0, 1]],
        }));
        assert_eq!(
            after,
            json!({
                "target": "bad.example",
                "content_type": marker(9),
                "header": marker(23),
                "nested": [{ "body": marker(image.len()), "kept": 1 }],
                "pixels": marker(pixels_len),
                "signed_bytes": marker(40),
            })
        );
        assert_eq!(removed.values, 5);
        assert_eq!(removed.bytes, 9 + 23 + image.len() + pixels_len + 40);

        let (after, removed) = cleaned(Value::from(image.as_str()));
        assert_eq!(after, marker(image.len()));
        assert_eq!(removed.values, 1);
    }

    #[test]
    fn an_image_in_a_key_is_removed_with_its_value() {
        let image = STANDARD.encode(small_image(HEADERS[1]));
        let blob = STANDARD.encode(noise(600));
        let (after, removed) = cleaned(json!({
            image: "small",
            blob: 2,
            "removed_field_1": "kept",
            "reason": "kept",
        }));
        let fields = after.as_object().expect("object");
        assert_eq!(
            fields.keys().collect::<Vec<_>>(),
            [
                "reason",
                "removed_field_1",
                "removed_field_2",
                "removed_field_3"
            ]
        );
        assert_eq!(after["removed_field_1"], "kept");
        assert_eq!(removed.values, 2);
    }
}
