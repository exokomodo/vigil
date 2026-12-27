//! Text forms of the keys that people hold.
//!
//! A moderator signing key is one line that a password manager can store:
//! `vigil_mod_v1_` and 58 Crockford Base32 characters, which hold the 32-byte Ed25519 seed and the first
//! 4 bytes of `SHA256("exokomodo-vigil:key-checksum:mod:v1\n" || seed)`.
//!
//! `web/src/key-text.ts` implements the same format. Both are tested with `testdata/key_text_kat.json`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::ModeratorKeypair;
use crate::offline::{crockford_decode, crockford_encode};

/// Start of a moderator signing key in its text form.
pub const MODERATOR_KEY_TEXT_PREFIX: &str = "vigil_mod_v1_";

const FAMILY_PREFIX: &str = "vigil_";
const MODERATOR_KIND: &str = "mod";
const MODERATOR_VERSION: &str = "v1";
const MODERATOR_CHECKSUM_PREFIX: &[u8] = b"exokomodo-vigil:key-checksum:mod:v1\n";
const SEED_LEN: usize = 32;
const CHECKSUM_LEN: usize = 4;
const BODY_CHARS: usize = 58;

/// Why a key was not accepted. No message repeats any part of the key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyTextError {
    /// There is no text.
    #[error("no key was given")]
    Empty,

    /// The text does not start like a Vigil key.
    #[error("this is not a Vigil key: a signing key starts with {MODERATOR_KEY_TEXT_PREFIX}")]
    NotAVigilKey,

    /// The text is a Vigil key of another kind.
    #[error(
        "this is another kind of Vigil key: a signing key starts with {MODERATOR_KEY_TEXT_PREFIX}"
    )]
    WrongKind,

    /// The text is a signing key in a format that this version does not know.
    #[error("this signing key has a format that this version of Vigil does not know")]
    UnsupportedVersion,

    /// Characters are missing.
    #[error("the key is cut short: it has {found} of the {BODY_CHARS} characters after its prefix")]
    Truncated {
        /// Characters found after the prefix.
        found: usize,
    },

    /// There are more characters than a key has.
    #[error("the key is too long: it has {found} characters after its prefix, not {BODY_CHARS}")]
    TooLong {
        /// Characters found after the prefix.
        found: usize,
    },

    /// The length is right but the characters do not match the checksum.
    #[error("the key has a typing mistake: its checksum does not match")]
    Mistyped,

    /// The text starts as JSON but is not a key file.
    #[error("the key file is not valid: problem at line {line}, column {column}")]
    InvalidJson {
        /// Line of the problem, from 1.
        line: usize,
        /// Column of the problem.
        column: usize,
    },

    /// The secret key in a JSON key file is not 32 bytes of base64url.
    #[error("the secret key in the key file is damaged")]
    DamagedJsonSecret,

    /// The two halves in a JSON key file belong to different keys.
    #[error("the secret key and the public key in the key file do not belong together")]
    JsonKeyMismatch,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct ModeratorKeyFile {
    moderator_key_id: String,
    public_key_b64: String,
    secret_key_b64: String,
}

/// Write a moderator signing key as one line of text.
#[must_use]
pub fn moderator_key_text(keypair: &ModeratorKeypair) -> Zeroizing<String> {
    let seed = keypair.secret_bytes();
    let mut payload = Zeroizing::new([0u8; SEED_LEN + CHECKSUM_LEN]);
    payload[..SEED_LEN].copy_from_slice(&*seed);
    payload[SEED_LEN..].copy_from_slice(&moderator_checksum(&seed));
    let body = Zeroizing::new(crockford_encode(&*payload));
    Zeroizing::new([MODERATOR_KEY_TEXT_PREFIX, &body].concat())
}

/// Write a moderator signing key as the JSON of a key file.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if the JSON cannot be written.
pub fn moderator_key_json(
    keypair: &ModeratorKeypair,
) -> Result<Zeroizing<String>, serde_json::Error> {
    serde_json::to_string_pretty(&ModeratorKeyFile {
        moderator_key_id: keypair.key_id().to_owned(),
        public_key_b64: keypair.public_key().to_base64url(),
        secret_key_b64: keypair.secret_base64url(),
    })
    .map(Zeroizing::new)
}

/// Read a moderator signing key from its one-line text form or from the JSON of a key file.
///
/// In the text form, letter case, whitespace and hyphens do not matter, `O` is read as `0`, and `I` and
/// `L` are read as `1`.
///
/// # Errors
///
/// Returns a [`KeyTextError`] that says what is wrong with the text, without repeating any of it.
pub fn parse_moderator_key(text: &str) -> Result<ModeratorKeypair, KeyTextError> {
    if text.trim_start().starts_with('{') {
        parse_json(text)
    } else {
        parse_text(text)
    }
}

/// Whether a text that a person wrote seems to have a moderator signing key in it, whole or in part: a key as
/// one line, a key file, or the bare secret of either. It looks for the form only, so a mistyped key counts.
#[must_use]
pub fn contains_signing_key(text: &str) -> bool {
    let mut joined = Zeroizing::new(String::with_capacity(text.len()));
    joined.extend(
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_lowercase()),
    );
    joined.contains("vigil_mod_")
        || joined.contains("secret_key_b64")
        || joined.contains("privatekey") && text.contains("-----")
        || text
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .any(is_bare_secret)
}

/// Whether `word` has the length and the letters of a seed in base64url, or of the part of a key after its
/// prefix with a right checksum.
fn is_bare_secret(word: &str) -> bool {
    let has = |test: fn(&u8) -> bool| word.as_bytes().iter().any(test);
    let is_seed = word.len() == SEED_LEN.div_ceil(3) * 4 - 1
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase);
    is_seed
        || word.len() >= BODY_CHARS
            && parse_text(&Zeroizing::new([MODERATOR_KEY_TEXT_PREFIX, word].concat())).is_ok()
}

fn parse_json(text: &str) -> Result<ModeratorKeypair, KeyTextError> {
    let file: ModeratorKeyFile =
        serde_json::from_str(text).map_err(|e| KeyTextError::InvalidJson {
            line: e.line(),
            column: e.column(),
        })?;
    let seed = URL_SAFE_NO_PAD
        .decode(file.secret_key_b64.trim())
        .map(Zeroizing::new)
        .map_err(|_| KeyTextError::DamagedJsonSecret)?;
    let keypair = <&[u8; SEED_LEN]>::try_from(seed.as_slice())
        .map(ModeratorKeypair::from_secret_bytes)
        .map_err(|_| KeyTextError::DamagedJsonSecret)?;
    if keypair.public_key().to_base64url() != file.public_key_b64.trim() {
        return Err(KeyTextError::JsonKeyMismatch);
    }
    Ok(keypair)
}

fn parse_text(text: &str) -> Result<ModeratorKeypair, KeyTextError> {
    let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
    cleaned.extend(
        text.chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .map(|c| c.to_ascii_lowercase()),
    );
    if cleaned.is_empty() {
        return Err(KeyTextError::Empty);
    }

    let body = moderator_key_body(&cleaned)?;
    let found = body.chars().count();
    if found < BODY_CHARS {
        return Err(KeyTextError::Truncated { found });
    }
    if found > BODY_CHARS {
        return Err(KeyTextError::TooLong { found });
    }

    let payload = crockford_decode(body, SEED_LEN + CHECKSUM_LEN)
        .map(Zeroizing::new)
        .map_err(|_| KeyTextError::Mistyped)?;
    let (seed, checksum) = payload
        .split_first_chunk::<SEED_LEN>()
        .ok_or(KeyTextError::Mistyped)?;
    if moderator_checksum(seed) != checksum {
        return Err(KeyTextError::Mistyped);
    }
    Ok(ModeratorKeypair::from_secret_bytes(seed))
}

fn moderator_key_body(cleaned: &str) -> Result<&str, KeyTextError> {
    let after_family = cleaned
        .strip_prefix(FAMILY_PREFIX)
        .ok_or(KeyTextError::NotAVigilKey)?;
    if MODERATOR_KEY_TEXT_PREFIX.starts_with(cleaned) {
        return Err(KeyTextError::Truncated { found: 0 });
    }
    let (kind, after_kind) = after_family.split_once('_').unwrap_or((after_family, ""));
    if kind != MODERATOR_KIND {
        return Err(KeyTextError::WrongKind);
    }
    let (version, body) = after_kind.split_once('_').unwrap_or((after_kind, ""));
    if version != MODERATOR_VERSION {
        return Err(KeyTextError::UnsupportedVersion);
    }
    Ok(body)
}

fn moderator_checksum(seed: &[u8; SEED_LEN]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(MODERATOR_CHECKSUM_PREFIX)
        .chain_update(seed)
        .finalize();
    let mut checksum = [0u8; CHECKSUM_LEN];
    checksum.copy_from_slice(&digest[..CHECKSUM_LEN]);
    checksum
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../testdata/key_text_kat.json");

    #[derive(Deserialize)]
    struct Vectors {
        keys: Vec<KeyVector>,
        accepted: Vec<AcceptedVector>,
        refused: Vec<RefusedVector>,
    }

    #[derive(Deserialize)]
    struct KeyVector {
        seed_hex: String,
        public_key_b64: String,
        key_id: String,
        text: String,
    }

    #[derive(Deserialize)]
    struct AcceptedVector {
        name: String,
        text: String,
        key_id: String,
    }

    #[derive(Deserialize)]
    struct RefusedVector {
        name: String,
        text: String,
        error: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(VECTORS).expect("vectors")
    }

    fn seed_from_hex(hex: &str) -> [u8; SEED_LEN] {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("32 bytes")
    }

    fn error_name(error: &KeyTextError) -> &'static str {
        match error {
            KeyTextError::Empty => "empty",
            KeyTextError::NotAVigilKey => "not_a_vigil_key",
            KeyTextError::WrongKind => "wrong_kind",
            KeyTextError::UnsupportedVersion => "unsupported_version",
            KeyTextError::Truncated { .. } => "truncated",
            KeyTextError::TooLong { .. } => "too_long",
            KeyTextError::Mistyped => "mistyped",
            KeyTextError::InvalidJson { .. } => "invalid_json",
            KeyTextError::DamagedJsonSecret => "damaged_json_secret",
            KeyTextError::JsonKeyMismatch => "json_key_mismatch",
        }
    }

    fn assert_reveals_nothing(shown: &str, secret: &str) {
        for (start, _) in secret.char_indices() {
            if let Some(part) = secret[start..].get(..6) {
                assert!(!shown.contains(part), "the text repeats part of the key");
            }
        }
    }

    #[test]
    fn known_keys_have_the_known_text() {
        for vector in vectors().keys {
            let keypair = ModeratorKeypair::from_secret_bytes(&seed_from_hex(&vector.seed_hex));
            assert_eq!(*moderator_key_text(&keypair), vector.text);

            let parsed = parse_moderator_key(&vector.text).expect("parse");
            assert_eq!(parsed.secret_bytes(), keypair.secret_bytes());
            assert_eq!(parsed.public_key().to_base64url(), vector.public_key_b64);
            assert_eq!(parsed.key_id(), vector.key_id);
        }
    }

    #[test]
    fn a_signing_key_is_found_in_a_text() {
        let keypair = ModeratorKeypair::generate();
        let line = moderator_key_text(&keypair);
        let body = &line[MODERATOR_KEY_TEXT_PREFIX.len()..];
        let file = moderator_key_json(&keypair).expect("json");
        let seed = keypair.secret_base64url();
        let spaced: String = line.chars().flat_map(|c| [c, ' ']).collect();
        for text in [
            line.as_str(),
            &line[..30],
            &line.to_ascii_uppercase(),
            &spaced,
            body,
            &file,
            &seed,
            &format!("{seed}="),
        ] {
            assert!(contains_signing_key(text), "alone");
            assert!(
                contains_signing_key(&format!("Keep this: {text}, please.")),
                "in a sentence"
            );
        }
    }

    #[test]
    fn an_ordinary_text_has_no_signing_key() {
        for text in [
            "",
            "We talked on Sunday. Sam said the week was hard, and asked for a private key ring.",
            "Read https://example.com/a-long-title-with-many-words-and-hyphens-in-it before Friday",
            "a-title-of-forty-three-letters-and-hyphens-",
            "Vigil showed 3h 20m of video; look at vigil_model again",
        ] {
            assert!(!contains_signing_key(text), "{text}");
        }
    }

    #[test]
    fn harmless_differences_are_accepted() {
        for vector in vectors().accepted {
            let parsed = parse_moderator_key(&vector.text);
            assert_eq!(
                parsed.expect(&vector.name).key_id(),
                vector.key_id,
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn each_kind_of_damage_has_its_own_error_and_none_repeats_the_key() {
        for vector in vectors().refused {
            let error = parse_moderator_key(&vector.text).expect_err(&vector.name);
            assert_eq!(error_name(&error), vector.error, "{}", vector.name);
            let body = vector.text.rsplit('_').next().expect("body");
            assert_reveals_nothing(&format!("{error} {error:?}"), body);
        }
    }

    #[test]
    fn every_single_wrong_character_is_noticed() {
        let text = moderator_key_text(&ModeratorKeypair::generate());
        let start = MODERATOR_KEY_TEXT_PREFIX.len();
        for position in start..text.len() {
            for replacement in "0123456789ABCDEFGHJKMNPQRSTVWXYZ".chars() {
                if text[position..].starts_with(replacement) {
                    continue;
                }
                let mut changed = text.to_string();
                changed.replace_range(position..=position, &replacement.to_string());
                assert_eq!(
                    parse_moderator_key(&changed).expect_err("typing mistake"),
                    KeyTextError::Mistyped
                );
            }
        }
    }

    #[test]
    fn json_key_file_from_an_earlier_version_is_accepted() {
        let file = r#"{
  "moderator_key_id": "modkey_ELpoLIrRNROXHotW",
  "public_key_b64": "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc",
  "secret_key_b64": "ERERERERERERERERERERERERERERERERERERERERERE"
}
"#;
        let keypair = parse_moderator_key(file).expect("parse");
        assert_eq!(keypair.key_id(), "modkey_ELpoLIrRNROXHotW");
        assert_eq!(
            format!("{}\n", *moderator_key_json(&keypair).expect("write")),
            file
        );
    }

    #[test]
    fn damaged_json_key_file_is_refused_without_repeating_it() {
        let secret = "ERERERERERERERERERERERERERERERERERERERERERE";
        let public = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc";
        let file = |public: &str, secret: &str| {
            format!(
                r#"{{"moderator_key_id":"k","public_key_b64":"{public}","secret_key_b64":{secret}}}"#
            )
        };
        let quoted = |text: &str| format!("\"{text}\"");
        let other = ModeratorKeypair::generate().public_key().to_base64url();
        let cases = [
            (file(public, &quoted(&secret[..30])), "damaged_json_secret"),
            (file(public, &quoted("not base64!")), "damaged_json_secret"),
            (file(&other, &quoted(secret)), "json_key_mismatch"),
            (
                file(public, &format!("[{}]", quoted(secret))),
                "invalid_json",
            ),
            (format!("{{{}", quoted(secret)), "invalid_json"),
            (format!("{{\"{secret}"), "invalid_json"),
        ];
        for (text, expected) in cases {
            let error = parse_moderator_key(&text).expect_err(expected);
            assert_eq!(error_name(&error), expected);
            assert_reveals_nothing(&format!("{error} {error:?}"), secret);
        }
    }

    #[test]
    fn debug_output_of_a_keypair_has_no_secret() {
        let seed: [u8; SEED_LEN] = std::array::from_fn(|i| u8::try_from(i * 7 + 3).unwrap_or(0));
        let keypair = ModeratorKeypair::from_secret_bytes(&seed);
        let shown = format!("{keypair:?} {keypair:#?}");
        assert_reveals_nothing(&shown, &keypair.secret_base64url());
        assert_reveals_nothing(&shown, &moderator_key_text(&keypair));
        assert!(!shown.contains("3, 10, 17, 24"));
    }
}
