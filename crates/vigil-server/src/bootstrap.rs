//! The one-time token that creates the first operator of a new server.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::notify::constant_time_str_eq;

/// Environment variable an operator can supply the token in.
pub const BOOTSTRAP_TOKEN_ENV: &str = "VIGIL_BOOTSTRAP_TOKEN";

/// Request header that carries the token.
pub const BOOTSTRAP_TOKEN_HEADER: &str = "X-Bootstrap-Token";

/// Shortest token accepted from an operator. A random one of this length has at least 128 bits even
/// in hexadecimal, which is why guesses are not rate limited.
pub const MIN_BOOTSTRAP_TOKEN_LEN: usize = 32;

/// Why a token supplied by the operator was not accepted. Messages never contain the token.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapTokenError {
    /// Both the environment variable and the file were given.
    #[error("set {BOOTSTRAP_TOKEN_ENV} or --bootstrap-token-file, not both")]
    TwoSources,

    /// The token file could not be read as text.
    #[error("cannot read the bootstrap token file {path}: {source}")]
    File {
        /// File that was given.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },

    /// The token is short, or could not be sent in an HTTP header.
    #[error(
        "the bootstrap token must be at least {MIN_BOOTSTRAP_TOKEN_LEN} printable ASCII characters without spaces; create one with `openssl rand -hex 32`"
    )]
    Unusable,
}

/// The expected bootstrap token, held only as a hash.
pub struct BootstrapToken {
    digest: String,
}

impl BootstrapToken {
    /// Create a random 256-bit token, returned with the only copy of its plain text.
    #[must_use]
    pub fn generate() -> (Self, String) {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let digest = digest(&token);
        (Self { digest }, token)
    }

    /// Accept a token chosen by the operator, ignoring surrounding whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapTokenError::Unusable`] if it is too short or not printable ASCII.
    pub fn parse(token: &str) -> Result<Self, BootstrapTokenError> {
        let token = token.trim();
        if token.len() < MIN_BOOTSTRAP_TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(BootstrapTokenError::Unusable);
        }
        Ok(Self {
            digest: digest(token),
        })
    }

    /// Read the operator's token from the value of [`BOOTSTRAP_TOKEN_ENV`] or from a file.
    /// Returns `None` if neither was given. A variable that is set but empty is an error.
    ///
    /// # Errors
    ///
    /// Returns [`BootstrapTokenError`] if both were given, or the token cannot be read or used.
    pub fn from_operator(
        env: Option<OsString>,
        file: Option<&Path>,
    ) -> Result<Option<Self>, BootstrapTokenError> {
        let token = match (env, file) {
            (None, None) => return Ok(None),
            (Some(_), Some(_)) => return Err(BootstrapTokenError::TwoSources),
            (Some(value), None) => value
                .into_string()
                .map_err(|_| BootstrapTokenError::Unusable)?,
            (None, Some(path)) => {
                std::fs::read_to_string(path).map_err(|source| BootstrapTokenError::File {
                    path: path.to_owned(),
                    source,
                })?
            }
        };
        Self::parse(&token).map(Some)
    }

    /// Hash of the token, by which the database knows that it was used.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Whether `candidate` is this token. Compares hashes in constant time.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        constant_time_str_eq(&self.digest, &digest(candidate))
    }
}

fn digest(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_distinct_and_match_only_themselves() {
        let (first, first_text) = BootstrapToken::generate();
        let (_, second_text) = BootstrapToken::generate();
        assert_ne!(first_text, second_text);
        assert!(first.matches(&first_text));
        assert!(!first.matches(&second_text));
        assert!(!first.matches(""));
        assert!(BootstrapToken::parse(&first_text).is_ok());
    }

    #[test]
    fn weak_or_unsendable_tokens_are_refused() {
        let (_, token) = BootstrapToken::generate();
        let short = &token[..MIN_BOOTSTRAP_TOKEN_LEN - 1];
        let with_space = format!("{token} {token}");
        for token in ["", "  \n", short, &with_space, &"\u{e9}".repeat(40)] {
            assert!(BootstrapToken::parse(token).is_err(), "{token:?}");
        }
    }

    #[test]
    fn operator_token_comes_from_the_variable_or_the_file() {
        let (_, text) = BootstrapToken::generate();
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("token");
        std::fs::write(&path, format!("{text}\n")).expect("write");

        let none = BootstrapToken::from_operator(None, None).expect("none");
        assert!(none.is_none());
        for (env, file) in [
            (Some(text.clone().into()), None),
            (None, Some(path.as_path())),
        ] {
            let token = BootstrapToken::from_operator(env, file).expect("token");
            assert!(token.expect("some").matches(&text));
        }
    }

    #[test]
    fn a_bad_operator_token_is_an_error_and_not_a_generated_one() {
        let missing = Path::new("/nonexistent/vigil-bootstrap-token");
        assert!(matches!(
            BootstrapToken::from_operator(None, Some(missing)),
            Err(BootstrapTokenError::File { .. })
        ));
        assert!(matches!(
            BootstrapToken::from_operator(Some(OsString::new()), Some(missing)),
            Err(BootstrapTokenError::TwoSources)
        ));
        assert!(matches!(
            BootstrapToken::from_operator(Some(OsString::new()), None),
            Err(BootstrapTokenError::Unusable)
        ));
    }
}
