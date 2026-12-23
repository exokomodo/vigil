//! Rules for new passwords, and password checks that take the same work whether or not the account
//! exists.

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinError;

use crate::api::generate_random_token;
use crate::db::{hash_password, verify_password};

/// Password hashes computed at the same time. Anyone can ask for one, and each takes a processor core
/// and about 19 MiB of memory for a moment. Further requests wait their turn.
const MAX_CONCURRENT_CHECKS: usize = 2;

/// Fewest characters in a new moderator password. NIST SP 800-63B-4 asks for 15 where the password is the
/// only factor, as it is here.
pub const MIN_PASSWORD_CHARS: usize = 15;

/// Why a new password was not accepted. Messages never contain the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRefusal {
    /// Fewer than [`MIN_PASSWORD_CHARS`] characters.
    #[error("the password must have at least {MIN_PASSWORD_CHARS} characters")]
    TooShort,

    /// The same as the email address of the account.
    #[error("the password must not be the email address of the account")]
    IsEmail,
}

/// Check a password chosen for the account with `email`. Applies when a password is set, not at sign-in,
/// so accounts with an older, shorter password keep working.
///
/// # Errors
///
/// Returns [`PasswordRefusal`] if the password is too short or is the email address.
pub fn check_new_password(password: &str, email: &str) -> Result<(), PasswordRefusal> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordRefusal::TooShort);
    }
    if password.trim().to_lowercase() == email.trim().to_lowercase() {
        return Err(PasswordRefusal::IsEmail);
    }
    Ok(())
}

/// Verifies sign-in passwords.
pub struct PasswordChecker {
    /// Hash of a random password that nobody knows, checked when there is no account.
    decoy_hash: String,
    permits: Arc<Semaphore>,
}

impl Default for PasswordChecker {
    fn default() -> Self {
        Self {
            decoy_hash: hash_password(&generate_random_token())
                .expect("Argon2id accepts a random token"),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CHECKS)),
        }
    }
}

impl PasswordChecker {
    /// Whether `password` matches `stored_hash`. Without a hash it does the same work and says no.
    ///
    /// # Errors
    ///
    /// Returns [`JoinError`] if the check did not finish.
    pub async fn verify(
        &self,
        password: String,
        stored_hash: Option<&str>,
    ) -> Result<bool, JoinError> {
        let exists = stored_hash.is_some();
        let hash = stored_hash.unwrap_or(&self.decoy_hash).to_owned();
        let permit = Arc::clone(&self.permits).acquire_owned().await;
        let matches = tokio::task::spawn_blocking(move || {
            // Held here, because the check carries on if the caller goes away.
            let _permit = permit;
            verify_password(&password, &hash)
        })
        .await?;
        Ok(exists && matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The algorithm, version and cost parameters of a hash, without its salt and digest.
    fn cost(hash: &str) -> Vec<&str> {
        hash.split('$').take(4).collect()
    }

    #[tokio::test]
    async fn missing_account_costs_the_same_check_and_never_matches() {
        let checker = PasswordChecker::default();
        let password = generate_random_token();
        let stored = hash_password(&password).expect("hash");
        assert_eq!(cost(&checker.decoy_hash), cost(&stored));

        for (candidate, hash, expected) in [
            (password.clone(), Some(stored.as_str()), true),
            (generate_random_token(), Some(stored.as_str()), false),
            (password, None, false),
        ] {
            let matches = checker.verify(candidate, hash).await.expect("check");
            assert_eq!(matches, expected);
        }
    }
}
