//! `prove-key`: answers a key check-up, in which a moderator shows that they still have their key.

use clap::Args;
use vigil_core::KeyCheckChallenge;

use crate::signing_key::KeySource;
use crate::unix_now_secs;

#[derive(Debug, Args)]
pub struct ProveKey {
    /// The challenge from the console, starting with `vigil_key_check_v1_`.
    #[arg(long)]
    challenge: String,

    #[command(flatten)]
    key: KeySource,
}

pub fn prove_key(args: &ProveKey) -> Result<(), String> {
    let challenge = KeyCheckChallenge::parse(&args.challenge).map_err(|e| e.to_string())?;
    let signature = challenge
        .sign(&args.key.load()?)
        .map_err(|e| format!("{e}. Nothing was signed"))?;
    if unix_now_secs() >= challenge.expires_at {
        eprintln!(
            "warning: by this computer's clock the challenge has expired; get a new one if the console refuses it"
        );
    }
    // Escaped, because the text may come from somebody else and is shown in a terminal.
    eprintln!(
        "This proves that you have the key {} of the account {}, to the server with the public key {}.\n\
         It approves nothing. Paste the line below into the console.",
        challenge.moderator_key_id.escape_debug(),
        challenge.moderator_id.escape_debug(),
        challenge.server_pk_b64.escape_debug(),
    );
    println!("{signature}");
    Ok(())
}
