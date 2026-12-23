//! Runs the commands that read a signing key from, or store it in, a password manager.

use std::io::{self, Read, Write as _};
use std::process::{Child, Command, ExitStatus, Stdio};

use vigil_core::{KeyTextError, MODERATOR_KEY_TEXT_PREFIX, ModeratorKeypair, parse_moderator_key};
use zeroize::Zeroizing;

const MAX_OUTPUT_BYTES: usize = 16 * 1024;

/// Why a command did not yield a key. No message repeats the command or its output.
#[derive(Debug, thiserror::Error)]
pub enum KeyCommandError {
    #[error("the command contains a signing key. Name the entry that holds the key instead")]
    HoldsKey,

    #[error("the command could not be run: {0}")]
    Io(#[from] io::Error),

    #[error("the command failed ({0})")]
    Failed(ExitStatus),

    #[error("the command printed nothing")]
    Empty,

    #[error("the command printed more than {MAX_OUTPUT_BYTES} bytes, which is not a key")]
    TooLong,

    #[error("the command printed something that is not text")]
    NotText,

    #[error("the command did not print a usable key: {0}")]
    Unusable(#[from] KeyTextError),
}

/// Read a signing key from what `command` prints.
pub fn read_key(command: &str) -> Result<ModeratorKeypair, KeyCommandError> {
    let mut child = shell(command)?.stdout(Stdio::piped()).spawn()?;
    let mut buffer = Zeroizing::new(vec![0u8; MAX_OUTPUT_BYTES + 1]);
    let read = match child.stdout.take() {
        Some(mut stdout) => read_up_to(&mut stdout, &mut buffer),
        None => Ok(0),
    };
    let output = match read {
        Ok(len) if len > MAX_OUTPUT_BYTES => {
            stop(&mut child);
            return Err(KeyCommandError::TooLong);
        }
        Ok(len) => &buffer[..len],
        Err(e) => {
            stop(&mut child);
            return Err(e.into());
        }
    };

    let status = child.wait()?;
    if !status.success() {
        return Err(KeyCommandError::Failed(status));
    }
    if output.trim_ascii().is_empty() {
        return Err(KeyCommandError::Empty);
    }
    let text = std::str::from_utf8(output).map_err(|_| KeyCommandError::NotText)?;
    Ok(parse_moderator_key(text)?)
}

/// Run `command` with one line holding the key on its standard input, and discard what it prints.
pub fn store_key(command: &str, key_text: &str) -> Result<(), KeyCommandError> {
    let mut child = shell(command)?
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let line = Zeroizing::new([key_text, "\n"].concat());
    let written = child
        .stdin
        .take()
        .map_or(Ok(()), |mut stdin| stdin.write_all(line.as_bytes()));
    let status = child.wait()?;
    if !status.success() {
        return Err(KeyCommandError::Failed(status));
    }
    match written {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut len = 0;
    while len < buffer.len() {
        match source.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(len)
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn holds_key(command: &str) -> bool {
    let command = Zeroizing::new(command.to_ascii_lowercase());
    command
        .split(MODERATOR_KEY_TEXT_PREFIX)
        .skip(1)
        .any(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
}

fn shell(command: &str) -> Result<Command, KeyCommandError> {
    if holds_key(command) {
        return Err(KeyCommandError::HoldsKey);
    }
    Ok(platform_shell(command))
}

#[cfg(not(windows))]
fn platform_shell(command: &str) -> Command {
    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(command);
    shell
}

#[cfg(windows)]
fn platform_shell(command: &str) -> Command {
    use std::os::windows::process::CommandExt as _;

    let mut shell = Command::new("cmd.exe");
    shell
        .args(["/D", "/S", "/C"])
        .raw_arg(format!("\"{command}\""));
    shell
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_may_name_the_key_prefix_but_not_hold_a_key() {
        for allowed in [
            "pass show vigil/signing-key",
            "pass show vigil | grep '^vigil_mod_v1_'",
            "grep vigil_mod_v1_",
        ] {
            assert!(!holds_key(allowed), "{allowed} was refused");
        }
        assert!(holds_key("echo vigil_mod_v1_0123"));
        assert!(holds_key("grep vigil_mod_v1_ | echo VIGIL_MOD_V1_0123"));
    }
}
