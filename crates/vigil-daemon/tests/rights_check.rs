//! The program `vigil-rights-check`, started as systemd starts it: with one connection as standard input.
//!
//! It reads the files of the computer that runs the test, so the answer has to be the one that this test gets from them.
//! `make test/deb` checks each answer with rules of its own.
#![cfg(target_os = "linux")]

use std::io::Read as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use vigil_daemon::health::{lack_root_answer, people_lack_root};

fn run(stream: UnixStream) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil-rights-check"))
        .stdin(std::os::fd::OwnedFd::from(stream))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("start the helper")
}

#[test]
fn it_answers_one_word_without_being_asked_anything() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("check.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let mut client = UnixStream::connect(&path).expect("connect");
    let (stream, _) = listener.accept().expect("accept");
    let output = run(stream);
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("read");

    let expected = lack_root_answer(people_lack_root(Path::new("/etc")));
    assert!(answer == format!("{expected}\n"), "another answer");
    assert!(output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[test]
fn a_caller_that_does_not_own_the_socket_learns_nothing() {
    // Without a file there is no owner.
    let (mut client, stream) = UnixStream::pair().expect("pair");
    let output = run(stream);
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("read");
    assert!(answer == "unknown\n", "another answer");
    assert!(output.status.success());
    assert_eq!(output.stderr, b"a question from another account: refused\n");
}
