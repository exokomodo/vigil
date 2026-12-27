//! The program `vigil-closer`, started as systemd starts it: with one connection as standard input.
#![cfg(target_os = "linux")]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Output, Stdio};

use vigil_core::{
    CLOSER_VERSION, CloseOrder, CloserAnswer, CloserMessage, CloserRefusal, CloserRequest,
    ObservedProcess,
};

fn ask(request: CloserRequest) -> (CloserAnswer, Output) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("closer.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let mut client = UnixStream::connect(&path).expect("connect");
    let (stream, _) = listener.accept().expect("accept");
    let helper = Command::new(env!("CARGO_BIN_EXE_vigil-closer"))
        .stdin(std::os::fd::OwnedFd::from(stream))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the helper");
    let message = CloserMessage {
        version: CLOSER_VERSION,
        request,
    };
    let mut line = serde_json::to_vec(&message).expect("json");
    line.push(b'\n');
    client.write_all(&line).expect("send");
    let output = helper.wait_with_output().expect("the helper ends");
    let mut answer = String::new();
    BufReader::new(client).read_line(&mut answer).expect("read");
    (serde_json::from_str(&answer).expect("an answer"), output)
}

#[test]
fn it_answers_once_and_logs_no_name() {
    let mut child = Command::new("sleep").arg("60").spawn().expect("start");
    let read = |file: &str| std::fs::read(format!("/proc/{}/{file}", child.id())).expect("read");
    let (stat, status) = (read("stat"), read("status"));
    // The helper reads the real group, so the order has to differ in something else.
    let session = b"0::/user.slice/user-1000.slice/x.scope\n";
    let process = ObservedProcess::from_proc(&stat, &status, &read("comm"), session);
    let mut order = CloseOrder::new(child.id(), &process.expect("a process"));
    order.start_time += 1;
    let (answer, output) = ask(CloserRequest::Close(order));
    let still_runs = child.try_wait().expect("wait").is_none();
    child.kill().expect("kill");
    child.wait().expect("wait");

    let refused = CloserAnswer::Refused(CloserRefusal::OtherStartTime);
    assert_eq!(answer, refused);
    assert!(still_runs);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    let log = String::from_utf8(output.stderr).expect("text");
    assert!(log.contains(&child.id().to_string()), "{log}");
    assert!(!log.contains("sleep"), "{log}");
}

#[test]
fn the_self_test_says_whether_it_has_the_right_to_end_programs_of_others() {
    let may_signal = Command::new("sh")
        .args(["-c", "kill -0 1"])
        .stderr(Stdio::null())
        .status()
        .expect("start");
    let (answer, _) = ask(CloserRequest::SelfTest);
    let expected = if may_signal.success() {
        CloserAnswer::SelfTestPassed
    } else {
        CloserAnswer::Refused(CloserRefusal::NotPermitted)
    };
    assert_eq!(answer, expected);
}
