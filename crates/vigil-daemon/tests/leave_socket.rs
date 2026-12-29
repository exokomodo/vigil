//! Who may use `vigil-daemon leave`, by what the kernel says about the other side of the socket.

#![cfg(target_os = "linux")]

use std::time::Duration;

use tokio::sync::mpsc;
use vigil_daemon::browser_link::listen;
use vigil_daemon::leave::{LeaveAnswer, LeaveCall, LeaveRequest, leave_calls};
use vigil_daemon::leave_link::{NamedAccount, ask_leave, offer_leave, serve_leave};

const REQUESTS: [LeaveRequest; 4] = [
    LeaveRequest::Look,
    LeaveRequest::Start { wait_days: 14 },
    LeaveRequest::Cancel,
    LeaveRequest::Confirm,
];

fn own_account() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Asks everything as this account, for which `account` is the named one.
async fn answers(account: NamedAccount) -> (Vec<LeaveAnswer>, mpsc::Receiver<LeaveCall>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("leave.sock");
    let (calls, asked) = leave_calls();
    let served = tokio::spawn(serve_leave(listen(&path).expect("listen"), account, calls));
    let mut answers = Vec::new();
    for request in REQUESTS {
        answers.push(ask_leave(&path, request).await.expect("an answer"));
    }
    served.abort();
    (answers, asked)
}

#[tokio::test]
async fn another_account_is_refused_and_the_daemon_does_not_hear_of_it() {
    if own_account() == 0 {
        eprintln!("skipped: root may do everything");
        return;
    }
    for (account, account_is_named) in [
        (NamedAccount::known(own_account() + 1), true),
        (NamedAccount::unknown(), true),
        (NamedAccount::default(), false),
    ] {
        let (answers, mut asked) = answers(account).await;
        let refused = LeaveAnswer::Refused { account_is_named };
        assert!(answers.iter().all(|answer| *answer == refused));
        assert!(asked.try_recv().is_err(), "a request got through");
    }
}

#[tokio::test]
async fn a_request_of_the_named_account_reaches_the_daemon_or_gets_no_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("leave.sock");
    let (calls, mut asked) = leave_calls();
    let name = own_account().to_string();
    // The name of an account can be its number, as for `usage-today`.
    let offered = tokio::spawn(offer_leave(path.clone(), Some(name), calls));
    let asking = tokio::spawn({
        let path = path.clone();
        async move {
            // Until the socket is there and the account was looked up.
            loop {
                match ask_leave(&path, LeaveRequest::Look).await {
                    Ok(LeaveAnswer::Refused { .. }) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    other => return other,
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    });
    let call = tokio::time::timeout(Duration::from_secs(30), asked.recv());
    let call = call.await.expect("in time").expect("a request");
    // The daemon ends before it answers. Nobody may take that for an answer.
    drop(call);
    asking.await.expect("asked").expect_err("no answer");
    offered.abort();
}
