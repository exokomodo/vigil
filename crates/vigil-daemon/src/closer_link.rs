//! What the daemon says to `vigil-closer`, the helper that can end a program.

use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use vigil_core::{
    CLOSER_VERSION, CloseOrder, CloserAnswer, CloserMessage, CloserRequest, LimitProblemReason,
};

/// How long a self-test may take. systemd starts the helper for it.
const TEST_TIME: Duration = Duration::from_secs(10);

/// How long an order may take. The helper gives a program 10 seconds to end by itself and 5 more to end by force.
const CLOSE_TIME: Duration = Duration::from_secs(20);

/// Far above the longest answer.
const MAX_ANSWER_BYTES: u64 = 256;

/// Ask the helper that listens at `socket` whether it could end a program. It ends none.
///
/// # Errors
///
/// Returns the reason to report if it could not, or did not say.
pub async fn self_test(socket: &Path) -> Result<(), LimitProblemReason> {
    let asked = tokio::time::timeout(TEST_TIME, ask(socket, CloserRequest::SelfTest)).await;
    match asked.unwrap_or(Err(LimitProblemReason::NoAnswer))? {
        CloserAnswer::SelfTestPassed => Ok(()),
        CloserAnswer::Refused(_) => Err(LimitProblemReason::Refused),
        // An answer to a question that nobody asked.
        CloserAnswer::Closed
        | CloserAnswer::AlreadyGone
        | CloserAnswer::Changed
        | CloserAnswer::StillRunning => Err(LimitProblemReason::NoAnswer),
    }
}

/// Order the helper that listens at `socket` to end a process.
///
/// # Errors
///
/// Returns the reason to report if it cannot be reached or does not answer.
pub async fn close(socket: &Path, order: CloseOrder) -> Result<CloserAnswer, LimitProblemReason> {
    let asked = tokio::time::timeout(CLOSE_TIME, ask(socket, CloserRequest::Close(order))).await;
    asked.unwrap_or(Err(LimitProblemReason::NoAnswer))
}

async fn ask(socket: &Path, request: CloserRequest) -> Result<CloserAnswer, LimitProblemReason> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|_| LimitProblemReason::HelperMissing)?;
    let version = CLOSER_VERSION;
    let mut line = serde_json::to_vec(&CloserMessage { version, request })
        .map_err(|_| LimitProblemReason::NoAnswer)?;
    line.push(b'\n');
    let mut answer = Vec::new();
    let talk = async {
        stream.write_all(&line).await?;
        let mut stream = stream.take(MAX_ANSWER_BYTES);
        stream.read_to_end(&mut answer).await
    };
    talk.await.map_err(|_| LimitProblemReason::NoAnswer)?;
    serde_json::from_slice(&answer).map_err(|_| LimitProblemReason::NoAnswer)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tokio::io::AsyncBufReadExt as _;
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;
    use vigil_core::CloserRefusal;

    use super::*;

    /// The result of a self-test with a helper that answers with `answer`, and what it was asked.
    async fn answered(answer: &'static str) -> (Result<(), LimitProblemReason>, String) {
        let (dir, helper) = helper_that_says(answer);
        let result = self_test(&dir.path().join("closer.sock")).await;
        (result, helper.await.expect("asked"))
    }

    /// A helper that answers once with `answer`, and returns what it was asked.
    fn helper_that_says(answer: &'static str) -> (TempDir, JoinHandle<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("closer.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let helper = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut stream = tokio::io::BufReader::new(stream);
            let mut asked = String::new();
            stream.read_line(&mut asked).await.expect("a line");
            stream.write_all(answer.as_bytes()).await.expect("answer");
            asked
        });
        (dir, helper)
    }

    #[tokio::test]
    async fn an_order_names_one_process_and_its_answer_comes_back() {
        let order = CloseOrder {
            pid: 42,
            start_time: 98_765,
            uid: 1000,
            comm_b64: "Z2FtZQ==".to_owned(),
        };
        let (dir, helper) = helper_that_says("{\"refused\":\"never_closed\"}\n");
        let answer = close(&dir.path().join("closer.sock"), order.clone()).await;
        let refused = CloserAnswer::Refused(CloserRefusal::NeverClosed);
        assert_eq!(answer, Ok(refused));
        let asked = helper.await.expect("asked");
        let request = CloserRequest::parse(asked.trim_end().as_bytes());
        assert_eq!(request, Ok(CloserRequest::Close(order.clone())));

        let (dir, _helper) = helper_that_says("");
        let answer = close(&dir.path().join("closer.sock"), order.clone()).await;
        assert_eq!(answer, Err(LimitProblemReason::NoAnswer));
        let nobody = close(&dir.path().join("other.sock"), order).await;
        assert_eq!(nobody, Err(LimitProblemReason::HelperMissing));
    }

    #[tokio::test]
    async fn only_a_passed_self_test_counts() {
        for (answer, expected) in [
            ("\"self_test_passed\"\n", Ok(())),
            (
                "{\"refused\":\"not_permitted\"}\n",
                Err(LimitProblemReason::Refused),
            ),
            ("\"closed\"\n", Err(LimitProblemReason::NoAnswer)),
            ("\"of the future\"\n", Err(LimitProblemReason::NoAnswer)),
            ("", Err(LimitProblemReason::NoAnswer)),
        ] {
            let (result, asked) = answered(answer).await;
            assert_eq!(result, expected, "{answer}");
            let request = CloserRequest::parse(asked.trim_end().as_bytes());
            assert_eq!(request, Ok(CloserRequest::SelfTest));
        }
    }

    #[tokio::test]
    async fn a_helper_that_is_not_there_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("closer.sock");
        let missing = Err(LimitProblemReason::HelperMissing);
        assert_eq!(self_test(&path).await, missing);
        // The file is there, and nobody listens.
        drop(UnixListener::bind(&path).expect("listen"));
        assert_eq!(self_test(&path).await, missing);
    }

    #[tokio::test(start_paused = true)]
    async fn a_helper_that_says_nothing_does_not_hold_the_daemon_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("closer.sock");
        let _listener = UnixListener::bind(&path).expect("listen");
        let silent = Err(LimitProblemReason::NoAnswer);
        assert_eq!(self_test(&path).await, silent);
        let order = CloseOrder {
            pid: 42,
            start_time: 1,
            uid: 1000,
            comm_b64: "Z2FtZQ==".to_owned(),
        };
        let silent = Err(LimitProblemReason::NoAnswer);
        assert_eq!(close(&path, order).await, silent);
    }
}
