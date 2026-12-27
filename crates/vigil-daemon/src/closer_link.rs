//! What the daemon says to `vigil-closer`, the helper that can end a program. So far it only asks whether the helper
//! works.

use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use vigil_core::{CLOSER_VERSION, CloserAnswer, CloserMessage, CloserRequest, LimitProblemReason};

/// How long a self-test may take. systemd starts the helper for it.
const TEST_TIME: Duration = Duration::from_secs(10);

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
    use tokio::io::AsyncBufReadExt as _;
    use tokio::net::UnixListener;

    use super::*;

    /// The result of a self-test with a helper that answers with `answer`, and what it was asked.
    async fn answered(answer: &'static str) -> (Result<(), LimitProblemReason>, String) {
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
        let result = self_test(&path).await;
        (result, helper.await.expect("asked"))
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
    }
}
