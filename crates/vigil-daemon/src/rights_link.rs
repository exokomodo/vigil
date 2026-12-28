//! What the daemon asks `vigil-rights-check`, the helper that may read the rules of `sudo`.

use std::io;
use std::path::Path;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;

use crate::health::read_lack_root_answer;

/// How long one answer may take. systemd starts the helper for it.
const ANSWER_TIME: Duration = Duration::from_secs(5);

/// How often to ask before the answer is unknown. One slow start must not look like a change.
const TRIES: u32 = 2;

/// How long [`ask`] can take. Ask this much before the answer is needed.
pub const LONGEST: Duration = ANSWER_TIME.saturating_mul(TRIES);

/// Longer than every answer.
const MAX_ANSWER_BYTES: u64 = 16;

/// Ask the helper that listens at `socket` whether every person is kept from becoming root. `None` if it does not know,
/// or did not say.
pub async fn ask(socket: &Path) -> Option<bool> {
    for _ in 0..TRIES {
        if let Ok(Ok(line)) = tokio::time::timeout(ANSWER_TIME, read_answer(socket)).await {
            return read_lack_root_answer(&line);
        }
    }
    None
}

async fn read_answer(socket: &Path) -> io::Result<Vec<u8>> {
    let stream = UnixStream::connect(socket).await?;
    let mut line = Vec::new();
    stream.take(MAX_ANSWER_BYTES).read_to_end(&mut line).await?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::UnixListener;

    use super::*;

    #[tokio::test]
    async fn only_a_clear_answer_counts() {
        for (answer, expected) in [
            ("yes\n", Some(true)),
            ("no\n", Some(false)),
            ("unknown\n", None),
            ("", None),
            ("yes\nand far more than anybody asked for\n", None),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("check.sock");
            let listener = UnixListener::bind(&path).expect("listen");
            let helper = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                // The daemon may stop reading before the end.
                let _ = stream.write_all(answer.as_bytes()).await;
            });
            assert_eq!(ask(&path).await, expected, "{answer}");
            helper.await.expect("asked");
        }
    }

    #[tokio::test]
    async fn a_helper_that_is_not_there_is_unknown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("check.sock");
        assert_eq!(ask(&path).await, None);
        // The file is there, and nobody listens.
        drop(UnixListener::bind(&path).expect("listen"));
        assert_eq!(ask(&path).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_helper_that_says_nothing_is_unknown_in_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("check.sock");
        let _listener = UnixListener::bind(&path).expect("listen");
        let began = tokio::time::Instant::now();
        assert_eq!(ask(&path).await, None);
        assert!(began.elapsed() <= LONGEST + Duration::from_millis(10));
    }
}
