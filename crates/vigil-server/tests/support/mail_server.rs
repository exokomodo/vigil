//! A stand-in for the mail server of the operator.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

pub type Inbox = Arc<Mutex<Vec<String>>>;

/// A mail server on loopback without encryption. It keeps every message with the lines of its envelope.
pub async fn mail_server() -> (u16, Inbox) {
    let inbox = Inbox::default();
    let kept = Arc::clone(&inbox);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.split();
            let mut lines = BufReader::new(reader).lines();
            writer.write_all(b"220 ready\r\n").await.expect("greet");
            let (mut message, mut in_message) = (String::new(), false);
            while let Ok(Some(line)) = lines.next_line().await {
                message.push_str(&line);
                message.push('\n');
                if in_message && line != "." {
                    continue;
                }
                if in_message {
                    kept.lock()
                        .expect("inbox")
                        .push(std::mem::take(&mut message));
                }
                in_message = line == "DATA";
                let refused = line.starts_with("RCPT") && line.contains("nobody@");
                let reply = match (in_message, refused) {
                    (true, _) => "354 go on\r\n",
                    (_, true) => "550 no such mailbox\r\n",
                    _ => "250 ok\r\n",
                };
                writer.write_all(reply.as_bytes()).await.expect("reply");
            }
        }
    });
    (port, inbox)
}
