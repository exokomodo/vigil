//! The message with which somebody asks their ally to get in touch, by a button on their own device.
//!
//! It is a check-in with a fixed mood and a fixed sentence, so that it cannot say what was on the screen. The device
//! gives it an ID and the time at which the button was pressed. It may arrive late, and more than once.

use serde::{Deserialize, Serialize};

/// The mood of the check-in.
pub const ALLY_REQUEST_MOOD: &str = "tempted";

/// All that it says. A server takes no other text, so a new sentence needs a server that knows it.
pub const ALLY_REQUEST_NOTE: &str =
    "Please get in touch with me. (A fixed message, sent with a button on my device.)";

/// Which request it is, and when the person made it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedAt {
    /// 32 lowercase hexadecimal digits that the device chose at random. The same request always has the same ones.
    pub id: String,
    /// When the button was pressed, by the trusted time of the device (Unix seconds).
    pub at: u64,
}

/// The body of `POST /api/v1/user/{user_id}/check-ins` for such a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllyRequest {
    /// [`ALLY_REQUEST_MOOD`].
    pub mood: String,
    /// [`ALLY_REQUEST_NOTE`].
    pub note: String,
    /// What makes this a request and not an ordinary check-in.
    pub asked: AskedAt,
}

impl AllyRequest {
    /// The request with this ID, made at `at`.
    #[must_use]
    pub fn new(id: String, at: u64) -> Self {
        Self {
            mood: ALLY_REQUEST_MOOD.to_owned(),
            note: ALLY_REQUEST_NOTE.to_owned(),
            asked: AskedAt { id, at },
        }
    }

    /// Whether it has the fixed mood and sentence and an ID of the right form, and so can hold nothing else.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let id = &self.asked.id;
        self.mood == ALLY_REQUEST_MOOD
            && self.note == ALLY_REQUEST_NOTE
            && id.len() == 32
            && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_request_keeps_its_form() {
        const SENT: &str = r#"{"mood":"tempted","note":"Please get in touch with me. (A fixed message, sent with a button on my device.)","asked":{"id":"0123456789abcdef0123456789abcdef","at":1797600000}}"#;
        let request = AllyRequest::new(ID.to_owned(), 1_797_600_000);
        assert!(request.is_valid());
        assert_eq!(serde_json::to_string(&request).expect("json"), SENT);
        let read: AllyRequest = serde_json::from_str(SENT).expect("read");
        assert_eq!(read, request);
    }

    #[test]
    fn a_request_can_hold_nothing_else() {
        for id in [
            "",
            "0123",
            &ID.to_uppercase(),
            &format!("{ID}0"),
            &"é".repeat(16),
        ] {
            assert!(!AllyRequest::new(id.to_owned(), 1).is_valid());
        }
        let mut other = AllyRequest::new(ID.to_owned(), 1);
        other.note.push_str(" example.com");
        assert!(!other.is_valid());
        let mut other = AllyRequest::new(ID.to_owned(), 1);
        other.mood = "note".to_owned();
        assert!(!other.is_valid());
    }
}
