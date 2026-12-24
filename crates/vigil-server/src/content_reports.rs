//! Keeping everything but labels out of what a device reports about content.

use vigil_core::{ContentReport, TamperEventKind, TelemetryEvent, is_random_event_id};

/// Empty a content report that does not follow the contract, and return whether it did not. Its kind, time
/// and severity stay, so that it is still recorded and alerts. An ID that could hold text becomes `new_id`.
pub fn discard_malformed(event: &mut TelemetryEvent, new_id: impl FnOnce() -> String) -> bool {
    if event.kind != TamperEventKind::LocalAiFlagged || ContentReport::from_event(event).is_ok() {
        return false;
    }
    event.metadata = serde_json::json!({ "reason": "malformed_content_report" });
    if !is_random_event_id(&event.event_id) {
        event.event_id = new_id();
    }
    true
}
