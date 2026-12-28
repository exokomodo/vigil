//! The reviewed list of what the details of an audit entry may have.

use serde_json::Value;

const REVIEWED: &str = include_str!("../../testdata/audit_details.txt");

/// The reviewed actions, each with the names that its details may have.
fn reviewed() -> impl Iterator<Item = (&'static str, &'static str)> {
    REVIEWED
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(": "))
}

/// Whether everything in `details_json` has a name that was reviewed for `action`.
pub(super) fn are_reviewed(action: &str, details_json: &str) -> bool {
    let Ok(Value::Object(details)) = serde_json::from_str(details_json) else {
        return false;
    };
    let names = reviewed()
        .find(|(reviewed, _)| *reviewed == action)
        .map_or("", |(_, names)| names);
    details
        .keys()
        .all(|name| names.split(' ').any(|reviewed| reviewed == name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reviewed_names_pass() {
        for (action, details, expected) in [
            ("USER_CHECK_IN_CREATED", r#"{"check_in_id":"chk_1"}"#, true),
            ("USER_CHECK_IN_CREATED", "{}", true),
            (
                "USER_CHECK_IN_CREATED",
                r#"{"check_in_id":"chk_1","mood":"strong"}"#,
                false,
            ),
            // The name is known, but for another action.
            ("USER_CHECK_IN_CREATED", r#"{"reason":"x"}"#, false),
            ("NOT_IN_THE_LIST", "{}", true),
            ("NOT_IN_THE_LIST", r#"{"check_in_id":"chk_1"}"#, false),
            ("USER_CHECK_IN_CREATED", r#"["strong"]"#, false),
            ("USER_CHECK_IN_CREATED", "strong", false),
        ] {
            assert_eq!(are_reviewed(action, details), expected);
        }
    }

    #[test]
    fn the_list_is_sorted_and_names_nothing_twice() {
        let lines = REVIEWED.lines().filter(|line| !line.starts_with('#'));
        assert_eq!(lines.count(), reviewed().count(), "a line has no names");
        assert!(
            reviewed()
                .map(|(action, _)| action)
                .is_sorted_by(|a, b| a < b)
        );
        for (_, names) in reviewed() {
            assert!(names.split(' ').is_sorted_by(|a, b| a < b));
        }
    }

    #[test]
    fn no_name_is_that_of_a_private_text() {
        for (_, names) in reviewed() {
            for private in [
                "mood",
                "note",
                "user_reason",
                "domain",
                "app",
                "app_id",
                "email",
            ] {
                assert!(names.split(' ').all(|name| name != private));
            }
        }
    }
}
