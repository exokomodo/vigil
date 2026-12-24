//! Checks the console's hand-written copies of server responses against the Rust types.

use std::collections::BTreeMap;

use serde_json::Value;
use vigil_core::starter_profile_catalog;
use vigil_server::db::AssignedUserRecord;

const CONSOLE_SOURCE: &str = include_str!("../../../web/src/app.ts");

fn interface_fields(source: &str, name: &str) -> BTreeMap<String, String> {
    let header = format!("interface {name} {{");
    source
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| *line != "}")
        .map(|line| {
            let (field, kind) = line
                .trim()
                .trim_end_matches(';')
                .split_once(": ")
                .expect("interface field");
            (field.to_owned(), kind.to_owned())
        })
        .collect()
}

fn typescript_type(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "boolean",
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_string) => {
            "string[]"
        }
        other => panic!("no console type for {other}"),
    }
}

#[test]
fn console_starter_profile_matches_the_server_response() {
    let console = interface_fields(CONSOLE_SOURCE, "StarterProfileMeta");

    for profile in starter_profile_catalog() {
        let Value::Object(fields) = serde_json::to_value(&profile).expect("serialize profile")
        else {
            panic!("a profile is not a JSON object");
        };
        let server: BTreeMap<String, String> = fields
            .iter()
            .map(|(field, value)| (field.clone(), typescript_type(value).to_owned()))
            .collect();
        assert_eq!(console, server, "profile {}", profile.id);
    }
}

#[test]
fn console_assigned_user_matches_the_dashboard_response() {
    let console = interface_fields(CONSOLE_SOURCE, "UserSummaryItem");
    let sample = AssignedUserRecord {
        id: "usr_1".to_owned(),
        display_name: "Sam".to_owned(),
        email: Some("sam@example.org".to_owned()),
        status: "active".to_owned(),
        created_at: 1_797_600_000,
        role: "viewer".to_owned(),
    };
    let Value::Object(fields) = serde_json::to_value(&sample).expect("serialize user") else {
        panic!("assigned user is not a JSON object");
    };
    let server: BTreeMap<String, String> = fields
        .iter()
        .map(|(field, value)| {
            let kind = if field == "email" {
                "string | null"
            } else {
                typescript_type(value)
            };
            (field.clone(), kind.to_owned())
        })
        .collect();
    assert_eq!(console, server);
}
