//! Checks the console's hand-written copies of server responses against the Rust types.

use std::collections::BTreeMap;

use serde_json::Value;
use vigil_core::app_limits::{
    MAX_APP_LIMITS, MAX_COOL_DOWN_MINUTES, MAX_DAILY_BUDGET_MINUTES, MAX_LIMIT_APPS,
    MAX_LIMIT_ID_LEN, MAX_LIMIT_SCHEDULES, MAX_OPENS_PER_DAY,
};
use vigil_core::{AppCategory, starter_profile_catalog};
use vigil_server::db::AssignedUserRecord;

const CONSOLE_SOURCE: &str = include_str!("../../../web/src/app.ts");

const LIMIT_RULES: &str = include_str!("../../../web/dist/limit-rules.js");

/// The lines of `export const {name} = …`, without the first and the last.
fn constant_lines(name: &str, end: &str) -> Vec<String> {
    let header = format!("export const {name} = ");
    LIMIT_RULES
        .lines()
        .skip_while(|line| !line.starts_with(&header))
        .skip(1)
        .take_while(|line| *line != end)
        .map(|line| line.trim().trim_end_matches(',').to_owned())
        .collect()
}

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
        awaits_approval: true,
        others_await_approval: 1,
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

#[test]
fn the_limits_editor_offers_what_a_policy_may_hold() {
    let categories = AppCategory::ALL.map(|category| format!("\"{}\"", category.as_str()));
    assert_eq!(constant_lines("APP_CATEGORIES", "];"), categories);
    assert_eq!(
        constant_lines("BOUNDS", "};"),
        [
            format!("limits: {MAX_APP_LIMITS}"),
            format!("apps: {MAX_LIMIT_APPS}"),
            format!("windows: {MAX_LIMIT_SCHEDULES}"),
            format!("idLength: {MAX_LIMIT_ID_LEN}"),
            format!("minutesADay: {MAX_DAILY_BUDGET_MINUTES}"),
            format!("opensADay: {MAX_OPENS_PER_DAY}"),
            format!("breakMinutes: {MAX_COOL_DOWN_MINUTES}"),
        ]
    );
}
