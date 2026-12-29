//! A database from an earlier release is upgraded in place, keeps every row, and is never opened by a
//! release that does not know its schema.

use std::path::Path;

use rusqlite::Connection;
use serde_json::json;
use uuid::Uuid;
use vigil_core::{OfflineSecret, ServerKeypair};
use vigil_server::db::{
    Database, DbError, Inviter, ModeratorInvitation, NewDevice, SCHEMA_VERSION, sha256_hex,
};
use vigil_server::generate_master_key;

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const MOD: &str = "mod_primary";
const LAPTOP: &str = "dev_laptop";

/// Tables whose rows are the record people rely on.
const KEPT: [&str; 7] = [
    "tamper_events",
    "heartbeats",
    "audit_log",
    "gaps",
    "server_outages",
    "policies",
    "devices",
];

const TRIGGERS: [&str; 6] = [
    "gaps_never_deleted",
    "gaps_never_replaced",
    "gaps_only_closed_once",
    "server_outages_never_deleted",
    "server_outages_never_replaced",
    "server_outages_never_changed",
];

/// Build a database in the shape of the releases before the log chain and the schema version, with
/// a row in each table that matters.
fn old_database(path: &Path, key: [u8; 32]) {
    let db = Database::open(path, key).expect("create");
    db.create_user(SAM, SAM, None, T0).expect("user");
    let password = Uuid::new_v4().to_string();
    db.create_moderator(MOD, MOD, MOD, &password, "pk", "kid", T0)
        .expect("moderator");
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: "",
        offline_secret: &OfflineSecret::parse_encoded(&"ab".repeat(32)).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    drop(db);

    let conn = Connection::open(path).expect("open directly");
    conn.execute_batch(
        "DROP INDEX idx_audit_log_chain_number;
         DROP INDEX idx_tamper_events_chain_number;
         ALTER TABLE audit_log DROP COLUMN chain_number;
         ALTER TABLE audit_log DROP COLUMN prev_hash;
         ALTER TABLE audit_log DROP COLUMN entry_hash;
         ALTER TABLE tamper_events DROP COLUMN chain_number;
         ALTER TABLE tamper_events DROP COLUMN prev_hash;
         ALTER TABLE tamper_events DROP COLUMN entry_hash;
         DROP TABLE log_chain;
         DROP TABLE log_checkpoint;
         ALTER TABLE cross_check_findings DROP COLUMN evidence_json;
         DROP TABLE heartbeat_deletions;
         PRAGMA user_version = 0;",
    )
    .expect("old schema");
    let t0 = i64::try_from(T0).expect("time");
    conn.execute_batch(&format!(
        "INSERT INTO audit_log (actor_type, actor_id, action, target_id, details_json, created_at)
         VALUES ('system', 'old', 'OLD_ENTRY', NULL, '{{}}', {t0});
         INSERT INTO tamper_events
            (id, device_id, seq, event_ts, received_at, severity, kind, metadata_json)
         VALUES ('evt_old', '{LAPTOP}', 1, {t0}, {t0}, 'WARN', 'CLOCK_TAMPER', '{{}}');
         INSERT INTO heartbeats (device_id, seq, device_unix_ts, received_at,
            monotonic_uptime_sec, active_policy_version, protection_tier, health_flags_json,
            counters_json)
         VALUES ('{LAPTOP}', 1, {t0}, {t0}, 10, 1, 'TIER_2_HARDENED', '{{}}', '{{}}');
         INSERT INTO policies (id, user_id, device_id, version, payload_jcs, payload_sha256,
            moderator_key_id, signature_b64, created_at)
         VALUES ('pol_old', '{SAM}', NULL, 1, '{{}}', 'sha', 'kid', 'sig', {t0});
         INSERT INTO gaps (device_id, kind, started_at, detected_at, ended_at, after_seq)
         VALUES ('{LAPTOP}', 'silence', {t0}, {t0}, {t0} + 60, 1);
         INSERT INTO server_outages (started_at, ended_at) VALUES ({t0}, {t0} + 30);"
    ))
    .expect("old rows");
}

fn user_version(conn: &Connection) -> u32 {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .expect("user_version")
}

fn counts(conn: &Connection) -> Vec<i64> {
    KEPT.iter()
        .map(|table| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .expect("count")
        })
        .collect()
}

fn schema(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT COALESCE(sql, name) FROM sqlite_master ORDER BY name")
        .expect("prepare");
    stmt.query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("schema")
}

fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        [table, column],
        |r| r.get(0),
    )
    .expect("column")
}

#[test]
fn an_old_database_is_upgraded_in_place_and_keeps_every_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    let before = counts(&Connection::open(&path).expect("open"));
    assert!(before.iter().all(|&n| n == 1), "{before:?}");

    let db = Database::open(&path, key).expect("upgrade");
    db.append_audit_log("system", "test", "AFTER_UPGRADE", None, &json!({}), T0)
        .expect("append");
    assert!(
        db.sign_log_checkpoint_if_due(&ServerKeypair::generate(), T0)
            .expect("sign")
    );
    drop(db);

    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    let deleted_before: Option<i64> = conn
        .query_row(
            "SELECT deleted_before FROM heartbeat_deletions WHERE device_id = ?1",
            [LAPTOP],
            |r| r.get(0),
        )
        .expect("the old device is known to have lost no heartbeat");
    assert_eq!(deleted_before, None);
    let mut after = counts(&conn);
    after[2] -= 1; // the entry appended after the upgrade
    assert_eq!(after, before);
    assert!(has_column(&conn, "audit_log", "chain_number"));
    assert!(has_column(&conn, "cross_check_findings", "evidence_json"));
    let triggers: Vec<String> = TRIGGERS
        .iter()
        .filter(|name| {
            conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?1)",
                [name],
                |r| r.get::<_, bool>(0),
            )
            .expect("trigger")
        })
        .map(ToString::to_string)
        .collect();
    assert_eq!(triggers, TRIGGERS);
    let older: i64 = conn
        .query_row("SELECT older_audit_rows FROM log_chain", [], |r| r.get(0))
        .expect("chain");
    assert_eq!(older, 1);

    let upgraded = schema(&conn);
    drop(conn);
    drop(Database::open(&path, key).expect("open again"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(schema(&conn), upgraded);
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
}

#[test]
fn a_new_database_starts_at_the_current_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    drop(Database::open(&path, generate_master_key()).expect("create"));
    assert_eq!(
        user_version(&Connection::open(&path).expect("open")),
        SCHEMA_VERSION
    );
}

#[test]
fn a_database_from_a_newer_release_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    let conn = Connection::open(&path).expect("open");
    conn.execute_batch(&format!("PRAGMA user_version = {}", SCHEMA_VERSION + 1))
        .expect("newer");
    let (before, shape) = (counts(&conn), schema(&conn));
    drop(conn);

    let refused = Database::open(&path, key);
    assert!(
        matches!(
            refused,
            Err(DbError::NewerSchema { found, supported })
                if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION
        ),
        "{:?}",
        refused.err()
    );
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION + 1);
    assert_eq!(counts(&conn), before);
    assert_eq!(schema(&conn), shape);
    assert!(!has_column(&conn, "audit_log", "chain_number"));
}

#[test]
fn an_upgrade_that_fails_part_way_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    let conn = Connection::open(&path).expect("open");
    // The upgrade adds columns, then fails to create an index that already has this name.
    conn.execute_batch("CREATE INDEX idx_audit_log_chain_number ON audit_log (created_at);")
        .expect("obstacle");
    let (before, shape) = (counts(&conn), schema(&conn));
    drop(conn);

    assert!(Database::open(&path, key).is_err());
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), 0);
    assert!(!has_column(&conn, "audit_log", "chain_number"));
    assert!(!has_column(&conn, "tamper_events", "chain_number"));
    assert_eq!(counts(&conn), before);
    assert_eq!(schema(&conn), shape);
}

#[test]
fn findings_from_version_1_are_kept_and_gain_a_column_for_evidence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let t0 = i64::try_from(T0).expect("time");
    conn.execute_batch(&format!(
        "ALTER TABLE cross_check_findings DROP COLUMN evidence_json;
         INSERT INTO cross_check_findings
            (device_id, rule, rules_version, confidence, started_at, ended_at, detected_at)
         VALUES ('{LAPTOP}', 'use_without_lookups', 1, 'medium', {t0}, {t0} + 3600, {t0} + 3600);
         PRAGMA user_version = 1;"
    ))
    .expect("version 1");
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert!(has_column(&conn, "cross_check_findings", "evidence_json"));
    let (count, evidence): (i64, Option<String>) = conn
        .query_row(
            "SELECT COUNT(*), MAX(evidence_json) FROM cross_check_findings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("findings");
    assert_eq!((count, evidence), (1, None));
}

#[test]
fn usage_from_version_2_is_kept_and_then_told_apart_by_category() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    let row = |category: &str, seconds: u32| {
        format!(
            "INSERT INTO usage_records VALUES
                ('{LAPTOP}', {T0}, 'vigil.sensitive', '', '{category}', 60, 20805, {seconds});"
        )
    };
    conn.execute_batch(&format!(
        "DROP TABLE usage_records;
         CREATE TABLE usage_records (
             device_id          TEXT NOT NULL REFERENCES devices(id),
             bucket_start       INTEGER NOT NULL,
             app_id             TEXT NOT NULL,
             domain             TEXT NOT NULL,
             app_category       TEXT NOT NULL,
             utc_offset_min     INTEGER NOT NULL,
             day                INTEGER NOT NULL,
             foreground_seconds INTEGER NOT NULL,
             PRIMARY KEY (device_id, bucket_start, app_id, domain)
         ) WITHOUT ROWID;
         CREATE INDEX idx_usage_records_day ON usage_records (day);
         {}
         PRAGMA user_version = 2;",
        row("health", 500)
    ))
    .expect("version 2");
    assert!(conn.execute_batch(&row("finance", 300)).is_err());
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    conn.execute_batch(&row("finance", 300)).expect("beside it");
    let kept: String = conn
        .query_row(
            "SELECT group_concat(concat_ws(' ', device_id, bucket_start, app_id, app_category,
                utc_offset_min, day, foreground_seconds), ', ') FROM usage_records",
            [],
            |r| r.get(0),
        )
        .expect("rows");
    let expected =
        |category, seconds| format!("{LAPTOP} {T0} vigil.sensitive {category} 60 20805 {seconds}");
    assert_eq!(
        kept,
        [expected("finance", 300), expected("health", 500)].join(", ")
    );
}

#[test]
fn everything_from_version_4_joins_the_default_organization() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    let conn = Connection::open(&path).expect("open");
    let t0 = i64::try_from(T0).expect("time");
    conn.pragma_update(None, "foreign_keys", false)
        .expect("foreign keys");
    // The five tables as version 4 had them. The rows of `users` are not in the order of their IDs.
    conn.execute_batch(&format!(
        "DROP TRIGGER moderator_assignments_within_organization;
         DROP TRIGGER moderator_assignments_never_moved;
         DROP TRIGGER moderators_keep_organization;
         DROP TRIGGER devices_keep_organization;
         DROP TRIGGER devices_in_organization_of_owner;
         DROP TRIGGER policies_keep_organization;
         DROP TRIGGER policies_in_organization_of_owner;
         DROP TRIGGER alert_channels_keep_organization;
         DROP TRIGGER alert_channels_in_organization_of_owner;
         DROP TABLE users;
         CREATE TABLE users (
             id              TEXT PRIMARY KEY,
             display_name    TEXT NOT NULL,
             email           TEXT UNIQUE,
             status          TEXT NOT NULL DEFAULT 'active',
             created_at      INTEGER NOT NULL
         );
         INSERT INTO users VALUES ('{SAM}', 'Sam', 'sam@vigil.example', 'active', {t0});
         INSERT INTO users VALUES ('usr_alex', 'Alex', NULL, 'paused', {t0} + 1);
         ALTER TABLE moderators DROP COLUMN organization_id;
         ALTER TABLE devices DROP COLUMN organization_id;
         ALTER TABLE policies DROP COLUMN organization_id;
         ALTER TABLE alert_channels DROP COLUMN organization_id;
         ALTER TABLE audit_log DROP COLUMN organization_id;
         DROP TABLE organizations;
         INSERT INTO moderator_assignments VALUES ('{MOD}', '{SAM}', 'primary', {t0});
         INSERT INTO audit_log (actor_type, actor_id, action, details_json, created_at)
         VALUES ('operator', 'vigil-server', 'SERVER_KEYS_REPLACED', '{{}}', {t0});"
    ))
    .expect("version 4");
    let before = counts(&conn);
    drop(conn);

    let db = Database::open(&path, key).expect("upgrade");
    let users: Vec<_> = db
        .list_users()
        .expect("users")
        .into_iter()
        .map(|u| (u.id, u.display_name, u.email, u.status, u.created_at))
        .collect();
    let row = |id: &str, name: &str, email: Option<&str>, status: &str, at| {
        (
            id.to_owned(),
            name.to_owned(),
            email.map(str::to_owned),
            status.to_owned(),
            at,
        )
    };
    assert_eq!(
        users,
        [
            row(SAM, "Sam", Some("sam@vigil.example"), "active", T0),
            row("usr_alex", "Alex", None, "paused", T0 + 1),
        ]
    );
    assert_eq!(db.list_users_for_moderator(MOD).expect("list").len(), 1);
    let entries = db.list_audit_log_for_moderator(MOD, 10).expect("audit");
    assert!(entries.iter().any(|e| e.action == "SERVER_KEYS_REPLACED"));

    let conn = Connection::open(&path).expect("open");
    assert_eq!(counts(&conn), before);
    for table in [
        "moderators",
        "users",
        "devices",
        "policies",
        "alert_channels",
        "audit_log",
    ] {
        let elsewhere: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE organization_id IS NOT 'org_default'"),
                [],
                |r| r.get(0),
            )
            .expect(table);
        assert_eq!(elsewhere, 0, "{table}");
    }
    let broken = conn
        .prepare("PRAGMA foreign_key_check")
        .expect("check")
        .exists([])
        .expect("check");
    assert!(!broken);

    // References are enforced again after the upgrade.
    assert!(
        db.create_user_session("token", "usr_nobody", T0, T0)
            .is_err()
    );
    assert!(
        db.assign_moderator(MOD, "usr_nobody", "backup", T0)
            .is_err()
    );
}

#[test]
fn the_triggers_from_version_7_get_the_exception_for_a_deletion_and_nothing_else() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    conn.execute_batch(
        "DROP TRIGGER gaps_never_deleted;
         CREATE TRIGGER gaps_never_deleted BEFORE DELETE ON gaps
         BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;
         DROP TRIGGER record_holds_kept;
         CREATE TRIGGER record_holds_kept BEFORE DELETE ON record_holds
         BEGIN SELECT RAISE(ABORT, 'a hold is ended, never deleted'); END;
         DROP TRIGGER record_deletions_start_guard;
         DROP VIEW devices_being_deleted;
         DROP VIEW people_being_deleted;
         DROP VIEW unreleased_devices;
         DROP TABLE record_deletions;
         DROP TABLE deleted_records;
         DROP TABLE deletion_list;
         PRAGMA user_version = 7;",
    )
    .expect("version 7");
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    assert!(conn.execute_batch("DELETE FROM gaps").is_err());
    assert_eq!(counts(&conn), [1; 7]);
}

#[test]
fn version_9_gains_the_deletion_of_accounts_and_keeps_reviews_as_they_were_made() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    conn.execute_batch(
        "DROP TRIGGER closed_accounts_not_changed;
         DROP TRIGGER closed_accounts_not_assigned;
         DROP TRIGGER closed_accounts_no_session;
         DROP TRIGGER closed_accounts_no_recovery;
         DROP TRIGGER closed_accounts_no_channel;
         DROP TRIGGER closed_accounts_not_pinned;
         DROP TRIGGER closed_accounts_keep_nothing;
         DROP TRIGGER weekly_reviews_made_once;
         CREATE TRIGGER weekly_reviews_made_once
         BEFORE UPDATE ON weekly_reviews WHEN OLD.reviewed_at IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'weekly review was already made'); END;
         DROP TABLE ally_deletion_people;
         DROP TABLE ally_deletion_told;
         DROP TABLE ally_deletions;
         DROP TABLE deleted_ally_accounts;
         PRAGMA user_version = 9;",
    )
    .expect("version 9");
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    assert_eq!(counts(&conn), [1; 7]);
}

#[test]
fn deletions_from_version_11_keep_their_rows_order_and_triggers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    let table: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'record_deletions'",
            [],
            |r| r.get(0),
        )
        .expect("table");
    let old = table.replace(", 'schedule'", "");
    assert_ne!(old, table);
    // The older one is `z`, so an order by ID would be wrong.
    conn.execute_batch(&format!(
        "DROP TABLE record_deletions;
         {old};
         INSERT INTO record_deletions (rowid, id, user_id, started_by, asked_at, due_at, state, ended_at) VALUES
             (3, 'z', '{SAM}', 'person', 1, 1209601, 'cancelled', 5),
             (7, 'a', '{SAM}', 'operator', 9, 1209609, 'waiting', NULL);
         PRAGMA user_version = 11;"
    ))
    .expect("version 11");
    let rows = |conn: &Connection| -> Vec<(i64, String, String, Option<i64>)> {
        conn.prepare("SELECT rowid, id, started_by || asked_at || due_at || state, ended_at FROM record_deletions ORDER BY rowid")
            .expect("prepare")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    };
    let before = rows(&conn);
    assert_eq!(before.len(), 2);
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    assert_eq!(rows(&conn), before);
    // Still nobody starts one before its 14 days are over, or changes one that ended.
    for refused in [
        "UPDATE record_deletions SET state = 'running' WHERE id = 'a'",
        "UPDATE record_deletions SET state = 'waiting' WHERE id = 'z'",
    ] {
        assert!(conn.execute_batch(refused).is_err());
    }
}

#[test]
fn a_database_from_version_12_can_turn_a_sign_in_off_and_a_lost_table_opens_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    let lose = "DROP TRIGGER sign_in_off_no_session; DROP TABLE moderator_sign_in_off;";
    conn.execute_batch(&format!("{lose} PRAGMA user_version = 12;"))
        .expect("version 12");
    drop(conn);

    drop(Database::open(&path, key).expect("upgrade"));
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);

    // An empty table in its place would let somebody in who was turned off, so the start does not make one.
    conn.execute_batch(lose).expect("lost");
    let db = Database::open(&path, key).expect("open");
    assert!(db.in_transaction(|tx| tx.is_sign_in_off("mod_1")).is_err());
}

#[test]
fn a_database_from_version_13_gains_invitations_and_keeps_its_accounts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    conn.execute_batch(
        "DROP TABLE moderator_invitations;
         INSERT INTO operators (id, name, password_hash, created_at) VALUES ('opr_1', 'robin', 'hash', 1);
         PRAGMA user_version = 13;",
    )
    .expect("version 13");
    let accounts = |conn: &Connection| {
        ["moderators", "operators"].map(|table| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .expect("count")
        })
    };
    let before = accounts(&conn);
    drop(conn);

    let db = Database::open(&path, key).expect("upgrade");
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    assert_eq!(accounts(&conn), before);
    let invitation = ModeratorInvitation {
        id: "inv_1".to_owned(),
        organization_id: "org_default".to_owned(),
        created_at: 1,
        expires_at: 2,
    };
    db.in_transaction(|tx| tx.insert_moderator_invitation(&invitation, "secret", "opr_1"))
        .expect("invitation");
    assert_eq!(
        db.open_moderator_invitations(2).expect("open"),
        [invitation]
    );
    // It cannot outlive whoever made it.
    conn.pragma_update(None, "foreign_keys", true)
        .expect("foreign keys");
    assert!(conn.execute("DELETE FROM operators", []).is_err());
}

#[test]
fn an_open_invitation_from_version_14_still_works_and_leads_to_nobody() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let columns = |conn: &Connection| -> Vec<String> {
        conn.prepare("SELECT name FROM pragma_table_info('moderator_invitations') ORDER BY name")
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("columns")
    };
    let current = columns(&conn);
    conn.execute_batch(
        "DROP TABLE moderator_invitations;
         CREATE TABLE moderator_invitations (
             id               TEXT PRIMARY KEY,
             token_hash       TEXT NOT NULL UNIQUE,
             organization_id  TEXT NOT NULL REFERENCES organizations(id),
             operator_id      TEXT REFERENCES operators(id),
             created_at       INTEGER NOT NULL,
             expires_at       INTEGER NOT NULL
         );
         INSERT INTO operators (id, name, password_hash, created_at) VALUES ('opr_1', 'robin', 'hash', 1);
         PRAGMA user_version = 14;",
    )
    .expect("version 14");
    let secret = "secret";
    conn.execute(
        "INSERT INTO moderator_invitations VALUES ('inv_1', ?1, 'org_default', 'opr_1', 1, 2)",
        [sha256_hex(secret.as_bytes())],
    )
    .expect("invitation");
    drop(conn);

    let db = Database::open(&path, key).expect("upgrade");
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(columns(&conn), current);
    assert_eq!(db.open_moderator_invitations(2).expect("open").len(), 1);
    let used = db.in_transaction(|tx| tx.use_moderator_invitation(secret, 2));
    let used = used.expect("db").expect("open");
    assert_eq!((used.id.as_str(), used.role), ("inv_1", None));
}

#[test]
fn an_open_invitation_from_version_15_still_leads_to_its_person() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let secret = "secret";
    conn.execute_batch(&format!(
        "DROP TABLE unapproved_allies;
         DROP TABLE moderator_invitations;
         CREATE TABLE moderator_invitations (
             id               TEXT PRIMARY KEY,
             token_hash       TEXT NOT NULL UNIQUE,
             organization_id  TEXT NOT NULL REFERENCES organizations(id),
             operator_id      TEXT REFERENCES operators(id),
             created_at       INTEGER NOT NULL,
             expires_at       INTEGER NOT NULL
         );
         ALTER TABLE moderator_invitations ADD COLUMN user_id TEXT REFERENCES users(id);
         ALTER TABLE moderator_invitations ADD COLUMN invited_by TEXT REFERENCES moderators(id);
         ALTER TABLE moderator_invitations ADD COLUMN invited_name TEXT;
         ALTER TABLE moderator_invitations ADD COLUMN role TEXT CHECK (
             (user_id IS NULL) = (role IS NULL)
             AND (user_id IS NULL) = (invited_by IS NULL)
             AND (user_id IS NULL) = (invited_name IS NULL)
             AND (user_id IS NULL OR operator_id IS NULL)
         );
         INSERT INTO users (id, display_name, status, created_at, organization_id) VALUES ('usr_1', 'Sam', 'active', 1, 'org_default');
         INSERT INTO moderators (id, email, display_name, password_hash, signing_pk_b64, signing_key_id, created_at, organization_id)
             VALUES ('mod_1', 'a@example.test', 'Pat', 'hash', 'pk', 'key', 1, 'org_default');
         INSERT INTO moderator_assignments (moderator_id, user_id, role, created_at) VALUES ('mod_1', 'usr_1', 'primary', 1);
         INSERT INTO moderator_invitations VALUES
             ('inv_1', '{}', 'org_default', NULL, 1, 2, 'usr_1', 'mod_1', 'Kim', 'backup');
         PRAGMA user_version = 15;",
        sha256_hex(secret.as_bytes())
    ))
    .expect("version 15");
    drop(conn);

    let db = Database::open(&path, key).expect("upgrade");
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    let used = db.in_transaction(|tx| tx.use_moderator_invitation(secret, 2));
    let role = used.expect("db").expect("open").role.expect("role");
    assert_eq!(role.invited_by, Inviter::Ally("mod_1".to_owned()));
    assert_eq!(
        (role.user_id.as_str(), role.role.as_str()),
        ("usr_1", "backup")
    );
    // Nobody who was there before waits for anything.
    assert!(!db.is_unapproved_account("mod_1").expect("db"));
}

#[test]
fn a_server_from_version_16_stays_in_use_and_its_setup_tokens_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    old_database(&path, key);
    drop(Database::open(&path, key).expect("to the current version"));
    let conn = Connection::open(&path).expect("open");
    let current = schema(&conn);
    conn.execute_batch(
        "DROP TABLE used_setup_tokens;
         CREATE TABLE organization_setup_tokens (
             token_hash       TEXT PRIMARY KEY,
             organization_id  TEXT NOT NULL REFERENCES organizations(id),
             expires_at       INTEGER NOT NULL
         );
         INSERT INTO organizations (id, display_name) VALUES ('org_2', 'Riverside');
         INSERT INTO organization_setup_tokens VALUES ('hash', 'org_2', 9);
         PRAGMA user_version = 16;",
    )
    .expect("version 16");
    drop(conn);

    let db = Database::open(&path, key).expect("upgrade");
    let conn = Connection::open(&path).expect("open");
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    assert_eq!(schema(&conn), current);
    // It has a moderator and no operator. No setup token does anything there.
    assert!(!db.is_unclaimed().expect("db"));
    let used = db.in_transaction(|tx| tx.use_setup_token("hash"));
    assert!(!used.expect("db"));
    // The organization stays, and an operator can invite its first moderator.
    assert_eq!(db.organization("org_2").expect("db").id, "org_2");
}
