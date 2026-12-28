//! The server's keys are created once, loaded on later starts, and never replaced without being asked.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;
use vigil_core::{ModeratorKeypair, OfflineSecret, ServerKeypair};
use vigil_server::db::{AlertChannelRecord, Database, NewDevice};
use vigil_server::generate_master_key;
use vigil_server::keys::{
    KeyError, KeySource, SERVER_KEYS_ENV, open_database, open_used_database, replace_lost_keys,
};

const T0: u64 = 1_800_000_000;
const DEVICE: &str = "dev_sam_laptop";
const CHANNEL: &str = "chn_ally";
const MODERATOR: &str = "mod_ally";
const OFFLINE_SECRET: [u8; 32] = [7; 32];

struct Files {
    dir: TempDir,
}

impl Files {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn db(&self) -> PathBuf {
        self.path("vigil.db")
    }

    fn keys(&self) -> PathBuf {
        self.path("vigil.db.keys")
    }

    fn source(&self) -> KeySource {
        KeySource::File(self.keys())
    }

    fn open(&self) -> Result<(Database, ServerKeypair), KeyError> {
        open_database(&self.db(), &self.source(), T0)
    }

    fn replace(&self) -> Result<Option<vigil_server::db::KeyReplacement>, KeyError> {
        replace_lost_keys(&self.db(), &self.source(), T0)
    }

    fn assert_refused_without_new_keys(&self) {
        for _ in 0..2 {
            assert!(matches!(self.open(), Err(KeyError::Missing { .. })));
            assert!(matches!(
                open_used_database(&self.db(), &self.source()),
                Err(KeyError::Missing { .. })
            ));
            assert!(!self.keys().exists());
        }
    }

    fn run(&self, args: &[&str], keys: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vigil-server"));
        command
            .args(args)
            .arg("--db")
            .arg(self.db())
            .env_remove(SERVER_KEYS_ENV);
        if let Some(value) = keys {
            command.env(SERVER_KEYS_ENV, value);
        }
        command.output().expect("run vigil-server")
    }
}

fn channel(id: &str) -> AlertChannelRecord {
    AlertChannelRecord {
        id: id.to_owned(),
        moderator_id: MODERATOR.to_owned(),
        kind: "ntfy".to_owned(),
        config_json: Some(r#"{"topic":"ally"}"#.to_owned()),
        min_severity: "WARN".to_owned(),
        enabled: true,
    }
}

fn seed(db: &Database) {
    let moderator = ModeratorKeypair::generate();
    db.create_moderator(
        MODERATOR,
        "ally@example.test",
        "Ally",
        &ModeratorKeypair::generate().secret_base64url(),
        &moderator.public_key().to_base64url(),
        moderator.public_key().key_id(),
        T0,
    )
    .expect("moderator");
    db.create_user("usr_sam", "Sam", None, T0).expect("user");
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: "usr_sam",
        name: "Laptop",
        platform: "linux",
        device_pk_b64: "pk",
        offline_secret: &OfflineSecret::from_bytes(OFFLINE_SECRET),
        protection_tier: "tier2",
        heartbeat_grace_sec: 3600,
        enrolled_at: T0,
    })
    .expect("device");
    db.create_alert_channel(&channel(CHANNEL)).expect("channel");
}

fn write_unrecorded_database(path: &Path) {
    let db = Database::open(path, generate_master_key()).expect("open");
    seed(&db);
    let changed = db.set_device_deadman_state(DEVICE, "degraded", None);
    assert!(changed.expect("state"));
    drop(db);
    let conn = rusqlite::Connection::open(path).expect("open");
    conn.execute_batch("DROP TABLE server_key_identity;")
        .expect("rewrite");
}

fn channel_settings(db: &Database) -> Vec<Option<String>> {
    let channels = db.list_alert_channels(MODERATOR).expect("list");
    channels.into_iter().map(|c| c.config_json).collect()
}

fn pk(keypair: &ServerKeypair) -> String {
    keypair.public_key().to_base64url()
}

#[test]
fn restart_keeps_the_signing_key_and_the_encrypted_records() {
    let files = Files::new();
    let (db, first) = files.open().expect("first start");
    seed(&db);
    drop(db);
    let stored = std::fs::read(files.keys()).expect("key file");

    let (db, second) = files.open().expect("restart");
    assert_eq!(pk(&first), pk(&second));
    assert_eq!(std::fs::read(files.keys()).expect("key file"), stored);
    let device = db.get_device(DEVICE).expect("query").expect("device");
    let secret = db.decrypt_device_offline_secret(&device).expect("decrypt");
    assert_eq!(secret.as_bytes(), &OFFLINE_SECRET);
    assert_eq!(channel_settings(&db), [channel(CHANNEL).config_json]);
}

#[test]
fn the_environment_can_hold_the_same_keys() {
    let files = Files::new();
    let (db, first) = files.open().expect("first start");
    seed(&db);
    drop(db);
    let text = std::fs::read_to_string(files.keys()).expect("key file");
    std::fs::remove_file(files.keys()).expect("remove");

    let source = KeySource::Env(text.into());
    let (_, second) = open_database(&files.db(), &source, T0).expect("restart");
    assert_eq!(pk(&first), pk(&second));
    assert!(!files.keys().exists());
}

#[test]
fn a_missing_key_file_is_refused_even_before_a_moderator_registers() {
    let files = Files::new();
    drop(files.open().expect("first start"));
    std::fs::remove_file(files.keys()).expect("remove");
    files.assert_refused_without_new_keys();
}

#[test]
fn a_missing_key_file_is_refused_for_a_database_in_use() {
    let files = Files::new();
    seed(&files.open().expect("first start").0);
    std::fs::remove_file(files.keys()).expect("remove");
    files.assert_refused_without_new_keys();
}

#[test]
fn keys_of_another_database_are_refused_in_whole_or_in_part() {
    let files = Files::new();
    seed(&files.open().expect("first start").0);
    let other = Files::new();
    drop(other.open().expect("other server"));

    let read = |path: PathBuf| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json")
    };
    let own = read(files.keys());
    let foreign = read(other.keys());
    for fields in [
        &["master_key"][..],
        &["signing_key"],
        &["master_key", "signing_key"],
    ] {
        let mut mixed = own.clone();
        for field in fields {
            mixed[field] = foreign[field].clone();
        }
        let source = KeySource::Env(mixed.to_string().into());
        assert!(matches!(
            open_database(&files.db(), &source, T0),
            Err(KeyError::Mismatch { .. })
        ));
        assert!(matches!(
            open_used_database(&files.db(), &source),
            Err(KeyError::Mismatch { .. })
        ));
    }
    files.open().expect("the original keys still work");
}

#[test]
fn a_damaged_key_file_is_refused_and_left_alone() {
    let files = Files::new();
    drop(files.open().expect("first start"));
    let text = std::fs::read_to_string(files.keys()).expect("read");
    let damaged = &text[..text.len() / 2];
    std::fs::write(files.keys(), damaged).expect("write");
    assert!(matches!(files.open(), Err(KeyError::Malformed { .. })));
    assert!(matches!(files.replace(), Err(KeyError::Malformed { .. })));
    assert_eq!(
        std::fs::read_to_string(files.keys()).expect("read"),
        damaged
    );
}

#[test]
fn a_database_from_before_stored_keys_needs_an_explicit_replacement() {
    let files = Files::new();
    write_unrecorded_database(&files.db());
    assert!(matches!(files.open(), Err(KeyError::Unrecorded)));
    assert!(matches!(
        open_used_database(&files.db(), &files.source()),
        Err(KeyError::Unrecorded)
    ));
    assert!(!files.keys().exists());

    let done = files.replace().expect("replace").expect("changed");
    assert_eq!(
        (done.unusable_alert_channels, done.stranded_devices),
        (1, 1)
    );

    let (db, keypair) = files.open().expect("start");
    let device = db.get_device(DEVICE).expect("query").expect("device");
    assert_eq!(device.unenrolled_at, None);
    assert_eq!(device.deadman_state, "degraded");
    assert!(db.decrypt_device_offline_secret(&device).is_err());
    assert_eq!(channel_settings(&db), [None]);
    db.update_alert_channel(&channel(CHANNEL)).expect("save");
    assert_eq!(channel_settings(&db), [channel(CHANNEL).config_json]);

    let audit = db.list_audit_log(10).expect("audit");
    let entry = audit
        .iter()
        .find(|e| e.action == "SERVER_KEYS_REPLACED")
        .expect("audited");
    assert_eq!(entry.actor_type, "operator");
    for expected in [CHANNEL, DEVICE, &pk(&keypair)] {
        assert!(entry.details_json.contains(expected));
    }
}

#[test]
fn replacement_changes_nothing_when_keys_match_and_is_undone_by_the_original_keys() {
    let files = Files::new();
    let (db, old) = files.open().expect("first start");
    seed(&db);
    drop(db);
    assert_eq!(files.replace().expect("matching"), None);

    let backup = files.path("backup");
    std::fs::rename(files.keys(), &backup).expect("move");
    assert!(files.replace().expect("replace").is_some());
    let (db, new) = files.open().expect("start");
    assert_ne!(pk(&old), pk(&new));
    assert_eq!(channel_settings(&db), [None]);
    drop(db);

    std::fs::rename(&backup, files.keys()).expect("restore");
    let done = files.replace().expect("undo").expect("changed");
    assert_eq!(done.unusable_alert_channels, 0);
    let (db, restored) = files.open().expect("start");
    assert_eq!(pk(&old), pk(&restored));
    assert_eq!(channel_settings(&db), [channel(CHANNEL).config_json]);
}

#[test]
fn commands_refuse_a_database_that_no_server_has_used() {
    let files = Files::new();
    let refused = || {
        assert!(matches!(files.replace(), Err(KeyError::NewDatabase { .. })));
        assert!(matches!(
            open_used_database(&files.db(), &files.source()),
            Err(KeyError::NewDatabase { .. })
        ));
        assert!(!files.keys().exists());
    };
    refused();
    assert!(!files.db().exists());
    drop(Database::open(&files.db(), generate_master_key()).expect("empty database"));
    refused();
}

#[test]
fn the_binary_refuses_wrong_or_missing_keys_in_every_mode_and_does_not_print_them() {
    let files = Files::new();
    let db = files.open().expect("first start").0;
    seed(&db);
    let text = std::fs::read_to_string(files.keys()).expect("read");
    std::fs::remove_file(files.keys()).expect("remove");
    let other = Files::new();
    drop(other.open().expect("other server"));
    let foreign = std::fs::read_to_string(other.keys()).expect("read");
    let truncated = &text[..text.len() - 4];

    let serve = ["--listen", "127.0.0.1:0", "--fetch-lists", "false"];
    let assign = [
        "assign-primary",
        "--user",
        "usr_sam",
        "--moderator",
        MODERATOR,
    ];
    for args in [&serve[..], &assign[..]] {
        for (keys, expected) in [
            (None, "does not exist"),
            (Some(foreign.as_str()), "does not match this database"),
            (Some(truncated), "does not hold valid server keys"),
            (Some(""), "does not hold valid server keys"),
        ] {
            let output = files.run(args, keys);
            assert!(!output.status.success());
            let shown = [output.stdout, output.stderr].concat();
            let shown = String::from_utf8_lossy(&shown);
            assert!(shown.contains(expected), "{shown}");
            for keys in [&text, &foreign] {
                for secret in keys.split('"').filter(|part| part.len() == 43) {
                    assert!(!shown.contains(&secret[..20]));
                }
            }
            assert!(!files.keys().exists());
        }
    }
    assert_eq!(db.list_audit_log(10).expect("audit").len(), 0);
    assert!(files.run(&assign, Some(&text)).status.success());
}

#[test]
fn the_binary_replaces_lost_keys_when_told_to() {
    let files = Files::new();
    seed(&files.open().expect("first start").0);
    std::fs::remove_file(files.keys()).expect("remove");
    let output = files.run(&["replace-lost-keys"], None);
    assert!(output.status.success(), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(shown.contains("saved again: 1") && shown.contains("with these keys: 1"));
    files.open().expect("start");
}

#[test]
fn the_binary_creates_a_recovery_code_only_for_a_known_moderator_and_records_it() {
    let files = Files::new();
    let db = files.open().expect("first start").0;
    seed(&db);
    let unknown = files.run(
        &["create-recovery-code", "--email", "nobody@example.test"],
        None,
    );
    assert!(!unknown.status.success());
    assert_eq!(String::from_utf8_lossy(&unknown.stdout), "");
    assert_eq!(db.list_audit_log(10).expect("audit").len(), 0);

    let output = files.run(
        &["create-recovery-code", "--email", "ally@example.test"],
        None,
    );
    assert!(output.status.success(), "{output:?}");
    let code = String::from_utf8(output.stdout).expect("utf8");
    assert!(code.starts_with("mrc_") && code.trim().len() > 40);
    let audit = db.list_audit_log(10).expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor_type, "operator");
    assert_eq!(audit[0].action, "MODERATOR_RECOVERY_CODE_CREATED");
    assert_eq!(audit[0].target_id.as_deref(), Some(MODERATOR));
    assert!(!audit[0].details_json.contains(code.trim()));
    let waiting = db.list_unannounced_sign_in_changes().expect("changes");
    assert_eq!(waiting.len(), 1, "the server that runs sends the alerts");
}
