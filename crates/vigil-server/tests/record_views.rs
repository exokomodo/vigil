//! What a user sees about when their moderators opened their record.

use std::sync::{Arc, Barrier};

use uuid::Uuid;
use vigil_server::db::{Database, ModeratorViews, RecordKind};
use vigil_server::generate_master_key;

const DAY: u64 = 86_400;
/// 12:00 UTC on some day.
const NOON: u64 = 20_807 * DAY + DAY / 2;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";

fn database() -> Database {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, NOON).expect("user");
    }
    for (id, users) in [
        ("mod_a", &[SAM, ALEX][..]),
        ("mod_b", &[SAM]),
        ("mod_c", &[]),
    ] {
        let password_hash = Uuid::new_v4().to_string();
        db.create_moderator(id, id, id, &password_hash, id, id, NOON)
            .expect("moderator");
        for user in users {
            db.assign_moderator(id, user, "viewer", NOON)
                .expect("assign");
        }
    }
    db
}

fn views(name: &str, last_viewed_day: Option<u64>, days_viewed: u64) -> ModeratorViews {
    ModeratorViews {
        display_name: name.to_owned(),
        last_viewed_day,
        days_viewed,
    }
}

fn entries(db: &Database) -> usize {
    let audit = db.list_audit_log(1_000).expect("audit");
    audit.iter().filter(|e| e.action == "RECORD_VIEWED").count()
}

#[test]
fn the_user_sees_days_and_no_times_for_each_assigned_moderator() {
    let db = database();
    let today = NOON - NOON % DAY;
    let unseen = db.list_moderator_views(SAM, NOON).expect("views");
    assert_eq!(unseen, [views("mod_a", None, 0), views("mod_b", None, 0)]);

    for (day, kind) in [
        (0, RecordKind::Gaps),
        (0, RecordKind::Digest),
        (2, RecordKind::Gaps),
    ] {
        db.record_view("mod_a", Some(SAM), kind, NOON + day * DAY)
            .expect("record");
    }
    let seen = |now| db.list_moderator_views(SAM, now).expect("views")[0].clone();
    let latest = Some(today + 2 * DAY);
    assert_eq!(seen(NOON + 2 * DAY), views("mod_a", latest, 2));
    // The window is seven days with today.
    assert_eq!(seen(NOON + 6 * DAY), views("mod_a", latest, 2));
    assert_eq!(seen(NOON + 7 * DAY), views("mod_a", latest, 1));
    assert_eq!(seen(NOON + 9 * DAY), views("mod_a", latest, 0));
    let alex = db.list_moderator_views(ALEX, NOON).expect("views");
    assert_eq!(alex, [views("mod_a", None, 0)]);
}

#[test]
fn a_list_counts_for_every_assigned_user_and_for_nobody_else() {
    let db = database();
    let record = |moderator, user| {
        db.record_view(moderator, user, RecordKind::Overview, NOON)
            .expect("record");
    };
    record("mod_a", None);
    assert_eq!(entries(&db), 2);
    record("mod_c", None);
    record("mod_c", Some(SAM));
    record("mod_b", Some(ALEX));
    assert_eq!(entries(&db), 2);
}

#[test]
fn views_at_the_same_moment_add_one_entry_a_day() {
    let db = database();
    let barrier = Arc::new(Barrier::new(4));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                db.record_view("mod_a", Some(SAM), RecordKind::Gaps, NOON)
                    .expect("record");
            });
        }
    });
    assert_eq!(entries(&db), 1);
    db.record_view("mod_a", Some(SAM), RecordKind::Gaps, NOON + DAY)
        .expect("record");
    assert_eq!(entries(&db), 2);
}
