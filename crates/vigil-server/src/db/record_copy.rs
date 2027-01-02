//! What a person's copy of their record has in it, and what it leaves out and why.
//!
//! [`PARTS`] and [`LEFT_OUT`] together name every column of the database. A test fails when a new column is in neither, so
//! nothing can be missing from a copy without somebody having written down why.
//!
//! **A copy never tells of a hidden hold, or that a hold keeps rows.** An ally makes the codes that a person signs in with,
//! so an ally may be the one who reads it. That is why numbers of log entries are left out: a hidden entry would leave a
//! gap in them.

use rusqlite::params_from_iter;
use rusqlite::types::{Value as Bound, ValueRef};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::usage::format_day;
use super::{Database, DbError, from_i64, to_i64};

/// Rows in one answer.
const ROWS_PER_PAGE: usize = 1_000;

/// The name under which a row lists its fields that could not be read.
const UNREADABLE: &str = "could_not_be_read";

/// The part that says what was deleted because of its age.
pub(crate) const DELETED: &str = "deleted_on_schedule";

/// The log action of a copy.
pub(crate) const COPY_STARTED: &str = "RECORD_COPY_STARTED";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    /// Text that holds JSON.
    Json,
    /// 0 or 1.
    Flag,
}

/// A name in the copy, and the SQL that it comes from.
type Field = (&'static str, &'static str, Kind);

/// One kind of rows in a copy. The texts are constants and never hold a value.
struct Part {
    name: &'static str,
    from: &'static str,
    /// Which rows are about the person, who is `?1`.
    condition: &'static str,
    /// What the rows are sorted by. Together it is different for each row, and none of it is ever null.
    key: &'static [&'static str],
    fields: &'static [Field],
}

const fn plain(name: &'static str, sql: &'static str) -> Field {
    (name, sql, Kind::Plain)
}

const fn json(name: &'static str, sql: &'static str) -> Field {
    (name, sql, Kind::Json)
}

const fn flag(name: &'static str, sql: &'static str) -> Field {
    (name, sql, Kind::Flag)
}

/// The name of the ally with the ID in a column.
macro_rules! ally {
    ($id:literal) => {
        concat!(
            "(SELECT m.display_name FROM moderators m WHERE m.id = ",
            $id,
            ")"
        )
    };
}

/// A day that is stored as a number, as `YYYY-MM-DD`.
macro_rules! day {
    ($column:literal) => {
        concat!("date(", $column, " * 86400, 'unixepoch')")
    };
}

/// Rows of the person's devices, by the column with the device.
macro_rules! of_device {
    ($column:literal) => {
        concat!($column, " IN (SELECT id FROM devices WHERE user_id = ?1)")
    };
}

/// The log entries about the person. It follows `list_audit_log_for_moderator`, for one person and without what an ally
/// did about something else.
///
/// Entries about hidden holds and about goals have an action that begins with `HIDDEN_`, and none of them may be in a copy. When an ally
/// looked at the record or reviewed a week, only the day is given, as on the person's page: a time would show when nobody
/// looks. `n` counts the entries with the same time, because the number of an entry would show that hidden ones exist.
const LOG: &str = "(
    SELECT *, ROW_NUMBER() OVER (PARTITION BY created_at ORDER BY id) AS n FROM (
        SELECT id, actor_type, actor_id, action, target_id, details_json, day_only,
               CASE WHEN day_only THEN created_at / 86400 * 86400 ELSE created_at END AS created_at
          FROM (SELECT *, actor_type = 'moderator' AND (
                           action IN ('RECORD_VIEWED', 'WEEKLY_REVIEW_SIGNED')
                           OR action GLOB 'USER_*_VIEWED') AS day_only
                  FROM audit_log)
         WHERE action NOT GLOB 'HIDDEN_*'
           AND (CASE actor_type
                    WHEN 'device' THEN actor_id IN (SELECT id FROM devices WHERE user_id = ?1)
                    WHEN 'user' THEN actor_id = ?1
                    ELSE 0
                END
             OR CASE action
                    WHEN 'POLICY_PUBLISHED' THEN target_id IN (SELECT id FROM policies WHERE user_id = ?1)
                    WHEN 'GRANT_ISSUED' THEN target_id IN (
                        SELECT id FROM unlock_grants
                         WHERE device_id IN (SELECT id FROM devices WHERE user_id = ?1))
                    WHEN 'MDM_COMMAND_QUEUED' THEN target_id IN (
                        SELECT c.command_uuid FROM mdm_commands c JOIN mdm_enrollments e ON e.udid = c.udid
                         WHERE e.device_id IN (SELECT id FROM devices WHERE user_id = ?1))
                    ELSE target_id = ?1
                      OR target_id IN (SELECT id FROM devices WHERE user_id = ?1)
                      OR target_id IN (SELECT id FROM access_requests WHERE user_id = ?1)
                      OR target_id IN (SELECT id FROM quorum_requests WHERE user_id = ?1)
                END))) audit_log";

/// Everything in a copy, in the order of the page to read.
const PARTS: &[Part] = &[
    Part {
        name: "person",
        from: "users",
        condition: "users.id = ?1",
        key: &["users.id"],
        fields: &[
            plain("id", "users.id"),
            plain("name", "users.display_name"),
            plain("email", "users.email"),
            plain("status", "users.status"),
            plain(
                "organization",
                "(SELECT organizations.display_name FROM organizations WHERE organizations.id = users.organization_id)",
            ),
            plain("created_at", "users.created_at"),
        ],
    },
    Part {
        name: "allies",
        from: "moderator_assignments a
               LEFT JOIN unapproved_allies n ON n.moderator_id = a.moderator_id AND n.user_id = a.user_id",
        condition: "a.user_id = ?1",
        key: &["a.created_at", "a.moderator_id"],
        fields: &[
            plain("id", "a.moderator_id"),
            plain("name", ally!("a.moderator_id")),
            plain("role", "a.role"),
            plain("since_at", "a.created_at"),
            flag(
                "awaits_approval",
                "n.moderator_id IS NOT NULL",
            ),
        ],
    },
    Part {
        name: "invitations_to_help_you",
        from: "moderator_invitations i",
        condition: "i.user_id = ?1",
        key: &["i.created_at", "i.id"],
        fields: &[
            plain("id", "i.id"),
            plain("name", "i.invited_name"),
            plain("role", "i.role"),
            flag("invited_by_you", "i.invited_by IS NULL"),
            plain("invited_by", ally!("i.invited_by")),
            plain("made_at", "i.created_at"),
            plain("expires_at", "i.expires_at"),
        ],
    },
    Part {
        name: "former_allies",
        from: "ally_deletion_people l JOIN deleted_ally_accounts x ON x.id = l.deletion_id",
        condition: "l.user_id = ?1",
        key: &["x.deleted_at", "x.id"],
        fields: &[
            plain("id", "l.moderator_id"),
            plain("name", ally!("l.moderator_id")),
            plain("account_deleted_at", "x.deleted_at"),
        ],
    },
    Part {
        name: "ally_sign_in_changes",
        from: "moderator_sign_in_changes s",
        condition: "s.moderator_id IN (SELECT moderator_id FROM moderator_assignments WHERE user_id = ?1)",
        key: &["s.id"],
        fields: &[
            plain("ally", ally!("s.moderator_id")),
            plain("kind", "s.change_kind"),
            plain("changed_at", "s.changed_at"),
        ],
    },
    Part {
        name: "devices",
        from: "devices d
               LEFT JOIN device_moderator_pins pin ON pin.device_id = d.id
               LEFT JOIN heartbeat_schedules s ON s.device_id = d.id
               LEFT JOIN device_contacts dc ON dc.device_id = d.id
               LEFT JOIN device_policy_reports pr ON pr.device_id = d.id
               LEFT JOIN device_release_handovers ho ON ho.device_id = d.id
               LEFT JOIN device_release_holders rh ON rh.device_id = d.id
               LEFT JOIN usage_status us ON us.device_id = d.id
               LEFT JOIN gateway_witness gw ON gw.device_id = d.id
               LEFT JOIN closed_setups cs ON cs.device_id = d.id",
        condition: "d.user_id = ?1",
        key: &["d.enrolled_at", "d.id"],
        fields: &[
            plain("id", "d.id"),
            plain("name", "d.name"),
            plain("platform", "d.platform"),
            plain("state", "d.deadman_state"),
            plain("protection_tier", "d.protection_tier"),
            plain("enrolled_at", "d.enrolled_at"),
            plain("released_at", "d.unenrolled_at"),
            plain(
                "left_alone",
                "(SELECT way FROM solo_exits WHERE device_id = d.id AND way IS NOT NULL)",
            ),
            plain("first_contact_at", "dc.first_at"),
            plain("last_heartbeat_at", "d.last_heartbeat_at"),
            plain("last_heartbeat_number", "d.last_heartbeat_seq"),
            plain("heartbeat_interval_sec", "s.interval_sec"),
            plain("allowed_silence_sec", "d.heartbeat_grace_sec"),
            plain("rules_version", "d.active_policy_version"),
            plain("reported_rules_sha256", "pr.policy_sha256"),
            flag("blocks_unlisted_sites", "pr.enforces_unlisted_sites"),
            plain("obeys_the_key_of", ally!("pin.moderator_id")),
            plain("key_given_at", "pin.pinned_at"),
            plain("release_keys_reported_at", "rh.reported_at"),
            plain("release_id", "ho.release_id"),
            plain("release_fetched_at", "ho.handed_over_at"),
            plain("time_in_apps_last_reported_at", "us.last_report_at"),
            plain("time_in_apps_refused_items", "us.refused_items"),
            flag("watched_by_home_gateway", "gw.home_enrolled"),
            plain("gateway_allowed_silence_sec", "gw.grace_sec"),
            plain("gateway_last_lookup_at", "gw.last_dns_query_at"),
            plain("gateway_last_alert_at", "gw.last_alerted_at"),
            plain("setup_closed_at", "cs.closed_at"),
            plain("setup_closed_by", ally!("cs.closed_by")),
            plain("setup_reopened_at", "cs.reopened_at"),
        ],
    },
    Part {
        name: "devices_set_up_again",
        from: "set_up_again_marks x",
        condition: of_device!("x.device_id"),
        key: &["x.id"],
        fields: &[
            plain("device_id", "x.device_id"),
            plain("new_device_id", "x.new_device_id"),
            plain("marked_at", "x.marked_at"),
            plain("marked_by", ally!("x.marked_by")),
            plain("ended_at", "x.ended_at"),
        ],
    },
    Part {
        name: "dns_profiles",
        from: "gateway_profiles g",
        condition: of_device!("g.device_id"),
        key: &["g.created_at", "g.id"],
        fields: &[
            plain("id", "g.id"),
            plain("device_id", "g.device_id"),
            plain("made_at", "g.created_at"),
            plain("revoked_at", "g.revoked_at"),
        ],
    },
    Part {
        name: "held_passcodes",
        from: "held_passcodes h",
        condition: of_device!("h.device_id"),
        key: &["h.held_since", "h.id"],
        fields: &[
            plain("id", "h.id"),
            plain("device_id", "h.device_id"),
            plain("kind", "h.kind"),
            plain("held_by", ally!("h.holder_id")),
            plain("since_at", "h.held_since"),
            plain("ended_at", "h.ended_at"),
        ],
    },
    Part {
        name: "silent_periods",
        from: "gaps g LEFT JOIN gap_journals j ON j.gap_id = g.id",
        condition: of_device!("g.device_id"),
        key: &["g.id"],
        fields: &[
            plain("id", "g.id"),
            plain("device_id", "g.device_id"),
            plain("kind", "g.kind"),
            plain("cause", "g.cause"),
            plain("started_at", "g.started_at"),
            plain("ended_at", "g.ended_at"),
            plain("noticed_at", "g.detected_at"),
            plain("covered_by", "g.covered_by"),
            plain("server_not_running_sec", "g.server_down_sec"),
            plain("last_heartbeat_number_before", "g.after_seq"),
            plain("first_heartbeat_number_after", "g.next_seq"),
            plain("device_running_before_sec", "g.uptime_before_sec"),
            plain("device_running_after_sec", "g.uptime_after_sec"),
            plain("journal_first_entry", "j.first_seq"),
            plain("journal_last_entry", "j.last_seq"),
            plain("journal_checked_at", "j.verified_at"),
        ],
    },
    Part {
        name: "pauses_of_content_analysis",
        from: "analysis_gaps g",
        condition: of_device!("g.device_id"),
        key: &["g.id"],
        fields: &[
            plain("device_id", "g.device_id"),
            plain("state", "g.state"),
            plain("started_at", "g.started_at"),
            plain("ended_at", "g.ended_at"),
            flag("ended_by_release", "g.ended_by_release"),
        ],
    },
    Part {
        name: "findings",
        from: "cross_check_findings f",
        condition: of_device!("f.device_id"),
        key: &["f.id"],
        fields: &[
            plain("device_id", "f.device_id"),
            plain("silent_period_id", "f.gap_id"),
            plain("rule", "f.rule"),
            plain("rules_version", "f.rules_version"),
            plain("confidence", "f.confidence"),
            plain("started_at", "f.started_at"),
            plain("ended_at", "f.ended_at"),
            plain("noticed_at", "f.detected_at"),
            json("evidence", "f.evidence_json"),
        ],
    },
    Part {
        name: "events",
        from: "tamper_events e",
        condition: of_device!("e.device_id"),
        key: &["e.received_at", "e.id"],
        fields: &[
            plain("id", "e.id"),
            plain("device_id", "e.device_id"),
            plain("happened_at", "e.event_ts"),
            plain("received_at", "e.received_at"),
            plain("severity", "e.severity"),
            plain("kind", "e.kind"),
            plain("number", "e.seq"),
            json("details", "e.metadata_json"),
        ],
    },
    Part {
        name: "check_ins",
        from: "check_ins c LEFT JOIN check_in_asks k ON k.check_in_id = c.id",
        condition: "c.user_id = ?1",
        key: &["c.created_at", "c.id"],
        fields: &[
            plain("id", "c.id"),
            plain("written_at", "c.created_at"),
            plain("written_by", "c.author_role"),
            plain("ally", ally!("c.author_id")),
            plain("mood", "c.mood"),
            plain("note", "c.note"),
            plain("asked_on_device_id", "k.device_id"),
            plain("asked_at", "k.asked_at"),
        ],
    },
    Part {
        name: "access_requests",
        from: "access_requests r",
        condition: "r.user_id = ?1",
        key: &["r.created_at", "r.id"],
        fields: &[
            plain("id", "r.id"),
            plain("device_id", "r.device_id"),
            plain("asked_at", "r.created_at"),
            plain("asked_for", "r.requested_scope"),
            plain("asked_for_sec", "r.requested_ttl_s"),
            plain("reason", "r.user_reason"),
            plain("status", "r.status"),
            plain("answered_at", "r.resolved_at"),
            plain("answered_by", ally!("r.resolved_by")),
            plain("grant_id", "r.grant_id"),
        ],
    },
    Part {
        name: "suggestions",
        from: "block_suggestions b",
        condition: "b.user_id = ?1",
        key: &["b.created_at", "b.id"],
        fields: &[
            plain("id", "b.id"),
            plain("suggested_at", "b.created_at"),
            plain("suggestion", "b.choice_id"),
            plain("note", "b.note"),
            plain("status", "b.status"),
            plain("answered_at", "b.answered_at"),
            plain("answered_by", ally!("b.answered_by")),
            plain("answer", "b.answer_reason"),
        ],
    },
    Part {
        name: "releases",
        from: "quorum_requests q",
        condition: "q.user_id = ?1",
        key: &["q.created_at", "q.id"],
        fields: &[
            plain("id", "q.id"),
            plain("device_id", "q.device_id"),
            plain("kind", "q.action"),
            plain("reason", "q.reason"),
            plain("asked_at", "q.created_at"),
            plain("asked_by", ally!("q.requested_by")),
            plain("signatures_needed", "q.required_approvals"),
            plain("status", "q.status"),
            plain("expires_at", "q.expires_at"),
            plain("decided_at", "q.resolved_at"),
            plain("grant_id", "q.grant_id"),
        ],
    },
    Part {
        name: "release_signatures",
        from: "quorum_approvals s JOIN quorum_requests q ON q.id = s.quorum_id",
        condition: "q.user_id = ?1",
        key: &["s.approved_at", "s.quorum_id", "s.moderator_id"],
        fields: &[
            plain("release_id", "s.quorum_id"),
            plain("signed_by", ally!("s.moderator_id")),
            plain("signed_at", "s.approved_at"),
        ],
    },
    Part {
        name: "leaving_alone",
        from: "solo_exit_notices n JOIN solo_exits x ON x.exit_id = n.exit_id",
        condition: of_device!("x.device_id"),
        key: &["n.id"],
        fields: &[
            plain("id", "n.exit_id"),
            plain("device_id", "x.device_id"),
            plain("step", "n.step"),
            plain("received_at", "n.received_at"),
            plain("allies_told", "n.allies_told"),
            plain("wait_sec", "x.wait_secs"),
            plain("way", "x.way"),
            plain("started_at", "x.declared_at"),
            plain("refused_at", "x.refused_at"),
            plain("half_time_told_at", "x.half_time_told_at"),
            plain("not_reported_told_at", "x.overdue_told_at"),
            plain("told_again_at", "x.repeated_at"),
        ],
    },
    Part {
        name: "leaving_alone_seen",
        from: "solo_exit_seen s JOIN solo_exits x ON x.exit_id = s.exit_id",
        condition: of_device!("x.device_id"),
        key: &["s.seen_at", "s.exit_id", "s.moderator_id"],
        fields: &[
            plain("id", "s.exit_id"),
            plain("ally", ally!("s.moderator_id")),
            plain("seen_at", "s.seen_at"),
        ],
    },
    Part {
        name: "leaving_alone_last_report",
        from: "solo_exit_reports p",
        condition: of_device!("p.device_id"),
        key: &["p.device_id"],
        fields: &[
            plain("device_id", "p.device_id"),
            plain("id", "p.exit_id"),
            plain("step", "p.last_step"),
            plain("without_server_since_at", "p.without_server_since"),
            plain("least_wait_sec", "p.least_wait_secs"),
            plain("difference", "p.difference"),
            plain("told_at", "p.told_at"),
        ],
    },
    Part {
        name: "grants",
        from: "unlock_grants g
               LEFT JOIN grant_pickups p ON p.grant_id = g.id
               LEFT JOIN grant_uses u ON u.grant_id = g.id",
        condition: of_device!("g.device_id"),
        key: &["g.created_at", "g.id"],
        fields: &[
            plain("id", "g.id"),
            plain("device_id", "g.device_id"),
            plain("given_by", ally!("g.moderator_id")),
            plain("given_at", "g.created_at"),
            json("allows", "g.scope_json"),
            plain("reason", "g.reason"),
            plain("starts_at", "g.not_before"),
            plain("expires_at", "g.expires_at"),
            plain("revoked_at", "g.revoked_at"),
            plain("fetched_at", "p.fetched_at"),
            plain("refused_by_device_at", "p.refused_at"),
            plain("use_reported_at", "u.reported_at"),
            plain("use_ends_at", "u.ends_at"),
            plain("use_ends_day", day!("u.ends_day")),
        ],
    },
    Part {
        name: "rules",
        from: "policies p",
        condition: "p.user_id = ?1",
        key: &["p.created_at", "p.id"],
        fields: &[
            plain("id", "p.id"),
            plain("device_id", "p.device_id"),
            plain("version", "p.version"),
            plain("published_at", "p.created_at"),
            plain(
                "signed_by",
                "(SELECT m.display_name FROM moderators m WHERE m.signing_key_id = p.moderator_key_id)",
            ),
            plain("sha256", "p.payload_sha256"),
            json("rules", "p.payload_jcs"),
        ],
    },
    Part {
        name: "lists_of_sites",
        from: "category_lists l",
        condition: "l.user_id = ?1",
        key: &["l.uploaded_at", "l.sha256"],
        fields: &[
            plain("sha256", "l.sha256"),
            plain("sites", "l.entry_count"),
            plain("uploaded_by", ally!("l.uploaded_by")),
            plain("uploaded_at", "l.uploaded_at"),
        ],
    },
    Part {
        name: "time_in_apps",
        from: "usage_records t",
        condition: of_device!("t.device_id"),
        key: &[
            "t.device_id",
            "t.bucket_start",
            "t.app_id",
            "t.domain",
            "t.app_category",
        ],
        fields: &[
            plain("device_id", "t.device_id"),
            plain("day", day!("t.day")),
            plain("hour_at", "t.bucket_start"),
            plain("utc_offset_min", "t.utc_offset_min"),
            plain("app", "t.app_id"),
            plain("website", "NULLIF(t.domain, '')"),
            plain("category", "t.app_category"),
            plain("used_sec", "t.foreground_seconds"),
        ],
    },
    Part {
        name: "hours_with_unknown_apps",
        from: "usage_hours t",
        condition: of_device!("t.device_id"),
        key: &["t.device_id", "t.bucket_start"],
        fields: &[
            plain("device_id", "t.device_id"),
            plain("day", day!("t.day")),
            plain("hour_at", "t.bucket_start"),
            plain("utc_offset_min", "t.utc_offset_min"),
            plain("unknown_sec", "t.unread_seconds"),
        ],
    },
    Part {
        name: "limits_and_blocks",
        from: "usage_events t",
        condition: of_device!("t.device_id"),
        key: &["t.device_id", "t.event_id"],
        fields: &[
            plain("id", "t.event_id"),
            plain("device_id", "t.device_id"),
            plain("day", day!("t.day")),
            plain("happened_at", "t.event_ts"),
            plain("utc_offset_min", "t.utc_offset_min"),
            plain("what", "t.name"),
            plain("app", "t.app_id"),
            plain("category", "t.app_category"),
            plain("website", "t.domain"),
        ],
    },
    Part {
        name: "goals",
        from: "habit_goals g",
        condition: "g.user_id = ?1",
        key: &["g.set_at", "g.id"],
        fields: &[
            plain("id", "g.id"),
            plain("category", "g.app_category"),
            plain("most_minutes_a_day", "g.daily_minutes"),
            plain("set_at", "g.set_at"),
        ],
    },
    Part {
        name: "record_views",
        from: "record_views v",
        condition: "v.user_id = ?1",
        key: &["v.day", "v.moderator_id", "v.kind"],
        fields: &[
            plain("day", day!("v.day")),
            plain("opened_by", ally!("v.moderator_id")),
            plain("what", "v.kind"),
        ],
    },
    Part {
        name: "weekly_reviews",
        from: "weekly_reviews w",
        condition: "w.user_id = ?1",
        key: &["w.week_end_day", "w.moderator_id"],
        fields: &[
            plain("week_ends_day", day!("w.week_end_day")),
            plain("ally", ally!("w.moderator_id")),
            plain("reviewed_day", "date(w.reviewed_at, 'unixepoch')"),
            plain("days_with_time_in_apps", "w.days_with_usage"),
        ],
    },
    Part {
        name: "weekly_summaries",
        from: "weekly_digests w",
        condition: "w.user_id = ?1",
        key: &["w.week_end_day"],
        fields: &[
            plain("week_ends_day", day!("w.week_end_day")),
            plain("due_at", "w.due_at"),
            plain("state", "w.state"),
            plain("attempts", "w.attempts"),
            plain("last_attempt_at", "w.last_attempt_at"),
        ],
    },
    Part {
        name: "apple_management",
        from: "mdm_enrollments a",
        condition: of_device!("a.device_id"),
        key: &["a.enrolled_at", "a.udid"],
        fields: &[
            plain("udid", "a.udid"),
            plain("device_id", "a.device_id"),
            plain("status", "a.status"),
            plain("enrolled_at", "a.enrolled_at"),
            plain("last_contact_at", "a.last_checkin_at"),
            plain("ended_at", "a.checked_out_at"),
        ],
    },
    Part {
        name: "apple_commands",
        from: "mdm_commands c JOIN mdm_enrollments a ON a.udid = c.udid",
        condition: of_device!("a.device_id"),
        key: &["c.created_at", "c.command_uuid"],
        fields: &[
            plain("id", "c.command_uuid"),
            plain("udid", "c.udid"),
            plain("command", "c.request_type"),
            plain("status", "c.status"),
            plain("sent_by", ally!("c.queued_by")),
            plain("queued_at", "c.created_at"),
            plain("sent_at", "c.sent_at"),
            plain("completed_at", "c.completed_at"),
            plain("answer", "c.response_plist"),
        ],
    },
    Part {
        name: "apple_wake_ups",
        from: "mdm_pushes p JOIN mdm_enrollments a ON a.udid = p.udid",
        condition: of_device!("a.device_id"),
        key: &["p.waiting_since", "p.udid"],
        fields: &[
            plain("udid", "p.udid"),
            plain("waiting_since", "p.waiting_since"),
            plain("attempts", "p.attempts"),
            plain("taken_by_apple", "p.pushes_sent"),
            plain("last_attempt_at", "p.last_attempt_at"),
            plain("last_outcome", "p.last_outcome"),
            plain("last_status", "p.last_status"),
            plain("next_attempt_at", "p.next_attempt_at"),
            plain("reported_at", "p.reported_at"),
        ],
    },
    Part {
        name: "log",
        from: LOG,
        condition: "1",
        key: &["audit_log.created_at", "audit_log.n"],
        fields: &[
            plain("at", "audit_log.created_at"),
            flag("day_only", "audit_log.day_only"),
            plain("by", "audit_log.actor_type"),
            plain("by_id", "audit_log.actor_id"),
            plain("by_ally", ally!("audit_log.actor_id")),
            plain("action", "audit_log.action"),
            plain("about_id", "audit_log.target_id"),
            json("details", "audit_log.details_json"),
        ],
    },
    Part {
        name: "journal",
        from: "journal_entries j",
        condition: of_device!("j.device_id"),
        key: &["j.device_id", "j.seq"],
        fields: &[
            plain("device_id", "j.device_id"),
            plain("number", "j.seq"),
            plain("written_at", "j.ts"),
            plain("received_at", "j.received_at"),
            plain("kind", "j.kind"),
        ],
    },
    Part {
        name: "heartbeats",
        from: "heartbeats h",
        condition: of_device!("h.device_id"),
        key: &["h.device_id", "h.seq", "h.id"],
        fields: &[
            plain("device_id", "h.device_id"),
            plain("number", "h.seq"),
            plain("sent_at", "h.device_unix_ts"),
            plain("received_at", "h.received_at"),
            plain("device_running_sec", "h.monotonic_uptime_sec"),
            plain("rules_version", "h.active_policy_version"),
            plain("protection_tier", "h.protection_tier"),
            json("health", "h.health_flags_json"),
            json("counters", "h.counters_json"),
        ],
    },
];

/// Something that is stored and not in the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    /// What it is.
    pub what: &'static str,
    /// Why it is not in the copy.
    pub why: &'static str,
    /// Where it is stored: a column, or a table and `.*`.
    #[serde(skip)]
    columns: &'static [&'static str],
}

/// Everything that a copy leaves out. It is the same in every copy, so it says nothing about one person's record.
pub const LEFT_OUT: &[LeftOut] = &[
    LeftOut {
        what: "Private notes of your allies",
        why: "They are for whoever wrote them. The copy says how many there are and by whom. An ally can show you a note.",
        columns: &["weekly_reviews.note"],
    },
    LeftOut {
        what: "Email addresses, passwords and alert channels of your allies, and whether an alert reached them",
        why: "They are about your allies and not about you.",
        columns: &[
            "moderators.email",
            "moderators.password_hash",
            "moderators.organization_id",
            "moderators.created_at",
            "alert_channels.*",
            "alert_groups.*",
            "alert_retries.*",
            "moderator_sign_in_changes.announced_at",
            "weekly_digests.delivered_to",
            "weekly_reviews.reminded_at",
        ],
    },
    LeftOut {
        what: "Sign-in codes, sessions and setup codes",
        why: "Whoever has one could act in your place or that of an ally. The log says when they were made and used.",
        columns: &[
            "user_login_codes.*",
            "user_sessions.*",
            "moderator_recovery_codes.*",
            "moderator_sessions.*",
            "moderator_sign_in_changes.proof_hash",
            "moderator_invitations.token_hash",
            "moderator_invitations.user_session",
            "enrollment_tokens.*",
            "mdm_enrollment_secrets.*",
            "mdm_signing_certificates.*",
            "gateway_profiles.secret_hash",
        ],
    },
    LeftOut {
        what: "Keys, signatures and secrets for offline codes",
        why: "With some of them, somebody could turn the protection off. The copy names whose signature it was instead.",
        columns: &[
            "moderators.signing_pk_b64",
            "devices.device_pk_b64",
            "devices.offline_secret_enc",
            "device_moderator_pins.moderator_key_id",
            "device_release_holders.holders_json",
            "policies.signature_b64",
            "unlock_grants.moderator_key_id",
            "unlock_grants.payload_jcs",
            "unlock_grants.signature_b64",
            "quorum_approvals.moderator_key_id",
            "quorum_approvals.grant_payload_jcs",
            "quorum_approvals.signature_b64",
            "solo_exit_notices.notice_sha256",
            "solo_exit_notices.payload_jcs",
            "solo_exit_notices.signature_b64",
            "solo_exit_reports.refused_notice_sha256",
            "mdm_enrollments.topic",
            "mdm_enrollments.push_magic",
            "mdm_enrollments.push_token_b64",
            "mdm_enrollments.unlock_token_b64",
            "key_check_challenges.*",
            "key_proofs.*",
            "key_check_reminders.*",
        ],
    },
    LeftOut {
        what: "The passcodes that an ally holds for you",
        why: "The server does not have them. The copy says who holds which kind. It leaves out when they last checked that \
              they still have it, and who takes it over.",
        columns: &[
            "held_passcodes.confirmed_at",
            "held_passcodes.reminded_at",
            "held_passcodes.handover_to",
        ],
    },
    LeftOut {
        what: "The text of commands to Apple devices",
        why: "It can hold a code that locks or opens a device. The copy has the kind of each command and the answer.",
        columns: &["mdm_commands.payload_plist"],
    },
    LeftOut {
        what: "The sites in the lists that an ally uploaded",
        why: "They are long and say nothing about you. The copy has the date of each list and how many sites are in it.",
        columns: &["category_lists.list"],
    },
    LeftOut {
        what: "The numbers and check values of the log and the journals",
        why: "They show whether an entry was changed or removed, and only for the whole server. Your page has a \
              checkpoint for that.",
        columns: &[
            "audit_log.id",
            "audit_log.chain_number",
            "audit_log.prev_hash",
            "audit_log.entry_hash",
            "audit_log.organization_id",
            "tamper_events.chain_number",
            "tamper_events.prev_hash",
            "tamper_events.entry_hash",
            "journal_entries.prev_hash",
            "journal_entries.entry_hash",
            "log_chain.*",
            "log_checkpoint.*",
            "removed_log_entries.*",
        ],
    },
    LeftOut {
        what: "What the server stores about itself",
        why: "It is not about you: its own keys, when it was off, its backups, the lists of sites that it fetches, and the \
              accounts of whoever runs it.",
        columns: &[
            "backup_watch.*",
            "deleted_records.*",
            "deletion_list.*",
            "deletion_notices.*",
            "devices.organization_id",
            "fetched_list_changes.*",
            "fetched_list_texts.*",
            "fetched_lists.*",
            "heartbeats.id",
            "kept_times.*",
            "list_source_failures.*",
            "list_sources.*",
            "list_texts.*",
            "moderator_invitations.operator_id",
            "moderator_invitations.organization_id",
            "operator_sessions.*",
            "operators.*",
            "policies.organization_id",
            "server_key_identity.*",
            "server_outages.*",
            "server_presence.*",
            "used_setup_tokens.*",
        ],
    },
    LeftOut {
        what: "Whether anything is kept for longer",
        why: "A law or a hold can keep data past the day on which it would be deleted, and we may not be allowed to tell \
              you. No copy says whether that is so, and this text is the same in every copy.",
        columns: &["record_holds.*", "kept_rows.*"],
    },
    LeftOut {
        what: "The dates of a deletion of the whole record",
        why: "The log in the copy says when somebody asked for one, until when it waits, and whether it was called \
              off.",
        columns: &["record_deletions.*", "record_deletion_told.*"],
    },
    LeftOut {
        what: "Whether an ally can sign in now",
        why: "The copy has each time that whoever runs the server turned the sign-in of an ally off or on.",
        columns: &["moderator_sign_in_off.*"],
    },
    LeftOut {
        what: "When an ally asked for the deletion of their account, and who was told of it",
        why: "It is about the ally. The copy says which of your allies had their account deleted, and when. Your page says \
              who is about to leave.",
        columns: &[
            "ally_deletions.*",
            "ally_deletion_told.*",
            "ally_deletion_people.deletion_id",
            "deleted_ally_accounts.id",
            "deleted_ally_accounts.asked_at",
            "deleted_ally_accounts.started_by",
            "deleted_ally_accounts.moderator_id",
        ],
    },
];

/// How many private notes an ally wrote about a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivateNotes {
    /// The ally's display name.
    pub ally: String,
    /// How many there are.
    pub notes: u64,
}

/// Some rows of one part of a copy.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CopyPage {
    /// The rows, each with its fields. `could_not_be_read` in a row names the fields that could not be read.
    pub rows: Vec<Map<String, Value>>,
    /// What to ask for to get the rows after these. Null if there are none.
    pub next: Option<String>,
}

/// The names of all parts, in the order in which they are fetched. The last one says what was deleted, so that it is
/// right for what came before it.
pub(crate) fn part_names() -> impl Iterator<Item = &'static str> {
    PARTS
        .iter()
        .map(|part| part.name)
        .chain(std::iter::once(DELETED))
}

/// Where a page starts: the key of the row before it.
struct Cursor(Vec<Value>);

impl Cursor {
    fn parse(text: &str, part: &Part) -> Option<Self> {
        let Ok(Value::Array(keys)) = serde_json::from_str(text) else {
            return None;
        };
        let is_key = |key: &Value| key.is_i64() || key.is_string();
        (keys.len() == part.key.len() && keys.iter().all(is_key)).then_some(Self(keys))
    }
}

/// A stored value as JSON, or `None` if it is not what it should be.
fn read_value(stored: ValueRef<'_>, kind: Kind) -> Option<Value> {
    match (stored, kind) {
        (ValueRef::Null, _) => Some(Value::Null),
        (ValueRef::Integer(number), Kind::Plain) => Some(number.into()),
        (ValueRef::Integer(number @ (0 | 1)), Kind::Flag) => Some((number == 1).into()),
        (ValueRef::Real(number), Kind::Plain) => {
            serde_json::Number::from_f64(number).map(Value::Number)
        }
        (ValueRef::Text(text), Kind::Plain) => std::str::from_utf8(text).ok().map(Into::into),
        (ValueRef::Text(text), Kind::Json) => serde_json::from_slice(text).ok(),
        _ => None,
    }
}

impl Part {
    fn sql(&self, has_cursor: bool) -> String {
        let key = self.key.join(", ");
        let fields: Vec<&str> = self.fields.iter().map(|(_, sql, _)| *sql).collect();
        let after = if has_cursor {
            let values: Vec<String> = (0..self.key.len()).map(|n| format!("?{}", n + 2)).collect();
            format!("AND ({key}) > ({})", values.join(", "))
        } else {
            String::new()
        };
        format!(
            "SELECT {key}, {} FROM {} WHERE ({}) {after} ORDER BY {key} LIMIT {ROWS_PER_PAGE}",
            fields.join(", "),
            self.from,
            self.condition,
        )
    }
}

impl Database {
    /// The rows of `part` that come after `after`, or the first ones. `None` if there is no such part or `after` is not
    /// from an earlier answer for it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn copy_record(
        &self,
        user_id: &str,
        part: &str,
        after: Option<&str>,
    ) -> Result<Option<CopyPage>, DbError> {
        let Some(part) = PARTS.iter().find(|candidate| candidate.name == part) else {
            return Ok(None);
        };
        let cursor = match after.map(|text| Cursor::parse(text, part)) {
            None => None,
            Some(None) => return Ok(None),
            Some(cursor) => cursor,
        };
        let mut values = vec![Bound::Text(user_id.to_owned())];
        for key in cursor.iter().flat_map(|cursor| &cursor.0) {
            values.push(match key {
                Value::String(text) => Bound::Text(text.clone()),
                number => Bound::Integer(number.as_i64().unwrap_or_default()),
            });
        }

        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&part.sql(cursor.is_some()))?;
        let mut found = stmt.query(params_from_iter(values))?;
        let mut page = CopyPage {
            rows: Vec::new(),
            next: None,
        };
        let mut last_key = Vec::new();
        while let Some(row) = found.next()? {
            last_key.clear();
            for column in 0..part.key.len() {
                last_key.push(read_value(row.get_ref(column)?, Kind::Plain).unwrap_or_default());
            }
            let mut fields = Map::new();
            let mut unreadable = Vec::new();
            for (n, (name, _, kind)) in part.fields.iter().enumerate() {
                let value = read_value(row.get_ref(part.key.len() + n)?, *kind);
                if value.is_none() {
                    unreadable.push(Value::from(*name));
                }
                fields.insert((*name).to_owned(), value.unwrap_or_default());
            }
            if !unreadable.is_empty() {
                fields.insert(UNREADABLE.to_owned(), unreadable.into());
            }
            page.rows.push(fields);
        }
        if page.rows.len() == ROWS_PER_PAGE {
            page.next = Some(Value::Array(last_key).to_string());
        }
        Ok(Some(page))
    }

    /// What of the record was deleted because of its age: the heartbeats of each device, entries of each kind,
    /// time in apps, sign-ins that ended before `credentials_cutoff`, and the times of uses that ended before
    /// `use_times_cutoff`.
    ///
    /// It says the same whether or not a hold keeps the rows.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn deleted_from_record(
        &self,
        user_id: &str,
        credentials_cutoff: u64,
        use_times_cutoff: u64,
    ) -> Result<CopyPage, DbError> {
        let deleted = self.entries_deleted(user_id)?;
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT d.id, x.device_id IS NOT NULL, x.deleted_before
               FROM devices d LEFT JOIN heartbeat_deletions x ON x.device_id = d.id
              WHERE d.user_id = ?1 ORDER BY d.enrolled_at, d.id",
        )?;
        let mut rows = stmt
            .query_map([user_id], |r| {
                Ok(json!({
                    "what": "heartbeats",
                    "device_id": r.get::<_, String>(0)?,
                    // Without it, nobody knows whether any were deleted.
                    "is_known": r.get::<_, bool>(1)?,
                    "before_at": r.get::<_, Option<i64>>(2)?.map(from_i64),
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (what, deleted) in [
            ("events", deleted.events),
            ("check_ins", deleted.check_ins),
            ("access_requests", deleted.access_requests),
            ("suggestions", deleted.suggestions),
            ("log_entries", deleted.log_entries),
        ] {
            rows.push(json!({
                "what": what,
                "is_known": deleted.is_some(),
                "before_at": deleted.and_then(|deleted| deleted.before),
            }));
        }
        let usage = deleted.time_in_apps;
        let day = usage
            .and_then(|deleted| deleted.before)
            .map(|before| format_day(&conn, to_i64(before / 86_400)))
            .transpose()?;
        rows.push(json!({
            "what": "time_in_apps",
            "is_known": usage.is_some(),
            "before_day": day,
        }));
        rows.push(json!({ "what": "sign_ins", "before_at": credentials_cutoff }));
        rows.push(json!({ "what": "use_times", "before_at": use_times_cutoff }));
        let fields = |row| match row {
            Value::Object(fields) => fields,
            _ => Map::new(),
        };
        Ok(CopyPage {
            rows: rows.into_iter().map(fields).collect(),
            next: None,
        })
    }

    /// How many private notes each ally wrote about `user_id`. An ally without one is left out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn count_private_notes(&self, user_id: &str) -> Result<Vec<PrivateNotes>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT m.display_name, COUNT(*)
               FROM weekly_reviews w JOIN moderators m ON m.id = w.moderator_id
              WHERE w.user_id = ?1 AND w.note IS NOT NULL
              GROUP BY m.id ORDER BY m.display_name, m.id",
        )?;
        let rows = stmt.query_map([user_id], |r| {
            Ok(PrivateNotes {
                ally: r.get(0)?,
                notes: from_i64(r.get(1)?),
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Whether the log says that `user_id` started a copy at `since` or later.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn started_copy_since(&self, user_id: &str, since: u64) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM audit_log
                             WHERE action = ?1 AND actor_type = 'user' AND actor_id = ?2 AND created_at >= ?3
                             ORDER BY id DESC)",
            rusqlite::params![COPY_STARTED, user_id, to_i64(since)],
            |r| r.get(0),
        )
        .map_err(DbError::from)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn database() -> Database {
        Database::open_in_memory([7; 32]).expect("db")
    }

    fn words(sql: &str) -> impl Iterator<Item = &str> {
        sql.split(|c: char| !(c.is_ascii_alphanumeric() || "._'?".contains(c)))
            .filter(|word| !word.is_empty())
    }

    /// The table that each short name in a `FROM` stands for.
    fn tables(from: &'static str) -> BTreeMap<&'static str, &'static str> {
        let mut found = BTreeMap::from([("m", "moderators"), ("organizations", "organizations")]);
        if from == LOG {
            found.insert("audit_log", "audit_log");
            return found;
        }
        let words: Vec<_> = words(from).collect();
        for (n, table) in words.iter().enumerate() {
            if n == 0 || words[n - 1] == "JOIN" {
                found.insert(words.get(n + 1).unwrap_or(table), table);
            }
        }
        found
    }

    fn columns_in_the_copy() -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for part in PARTS {
            let tables = tables(part.from);
            for (_, sql, _) in part.fields {
                for (table, column) in words(sql).filter_map(|word| word.split_once('.')) {
                    found.insert(format!("{}.{column}", tables[table]));
                }
            }
        }
        found
    }

    /// Columns that only say to which person, device, grant or ally a row belongs. The copy has that in another way.
    fn is_link(column: &str) -> bool {
        [
            ".user_id",
            ".device_id",
            ".grant_id",
            ".check_in_id",
            ".gap_id",
            ".moderator_id",
        ]
        .iter()
        .any(|end| column.ends_with(end))
            || [
                "moderators.id",
                "organizations.id",
                "analysis_gaps.id",
                "cross_check_findings.id",
                "set_up_again_marks.id",
                "moderator_sign_in_changes.id",
                "solo_exits.exit_id",
                "solo_exit_notices.id",
                "heartbeat_deletions.deleted_before",
                "entry_deletions.kind",
                "entry_deletions.deleted_before",
            ]
            .contains(&column)
    }

    #[test]
    fn every_column_is_in_the_copy_or_has_a_reason_why_not() {
        let db = database();
        let conn = db.conn.lock().expect("db lock");
        let stored: Vec<(String, String)> = conn
            .prepare(
                "SELECT t.name, c.name FROM sqlite_schema t, pragma_table_info(t.name) c
                  WHERE t.type = 'table' AND t.name NOT LIKE 'sqlite_%' ORDER BY 1, 2",
            )
            .expect("prepare")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("columns");
        assert!(stored.len() > 300, "{}", stored.len());
        let copied = columns_in_the_copy();
        let left_out: BTreeSet<&str> = LEFT_OUT.iter().flat_map(|l| l.columns).copied().collect();
        for (table, column) in &stored {
            let whole_table = left_out.contains(format!("{table}.*").as_str());
            let column = format!("{table}.{column}");
            let is_left_out = whole_table || left_out.contains(column.as_str());
            assert!(
                is_left_out || copied.contains(&column) || is_link(&column),
                "{column} is stored, and the copy neither has it nor says why not"
            );
            assert!(
                !(is_left_out && copied.contains(&column)),
                "{column} is in the copy, which says that it is not"
            );
        }
    }

    #[test]
    fn no_secret_is_in_the_copy() {
        for column in columns_in_the_copy() {
            for secret in [
                "password_hash",
                "token",
                "code_hash",
                "secret",
                "_enc",
                "pk_b64",
                "signature",
                "magic",
                "payload_plist",
                "moderators.email",
                "note_",
            ] {
                assert!(!column.contains(secret), "{column}");
            }
            assert_ne!(column, "weekly_reviews.note");
        }
    }

    #[test]
    fn every_part_can_be_read_from_the_start_and_from_the_middle() {
        let db = database();
        for part in PARTS {
            let first = db.copy_record("usr_nobody", part.name, None).expect("read");
            assert_eq!(first.expect("part").rows.len(), 0, "{}", part.name);
            let after = Value::from(vec![0; part.key.len()]).to_string();
            let later = db.copy_record("usr_nobody", part.name, Some(&after));
            assert!(later.expect("read").is_some(), "{}", part.name);
            let names: BTreeSet<_> = part.fields.iter().map(|(name, ..)| name).collect();
            assert_eq!(names.len(), part.fields.len(), "{}", part.name);
        }
        let names: BTreeSet<_> = part_names().collect();
        assert_eq!(names.len(), PARTS.len() + 1);
    }

    #[test]
    fn a_cursor_of_another_shape_is_refused() {
        let db = database();
        for after in ["", "1", "[]", "[1,2]", "[null]", "[[1]]", "{}"] {
            let page = db.copy_record("usr_nobody", "silent_periods", Some(after));
            assert_eq!(page.expect("read"), None);
        }
        assert_eq!(db.copy_record("u", "kept_rows", None).expect("read"), None);
    }

    #[test]
    fn a_value_that_is_not_what_it_should_be_is_no_value() {
        assert_eq!(read_value(ValueRef::Text(b"{"), Kind::Json), None);
        assert_eq!(read_value(ValueRef::Text(&[0xff]), Kind::Plain), None);
        assert_eq!(read_value(ValueRef::Blob(b"x"), Kind::Plain), None);
        assert_eq!(read_value(ValueRef::Integer(2), Kind::Flag), None);
        assert_eq!(read_value(ValueRef::Null, Kind::Json), Some(Value::Null));
    }
}
