//! Which moderator signed off which week of a user, with the private note of the writer.

use rusqlite::{OptionalExtension as _, params};
use serde::Serialize;
use vigil_core::TelemetrySeverity;
use vigil_core::usage::local_day;

use super::usage::{day_start, format_day, utc_offset};
use super::{Database, DbError, WriteTransaction, from_i64, is_acting_role, to_i64};
use crate::notify::{AlertKind, NoticeKind};
use crate::time_use::last_full_week_end;

/// Channels take this level unless their moderator changed it. A higher one would claim tampering.
const REMINDER_SEVERITY: TelemetrySeverity = TelemetrySeverity::Warn;

/// How many weeks of reviews are listed, with the latest full week.
pub const WEEKS_OF_REVIEWS: i64 = 8;

/// A row says that a review of the week was expected from the moderator. `week_end_day` counts from
/// 1970-01-01 on the user's calendar. A review that was made is never changed or deleted.
/// Only its private note goes with the account of its writer.
/// `reminded_at` is when the reminder of a missed week was stored for the moderator's channels.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS weekly_reviews (
        moderator_id     TEXT NOT NULL REFERENCES moderators(id),
        user_id          TEXT NOT NULL REFERENCES users(id),
        week_end_day     INTEGER NOT NULL,
        reviewed_at      INTEGER,
        days_with_usage  INTEGER,
        note             TEXT,
        reminded_at      INTEGER,
        PRIMARY KEY (user_id, week_end_day, moderator_id)
    ) WITHOUT ROWID;

    CREATE TRIGGER IF NOT EXISTS weekly_reviews_made_once
    BEFORE UPDATE ON weekly_reviews
    WHEN OLD.reviewed_at IS NOT NULL AND NOT (
        NEW.note IS NULL
        AND NEW.moderator_id IS OLD.moderator_id
        AND NEW.user_id IS OLD.user_id
        AND NEW.week_end_day IS OLD.week_end_day
        AND NEW.reviewed_at IS OLD.reviewed_at
        AND NEW.days_with_usage IS OLD.days_with_usage
        AND NEW.reminded_at IS OLD.reminded_at
        AND OLD.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts))
    BEGIN SELECT RAISE(ABORT, 'weekly review was already made'); END;

    CREATE TRIGGER IF NOT EXISTS weekly_reviews_kept
    BEFORE DELETE ON weekly_reviews
    WHEN OLD.reviewed_at IS NOT NULL AND OLD.user_id NOT IN (SELECT user_id FROM people_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'weekly review was already made'); END;
";

/// What became of the review of one week.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    /// The week is the latest full one, and its review can still be made.
    Open,
    /// The moderator reviewed the week.
    Reviewed,
    /// The next week ended and there was no review.
    Missed,
}

/// The review of one week, without the note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WeeklyReview {
    /// First day of the week, `YYYY-MM-DD` on the user's calendar.
    pub from: String,
    /// Last day of the week.
    pub to: String,
    /// What became of the review.
    pub state: ReviewState,
    /// The day of the review on the user's calendar. It has no time, like
    /// [`ModeratorViews`](super::ModeratorViews).
    pub reviewed_on: Option<String>,
    /// On how many of the seven days the server had usage when the review was made.
    pub days_with_usage: Option<u64>,
}

/// A review as the user sees it. Nothing here says that there is a note. A copy of the record says only how many there are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeratorReview {
    /// Display name of the moderator.
    pub moderator: String,
    /// The review.
    pub review: WeeklyReview,
}

/// A review as its writer sees it. It has no `Debug`, so that the note cannot get into a log.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct OwnReview {
    /// The review.
    pub review: WeeklyReview,
    /// What the moderator wrote for themselves.
    pub note: Option<String>,
}

/// The reviews that one moderator made or missed. It has no `Debug`, like [`OwnReview`].
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct WeeklyReviews {
    /// Last day of the latest full week, counted from 1970-01-01.
    #[serde(skip)]
    pub latest_week_end: i64,
    /// The latest weeks first.
    pub reviews: Vec<OwnReview>,
}

struct MissedWeek {
    user_id: String,
    week_end: i64,
    reminded_at: Option<u64>,
}

struct ReviewRow {
    moderator: String,
    week_end: i64,
    reviewed_at: Option<u64>,
    days_with_usage: Option<u64>,
    note: Option<String>,
}

impl WriteTransaction<'_> {
    /// Expect a review of the latest full week from every moderator who may act for `user_id` since before it
    /// ended, if the user had an enrolled device in it. Returns the last day of that week.
    ///
    /// Earlier weeks are not made up for: when the server was off for a whole week, nobody could review it. A
    /// moderator who may no longer act is not expected to review the week that is open.
    fn expect_reviews_of(&self, user_id: &str, now: u64) -> Result<i64, DbError> {
        let offset = utc_offset(&self.0, user_id)?;
        let latest = last_full_week_end(local_day(now, offset));
        let (began, ended) = (day_start(latest - 6, offset), day_start(latest + 1, offset));
        let assigned = self
            .0
            .prepare("SELECT moderator_id, role, created_at FROM moderator_assignments WHERE user_id = ?1")?
            .query_map([user_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    is_acting_role(&r.get::<_, String>(1)?),
                    from_i64(r.get(2)?),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (moderator_id, may_act, since) in assigned {
            if !may_act {
                self.0.execute(
                    "DELETE FROM weekly_reviews
                      WHERE user_id = ?1 AND week_end_day = ?2 AND moderator_id = ?3
                        AND reviewed_at IS NULL",
                    params![user_id, latest, moderator_id],
                )?;
            } else if since < ended {
                self.0.execute(
                    "INSERT INTO weekly_reviews (user_id, week_end_day, moderator_id)
                     SELECT ?1, ?2, ?3
                      WHERE EXISTS (SELECT 1 FROM devices WHERE user_id = ?1 AND enrolled_at < ?5
                                    AND (unenrolled_at IS NULL OR unenrolled_at > ?4))
                     ON CONFLICT DO NOTHING",
                    params![user_id, latest, moderator_id, to_i64(began), to_i64(ended)],
                )?;
            }
        }
        Ok(latest)
    }

    /// Record that `moderator_id` reviewed the week of `user_id` that ended on the date `to`. The caller checks
    /// that the moderator may act for the user, in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if that is not the latest full week, if no review of it is expected from the
    /// moderator or if they made it already, and [`DbError::Sqlite`] on failure. No error repeats the note.
    pub fn sign_weekly_review(
        &self,
        moderator_id: &str,
        user_id: &str,
        to: &str,
        note: Option<&str>,
        now: u64,
    ) -> Result<(), DbError> {
        let latest = self.expect_reviews_of(user_id, now)?;
        if format_day(&self.0, latest)? != to {
            return Err(DbError::Conflict(
                "only the latest full week can be reviewed: load it again".to_owned(),
            ));
        }
        let reviewed_at: Option<Option<i64>> = self
            .0
            .query_row(
                "SELECT reviewed_at FROM weekly_reviews
                  WHERE user_id = ?1 AND week_end_day = ?2 AND moderator_id = ?3",
                params![user_id, latest, moderator_id],
                |r| r.get(0),
            )
            .optional()?;
        match reviewed_at {
            None => Err(DbError::Conflict(
                "no review of this week is expected from you".to_owned(),
            )),
            Some(Some(_)) => Err(DbError::Conflict(
                "you already reviewed this week".to_owned(),
            )),
            Some(None) => {
                self.0.execute(
                    "UPDATE weekly_reviews
                        SET reviewed_at = ?4, note = ?5, days_with_usage = (
                            SELECT COUNT(DISTINCT u.day)
                              FROM usage_records u JOIN devices d ON d.id = u.device_id
                             WHERE d.user_id = ?1 AND u.day BETWEEN ?2 - 6 AND ?2)
                      WHERE user_id = ?1 AND week_end_day = ?2 AND moderator_id = ?3",
                    params![user_id, latest, moderator_id, to_i64(now), note],
                )?;
                Ok(())
            }
        }
    }

    /// The last day and `reminded_at` of each week that `moderator_id` missed just now, one for each user for whom
    /// they may act and still have the week after it to review.
    fn just_missed_by(&self, moderator_id: &str, now: u64) -> Result<Vec<MissedWeek>, DbError> {
        let users = self
            .0
            .prepare("SELECT user_id, role FROM moderator_assignments WHERE moderator_id = ?1 ORDER BY user_id")?
            .query_map([moderator_id], |r| {
                Ok((r.get::<_, String>(0)?, is_acting_role(&r.get::<_, String>(1)?)))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut missed = Vec::new();
        for (user_id, _) in users.into_iter().filter(|(_, may_act)| *may_act) {
            let latest = self.expect_reviews_of(&user_id, now)?;
            let reminded_at: Option<Option<i64>> = self
                .0
                .query_row(
                    "SELECT m.reminded_at FROM weekly_reviews m
                       JOIN weekly_reviews n
                         ON n.user_id = m.user_id AND n.moderator_id = m.moderator_id
                      WHERE m.user_id = ?1 AND m.moderator_id = ?2
                        AND m.week_end_day = ?3 - 7 AND n.week_end_day = ?3
                        AND m.reviewed_at IS NULL AND n.reviewed_at IS NULL",
                    params![user_id, moderator_id, latest],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(reminded_at) = reminded_at {
                missed.push(MissedWeek {
                    user_id,
                    week_end: latest - 7,
                    reminded_at: reminded_at.map(from_i64),
                });
            }
        }
        Ok(missed)
    }

    /// The reviews of the last [`WEEKS_OF_REVIEWS`] weeks up to `latest`, latest first.
    fn review_rows(
        &self,
        user_id: &str,
        moderator_id: Option<&str>,
        latest: i64,
    ) -> Result<Vec<ReviewRow>, DbError> {
        let mut stmt = self.0.prepare(
            "SELECT m.display_name, w.week_end_day, w.reviewed_at, w.days_with_usage,
                    CASE WHEN w.moderator_id = ?2 THEN w.note END
               FROM weekly_reviews w JOIN moderators m ON m.id = w.moderator_id
              WHERE w.user_id = ?1 AND (?2 IS NULL OR w.moderator_id = ?2) AND w.week_end_day > ?3
              ORDER BY w.week_end_day DESC, m.display_name, m.id",
        )?;
        let after = latest - 7 * WEEKS_OF_REVIEWS;
        let rows = stmt.query_map(params![user_id, moderator_id, after], |r| {
            Ok(ReviewRow {
                moderator: r.get(0)?,
                week_end: r.get(1)?,
                reviewed_at: r.get::<_, Option<i64>>(2)?.map(from_i64),
                days_with_usage: r.get::<_, Option<i64>>(3)?.map(from_i64),
                note: r.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    fn describe(&self, row: &ReviewRow, latest: i64, offset: i32) -> Result<WeeklyReview, DbError> {
        Ok(WeeklyReview {
            from: format_day(&self.0, row.week_end - 6)?,
            to: format_day(&self.0, row.week_end)?,
            state: match row.reviewed_at {
                Some(_) => ReviewState::Reviewed,
                None if row.week_end < latest => ReviewState::Missed,
                None => ReviewState::Open,
            },
            reviewed_on: row
                .reviewed_at
                .map(|at| format_day(&self.0, local_day(at, offset)))
                .transpose()?,
            days_with_usage: row.days_with_usage,
        })
    }
}

impl Database {
    /// Expect a review of the latest full week of every user, from the moderators who may act for them.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is stored then.
    pub fn expect_weekly_reviews(&self, now: u64) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            let users =
                tx.0.prepare("SELECT id FROM users ORDER BY id")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<String>, _>>()?;
            for user_id in users {
                tx.expect_reviews_of(&user_id, now)?;
            }
            Ok(())
        })
    }

    /// Store a reminder for the channels of each moderator who just missed a week and did not review the one after
    /// it either. [`send_again`](crate::alert_retries::send_again) sends it.
    ///
    /// Each moderator gets one for a week, also if they missed it for several people. A reminder that no channel
    /// takes does not count. Returns how many moderators get one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is stored then.
    pub fn queue_review_reminders(&self, now: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let moderators =
                tx.0.prepare("SELECT DISTINCT moderator_id FROM moderator_assignments ORDER BY moderator_id")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<String>, _>>()?;
            let mut reminded = 0;
            for moderator_id in moderators {
                let missed = tx.just_missed_by(&moderator_id, now)?;
                // A week can end later for one person than for another.
                let Some(week_end) = missed.iter().map(|week| week.week_end).max() else {
                    continue;
                };
                let was_reminded: bool = tx.0.query_row(
                    "SELECT EXISTS (SELECT 1 FROM weekly_reviews
                                     WHERE moderator_id = ?1 AND week_end_day = ?2 AND reminded_at IS NOT NULL)",
                    params![moderator_id, week_end],
                    |r| r.get(0),
                )?;
                let kind = AlertKind::Notice(NoticeKind::WeeklyReviewMissed);
                if was_reminded
                    || tx.queue_message(Some(&moderator_id), kind, REMINDER_SEVERITY, now)? == 0
                {
                    continue;
                }
                for week in missed.iter().filter(|week| week.week_end == week_end) {
                    tx.0.execute(
                        "UPDATE weekly_reviews SET reminded_at = ?4
                          WHERE user_id = ?1 AND week_end_day = ?2 AND moderator_id = ?3",
                        params![week.user_id, week_end, moderator_id, to_i64(now)],
                    )?;
                }
                reminded += 1;
            }
            Ok(reminded)
        })
    }

    /// Whether the reminder that was stored for this moderator at `raised_at` is still right. It is not once they
    /// reviewed the week after the missed one, may not act any more, or missed that week too.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn review_reminder_is_due(
        &self,
        moderator_id: &str,
        raised_at: u64,
        now: u64,
    ) -> Result<bool, DbError> {
        self.in_transaction(|tx| {
            let missed = tx.just_missed_by(moderator_id, now)?;
            Ok(missed
                .iter()
                .any(|week| week.reminded_at == Some(raised_at)))
        })
    }

    /// The reviews that `moderator_id` made or missed for `user_id`, with their own notes and nobody else's.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn own_weekly_reviews(
        &self,
        moderator_id: &str,
        user_id: &str,
        now: u64,
    ) -> Result<WeeklyReviews, DbError> {
        self.in_transaction(|tx| {
            let latest_week_end = tx.expect_reviews_of(user_id, now)?;
            let offset = utc_offset(&tx.0, user_id)?;
            let reviews = tx
                .review_rows(user_id, Some(moderator_id), latest_week_end)?
                .into_iter()
                .map(|row| {
                    Ok(OwnReview {
                        review: tx.describe(&row, latest_week_end, offset)?,
                        note: row.note,
                    })
                })
                .collect::<Result<_, DbError>>()?;
            Ok(WeeklyReviews {
                latest_week_end,
                reviews,
            })
        })
    }

    /// The reviews that every moderator made or missed for `user_id`, as the user sees them.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn weekly_reviews_of_user(
        &self,
        user_id: &str,
        now: u64,
    ) -> Result<Vec<ModeratorReview>, DbError> {
        self.in_transaction(|tx| {
            let latest = tx.expect_reviews_of(user_id, now)?;
            let offset = utc_offset(&tx.0, user_id)?;
            tx.review_rows(user_id, None, latest)?
                .into_iter()
                .map(|row| {
                    Ok(ModeratorReview {
                        review: tx.describe(&row, latest, offset)?,
                        moderator: row.moderator,
                    })
                })
                .collect()
        })
    }
}
