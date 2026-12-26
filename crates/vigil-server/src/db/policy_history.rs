//! The policies that were published for a user, in the order in which the server stored them.
//!
//! Nothing deletes a policy, so the row number gives the order, also if the server's clock was set back.

use rusqlite::{OptionalExtension as _, Row, params};

use super::{Database, DbError, PolicyRecord, from_i64, map_policy, to_i64};

/// A stored policy, its place in the order and who signed it.
#[derive(Debug)]
pub(crate) struct PublishedPolicy {
    pub(crate) place: u64,
    pub(crate) record: PolicyRecord,
    /// Display name of the moderator whose key signed it. `None` if the server does not know the key.
    pub(crate) published_by: Option<String>,
}

const SELECT_PUBLISHED: &str = "
    SELECT p.id, p.user_id, p.device_id, p.version, p.payload_jcs, p.payload_sha256,
           p.moderator_key_id, p.signature_b64, p.created_at, p.rowid, m.display_name
      FROM policies p LEFT JOIN moderators m ON m.signing_key_id = p.moderator_key_id";

fn map_published(row: &Row<'_>) -> rusqlite::Result<PublishedPolicy> {
    Ok(PublishedPolicy {
        place: from_i64(row.get(9)?),
        record: map_policy(row)?,
        published_by: row.get(10)?,
    })
}

impl Database {
    /// The latest `limit` policies for `user_id` that were stored before `before`, newest first, and how many are
    /// older than those.
    pub(crate) fn list_published_policies(
        &self,
        user_id: &str,
        before: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<PublishedPolicy>, u64), DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut statement = conn.prepare(&format!(
            "{SELECT_PUBLISHED} WHERE p.user_id = ?1 AND p.rowid < ?2
              ORDER BY p.rowid DESC LIMIT ?3"
        ))?;
        let before = before.map_or(i64::MAX, to_i64);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let published = statement
            .query_map(params![user_id, before, limit], map_published)?
            .collect::<Result<Vec<_>, _>>()?;
        let older = published.last().map_or(Ok(0), |last| {
            conn.query_row(
                "SELECT COUNT(*) FROM policies WHERE user_id = ?1 AND rowid < ?2",
                params![user_id, to_i64(last.place)],
                |row| Ok(from_i64(row.get(0)?)),
            )
        })?;
        Ok((published, older))
    }

    /// The stored policy with this ID.
    pub(crate) fn published_policy(
        &self,
        policy_id: &str,
    ) -> Result<Option<PublishedPolicy>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let found = conn.query_row(
            &format!("{SELECT_PUBLISHED} WHERE p.id = ?1"),
            params![policy_id],
            map_published,
        );
        Ok(found.optional()?)
    }

    /// The policy that a device had from the key of `published` just before that one was stored: the highest version for
    /// all devices or for `device_id`. Without a device only those for all devices count.
    pub(crate) fn policy_before(
        &self,
        published: &PublishedPolicy,
        device_id: Option<&str>,
    ) -> Result<Option<PolicyRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let found = conn.query_row(
            "SELECT id, user_id, device_id, version, payload_jcs, payload_sha256,
                    moderator_key_id, signature_b64, created_at
               FROM policies
              WHERE user_id = ?1 AND moderator_key_id = ?2 AND rowid < ?3
                AND (device_id IS NULL OR device_id = ?4)
              ORDER BY version DESC, (device_id IS NOT NULL) DESC
              LIMIT 1",
            params![
                published.record.user_id,
                published.record.moderator_key_id,
                to_i64(published.place),
                device_id
            ],
            map_policy,
        );
        Ok(found.optional()?)
    }
}
