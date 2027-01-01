//! What a device asks its moderator for, and what became of it.
//!
//! A request opens nothing. Only a grant that the device has verified does, so [`show_requests`] calls a request
//! approved only if that grant is here.

use serde::{Deserialize, Serialize};

use crate::app_blocks::GrantsNow;
use crate::clock::ClockHealth;
use crate::grant_limits::max_grant_lifetime_secs;
use crate::grant_use::{GrantUse, records_use};
use crate::key_text::contains_signing_key;
use crate::policy::{GrantScope, UnlockGrant};
use crate::site_request::{SiteRequestError, exact_site, whole_site};

/// Longest reason, in characters.
pub const MAX_REASON_CHARS: usize = 2_000;

/// How much earlier than its first try a request can seem to have arrived, because the clocks of the device and the
/// server differ.
const CLOCK_DIFFERENCE_SECS: u64 = 120;

/// What a person asks for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AskedFor {
    /// A pause of the filter.
    Pause,
    /// A website.
    Site {
        /// As the person typed or pasted it.
        address: String,
        /// Everything under the name too.
        #[serde(default)]
        whole_site: bool,
    },
    /// An app.
    App {
        /// Its package name.
        name: String,
    },
}

/// The body of a request to the server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    /// What is asked for, such as `domain:example.com`, `app:org.example.game` or `pause_filtering`.
    pub requested_scope: String,
    /// For how long.
    pub requested_ttl_s: u64,
    /// The person's own words.
    pub user_reason: String,
}

/// Why a request cannot be sent. No error repeats what was typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessRequestError {
    /// There is no reason.
    #[error("user_reason must have between 1 and {MAX_REASON_CHARS} characters")]
    NoReason,
    /// The reason is too long.
    #[error("user_reason must have between 1 and {MAX_REASON_CHARS} characters")]
    ReasonTooLong,
    /// The reason has a signing key in it.
    #[error("user_reason must not contain a signing key")]
    KeyInReason,
    /// The site cannot be asked for.
    #[error(transparent)]
    Site(#[from] SiteRequestError),
    /// It is not the name of an app.
    #[error("the app must be named by its package name")]
    NotAnApp,
    /// No grant may last that long, or the time is zero.
    #[error("the time must be between 1 and {max_secs} seconds")]
    Time {
        /// The most for what was asked for.
        max_secs: u64,
    },
}

impl AccessRequestError {
    /// A short name, for a client that has its own words for each.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoReason => "no_reason",
            Self::ReasonTooLong => "reason_too_long",
            Self::KeyInReason => "key_in_reason",
            Self::Site(SiteRequestError::NotAWebsite) => "not_a_website",
            Self::Site(SiteRequestError::SharedDomain) => "shared_domain",
            Self::NotAnApp => "not_an_app",
            Self::Time { .. } => "time",
        }
    }
}

/// The reason without the space around it, if a request may have it.
///
/// # Errors
///
/// Returns [`AccessRequestError`] if it is empty, too long, or holds a signing key.
pub fn check_reason(reason: &str) -> Result<String, AccessRequestError> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(AccessRequestError::NoReason);
    }
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(AccessRequestError::ReasonTooLong);
    }
    if contains_signing_key(reason) {
        return Err(AccessRequestError::KeyInReason);
    }
    Ok(reason.to_owned())
}

/// The host in an address that somebody typed or pasted. Whatever else is in it stays on the device.
fn host_in(address: &str) -> &str {
    let address = address.trim();
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    match host.split_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

fn is_app_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Make the request for `asked`, for `secs` seconds.
///
/// # Errors
///
/// Returns [`AccessRequestError`] if the server would refuse it, or if no grant could be signed for it.
pub fn prepare_access_request(
    asked: &AskedFor,
    secs: u64,
    reason: &str,
) -> Result<AccessRequest, AccessRequestError> {
    let (requested_scope, grant) = match asked {
        AskedFor::Pause => ("pause_filtering".to_owned(), GrantScope::PauseFiltering),
        AskedFor::Site {
            address,
            whole_site: whole,
        } => {
            let host = host_in(address);
            let site = if *whole {
                whole_site(host)?
            } else {
                exact_site(host)?
            };
            (format!("domain:{site}"), GrantScope::AllowDomain(site))
        }
        AskedFor::App { name } => {
            let name = name.trim();
            if !is_app_name(name) {
                return Err(AccessRequestError::NotAnApp);
            }
            (format!("app:{name}"), GrantScope::AllowApp(name.to_owned()))
        }
    };
    let max_secs = max_grant_lifetime_secs(&grant);
    if !(1..=max_secs).contains(&secs) {
        return Err(AccessRequestError::Time { max_secs });
    }
    Ok(AccessRequest {
        requested_scope,
        requested_ttl_s: secs,
        user_reason: check_reason(reason)?,
    })
}

/// What a try to send a request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendResult {
    /// The server has it.
    Sent,
    /// The server was not reached. The device tries again.
    NotReached,
    /// Nobody knows whether the server has it. The device looks before it tries again.
    NoAnswer,
    /// There were too many requests. The device tries again later.
    TooMany,
    /// The server does not take it. The device does not try again by itself.
    Refused,
}

impl SendResult {
    /// By the `status` of the server's answer. `connected` says whether there was a connection.
    #[must_use]
    pub const fn of(connected: bool, status: Option<u16>) -> Self {
        match status {
            Some(200..=299) => Self::Sent,
            Some(429) => Self::TooMany,
            // A server that failed may have stored it before.
            Some(500..=599) => Self::NoAnswer,
            Some(_) => Self::Refused,
            None if connected => Self::NoAnswer,
            None => Self::NotReached,
        }
    }

    /// Whether the device sends the request again by itself.
    #[must_use]
    pub const fn tries_again(self) -> bool {
        matches!(self, Self::NotReached | Self::NoAnswer | Self::TooMany)
    }
}

/// A request as the server lists it for the device that it is for. None of it is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedRequest {
    /// ID that the server gave it.
    pub id: String,
    /// What was asked for.
    pub requested_scope: String,
    /// For how long.
    pub requested_ttl_s: u64,
    /// `pending`, `approved`, `denied` or `expired`.
    pub status: String,
    /// The grant that approved it.
    pub grant_id: Option<String>,
    /// When that grant ends.
    pub approved_until: Option<u64>,
    /// When it was asked.
    pub created_at: u64,
}

/// A request that may have reached the server without an answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UnconfirmedRequest {
    /// What was asked for.
    pub requested_scope: String,
    /// For how long.
    pub requested_ttl_s: u64,
    /// Trusted time of the first try.
    pub first_try_at: u64,
}

impl UnconfirmedRequest {
    /// Whether it is among the requests that the server lists.
    #[must_use]
    pub fn has_arrived(&self, listed: &[ListedRequest]) -> bool {
        self.find_in(listed).is_some()
    }

    /// The request that the server lists for it, the newest if several could be. `None` if the server does not list
    /// one, which says nothing about what became of it.
    #[must_use]
    pub fn find_in<'a>(&self, listed: &'a [ListedRequest]) -> Option<&'a ListedRequest> {
        let earliest = self.first_try_at.saturating_sub(CLOCK_DIFFERENCE_SECS);
        listed
            .iter()
            .filter(|request| {
                request.requested_scope == self.requested_scope
                    && request.requested_ttl_s == self.requested_ttl_s
                    && request.created_at >= earliest
            })
            .max_by_key(|request| request.created_at)
    }
}

/// What a request or a grant is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Subject {
    /// A pause of the filter.
    Pause,
    /// One site name.
    Site(String),
    /// A site and everything under it.
    WholeSite(String),
    /// An app, by its package name.
    App(String),
    /// Something that this version has no words for.
    Other,
}

impl Subject {
    fn of_site(domain: &str) -> Self {
        let domain = domain.trim().to_ascii_lowercase();
        match domain.strip_prefix("*.") {
            Some(site) => Self::WholeSite(site.to_owned()),
            None => Self::Site(domain),
        }
    }

    fn of_request(scope: &str) -> Self {
        match scope.trim().split_once(':') {
            Some(("domain" | "allow_domain", site)) => Self::of_site(site),
            Some(("app" | "allow_app", app)) => Self::App(app.trim().to_owned()),
            None if matches!(scope.trim(), "pause_filtering" | "pause_all") => Self::Pause,
            _ => Self::Other,
        }
    }

    fn of_grant(scope: &GrantScope) -> Self {
        match scope {
            GrantScope::PauseFiltering => Self::Pause,
            GrantScope::AllowDomain(site) => Self::of_site(site),
            GrantScope::AllowApp(app) => Self::App(app.clone()),
            GrantScope::CaptivePortalBypass | GrantScope::TravelWindow | GrantScope::Unenroll => {
                Self::Other
            }
        }
    }
}

/// How things stand with a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RequestState {
    /// Nobody has answered it.
    Waiting,
    /// The server says that the moderator refused it.
    Refused,
    /// The server says that it was not answered in time.
    Expired,
    /// The device has verified the grant for it.
    Approved {
        /// What the grant opens, which can be less than what was asked for.
        opens: Subject,
        /// Whether that is something else than what was asked for.
        differs: bool,
        /// When it begins, if it has not begun.
        begins_at: Option<u64>,
        /// When it ends.
        ends_at: u64,
        /// It is for one use, and that has not begun.
        waits_for_use: bool,
    },
    /// The approval is over.
    Over,
    /// The server says that it was approved, and the device does not have the grant. So nothing is open.
    ApprovalMissing,
    /// The device cannot tell.
    Unknown,
}

/// A request with its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShownRequest {
    /// ID that the server gave it.
    pub id: String,
    /// What was asked for.
    pub asked_for: Subject,
    /// For how long.
    pub asked_secs: u64,
    /// When.
    pub asked_at: u64,
    /// How things stand.
    #[serde(flatten)]
    pub state: RequestState,
}

/// Say how things stand with each of the requests that the server lists.
///
/// `now` has the grants that the device verified.
#[must_use]
pub fn show_requests(listed: &[ListedRequest], now: GrantsNow<'_>) -> Vec<ShownRequest> {
    listed
        .iter()
        .map(|request| {
            let asked_for = Subject::of_request(&request.requested_scope);
            ShownRequest {
                id: request.id.clone(),
                state: state_of(request, &asked_for, now),
                asked_for,
                asked_secs: request.requested_ttl_s,
                asked_at: request.created_at,
            }
        })
        .collect()
}

/// Which requests got an answer that the person has not heard of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AnswerNews {
    /// IDs of the requests to tell the person about now.
    pub answered: Vec<String>,
    /// IDs of the requests that still wait. The device keeps them for the next time.
    pub awaited: Vec<String>,
}

/// Compare how the requests stand with those that were `awaited` the last time.
///
/// An approval counts only once the device has its grant, because nothing is open before that. A request that the
/// server does not list any more is dropped, and one that was never awaited is no news.
#[must_use]
pub fn news_of_answers(awaited: &[String], shown: &[ShownRequest]) -> AnswerNews {
    let mut news = AnswerNews::default();
    for request in shown {
        let was_awaited = awaited.contains(&request.id);
        match request.state {
            RequestState::Waiting => news.awaited.push(request.id.clone()),
            _ if !was_awaited => {}
            RequestState::ApprovalMissing | RequestState::Unknown => {
                news.awaited.push(request.id.clone());
            }
            RequestState::Refused
            | RequestState::Expired
            | RequestState::Approved { .. }
            | RequestState::Over => news.answered.push(request.id.clone()),
        }
    }
    news
}

fn state_of(request: &ListedRequest, asked_for: &Subject, now: GrantsNow<'_>) -> RequestState {
    match request.status.as_str() {
        "pending" => return RequestState::Waiting,
        "denied" => return RequestState::Refused,
        "expired" => return RequestState::Expired,
        "approved" => {}
        _ => return RequestState::Unknown,
    }
    // No grant applies then, and nobody can say what is over.
    if matches!(now.clock, ClockHealth::Tampered { .. }) {
        return RequestState::Unknown;
    }
    let time = now.clock.trusted_now();
    let grant = now
        .grants
        .iter()
        .find(|grant| request.grant_id.as_ref() == Some(&grant.grant_id));
    match grant {
        Some(grant) => state_of_grant(grant, asked_for, now),
        None if request.approved_until.is_some_and(|end| end < time) => RequestState::Over,
        None => RequestState::ApprovalMissing,
    }
}

fn state_of_grant(grant: &UnlockGrant, asked_for: &Subject, now: GrantsNow<'_>) -> RequestState {
    let time = now.clock.trusted_now();
    let mut ends_at = grant.expires_at;
    let mut waits_for_use = false;
    if records_use(grant) {
        match now.uses.of(grant, time) {
            GrantUse::Unused => waits_for_use = true,
            GrantUse::Running => ends_at = now.uses.ends_at(&grant.grant_id).unwrap_or(ends_at),
            GrantUse::Spent => return RequestState::Over,
        }
    }
    if time > ends_at {
        return RequestState::Over;
    }
    let opens = Subject::of_grant(&grant.scope);
    RequestState::Approved {
        differs: opens != *asked_for,
        opens,
        begins_at: (grant.not_before > time).then_some(grant.not_before),
        ends_at,
        waits_for_use,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockTamperReason;
    use crate::crypto::ModeratorKeypair;
    use crate::grant_use::GrantUses;
    use crate::key_text::moderator_key_text;

    const NOW: u64 = 1_797_600_000;
    const HOUR: u64 = 3_600;

    fn site(address: &str, whole_site: bool) -> AskedFor {
        AskedFor::Site {
            address: address.to_owned(),
            whole_site,
        }
    }

    fn scope_of(asked: &AskedFor) -> Result<String, AccessRequestError> {
        prepare_access_request(asked, HOUR, " For work ").map(|request| {
            assert_eq!(request.user_reason, "For work");
            assert_eq!(request.requested_ttl_s, HOUR);
            request.requested_scope
        })
    }

    #[test]
    fn a_pasted_address_is_cut_down_to_the_name_of_the_site() {
        for address in [
            "forum.example.com",
            " Forum.Example.com. ",
            "https://forum.example.com/private/page?q=words#part",
            "http://name:word@forum.example.com:8080/x@y",
            "forum.example.com:443",
            "forum.example.com?q=words",
        ] {
            let scope = scope_of(&site(address, false));
            assert_eq!(scope.as_deref(), Ok("domain:forum.example.com"));
        }
        let whole = scope_of(&site("https://www.example.com/a", true));
        assert_eq!(whole.as_deref(), Ok("domain:*.example.com"));
    }

    #[test]
    fn what_is_no_public_site_or_is_shared_by_strangers_is_refused() {
        for address in [
            "", "words", "10.0.0.1", "[::1]:80", "a b.com", "https://", "co.uk",
        ] {
            let refused = Err(AccessRequestError::Site(SiteRequestError::NotAWebsite));
            assert_eq!(scope_of(&site(address, false)), refused, "{address}");
        }
        let shared = Err(AccessRequestError::Site(SiteRequestError::SharedDomain));
        assert_eq!(scope_of(&site("github.io", true)), shared);
        assert!(scope_of(&site("github.io", false)).is_ok());
    }

    #[test]
    fn a_pause_and_an_app_have_scopes_that_a_grant_can_be_signed_for() {
        assert_eq!(scope_of(&AskedFor::Pause).as_deref(), Ok("pause_filtering"));
        let app = |name: &str| scope_of(&AskedFor::App { name: name.into() });
        assert_eq!(
            app(" org.example.game ").as_deref(),
            Ok("app:org.example.game")
        );
        for name in ["", "category:games", "two words", &"a".repeat(256)] {
            assert_eq!(app(name), Err(AccessRequestError::NotAnApp));
        }
    }

    #[test]
    fn the_time_is_at_most_what_a_grant_may_last() {
        let ask = |asked: &AskedFor, secs| prepare_access_request(asked, secs, "work").is_ok();
        let day = 24 * HOUR;
        for (asked, max) in [
            (AskedFor::Pause, day),
            (site("example.com", false), 30 * day),
        ] {
            assert!(ask(&asked, max) && ask(&asked, 1));
            assert!(!ask(&asked, max + 1) && !ask(&asked, 0));
        }
    }

    #[test]
    fn a_reason_is_needed_and_must_not_be_too_long_or_hold_a_key() {
        assert_eq!(check_reason(" \n "), Err(AccessRequestError::NoReason));
        assert!(check_reason(&"ä".repeat(MAX_REASON_CHARS)).is_ok());
        assert_eq!(
            check_reason(&"ä".repeat(MAX_REASON_CHARS + 1)),
            Err(AccessRequestError::ReasonTooLong)
        );
        let key = moderator_key_text(&ModeratorKeypair::generate());
        assert!(matches!(
            check_reason(&format!("Use {}", *key)),
            Err(AccessRequestError::KeyInReason)
        ));
    }

    #[test]
    fn only_a_request_that_the_server_did_not_refuse_is_sent_again() {
        for (connected, status, result, again) in [
            (true, Some(201), SendResult::Sent, false),
            (false, None, SendResult::NotReached, true),
            (true, None, SendResult::NoAnswer, true),
            (true, Some(503), SendResult::NoAnswer, true),
            (true, Some(429), SendResult::TooMany, true),
            (true, Some(401), SendResult::Refused, false),
            (true, Some(422), SendResult::Refused, false),
        ] {
            assert_eq!(SendResult::of(connected, status), result);
            assert_eq!(result.tries_again(), again);
        }
    }

    fn listed(status: &str) -> ListedRequest {
        ListedRequest {
            id: "req_1".to_owned(),
            requested_scope: "domain:forum.example.com".to_owned(),
            requested_ttl_s: HOUR,
            status: status.to_owned(),
            grant_id: (status == "approved").then(|| "grt_1".to_owned()),
            approved_until: (status == "approved").then_some(NOW + HOUR),
            created_at: NOW - 60,
        }
    }

    fn grant() -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_1".to_owned(),
            device_id: "dev_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope: GrantScope::AllowDomain("forum.example.com".to_owned()),
            reason: "test".to_owned(),
            not_before: NOW - 10,
            expires_at: NOW + HOUR,
            single_use: false,
        }
    }

    fn state_at(
        time: u64,
        request: ListedRequest,
        grants: &[UnlockGrant],
        uses: &GrantUses,
        tampered: bool,
    ) -> RequestState {
        let clock = if tampered {
            ClockHealth::Tampered {
                reason: ClockTamperReason::WallClockMovedBackwards,
                trusted_now: time,
                detected_wall_ts: time,
            }
        } else {
            ClockHealth::Verified { trusted_now: time }
        };
        let now = GrantsNow {
            grants,
            uses,
            clock,
            opening: None,
        };
        show_requests(&[request], now).remove(0).state
    }

    fn state(request: ListedRequest, grants: &[UnlockGrant]) -> RequestState {
        state_at(NOW, request, grants, &GrantUses::default(), false)
    }

    #[test]
    fn the_word_of_the_server_alone_is_no_approval() {
        assert_eq!(
            state(listed("approved"), &[]),
            RequestState::ApprovalMissing
        );
        let other = UnlockGrant {
            grant_id: "grt_2".to_owned(),
            ..grant()
        };
        assert_eq!(
            state(listed("approved"), &[other]),
            RequestState::ApprovalMissing
        );
        // Nor does a grant make a request approved that the server says was not.
        assert_eq!(state(listed("denied"), &[grant()]), RequestState::Refused);
        assert_eq!(state(listed("pending"), &[]), RequestState::Waiting);
        assert_eq!(state(listed("expired"), &[]), RequestState::Expired);
        assert_eq!(state(listed("new word"), &[grant()]), RequestState::Unknown);
    }

    #[test]
    fn an_answer_is_news_once_and_an_approval_only_with_its_grant() {
        let news = |awaited: &[&str], status: &str, grants: &[UnlockGrant], time| {
            let uses = GrantUses::default();
            let now = GrantsNow {
                grants,
                uses: &uses,
                clock: ClockHealth::Verified { trusted_now: time },
                opening: None,
            };
            let awaited: Vec<_> = awaited.iter().map(|&id| id.to_owned()).collect();
            let news = news_of_answers(&awaited, &show_requests(&[listed(status)], now));
            (news.answered.len(), news.awaited.len())
        };
        let id = listed("pending").id;
        let waits: &[&str] = &[&id];
        assert_eq!(news(&[], "pending", &[], NOW), (0, 1));
        assert_eq!(news(waits, "pending", &[], NOW), (0, 1));
        // The word of the server alone is not told as an approval.
        assert_eq!(news(waits, "approved", &[], NOW), (0, 1));
        assert_eq!(news(waits, "new word", &[], NOW), (0, 1));
        assert_eq!(news(waits, "approved", &[grant()], NOW), (1, 0));
        assert_eq!(news(waits, "approved", &[grant()], NOW + 2 * HOUR), (1, 0));
        assert_eq!(news(waits, "denied", &[], NOW), (1, 0));
        assert_eq!(news(waits, "expired", &[], NOW), (1, 0));
        // What nobody waited for is no news, and neither is another request.
        for status in ["approved", "denied", "expired", "new word"] {
            assert_eq!(news(&[], status, &[grant()], NOW), (0, 0), "{status}");
            assert_eq!(news(&["req_other"], status, &[], NOW), (0, 0), "{status}");
        }
    }

    #[test]
    fn a_verified_grant_shows_what_it_opens_and_until_when() {
        let approved = |opens: Subject, differs, begins_at| RequestState::Approved {
            opens,
            differs,
            begins_at,
            ends_at: NOW + HOUR,
            waits_for_use: false,
        };
        let same = Subject::Site("forum.example.com".to_owned());
        assert_eq!(
            state(listed("approved"), &[grant()]),
            approved(same.clone(), false, None)
        );
        let later = UnlockGrant {
            not_before: NOW + 60,
            ..grant()
        };
        assert_eq!(
            state(listed("approved"), &[later]),
            approved(same, false, Some(NOW + 60))
        );
        let whole = UnlockGrant {
            scope: GrantScope::AllowDomain("*.example.com".to_owned()),
            ..grant()
        };
        let site = Subject::WholeSite("example.com".to_owned());
        assert_eq!(
            state(listed("approved"), &[whole]),
            approved(site, true, None)
        );
    }

    #[test]
    fn an_approval_ends_with_the_grant_or_with_its_one_use() {
        let mut uses = GrantUses::default();
        let at =
            |time, grants: &[_], uses: &_| state_at(time, listed("approved"), grants, uses, false);
        assert_eq!(at(NOW + HOUR + 1, &[grant()], &uses), RequestState::Over);
        assert_eq!(at(NOW + HOUR + 1, &[], &uses), RequestState::Over);

        let once = UnlockGrant {
            single_use: true,
            expires_at: NOW + 24 * HOUR,
            ..grant()
        };
        let ends = |state| match state {
            RequestState::Approved {
                ends_at,
                waits_for_use,
                ..
            } => (ends_at, waits_for_use),
            _ => panic!("not approved"),
        };
        let grants = [once];
        assert_eq!(ends(at(NOW, &grants, &uses)), (NOW + 24 * HOUR, true));
        uses.begin(&grants[0], NOW);
        assert_eq!(ends(at(NOW, &grants, &uses)), (NOW + HOUR, false));
        assert_eq!(at(NOW + HOUR + 1, &grants, &uses), RequestState::Over);
    }

    #[test]
    fn with_a_clock_that_was_changed_no_approval_is_shown() {
        let uses = GrantUses::default();
        assert_eq!(
            state_at(NOW, listed("approved"), &[grant()], &uses, true),
            RequestState::Unknown
        );
    }

    #[test]
    fn a_request_without_an_answer_is_found_in_the_list_and_an_older_one_is_not_taken_for_it() {
        let mut sent = UnconfirmedRequest {
            requested_scope: "domain:forum.example.com".to_owned(),
            requested_ttl_s: HOUR,
            first_try_at: NOW - 60,
        };
        let list = [listed("pending")];
        assert!(sent.has_arrived(&list));
        assert!(!sent.has_arrived(&[]));
        sent.first_try_at = NOW + HOUR;
        assert!(!sent.has_arrived(&list));
        sent.first_try_at = NOW - 60;
        sent.requested_ttl_s = 60;
        assert!(!sent.has_arrived(&list));
    }

    #[test]
    fn the_newest_request_that_could_be_the_one_sent_is_found() {
        let sent = UnconfirmedRequest {
            requested_scope: "domain:forum.example.com".to_owned(),
            requested_ttl_s: HOUR,
            first_try_at: NOW - 60,
        };
        let older = ListedRequest {
            id: "req_older".to_owned(),
            created_at: NOW - 90,
            ..listed("denied")
        };
        let newer = ListedRequest {
            id: "req_newer".to_owned(),
            created_at: NOW - 10,
            ..listed("pending")
        };
        let before = ListedRequest {
            id: "req_before".to_owned(),
            created_at: NOW - HOUR,
            ..listed("approved")
        };
        for list in [
            [older.clone(), newer.clone(), before.clone()],
            [before.clone(), newer.clone(), older.clone()],
        ] {
            let found = sent.find_in(&list).map(|request| request.id.as_str());
            assert_eq!(found, Some("req_newer"));
        }
        assert_eq!(sent.find_in(std::slice::from_ref(&before)), None);
    }

    #[test]
    fn every_scope_that_a_device_or_the_console_sends_has_words() {
        for (scope, subject) in [
            ("pause_all", Subject::Pause),
            ("domain:*.a.example", Subject::WholeSite("a.example".into())),
            ("allow_domain: A.example", Subject::Site("a.example".into())),
            (
                "app:org.example.game",
                Subject::App("org.example.game".into()),
            ),
            ("travel_window", Subject::Other),
            ("other:thing", Subject::Other),
        ] {
            assert_eq!(Subject::of_request(scope), subject, "{scope}");
        }
    }
}
