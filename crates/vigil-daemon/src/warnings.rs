//! What the user hears before and after an app is closed: that a limit will apply to it in some minutes, and that it was
//! closed.
//!
//! Neither decides anything. A warning is given only if its time is certain ([`crate::agent`] sees to that), and only
//! once for each app, rule and day, also across a restart of the daemon. Both go to the user in the same way as the
//! notice of the last minute ([`crate::notices`]).
//!
//! Times are hundredths of a second since the computer started, as in [`crate::app_closing`].

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::AppId;

use crate::notices::{NoticeFor, What};

/// How many seconds before the end to warn.
pub const WARN_BEFORE_SECS: u64 = 300;

/// With less than this left, the notice of the last minute comes so soon that a warning would only repeat it.
const TOO_LATE_SECS: u64 = 60;

const SECOND: u64 = 100;

/// How long the user can see a warning or a message.
const SHOWN_FOR: u64 = 60 * SECOND;

/// A warning that was given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warned {
    /// The local day on which the time ends, in days since 1970-01-01.
    pub day: i64,
    /// The app.
    pub app: AppId,
    /// What ends its time: the ID of a limit, that of a curfew with `:curfew`, or that of a grant with `:grant`.
    pub rule: String,
}

/// The end of the time of an app that runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    /// What to remember about it.
    pub warned: Warned,
    /// The account whose session the app is in.
    pub account: u32,
    /// How many seconds are left.
    pub secs_left: u64,
}

#[derive(Debug, Clone)]
struct Shown {
    notice: NoticeFor,
    /// What the warning is about. `None` for the message that an app was closed.
    about: Option<Warned>,
}

/// The warnings of today, and what the user can see now.
#[derive(Debug, Default)]
pub struct Warnings {
    given: Vec<Warned>,
    shown: Vec<Shown>,
}

impl Warnings {
    /// Go on after a restart, before which the warnings `given` were given.
    #[must_use]
    pub const fn new(given: Vec<Warned>) -> Self {
        Self {
            given,
            shown: Vec::new(),
        }
    }

    /// The warnings that are not to be repeated.
    #[must_use]
    pub const fn given(&self) -> &Vec<Warned> {
        &self.given
    }

    /// Take over at `now`, on the local day `today`, which apps have an end that is certain. Returns whether what
    /// [`Self::given`] has changed.
    ///
    /// A warning whose end is not in `endings` any more goes away, and does not come again.
    pub fn follow(&mut self, endings: Vec<Ending>, today: i64, now: u64) -> bool {
        self.shown.retain(|shown| {
            let still = |ending: &Ending| shown.about.as_ref() == Some(&ending.warned);
            now < shown.notice.shown_until && (shown.about.is_none() || endings.iter().any(still))
        });
        let before = self.given.len();
        self.given.retain(|warned| warned.day >= today);
        let mut changed = self.given.len() != before;
        for ending in endings {
            let until = now + ending.secs_left * SECOND;
            let mut shown = self.shown.iter_mut();
            if let Some(shown) = shown.find(|s| s.about.as_ref() == Some(&ending.warned)) {
                // The forecast can move, for example if the app was not in front for a moment.
                shown.notice.until = until;
                continue;
            }
            let is_time = (TOO_LATE_SECS + 1..=WARN_BEFORE_SECS).contains(&ending.secs_left);
            if !is_time || self.given.contains(&ending.warned) {
                continue;
            }
            self.given.push(ending.warned.clone());
            changed = true;
            self.shown.push(Shown {
                notice: NoticeFor {
                    account: ending.account,
                    id: Uuid::new_v4().simple().to_string(),
                    app: ending.warned.app.clone(),
                    what: What::Ending,
                    until,
                    shown_until: now + SHOWN_FOR,
                    asks_ally: false,
                    always: false,
                },
                about: Some(ending.warned),
            });
        }
        changed
    }

    /// Nobody can say at this look what is certain, or nobody is there to see it. Messages that an app was closed stay.
    pub fn take_back(&mut self) {
        self.shown.retain(|shown| shown.about.is_none());
    }

    /// Tell `account` that `app` was closed at `now`.
    pub fn note_closed(&mut self, app: &AppId, account: u32, now: u64) {
        self.shown.retain(|shown| {
            shown.notice.app != *app || shown.notice.account != account || shown.about.is_some()
        });
        self.shown.push(Shown {
            notice: NoticeFor {
                account,
                id: Uuid::new_v4().simple().to_string(),
                app: app.clone(),
                what: What::Closed,
                until: now,
                shown_until: now + SHOWN_FOR,
                asks_ally: false,
                always: false,
            },
            about: None,
        });
    }

    /// What `account`, whose session was last in front, can see.
    pub fn to_show(&self, account: Option<u32>) -> impl Iterator<Item = NoticeFor> {
        let shown = self.shown.iter().map(|shown| &shown.notice);
        shown
            .filter(move |notice| Some(notice.account) == account)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notices::{News, notices_of};

    const PERSON: u32 = 1_000;
    const TODAY: i64 = 20_000;
    const NONE: [u64; 0] = [];

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn ending(rule: &str, secs_left: u64) -> Ending {
        Ending {
            warned: Warned {
                day: TODAY,
                app: app("game"),
                rule: rule.to_owned(),
            },
            account: PERSON,
            secs_left,
        }
    }

    /// The seconds that each warning says are left at `now`.
    fn left(warnings: &Warnings, now: u64) -> Vec<u64> {
        let all: Vec<NoticeFor> = warnings.to_show(Some(PERSON)).collect();
        let shown = notices_of(&all, PERSON, now, None).into_iter();
        let left = shown.map(|notice| match notice.news {
            News::Ending { secs_left, .. } => secs_left,
            other => panic!("{other:?}"),
        });
        left.collect()
    }

    #[test]
    fn a_warning_is_given_once_for_each_rule_and_day() {
        let mut warnings = Warnings::default();
        assert!(!warnings.follow(vec![ending("games", 301)], TODAY, 1_000));
        assert_eq!(left(&warnings, 1_000), NONE);
        assert!(warnings.follow(vec![ending("games", 290)], TODAY, 2_000));
        assert_eq!(left(&warnings, 2_000), [290]);
        assert!(!warnings.follow(vec![ending("games", 275)], TODAY, 3_500));
        assert_eq!(left(&warnings, 4_500), [265]);
        assert_eq!(
            left(&warnings, 2_000 + SHOWN_FOR),
            NONE,
            "it was there for a minute"
        );

        // Another rule has its own, and a restart repeats neither.
        let both = || vec![ending("games", 200), ending("grt:grant", 180)];
        assert!(warnings.follow(both(), TODAY, 11_000));
        assert_eq!(left(&warnings, 11_000), [180]);
        let mut again = Warnings::new(warnings.given().clone());
        assert!(!again.follow(both(), TODAY, 12_000));
        assert_eq!(left(&again, 12_000), NONE);

        assert!(
            again.follow(Vec::new(), TODAY + 1, 13_000),
            "yesterday is over"
        );
        assert_eq!(again.given().as_slice(), []);
    }

    #[test]
    fn a_warning_that_is_not_true_any_more_goes_away_and_none_comes_in_the_last_minute() {
        let mut warnings = Warnings::default();
        assert!(!warnings.follow(vec![ending("games", 60)], TODAY, 1_000));
        assert_eq!(left(&warnings, 1_000), NONE);
        assert!(warnings.follow(vec![ending("games", 61)], TODAY, 1_000));
        assert_eq!(left(&warnings, 1_000), [61]);
        assert!(!warnings.follow(Vec::new(), TODAY, 2_000));
        assert_eq!(left(&warnings, 2_000), NONE);
        assert!(!warnings.follow(vec![ending("games", 200)], TODAY, 3_000));
        assert_eq!(left(&warnings, 3_000), NONE);
        assert!(warnings.follow(vec![ending("night:curfew", 200)], TODAY, 3_000));
        warnings.take_back();
        assert_eq!(left(&warnings, 3_000), NONE);
    }

    #[test]
    fn whoever_used_an_app_hears_that_it_was_closed_and_nobody_else_does() {
        let mut warnings = Warnings::default();
        warnings.note_closed(&app("game"), PERSON, 1_000);
        warnings.note_closed(&app("game"), PERSON, 2_000);
        warnings.take_back();
        warnings.follow(Vec::new(), TODAY, 2_500);
        let all: Vec<NoticeFor> = warnings.to_show(Some(PERSON)).collect();
        let own: Vec<News> = notices_of(&all, PERSON, 2_500, None)
            .into_iter()
            .map(|notice| notice.news)
            .collect();
        assert_eq!(
            own,
            [News::Closed {
                app: app("game"),
                asks_ally: false,
                always: false,
                console: None,
            }],
            "the last time"
        );
        assert_eq!(notices_of(&all, 0, 2_500, None), []);
        assert_eq!(warnings.to_show(Some(PERSON + 1)).count(), 0);
        assert_eq!(warnings.to_show(None).count(), 0);
        assert_eq!(notices_of(&all, PERSON, 2_000 + SHOWN_FOR, None), []);
    }
}
