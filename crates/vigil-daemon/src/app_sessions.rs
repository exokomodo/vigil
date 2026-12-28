//! Which app sessions a sample of the foreground starts, continues and ends.
//!
//! A session lasts as long as samples find the app in the foreground, whether the policy allows it or
//! not. One that is denied goes on, and its time counts, until a sample finds something else or it was closed
//! ([`crate::app_closing`]).

use vigil_core::usage_collect::categorize_app;
use vigil_core::{AppId, Decision, PolicyEvaluator};

use crate::app_limits::{AppLimitTracker, Moment};
use crate::usage::ForegroundSample;

/// What a sample means for one app session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAction {
    /// The app is no longer in the foreground. Its session ended when it was last seen there.
    End(AppId),
    /// The app came to the foreground.
    Start(AppId),
    /// The app is still in the foreground.
    Continue(AppId),
}

/// An app that is in use although the policy denies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedApp {
    /// The app.
    pub app: AppId,
    /// Why it is denied.
    pub decision: Decision,
    /// Whether the last sample did not find it yet.
    pub has_opened: bool,
}

/// What `sample` means for the sessions in `open`, in the order to apply it.
///
/// `None` means that the foreground is unknown. It says nothing about any session, so each stays as it
/// is until a sample works. An idle or locked session, nobody signed in and no focused app end them all.
#[must_use]
pub fn session_actions(open: &[AppId], sample: Option<&ForegroundSample>) -> Vec<SessionAction> {
    let Some(sample) = sample else {
        return Vec::new();
    };
    let focused = sample.app.as_ref().filter(|_| !sample.idle);
    let mut actions: Vec<SessionAction> = open
        .iter()
        .filter(|app| Some(*app) != focused)
        .cloned()
        .map(SessionAction::End)
        .collect();
    if let Some(app) = focused {
        actions.push(if open.contains(app) {
            SessionAction::Continue(app.clone())
        } else {
            SessionAction::Start(app.clone())
        });
    }
    actions
}

/// Bring the sessions in `tracker` up to date with `sample`, taken `at` a moment `elapsed_secs` after the
/// one before. As in usage reports, that time belongs to the app that `sample` found. `single_use_grant`
/// is asked as [`AppLimitTracker::launch`] describes. Returns the apps that are denied, for the caller to close or to
/// report.
pub fn follow(
    tracker: &mut AppLimitTracker,
    evaluator: &PolicyEvaluator,
    mut single_use_grant: impl FnMut(&AppId) -> Option<String>,
    sample: Option<&ForegroundSample>,
    elapsed_secs: u64,
    at: Moment,
) -> Vec<DeniedApp> {
    let mut denied = Vec::new();
    for action in session_actions(&tracker.open_apps(), sample) {
        match action {
            SessionAction::End(app) => tracker.end_where_counted(&app),
            SessionAction::Start(app) => {
                let categories = [categorize_app(&app).0.as_str()];
                let decision =
                    tracker.launch(evaluator, || single_use_grant(&app), &app, &categories, at);
                if decision.is_denied() {
                    tracker.launch_denied(evaluator, &decision, &app, &categories, at);
                }
                tracker.add_time(&app, elapsed_secs, at);
                if decision.is_denied() {
                    denied.push(DeniedApp {
                        app,
                        decision,
                        has_opened: true,
                    });
                }
            }
            SessionAction::Continue(app) => {
                tracker.add_time(&app, elapsed_secs, at);
                let stopped = tracker.recheck(evaluator, &mut single_use_grant, at);
                denied.extend(stopped.into_iter().map(|(app, decision)| DeniedApp {
                    app,
                    decision,
                    has_opened: false,
                }));
            }
        }
    }
    denied
}

#[cfg(test)]
mod tests {
    use vigil_core::{
        AppCategory, AppLimit, AppSchedule, ClockHealth, ClockTamperReason, LimitMode,
        LimitSchedule, StarterProfileKind, Weekday, build_starter_policy,
    };

    use super::*;

    /// Friday 2026-12-25 12:00 UTC.
    const NOON: u64 = 1_798_200_000;
    const STEP: u64 = 15;
    const HOUR: u64 = 3_600;
    const GAME: &str = "supertux";
    const NO_EVENTS: [&str; 0] = [];
    const REACHED: &str = "vigil.limit.reached";
    const OVERRIDDEN: &str = "vigil.limit.overridden";

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn focus(id: &str) -> ForegroundSample {
        ForegroundSample {
            package: None,
            window_class: None,
            app: Some(app(id)),
            idle: false,
            utc_offset_min: 0,
        }
    }

    fn idle() -> ForegroundSample {
        ForegroundSample {
            package: None,
            window_class: None,
            app: None,
            idle: true,
            utc_offset_min: 0,
        }
    }

    fn limit() -> AppLimit {
        AppLimit {
            id: "games".to_owned(),
            apps: vec![GAME.to_owned()],
            daily_budget_minutes: None,
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode: LimitMode::Strict,
        }
    }

    struct Device {
        tracker: AppLimitTracker,
        rules: PolicyEvaluator,
        grant: Option<String>,
        now: u64,
    }

    impl Device {
        fn new(limit: AppLimit) -> Self {
            Self::with_curfews(vec![limit], Vec::new())
        }

        fn with_curfews(limits: Vec<AppLimit>, schedules: Vec<AppSchedule>) -> Self {
            let kind = StarterProfileKind::Standard;
            let mut policy = build_starter_policy(kind, "pol", "usr", None, NOON, 1);
            policy.apps.limits = limits;
            policy.apps.schedules = schedules;
            Self {
                tracker: AppLimitTracker::default(),
                rules: PolicyEvaluator::new(policy),
                grant: None,
                now: NOON,
            }
        }

        fn sample_with(&mut self, sample: Option<&ForegroundSample>, clock: ClockHealth) {
            let at = Moment {
                clock,
                utc_offset_min: sample.map(|s| s.utc_offset_min),
                confirmed: true,
            };
            let grant = self.grant.clone();
            follow(
                &mut self.tracker,
                &self.rules,
                |_| grant.clone(),
                sample,
                STEP,
                at,
            );
        }

        fn after(&mut self, secs: u64, sample: Option<&ForegroundSample>) {
            self.now += secs;
            let trusted_now = self.now;
            self.sample_with(sample, ClockHealth::Verified { trusted_now });
        }

        fn samples(&mut self, count: u64, sample: Option<&ForegroundSample>) {
            for _ in 0..count {
                self.after(STEP, sample);
            }
        }

        fn events(&self) -> Vec<&'static str> {
            let events = self.tracker.pending_events();
            events.iter().map(|e| e.name.as_str()).collect()
        }
    }

    #[test]
    fn a_sample_starts_continues_and_ends_sessions() {
        use SessionAction::{Continue, End, Start};
        let nothing_focused = ForegroundSample {
            idle: false,
            ..idle()
        };
        let idle_in_game = ForegroundSample {
            idle: true,
            ..focus(GAME)
        };
        let game = || app(GAME);
        for (open, sample, expected) in [
            (vec![], Some(focus(GAME)), vec![Start(game())]),
            (vec![game()], Some(focus(GAME)), vec![Continue(game())]),
            (
                vec![game()],
                Some(focus("code")),
                vec![End(game()), Start(app("code"))],
            ),
            (
                vec![app("code"), game()],
                Some(focus(GAME)),
                vec![End(app("code")), Continue(game())],
            ),
            (vec![game()], Some(idle()), vec![End(game())]),
            (vec![game()], Some(nothing_focused), vec![End(game())]),
            (vec![game()], Some(idle_in_game), vec![End(game())]),
            (vec![], Some(idle()), vec![]),
            (vec![game()], None, vec![]),
        ] {
            assert_eq!(
                session_actions(&open, sample.as_ref()),
                expected,
                "{open:?} {sample:?}"
            );
        }
    }

    #[test]
    fn a_budget_is_reported_once_and_going_on_once_a_session() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.samples(3, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "45 seconds");
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
        device.samples(20, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
        assert_eq!(device.tracker.open_apps(), [app(GAME)], "it did not stop");

        device.samples(1, Some(&focus("code")));
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(
            device.events().len(),
            2,
            "open again, and maybe not for long"
        );
        device.samples(5, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN, OVERRIDDEN]);
    }

    #[test]
    fn stopping_when_the_limit_is_reached_overrides_nothing() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.samples(4, Some(&focus(GAME)));
        device.samples(10, Some(&focus("code")));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn time_in_other_apps_and_idle_time_do_not_count() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        for other in [focus("code"), idle(), focus("firefox")] {
            device.samples(1, Some(&focus(GAME)));
            device.samples(40, Some(&other));
        }
        assert_eq!(device.events(), NO_EVENTS);
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "the next sample decides");
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn an_unknown_foreground_adds_no_time_and_resets_nothing() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            max_opens_per_day: Some(1),
            ..limit()
        });
        device.samples(3, Some(&focus(GAME)));
        device.samples(100, None);
        assert_eq!(device.events(), NO_EVENTS);
        assert_eq!(device.tracker.open_apps(), [app(GAME)]);
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED], "45 seconds before and 15 after");

        let mut device = Device::new(AppLimit {
            max_opens_per_day: Some(1),
            ..limit()
        });
        device.samples(1, Some(&focus(GAME)));
        device.samples(3, None);
        device.samples(3, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "nobody saw it opened again");
    }

    #[test]
    fn a_long_gap_or_a_corrected_clock_adds_no_time() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.samples(2, Some(&focus(GAME)));
        device.after(8 * HOUR, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "45 seconds were seen");
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn a_cool_down_counts_from_when_the_app_was_last_seen() {
        let rule = AppLimit {
            cool_down_minutes: Some(10),
            ..limit()
        };
        let mut device = Device::new(rule.clone());
        device.samples(2, Some(&focus(GAME)));
        device.samples(20, None);
        device.samples(20, Some(&focus("code")));
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "last seen over 10 minutes ago");

        let mut device = Device::new(rule);
        device.samples(2, Some(&focus(GAME)));
        device.samples(1, Some(&idle()));
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
        device.samples(9, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
    }

    #[test]
    fn a_denied_open_still_counts_as_an_open() {
        let mut device = Device::new(AppLimit {
            cool_down_minutes: Some(1),
            max_opens_per_day: Some(2),
            ..limit()
        });
        device.samples(1, Some(&focus(GAME)));
        device.samples(1, Some(&focus("code")));
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED], "the cool-down");
        device.samples(8, Some(&focus("code")));
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED, REACHED], "the third open");
    }

    #[test]
    fn blocked_hours_and_curfews_are_reported_once_a_day() {
        let window = LimitSchedule {
            days: vec![Weekday::Fri],
            block_start_local: "12:01".to_owned(),
            block_end_local: "13:00".to_owned(),
        };
        let curfew = AppSchedule {
            id: "work".to_owned(),
            apps: vec![GAME.to_owned()],
            days: window.days.clone(),
            block_start_local: window.block_start_local.clone(),
            block_end_local: window.block_end_local.clone(),
            timezone: "UTC".to_owned(),
        };
        let blocked = AppLimit {
            blocked_schedules: vec![window],
            ..limit()
        };
        for mut device in [
            Device::new(blocked),
            Device::with_curfews(Vec::new(), vec![curfew]),
        ] {
            device.samples(3, Some(&focus(GAME)));
            assert_eq!(device.events(), NO_EVENTS);
            device.samples(1, Some(&focus(GAME)));
            assert_eq!(device.events(), [REACHED]);
            device.samples(30, Some(&focus(GAME)));
            assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
            device.samples(1, Some(&idle()));
            device.samples(1, Some(&focus(GAME)));
            assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
        }
    }

    #[test]
    fn midnight_starts_a_new_budget_for_a_session_that_goes_on() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.now = NOON + 12 * HOUR - 50;
        device.samples(3, Some(&focus(GAME)));
        // Ten of these fifteen seconds are after midnight.
        device.samples(1, Some(&focus(GAME)));
        device.samples(3, Some(&focus(GAME)));
        assert_eq!(device.events(), NO_EVENTS, "55 seconds today");
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn a_change_of_time_zone_and_back_gives_no_second_budget() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        let far_east = ForegroundSample {
            utc_offset_min: 840,
            ..focus(GAME)
        };
        device.samples(5, Some(&far_east));
        device.samples(5, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
        device.samples(5, Some(&far_east));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
    }

    #[test]
    fn time_counts_while_the_clock_is_not_trusted() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        for _ in 0..8 {
            device.now += STEP;
            let clock = ClockHealth::Tampered {
                reason: ClockTamperReason::WallClockMovedBackwards,
                trusted_now: device.now,
                detected_wall_ts: 0,
            };
            device.sample_with(Some(&focus(GAME)), clock);
        }
        assert_eq!(device.events(), NO_EVENTS, "the time of day is unknown");
        device.samples(1, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn a_grant_that_arrives_ends_the_overriding() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.samples(4, Some(&focus(GAME)));
        device.grant = Some("grt_game".to_owned());
        device.samples(10, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
    }

    #[test]
    fn a_restart_in_a_session_keeps_its_counts_and_is_no_new_open() {
        let mut device = Device::new(AppLimit {
            daily_budget_minutes: Some(1),
            max_opens_per_day: Some(1),
            ..limit()
        });
        device.samples(3, Some(&focus(GAME)));
        let saved = serde_json::to_string(&device.tracker).expect("json");
        device.tracker = serde_json::from_str(&saved).expect("read");
        device.after(HOUR, Some(&focus(GAME)));
        assert_eq!(device.events(), [REACHED]);
        assert_eq!(
            device.tracker.pending_events()[0].ts,
            device.now,
            "the budget and not the opens, and not before"
        );
    }

    #[test]
    fn a_sensitive_app_is_named_by_category_only() {
        let mut device = Device::new(AppLimit {
            apps: vec!["keepassxc".to_owned()],
            daily_budget_minutes: Some(1),
            ..limit()
        });
        device.samples(5, Some(&focus("keepassxc")));
        assert_eq!(device.events(), [REACHED, OVERRIDDEN]);
        for event in device.tracker.pending_events() {
            let app_id = event.attributes.app_id.as_ref().map(AppId::as_str);
            assert_eq!(app_id, Some("vigil.sensitive"));
            assert_eq!(event.attributes.app_category, Some(AppCategory::System));
        }
    }

    /// Events after samples of `id` in each starter profile: past the daily budget from noon on, and then
    /// at the start of the nightly curfew of `focus` for a device that was not used before.
    fn starter_events(kind: StarterProfileKind, id: &str) -> (Vec<&'static str>, bool) {
        let policy = build_starter_policy(kind, "pol", "usr", None, NOON, 1);
        let budget = policy.apps.limits[0].daily_budget_minutes.expect("budget");
        let new =
            || Device::with_curfews(policy.apps.limits.clone(), policy.apps.schedules.clone());

        let mut day = new();
        day.samples(u64::from(budget) * 60 / STEP - 1, Some(&focus(id)));
        assert_eq!(day.events(), NO_EVENTS, "{kind} {id}: within the budget");
        day.samples(3, Some(&focus(id)));

        let mut night = new();
        night.after(10 * HOUR, Some(&focus(id)));
        (day.events(), !night.events().is_empty())
    }

    #[test]
    fn the_limits_of_each_starter_profile_cover_known_social_and_video_apps() {
        for kind in StarterProfileKind::all() {
            for id in [
                "tokodon",
                "org.kde.tokodon",
                "vlc",
                "org.videolan.VLC",
                "io.freetubeapp.FreeTube",
            ] {
                let (day, night) = starter_events(kind, id);
                let mut day = day;
                day.sort_unstable();
                assert_eq!(day, [OVERRIDDEN, REACHED], "{kind} {id}");
                assert_eq!(night, kind == StarterProfileKind::Focus, "{kind} {id}");
            }
            for id in ["code", "org.keepassxc.KeePassXC", "firefox"] {
                let (day, night) = starter_events(kind, id);
                assert_eq!((day, night), (NO_EVENTS.to_vec(), false), "{kind} {id}");
            }
        }
    }
}
