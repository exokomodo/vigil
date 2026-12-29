use super::*;

const NOW: u64 = 1_800_000_000;

fn texts() -> LeaveTexts<'static> {
    LeaveTexts {
        now: NOW,
        date: &|at| Some(format!("[{at}]")),
    }
}

fn view(stage: ExitStage) -> LeaveView {
    let ended = matches!(
        stage,
        ExitStage::Finished | ExitStage::Cancelled | ExitStage::Lapsed
    );
    LeaveView {
        wait_days: 14,
        start_in_secs: 0,
        progress: Some(ExitProgress {
            stage,
            wait_secs: 20 * DAY,
            ends_at: None,
            allies_told: Some(2),
            receipt_missing: false,
            without_server_in_secs: (!ended).then_some(12 * DAY),
        }),
        server_answered_at: Some(NOW - 60),
        server_takes_notices: true,
        server_refused: false,
        clock_is_unreadable: false,
    }
}

/// `view` with something changed about its exit.
fn with(stage: ExitStage, change: impl FnOnce(&mut LeaveView, &mut ExitProgress)) -> LeaveView {
    let mut view = view(stage);
    let mut progress = view.progress.take().expect("an exit");
    change(&mut view, &mut progress);
    view.progress = Some(progress);
    view
}

const WAITING: ExitStage = ExitStage::Waiting {
    left_secs: 10 * DAY,
};
const POSSIBLE: ExitStage = ExitStage::Possible {
    way: ExitWay::AfterTheWait,
    lapses_in_secs: 5 * DAY,
};
const STAGES: [ExitStage; 10] = [
    ExitStage::NotCounting,
    WAITING,
    ExitStage::LastDayNotCounting,
    ExitStage::LastDay {
        left_secs: 5 * HOUR,
    },
    ExitStage::NeedsServer,
    POSSIBLE,
    ExitStage::Possible {
        way: ExitWay::WithoutServer,
        lapses_in_secs: DAY,
    },
    ExitStage::Finished,
    ExitStage::Cancelled,
    ExitStage::Lapsed,
];

/// Without the line breaks, which can be anywhere.
fn plain(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[track_caller]
fn assert_says(text: &str, parts: &[&str]) {
    let text = plain(text);
    for part in parts {
        assert!(text.contains(part), "no {part:?} in: {text}");
    }
}

#[track_caller]
fn assert_silent_about(text: &str, parts: &[&str]) {
    let text = plain(text);
    for part in parts {
        assert!(!text.contains(part), "{part:?} in: {text}");
    }
}

#[test]
fn the_first_screen_says_who_hears_of_it_and_what_to_do_in_danger() {
    let screen = texts().first_screen(&LeaveView {
        wait_days: 21,
        ..view(ExitStage::Cancelled)
    });
    assert_says(
        &screen,
        &[
            "Nothing has started",
            "does not record that you opened this page",
            "may keep the command in its history",
            "You wait 21 days",
            "until the very end",
            "7 days to confirm",
            "does not remind you",
            "You can cancel at any time",
            "All your allies are told",
            "Nobody can leave without that",
            "Nobody asks you for a reason",
            "Whoever runs your Vigil server can see it too",
            "No ally, no rule and no server can stop it",
            "Nobody can make the wait shorter",
            "Get advice first",
            "that Vigil is not on and that this person cannot open",
            "leaves traces",
            "emergency number",
        ],
    );
    assert_silent_about(&screen, &["has no answer", "last answered", "too old"]);
}

#[test]
fn the_first_screen_says_what_the_server_has_not_said() {
    let ended = ExitStage::Cancelled;
    let never = with(ended, |view, _| view.server_answered_at = None);
    assert_says(&texts().first_screen(&never), &["has no answer"]);
    let silent = with(ended, |view, _| {
        view.server_answered_at = Some(NOW - 3 * DAY);
    });
    assert_says(&texts().first_screen(&silent), &["about 3 days ago"]);
    let old = with(ended, |view, _| view.server_takes_notices = false);
    assert_says(&texts().first_screen(&old), &["too old", "takes 30 days"]);
}

#[test]
fn the_places_to_get_help_are_open_on_every_device() {
    let sources = include_str!("../../../../data/list-sources.toml");
    let list = sources.split("help_sites = [").nth(1).expect("the list");
    let list = list.split("\n]").next().expect("its end");
    let screen = texts().first_screen(&view(ExitStage::Cancelled));
    for site in [HELP_IN_MANY_COUNTRIES, HELP_IN_THE_UNITED_STATES] {
        assert!(list.contains(&format!("\"{site}\"")), "{site}");
        assert_says(&screen, &[site]);
    }
}

#[test]
fn the_status_says_how_far_it_is_and_what_comes_next() {
    let nobody = LeaveView::default();
    assert_says(&texts().status(&nobody), &["Nobody is leaving"]);
    for (stage, parts) in [
        (
            ExitStage::NotCounting,
            &[
                "has not confirmed it yet",
                "has not begun",
                "may not have heard",
            ][..],
        ),
        (
            WAITING,
            &[
                "has confirmed the start",
                "The wait is 20 days",
                "2 allies",
                "whether they have read it",
                "at the earliest",
                "Next:",
            ],
        ),
        (
            ExitStage::LastDayNotCounting,
            &[
                "almost over",
                "has not confirmed yet",
                "count from when it does",
            ],
        ),
        (
            ExitStage::LastDay {
                left_secs: 5 * HOUR,
            },
            &["The last day runs", "in about 5 hours", "7 days to confirm"],
        ),
        (
            ExitStage::NeedsServer,
            &["was restarted", "has to answer once"],
        ),
        (
            POSSIBLE,
            &[
                "You can leave",
                "vigil-daemon leave confirm",
                "until [1800432000] (in about 5 days)",
                "protection goes on",
            ],
        ),
        (
            ExitStage::Possible {
                way: ExitWay::WithoutServer,
                lapses_in_secs: DAY,
            },
            &[
                "without the server",
                "30 days",
                "vigil-daemon leave confirm",
            ],
        ),
        (
            ExitStage::Cancelled,
            &["was cancelled", "Protection goes on"],
        ),
        (
            ExitStage::Lapsed,
            &["nobody confirmed in time", "Protection goes on"],
        ),
    ] {
        assert_says(&texts().status(&view(stage)), parts);
    }
}

#[test]
fn only_a_running_exit_offers_the_cancellation_and_only_a_possible_one_the_end() {
    for stage in STAGES {
        let view = view(stage);
        let ended = matches!(
            stage,
            ExitStage::Finished | ExitStage::Cancelled | ExitStage::Lapsed
        );
        let possible = matches!(stage, ExitStage::Possible { .. });
        let status = plain(&texts().status(&view));
        assert_eq!(status.contains("leave cancel"), !ended, "{stage:?}");
        assert_eq!(status.contains("leave confirm"), possible, "{stage:?}");
        assert_eq!(view.cannot_cancel().is_none(), !ended, "{stage:?}");
        assert_eq!(view.cannot_confirm().is_none(), possible, "{stage:?}");
        assert_eq!(view.cannot_start().is_none(), ended, "{stage:?}");
    }
}

#[test]
fn the_status_says_plainly_what_is_unknown() {
    let status = |view: &LeaveView| texts().status(view);
    let nobody_switched_on = with(WAITING, |_, exit| exit.allies_told = Some(0));
    assert_says(&status(&nobody_switched_on), &["none was sent"]);
    let one = with(WAITING, |_, exit| exit.allies_told = Some(1));
    assert_says(&status(&one), &["to 1 ally."]);
    let uncounted = with(WAITING, |_, exit| exit.allies_told = None);
    assert_says(&status(&uncounted), &["not known how many allies"]);

    let silent = with(WAITING, |view, _| {
        view.server_answered_at = Some(NOW - 4 * DAY);
    });
    assert_says(
        &status(&silent),
        &[
            "last answered this computer about 4 days ago",
            "is from then",
            "about 12 days more",
        ],
    );
    let never = with(ExitStage::NotCounting, |view, exit| {
        view.server_answered_at = None;
        exit.receipt_missing = true;
    });
    assert_says(
        &status(&never),
        &["has not answered this computer", "about 12 days more"],
    );
    let old = with(ExitStage::NotCounting, |view, exit| {
        view.server_takes_notices = false;
        exit.receipt_missing = true;
    });
    assert_says(&status(&old), &["too old"]);
    for stage in [WAITING, ExitStage::Cancelled] {
        let refused = with(stage, |view, exit| {
            view.server_refused = true;
            exit.receipt_missing = true;
        });
        assert_says(
            &status(&refused),
            &["did not accept", "Nobody can say from here"],
        );
    }
    let clock = with(WAITING, |view, _| view.clock_is_unreadable = true);
    assert_says(
        &status(&clock),
        &["cannot read how long it has been running"],
    );
    assert_eq!(clock.cannot_confirm(), Some(LeaveProblem::ClockUnreadable));
    let unconfirmed = with(ExitStage::Cancelled, |_, exit| exit.receipt_missing = true);
    assert_says(
        &status(&unconfirmed),
        &["may still think that you are leaving"],
    );
    // Everything is known, so nothing is in doubt.
    assert_silent_about(
        &status(&view(WAITING)),
        &[
            "last answered",
            "not known",
            "more.",
            "too old",
            "did not accept",
        ],
    );
}

#[test]
fn a_date_that_cannot_be_written_is_a_length_of_time() {
    let texts = LeaveTexts {
        now: NOW,
        date: &|_| None,
    };
    assert_says(&texts.status(&view(WAITING)), &["from in about 10 days"]);
}

#[test]
fn an_end_that_should_have_come_is_not_said_to_be_days_away() {
    let late = with(WAITING, |_, exit| exit.ends_at = Some(NOW - DAY));
    assert_silent_about(&texts().status(&late), &["in about 10 days"]);
}

#[test]
fn every_problem_says_whether_something_changed() {
    let start = LeaveRequest::Start { wait_days: 14 };
    let (cancel, confirm) = (LeaveRequest::Cancel, LeaveRequest::Confirm);
    let recently = with(ExitStage::Cancelled, |view, _| {
        view.start_in_secs = 7 * HOUR;
    });
    assert_eq!(recently.cannot_start(), Some(LeaveProblem::StartedRecently));
    for (request, problem, view, parts) in [
        (
            start,
            LeaveProblem::AlreadyRunning,
            view(WAITING),
            &["started already", "at the earliest"][..],
        ),
        (
            start,
            LeaveProblem::StartedRecently,
            recently,
            &["Nothing was started", "once in 24 hours", "about 7 hours"],
        ),
        (
            start,
            LeaveProblem::WaitChanged,
            view(ExitStage::Cancelled),
            &["Nothing was started", "is 14 days now"],
        ),
        (
            start,
            LeaveProblem::NotSaved,
            LeaveView::default(),
            &["Nothing was started", "disk", "Nobody was told"],
        ),
        (
            start,
            LeaveProblem::ClockUnreadable,
            LeaveView::default(),
            &["Nothing has changed"],
        ),
        (
            cancel,
            LeaveProblem::NotRunning,
            LeaveView::default(),
            &["nothing to cancel", "Nobody is leaving"],
        ),
        (
            cancel,
            LeaveProblem::NotSaved,
            view(ExitStage::Cancelled),
            &["cancelled it", "could not be saved", "restarts"],
        ),
        (
            confirm,
            LeaveProblem::NotRunning,
            view(ExitStage::Lapsed),
            &["nothing to confirm", "in time"],
        ),
        (
            confirm,
            LeaveProblem::TooEarly,
            view(WAITING),
            &["cannot confirm it yet", "Nothing has changed"],
        ),
        (
            confirm,
            LeaveProblem::NotSaved,
            view(POSSIBLE),
            &["have not left yet", "Protection goes on"],
        ),
        (
            confirm,
            LeaveProblem::Other,
            view(POSSIBLE),
            &["does not know why"],
        ),
    ] {
        assert_says(&texts().problem(request, problem, &view), parts);
    }
}

#[test]
fn the_answers_to_a_cancellation_and_an_end_say_what_the_allies_may_not_know() {
    let done = with(ExitStage::Cancelled, |view, _| {
        view.start_in_secs = 23 * HOUR;
    });
    assert_says(
        &texts().cancelled(&done),
        &["Protection goes on", "tells your allies", "about 23 hours"],
    );
    let unsent = with(ExitStage::Cancelled, |_, exit| exit.receipt_missing = true);
    assert_says(
        &texts().cancelled(&unsent),
        &["counts already", "may still think"],
    );

    for (report, part) in [
        (EndReport::Reported, "The server has it"),
        (EndReport::Waiting, "may not know"),
        (EndReport::NotAccepted, "did not accept"),
        (
            EndReport::StillEnding,
            "Not everything could be switched off",
        ),
    ] {
        assert_says(&ended(report), &["You have left", part, "restore-system"]);
    }
    let end = |way| {
        texts().end_screen(&view(ExitStage::Possible {
            way,
            lapses_in_secs: DAY,
        }))
    };
    let common = [
        "ends now",
        "Your allies are told",
        "cannot be undone",
        "go back",
    ];
    assert_says(&end(ExitWay::AfterTheWait), &common);
    assert_silent_about(&end(ExitWay::AfterTheWait), &["without an answer"]);
    assert_says(&end(ExitWay::WithoutServer), &common);
    assert_says(&end(ExitWay::WithoutServer), &["without an answer"]);
}

#[test]
fn a_refusal_says_that_nobody_is_told() {
    for named in [true, false] {
        assert_says(&refused(named), &["Nothing was changed", "nobody is told"]);
    }
    assert_says(&refused(false), &["VIGIL_USAGE_ACCOUNT="]);
    assert_says(&no_answer(LeaveRequest::Look), &["nobody can say"]);
    assert_says(
        &no_answer(LeaveRequest::Cancel),
        &["not known whether", "may still"],
    );
}

#[test]
fn every_line_fits_a_terminal_and_every_command_is_on_one() {
    let start = LeaveRequest::Start { wait_days: 14 };
    let mut all = vec![
        texts().first_screen(&LeaveView::default()),
        texts().cancel_screen(),
        refused(true),
        refused(false),
        no_answer(start),
        no_answer(LeaveRequest::Look),
        ended(EndReport::Reported),
    ];
    for stage in STAGES {
        let view = with(stage, |view, exit| {
            view.clock_is_unreadable = true;
            view.server_answered_at = None;
            exit.receipt_missing = true;
        });
        all.extend([
            texts().status(&view),
            texts().started(&view),
            texts().cancelled(&view),
            texts().end_screen(&view),
            texts().problem(start, LeaveProblem::AlreadyRunning, &view),
        ]);
    }
    for line in all.iter().flat_map(|text| text.lines()) {
        assert!(line.len() <= WIDTH, "{line}");
        let command = line.trim_start();
        if command.contains("vigil-daemon leave") || command.starts_with("sudo") {
            assert!(line.starts_with("    "), "{line}");
        }
    }
}

#[test]
fn a_length_of_time_is_never_too_short() {
    for (secs, words) in [
        (0, "1 minute"),
        (61, "2 minutes"),
        (2 * HOUR, "120 minutes"),
        (2 * HOUR + 1, "3 hours"),
        (2 * DAY, "48 hours"),
        (2 * DAY + 1, "3 days"),
        (14 * DAY, "14 days"),
    ] {
        assert_eq!(about(secs), words);
    }
}
