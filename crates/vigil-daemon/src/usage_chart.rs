//! Pictures of today's screen time for the user's own desktop, as SVG: a small ring for a bar, and a larger chart
//! with the numbers.
//!
//! They show what [`render_usage_lines`] says in words, and carry those words for screen readers.

use std::f64::consts::TAU;
use std::fmt::Write as _;

use vigil_core::AppCategory;

use crate::usage_today::{UsageToday, duration, render_usage_lines};

/// A server that confirmed nothing for this long may not get the reports. Heartbeats are at most 15 minutes apart
/// unless an administrator changed that.
const REPORTS_LATE_SECS: u64 = 3_600;

const GREY: &str = "#8a8a8a";
const SURFACE: &str = "#191919";
const TEXT: &str = "#efefef";
const QUIET_TEXT: &str = "#9c9c9c";

/// Radius of the middle of the ring, in a square of 32.
const RADIUS: f64 = 11.5;
const CIRCUMFERENCE: f64 = TAU * RADIUS;
/// Between two slices.
const GAP: f64 = 1.2;

const CHART_WIDTH: u32 = 560;
const ROW: u32 = 28;
const BARS_AT: u32 = 170;
const BARS_WIDTH: u32 = 270;
/// Longer names of limits are cut off, so that they stay beside their bars.
const MAX_NAME_CHARS: usize = 20;

/// What the ring tells apart. Each has one color and one place, also on days without some of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Browsers,
    Social,
    Media,
    Games,
    Work,
    Other,
}

impl Group {
    /// Clockwise from the top. Neighbours can be told apart with any kind of color vision.
    const ALL: [Self; 6] = [
        Self::Browsers,
        Self::Social,
        Self::Media,
        Self::Games,
        Self::Work,
        Self::Other,
    ];

    const fn of(category: AppCategory) -> Self {
        match category {
            AppCategory::Browsers => Self::Browsers,
            AppCategory::Social | AppCategory::Messaging | AppCategory::Dating => Self::Social,
            AppCategory::Video | AppCategory::Audio => Self::Media,
            AppCategory::Games | AppCategory::Gambling => Self::Games,
            AppCategory::News
            | AppCategory::Reading
            | AppCategory::Education
            | AppCategory::Productivity
            | AppCategory::Development
            | AppCategory::Creativity => Self::Work,
            AppCategory::Shopping
            | AppCategory::Finance
            | AppCategory::Health
            | AppCategory::Travel
            | AppCategory::System
            | AppCategory::Uncategorized => Self::Other,
        }
    }

    const fn color(self) -> &'static str {
        match self {
            Self::Browsers => "#338ced",
            Self::Social => "#e76624",
            Self::Media => "#00a888",
            Self::Games => "#d28e05",
            Self::Work => "#e24d8b",
            Self::Other => "#0aac23",
        }
    }
}

/// `text` for the inside of an element. Characters that XML does not have are replaced.
fn escaped(text: &str) -> String {
    let mut safe = String::new();
    for c in text.chars() {
        match c {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '\n' => safe.push('\n'),
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => safe.push('\u{fffd}'),
            c => safe.push(c),
        }
    }
    safe
}

/// Whether `today` shows at `now` that the rules are in force and the reports arrive. Not knowing is not enough.
fn protection_confirmed(today: &UsageToday, now: u64) -> bool {
    let age = today
        .last_heartbeat_ack_at
        .and_then(|at| now.checked_sub(at));
    today.firewall_enforced == Some(true) && age.is_some_and(|age| age <= REPORTS_LATE_SECS)
}

/// The start of a picture, with what it says in words and the pattern for unknown time.
fn open(width: u32, height: u32, description: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
         viewBox=\"0 0 {width} {height}\" role=\"img\">\n\
         <title>Screen time today</title>\n<desc>{}</desc>\n\
         <defs><pattern id=\"unknown\" width=\"3\" height=\"3\" patternUnits=\"userSpaceOnUse\" \
         patternTransform=\"rotate(45)\"><rect width=\"3\" height=\"3\" fill=\"{GREY}\" fill-opacity=\"0.6\"/><rect width=\"1.5\" height=\"3\" fill=\"{GREY}\"/></pattern></defs>\n",
        escaped(description)
    )
}

/// A character in the middle of the ring.
fn mark(svg: &mut String, character: char) {
    let _ = writeln!(
        svg,
        "<text x=\"16\" y=\"21.5\" text-anchor=\"middle\" font-family=\"sans-serif\" font-size=\"15\" \
         font-weight=\"bold\" fill=\"{GREY}\">{character}</text>"
    );
}

/// A ring with a slice for each group of categories and a striped one for unknown time. An exclamation mark in the
/// middle says that protection is not confirmed at `now`.
#[must_use]
#[allow(clippy::cast_precision_loss)] // A day has 86,400 seconds.
pub fn render_ring(today: &UsageToday, now: u64) -> String {
    let mut slices: Vec<(&str, u64)> = Group::ALL
        .iter()
        .map(|group| {
            let of_group = today
                .categories
                .iter()
                .filter(|time| Group::of(time.category) == *group);
            (group.color(), of_group.map(|time| time.seconds).sum())
        })
        .collect();
    slices.push(("url(#unknown)", today.unknown_secs));
    slices.retain(|(_, seconds)| *seconds > 0);
    let whole: u64 = slices.iter().map(|(_, seconds)| seconds).sum();

    let mut svg = open(32, 32, &render_usage_lines(today, now).join("\n"));
    if slices.is_empty() {
        let _ = writeln!(
            svg,
            "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{GREY}\" stroke-width=\"1.5\"/>"
        );
    }
    let gap = if slices.len() > 1 { GAP } else { 0.0 };
    let mut from = 0.0;
    for (color, seconds) in slices {
        let share = seconds as f64 / whole as f64;
        let length = (share * CIRCUMFERENCE - gap).max(0.4);
        let _ = writeln!(
            svg,
            "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"7\" \
             stroke-dasharray=\"{length:.3} {:.3}\" transform=\"rotate({:.3} 16 16)\"/>",
            CIRCUMFERENCE - length,
            from * 360.0 - 90.0
        );
        from += share;
    }
    if !protection_confirmed(today, now) {
        mark(&mut svg, '!');
    }
    svg.push_str("</svg>\n");
    svg
}

/// A dashed ring with a question mark, for when there are no numbers because of `reason`.
#[must_use]
pub fn render_ring_without_numbers(reason: &str) -> String {
    let mut svg = open(32, 32, reason);
    let _ = writeln!(
        svg,
        "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{GREY}\" stroke-width=\"1.5\" \
         stroke-dasharray=\"3 2\"/>"
    );
    mark(&mut svg, '?');
    svg.push_str("</svg>\n");
    svg
}

/// The rows of the larger chart, one below the other.
struct Rows {
    svg: String,
    y: u32,
}

impl Rows {
    fn text(&mut self, x: u32, size: u32, color: &str, text: &str) {
        let _ = writeln!(
            self.svg,
            "<text x=\"{x}\" y=\"{}\" font-size=\"{size}\" fill=\"{color}\">{}</text>",
            self.y + 14,
            escaped(text)
        );
    }

    fn bar(&mut self, color: &str, width: f64) {
        self.bar_from(0.0, color, width);
    }

    fn bar_from(&mut self, start: f64, color: &str, width: f64) {
        let _ = writeln!(
            self.svg,
            "<rect x=\"{:.1}\" y=\"{}\" width=\"{width:.1}\" height=\"14\" rx=\"3\" fill=\"{color}\"/>",
            f64::from(BARS_AT) + start,
            self.y + 2
        );
    }

    fn next(&mut self, height: u32) {
        self.y += height;
    }

    fn heading(&mut self, text: &str) {
        self.next(12);
        self.text(24, 13, QUIET_TEXT, text);
        self.next(ROW);
    }
}

/// How much of the room for bars `part` of `whole` takes.
#[allow(clippy::cast_precision_loss)] // As above.
fn bar_width(part: u64, whole: u64) -> f64 {
    let share = part.min(whole) as f64 / whole.max(1) as f64;
    (share * f64::from(BARS_WIDTH)).max(2.0)
}

/// Bars with the time of each category and what is used of each limit, and below them what the ring leaves out.
#[must_use]
pub fn render_chart(today: &UsageToday, now: u64) -> String {
    let beside_bars = BARS_AT + BARS_WIDTH + 12;
    let mut rows = Rows {
        svg: String::new(),
        y: 20,
    };
    let title = format!("Measured today: {}", duration(today.total_secs));
    rows.text(24, 20, TEXT, &title);
    rows.next(ROW + 12);

    let longest = today.categories.iter().map(|time| time.seconds);
    let longest = longest.chain([today.unknown_secs]).max().unwrap_or(0);
    for time in &today.categories {
        rows.text(24, 14, TEXT, time.category.as_str());
        rows.bar(
            Group::of(time.category).color(),
            bar_width(time.seconds, longest),
        );
        rows.text(beside_bars, 14, TEXT, &duration(time.seconds));
        rows.next(ROW);
    }
    if today.unknown_secs > 0 {
        rows.text(24, 14, TEXT, "unknown");
        rows.bar("url(#unknown)", bar_width(today.unknown_secs, longest));
        rows.text(beside_bars, 14, TEXT, &duration(today.unknown_secs));
        rows.next(ROW);
    }

    if !today.budgets.is_empty() {
        rows.heading("Used of each daily limit");
    }
    for budget in &today.budgets {
        let mut name: String = budget.id.chars().take(MAX_NAME_CHARS).collect();
        if name.len() < budget.id.len() {
            name.push('…');
        }
        rows.text(24, 14, TEXT, &name);
        rows.bar("#3a3a3a", f64::from(BARS_WIDTH));
        let used = match budget.used_at_least_secs.or(budget.used_secs) {
            Some(0) | None => 0.0,
            Some(used) => bar_width(used, budget.budget_secs),
        };
        if budget.used_secs.is_none() {
            // The part of the budget that may be used as well: all of it if nothing is known.
            let unsure = match budget.used_at_least_secs {
                Some(_) => bar_width(budget.not_measured_secs, budget.budget_secs),
                None => f64::from(BARS_WIDTH),
            };
            let room = f64::from(BARS_WIDTH) - used;
            rows.bar_from(used, "url(#unknown)", unsure.min(room));
        }
        if used > 0.0 {
            rows.bar(QUIET_TEXT, used);
        }
        let (left, why) = budget.left();
        if let Some(why) = why {
            // Too long for the room beside the bar.
            rows.next(ROW - 8);
            rows.text(BARS_AT, 12, TEXT, &format!("{left} ({why})"));
        } else {
            rows.text(beside_bars, 14, TEXT, &left);
        }
        rows.next(ROW);
    }

    rows.heading("More about today");
    let lines = render_usage_lines(today, now);
    let state = ["Not in use:", "No record,", "Firewall:", "Last report"];
    for line in lines
        .iter()
        .filter(|line| state.iter().any(|start| line.starts_with(start)))
    {
        rows.text(24, 14, TEXT, line);
        rows.next(ROW - 4);
    }

    let height = rows.y + 16;
    let mut svg = open(CHART_WIDTH, height, &lines.join("\n"));
    let _ = writeln!(
        svg,
        "<rect width=\"{CHART_WIDTH}\" height=\"{height}\" fill=\"{SURFACE}\"/>\n<g font-family=\"sans-serif\">"
    );
    svg.push_str(&rows.svg);
    svg.push_str("</g>\n</svg>\n");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PauseState;
    use crate::usage_today::{BudgetToday, CategoryTime};

    const NOW: u64 = 1_798_200_000;

    fn today() -> UsageToday {
        let time = |category, seconds| CategoryTime { category, seconds };
        UsageToday {
            as_of_unix_ts: NOW,
            categories: vec![
                time(AppCategory::Games, 5_400),
                time(AppCategory::Social, 1_800),
                time(AppCategory::Messaging, 1_800),
            ],
            total_secs: 9_000,
            unknown_secs: 1_800,
            idle_secs: 600,
            no_record_secs: 3_600,
            budgets: vec![budget(Some(5_400), 0)],
            firewall_enforced: Some(true),
            last_heartbeat_ack_at: Some(NOW - 60),
            pause: PauseState::Unknown,
        }
    }

    fn budget(counted: Option<u64>, not_measured: u64) -> BudgetToday {
        let id = "games <&> more\u{7} that has a long name";
        BudgetToday::new(id.to_owned(), 7_200, counted, not_measured, true)
    }

    #[test]
    fn the_chart_shows_the_most_that_can_be_left_and_never_as_exact() {
        let striped = |svg: &str| {
            let lines = svg.lines().filter(|line| line.contains("<rect x="));
            let mut lines = lines.filter(|line| line.contains("url(#unknown)"));
            lines.next_back().expect("a striped bar").to_owned()
        };
        let mut unsure = today();
        unsure.budgets = vec![budget(Some(3_600), 1_800)];
        let svg = render_chart(&unsure, NOW);
        assert!(svg.contains(">at most 1 h 00 min left (30 min not measured)<"));
        assert!(!svg.contains(">1 h 00 min left<"));
        assert!(striped(&svg).contains("x=\"305.0\""), "{svg}");
        assert!(striped(&svg).contains("width=\"67.5\""), "{svg}");

        // It does not go past the end of the budget.
        unsure.budgets = vec![budget(Some(3_600), 80_000)];
        assert!(striped(&render_chart(&unsure, NOW)).contains("width=\"135.0\""));
        unsure.budgets = vec![budget(None, 1_800)];
        let svg = render_chart(&unsure, NOW);
        assert!(svg.contains(">unknown left<"));
        assert!(striped(&svg).contains("width=\"270.0\""), "{svg}");
    }

    /// The color and length of each slice, as parts of the ring.
    fn slices(svg: &str) -> Vec<(String, f64)> {
        let attribute = |line: &str, name: &str| {
            let value = line.split_once(&format!("{name}=\""))?.1;
            Some(value.split_once('"')?.0.to_owned())
        };
        svg.lines()
            .filter(|line| line.contains("stroke-width=\"7\""))
            .map(|line| {
                let dash = attribute(line, "stroke-dasharray").expect("dash");
                let length: f64 = dash
                    .split_once(' ')
                    .expect("two")
                    .0
                    .parse()
                    .expect("length");
                let color = attribute(line, "stroke").expect("color");
                (color, (length + GAP) / CIRCUMFERENCE)
            })
            .collect()
    }

    #[test]
    fn the_ring_has_a_slice_for_each_group_and_for_unknown_time() {
        let svg = render_ring(&today(), NOW);
        let slices = slices(&svg);
        let expected = [
            (Group::Social.color(), 1.0 / 3.0),
            (Group::Games.color(), 0.5),
            ("url(#unknown)", 1.0 / 6.0),
        ];
        assert_eq!(slices.len(), expected.len());
        for ((color, share), (expected_color, expected_share)) in slices.iter().zip(expected) {
            assert_eq!(color, expected_color);
            assert!((share - expected_share).abs() < 0.001, "{color}: {share}");
        }
        assert!(!svg.contains("<text"));
    }

    #[test]
    fn only_unknown_time_does_not_look_like_none() {
        let unknown = UsageToday {
            categories: Vec::new(),
            total_secs: 0,
            ..today()
        };
        let found = slices(&render_ring(&unknown, NOW));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "url(#unknown)");
        let nothing = UsageToday {
            unknown_secs: 0,
            ..unknown
        };
        assert_eq!(slices(&render_ring(&nothing, NOW)), []);
    }

    #[test]
    fn protection_that_is_not_confirmed_is_marked() {
        let marked = |today: &UsageToday| render_ring(today, NOW).contains(">!</text>");
        assert!(!marked(&today()));
        for firewall_enforced in [Some(false), None] {
            assert!(marked(&UsageToday {
                firewall_enforced,
                ..today()
            }));
        }
        for last_heartbeat_ack_at in [None, Some(NOW - REPORTS_LATE_SECS - 1), Some(NOW + 1)] {
            assert!(marked(&UsageToday {
                last_heartbeat_ack_at,
                ..today()
            }));
        }
        let unanswered = render_ring_without_numbers("no answer from <the daemon>");
        assert!(unanswered.contains(">?</text>"));
        assert!(unanswered.contains("<desc>no answer from &lt;the daemon&gt;</desc>"));
        assert_eq!(slices(&unanswered), []);
    }

    #[test]
    fn the_gnome_extension_brings_the_same_ring_for_when_the_command_does_not_run() {
        assert_eq!(
            include_str!("../desktop/gnome/unknown.svg"),
            render_ring_without_numbers("unknown")
        );
    }

    #[test]
    fn the_chart_has_every_number_and_escapes_what_the_ally_wrote() {
        let svg = render_chart(&today(), NOW);
        for text in [
            ">Measured today: 2 h 30 min<",
            ">games<",
            ">1 h 30 min<",
            ">social<",
            ">messaging<",
            ">unknown<",
            ">games &lt;&amp;&gt; more\u{fffd} that…<",
            ">30 min left<",
            ">Not in use: 10 min<",
            ">No record, as when the computer is off: 1 h 00 min<",
            ">Firewall: rules in force<",
            ">Last report that the server confirmed: 1 min ago<",
        ] {
            assert!(svg.contains(text), "{text} is not in {svg}");
        }
        assert!(!svg.contains("<&>"));
    }
}
