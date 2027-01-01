//! Pictures of today's screen time for the user's own desktop, as SVG: a small ring for a bar, and a larger chart
//! with the numbers.
//!
//! They show what [`render_usage_lines`] says in words, and carry those words for screen readers. [`picture_data`] has the
//! same slices, bars and words as numbers, for an app that draws the pictures itself, such as the menu bar app of a Mac.

use std::f64::consts::TAU;
use std::fmt::Write as _;

use serde::Serialize;
use vigil_core::AppCategory;

use crate::usage_today::{
    BudgetToday, UsageToday, duration, more_lines, render_usage_lines, running_pause, troubles,
};

/// The colors of a picture. All of them reach 3:1 on an ordinary bar of its kind, and text reaches 4.5:1.
#[derive(Debug, PartialEq, Eq)]
struct Colors {
    surface: &'static str,
    text: &'static str,
    quiet_text: &'static str,
    /// Unknown time, and the ring without slices.
    grey: &'static str,
    /// What is not used of a limit.
    track: &'static str,
    /// In the order of [`Group::ALL`].
    groups: [&'static str; 6],
}

const DARK: Colors = Colors {
    surface: "#191919",
    text: "#efefef",
    quiet_text: "#9c9c9c",
    grey: "#8a8a8a",
    track: "#3a3a3a",
    groups: [
        "#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23",
    ],
};

const LIGHT: Colors = Colors {
    surface: "#fafafa",
    text: "#191919",
    quiet_text: "#5f5f5f",
    grey: "#6b6b6b",
    track: "#dcdcdc",
    groups: [
        "#1f6fc9", "#c04a0c", "#007a63", "#946200", "#c02a6a", "#077a19",
    ],
};

/// How the desktop looks for which a picture is drawn.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PictureLook {
    /// Its colors are for a light background.
    pub light: bool,
    /// How large its text is, where 1 is ordinary. The ring has no text to read, and stays as it is.
    pub text_scale: f64,
}

impl Default for PictureLook {
    fn default() -> Self {
        Self {
            light: false,
            text_scale: 1.0,
        }
    }
}

impl PictureLook {
    /// A text size outside these would make a picture that nobody can use.
    const SCALES: (f64, f64) = (0.5, 4.0);

    const fn colors(self) -> &'static Colors {
        if self.light { &LIGHT } else { &DARK }
    }
}

/// Radius of the middle of the ring, in a square of 32.
const RADIUS: f64 = 11.5;
const CIRCUMFERENCE: f64 = TAU * RADIUS;
/// Between two slices.
const GAP: f64 = 1.2;

const CHART_WIDTH: u32 = 560;
const ROW: u32 = 28;
const BARS_AT: u32 = 170;
const BARS_WIDTH: u32 = 270;
/// Left and right of everything.
const MARGIN: u32 = 24;
/// Between two lines of the same text.
const LINE: u32 = 20;
/// The bar of a limit is below its name, and leaves room for the words beside it.
const LIMIT_BAR_WIDTH: u32 = 170;
const BESIDE_LIMIT_BAR: u32 = MARGIN + LIMIT_BAR_WIDTH + 12;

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

    const fn color(self, colors: &Colors) -> &'static str {
        colors.groups[self as usize]
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Browsers => "browsers",
            Self::Social => "social",
            Self::Media => "media",
            Self::Games => "games",
            Self::Work => "work",
            Self::Other => "other",
        }
    }
}

/// The slices of the ring, clockwise from the top: each group of categories with time today, and then the unknown
/// time, which has no group. Each is where it starts and how long it is, as parts of the whole ring.
#[allow(clippy::cast_precision_loss)] // A day has 86,400 seconds.
fn ring_slices(today: &UsageToday) -> Vec<(Option<Group>, f64, f64)> {
    let mut parts: Vec<(Option<Group>, u64)> = Group::ALL
        .iter()
        .map(|group| {
            let of_group = today
                .categories
                .iter()
                .filter(|time| Group::of(time.category) == *group);
            (Some(*group), of_group.map(|time| time.seconds).sum())
        })
        .collect();
    parts.push((None, today.unknown_secs));
    parts.retain(|(_, seconds)| *seconds > 0);
    let whole: u64 = parts.iter().map(|(_, seconds)| seconds).sum();
    let mut from = 0.0;
    parts
        .into_iter()
        .map(|(group, seconds)| {
            let share = seconds as f64 / whole as f64;
            let slice = (group, from, share);
            from += share;
            slice
        })
        .collect()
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

/// About how wide `c` is, as a part of the size of the text. Nobody knows here which font draws it, so this is that of a
/// wide one.
const fn em(c: char) -> f64 {
    match c {
        ' ' | '.' | ',' | '-' | '(' | ')' | 'f' | 'i' | 'j' | 'l' | 't' | 'I' | '\'' | '!' => 0.4,
        'm' | 'w' | 'M' | 'W' | 'O' | 'Q' => 1.0,
        'A'..='Z' => 0.8,
        ' '..='~' => 0.64,
        _ => 1.0,
    }
}

/// `text` in lines that are at most `room` wide, in parts of the size of the text. It breaks after a space, `-` or `_`,
/// and within a word that is too long. Nothing is left out.
fn wrapped(text: &str, room: f64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut width = 0.0;
    let mut can_break_at = None;
    for c in text.chars() {
        if c != ' ' && !line.is_empty() && width + em(c) > room {
            let rest = line.split_off(can_break_at.take().unwrap_or(line.len()));
            lines.push(line.trim_end().to_owned());
            line = rest;
            width = line.chars().map(em).sum();
        }
        line.push(c);
        width += em(c);
        if matches!(c, ' ' | '-' | '_') {
            can_break_at = Some(line.len());
        }
    }
    lines.push(line);
    lines
}

/// The start of a picture, with what it says in words and the pattern for unknown time.
fn open(width: u32, height: u32, description: &str, colors: &Colors) -> String {
    let grey = colors.grey;
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
         viewBox=\"0 0 {width} {height}\" role=\"img\">\n\
         <title>Screen time today</title>\n<desc>{}</desc>\n\
         <defs><pattern id=\"unknown\" width=\"3\" height=\"3\" patternUnits=\"userSpaceOnUse\" \
         patternTransform=\"rotate(45)\"><rect width=\"3\" height=\"3\" fill=\"{grey}\" fill-opacity=\"0.6\"/><rect width=\"1.5\" height=\"3\" fill=\"{grey}\"/></pattern></defs>\n",
        escaped(description)
    )
}

/// A character in the middle of the ring.
fn mark(svg: &mut String, character: char, colors: &Colors) {
    let color = colors.text;
    let _ = writeln!(
        svg,
        "<text x=\"16\" y=\"22.4\" text-anchor=\"middle\" font-family=\"sans-serif\" font-size=\"18\" \
         font-weight=\"bold\" fill=\"{color}\">{character}</text>"
    );
}

/// A ring with a slice for each group of categories and a striped one for unknown time. An exclamation mark in the
/// middle says that protection is not confirmed at `now`.
#[must_use]
pub fn render_ring(
    today: &UsageToday,
    now: u64,
    utc_offset_min: Option<i32>,
    look: PictureLook,
) -> String {
    let colors = look.colors();
    let slices = ring_slices(today);
    let words = render_usage_lines(today, now, utc_offset_min).join("\n");
    let mut svg = open(32, 32, &words, colors);
    if slices.is_empty() {
        let _ = writeln!(
            svg,
            "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{}\" stroke-width=\"1.5\"/>",
            colors.grey
        );
    }
    let gap = if slices.len() > 1 { GAP } else { 0.0 };
    for (group, from, share) in slices {
        let color = group.map_or("url(#unknown)", |group| group.color(colors));
        let length = (share * CIRCUMFERENCE - gap).max(0.4);
        let _ = writeln!(
            svg,
            "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"7\" \
             stroke-dasharray=\"{length:.3} {:.3}\" transform=\"rotate({:.3} 16 16)\"/>",
            CIRCUMFERENCE - length,
            from * 360.0 - 90.0
        );
    }
    if !troubles(today, now).is_empty() {
        mark(&mut svg, '!', colors);
    }
    svg.push_str("</svg>\n");
    svg
}

/// A dashed ring with a question mark, for when there are no numbers because of `reason`.
#[must_use]
pub fn render_ring_without_numbers(reason: &str, look: PictureLook) -> String {
    let colors = look.colors();
    let mut svg = open(32, 32, reason, colors);
    let _ = writeln!(
        svg,
        "<circle cx=\"16\" cy=\"16\" r=\"{RADIUS}\" fill=\"none\" stroke=\"{}\" stroke-width=\"1.5\" \
         stroke-dasharray=\"3 2\"/>",
        colors.grey
    );
    mark(&mut svg, '?', colors);
    svg.push_str("</svg>\n");
    svg
}

/// The rows of the larger chart, one below the other.
struct Rows {
    svg: String,
    y: u32,
    colors: &'static Colors,
}

impl Rows {
    fn text(&mut self, x: u32, size: u32, text: &str) {
        self.styled(x, size, self.colors.text, "", text);
    }

    fn styled(&mut self, x: u32, size: u32, color: &str, style: &str, text: &str) {
        let _ = writeln!(
            self.svg,
            "<text x=\"{x}\" y=\"{}\" font-size=\"{size}\" fill=\"{color}\"{style}>{}</text>",
            self.y + 14,
            escaped(text)
        );
    }

    /// `text` from `x` to the right margin, in as many lines as it needs.
    fn paragraph(&mut self, x: u32, style: &str, text: &str) {
        // Bold letters are wider.
        let size = if style.is_empty() { 14.0 } else { 15.5 };
        for line in wrapped(text, f64::from(CHART_WIDTH - MARGIN - x) / size) {
            self.styled(x, 14, self.colors.text, style, &line);
            self.next(LINE);
        }
    }

    fn bar(&mut self, x: f64, color: &str, width: f64) {
        let _ = writeln!(
            self.svg,
            "<rect x=\"{x:.1}\" y=\"{}\" width=\"{width:.1}\" height=\"14\" rx=\"3\" fill=\"{color}\"/>",
            self.y + 2
        );
    }

    fn next(&mut self, height: u32) {
        self.y += height;
    }

    fn heading(&mut self, text: &str) {
        self.next(12);
        self.styled(MARGIN, 13, self.colors.quiet_text, "", text);
        self.next(ROW);
    }

    /// The time in one category, or the unknown time.
    fn time(&mut self, name: &str, color: &str, seconds: u64, longest: u64) {
        self.text(MARGIN, 14, name);
        let width = bar_width(seconds, longest, BARS_WIDTH);
        self.bar(f64::from(BARS_AT), color, width);
        let beside = BARS_AT + BARS_WIDTH + 12;
        self.text(beside, 14, &duration(seconds));
        self.next(ROW);
    }

    /// The whole name of a limit, and below it a bar with what is used and the same in words.
    fn limit(&mut self, budget: &BudgetToday) {
        self.paragraph(MARGIN, "", &budget.id);
        let (start, whole) = (f64::from(MARGIN), f64::from(LIMIT_BAR_WIDTH));
        self.bar(start, self.colors.track, whole);
        let part = |secs| bar_width(secs, budget.budget_secs, LIMIT_BAR_WIDTH);
        let (used_secs, unsure_secs) = limit_parts(budget);
        let used = if used_secs == 0 { 0.0 } else { part(used_secs) };
        if let Some(unsure) = unsure_secs {
            self.bar(
                start + used,
                "url(#unknown)",
                part(unsure).min(whole - used),
            );
        }
        if used > 0.0 {
            self.bar(start, self.colors.quiet_text, used);
        }
        for sentence in limit_in_words(budget) {
            self.paragraph(BESIDE_LIMIT_BAR, "", &sentence);
        }
        self.next(12);
    }
}

/// How much of `whole` `part` is, from 0 to 1.
#[allow(clippy::cast_precision_loss)] // As above.
fn share_of(part: u64, whole: u64) -> f64 {
    part.min(whole) as f64 / whole.max(1) as f64
}

/// How much of the room for a bar `part` of `whole` takes.
fn bar_width(part: u64, whole: u64, room: u32) -> f64 {
    (share_of(part, whole) * f64::from(room)).max(2.0)
}

/// What the bar of a limit shows, in seconds of its budget: what is used, and after that what may be used as well, or
/// `None` if the first is exact. If nothing is known, all of the budget may be used.
fn limit_parts(budget: &BudgetToday) -> (u64, Option<u64>) {
    let whole = budget.budget_secs;
    let used = budget
        .used_at_least_secs
        .or(budget.used_secs)
        .unwrap_or(0)
        .min(whole);
    let unsure = budget.used_secs.is_none().then(|| {
        let unsure = match budget.used_at_least_secs {
            Some(_) => budget.not_measured_secs,
            None => whole,
        };
        unsure.min(whole - used)
    });
    (used, unsure)
}

/// What is used of a limit and what is left, which is exact, a bound or unknown. The two add up to the budget, so a
/// minute that has begun counts as used.
fn limit_in_words(budget: &BudgetToday) -> Vec<String> {
    let whole = duration(budget.budget_secs);
    let Some(used) = budget.used_secs.or(budget.used_at_least_secs) else {
        return vec![format!("Unknown how much of {whole} is left")];
    };
    if budget.used_secs.is_some() && used >= budget.budget_secs {
        return vec![format!("Used up ({whole})")];
    }
    let left_secs = budget.budget_secs.saturating_sub(used);
    if budget.used_secs.is_some() && left_secs < 60 {
        return vec![format!("Less than 1 min of {whole} left")];
    }
    let used = duration(used.next_multiple_of(60));
    let used = match used.strip_suffix(" min") {
        Some(minutes) if budget.budget_secs < 3_600 => minutes,
        _ => &used,
    };
    let (left, why) = budget.left();
    match why {
        Some(why) => vec![
            format!("At least {used} of {whole} used,"),
            left,
            format!("({why})"),
        ],
        None => vec![format!("{used} of {whole} used, {left}")],
    }
}

/// The bars of the chart, one below the other: the time of each category with its group, then the unknown time.
fn chart_times(
    today: &UsageToday,
) -> impl Iterator<Item = (&'static str, Option<Group>, u64)> + '_ {
    let categories = today.categories.iter();
    let categories = categories.map(|time| {
        let category = time.category;
        (category.as_str(), Some(Group::of(category)), time.seconds)
    });
    let unknown = (today.unknown_secs > 0).then_some(("unknown", None, today.unknown_secs));
    categories.chain(unknown)
}

/// The longest bar of the chart fills its room.
fn longest_time(today: &UsageToday) -> u64 {
    let longest = today.categories.iter().map(|time| time.seconds);
    longest.chain([today.unknown_secs]).max().unwrap_or(0)
}

/// What is wrong, then bars with the time of each category and what is used of each limit, and below them what the ring
/// leaves out.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // The size of a picture, and above zero.
pub fn render_chart(
    today: &UsageToday,
    now: u64,
    utc_offset_min: Option<i32>,
    look: PictureLook,
) -> String {
    let colors = look.colors();
    let mut rows = Rows {
        svg: String::new(),
        y: 20,
        colors,
    };
    for trouble in troubles(today, now) {
        let bold = " font-weight=\"bold\"";
        rows.styled(MARGIN, 14, colors.text, bold, "!");
        rows.paragraph(MARGIN + 16, bold, &trouble);
        rows.next(8);
    }
    if let Some(pause) = running_pause(today, now, utc_offset_min) {
        rows.paragraph(MARGIN, "", &pause);
        rows.next(8);
    }
    if rows.y > 20 {
        rows.next(12);
    }
    let title = format!("Measured today: {}", duration(today.total_secs));
    rows.text(MARGIN, 20, &title);
    rows.next(ROW + 12);

    let longest = longest_time(today);
    for (name, group, seconds) in chart_times(today) {
        let color = group.map_or("url(#unknown)", |group| group.color(colors));
        rows.time(name, color, seconds, longest);
    }

    if !today.budgets.is_empty() {
        rows.heading("Daily limits");
    }
    for budget in &today.budgets {
        rows.limit(budget);
    }

    rows.heading("More about today");
    for line in more_lines(today, now) {
        rows.text(MARGIN, 14, &line);
        rows.next(ROW - 4);
    }

    let height = rows.y + 16;
    let words = render_usage_lines(today, now, utc_offset_min).join("\n");
    let scale = look
        .text_scale
        .clamp(PictureLook::SCALES.0, PictureLook::SCALES.1);
    let scaled = |length: u32| (f64::from(length) * scale).round() as u32;
    let (width, height) = (scaled(CHART_WIDTH), scaled(height));
    let mut svg = open(width, height, &words, colors);
    let _ = writeln!(
        svg,
        "<rect width=\"{width}\" height=\"{height}\" fill=\"{}\"/>\n\
         <g font-family=\"sans-serif\" transform=\"scale({scale})\">",
        colors.surface
    );
    svg.push_str(&rows.svg);
    svg.push_str("</g>\n</svg>\n");
    svg
}

/// One color for a dark background and one for a light background, as `#rrggbb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Shades {
    /// For a dark background.
    pub dark: &'static str,
    /// For a light background.
    pub light: &'static str,
}

impl Shades {
    fn of(pick: impl Fn(&Colors) -> &'static str) -> Self {
        Self {
            dark: pick(&DARK),
            light: pick(&LIGHT),
        }
    }

    fn of_group(group: Option<Group>) -> Option<Self> {
        group.map(|group| Self::of(|colors| group.color(colors)))
    }
}

/// The colors of a picture that belong to no group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OtherShades {
    /// Unknown time, which is striped with it, and the ring without slices.
    pub grey: Shades,
    /// What is not used of a limit.
    pub track: Shades,
    /// What is used of a limit.
    pub used: Shades,
}

/// One slice of the ring.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RingSlice {
    /// The group of categories, such as `games`, or `unknown`.
    pub name: &'static str,
    /// Where it starts, as a part of the whole ring, clockwise from the top.
    pub from: f64,
    /// How much of the ring it takes.
    pub share: f64,
    /// Its color, or `None` for the grey stripes of unknown time.
    pub color: Option<Shades>,
}

/// The bar of one category, or of the unknown time, in the larger chart.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimeBar {
    /// The category, such as `games`, or `unknown`.
    pub name: &'static str,
    /// The time in words, such as `1 h 05 min`.
    pub time: String,
    /// How much of its room the bar takes. The longest takes all.
    pub share: f64,
    /// Its color, or `None` for the grey stripes of unknown time.
    pub color: Option<Shades>,
}

/// The bar of a daily limit in the larger chart.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LimitBar {
    /// The ID of the limit, as the ally wrote it.
    pub id: String,
    /// What is used and what is left, in one or more sentences.
    pub words: Vec<String>,
    /// How much of the budget is used, or at least used.
    pub used: f64,
    /// How much more of the budget may be used, which is striped, or `None` if `used` is exact.
    pub unsure: Option<f64>,
}

/// What the pictures of today show, as numbers and words for an app that draws them itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PictureData {
    /// Whether there are numbers. Without them only `mark`, `words` and `colors` say anything.
    pub known: bool,
    /// The slices of the small ring. Empty if nothing was measured, or nothing is known.
    pub ring: Vec<RingSlice>,
    /// What the middle of the ring says: `!` if protection is not confirmed, `?` if nothing is known.
    pub mark: Option<char>,
    /// What is wrong, the most serious first.
    pub troubles: Vec<String>,
    /// A pause that runs.
    pub pause: Option<String>,
    /// The time measured today, in words, such as `Measured today: 1 h 05 min`.
    pub measured: Option<String>,
    /// The bars of the categories and of the unknown time, the longest first.
    pub times: Vec<TimeBar>,
    /// The daily limits.
    pub limits: Vec<LimitBar>,
    /// What else there is to say about today.
    pub more: Vec<String>,
    /// Everything in words, for a screen reader, or why nothing is known.
    pub words: String,
    /// The colors that belong to no group.
    pub colors: OtherShades,
}

impl PictureData {
    fn colors() -> OtherShades {
        OtherShades {
            grey: Shades::of(|colors| colors.grey),
            track: Shades::of(|colors| colors.track),
            used: Shades::of(|colors| colors.quiet_text),
        }
    }
}

/// What [`render_ring`] and [`render_chart`] show, as numbers and words.
#[must_use]
pub fn picture_data(today: &UsageToday, now: u64, utc_offset_min: Option<i32>) -> PictureData {
    let ring = ring_slices(today)
        .into_iter()
        .map(|(group, from, share)| RingSlice {
            name: group.map_or("unknown", Group::name),
            from,
            share,
            color: Shades::of_group(group),
        });
    let longest = longest_time(today);
    let times = chart_times(today).map(|(name, group, seconds)| TimeBar {
        name,
        time: duration(seconds),
        share: share_of(seconds, longest),
        color: Shades::of_group(group),
    });
    let limits = today.budgets.iter().map(|budget| {
        let (used, unsure) = limit_parts(budget);
        let share = |secs| share_of(secs, budget.budget_secs);
        LimitBar {
            id: budget.id.clone(),
            words: limit_in_words(budget),
            used: share(used),
            unsure: unsure.map(share),
        }
    });
    let troubles = troubles(today, now);
    PictureData {
        known: true,
        ring: ring.collect(),
        mark: (!troubles.is_empty()).then_some('!'),
        troubles,
        pause: running_pause(today, now, utc_offset_min),
        measured: Some(format!("Measured today: {}", duration(today.total_secs))),
        times: times.collect(),
        limits: limits.collect(),
        more: more_lines(today, now),
        words: render_usage_lines(today, now, utc_offset_min).join("\n"),
        colors: PictureData::colors(),
    }
}

/// What [`render_ring_without_numbers`] shows, for when there are no numbers because of `reason`.
#[must_use]
pub fn picture_data_without_numbers(reason: &str) -> PictureData {
    PictureData {
        known: false,
        ring: Vec::new(),
        mark: Some('?'),
        troubles: Vec::new(),
        pause: None,
        measured: None,
        times: Vec::new(),
        limits: Vec::new(),
        more: Vec::new(),
        words: reason.to_owned(),
        colors: PictureData::colors(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PauseState;
    use crate::usage_today::{CategoryTime, REPORTS_LATE_SECS};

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
        let svg = render_chart(&unsure, NOW, Some(0), PictureLook::default());
        assert!(svg.contains(">At least 1 h 00 min of 2 h 00 min used,<"));
        assert!(svg.contains(">at most 1 h 00 min left<"));
        assert!(svg.contains(">(30 min not measured)<"));
        assert!(!svg.contains(">1 h 00 min left<") && !svg.contains("used, 1 h 00 min left<"));
        assert!(striped(&svg).contains("x=\"109.0\""), "{svg}");
        assert!(striped(&svg).contains("width=\"42.5\""), "{svg}");

        // It does not go past the end of the budget.
        unsure.budgets = vec![budget(Some(3_600), 80_000)];
        assert!(
            striped(&render_chart(&unsure, NOW, Some(0), PictureLook::default()))
                .contains("width=\"85.0\"")
        );
        unsure.budgets = vec![budget(None, 1_800)];
        let svg = render_chart(&unsure, NOW, Some(0), PictureLook::default());
        assert!(svg.contains(">Unknown how much of 2 h 00 min is left<"));
        assert!(striped(&svg).contains("width=\"170.0\""), "{svg}");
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
        let svg = render_ring(&today(), NOW, Some(0), PictureLook::default());
        let slices = slices(&svg);
        let expected = [
            (Group::Social.color(&DARK), 1.0 / 3.0),
            (Group::Games.color(&DARK), 0.5),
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
        let found = slices(&render_ring(&unknown, NOW, Some(0), PictureLook::default()));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "url(#unknown)");
        let nothing = UsageToday {
            unknown_secs: 0,
            ..unknown
        };
        assert_eq!(
            slices(&render_ring(&nothing, NOW, Some(0), PictureLook::default())),
            []
        );
    }

    #[test]
    fn protection_that_is_not_confirmed_is_marked() {
        let marked = |today: &UsageToday| {
            render_ring(today, NOW, Some(0), PictureLook::default()).contains(">!</text>")
        };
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
        let unanswered =
            render_ring_without_numbers("no answer from <the daemon>", PictureLook::default());
        assert!(unanswered.contains(">?</text>"));
        assert!(unanswered.contains("<desc>no answer from &lt;the daemon&gt;</desc>"));
        assert_eq!(slices(&unanswered), []);
    }

    #[test]
    fn the_gnome_extension_brings_the_same_rings_for_when_the_command_does_not_run() {
        for (light, file) in [
            (false, include_str!("../desktop/gnome/unknown.svg")),
            (true, include_str!("../desktop/gnome/unknown-light.svg")),
        ] {
            let look = PictureLook {
                light,
                ..PictureLook::default()
            };
            assert_eq!(file, render_ring_without_numbers("unknown", look));
        }
    }

    /// The contrast of two colors as WCAG 2 defines it.
    fn contrast(one: &str, other: &str) -> f64 {
        let luminance = |color: &str| {
            let part = |at: usize| {
                let part = u8::from_str_radix(&color[at..at + 2], 16).expect("a color");
                let part = f64::from(part) / 255.0;
                if part <= 0.040_45 {
                    part / 12.92
                } else {
                    ((part + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * part(1) + 0.7152 * part(3) + 0.0722 * part(5) + 0.05
        };
        let (one, other) = (luminance(one), luminance(other));
        one.max(other) / one.min(other)
    }

    #[test]
    fn everything_can_be_seen_on_light_and_dark_bars() {
        for (colors, bars) in [
            (&DARK, ["#000000", "#2e3436"]),
            (&LIGHT, ["#ffffff", "#dedede"]),
        ] {
            for background in bars.into_iter().chain([colors.surface]) {
                for color in colors.groups.into_iter().chain([colors.grey]) {
                    assert!(
                        contrast(color, background) >= 3.0,
                        "{color} on {background}"
                    );
                }
                assert!(contrast(colors.text, background) >= 4.5);
            }
            assert!(contrast(colors.quiet_text, colors.surface) >= 4.5);
        }
    }

    #[test]
    fn the_look_changes_the_colors_and_the_size_and_nothing_else() {
        let look = |light, text_scale| PictureLook { light, text_scale };
        let wrong = UsageToday {
            firewall_enforced: None,
            ..today()
        };
        let light = render_chart(&wrong, NOW, Some(0), look(true, 1.0));
        // The dark background is the color of light text.
        let background = light.lines().find(|line| line.starts_with("<rect width="));
        assert!(background.is_some_and(|line| line.contains(LIGHT.surface)));
        for color in [DARK.text, DARK.track, DARK.quiet_text, DARK.grey] {
            assert!(!light.contains(color), "{color}");
        }
        let words = |svg: &str| svg.matches("<text").count();
        assert_eq!(
            words(&light),
            words(&render_chart(&wrong, NOW, Some(0), PictureLook::default()))
        );
        let ring = render_ring(&wrong, NOW, Some(0), look(true, 3.0));
        assert!(ring.contains("fill=\"#191919\">!</text>"));
        assert!(ring.contains("width=\"32\""));

        for (scale, width) in [(2.0, 1_120), (1.25, 700), (100.0, 2_240), (0.0, 280)] {
            let svg = render_chart(&wrong, NOW, Some(0), look(false, scale));
            assert!(svg.contains(&format!("width=\"{width}\"")), "{scale}");
        }
    }

    #[test]
    fn the_chart_has_every_number_and_escapes_what_the_ally_wrote() {
        let svg = render_chart(&today(), NOW, Some(0), PictureLook::default());
        for text in [
            ">Measured today: 2 h 30 min<",
            ">games<",
            ">1 h 30 min<",
            ">social<",
            ">messaging<",
            ">unknown<",
            ">games &lt;&amp;&gt; more\u{fffd} that has a long name<",
            ">1 h 30 min of 2 h 00 min used, 30 min left<",
            ">Pause: unknown<",
            ">Not in use: 10 min<",
            ">No record, as when the computer is off: 1 h 00 min<",
            ">Firewall: rules in force<",
            ">Last report that the server confirmed: 1 min ago<",
        ] {
            assert!(svg.contains(text), "{text} is not in {svg}");
        }
        assert!(!svg.contains("<&>"));
    }
    #[test]
    fn a_limit_says_what_is_used_and_what_is_left() {
        for (budget_secs, counted, not_measured, words) in [
            (1_800, Some(1_200), 0, "20 of 30 min used, 10 min left"),
            (1_800, Some(0), 0, "0 of 30 min used, 30 min left"),
            // The minute that has begun is not left any more.
            (1_800, Some(1_210), 0, "21 of 30 min used, 9 min left"),
            (1_800, Some(1_790), 0, "Less than 1 min of 30 min left"),
            (1_800, Some(1_800), 0, "Used up (30 min)"),
            // More of it changes nothing then.
            (1_800, Some(1_800), 600, "Used up (30 min)"),
            (
                1_800,
                Some(1_790),
                600,
                "At least 30 of 30 min used, at most 0 min left (10 min not measured)",
            ),
            (
                3_600,
                Some(600),
                0,
                "10 min of 1 h 00 min used, 50 min left",
            ),
            (3_600, None, 0, "Unknown how much of 1 h 00 min is left"),
        ] {
            let id = "games".to_owned();
            let budget = BudgetToday::new(id, budget_secs, counted, not_measured, true);
            assert_eq!(limit_in_words(&budget).join(" "), words);
        }
    }

    #[test]
    fn a_long_name_is_wrapped_and_whole() {
        for name in [
            "no-video-on-weekdays-before-dinner-and-homework-for-everybody-ok",
            &"W".repeat(64),
        ] {
            let lines = wrapped(name, 36.0);
            assert!(lines.len() > 1);
            assert_eq!(lines.concat(), name);
            for line in &lines {
                assert!(line.chars().map(em).sum::<f64>() <= 36.0, "{line}");
            }
            let mut long = today();
            long.budgets[0].id = name.to_owned();
            let svg = render_chart(&long, NOW, Some(0), PictureLook::default());
            assert!(lines.iter().all(|line| svg.contains(&format!(">{line}<"))));
        }
        assert_eq!(wrapped("one two", 2.5), ["one", "two"]);
        assert_eq!(wrapped("", 2.5), [""]);
    }

    #[test]
    fn the_chart_begins_with_what_is_wrong_and_a_pause() {
        let position = |svg: &str, text: &str| svg.split_once("<g ").expect("rows").1.find(text);
        let fine = render_chart(&today(), NOW, Some(0), PictureLook::default());
        assert_eq!(position(&fine, ">!</text>"), None);
        let svg = render_chart(
            &UsageToday {
                firewall_enforced: Some(false),
                last_heartbeat_ack_at: Some(NOW - 18_000),
                pause: PauseState::Until(NOW + 900),
                ..today()
            },
            NOW,
            Some(0),
            PictureLook::default(),
        );
        let places = [
            " font-weight=\"bold\">Not protected. ",
            " font-weight=\"bold\">Reports may not arrive. ",
            ">The filter is paused until ",
            ">Measured today: ",
        ]
        .map(|text| position(&svg, text).expect(text));
        assert!(places.is_sorted(), "{svg}");
    }

    #[test]
    fn the_picture_data_has_the_slices_of_the_ring() {
        let svg = slices(&render_ring(&today(), NOW, Some(0), PictureLook::default()));
        let data = picture_data(&today(), NOW, Some(0));
        assert!(data.known);
        let names: Vec<_> = data.ring.iter().map(|slice| slice.name).collect();
        assert_eq!(names, ["social", "games", "unknown"]);
        assert_eq!(data.ring.len(), svg.len());
        let mut from = 0.0;
        for (slice, (color, share)) in data.ring.iter().zip(&svg) {
            assert!((slice.from - from).abs() < 1e-9, "{}", slice.name);
            assert!((slice.share - share).abs() < 0.001, "{}", slice.name);
            let dark = slice.color.map_or("url(#unknown)", |shades| shades.dark);
            assert_eq!(dark, color);
            from += slice.share;
        }
        assert!((from - 1.0).abs() < 1e-9);
        assert_eq!(
            data.ring[1].color,
            Some(Shades {
                dark: Group::Games.color(&DARK),
                light: Group::Games.color(&LIGHT),
            })
        );
        assert_eq!(data.mark, None);
        assert_eq!(
            data.colors.grey,
            Shades {
                dark: DARK.grey,
                light: LIGHT.grey
            }
        );
    }

    #[test]
    fn the_picture_data_has_the_words_and_bars_of_the_chart() {
        let data = picture_data(&today(), NOW, Some(0));
        assert_eq!(
            data.words,
            render_usage_lines(&today(), NOW, Some(0)).join("\n")
        );
        assert_eq!(data.measured.as_deref(), Some("Measured today: 2 h 30 min"));
        let times: Vec<_> = data
            .times
            .iter()
            .map(|time| {
                (
                    time.name,
                    time.time.as_str(),
                    time.share,
                    time.color.is_some(),
                )
            })
            .collect();
        assert_eq!(
            times,
            [
                ("games", "1 h 30 min", 1.0, true),
                ("social", "30 min", 1.0 / 3.0, true),
                ("messaging", "30 min", 1.0 / 3.0, true),
                ("unknown", "30 min", 1.0 / 3.0, false),
            ]
        );
        // Both of the same group have the same color.
        assert_eq!(data.times[1].color, data.times[2].color);
        assert_eq!(data.limits.len(), 1);
        let limit = &data.limits[0];
        assert_eq!(limit.id, today().budgets[0].id);
        assert_eq!(limit.words, ["1 h 30 min of 2 h 00 min used, 30 min left"]);
        assert!((limit.used - 0.75).abs() < 1e-9);
        assert_eq!(limit.unsure, None);
        assert_eq!(data.more, more_lines(&today(), NOW));
        assert_eq!(data.troubles, Vec::<String>::new());
        assert_eq!(data.pause, None);
    }

    #[test]
    fn the_picture_data_never_shows_a_bound_as_exact() {
        let mut unsure = today();
        unsure.budgets = vec![budget(Some(3_600), 1_800)];
        let limit = picture_data(&unsure, NOW, Some(0)).limits.remove(0);
        assert!((limit.used - 0.5).abs() < 1e-9);
        assert!(
            limit
                .unsure
                .is_some_and(|unsure| (unsure - 0.25).abs() < 1e-9)
        );
        assert_eq!(limit.words[1], "at most 1 h 00 min left");
        // It does not go past the end of the budget.
        unsure.budgets = vec![budget(Some(3_600), 80_000)];
        let limit = picture_data(&unsure, NOW, Some(0)).limits.remove(0);
        assert!(
            limit
                .unsure
                .is_some_and(|unsure| (unsure - 0.5).abs() < 1e-9)
        );
        unsure.budgets = vec![budget(None, 1_800)];
        let limit = picture_data(&unsure, NOW, Some(0)).limits.remove(0);
        assert!(limit.used.abs() < 1e-9);
        assert_eq!(limit.unsure, Some(1.0));
    }

    #[test]
    fn the_picture_data_marks_what_the_ring_marks() {
        let wrong = UsageToday {
            firewall_enforced: None,
            pause: PauseState::Until(NOW + 900),
            ..today()
        };
        let data = picture_data(&wrong, NOW, Some(0));
        assert_eq!(data.mark, Some('!'));
        assert_eq!(data.troubles, troubles(&wrong, NOW));
        assert!(
            data.pause
                .is_some_and(|pause| pause.starts_with("The filter is paused until "))
        );
        let nothing = UsageToday {
            categories: Vec::new(),
            total_secs: 0,
            unknown_secs: 0,
            ..today()
        };
        let data = picture_data(&nothing, NOW, Some(0));
        assert!(data.known && data.ring.is_empty() && data.times.is_empty());

        let unknown = picture_data_without_numbers("no answer from <the daemon>");
        assert!(!unknown.known);
        assert_eq!(unknown.mark, Some('?'));
        assert_eq!(unknown.words, "no answer from <the daemon>");
        assert!(unknown.ring.is_empty() && unknown.measured.is_none() && unknown.times.is_empty());
        let json = serde_json::to_value(&unknown).expect("json");
        assert_eq!(json["mark"], "?");
        assert_eq!(json["known"], false);
        assert_eq!(json["colors"]["grey"]["light"], LIGHT.grey);
    }
}
