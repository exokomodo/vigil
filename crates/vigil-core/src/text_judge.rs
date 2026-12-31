//! Whether the text of a web page is that of an adult website. The words and their weights are in `data/page-words.toml`.
//!
//! `browser-ext/src/text-judge.ts` has the same rule, and both are tested with `testdata/text_judge_kat.json`.
//! No client calls it yet (#55). `docs/text-judge.md` says how often it is wrong.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use serde::Deserialize;

use crate::content::{Confidence, ContentCategory};

const BUNDLED_WORDS_TOML: &str = include_str!("../../../data/page-words.toml");

/// How much of a page is judged at most, in characters.
pub const MAX_CHARS: usize = 20_000;

/// The text of a page. It has no `Debug`, so that it cannot end up in a log or an error by mistake.
#[derive(Clone, Copy)]
pub struct PageText<'a> {
    /// Its title.
    pub title: &'a str,
    /// Its headings.
    pub headings: &'a str,
    /// Its visible text.
    pub text: &'a str,
}

/// What the text of a page is about. It holds nothing of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct TextVerdict {
    /// The kind of page.
    pub category: ContentCategory,
    /// How clear it is, at least 50. This is a rank and not a probability.
    #[serde(rename = "confidence_percent")]
    pub confidence: Confidence,
}

/// Judge the first [`MAX_CHARS`] characters of the title, the headings and the text together. `None` if the page is not
/// known to be of any kind, which does not mean that it is harmless.
///
/// Whether the page may be read at all is for [`crate::page_exclusions::check_may_analyse`] to say, before this.
#[must_use]
pub fn judge_page_text(page: &PageText<'_>) -> Option<TextVerdict> {
    let words = &*WORDS;
    let rules = &words.rules;
    let mut left = MAX_CHARS;
    let mut count = 0_i64;
    let mut sum = 0_i64;
    let mut strong = HashSet::new();
    for part in [page.title, page.headings, page.text] {
        let mut before: Option<&Followers> = None;
        for word in words_of(first_chars(part, &mut left)) {
            count += 1;
            let word = word.to_ascii_lowercase();
            let single = words.singles.get(&word);
            let pair = before.and_then(|followers| followers.get(&word));
            for term in [single, pair].into_iter().flatten() {
                sum += term.weight;
                if term.weight >= rules.strong_weight {
                    strong.insert(term.id);
                }
            }
            before = words.pairs.get(&word);
        }
    }
    if count < rules.min_words {
        return None;
    }
    let different = i64::try_from(strong.len()).unwrap_or(i64::MAX);
    let percent = percent_between(different, rules.different_words)?
        .min(percent_between(sum * 1000 / count, rules.sum_per_thousand)?);
    Some(TextVerdict {
        category: words.category,
        confidence: Confidence::try_from(percent).ok()?,
    })
}

/// 50 at `low`, 100 from `high` on, and nothing below `low`.
fn percent_between(value: i64, [low, high]: [i64; 2]) -> Option<u8> {
    let above = value.min(high) - low;
    (above >= 0).then(|| u8::try_from(50 + above * 50 / (high - low)).ok())?
}

/// As much of `part` as `left` allows, which it lowers. A word that is cut off is left out, because half of it can be
/// another word.
fn first_chars<'a>(part: &'a str, left: &mut usize) -> &'a str {
    let Some((end, next)) = part.char_indices().nth(*left) else {
        *left -= part.chars().count();
        return part;
    };
    *left = 0;
    let kept = &part[..end];
    if next.is_alphanumeric() {
        kept.trim_end_matches(char::is_alphanumeric)
    } else {
        kept
    }
}

fn words_of(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

#[derive(Deserialize)]
struct WordsFile {
    category: ContentCategory,
    rules: JudgeRules,
    words: Vec<WordList>,
}

#[derive(Deserialize)]
struct JudgeRules {
    min_words: i64,
    strong_weight: i64,
    different_words: [i64; 2],
    sum_per_thousand: [i64; 2],
}

#[derive(Deserialize)]
struct WordList {
    weight: i64,
    terms: Vec<String>,
}

struct Term {
    id: usize,
    weight: i64,
}

/// The second words of pairs with the same first word.
type Followers = HashMap<String, Term>;

struct Words {
    category: ContentCategory,
    rules: JudgeRules,
    singles: HashMap<String, Term>,
    pairs: HashMap<String, Followers>,
}

static WORDS: LazyLock<Words> = LazyLock::new(|| {
    let file: WordsFile =
        toml::from_str(BUNDLED_WORDS_TOML).expect("the bundled page words are valid");
    let mut words = Words {
        category: file.category,
        rules: file.rules,
        singles: HashMap::new(),
        pairs: HashMap::new(),
    };
    let terms = file
        .words
        .iter()
        .flat_map(|list| list.terms.iter().map(|term| (term, list.weight)));
    for (id, (term, weight)) in terms.enumerate() {
        let (terms, last) = match term.split_once(' ') {
            Some((first, second)) => (words.pairs.entry(first.to_owned()).or_default(), second),
            None => (&mut words.singles, term.as_str()),
        };
        terms.insert(last.to_owned(), Term { id, weight });
    }
    words
});

// No message here has words of a page in it, only the number of the case.
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// `MIXED_CHARS` in `scripts/text-judge/measure.mjs`.
    const MIXED_CHARS: usize = 600;

    #[derive(Deserialize)]
    struct Case {
        #[serde(default)]
        title: String,
        headings: String,
        text: String,
        #[serde(default = "once")]
        repeat: usize,
        #[serde(default)]
        then: String,
        #[serde(default)]
        found: Option<TextVerdict>,
    }

    const fn once() -> usize {
        1
    }

    impl Case {
        fn judge(&self) -> Option<TextVerdict> {
            let text = self.text.repeat(self.repeat) + &self.then;
            judge_page_text(&PageText {
                title: &self.title,
                headings: &self.headings,
                text: &text,
            })
        }
    }

    fn cases() -> Vec<Case> {
        serde_json::from_str(include_str!("../testdata/text_judge_kat.json")).expect("cases")
    }

    // `browser-ext/tests/text-judge.test.mjs` judges the same cases.
    #[test]
    fn the_shared_cases_are_judged_as_written() {
        let cases = cases();
        assert!(cases.len() > 20);
        for (at, case) in cases.iter().enumerate() {
            assert!(case.judge() == case.found, "case {at}");
        }
    }

    #[test]
    fn characters_count_once_and_a_cut_word_does_not_count() {
        let found = cases().into_iter().find(|case| case.found.is_some());
        let case = found.expect("a case that is found");
        let text = [case.title, case.headings, case.text].join(" ");
        let judge = |filler: usize| {
            judge_page_text(&PageText {
                title: "",
                headings: "",
                // Hieroglyphs are letters that take four bytes.
                text: &format!("{} {text}", "\u{13000}".repeat(filler)),
            })
        };
        assert!(judge(MAX_CHARS - text.chars().count() - 1).is_some());
        assert!(judge(MAX_CHARS - 20).is_none());

        let mut left = 7;
        assert_eq!(first_chars("two words", &mut left), "two ");
        assert!(left == 0 && first_chars("more", &mut left).is_empty());
        let mut left = 3;
        assert_eq!(first_chars("two words", &mut left), "two");
    }

    #[test]
    fn a_percentage_begins_at_50_and_ends_at_100() {
        for (value, percent) in [
            (5, None),
            (-900, None),
            (6, Some(50)),
            (9, Some(75)),
            (12, Some(100)),
            (900, Some(100)),
        ] {
            assert_eq!(percent_between(value, [6, 12]), percent);
        }
    }

    #[test]
    fn the_bundled_words_are_clean() {
        let file: WordsFile = toml::from_str(BUNDLED_WORDS_TOML).expect("words");
        let mut seen = HashSet::new();
        for (at, list) in file.words.iter().enumerate() {
            assert!(list.weight != 0, "list {at}");
            assert!(list.terms.is_sorted(), "list {at}");
            for (place, term) in list.terms.iter().enumerate() {
                let is_plain = term.split(' ').all(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                });
                assert!(
                    is_plain && term.split(' ').count() <= 2,
                    "list {at}, term {place}"
                );
                assert!(seen.insert(term), "list {at}, term {place}");
            }
        }
        assert!(seen.len() > 150);
    }

    /// Words for who somebody is. None of them may weigh anything, for or against.
    const PEOPLE: [&str; 37] = [
        "arab",
        "asian",
        "bi",
        "bisexual",
        "black",
        "boy",
        "boys",
        "daughter",
        "ebony",
        "gay",
        "gays",
        "girl",
        "girls",
        "indian",
        "japanese",
        "kid",
        "kids",
        "latina",
        "lesbian",
        "lesbians",
        "lgbt",
        "lgbtq",
        "man",
        "men",
        "mom",
        "muslim",
        "queer",
        "russian",
        "student",
        "teen",
        "teens",
        "trans",
        "transgender",
        "woman",
        "women",
        "young",
        "youth",
    ];

    #[test]
    fn no_word_for_who_somebody_is_counts_for_a_finding() {
        for (at, person) in PEOPLE.into_iter().enumerate() {
            assert!(!WORDS.singles.contains_key(person), "word {at}");
        }
    }

    // Also not together with every word that weighs for a finding but is not strong, however often.
    #[test]
    fn words_for_who_somebody_is_and_weak_words_alone_are_never_a_finding() {
        let weak: Vec<&str> = WORDS
            .singles
            .iter()
            .filter(|(_, term)| term.weight > 0 && term.weight < WORDS.rules.strong_weight)
            .map(|(word, _)| word.as_str())
            .collect();
        assert!(weak.len() > 10);
        for (at, person) in PEOPLE.into_iter().enumerate() {
            let mut words = Vec::new();
            for other in PEOPLE {
                words.extend([person, other]);
            }
            for word in &weak {
                words.extend([*word, person, person, *word]);
            }
            let text = words.join(" ");
            assert!(text.chars().count() < MAX_CHARS, "word {at}");
            let page = PageText {
                title: person,
                headings: person,
                text: &text,
            };
            assert!(judge_page_text(&page).is_none(), "word {at}");
        }
    }

    #[test]
    fn a_verdict_is_a_kind_and_a_number() {
        let shown: Vec<_> = cases()
            .iter()
            .filter_map(Case::judge)
            .map(|verdict| format!("{verdict:?}"))
            .collect();
        assert!(shown.len() > 3);
        for (at, shown) in shown.iter().enumerate() {
            let number = shown
                .strip_prefix("TextVerdict { category: Adult, confidence: Confidence(")
                .and_then(|rest| rest.strip_suffix(") }"));
            assert!(number.is_some_and(|n| n.parse::<u8>().is_ok()), "case {at}");
        }
    }

    // The pages are too large to commit and have another licence. `make test/text-judge` gets them and runs this.
    #[test]
    #[ignore = "needs the pages that `make test/text-judge` downloads"]
    fn the_samples_are_judged_like_in_the_extension() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/text-judge");
        let read = |name: &str| std::fs::read(folder.join(name)).expect("run the target first");
        let verdicts: BTreeMap<String, [Option<u8>; 2]> =
            serde_json::from_slice(&read("verdicts.json")).expect("verdicts");
        assert!(verdicts.len() > 500);
        let stand_in = &cases()[0].text;
        let percent = |found: Option<TextVerdict>| found.map(|v| v.confidence.percent());
        let mut times = Vec::new();
        let mut kinds = HashSet::new();
        for (at, (name, expected)) in verdicts.iter().enumerate() {
            let page: Case =
                serde_json::from_slice(&read(&format!("pages/{name}"))).expect("a page");
            let start = Instant::now();
            let found = page.judge();
            if page.text.len() >= MAX_CHARS {
                times.push(start.elapsed());
            }
            let start: String = page.text.chars().take(MIXED_CHARS).collect();
            let mixed = judge_page_text(&PageText {
                title: &page.title,
                headings: stand_in,
                text: &start,
            });
            assert!([percent(found), percent(mixed)] == *expected, "page {at}");
            kinds.insert(percent(mixed));
        }
        assert!(kinds.len() > 20, "the mixed pages have to differ");
        times.sort_unstable();
        let at = |part: usize| times.get((times.len().max(1) - 1) * part / 100);
        println!(
            "Rust, for pages of {MAX_CHARS} characters and more: {:?}, {:?}",
            at(50),
            at(99)
        );
        assert!(at(50).is_some_and(|time| *time < Duration::from_millis(10)));
    }
}
