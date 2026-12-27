//! `vigilctl compare-lists`: how a list from somebody else, such as the server, differs from one that the moderator made.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use vigil_core::{Blocklist, BlocklistRef, blocked_help_site};

use crate::policy_changes;

/// A category in which more than one site in this many differs gets a warning. The page for renewing rules uses the
/// same measure.
const NOTABLE_SHARE: usize = 10;

#[derive(Debug, clap::Args)]
pub struct CompareLists {
    /// The list to check, such as the one saved from the page `/lists` of the server.
    #[arg(long)]
    list: PathBuf,

    /// A list that you made yourself, for example with `fetch-lists`.
    #[arg(long)]
    own: PathBuf,

    /// Rules, signed or not. The comparison is refused if they name another list than `--list`.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Name up to this many of the sites that differ, for each category. The names can be explicit.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(..=1000))]
    examples: u16,
}

pub fn run(args: &CompareLists) -> Result<(), String> {
    let (list, own) = (read(&args.list)?, read(&args.own)?);
    let digest = list.view().payload_sha256_hex();
    if let Some(path) = &args.policy {
        let policy = policy_changes::read(path)?.policy;
        let named = policy.categories.list_bundle_sha256.as_deref();
        let Some(named) = named else {
            return Err("these rules name no list of sites for their categories".to_owned());
        };
        if list.view().verify_expected_sha256(named).is_err() {
            return Err(format!(
                "these rules name another list. Compare the one with the digest they name. The digest of {} is {digest}",
                args.list.display()
            ));
        }
    }
    println!("The digest of the list is {digest}");
    print!(
        "{}",
        describe(&list.view(), &own.view(), usize::from(args.examples))
    );
    Ok(())
}

/// The names in the list get printed, so a file with anything but names is refused.
fn read(path: &Path) -> Result<Blocklist, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let list = Blocklist::parse(bytes)
        .map_err(|e| format!("{} is not an intact list: {e}", path.display()))?;
    list.view()
        .check_names()
        .map_err(|e| format!("{} is not a list of sites: {e}", path.display()))?;
    Ok(list)
}

/// The sites in one category that only one of two lists blocks.
#[derive(Default)]
struct OneSided {
    count: usize,
    of: usize,
    examples: Vec<String>,
}

impl OneSided {
    const fn is_notable(&self) -> bool {
        self.count * NOTABLE_SHARE > self.of
    }
}

/// The entries of `list` that `other` does not block, for each category of `list`.
fn one_sided<'a>(
    list: &BlocklistRef<'a>,
    other: &BlocklistRef<'_>,
    examples: usize,
) -> BTreeMap<&'a str, OneSided> {
    let counts = list.entries_missing_in(other).into_iter();
    let counts = counts.zip(list.entries_per_category());
    let sides = counts.zip(list.examples_missing_in(other, examples));
    let sides = sides.map(|((count, of), examples)| OneSided {
        count,
        of,
        examples,
    });
    list.categories().iter().copied().zip(sides).collect()
}

/// The comparison as text to print.
fn describe(list: &BlocklistRef<'_>, own: &BlocklistRef<'_>, examples: usize) -> String {
    let mut all_lacking = one_sided(own, list, examples);
    let mut all_extra = one_sided(list, own, examples);
    let categories: BTreeSet<_> = [list.categories(), own.categories()]
        .concat()
        .into_iter()
        .collect();

    let mut text = String::new();
    let mut is_notable = false;
    let mut differs = false;
    for category in categories {
        let (lacking, extra) = (
            all_lacking.remove(category).unwrap_or_default(),
            all_extra.remove(category).unwrap_or_default(),
        );
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{category}:");
        for (side, what) in [
            (&lacking, "sites of your list are not blocked by the other"),
            (&extra, "sites of the other list are not blocked by yours"),
        ] {
            let mark = if side.is_notable() { "  WARNING" } else { "" };
            is_notable |= side.is_notable();
            differs |= side.count > 0;
            let _ = writeln!(text, "  {} of {} {what}{mark}", side.count, side.of);
            for site in &side.examples {
                let _ = writeln!(text, "    {site}");
            }
        }
    }
    if let Some(site) = blocked_help_site(list) {
        let _ = writeln!(
            text,
            "WARNING: the list blocks {site}, which is a place to get help"
        );
    }
    text.push_str(if is_notable {
        "WARNING: in a category that is marked, more than a tenth of the sites differ. Find out why before you sign \
         rules with this list. It can be that one list is much older, or was made from other sources\n"
    } else if differs {
        "No category differs by more than a tenth. Small differences are normal, because the sources change every day\n"
    } else {
        "Both lists block the same sites\n"
    });
    if differs && examples == 0 {
        text.push_str(
            "To see some of the sites that differ, add --examples 10. Their names can be explicit\n",
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use vigil_core::BlocklistBuilder;

    use super::*;

    fn list(rules: &[(&str, &str)]) -> Blocklist {
        let mut builder = BlocklistBuilder::new();
        for (site, category) in rules {
            builder.add_rule(site, category).expect("rule");
        }
        Blocklist::parse(builder.build().expect("build")).expect("parse")
    }

    #[test]
    fn a_small_difference_is_normal_and_a_large_one_a_warning_in_either_direction() {
        let sites: Vec<String> = (0..20).map(|n| format!("bets{n}.test")).collect();
        let rules: Vec<_> = sites
            .iter()
            .map(|site| (site.as_str(), "gambling"))
            .collect();
        let full = list(&rules);
        let compare = |list: &Blocklist, own: &Blocklist| describe(&list.view(), &own.view(), 0);

        let same = compare(&full, &full);
        assert!(same.contains("0 of 20 sites of your list are not blocked"));
        assert!(same.ends_with("Both lists block the same sites\n"));

        // Two of twenty are not more than a tenth, and three are.
        let normal = compare(&list(&rules[2..]), &full);
        assert!(normal.contains("  2 of 20 sites of your list are not blocked by the other\n"));
        assert!(normal.contains("Small differences are normal") && !normal.contains("WARNING"));
        assert!(normal.contains("add --examples") && !normal.contains("bets0.test"));
        let lacking = compare(&list(&rules[3..]), &full);
        assert!(
            lacking.contains("3 of 20 sites of your list are not blocked by the other  WARNING")
        );
        let extra = compare(&full, &list(&rules[3..]));
        assert!(
            extra.contains("3 of 20 sites of the other list are not blocked by yours  WARNING")
        );
        assert!(!extra.contains("Small differences"));
    }

    #[test]
    fn a_category_that_only_one_list_has_and_a_blocked_help_site_are_warnings() {
        let own = list(&[("bets.test", "gambling"), ("adult.test", "adult")]);
        let other = list(&[("*.bets.test", "gambling"), ("988lifeline.org", "gambling")]);
        let text = describe(&other.view(), &own.view(), 5);
        assert!(text.contains(
            "adult:\n  1 of 1 sites of your list are not blocked by the other  WARNING\n    adult.test\n  \
             0 of 0 sites of the other list"
        ));
        assert!(text.contains("the list blocks 988lifeline.org"));
        assert!(!text.contains("add --examples"));
    }
}
