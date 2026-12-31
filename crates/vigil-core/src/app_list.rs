//! The bundled list of common apps on Linux and on a Mac and their categories, `data/app-list.toml`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

use crate::process_names::kept_by_linux;
use crate::usage::AppCategory;

#[derive(Deserialize)]
struct AppList {
    categories: BTreeMap<AppCategory, Vec<String>>,
}

static APPS: LazyLock<BTreeMap<String, AppCategory>> = LazyLock::new(|| {
    let list: AppList = toml::from_str(include_str!("../../../data/app-list.toml"))
        .expect("bundled data/app-list.toml must be valid");
    list.categories
        .into_iter()
        .flat_map(|(category, names)| names.into_iter().map(move |name| (name, category)))
        .flat_map(|(name, category)| {
            let cut = cut_process_name(&name).map(|cut| (cut, category));
            cut.into_iter().chain([(name, category)])
        })
        .collect()
});

/// What Linux keeps of a listed process name. `None` if it keeps all of it, or if `name` is a package ID: one maker's
/// apps often begin alike, so what is left of an ID can be an app of another kind.
fn cut_process_name(name: &str) -> Option<String> {
    kept_by_linux(name).filter(|_| !name.contains('.'))
}

/// The category of a lowercase app ID in the bundled list, or `None` if the list does not know it. The
/// whole ID has to match, or what Linux keeps of a long process name.
#[must_use]
pub fn listed_category(app_norm: &str) -> Option<AppCategory> {
    APPS.get(app_norm).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::AppId;
    use crate::usage_collect::categorize_app;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WholeFile {
        schema_version: u32,
        license: String,
        categories: BTreeMap<AppCategory, Vec<String>>,
    }

    fn file() -> WholeFile {
        toml::from_str(include_str!("../../../data/app-list.toml")).expect("list")
    }

    #[test]
    fn the_file_sorts_apps_under_its_licence() {
        let file = file();
        assert_eq!(file.schema_version, 1);
        assert_eq!(file.license, "CC0-1.0");
        assert_eq!(
            file.categories.keys().copied().collect::<Vec<_>>(),
            [
                AppCategory::Social,
                AppCategory::Messaging,
                AppCategory::Video
            ]
        );
    }

    #[test]
    fn every_name_is_a_lowercase_app_id_and_no_earlier_rule_takes_it() {
        for (category, names) in file().categories {
            assert!(!names.is_empty(), "{category:?}");
            for name in names {
                assert_eq!(name, name.to_ascii_lowercase());
                let app = AppId::try_from(name.clone()).expect("app id");
                assert_eq!(categorize_app(&app), (category, false), "{name}");
            }
        }
    }

    #[test]
    fn no_name_is_listed_twice_also_when_it_is_cut() {
        let mut seen = BTreeMap::new();
        for (category, names) in file().categories {
            for name in names {
                let cut = cut_process_name(&name).unwrap_or_else(|| name.clone());
                if let Some((other, other_category)) = seen.insert(cut, (name.clone(), category)) {
                    assert_ne!(other, name);
                    assert_eq!(other_category, category, "{other} and {name}");
                }
            }
        }
    }

    #[test]
    fn names_match_whole_or_as_linux_cuts_them() {
        for (name, category) in [
            ("vlc", Some(AppCategory::Video)),
            ("org.videolan.vlc", Some(AppCategory::Video)),
            ("jellyfinmediaplayer", Some(AppCategory::Video)),
            ("jellyfinmediapl", Some(AppCategory::Video)),
            ("dev.geopjr.tuba", Some(AppCategory::Social)),
            ("jellyfinmedia", None),
            ("vlc-helper", None),
            ("dragonfly", None),
            // A tool for dragging files has this name too.
            ("dragon", None),
            // Other apps of the same makers: train times and music.
            ("de.schmidhuberj", None),
            ("de.schmidhuberj.diebahn", None),
            ("org.tordini.fla", None),
            ("", None),
        ] {
            assert_eq!(listed_category(name), category, "{name}");
        }
    }
}
