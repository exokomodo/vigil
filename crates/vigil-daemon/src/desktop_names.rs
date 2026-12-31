//! What the list of apps on a Linux desktop calls a program. People know "Firefox" and not `org.mozilla.firefox`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use vigil_core::{AppNames, app_id_text};

/// Far above what an entry with all its translations needs.
const MAX_ENTRY_BYTES: u64 = 256 * 1024;

/// A longer name would push the rest out of a title.
const MAX_NAME_CHARS: usize = 60;

/// The directories in which programs put their entries. `variable` reads the environment.
#[must_use]
pub fn data_dirs(variable: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let set = |name| variable(name).filter(|value| !value.is_empty());
    let own = set("XDG_DATA_HOME").or_else(|| Some(format!("{}/.local/share", set("HOME")?)));
    let shared = set("XDG_DATA_DIRS").unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
    let all = own.iter().map(String::as_str).chain(shared.split(':'));
    all.map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .collect()
}

/// The name of `app` in the entries below `data_dirs`. `None` if no entry is for it, or if it could be one of several
/// with different names.
#[must_use]
pub fn name_of(app: &str, data_dirs: &[PathBuf]) -> Option<String> {
    let mut entries: BTreeMap<String, Option<Entry>> = BTreeMap::new();
    for dir in data_dirs {
        for file in fs::read_dir(dir.join("applications")).into_iter().flatten() {
            let Some(path) = file.ok().map(|file| file.path()) else {
                continue;
            };
            let stem = path.file_name().and_then(|name| name.to_str());
            if let Some(stem) = stem.and_then(|name| name.strip_suffix(".desktop")) {
                // One in an earlier directory replaces it, also if that one hides it.
                entries
                    .entry(stem.to_owned())
                    .or_insert_with(|| Entry::read(&path));
            }
        }
    }
    let is_app = |name: &str| {
        let id = app_id_text(name);
        id.eq_ignore_ascii_case(app) || AppNames::LinuxProcesses.means(name, app)
    };
    let known = || {
        let all = entries.iter();
        all.filter_map(|(stem, entry)| Some((stem.as_str(), entry.as_ref()?)))
    };
    let by_id = known().filter(|(stem, _)| is_app(stem));
    let by_program = known().filter(|(_, entry)| {
        let names = [&entry.window_class, &entry.program];
        entry.is_listed && names.into_iter().flatten().any(|name| is_app(name))
    });
    only_name(by_id.map(|(_, entry)| entry))
        .or_else(|| only_name(by_program.map(|(_, entry)| entry)))
}

/// The name that all of `entries` have, if there is one.
fn only_name<'a>(mut entries: impl Iterator<Item = &'a Entry>) -> Option<String> {
    let first = &entries.next()?.name;
    entries
        .all(|entry| entry.name == *first)
        .then(|| first.clone())
}

/// An entry in the list of apps.
#[derive(Debug, Default)]
struct Entry {
    name: String,
    window_class: Option<String>,
    /// The program that it starts, if it starts nothing but that.
    program: Option<String>,
    is_listed: bool,
}

impl Entry {
    /// `None` if there is no name to show in the file.
    fn read(path: &Path) -> Option<Self> {
        // Opening anything else, such as a pipe, could wait for ever.
        if !fs::metadata(path).ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        let file = fs::File::open(path).ok()?;
        file.take(MAX_ENTRY_BYTES).read_to_string(&mut text).ok()?;
        Self::parse(&text)
    }

    fn parse(text: &str) -> Option<Self> {
        let lines = text.lines().map(str::trim);
        let group = lines.skip_while(|line| *line != "[Desktop Entry]").skip(1);
        let mut entry = Self {
            is_listed: true,
            ..Self::default()
        };
        for line in group.take_while(|line| !line.starts_with('[')) {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "Name" => value.clone_into(&mut entry.name),
                "StartupWMClass" => entry.window_class = Some(value.to_owned()),
                "Exec" => entry.program = only_program(value),
                "NoDisplay" => entry.is_listed = value != "true",
                "Type" if value != "Application" => return None,
                "Hidden" if value == "true" => return None,
                _ => {}
            }
        }
        let is_fit = !entry.name.is_empty()
            && entry.name.chars().count() <= MAX_NAME_CHARS
            && !entry.name.contains(char::is_control);
        is_fit.then_some(entry)
    }
}

/// The program in the command `exec`, if everything after it stands for files to open. With other words after it, as in
/// `python3 game.py`, many programs could have that name.
fn only_program(exec: &str) -> Option<String> {
    let (program, rest) = match exec.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?,
        None => exec.split_once(' ').unwrap_or((exec, "")),
    };
    let is_alone = rest.split_whitespace().all(|word| word.starts_with('%'));
    let name = Path::new(program).file_name()?.to_str()?;
    is_alone.then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two directories with these entries. The first one is that of the user.
    fn dirs(own: &[(&str, &str)], shared: &[(&str, &str)]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let root = tempfile::tempdir().expect("tempdir");
        let dirs = [("own", own), ("shared", shared)].map(|(name, entries)| {
            let dir = root.path().join(name);
            fs::create_dir_all(dir.join("applications")).expect("directory");
            for (file, lines) in entries {
                let text = format!(
                    "# a comment\n[Desktop Entry]\n{lines}\n[Desktop Action new]\nName=Other\n"
                );
                fs::write(dir.join("applications").join(file), text).expect("entry");
            }
            dir
        });
        (root, dirs.to_vec())
    }

    #[test]
    fn an_app_has_the_name_of_its_entry_by_file_window_or_program() {
        let (_root, dirs) = dirs(
            &[],
            &[
                (
                    "org.mozilla.firefox.desktop",
                    "Type=Application\nName[de]=Feuerfuchs\nName = Firefox\nExec=flatpak run org.mozilla.firefox %u",
                ),
                (
                    "org.gnome.Calculator.desktop",
                    "Name=Calculator\nExec=gnome-calculator",
                ),
                (
                    "game.desktop",
                    "Name=A Game\nExec=\"/opt/a game/start-game\" %U\nStartupWMClass=Game Window",
                ),
            ],
        );
        for (app, name) in [
            ("org.mozilla.firefox", Some("Firefox")),
            ("org.gnome.calculator", Some("Calculator")),
            ("gnome-calculator", Some("Calculator")),
            // Linux keeps only this of the name of the process.
            ("gnome-calculato", Some("Calculator")),
            ("Game_Window", Some("A Game")),
            ("start-game", Some("A Game")),
            ("flatpak", None),
            ("firefox", None),
            ("gnome", None),
        ] {
            assert_eq!(name_of(app, &dirs).as_deref(), name, "{app}");
        }
        assert_eq!(name_of("game", &[PathBuf::from("/nonexistent")]), None);
    }

    #[test]
    fn a_program_that_could_be_several_apps_keeps_its_own_name() {
        let (_root, dirs) = dirs(
            &[],
            &[
                ("a.desktop", "Name=Chess\nExec=python3 /opt/chess.py"),
                ("b.desktop", "Name=Mail\nExec=suite %U"),
                ("c.desktop", "Name=Calendar\nExec=suite"),
                ("d.desktop", "Name=Player\nExec=player %f"),
                (
                    "e.desktop",
                    "Name=Player for links\nExec=player %u\nNoDisplay=true",
                ),
            ],
        );
        assert_eq!(name_of("python3", &dirs), None);
        assert_eq!(name_of("suite", &dirs), None);
        assert_eq!(name_of("player", &dirs).as_deref(), Some("Player"));
    }

    #[test]
    fn an_entry_of_the_user_comes_first_and_one_without_a_fit_name_does_not_count() {
        let long = format!("Name={}", "a".repeat(MAX_NAME_CHARS + 1));
        let (_root, dirs) = dirs(
            &[
                ("a.desktop", "Name=Mine"),
                ("b.desktop", "Name=Gone\nHidden=true"),
            ],
            &[
                ("a.desktop", "Name=Theirs"),
                ("b.desktop", "Name=Shared"),
                ("c.desktop", "Name="),
                ("d.desktop", "Name=Two\u{7}Words"),
                ("e.desktop", &long),
                ("f.desktop", "Type=Link\nName=A page"),
                ("g.desktop", "Exec=g"),
            ],
        );
        assert_eq!(name_of("a", &dirs).as_deref(), Some("Mine"));
        for app in ["b", "c", "d", "e", "f", "g"] {
            assert_eq!(name_of(app, &dirs), None, "{app}");
        }
    }

    #[test]
    fn the_directories_are_those_of_the_session_or_the_usual_ones() {
        let dirs = |set: &[(&str, &str)]| {
            let read = |name: &str| {
                let found = set.iter().find(|(key, _)| *key == name);
                found.map(|(_, value)| (*value).to_owned())
            };
            data_dirs(read)
        };
        let usual = ["/home/sam/.local/share", "/usr/local/share", "/usr/share"];
        assert_eq!(dirs(&[("HOME", "/home/sam")]), usual.map(PathBuf::from));
        let set = [
            ("HOME", "/home/sam"),
            ("XDG_DATA_HOME", "/data"),
            ("XDG_DATA_DIRS", "/a:relative::/b"),
        ];
        assert_eq!(dirs(&set), ["/data", "/a", "/b"].map(PathBuf::from));
    }
}
