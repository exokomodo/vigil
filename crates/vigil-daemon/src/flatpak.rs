//! Which Flatpak app a process belongs to.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use vigil_core::AppId;

/// The ID of the Flatpak app that a process belongs to, by its directory in `/proc`. Flatpak starts each app in a systemd
/// scope that has the ID in its name.
#[must_use]
pub fn app_of_process(process: &Path) -> Option<AppId> {
    let cgroup = read_text(&process.join("cgroup"))?;
    let id = cgroup.lines().find_map(|line| {
        let scope = line.rsplit('/').next()?.strip_prefix("app-flatpak-")?;
        Some(scope.strip_suffix(".scope")?.rsplit_once('-')?.0)
    })?;
    AppId::try_from(id.replace(r"\x2d", "-")).ok()
}

/// The name and the Flatpak app of the process of `account` that sees itself as `pid`.
///
/// A Flatpak app has process numbers of its own. Several can have a process with the same one, and then
/// `window_class` has to name one of them. `None` if it does not.
#[must_use]
pub fn app_that_sees_itself_as(
    proc_dir: &Path,
    pid: u32,
    account: u32,
    window_class: Option<&AppId>,
) -> Option<(String, AppId)> {
    let mut found: BTreeMap<String, String> = fs::read_dir(proc_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|process| fs::metadata(process).is_ok_and(|of| of.uid() == account))
        .filter(|process| {
            read_text(&process.join("status")).is_some_and(|text| inner_pid(&text) == Some(pid))
        })
        .filter_map(|process| {
            let name = read_text(&process.join("comm"))?;
            Some((app_of_process(&process)?.into(), name.trim_end().to_owned()))
        })
        .collect();
    if found.len() > 1 {
        let class = window_class?;
        found.retain(|app, _| names(class, app));
    }
    let (app, name) = found.pop_first()?;
    let app = AppId::try_from(app).ok()?;
    found.is_empty().then_some((name, app))
}

/// The text of a file in `/proc`. Linux can cut the name of a process inside a character, and then its bytes are not all
/// text. Those are replaced.
fn read_text(file: &Path) -> Option<String> {
    let bytes = fs::read(file).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The number that a process with numbers of its own sees, from `/proc/<pid>/status`.
fn inner_pid(status: &str) -> Option<u32> {
    let ids = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
    ids.split_whitespace().skip(1).last()?.parse().ok()
}

/// Whether a window class is the ID of an app, or the last part of it.
fn names(class: &AppId, id: &str) -> bool {
    let short = id.rsplit('.').next().unwrap_or(id);
    [id, short]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(class.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/proc` with kernel thread 2, a browser, and three Flatpak apps that each see themselves as 2 or 7.
    fn proc_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (pid, comm, inner, scope) in [
            ("2", "kthreadd", "", ""),
            ("900", "firefox", "", "app-firefox-900.scope"),
            (
                "1200",
                "freetube",
                "\t2",
                "app-flatpak-io.freetubeapp.FreeTube-1190.scope",
            ),
            (
                "1300",
                "dev.geopjr.Tuba",
                "\t2",
                "app-flatpak-dev.geopjr.Tuba-1290.scope",
            ),
            (
                "1400",
                "jellyfinmediapl",
                "\t7",
                r"app-flatpak-com.github.iwalton3.jellyfin\x2dmedia\x2dplayer-1390.scope",
            ),
        ] {
            let process = dir.path().join(pid);
            fs::create_dir(&process).expect("process");
            let user = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
            for (file, text) in [
                ("comm", format!("{comm}\n")),
                ("status", format!("Name:\t{comm}\nNSpid:\t{pid}{inner}\n")),
                ("cgroup", format!("{user}/{scope}\n")),
            ] {
                fs::write(process.join(file), text).expect("file");
            }
        }
        dir
    }

    #[test]
    fn the_scope_of_a_process_says_which_flatpak_app_it_belongs_to() {
        let dir = proc_dir();
        let app = |pid: &str| app_of_process(&dir.path().join(pid)).map(String::from);
        assert_eq!(app("1200").as_deref(), Some("io.freetubeapp.FreeTube"));
        assert_eq!(
            app("1400").as_deref(),
            Some("com.github.iwalton3.jellyfin-media-player")
        );
        for other in ["2", "900", "55"] {
            assert_eq!(app(other), None, "{other}");
        }
    }

    #[test]
    fn a_flatpak_app_is_found_by_the_number_that_it_sees_or_not_at_all() {
        let dir = proc_dir();
        let account = fs::metadata(dir.path()).expect("directory").uid();
        let app = |pid, account, class: Option<&str>| {
            let class = class.map(|class| AppId::try_from(class.to_owned()).expect("class"));
            app_that_sees_itself_as(dir.path(), pid, account, class.as_ref())
                .map(|(name, app)| (name, String::from(app)))
        };
        let found = |name: &str, app: &str| Some((name.to_owned(), app.to_owned()));
        let jellyfin = "com.github.iwalton3.jellyfin-media-player";
        assert_eq!(app(7, account, None), found("jellyfinmediapl", jellyfin));
        let freetube = found("freetube", "io.freetubeapp.FreeTube");
        assert_eq!(app(2, account, Some("FreeTube")), freetube);
        let tuba = found("dev.geopjr.Tuba", "dev.geopjr.Tuba");
        assert_eq!(app(2, account, Some("dev.geopjr.Tuba")), tuba);

        assert_eq!(app(2, account, None), None, "two apps see this number");
        assert_eq!(app(2, account, Some("Other")), None);
        assert_eq!(app(55, account, None), None);
        assert_eq!(app(900, account, None), None, "not a number inside an app");
        assert_eq!(app(7, account + 1, None), None, "of another account");
    }

    #[test]
    fn a_flatpak_app_is_found_if_its_name_is_cut_inside_a_character() {
        let dir = proc_dir();
        let account = fs::metadata(dir.path()).expect("directory").uid();
        let process = dir.path().join("1400");
        // `калькулятор` after 15 bytes.
        let name = &"калькулятор".as_bytes()[..15];
        let status = [b"Name:\t", name, b"\nNSpid:\t1400\t7\n"].concat();
        fs::write(process.join("comm"), [name, b"\n"].concat()).expect("comm");
        fs::write(process.join("status"), status).expect("status");
        let (name, app) = app_that_sees_itself_as(dir.path(), 7, account, None).expect("found");
        assert_eq!(name, "калькул\u{fffd}");
        assert_eq!(app.as_str(), "com.github.iwalton3.jellyfin-media-player");
    }
}
