//! The learning week: what stays blocked in it, what is noted, who can read that, and that it goes nowhere else.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ALLY, T0, UPTIME, USER, World};
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use vigil_core::{
    Blocklist, BlocklistBuilder, CATEGORY_KNOWN_SITE, GrantScope, PageHost, PolicyBundle,
    SafeSearchLevel, StarterProfileKind, TYPE_A, UnlistedSites, UnlistedSitesMode, build_query,
    build_starter_policy,
};
use vigil_daemon::DaemonAgent;
use vigil_daemon::extension_watch::{BrowserLinks, ExtensionLook};
use vigil_daemon::learning::{LearningAnswer, LearningGap, LearningWeek, offer_learning};

const END: u64 = T0 + 7 * 86_400;
const PAGE: &str = "small-club.org";
const LOOKUP: &str = "sync.some-program.net";
/// What must not be found outside of the notes.
const TRACES: [&str; 2] = ["small-club", "some-program"];

fn upload(world: &World, name: &str, category: &str) -> String {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule(name, category).expect("rule");
    let bytes = builder.build().expect("build");
    let list = Blocklist::parse(bytes.clone()).expect("parse");
    let digest = list.view().payload_sha256_hex();
    let stored = world
        .state
        .db
        .in_transaction(|tx| tx.insert_category_list(USER, &digest, (&bytes, 1), ALLY, T0));
    assert!(stored.expect("store"));
    digest
}

fn policy(world: &World) -> PolicyBundle {
    let mut policy = build_starter_policy(StarterProfileKind::Standard, "pol", USER, None, T0, 60);
    policy.categories.deny = vec!["adult".to_owned()];
    policy.categories.list_bundle_sha256 = Some(upload(world, "adult.test", "adult"));
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy.safesearch.google = SafeSearchLevel::Strict;
    policy.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: upload(world, "known.test", CATEGORY_KNOWN_SITE),
        starts_at: Some(END),
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    policy
}

async fn learning(world: &World, state: &Path) -> DaemonAgent {
    world.store_policy(&policy(world), &world.moderator);
    world.enroll(state).await
}

async fn ask(agent: &DaemonAgent, name: &str) -> Vec<u8> {
    let query = build_query(7, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    answer.expect("answer")
}

async fn opens(agent: &DaemonAgent, name: &str) -> bool {
    ask(agent, name).await[3] % 16 == 0
}

/// Processes of a computer on which `browsers` run.
fn processes(dir: &Path, browsers: &[&str]) -> ExtensionLook {
    for (pid, name) in (1..).zip([&["init"], browsers].concat()) {
        let dir = dir.join(pid.to_string());
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("stat"), format!("{pid} ({name}) S 1 1")).expect("write");
    }
    ExtensionLook::take(dir, &BrowserLinks::default())
}

fn look_at(agent: &DaemonAgent, look: &ExtensionLook, secs: u64) {
    agent.save_learning_notes(Some(look), Some(UPTIME + secs), T0 + secs, UPTIME + secs);
}

fn week(agent: &DaemonAgent) -> LearningWeek {
    let answer = agent.dns_proxy().learning_answer(true);
    answer.week().expect("a week")
}

fn named(week: &LearningWeek) -> Vec<&str> {
    week.named().map(|name| name.allow.as_str()).collect()
}

#[tokio::test]
async fn bad_sites_stay_blocked_and_what_would_be_blocked_is_noted() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let agent = learning(&world, tmp.path()).await;
    for (name, open) in [
        ("adult.test", false),
        ("denied.test", false),
        ("known.test", true),
        ("988lifeline.org", true),
        (LOOKUP, true),
    ] {
        assert_eq!(opens(&agent, name).await, open, "{name}");
        let expected = if open {
            PageHost::Site
        } else {
            PageHost::Denied
        };
        // Whether the page of a program's name opens is not asked, so that it stays a lookup.
        if name != LOOKUP {
            let page = agent.dns_proxy().page_host(name);
            assert_eq!(page, Some(expected), "{name}");
        }
    }
    let search = ask(&agent, "www.google.com").await;
    let answer = search.windows(15).any(|part| part == b"forcesafesearch");
    assert!(answer, "SafeSearch stays on");
    assert_eq!(agent.dns_proxy().page_host(PAGE), Some(PageHost::Site));

    let week = week(&agent);
    let private = named(&week);
    assert!(
        private.iter().all(|name| !name.contains("adult")
            && !name.contains("denied")
            && !name.contains("known")
            && !name.contains("988")),
        "{private:?}"
    );
    assert_eq!(week.sites.len(), 1);
    assert_eq!(week.sites[0].allow, format!("*.{PAGE}"));
}

#[tokio::test]
async fn without_the_list_bad_sites_stay_blocked_and_the_week_is_incomplete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let mut rules = policy(&world);
    // The server has no list with this digest.
    rules.unlisted_sites.as_mut().expect("section").list_sha256 = "a".repeat(64);
    world.store_policy(&rules, &world.moderator);
    let agent = world.enroll(tmp.path()).await;
    assert_eq!(week(&agent).incomplete, []);
    assert!(opens(&agent, LOOKUP).await);
    assert!(!opens(&agent, "adult.test").await);
    assert!(!opens(&agent, "denied.test").await);
    let search = ask(&agent, "www.google.com").await;
    assert!(search.windows(15).any(|part| part == b"forcesafesearch"));
    assert_eq!(agent.dns_proxy().page_host(PAGE), Some(PageHost::Site));
    let week = week(&agent);
    assert_eq!(named(&week), Vec::<&str>::new(), "nobody can tell");
    assert_eq!(week.incomplete, [LearningGap::ListMissing]);
    assert!(week.render().contains("not known"));
}

#[tokio::test]
async fn the_week_ends_on_time_after_a_restart_and_with_a_wrong_clock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let agent = learning(&world, tmp.path()).await;
    let look = processes(&tmp.path().join("proc"), &[]);
    let length = END - T0;
    look_at(&agent, &look, length - 30);
    assert!(opens(&agent, LOOKUP).await);
    // No heartbeat is needed for it.
    look_at(&agent, &look, length + 30);
    assert!(!opens(&agent, LOOKUP).await);
    assert_eq!(agent.dns_proxy().page_host(PAGE), Some(PageHost::NotListed));
    assert_eq!(week(&agent).ends_in_secs, 0);
    assert_eq!(week(&agent).names.len(), 1, "they are needed now");
    drop(agent);

    let agent = world.restart(tmp.path(), END + 60).await.expect("restart");
    assert!(!opens(&agent, LOOKUP).await);
    drop(agent);

    let other = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(other.path()).await;
    assert!(opens(&agent, LOOKUP).await);
    // The wall clock jumps ahead by a day while a minute passes.
    agent.save_learning_notes(Some(&look), None, T0 + 86_400, UPTIME + 60);
    assert!(!opens(&agent, LOOKUP).await);
    assert!(
        week(&agent)
            .incomplete
            .contains(&LearningGap::ClockNotTrusted)
    );
}

#[tokio::test]
async fn a_week_with_a_browser_without_the_extension_is_incomplete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let agent = learning(&world, &tmp.path().join("state")).await;
    let none = processes(&tmp.path().join("no-browser"), &[]);
    for i in 0..30 {
        look_at(&agent, &none, i);
    }
    assert_eq!(week(&agent).incomplete, []);
    let alone = processes(&tmp.path().join("browser"), &["firefox"]);
    for i in 30..60 {
        look_at(&agent, &alone, i);
    }
    // It stays so when the browser is closed.
    look_at(&agent, &none, 60);
    let week = week(&agent);
    assert_eq!(week.incomplete, [LearningGap::ExtensionOff]);
    assert!(week.render().contains("opened: not known"));
}

#[tokio::test]
async fn a_pause_makes_the_week_incomplete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let mut agent = learning(&world, &tmp.path().join("state")).await;
    let id = agent.device_id().to_owned();
    world.grant(&id, "grt_pause", GrantScope::PauseFiltering);
    let now = world.clock.advance(60);
    agent.send_heartbeat(UPTIME + 60, now).await.expect("beat");
    let none = processes(&tmp.path().join("proc"), &[]);
    look_at(&agent, &none, 60);
    assert_eq!(week(&agent).incomplete, [LearningGap::Paused]);
}

/// Collects the whole log.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn assert_no_trace(what: &str, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for trace in TRACES {
        assert!(!text.contains(trace), "{trace} is in {what}");
    }
}

fn files_below(dir: &Path) -> Vec<std::path::PathBuf> {
    let entries = fs::read_dir(dir).expect("dir").map(|e| e.expect("entry"));
    entries
        .flat_map(|entry| {
            if entry.file_type().expect("type").is_dir() {
                files_below(&entry.path())
            } else {
                vec![entry.path()]
            }
        })
        .collect()
}

#[tokio::test]
async fn no_name_leaves_the_file_of_the_notes() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let tmp = tempfile::tempdir().expect("tempdir");
    let (server, state) = (tmp.path().join("server"), tmp.path().join("state"));
    fs::create_dir(&server).expect("mkdir");
    let world = World::on_disk(&server.join("vigil.db"), &server.join("keys")).await;
    let mut agent = learning(&world, &state).await;
    let none = processes(&tmp.path().join("proc"), &[]);
    let use_both = async |agent: &DaemonAgent| {
        assert!(opens(agent, LOOKUP).await);
        assert_eq!(agent.dns_proxy().page_host(PAGE), Some(PageHost::Site));
    };
    use_both(&agent).await;
    look_at(&agent, &none, 30);
    let now = world.clock.advance(60);
    agent.send_heartbeat(UPTIME + 60, now).await.expect("beat");
    agent.checkpoint();
    agent.stop();
    drop(agent);

    let notes = state.join("learning-week.json");
    let mut damaged = fs::read(&notes).expect("the notes");
    let text = String::from_utf8_lossy(&damaged).into_owned();
    assert!(TRACES.iter().all(|trace| text.contains(trace)), "{text}");
    let mode = fs::metadata(&notes).expect("metadata").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let state_mode = fs::metadata(&state).expect("metadata").permissions();
    assert_eq!(state_mode.mode() & 0o777, 0o700);

    let mut agent = world.restart(&state, T0 + 90).await.expect("restart");
    assert_eq!(week(&agent).named().count(), 2);
    use_both(&agent).await;
    world.clock.advance(60);
    agent.send_heartbeat(60, T0 + 120).await.expect("beat");
    agent.stop();
    drop(agent);

    // Damage that a parser would quote.
    let place = text.find("small-club").expect("the site") - 3;
    damaged[place] = b' ';
    fs::write(&notes, damaged).expect("write");
    let agent = world.restart(&state, T0 + 150).await.expect("restart");
    assert_eq!(week(&agent).incomplete, [LearningGap::NotesMissing]);
    drop(agent);

    let log = log.0.lock().expect("log").clone();
    let text = String::from_utf8_lossy(&log);
    assert!(text.contains("are damaged"), "the log is collected");
    assert_no_trace("the log", &log);
    let files = files_below(tmp.path());
    assert!(files.len() > 4, "{files:?}");
    for file in files.iter().filter(|file| **file != notes) {
        assert_no_trace(&file.display().to_string(), &fs::read(file).expect("read"));
    }
}

#[tokio::test]
async fn a_release_deletes_the_notes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let mut agent = learning(&world, tmp.path()).await;
    assert!(opens(&agent, LOOKUP).await);
    let notes = tmp.path().join("learning-week.json");
    assert!(notes.exists());
    let id = agent.device_id().to_owned();
    world.release(&id);
    let now = world.clock.advance(60);
    agent.send_heartbeat(UPTIME + 60, now).await.expect("beat");
    assert!(agent.is_released());
    assert!(!notes.exists());
    assert_eq!(
        agent.dns_proxy().learning_answer(true),
        LearningAnswer::NoWeek
    );
}

async fn learning_week(socket: &Path, options: &[&str], input: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
        .args(["learning-week", "--socket"])
        .arg(socket)
        .args(options)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run vigil-daemon");
    let mut stdin = command.stdin.take().expect("standard input");
    // It ends without reading if it does not ask.
    let _ = stdin.write_all(input.as_bytes()).await;
    drop(stdin);
    command.wait_with_output().await.expect("output")
}

async fn wait_for(socket: &Path) {
    for _ in 0..200 {
        if socket.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no socket");
}

#[tokio::test]
async fn only_the_named_account_sees_the_notes_and_chooses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let agent = learning(&world, &tmp.path().join("state")).await;
    for page in [PAGE, "paypal.com"] {
        let answer = agent.dns_proxy().page_host(page);
        assert_eq!(answer, Some(PageHost::Site));
    }
    let me = fs::metadata(tmp.path()).expect("metadata").uid();
    let (mine, other) = (tmp.path().join("mine"), tmp.path().join("other"));
    let offer = |path: &Path, account: &str| {
        let proxy = agent.dns_proxy();
        tokio::spawn(offer_learning(path.to_owned(), account.to_owned(), proxy))
    };
    let _tasks = [offer(&mine, &me.to_string()), offer(&other, "nobody")];
    wait_for(&mine).await;
    wait_for(&other).await;
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("text");

    let shown = text(&learning_week(&mine, &[], "").await.stdout);
    assert!(shown.contains(&format!("*.{PAGE}")), "{shown}");
    assert!(shown.contains("1 not named here"), "{shown}");
    assert!(!shown.contains("paypal"), "{shown}");
    let json = text(&learning_week(&mine, &["--json"], "").await.stdout);
    assert!(!json.contains("paypal"), "{json}");
    let all = text(&learning_week(&mine, &["--show-private"], "").await.stdout);
    assert!(all.contains("*.paypal.com"), "{all}");

    let chosen = learning_week(&mine, &["--choose"], "1\n").await;
    let chosen = text(&chosen.stdout);
    assert!(chosen.contains(&format!("    \"*.{PAGE}\",\n")), "{chosen}");
    assert!(!chosen.contains("learning week"), "only the lines");
    let wrong = learning_week(&mine, &["--choose"], "9\n").await;
    assert!(!wrong.status.success());
    assert_eq!(wrong.stdout, b"");

    if me != 0 {
        let refused = learning_week(&other, &[], "").await;
        assert!(!refused.status.success());
        assert_eq!(refused.stdout, b"");
        let error = text(&refused.stderr);
        assert!(error.contains("VIGIL_LEARNING_ACCOUNT"), "{error}");
    }
}
