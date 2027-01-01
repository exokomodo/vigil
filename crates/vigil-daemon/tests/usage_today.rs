//! What `vigil-daemon usage-today` shows of a daemon's numbers, and to whom.
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Output;

use common::{T0, UPTIME, World};
use serde_json::Value;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vigil_core::AppId;
use vigil_daemon::browser_link::listen;
use vigil_daemon::usage::ForegroundSample;
use vigil_daemon::usage_today::{UsageAnswer, UsageToday, account_id, ask_usage, serve_usage};

async fn usage_today(socket: &Path, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
        .args(["usage-today", "--socket"])
        .arg(socket)
        .args(options)
        .output()
        .await
        .expect("run vigil-daemon")
}

fn error_of(output: &Output) -> String {
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"", "nothing that looks like numbers");
    String::from_utf8(output.stderr.clone()).expect("text")
}

fn serve(
    socket: &Path,
    account: u32,
    today: Option<UsageToday>,
) -> (watch::Sender<Option<UsageToday>>, JoinHandle<()>) {
    let (sender, receiver) = watch::channel(today);
    let listener = listen(socket).expect("listen");
    let task = tokio::spawn(serve_usage(listener, account, receiver));
    (sender, task)
}

fn sample(app: Option<&str>) -> ForegroundSample {
    ForegroundSample {
        package: None,
        window_class: None,
        app: app.map(|app| AppId::try_from(app.to_owned()).expect("app")),
        idle: app.is_none(),
        utc_offset_min: 0,
    }
}

fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.expect("a clock after 1970").as_secs()
}

/// Numbers from a real agent, dated now.
async fn measured(dir: &Path) -> UsageToday {
    let world = World::new().await;
    let mut agent = world.enroll(dir).await;
    agent.record_usage(Some(&sample(Some("firefox"))), UPTIME + 30, T0 + 30);
    agent.record_usage(Some(&sample(Some("keepassxc"))), UPTIME + 50, T0 + 50);
    agent.record_usage(Some(&sample(None)), UPTIME + 60, T0 + 60);
    agent.record_usage(None, UPTIME + 75, T0 + 75);
    assert_eq!(agent.usage_today(None, UPTIME + 75, T0 + 75), None);
    let today = agent.usage_today(Some(0), UPTIME + 75, T0 + 75);
    UsageToday {
        as_of_unix_ts: now(),
        ..today.expect("the day is known")
    }
}

#[tokio::test]
async fn the_named_account_gets_the_time_by_category() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("usage.sock");
    let me = std::fs::metadata(tmp.path()).expect("metadata").uid();
    let (sender, _task) = serve(&socket, me, None);
    assert!(
        error_of(&usage_today(&socket, &["--json"]).await).contains("no numbers for today yet")
    );

    let today = measured(&tmp.path().join("state")).await;
    sender.send_replace(Some(today.clone()));
    let output = usage_today(&socket, &["--json"]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(
        json["categories"],
        serde_json::json!([
            {"category": "browsers", "seconds": 30},
            {"category": "system", "seconds": 20},
        ])
    );
    assert_eq!(json["total_secs"], 50);
    assert_eq!(json["idle_secs"], 10);
    assert_eq!(json["unknown_secs"], 15);
    let text = usage_today(&socket, &[]).await;
    let text = String::from_utf8(text.stdout).expect("text");
    // Nothing confirms the firewall rules here, and that comes first.
    assert!(text.starts_with("Protection unknown. "), "{text}");
    assert!(text.contains("\nMeasured today: 0 min\n"), "{text}");
    for output in [json.to_string(), text] {
        for app in ["firefox", "keepassxc"] {
            assert!(!output.contains(app), "{output}");
        }
    }

    for (kind, inside) in [("ring", "stroke-dasharray"), ("chart", ">browsers<")] {
        let picture = usage_today(&socket, &["--svg", kind]).await;
        let picture = String::from_utf8(picture.stdout).expect("text");
        assert!(picture.starts_with("<svg "), "{picture}");
        assert!(picture.contains(inside), "{picture}");
        assert!(!picture.contains("firefox"), "{picture}");
    }
    let look = ["--svg", "chart", "--light", "--text-scale", "2"];
    let picture = usage_today(&socket, &look).await;
    let picture = String::from_utf8(picture.stdout).expect("text");
    assert!(picture.contains("width=\"1120\""), "{picture}");
    assert!(picture.contains("fill=\"#fafafa\""), "{picture}");
    for bad in ["0", "-1", "NaN", "inf", "large"] {
        let scale = format!("--text-scale={bad}");
        let refused = usage_today(&socket, &["--svg", "chart", &scale]).await;
        assert!(error_of(&refused).contains("above 0"), "{bad}");
    }

    let old = UsageToday {
        as_of_unix_ts: now() - 600,
        ..today
    };
    sender.send_replace(Some(old));
    assert!(error_of(&usage_today(&socket, &[]).await).contains("for a while"));
}

#[tokio::test]
async fn the_picture_json_has_the_slices_and_never_numbers_without_an_answer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("usage.sock");
    let output = usage_today(&socket, &["--picture-json"]).await;
    assert!(!output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).expect("json without a daemon");
    assert_eq!(json["known"], false);
    assert_eq!(json["mark"], "?");
    assert_eq!(json["ring"], serde_json::json!([]));
    assert_eq!(json["measured"], Value::Null);
    assert!(
        json["words"]
            .as_str()
            .expect("words")
            .contains("Vigil does not run"),
        "{json}"
    );

    let me = std::fs::metadata(tmp.path()).expect("metadata").uid();
    let (sender, _task) = serve(&socket, me, None);
    let output = usage_today(&socket, &["--picture-json"]).await;
    assert!(!output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(json["known"], false);
    assert!(
        json["words"]
            .as_str()
            .expect("words")
            .contains("no numbers for today yet"),
        "{json}"
    );

    sender.send_replace(Some(measured(&tmp.path().join("state")).await));
    let output = usage_today(&socket, &["--picture-json"]).await;
    assert!(output.status.success(), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(json["known"], true);
    let names: Vec<_> = json["ring"]
        .as_array()
        .expect("slices")
        .iter()
        .map(|slice| slice["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, ["browsers", "other", "unknown"]);
    assert_eq!(json["ring"][2]["color"], Value::Null);
    assert!(
        json["ring"][0]["color"]["light"]
            .as_str()
            .expect("a color")
            .starts_with('#')
    );
    // Nothing confirms the firewall rules here.
    assert_eq!(json["mark"], "!");
    assert_eq!(json["measured"], "Measured today: 0 min");
    assert_eq!(json["times"][0]["name"], "browsers");
    assert_eq!(json["times"][0]["share"], 1.0);
    let text = json.to_string();
    for app in ["firefox", "keepassxc"] {
        assert!(!text.contains(app), "{text}");
    }
    let both = usage_today(&socket, &["--picture-json", "--json"]).await;
    assert!(!both.status.success());
}

#[tokio::test]
async fn another_account_gets_no_numbers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("usage.sock");
    let me = std::fs::metadata(tmp.path()).expect("metadata").uid();
    let today = measured(&tmp.path().join("state")).await;
    let (_sender, _task) = serve(&socket, me + 1, Some(today.clone()));
    let answer = ask_usage(&socket).await.expect("an answer");
    if me == 0 {
        assert_eq!(answer, UsageAnswer::Today(today));
        return;
    }
    assert_eq!(answer, UsageAnswer::Refused);
    let error = error_of(&usage_today(&socket, &["--json"]).await);
    assert!(
        error.contains("Only the account that an administrator chose"),
        "{error}"
    );
}

#[tokio::test]
async fn a_daemon_that_does_not_answer_is_an_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("usage.sock");
    assert!(error_of(&usage_today(&socket, &[]).await).contains("no answer from the daemon"));
    let picture = usage_today(&socket, &["--svg", "ring"]).await;
    assert!(!picture.status.success());
    let picture = String::from_utf8(picture.stdout).expect("text");
    assert!(picture.contains(">?</text>"), "{picture}");
    // It listens and says nothing.
    let _listener = listen(&socket).expect("listen");
    assert!(error_of(&usage_today(&socket, &[]).await).contains("no answer from the daemon"));
}

#[tokio::test]
async fn an_account_goes_by_its_name() {
    assert_eq!(account_id("root").await.expect("root"), 0);
    for missing in ["no-such-account-of-vigil", "--help", ""] {
        assert!(account_id(missing).await.is_err(), "{missing}");
    }
}
