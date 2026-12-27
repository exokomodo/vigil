//! What `vigil-daemon learning-week` shows of a daemon's notes, and to whom.
#![cfg(unix)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::process::Command;
use tokio::task::JoinHandle;
use vigil_core::{
    Blocklist, BlocklistBuilder, CATEGORY_KNOWN_SITE, ClockHealth, StarterProfileKind,
    UnlistedSites, UnlistedSitesMode, build_starter_policy,
};
use vigil_daemon::browser_link::listen;
use vigil_daemon::category_list::PolicyLists;
use vigil_daemon::learning_week::serve_learning;
use vigil_daemon::{DnsProxy, UdpUpstreamResolver};

const NOW: u64 = 1_797_600_000;

async fn learning_week(socket: &Path, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
        .args(["learning-week", "--socket"])
        .arg(socket)
        .args(options)
        .output()
        .await
        .expect("run vigil-daemon")
}

fn text_of(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("text")
}

fn error_of(output: &Output) -> String {
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"", "nothing that looks like a list");
    String::from_utf8(output.stderr.clone()).expect("text")
}

/// A daemon's proxy whose browsers opened `sites` in a learning week.
fn proxy_after(sites: &[&str]) -> Arc<DnsProxy> {
    let mut builder = BlocklistBuilder::new();
    builder
        .add_rule("known.test", CATEGORY_KNOWN_SITE)
        .expect("rule");
    let list = Blocklist::parse(builder.build().expect("build")).expect("parse");
    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", "usr", None, NOW, 30);
    policy.categories.deny.clear();
    policy.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: list.view().payload_sha256_hex(),
        starts_at: Some(NOW + 1_000),
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    let clock = ClockHealth::Verified { trusted_now: NOW };
    let upstream =
        UdpUpstreamResolver::new("127.0.0.1:9".parse().expect("address"), Duration::ZERO);
    let proxy = DnsProxy::new(policy.clone(), clock, Arc::new(upstream));
    proxy.learning().follow_policy(&policy, NOW);
    let lists = PolicyLists {
        categories: None,
        known_sites: Some(Arc::new(list)),
    };
    proxy.update_policy(policy, Vec::new(), lists);
    for site in sites {
        assert!(proxy.page_host(site).is_some());
    }
    Arc::new(proxy)
}

fn serve(socket: &Path, account: u32, proxy: Arc<DnsProxy>) -> JoinHandle<()> {
    let listener = listen(socket).expect("listen");
    tokio::spawn(serve_learning(listener, account, proxy))
}

#[tokio::test]
async fn the_named_account_gets_the_list_and_what_the_ally_has_to_sign() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("learning.sock");
    let me = std::fs::metadata(tmp.path()).expect("metadata").uid();
    let sites = ["www.shop.example", "paypal.com", "known.test"];
    let _task = serve(&socket, me, proxy_after(&sites));

    let json: Value =
        serde_json::from_str(&text_of(learning_week(&socket, &["--json"]).await)).expect("json");
    let shop = json!([{"name": "shop.example", "allow": "*.shop.example", "days": 1}]);
    assert_eq!(json["sites"], shop);
    assert_eq!(
        (&json["private_count"], &json["complete"]),
        (&json!(1), &json!(true))
    );
    let text = text_of(learning_week(&socket, &[]).await);
    assert!(
        text.contains("  shop.example: 1 day\n") && text.contains("add --show-private"),
        "{text}"
    );
    assert!(!text.contains("paypal"), "{text}");
    for option in ["--show-private", "--private"] {
        let text = text_of(learning_week(&socket, &[option]).await);
        assert!(text.contains("paypal.com: 1 day"), "{text}");
    }

    let chosen = ["--allow", "shop.example", "--allow", "paypal.com"];
    let snippet = text_of(learning_week(&socket, &chosen).await);
    let part: toml::Value = toml::from_str(&snippet).expect("toml");
    let entries = part["domains"]["allow"].as_array().expect("entries");
    let entries = entries
        .iter()
        .filter_map(toml::Value::as_str)
        .collect::<Vec<_>>();
    assert_eq!(entries, ["*.paypal.com", "*.shop.example"]);
    let unknown = learning_week(&socket, &["--allow", "never.example"]).await;
    assert!(error_of(&unknown).contains("not in the list"));
}

#[tokio::test]
async fn nobody_else_gets_a_name_and_errors_say_what_to_do() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("learning.sock");
    let missing = learning_week(&socket, &[]).await;
    assert!(error_of(&missing).contains("--learning-account"));

    let me = std::fs::metadata(tmp.path()).expect("metadata").uid();
    let proxy = proxy_after(&["shop.example"]);
    let task = serve(&socket, me + 1, Arc::clone(&proxy));
    // Root may read them, as it can read the file.
    if me != 0 {
        let refused = error_of(&learning_week(&socket, &["--json"]).await);
        assert!(refused.contains("another account only"), "{refused}");
        assert!(!refused.contains("shop.example"), "{refused}");
    }
    task.abort();
    let _ = task.await;

    let mut plain = build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, NOW, 30);
    plain.unlisted_sites = None;
    proxy.learning().follow_policy(&plain, NOW);
    // A path of its own. The program that the test beside this one starts can still have the first socket open.
    let socket = tmp.path().join("again.sock");
    let _task = serve(&socket, me, proxy);
    assert!(error_of(&learning_week(&socket, &[]).await).contains("no notes of a learning week"));
}
