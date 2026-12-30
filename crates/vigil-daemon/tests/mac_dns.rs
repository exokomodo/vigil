//! The lookups of a Mac go to Vigil while there is a policy, and come back only after a release.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{T0, UPTIME, World, cosigned};
use serde_json::Value;
use vigil_daemon::DaemonAgent;
use vigil_daemon::mac_dns::MacDns;
use vigil_daemon::system_command::{Commands, Said};

const VIGIL: &str = "127.0.0.1";
const EARLIER: &str = "192.0.2.1";
const REPORT: &str = "FIREWALL_RULE_TAMPER";

/// A Mac with one network service.
struct Mac {
    server: String,
    vpn: Option<String>,
    refuses: bool,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<Mac>>);

impl Fake {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Mac {
            server: EARLIER.to_owned(),
            vpn: None,
            refuses: false,
        })))
    }

    fn change<T>(&self, change: impl FnOnce(&mut Mac) -> T) -> T {
        change(&mut self.0.lock().expect("lock"))
    }

    fn server(&self) -> String {
        self.change(|mac| mac.server.clone())
    }

    fn follow(&self, agent: &mut DaemonAgent, dir: &Path) {
        agent.keep_system_dns(MacDns::new(Arc::new(self.clone()), dir.to_owned(), true));
    }
}

impl Commands for Fake {
    fn run(&self, _: &str, args: &[&str], _: &str) -> io::Result<Said> {
        let mut mac = self.0.lock().expect("lock");
        let stdout = match args {
            ["--dns"] => {
                let servers = [Some(mac.server.clone()), mac.vpn.clone()];
                let servers = servers.into_iter().flatten();
                servers.fold("DNS configuration\n".to_owned(), |out, server| {
                    out + "\nresolver #1\n  nameserver[0] : " + &server + "\n"
                })
            }
            ["-getcurrentlocation"] => "Automatic\n".to_owned(),
            ["-listallnetworkservices"] => "An asterisk (*) denotes ...\nWi-Fi\n".to_owned(),
            ["-getdnsservers", "Wi-Fi"] => format!("{}\n", mac.server),
            ["-setdnsservers", "Wi-Fi", server] => {
                if !mac.refuses {
                    (*server).clone_into(&mut mac.server);
                }
                String::new()
            }
            _ => panic!("unknown command"),
        };
        Ok(Said {
            success: true,
            stdout,
            stderr: String::new(),
        })
    }
}

/// What the server heard about the DNS settings.
fn reports(world: &World) -> Vec<Value> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, metadata)| kind == REPORT && metadata["target"] == "DNS settings of macOS")
        .map(|(_, metadata)| metadata)
        .collect()
}

async fn heartbeat(world: &World, agent: &mut DaemonAgent, minute: u64) -> Option<bool> {
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
    report.expect("heartbeat");
    let flags = world.state.db.last_health_flags(agent.device_id());
    flags.expect("db").expect("flags").dns_proxy_active
}

#[tokio::test]
async fn nothing_changes_before_there_is_a_policy() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let mac = Fake::new();
    mac.follow(&mut agent, tmp.path());
    agent.checkpoint();
    assert_eq!(mac.server(), EARLIER);

    world.publish_policy(1);
    heartbeat(&world, &mut agent, 1).await;
    agent.checkpoint();
    assert_eq!(mac.server(), VIGIL);
}

#[tokio::test]
async fn a_change_is_put_back_and_reported_without_a_name() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.publish_policy(1);
    let mut agent = world.enroll(tmp.path()).await;
    let mac = Fake::new();
    mac.follow(&mut agent, tmp.path());
    agent.checkpoint();
    heartbeat(&world, &mut agent, 1).await;
    assert_eq!(reports(&world), Vec::<Value>::new());

    // One report at once, and one with the rest.
    for _ in 0..3 {
        mac.change(|mac| "8.8.8.8".clone_into(&mut mac.server));
        agent.checkpoint();
        assert_eq!(mac.server(), VIGIL);
    }
    heartbeat(&world, &mut agent, 2).await;
    let told = reports(&world);
    let services: Vec<_> = told.iter().filter_map(|r| r["services"].as_u64()).collect();
    assert_eq!((told.len(), services.iter().sum::<u64>()), (2, 3));
    let text = told.iter().map(Value::to_string).collect::<String>();
    assert!(!text.contains("Wi-Fi") && !text.contains("8.8.8.8"));
}

#[tokio::test]
async fn another_resolver_is_reported_once_and_is_not_healthy() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.publish_policy(1);
    let mut agent = world.enroll(tmp.path()).await;
    let proxy = agent.dns_proxy();
    let (_, _served) = proxy
        .bind_and_serve("127.0.0.1:0".parse().expect("address"))
        .await
        .expect("bind");
    let mac = Fake::new();
    mac.follow(&mut agent, tmp.path());
    agent.checkpoint();
    assert_eq!(heartbeat(&world, &mut agent, 1).await, Some(true));

    mac.change(|mac| mac.vpn = Some("10.0.0.1".to_owned()));
    for minute in 2..=3 {
        assert_eq!(heartbeat(&world, &mut agent, minute).await, Some(false));
    }
    assert_eq!(reports(&world).len(), 1);
    mac.change(|mac| mac.vpn = None);
    assert_eq!(heartbeat(&world, &mut agent, 4).await, Some(true));
}

#[tokio::test]
async fn only_a_release_gives_the_lookups_back() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.publish_policy(1);
    let mut agent = world.enroll(tmp.path()).await;
    let mac = Fake::new();
    mac.follow(&mut agent, tmp.path());
    agent.checkpoint();
    agent.stop();
    drop(agent);
    assert_eq!(mac.server(), VIGIL);

    let now = world.clock.advance(60);
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    mac.follow(&mut agent, tmp.path());
    agent.checkpoint();
    assert_eq!(mac.server(), VIGIL);

    // macOS does not take the change at first. The release is not over until it does.
    world.approve(&cosigned::release(agent.device_id(), (T0, T0 + 600)));
    mac.change(|mac| mac.refuses = true);
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    report.expect_err("the settings are not restored");
    assert!(agent.is_released());
    agent.finish_release(now).await.expect_err("still not");
    mac.change(|mac| mac.refuses = false);
    agent.finish_release(now).await.expect("finish");
    assert_eq!(mac.server(), EARLIER);
    assert!(world.event_kinds().contains(&"CLEAN_UNENROLL".to_owned()));
}
