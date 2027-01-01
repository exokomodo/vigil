//! The DNS settings of a Mac: every network service sends its lookups to Vigil's proxy, and gets its earlier servers back
//! after a release.
//!
//! Each network location has its own services, and `networksetup` knows only those of the location in use. The earlier
//! servers are therefore kept by location. A name of a service or a location can be private, so none is ever in an error.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::state::replace_file;
use crate::system_command::Commands;

/// Where Vigil's proxy answers. macOS always asks port 53.
const VIGIL: &str = "127.0.0.1";

const NETWORKSETUP: &str = "/usr/sbin/networksetup";

/// The earlier servers, in the state directory.
const SAVED_FILE: &str = "dns-before-vigil.json";

/// Why the DNS settings could not be read or changed.
#[derive(Debug, thiserror::Error)]
pub enum DnsSettingsError {
    /// A program of macOS did not run or did not say what it should.
    #[error("{0} did not work: {1}")]
    Command(&'static str, String),

    /// The file with the earlier servers cannot be used, so nothing is changed.
    #[error("the earlier DNS servers cannot be kept: {0}")]
    Saved(String),

    /// The daemon answers at another address than the one that macOS would ask.
    #[error("the DNS proxy is not at {VIGIL}:53, where macOS could ask it")]
    WrongAddress,

    /// Some network services still send their lookups to Vigil.
    #[error("{0} network services did not get their earlier DNS servers back")]
    NotRestored(usize),
}

/// What a look at the settings found and did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsLook {
    /// Services that had sent their lookups to Vigil and did not any more.
    pub changed: usize,
    /// Services that do not send their lookups to Vigil, although this tried.
    pub not_set: usize,
    /// Resolvers in use that are not Vigil, for example of a VPN. `None` if the settings were changed just now, because
    /// macOS needs a moment to follow.
    pub elsewhere: Option<usize>,
}

impl DnsLook {
    /// Whether every lookup of the system goes to Vigil.
    #[must_use]
    pub const fn is_enforced(&self) -> bool {
        self.not_set == 0 && matches!(self.elsewhere, Some(0))
    }
}

/// The servers of a service before Vigil: none if it took what the network offers, and `None` if nobody knows.
type Before = Option<Vec<String>>;

/// By location, then by service.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    locations: BTreeMap<String, BTreeMap<String, Before>>,
}

/// Changes the DNS settings of this Mac.
pub struct MacDns {
    commands: Arc<dyn Commands>,
    state_dir: PathBuf,
    can_be_asked: bool,
    /// Whether the last look found every service as it has to be.
    is_settled: bool,
    /// Services that macOS would not change, so nobody else changed them back.
    refused: BTreeSet<String>,
}

impl MacDns {
    /// `can_be_asked` says whether the proxy listens where macOS asks. Without that, this only restores.
    #[must_use]
    pub fn new(commands: Arc<dyn Commands>, state_dir: PathBuf, can_be_asked: bool) -> Self {
        Self {
            commands,
            state_dir,
            can_be_asked,
            is_settled: false,
            refused: BTreeSet::new(),
        }
    }

    /// Send the lookups of every network service to Vigil. The earlier servers are saved before the first change.
    ///
    /// Unless `thorough`, this looks at the services only if a resolver is in use that is not Vigil.
    ///
    /// # Errors
    ///
    /// Returns [`DnsSettingsError`] if it cannot tell where the lookups go, or cannot save the earlier servers.
    pub fn enforce(&mut self, thorough: bool) -> Result<DnsLook, DnsSettingsError> {
        if !self.can_be_asked {
            return Err(DnsSettingsError::WrongAddress);
        }
        let elsewhere = self.other_resolvers()?;
        if elsewhere == 0 && self.is_settled && !thorough {
            return Ok(DnsLook {
                elsewhere: Some(0),
                ..DnsLook::default()
            });
        }
        self.is_settled = false;
        let mut look = DnsLook {
            elsewhere: Some(elsewhere),
            ..DnsLook::default()
        };
        let mut saved = self.read_saved()?;
        let known = saved.locations.entry(self.location()?).or_default();
        let mut to_set = Vec::new();
        let mut is_new = false;
        for service in self.services()? {
            let servers = self.servers(&service)?;
            let is_ours = is_vigil(&servers);
            if known.contains_key(&service) {
                look.changed += usize::from(!is_ours && !self.refused.contains(&service));
            } else {
                // Set by hand before, or the file was lost. Nobody knows what was there.
                known.insert(service.clone(), (!is_ours).then_some(servers));
                is_new = true;
            }
            if !is_ours {
                to_set.push(service);
            }
        }
        if is_new {
            self.save(&saved)?;
        }
        if !to_set.is_empty() {
            look.elsewhere = None;
        }
        self.refused = to_set
            .into_iter()
            .filter(|service| !self.is_set_to(service, &[VIGIL.to_owned()]))
            .collect();
        look.not_set = self.refused.len();
        self.is_settled = look.not_set == 0;
        Ok(look)
    }

    /// Give every service that still sends its lookups to Vigil its earlier servers back, in every location in which Vigil
    /// changed one. One of which nobody knows them takes what the network offers. Then forget them.
    ///
    /// # Errors
    ///
    /// Returns [`DnsSettingsError`] if a service still sends its lookups to Vigil. This can be called again.
    pub fn restore(&mut self) -> Result<(), DnsSettingsError> {
        self.restore_counted().map(drop)
    }

    /// Like [`Self::restore`], returning `(restored_services, removed_saved_file)` so callers can distinguish
    /// between a restore that changed settings and one that found nothing left to change.
    ///
    /// # Errors
    ///
    /// Returns [`DnsSettingsError`] if a service still sends its lookups to Vigil. This can be called again.
    pub fn restore_counted(&mut self) -> Result<(usize, bool), DnsSettingsError> {
        self.is_settled = false;
        let saved = match self.read_saved() {
            Ok(saved) => saved,
            Err(err) => {
                tracing::error!(error = %err, "every network service gets the DNS servers that its network offers");
                Saved::default()
            }
        };
        let current = self.location()?;
        let mut restored_total = 0;
        let mut not_restored = 0;
        if saved.locations.keys().any(|location| *location != current) {
            let existing = self.lines(&["-listlocations"])?;
            let others = saved.locations.iter().filter(|(location, _)| {
                **location != current && existing.iter().any(|line| line == *location)
            });
            for (location, services) in others {
                self.networksetup(&["-switchtolocation", location])?;
                let result = self.restore_services(services);
                self.networksetup(&["-switchtolocation", &current])?;
                let (changed, failed) = result?;
                restored_total += changed;
                not_restored += failed;
            }
        }
        let here = saved.locations.get(&current).cloned().unwrap_or_default();
        let (changed, failed) = self.restore_services(&here)?;
        restored_total += changed;
        not_restored += failed;
        if not_restored > 0 {
            return Err(DnsSettingsError::NotRestored(not_restored));
        }
        let removed_saved = match fs::remove_file(self.state_dir.join(SAVED_FILE)) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(DnsSettingsError::Saved(err.to_string())),
        };
        Ok((restored_total, removed_saved))
    }

    /// Returns `(restored, not_restored)` for the services of the location in use that still sent their lookups to Vigil.
    fn restore_services(
        &self,
        before: &BTreeMap<String, Before>,
    ) -> Result<(usize, usize), DnsSettingsError> {
        let mut restored = 0;
        let mut not_restored = 0;
        for service in self.services()? {
            if !is_vigil(&self.servers(&service)?) {
                continue;
            }
            let servers = before.get(&service).cloned().flatten().unwrap_or_default();
            if self.is_set_to(&service, &servers) {
                restored += 1;
            } else {
                not_restored += 1;
            }
        }
        Ok((restored, not_restored))
    }

    fn other_resolvers(&self) -> Result<usize, DnsSettingsError> {
        const SCUTIL: &str = "scutil";
        let said = self.commands.run("/usr/sbin/scutil", &["--dns"], "");
        let said = said.map_err(|err| DnsSettingsError::Command(SCUTIL, err.to_string()))?;
        count_others(&said.stdout).ok_or_else(|| {
            DnsSettingsError::Command(SCUTIL, "it said nothing about resolvers".to_owned())
        })
    }

    fn networksetup(&self, args: &[&str]) -> Result<String, DnsSettingsError> {
        const PROGRAM: &str = "networksetup";
        let said = self
            .commands
            .run(NETWORKSETUP, args, "")
            .map_err(|err| DnsSettingsError::Command(PROGRAM, err.to_string()))?;
        // What it says can have the name of a network. It ends with 0 after some errors.
        if !said.success || said.stdout.contains("** Error") {
            return Err(DnsSettingsError::Command(
                PROGRAM,
                "it refused a command".to_owned(),
            ));
        }
        Ok(said.stdout)
    }

    fn lines(&self, args: &[&str]) -> Result<Vec<String>, DnsSettingsError> {
        let said = self.networksetup(args)?;
        let lines = said.lines().filter(|line| !line.trim().is_empty());
        Ok(lines.map(str::to_owned).collect())
    }

    fn location(&self) -> Result<String, DnsSettingsError> {
        let mut lines = self.lines(&["-getcurrentlocation"])?;
        lines.pop().ok_or_else(|| {
            DnsSettingsError::Command("networksetup", "it named no location".to_owned())
        })
    }

    /// Every service of the location in use, also one that is switched off, because somebody can switch it on.
    fn services(&self) -> Result<Vec<String>, DnsSettingsError> {
        let lines = self.lines(&["-listallnetworkservices"])?;
        // The first line explains the asterisk before a service that is switched off.
        let services = lines.into_iter().skip(1);
        Ok(services
            .map(|line| line.strip_prefix('*').unwrap_or(&line).to_owned())
            .collect())
    }

    /// The servers that somebody set for `service`. Empty if it takes what the network offers.
    fn servers(&self, service: &str) -> Result<Vec<String>, DnsSettingsError> {
        let said = self.networksetup(&["-getdnsservers", service])?;
        read_servers(&said).ok_or_else(|| {
            DnsSettingsError::Command("networksetup", "it named no servers".to_owned())
        })
    }

    /// Set the `servers` of `service`, and look whether it has them now.
    fn is_set_to(&self, service: &str, servers: &[String]) -> bool {
        let mut args = vec!["-setdnsservers", service];
        if servers.is_empty() {
            args.push("Empty");
        }
        args.extend(servers.iter().map(String::as_str));
        let set = self.networksetup(&args);
        set.and_then(|_| self.servers(service))
            .inspect_err(|err| tracing::error!(error = %err, "could not set DNS servers"))
            .is_ok_and(|now| now == servers)
    }

    fn read_saved(&self) -> Result<Saved, DnsSettingsError> {
        match fs::read(self.state_dir.join(SAVED_FILE)) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|_| DnsSettingsError::Saved("their file is damaged".to_owned())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Saved::default()),
            Err(err) => Err(DnsSettingsError::Saved(err.to_string())),
        }
    }

    fn save(&self, saved: &Saved) -> Result<(), DnsSettingsError> {
        let failed = |err: &dyn std::error::Error| DnsSettingsError::Saved(err.to_string());
        let raw = serde_json::to_vec(saved).map_err(|err| failed(&err))?;
        let temporary = format!("{SAVED_FILE}.new");
        replace_file(&self.state_dir, SAVED_FILE, &temporary, &raw).map_err(|err| failed(&err))
    }
}

fn is_vigil(servers: &[String]) -> bool {
    matches!(servers, [server] if server == VIGIL)
}

/// The addresses that `networksetup -getdnsservers` prints, or its sentence that there are none.
fn read_servers(said: &str) -> Option<Vec<String>> {
    let lines = said.lines().map(str::trim).filter(|line| !line.is_empty());
    let lines: Vec<&str> = lines.collect();
    if matches!(lines[..], [line] if line.starts_with("There aren't any DNS Servers")) {
        return Some(Vec::new());
    }
    let is_address = |line: &str| {
        let address = line.split('%').next().unwrap_or_default();
        address.parse::<IpAddr>().is_ok()
    };
    (!lines.is_empty() && lines.iter().all(|line| is_address(line)))
        .then(|| lines.into_iter().map(str::to_owned).collect())
}

/// How many resolvers in the output of `scutil --dns` ask another server than Vigil's proxy. One without a server is for
/// names on the local network. `None` if the output is about something else.
fn count_others(said: &str) -> Option<usize> {
    if said.trim() == "No DNS configuration available" {
        return Some(0);
    }
    if !said.contains("DNS configuration") {
        return None;
    }
    let resolvers = said.split("resolver #").skip(1);
    let asks_another = |resolver: &&str| {
        let settings = resolver.lines().filter_map(|line| line.split_once(" : "));
        let settings: Vec<_> = settings
            .map(|(name, value)| (name.trim(), value.trim()))
            .collect();
        let mut servers = settings
            .iter()
            .filter(|(name, _)| name.starts_with("nameserver["))
            .peekable();
        let has_server = servers.peek().is_some();
        let has_other_port = settings
            .iter()
            .any(|(name, value)| *name == "port" && *value != "53");
        servers.any(|(_, address)| *address != VIGIL) || (has_server && has_other_port)
    };
    Some(resolvers.filter(asks_another).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_command::Said;
    use std::fmt::Write as _;
    use std::sync::Mutex;

    /// The services of a location, in their order, with the servers that somebody set.
    type Services = Vec<(String, Vec<String>)>;

    /// A stand-in for `networksetup` and `scutil`.
    struct Mac {
        location: String,
        locations: BTreeMap<String, Services>,
        /// Servers that another program uses beside those of the services.
        vpn: Option<String>,
        refuses: bool,
        calls: usize,
    }

    #[derive(Clone)]
    struct Fake(Arc<Mutex<Mac>>);

    fn texts(items: &[&str]) -> Vec<String> {
        items.iter().map(|&item| item.to_owned()).collect()
    }

    impl Fake {
        fn new(services: &[(&str, &[&str])]) -> Self {
            let services = services
                .iter()
                .map(|(name, servers)| ((*name).to_owned(), texts(servers)))
                .collect();
            Self(Arc::new(Mutex::new(Mac {
                location: "Automatic".to_owned(),
                locations: BTreeMap::from([("Automatic".to_owned(), services)]),
                vpn: None,
                refuses: false,
                calls: 0,
            })))
        }

        fn change<T>(&self, change: impl FnOnce(&mut Mac) -> T) -> T {
            change(&mut self.0.lock().expect("lock"))
        }

        fn set(&self, service: &str, servers: &[&str]) {
            self.change(|mac| *mac.servers(service) = texts(servers));
        }

        fn servers(&self, service: &str) -> Vec<String> {
            self.change(|mac| mac.servers(service).clone())
        }
    }

    impl Mac {
        fn here(&mut self) -> &mut Services {
            self.locations.get_mut(&self.location).expect("location")
        }

        fn servers(&mut self, service: &str) -> &mut Vec<String> {
            let found = self.here().iter_mut().find(|(name, _)| name == service);
            &mut found.expect("service").1
        }
    }

    impl Commands for Fake {
        fn run(&self, program: &str, args: &[&str], _: &str) -> io::Result<Said> {
            let mut mac = self.0.lock().expect("lock");
            mac.calls += 1;
            let stdout = match args {
                ["--dns"] => {
                    assert_eq!(program, "/usr/sbin/scutil");
                    let vpn = mac.vpn.clone();
                    let sets = mac.here().iter().map(|(_, servers)| servers.clone());
                    let mut sets: Vec<Vec<String>> = sets.collect();
                    sets.extend(vpn.map(|server| vec![server]));
                    let mut out =
                        "DNS configuration\n\nresolver #1\n  domain   : local\n  options  : mdns\n"
                            .to_owned();
                    for servers in sets {
                        out += "\nresolver #2\n";
                        // What a network offers.
                        let offered = if servers.is_empty() {
                            texts(&["192.168.1.1"])
                        } else {
                            servers
                        };
                        for (index, server) in offered.iter().enumerate() {
                            let _ = writeln!(out, "  nameserver[{index}] : {server}");
                        }
                    }
                    out
                }
                ["-getcurrentlocation"] => format!("{}\n", mac.location),
                ["-listlocations"] => mac
                    .locations
                    .keys()
                    .fold(String::new(), |o, l| o + l + "\n"),
                ["-switchtolocation", to] => {
                    (*to).clone_into(&mut mac.location);
                    "found it!\n".to_owned()
                }
                ["-listallnetworkservices"] => mac.here().iter().fold(
                    "An asterisk (*) denotes that a network service is disabled.\n".to_owned(),
                    |out, (name, _)| {
                        let mark = if name == "Off" { "*" } else { "" };
                        out + mark + name + "\n"
                    },
                ),
                ["-getdnsservers", service] => {
                    let servers = mac.servers(service).clone();
                    if servers.is_empty() {
                        format!("There aren't any DNS Servers set on {service}.\n")
                    } else {
                        servers.join("\n") + "\n"
                    }
                }
                ["-setdnsservers", service, servers @ ..] => {
                    if !mac.refuses {
                        let servers = if *servers == ["Empty"] { &[] } else { servers };
                        *mac.servers(service) = texts(servers);
                    }
                    String::new()
                }
                _ => panic!("unknown command"),
            };
            Ok(Said {
                success: true,
                stdout,
                ..Said::default()
            })
        }
    }

    fn mac_dns(fake: &Fake, dir: &std::path::Path) -> MacDns {
        MacDns::new(Arc::new(fake.clone()), dir.to_owned(), true)
    }

    #[test]
    fn every_service_goes_to_vigil_and_gets_exactly_its_own_servers_back() {
        let earlier: [(&str, &[&str]); 4] = [
            ("Wi-Fi", &["1.1.1.1", "2606:4700:4700::1111"]),
            ("USB 10/100 LAN", &[]),
            ("Off", &["192.0.2.7"]),
            ("Sam's iPhone USB", &["fe80::1%en5"]),
        ];
        let (fake, dir) = (Fake::new(&earlier), tempfile::tempdir().expect("dir"));
        let mut dns = mac_dns(&fake, dir.path());
        let first = dns.enforce(true).expect("look");
        assert_eq!(
            (first.changed, first.not_set, first.elsewhere),
            (0, 0, None)
        );
        assert!(dns.enforce(false).expect("look").is_enforced());
        for (service, _) in earlier {
            assert_eq!(fake.servers(service), [VIGIL]);
        }
        // A daemon that starts again must not take Vigil's address for the earlier one.
        let mut dns = mac_dns(&fake, dir.path());
        assert!(dns.enforce(true).expect("look").is_enforced());
        dns.restore().expect("restore");
        for (service, servers) in earlier {
            assert_eq!(fake.servers(service), servers);
        }
        assert!(!dir.path().join(SAVED_FILE).exists());
    }

    #[test]
    fn a_change_is_put_back_and_does_not_become_the_earlier_setting() {
        let fake = Fake::new(&[("Wi-Fi", &["192.0.2.1"])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        for changed_to in [&["8.8.8.8"] as &[&str], &[], &[VIGIL, "8.8.8.8"]] {
            fake.set("Wi-Fi", changed_to);
            assert_eq!(dns.enforce(false).expect("look").changed, 1);
            assert_eq!(fake.servers("Wi-Fi"), [VIGIL]);
        }
        dns.restore().expect("restore");
        assert_eq!(fake.servers("Wi-Fi"), ["192.0.2.1"]);
    }

    #[test]
    fn a_new_service_is_covered_and_no_change_by_anybody() {
        let fake = Fake::new(&[("Wi-Fi", &[])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        fake.change(|mac| mac.here().push(("Dock".to_owned(), texts(&["192.0.2.9"]))));
        assert_eq!(dns.enforce(false).expect("look").changed, 0);
        assert_eq!(fake.servers("Dock"), [VIGIL]);
        dns.restore().expect("restore");
        assert_eq!(fake.servers("Dock"), ["192.0.2.9"]);
    }

    #[test]
    fn a_look_without_changes_asks_only_once() {
        let fake = Fake::new(&[("Wi-Fi", &[]), ("Dock", &[])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        let before = fake.change(|mac| mac.calls);
        dns.enforce(false).expect("look");
        assert_eq!(fake.change(|mac| mac.calls), before + 1);
    }

    #[test]
    fn a_resolver_that_vigil_cannot_change_is_not_called_enforced() {
        let fake = Fake::new(&[("Wi-Fi", &[])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        fake.change(|mac| mac.vpn = Some("10.0.0.1".to_owned()));
        let look = dns.enforce(false).expect("look");
        assert_eq!((look.elsewhere, look.changed), (Some(1), 0));
        assert!(!look.is_enforced());
    }

    #[test]
    fn a_service_that_macos_does_not_change_is_no_tampering() {
        let fake = Fake::new(&[("Wi-Fi", &[])]);
        let dir = tempfile::tempdir().expect("dir");
        fake.change(|mac| mac.refuses = true);
        let mut dns = mac_dns(&fake, dir.path());
        for _ in 0..2 {
            let look = dns.enforce(false).expect("look");
            assert_eq!((look.changed, look.not_set), (0, 1));
            assert!(!look.is_enforced());
        }
    }

    #[test]
    fn nothing_changes_if_the_earlier_servers_cannot_be_saved_or_nobody_would_answer() {
        let fake = Fake::new(&[("Wi-Fi", &["192.0.2.1"])]);
        let dir = tempfile::tempdir().expect("dir");
        let missing = dir.path().join("missing");
        mac_dns(&fake, &missing)
            .enforce(true)
            .expect_err("no directory");
        MacDns::new(Arc::new(fake.clone()), dir.path().to_owned(), false)
            .enforce(true)
            .expect_err("macOS would ask another port");
        fs::write(dir.path().join(SAVED_FILE), "damaged").expect("write");
        mac_dns(&fake, dir.path())
            .enforce(true)
            .expect_err("damaged file");
        assert_eq!(fake.servers("Wi-Fi"), ["192.0.2.1"]);
    }

    #[test]
    fn a_restore_that_failed_can_be_done_again() {
        let fake = Fake::new(&[("Wi-Fi", &["192.0.2.1"])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        fake.change(|mac| mac.refuses = true);
        assert!(matches!(
            dns.restore(),
            Err(DnsSettingsError::NotRestored(1))
        ));
        fake.change(|mac| mac.refuses = false);
        dns.restore().expect("restore");
        assert_eq!(fake.servers("Wi-Fi"), ["192.0.2.1"]);
    }

    #[test]
    fn without_the_earlier_servers_a_service_takes_what_the_network_offers() {
        for damaged in [false, true] {
            let fake = Fake::new(&[("Wi-Fi", &["192.0.2.1"]), ("Dock", &["192.0.2.2"])]);
            let dir = tempfile::tempdir().expect("dir");
            let mut dns = mac_dns(&fake, dir.path());
            dns.enforce(true).expect("look");
            // Somebody chose another one after the last look.
            fake.set("Dock", &["192.0.2.3"]);
            let saved = dir.path().join(SAVED_FILE);
            if damaged {
                fs::write(saved, "damaged").expect("write");
            } else {
                fs::remove_file(saved).expect("remove");
            }
            dns.restore().expect("restore");
            assert_eq!(fake.servers("Wi-Fi"), texts(&[]));
            assert_eq!(fake.servers("Dock"), ["192.0.2.3"]);
        }
    }

    #[test]
    fn each_location_gets_its_own_servers_back() {
        let fake = Fake::new(&[("Wi-Fi", &["192.0.2.1"])]);
        let dir = tempfile::tempdir().expect("dir");
        let mut dns = mac_dns(&fake, dir.path());
        dns.enforce(true).expect("look");
        fake.change(|mac| {
            let work = vec![("Wi-Fi".to_owned(), texts(&["198.51.100.1"]))];
            mac.locations.insert("Work".to_owned(), work);
            mac.location = "Work".to_owned();
        });
        assert_eq!(dns.enforce(false).expect("look").changed, 0);
        dns.restore().expect("restore");
        assert_eq!(fake.change(|mac| mac.location.clone()), "Work");
        assert_eq!(fake.servers("Wi-Fi"), ["198.51.100.1"]);
        fake.change(|mac| mac.location = "Automatic".to_owned());
        assert_eq!(fake.servers("Wi-Fi"), ["192.0.2.1"]);
    }

    #[test]
    fn reads_the_resolvers_of_macos() {
        const SETTLED: &str = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 127.0.0.1\n  if_index : 14 (en0)\n  flags    : Request A records\n  reach    : 0x00030002 (Reachable,Local Address,Directly Reachable Address)\n\nresolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  order    : 300000\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 127.0.0.1\n  if_index : 14 (en0)\n  flags    : Scoped, Request A records\n";
        assert_eq!(count_others(SETTLED), Some(0));
        let scoped = SETTLED.replace(
            "nameserver[0] : 127.0.0.1\n  if_index : 14 (en0)\n  flags    : Scoped",
            "nameserver[0] : fe80::1%en0\n  flags    : Scoped",
        );
        assert_eq!(count_others(&scoped), Some(1));
        // A file in /etc/resolver can name another port.
        let port =
            "\nresolver #3\n  domain   : test\n  nameserver[0] : 127.0.0.1\n  port     : 5300\n";
        assert_eq!(count_others(&format!("{SETTLED}{port}")), Some(1));
        assert_eq!(count_others("No DNS configuration available\n"), Some(0));
        assert_eq!(count_others(""), None);
    }
}
