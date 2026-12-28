//! Counts the connections of a Linux computer to addresses that no allowed DNS answer named.
//!
//! The `nftables` table `inet vigil_connections` records the address of each new TCP connection and UDP flow for a few
//! minutes and blocks nothing. The daemon reads it once a minute and compares the addresses with the answers that its
//! DNS proxy let through. An answer is remembered before an app gets it, so no app can be faster. The addresses stay in
//! the kernel and in memory. Only numbers are saved, sent or logged.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use vigil_core::UnnamedConnections;

use crate::firewall::{FirewallBackend, FirewallError};

/// How long the table keeps a connection. The daemon has to look more often than that.
const KEPT_SECS: u64 = 5 * 60;

/// How often to look, at least.
const LOOK_EVERY_SECS: u64 = 60;

/// For how long counting has to fail before the ally is told that the number is unknown.
const FAILING_SECS_TO_REPORT: u64 = 5 * 60;

/// Name, address type and rule of each set in the table.
const SETS: [(&str, &str, &str); 4] = [
    ("tcp_v4", "ipv4_addr", "ip daddr . tcp sport"),
    ("tcp_v6", "ipv6_addr", "ip6 daddr . tcp sport"),
    ("udp_v4", "ipv4_addr", "ip daddr . udp sport"),
    ("udp_v6", "ipv6_addr", "ip6 daddr . udp sport"),
];

/// The table that records new connections, for the daemon account `daemon_user`, which is left out.
///
/// Its chains come after those of `inet vigil`, so they do not see what is blocked there. A connection is known by its
/// address and the port that it comes from, so a packet that is sent again does not count twice. What a full set does not
/// take reaches the counter at the end.
fn render(daemon_user: &str) -> String {
    let mut out = String::from(
        "table inet vigil_connections\ndelete table inet vigil_connections\ntable inet vigil_connections {\n",
    );
    for (name, address, _) in SETS {
        let _ = write!(
            out,
            "    set {name} {{\n        type {address} . inet_service\n        size 65535\n        \
             flags dynamic,timeout\n        timeout {KEPT_SECS}s\n    }}\n"
        );
    }
    out.push_str(
        "    chain record {
        meta l4proto != { tcp, udp } return
        meta l4proto tcp tcp flags & (fin | syn | rst | ack) != syn return
        meta l4proto udp ct state { established, related } return
",
    );
    for (name, _, key) in SETS {
        let (protocol, family) = name.split_once("_v").unwrap_or_default();
        let _ = writeln!(
            out,
            "        meta nfproto ipv{family} meta l4proto {protocol} add @{name} {{ {key} }} return"
        );
    }
    let _ = write!(
        out,
        "        counter comment \"vigil-not-recorded\"
    }}
    chain output {{
        type filter hook output priority 10; policy accept;
        oifname \"lo\" accept
        meta skuid \"{daemon_user}\" accept
        jump record
    }}
    chain forward {{
        type filter hook forward priority 10; policy accept;
        jump record
    }}
}}
"
    );
    out
}

/// A connection in the table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Connection {
    is_udp: bool,
    address: IpAddr,
    from_port: String,
}

/// What `nft` prints about the table.
#[derive(Debug, Default, PartialEq, Eq)]
struct Listing {
    /// Its sets, chains and rules, without contents.
    rules: String,
    connections: HashSet<Connection>,
    /// How many packets of new connections found no room.
    not_recorded: u64,
}

impl Listing {
    fn read(text: &str) -> Result<Self, FirewallError> {
        // It must not say what was found there, because that may be an address.
        let unreadable = || FirewallError::NftError("the listing cannot be read".to_owned());
        let mut listing = Self::default();
        let mut set = "";
        // Newer versions of `nft` add the number of elements as a comment.
        let mut lines = text
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default().trim())
            .filter(|line| !line.is_empty());
        while let Some(line) = lines.next() {
            if let Some(name) = line.strip_prefix("set ") {
                set = name.split(' ').next().unwrap_or_default();
            }
            if let Some(first) = line.strip_prefix("elements = {") {
                let mut elements = first.to_owned();
                while !elements.contains('}') {
                    elements.push_str(lines.next().ok_or_else(unreadable)?);
                }
                for element in elements.trim_end_matches('}').split(',') {
                    let mut words = element.split_whitespace();
                    let (Some(address), Some("."), Some(port)) =
                        (words.next(), words.next(), words.next())
                    else {
                        return Err(unreadable());
                    };
                    listing.connections.insert(Connection {
                        is_udp: set.starts_with("udp"),
                        address: address.parse().map_err(|_| unreadable())?,
                        from_port: port.to_owned(),
                    });
                }
                continue;
            }
            let mut words: Vec<&str> = line.split(' ').collect();
            if let Some(at) = words.iter().position(|word| *word == "counter")
                && let Some(["packets", packets, "bytes", _]) = words.get(at + 1..at + 5)
            {
                listing.not_recorded += packets.parse::<u64>().map_err(|_| unreadable())?;
                words.drain(at + 1..at + 5);
            }
            let _ = writeln!(listing.rules, "{}", words.join(" "));
        }
        Ok(listing)
    }
}

/// What a look found out about the time since the last one.
#[derive(Debug, Default)]
pub struct Found {
    /// New TCP connections that nothing explains.
    pub connections: u64,
    /// The same for UDP flows.
    pub udp: u64,
    /// For how many seconds there may have been others.
    pub missed_secs: u64,
    /// Whether somebody removed or changed the table.
    pub was_changed: bool,
    /// Why the table cannot be loaded or read, if so.
    pub failure: Option<FirewallError>,
}

/// Keeps the table loaded and reads it.
pub struct ConnectionWatch {
    /// `None` on a system that has no such table.
    table: Option<Arc<dyn FirewallBackend>>,
    ruleset: String,
    /// The rules as `nft` prints them, once that is known.
    expected: Option<String>,
    /// When the last look was.
    looked_at: Option<u64>,
    /// What was there at the last look. `None` while the table is not loaded.
    last: Option<Listing>,
}

impl ConnectionWatch {
    /// Watch with the table of `firewall`. The account `daemon_user` is left out.
    #[must_use]
    pub fn new(firewall: &dyn FirewallBackend, daemon_user: &str) -> Self {
        Self {
            table: firewall.connection_table(),
            ruleset: render(daemon_user),
            expected: None,
            looked_at: None,
            last: None,
        }
    }

    /// Whether the last look is a minute old, or there was none.
    #[must_use]
    pub fn is_due(&self, uptime: u64) -> bool {
        self.looked_at
            .is_none_or(|at| uptime.saturating_sub(at) >= LOOK_EVERY_SECS)
    }

    /// Count the connections since the last look that `is_explained` does not know the address of. The first look loads
    /// the table. `uptime` is a monotonic clock that stands still while the computer sleeps. `None` if this system
    /// records no connections.
    pub fn look(&mut self, uptime: u64, is_explained: impl Fn(IpAddr) -> bool) -> Option<Found> {
        let table = Arc::clone(self.table.as_ref()?);
        let secs = uptime.saturating_sub(self.looked_at.unwrap_or(uptime));
        self.looked_at = Some(uptime);
        let mut found = Found::default();
        let missed = match self.last.take() {
            None => {
                found.failure = self.load(&*table).err();
                true
            }
            Some(last) => match self.read(&*table) {
                Err(failure) => {
                    // Whatever is wrong with it, a new one may work.
                    found.failure = self.load(&*table).err().or(Some(failure));
                    true
                }
                Ok(None) => {
                    found.was_changed = true;
                    found.failure = self.load(&*table).err();
                    true
                }
                Ok(Some(now)) => {
                    for connection in now.connections.difference(&last.connections) {
                        if !is_explained(connection.address) {
                            let number = if connection.is_udp {
                                &mut found.udp
                            } else {
                                &mut found.connections
                            };
                            *number += 1;
                        }
                    }
                    let missed = now.not_recorded != last.not_recorded || secs >= KEPT_SECS;
                    self.last = Some(now);
                    missed
                }
            },
        };
        if missed {
            found.missed_secs = secs;
        }
        Some(found)
    }

    fn load(&mut self, table: &dyn FirewallBackend) -> Result<(), FirewallError> {
        table.apply_ruleset(&self.ruleset)?;
        self.last = Some(Listing::default());
        Ok(())
    }

    /// What the table holds. `None` if it is gone or does not have the rules that it should.
    fn read(&mut self, table: &dyn FirewallBackend) -> Result<Option<Listing>, FirewallError> {
        let Some(text) = table.read_active_ruleset()? else {
            return Ok(None);
        };
        let listing = Listing::read(&text)?;
        if self.expected.as_ref() != Some(&listing.rules) {
            // They are not known yet, or an upgraded `nft` prints them differently.
            let expected = Listing::read(&table.expected_listing(&self.ruleset)?)?;
            if self.expected.insert(expected.rules) != &listing.rules {
                return Ok(None);
            }
        }
        Ok(Some(listing))
    }
}

/// The count that is not reported yet, kept across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionCount {
    count: UnnamedConnections,
    /// For how many seconds counting has failed. `None` if it works.
    failing_secs: Option<u64>,
    /// Whether the ally was told so.
    failure_reported: bool,
}

/// What to tell the ally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountReport {
    /// The numbers of a day.
    Numbers(vigil_core::UnnamedConnectionsReport),
    /// The device cannot count.
    Unknown,
}

impl ConnectionCount {
    /// Add what a look found at `now`. Returns whether there is something to save.
    pub fn add(&mut self, found: &Found, now: u64) -> bool {
        let before = self.clone();
        // This only counts, so there is nothing that it ended.
        self.count.count(found.connections, found.udp, None, now);
        self.count.miss(found.missed_secs);
        if found.failure.is_some() {
            let failing_secs = self.failing_secs.get_or_insert(0);
            *failing_secs = failing_secs.saturating_add(found.missed_secs);
        } else {
            self.failing_secs = None;
            self.failure_reported = false;
        }
        *self != before
    }

    /// Nobody counted for `secs`, because the daemon did not run.
    pub const fn miss(&mut self, secs: u64) {
        self.count.miss(secs);
    }

    /// What to report at `now`: the numbers once a day, or once that they are unknown. While counting fails there are
    /// no numbers, because a 0 would look like a quiet day.
    pub fn take_report(&mut self, now: u64) -> Option<CountReport> {
        let Some(failing_secs) = self.failing_secs else {
            return self.count.take_report(now).map(CountReport::Numbers);
        };
        if self.failure_reported || failing_secs < FAILING_SECS_TO_REPORT {
            return None;
        }
        self.failure_reported = true;
        Some(CountReport::Unknown)
    }

    /// Whether the last look failed.
    #[must_use]
    pub const fn is_failing(&self) -> bool {
        self.failing_secs.is_some()
    }

    /// The numbers since the last report. `None` if the device cannot count, or has not begun.
    #[must_use]
    pub fn so_far(&self) -> Option<&UnnamedConnections> {
        let is_known = !self.is_failing() && self.count.since().is_some();
        is_known.then_some(&self.count)
    }
}

/// A table for tests, which records the connections that the test makes.
#[derive(Debug, Default)]
pub struct InMemoryConnections(Mutex<InMemoryTable>);

#[derive(Debug, Default)]
struct InMemoryTable {
    ruleset: Option<String>,
    /// The set and the element.
    made: Vec<(&'static str, String)>,
    not_recorded: u64,
    fails: bool,
}

impl InMemoryConnections {
    #[allow(clippy::missing_panics_doc)]
    fn table(&self) -> MutexGuard<'_, InMemoryTable> {
        self.0.lock().expect("connections")
    }

    /// Connect to `address` from `from_port`, over UDP or TCP.
    pub fn connect(&self, address: IpAddr, from_port: u16, udp: bool) {
        let set = match (udp, address) {
            (false, IpAddr::V4(_)) => "tcp_v4",
            (false, IpAddr::V6(_)) => "tcp_v6",
            (true, IpAddr::V4(_)) => "udp_v4",
            (true, IpAddr::V6(_)) => "udp_v6",
        };
        let element = format!("{address} . {from_port} expires 4m59s");
        self.table().made.push((set, element));
    }

    /// The table has no room for another connection.
    pub fn overflow(&self) {
        self.table().not_recorded += 1;
    }

    /// Somebody removes the table.
    pub fn remove(&self) {
        *self.table() = InMemoryTable::default();
    }

    /// Whether loading and reading the table fails from now on.
    pub fn fail(&self, fails: bool) {
        self.table().fails = fails;
    }

    /// Whether the table is there.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.table().ruleset.is_some()
    }
}

impl FirewallBackend for InMemoryConnections {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        let mut table = self.table();
        if table.fails {
            return Err(FirewallError::NftError("load".to_owned()));
        }
        *table = InMemoryTable {
            ruleset: Some(ruleset.to_owned()),
            ..InMemoryTable::default()
        };
        Ok(())
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        let table = self.table();
        if table.fails {
            return Err(FirewallError::NftError("list".to_owned()));
        }
        Ok(table.ruleset.as_ref().map(|ruleset| {
            let counter = format!("counter packets {} bytes 9 ", table.not_recorded);
            let mut text = ruleset.replace("counter ", &counter);
            for (set, _, _) in SETS {
                let made = table.made.iter().filter(|(of, _)| *of == set);
                let made: Vec<&str> = made.map(|(_, element)| element.as_str()).collect();
                if !made.is_empty() {
                    let start = format!("set {set} {{\n");
                    let elements = format!("{start}elements = {{ {} }}\n", made.join(",\n"));
                    text = text.replace(&start, &elements);
                }
            }
            text
        }))
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        Ok(ruleset.to_owned())
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        self.remove();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{CONNECTIONS, InMemoryFirewallBackend};

    const T0: u64 = 1_797_600_000;
    const DAY: u64 = 24 * 3_600;

    fn ip(address: &str) -> IpAddr {
        address.parse().expect("address")
    }

    struct Computer {
        table: Arc<InMemoryConnections>,
        watch: ConnectionWatch,
        uptime: u64,
    }

    impl Computer {
        fn new() -> Self {
            let table = Arc::new(InMemoryConnections::default());
            let firewall = InMemoryFirewallBackend::recording(Arc::clone(&table));
            let watch = ConnectionWatch::new(&firewall, "_vigil");
            Self {
                table,
                watch,
                uptime: 100,
            }
        }

        /// Look after `secs`. A lookup gave `198.51.100.7` and `2001:db8::7`.
        fn look(&mut self, secs: u64) -> Found {
            self.uptime += secs;
            let named = [ip("198.51.100.7"), ip("2001:db8::7")];
            let found = self
                .watch
                .look(self.uptime, |address| named.contains(&address));
            found.expect("it records connections")
        }

        fn numbers(&mut self, secs: u64) -> (u64, u64, u64) {
            let found = self.look(secs);
            assert!(!found.was_changed && found.failure.is_none());
            (found.connections, found.udp, found.missed_secs)
        }
    }

    #[test]
    fn what_nothing_explains_counts_once() {
        let mut computer = Computer::new();
        assert_eq!(computer.numbers(0), (0, 0, 0));
        assert!(computer.table.is_loaded());
        computer.table.connect(ip("198.51.100.7"), 4_000, false);
        computer.table.connect(ip("2001:db8::7"), 4_000, true);
        assert_eq!(computer.numbers(60), (0, 0, 0));
        computer.table.connect(ip("198.51.100.8"), 4_000, false);
        computer.table.connect(ip("198.51.100.8"), 4_001, false);
        computer.table.connect(ip("2001:db8::8"), 4_000, false);
        computer.table.connect(ip("198.51.100.8"), 4_000, true);
        computer.table.connect(ip("2001:db8::8"), 4_000, true);
        assert_eq!(computer.numbers(60), (3, 2, 0));
        assert_eq!(computer.numbers(60), (0, 0, 0), "they are still there");
    }

    #[test]
    fn a_full_table_and_a_late_look_miss_something() {
        let mut computer = Computer::new();
        computer.look(0);
        computer.table.overflow();
        computer.table.connect(ip("198.51.100.8"), 1, false);
        assert_eq!(computer.numbers(60), (1, 0, 60));
        assert_eq!(computer.numbers(299), (0, 0, 0));
        assert_eq!(computer.numbers(300), (0, 0, 300));
    }

    #[test]
    fn a_table_that_was_removed_or_changed_is_loaded_again() {
        let mut computer = Computer::new();
        computer.look(0);
        for change in 0..2 {
            if change == 0 {
                computer.table.remove();
            } else {
                let mut table = computer.table.table();
                let ruleset = table.ruleset.as_mut().expect("loaded");
                *ruleset = ruleset.replace("        jump record\n", "");
            }
            let found = computer.look(60);
            assert!(found.was_changed && found.failure.is_none());
            assert_eq!(found.missed_secs, 60);
            computer.table.connect(ip("198.51.100.8"), 1, false);
            assert_eq!(computer.numbers(60), (1, 0, 0));
        }
    }

    #[test]
    fn a_failure_is_unknown_and_never_a_quiet_day() {
        let mut computer = Computer::new();
        let mut count = ConnectionCount::default();
        assert_eq!(count.so_far(), None, "nobody has looked");
        computer.table.fail(true);
        count.add(&computer.look(0), T0);
        assert_eq!(count.so_far(), None);
        count.add(&computer.look(299), T0 + 299);
        assert_eq!(count.take_report(T0 + 299), None);
        count.add(&computer.look(1), T0 + 300);
        assert_eq!(count.take_report(T0 + 300), Some(CountReport::Unknown));
        count.add(&computer.look(DAY), T0 + 300 + DAY);
        assert_eq!(count.take_report(T0 + 300 + DAY), None, "said once");

        computer.table.fail(false);
        assert!(count.add(&computer.look(60), T0 + 360 + DAY));
        assert!(count.so_far().is_some());
        let Some(CountReport::Numbers(report)) = count.take_report(T0 + 360 + DAY) else {
            panic!("no numbers");
        };
        assert_eq!((report.connections, report.udp), (0, 0));
        assert_eq!(report.not_counted_secs, Some(360 + DAY));

        computer.table.fail(true);
        let found = computer.look(60);
        assert!(found.failure.is_some(), "also when reading");
        assert!(!found.was_changed);
    }

    #[test]
    fn a_system_without_such_a_table_says_nothing() {
        let mut watch = ConnectionWatch::new(&InMemoryFirewallBackend::new(), "_vigil");
        assert!(watch.look(0, |_| false).is_none());
    }

    #[test]
    fn a_listing_of_nft_is_read() {
        let text = include_str!("../testdata/nft/connections.txt");
        let live = Listing::read(text).expect("live");
        let reference = include_str!("../testdata/nft/connections_reference.txt");
        let reference = Listing::read(&CONNECTIONS.listing_as_live(reference)).expect("reference");
        assert_eq!(live.rules, reference.rules);
        assert!(reference.connections.is_empty());
        assert_eq!((live.connections.len(), live.not_recorded), (5, 0));
        let full = text.replace("packets 0 bytes 0", "packets 2 bytes 120");
        let full = Listing::read(&full).expect("full");
        assert_eq!((full.rules, full.not_recorded), (live.rules, 2));
        let connection = |address: &str, from_port: &str, is_udp| Connection {
            is_udp,
            address: ip(address),
            from_port: from_port.to_owned(),
        };
        for known in [
            connection("203.0.113.9", "48532", false),
            connection("2001:db8::9", "47308", false),
            connection("203.0.113.9", "38599", true),
        ] {
            assert!(live.connections.contains(&known));
        }
    }

    #[test]
    fn a_listing_that_cannot_be_read_is_an_error_without_an_address() {
        for elements in [
            "203.0.113.9",
            "x . 1",
            "203.0.113.9 . 1",
            "203.0.113.9 . 1, }",
        ] {
            let text = format!("set tcp_v4 {{\nelements = {{ {elements}\n");
            let err = Listing::read(&text).expect_err("refused").to_string();
            assert!(!err.contains("203"));
        }
        assert!(Listing::read("counter packets many bytes 1").is_err());
    }
}
