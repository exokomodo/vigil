//! What the daemon may ask of `vigil-closer`, the helper that ends a program on Linux, and what the helper refuses.
//!
//! The helper has the right to end programs of other accounts, so it checks everything itself and does nothing that
//! the order does not say. An order names one process by four facts, and all have to match what the kernel says. It has
//! no field for a command, a signal or a path. The daemon only asks for the self-test yet (#262).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::never_closed::is_never_closed;

/// Version of the messages between the daemon and the helper. The helper refuses any other one.
pub const CLOSER_VERSION: u32 = 1;

/// Longest message that the helper reads, in bytes, without the line break that ends it.
pub const MAX_CLOSER_REQUEST_BYTES: usize = 1024;

/// Longest process name that Linux keeps, in bytes.
const MAX_PROCESS_NAME_BYTES: usize = 15;

/// One message to the helper, as a line of JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloserMessage {
    /// [`CLOSER_VERSION`].
    pub version: u32,
    /// What to do.
    pub request: CloserRequest,
}

/// What the helper can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloserRequest {
    /// End one process.
    Close(CloseOrder),
    /// Find out whether the helper could end a process of another account, without ending one.
    SelfTest,
}

/// The process to end. A number alone could belong to another process by the time the helper looks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseOrder {
    /// Number of the process.
    pub pid: u32,
    /// When it started, in clock ticks since the computer started, as in `/proc/<pid>/stat`.
    pub start_time: u64,
    /// Number of the account that it runs under.
    pub uid: u32,
    /// Its name as Linux keeps it, which can be any bytes, in base64.
    pub comm_b64: String,
}

/// What the helper answers, as a line of JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloserAnswer {
    /// The process ended.
    Closed,
    /// It had ended before the helper did anything.
    AlreadyGone,
    /// It has another name than in the order and runs on. The daemon has to look again.
    Changed,
    /// It was ended by force and still runs.
    StillRunning,
    /// The helper could end a process.
    SelfTestPassed,
    /// Nothing more was done, for this reason.
    Refused(CloserRefusal),
}

/// Why the helper refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloserRefusal {
    /// The account that asked does not own the socket.
    Caller,
    /// The message did not arrive in time.
    TooSlow,
    /// The message is too long, was cut short, or says something that the helper does not know.
    Malformed,
    /// The message has another version.
    UnknownVersion,
    /// The kernel gave no hold on the process. It does this for the number of a thread, for example.
    CannotOpen,
    /// What the kernel says about the process cannot be read or understood.
    CannotRead,
    /// Another process has this number now.
    OtherStartTime,
    /// It runs under another account than in the order, or under more than one.
    OtherAccount,
    /// The account is not one of a person.
    SystemAccount,
    /// It is not part of a session of its account. This is so for services and for containers with accounts of
    /// their own.
    OutsideSession,
    /// The program is on the list of those that Vigil never closes.
    NeverClosed,
    /// The kernel did not let the helper send a signal.
    NotPermitted,
}

impl CloserRequest {
    /// Read a message without the line break that ends it.
    ///
    /// # Errors
    ///
    /// Returns the [`CloserRefusal`] to answer with.
    pub fn parse(message: &[u8]) -> Result<Self, CloserRefusal> {
        if message.len() > MAX_CLOSER_REQUEST_BYTES {
            return Err(CloserRefusal::Malformed);
        }
        let value: Value = serde_json::from_slice(message).map_err(|_| CloserRefusal::Malformed)?;
        match value.get("version").and_then(Value::as_u64) {
            Some(version) if version == u64::from(CLOSER_VERSION) => {}
            Some(_) => return Err(CloserRefusal::UnknownVersion),
            None => return Err(CloserRefusal::Malformed),
        }
        // From the bytes and not from `value`, which would hide a field that is there twice.
        let message: CloserMessage =
            serde_json::from_slice(message).map_err(|_| CloserRefusal::Malformed)?;
        match &message.request {
            Self::Close(order) if !order.is_well_formed() => Err(CloserRefusal::Malformed),
            _ => Ok(message.request),
        }
    }
}

impl CloseOrder {
    /// An order for the process `pid`, which the caller has read as `process`.
    #[must_use]
    pub fn new(pid: u32, process: &ObservedProcess) -> Self {
        Self {
            pid,
            start_time: process.start_time,
            uid: process.uids[0],
            comm_b64: STANDARD.encode(&process.comm),
        }
    }

    fn is_well_formed(&self) -> bool {
        self.pid > 1
            && i32::try_from(self.pid).is_ok()
            && STANDARD
                .decode(&self.comm_b64)
                .is_ok_and(|comm| (1..=MAX_PROCESS_NAME_BYTES).contains(&comm.len()))
    }

    /// Why `process` must not be ended for this order, or `None` if it may be.
    #[must_use]
    pub fn objection(&self, process: &ObservedProcess) -> Option<CloserAnswer> {
        let refusal = if process.start_time != self.start_time {
            CloserRefusal::OtherStartTime
        } else if process.uids.iter().any(|uid| *uid != self.uid) {
            CloserRefusal::OtherAccount
        } else if !is_account_of_a_person(self.uid) {
            CloserRefusal::SystemAccount
        } else if process.session_uid != Some(self.uid) {
            CloserRefusal::OutsideSession
        } else if is_never_closed(&String::from_utf8_lossy(&process.comm)) {
            CloserRefusal::NeverClosed
        } else if STANDARD.encode(&process.comm) != self.comm_b64 {
            return Some(CloserAnswer::Changed);
        } else {
            return None;
        };
        Some(CloserAnswer::Refused(refusal))
    }
}

/// Whether an account number can be one of a person. Numbers below 1000 are for the system. Those from 60514 to 65535
/// are for sign-in screens, for services with an account of their own, and for `nobody`, as systemd divides them.
#[must_use]
pub const fn is_account_of_a_person(uid: u32) -> bool {
    matches!(uid, 1000..=60_513 | 65_536..=0xFFFF_FFFE)
}

/// What the kernel says about a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProcess {
    /// When it started, in clock ticks since the computer started.
    pub start_time: u64,
    /// The accounts it runs under: real, effective, saved and for files.
    pub uids: [u32; 4],
    /// Its name as Linux keeps it.
    pub comm: Vec<u8>,
    /// The account whose session it is part of. `None` if it is not in a session, as services are not.
    pub session_uid: Option<u32>,
}

impl ObservedProcess {
    /// Read the files `stat`, `status`, `comm` and `cgroup` of a process in `/proc`. `None` if one of them does not say
    /// what it should.
    #[must_use]
    pub fn from_proc(stat: &[u8], status: &[u8], comm: &[u8], cgroup: &[u8]) -> Option<Self> {
        Some(Self {
            start_time: start_time(stat)?,
            uids: uids(status)?,
            comm: comm.strip_suffix(b"\n")?.to_vec(),
            session_uid: session_uid(control_group(cgroup)?),
        })
    }
}

/// The name stands in brackets and can hold brackets and spaces itself, so the fields are counted from the last one.
fn start_time(stat: &[u8]) -> Option<u64> {
    /// It is field 22, and the first one after the name is field 3.
    const FIELDS_BEFORE: usize = 22 - 3;
    let end_of_name = stat.iter().rposition(|byte| *byte == b')')?;
    let fields = std::str::from_utf8(&stat[end_of_name + 1..]).ok()?;
    fields.split_whitespace().nth(FIELDS_BEFORE)?.parse().ok()
}

/// Linux writes a line break in the name as `\n`, so no name can look like this line.
fn uids(status: &[u8]) -> Option<[u32; 4]> {
    let line = status
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"Uid:"))?;
    let numbers: Vec<u32> = std::str::from_utf8(line)
        .ok()?
        .split_whitespace()
        .map(|number| number.parse().ok())
        .collect::<Option<_>>()?;
    numbers.try_into().ok()
}

/// The path in the hierarchy that systemd manages. Without one nobody can tell whose session a process is in.
fn control_group(cgroup: &[u8]) -> Option<&str> {
    let line = cgroup
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"0::"))?;
    std::str::from_utf8(line).ok()
}

/// A user cannot move a process out of the group of their sessions, or into that of somebody else.
fn session_uid(control_group: &str) -> Option<u32> {
    let (slice, _) = control_group
        .strip_prefix("/user.slice/user-")?
        .split_once(".slice/")?;
    slice.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT_END: &[u8] =
        b" S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000000 200 18446744073709551615 0 0\n";
    const SESSION: &[u8] =
        b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-game.scope\n";

    fn stat(name: &[u8]) -> Vec<u8> {
        [b"42 (", name, b")", STAT_END].concat()
    }

    fn status(uids: &str) -> Vec<u8> {
        format!("Name:\tgame\nUmask:\t0022\nPid:\t42\nUid:\t{uids}\nGid:\t1000\t1000\t1000\t1000\n")
            .into_bytes()
    }

    fn observe(name: &[u8], uids: &str, cgroup: &[u8]) -> Option<ObservedProcess> {
        let comm = [name, b"\n"].concat();
        ObservedProcess::from_proc(&stat(name), &status(uids), &comm, cgroup)
    }

    fn game() -> ObservedProcess {
        observe(b"game", "1000\t1000\t1000\t1000", SESSION).expect("a process")
    }

    fn message(request: &str) -> Vec<u8> {
        format!(r#"{{"version":1,"request":{request}}}"#).into_bytes()
    }

    #[test]
    fn a_process_that_matches_in_everything_may_be_ended() {
        let process = game();
        assert_eq!(process.start_time, 98765);
        assert_eq!(process.uids, [1000; 4]);
        assert_eq!(process.session_uid, Some(1000));
        assert_eq!(CloseOrder::new(42, &process).objection(&process), None);
    }

    #[test]
    fn another_process_than_the_one_in_the_order_is_refused() {
        let order = CloseOrder::new(42, &game());
        let refused = |change: fn(&mut ObservedProcess)| {
            let mut process = game();
            change(&mut process);
            order.objection(&process)
        };
        let other_start = Some(CloserAnswer::Refused(CloserRefusal::OtherStartTime));
        assert_eq!(refused(|p| p.start_time += 1), other_start);
        let other_account = Some(CloserAnswer::Refused(CloserRefusal::OtherAccount));
        assert_eq!(refused(|p| p.uids = [1001; 4]), other_account);
        // Each of the four counts, so a program with the rights of another account is never touched.
        assert_eq!(refused(|p| p.uids[0] = 0), other_account);
        assert_eq!(refused(|p| p.uids[1] = 0), other_account);
        assert_eq!(refused(|p| p.uids[2] = 0), other_account);
        assert_eq!(refused(|p| p.uids[3] = 0), other_account);
        assert_eq!(
            refused(|p| p.comm = b"game2".to_vec()),
            Some(CloserAnswer::Changed)
        );
    }

    #[test]
    fn only_accounts_of_people_are_touched() {
        let refusal = |uid: u32| {
            let mut process = game();
            process.uids = [uid; 4];
            process.session_uid = Some(uid);
            CloseOrder::new(42, &process).objection(&process)
        };
        // The messages give the place in the list, because the log of a test is no place for account numbers.
        let first_without = |uids: &[u32], expected: Option<CloserAnswer>| {
            uids.iter().position(|uid| refusal(*uid) != expected)
        };
        // Root, a system account, a sign-in screen, a service with an account of its own, nobody, and no account.
        let system = [
            0,
            1,
            999,
            60_514,
            60_578,
            61_184,
            65_519,
            65_534,
            65_535,
            u32::MAX,
        ];
        let refused = Some(CloserAnswer::Refused(CloserRefusal::SystemAccount));
        assert_eq!(first_without(&system, refused), None);
        // The last two are from systemd-homed and from a directory service.
        let people = [1000, 1001, 60_001, 1_234_567_890];
        assert_eq!(first_without(&people, None), None);
    }

    #[test]
    fn a_process_outside_the_session_of_its_account_is_refused() {
        for cgroup in [
            "0::/system.slice/system-syncthing.slice/syncthing@alice.service",
            "0::/system.slice/docker-0123.scope",
            "0::/user.slice/user-1001.slice/session-2.scope",
            "0::/user.slice/user-1000.slice",
            "0::/user.slice",
            "0::/system.slice/user.slice/user-1000.slice/x.scope",
            "0::/../user.slice/user-1000.slice/x.scope",
            "0::/user.slice/user-.slice/x.scope",
            "0::/",
        ] {
            let process = observe(b"game", "1000 1000 1000 1000", cgroup.as_bytes());
            let process = process.expect("a process");
            assert_eq!(
                CloseOrder::new(42, &process).objection(&process),
                Some(CloserAnswer::Refused(CloserRefusal::OutsideSession)),
                "{cgroup}"
            );
        }
    }

    #[test]
    fn what_is_never_closed_is_refused_even_if_the_order_names_it() {
        for name in [
            "gnome-shell",
            "swaylock",
            "orca",
            "kitty",
            "vigil-closer",
            "gnome-session-b",
        ] {
            let mut process = game();
            process.comm = name.as_bytes().to_vec();
            assert_eq!(
                CloseOrder::new(42, &process).objection(&process),
                Some(CloserAnswer::Refused(CloserRefusal::NeverClosed)),
                "{name}"
            );
        }
    }

    #[test]
    fn a_name_cannot_pass_for_other_fields() {
        for name in [
            &b"a) S 1 2 3"[..],
            b"a b",
            b"a\nUid:\t0",
            b"\xff\xfe",
            b"(sd-pam",
        ] {
            let process = observe(name, "1000 1000 1000 1000", SESSION).expect("a process");
            assert_eq!(process.start_time, 98765);
            assert_eq!(process.comm, name);
            assert_eq!(CloseOrder::new(42, &process).objection(&process), None);
        }
    }

    #[test]
    fn what_cannot_be_understood_is_not_guessed() {
        let (stat, status) = (stat(b"game"), status("1000 1000 1000 1000"));
        let read = ObservedProcess::from_proc;
        assert!(read(&stat, &status, b"game\n", SESSION).is_some());
        assert_eq!(read(b"", &status, b"game\n", SESSION), None);
        assert_eq!(read(b"42 (game) S 1", &status, b"game\n", SESSION), None);
        assert_eq!(read(&stat, b"Name:\tgame\n", b"game\n", SESSION), None);
        assert_eq!(read(&stat, b"Uid:\t1000 1000\n", b"game\n", SESSION), None);
        assert_eq!(read(&stat, b"Uid:\t1 1 1 -1\n", b"game\n", SESSION), None);
        assert_eq!(read(&stat, &status, b"", SESSION), None);
        assert_eq!(read(&stat, &status, b"game\n", b""), None);
        // The older layout, in which systemd's own hierarchy has a name.
        let old = b"1:name=systemd:/user.slice/user-1000.slice/session-1.scope\n";
        assert_eq!(read(&stat, &status, b"game\n", old), None);
    }

    #[test]
    fn a_message_is_read_back_as_it_was_written() {
        for request in [
            CloserRequest::Close(CloseOrder::new(42, &game())),
            CloserRequest::SelfTest,
        ] {
            let message = CloserMessage {
                version: CLOSER_VERSION,
                request: request.clone(),
            };
            let json = serde_json::to_vec(&message).expect("json");
            assert_eq!(CloserRequest::parse(&json), Ok(request));
        }
        assert_eq!(
            CloserRequest::parse(&message(r#""self_test""#)),
            Ok(CloserRequest::SelfTest)
        );
        let refused = CloserAnswer::Refused(CloserRefusal::NeverClosed);
        let json = serde_json::to_string(&refused).expect("json");
        assert_eq!(json, r#"{"refused":"never_closed"}"#);
    }

    #[test]
    fn a_message_that_is_not_exactly_an_order_is_refused() {
        let good = r#"{"close":{"pid":42,"start_time":1,"uid":1000,"comm_b64":"Z2FtZQ=="}}"#;
        assert!(CloserRequest::parse(&message(good)).is_ok());
        let replaced = [
            ("}}", r#","signal":9}}"#),
            ("}}", r#","pid":43}}"#),
            (r#","uid":1000"#, ""),
            (r#""pid":42"#, r#""pid":0"#),
            (r#""pid":42"#, r#""pid":1"#),
            (r#""pid":42"#, r#""pid":-1"#),
            (r#""pid":42"#, r#""pid":4294967254"#),
            (r#""pid":42"#, r#""pid":"42""#),
            ("Z2FtZQ==", ""),
            ("Z2FtZQ==", "Z2FtZQ"),
            ("Z2FtZQ==", "game!"),
            // Sixteen bytes, which Linux never keeps.
            ("Z2FtZQ==", "MDEyMzQ1Njc4OWFiY2RlZg=="),
            ("close", "run"),
        ];
        for (place, (from, to)) in replaced.into_iter().enumerate() {
            let changed = good.replacen(from, to, 1);
            assert_ne!(changed, good);
            assert_eq!(
                CloserRequest::parse(&message(&changed)),
                Err(CloserRefusal::Malformed),
                "change {place}"
            );
        }
        let whole = message(good);
        let mut long = whole.clone();
        long.resize(MAX_CLOSER_REQUEST_BYTES + 1, b' ');
        assert!(CloserRequest::parse(&long[..MAX_CLOSER_REQUEST_BYTES]).is_ok());
        let extra_field = br#"{"version":1,"request":"self_test","path":"/"}"#;
        for bytes in [
            &long[..],
            &whole[..whole.len() - 1],
            b"",
            b"[]",
            b"\xff",
            extra_field,
        ] {
            assert_eq!(CloserRequest::parse(bytes), Err(CloserRefusal::Malformed));
        }
    }

    #[test]
    fn another_version_is_refused_whatever_else_it_says() {
        for version in ["0", "2", "4294967297"] {
            let message = format!(r#"{{"version":{version},"new":true}}"#);
            let refused = Err(CloserRefusal::UnknownVersion);
            assert_eq!(CloserRequest::parse(message.as_bytes()), refused);
        }
        let without = br#"{"request":"self_test"}"#;
        assert_eq!(CloserRequest::parse(without), Err(CloserRefusal::Malformed));
    }
}
