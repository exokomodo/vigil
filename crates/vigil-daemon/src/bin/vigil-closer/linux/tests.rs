//! These end real processes, and only ones that they started themselves.
//!
//! The control group and the account come from files that the test writes, because they depend on where the tests run.
//! All else is what the kernel says.

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;

use tempfile::TempDir;

use super::*;

const PERSON: &str = "Uid:\t1000\t1000\t1000\t1000\n";
const SESSION: &str = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n";

/// Does not end when it is asked to.
const STUBBORN: &str = "trap '' TERM; echo ready; read line";

/// Becomes another program when it is asked to end.
const BECOMES_ANOTHER: &str = "trap 'exec sleep 60' TERM; echo ready; while :; do read line; done";

/// A process of the test, and what `/proc` says about it.
struct Program {
    child: Child,
    dir: TempDir,
}

impl Program {
    fn start(command: &mut Command) -> Self {
        let child = command.stdin(Stdio::piped()).spawn().expect("start");
        let dir = tempfile::tempdir().expect("tempdir");
        let program = Self { child, dir };
        fs::create_dir(program.file("")).expect("directory");
        for file in ["stat", "comm"] {
            let real = format!("/proc/{}/{file}", program.pid());
            symlink(real, program.file(file)).expect("link");
        }
        program.write("status", PERSON);
        program.write("cgroup", SESSION);
        // `spawn` can return a moment before the kernel gives the process its new name.
        let path = Path::new(command.get_program());
        let name = path.file_name().expect("name").to_string_lossy();
        while fs::read_to_string(program.file("comm")).expect("name") != format!("{name}\n") {
            thread::sleep(Duration::from_millis(1));
        }
        program
    }

    fn sleep() -> Self {
        Self::start(Command::new("sleep").arg("60"))
    }

    fn shell(script: &str) -> Self {
        let mut shell = Command::new("sh");
        let mut program = Self::start(shell.args(["-c", script]).stdout(Stdio::piped()));
        let output = program.child.stdout.as_mut().expect("output");
        let mut line = String::new();
        BufReader::new(output).read_line(&mut line).expect("line");
        assert_eq!(line, "ready\n");
        program
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(self.pid().to_string()).join(name)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.file(name), text).expect("write");
    }

    fn order(&self) -> CloseOrder {
        let observed = observe(self.dir.path(), self.pid()).expect("a process");
        CloseOrder::new(self.pid(), &observed)
    }

    fn closer(&self, patience: Duration) -> Closer {
        Closer {
            proc_dir: self.dir.path().to_owned(),
            patience,
        }
    }

    fn close(&self, order: &CloseOrder) -> CloserAnswer {
        self.closer(Duration::from_millis(200)).close(order)
    }

    /// The signal that ended it.
    fn ended_by(&mut self) -> Option<i32> {
        self.child.wait().expect("wait").signal()
    }

    fn assert_untouched(&mut self) {
        thread::sleep(Duration::from_millis(100));
        assert_eq!(self.child.try_wait().expect("wait"), None, "it was ended");
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // Fails if it was waited for, and then nothing is left to do.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn refused(refusal: CloserRefusal) -> CloserAnswer {
    CloserAnswer::Refused(refusal)
}

#[test]
fn a_program_is_asked_to_end() {
    let mut program = Program::sleep();
    let closer = program.closer(PATIENCE);
    assert_eq!(closer.close(&program.order()), CloserAnswer::Closed);
    assert_eq!(program.ended_by(), Some(Signal::TERM.as_raw()));
}

#[test]
fn a_program_that_does_not_end_is_ended_by_force() {
    let mut program = Program::shell(STUBBORN);
    assert_eq!(program.close(&program.order()), CloserAnswer::Closed);
    assert_eq!(program.ended_by(), Some(Signal::KILL.as_raw()));
}

#[test]
fn a_process_that_differs_from_the_order_is_left_alone() {
    let mut program = Program::sleep();
    let right = program.order();

    let mut order = right.clone();
    order.start_time += 1;
    let other_start = refused(CloserRefusal::OtherStartTime);
    assert_eq!(program.close(&order), other_start);

    let mut order = right.clone();
    order.uid = 1001;
    let other_account = refused(CloserRefusal::OtherAccount);
    assert_eq!(program.close(&order), other_account);

    let mut order = right;
    order.comm_b64 = "Z2FtZQ==".to_owned();
    assert_eq!(program.close(&order), CloserAnswer::Changed);
    program.assert_untouched();
}

#[test]
fn a_process_that_no_order_may_end_is_left_alone() {
    let mut program = Program::sleep();
    let cases = [
        ("Uid:\t0\t0\t0\t0\n", SESSION, CloserRefusal::SystemAccount),
        (
            "Uid:\t998\t998\t998\t998\n",
            "0::/user.slice/user-998.slice/session-c1.scope\n",
            CloserRefusal::SystemAccount,
        ),
        // Real account of a person, rights of root.
        (
            "Uid:\t1000\t0\t0\t0\n",
            SESSION,
            CloserRefusal::OtherAccount,
        ),
        (
            PERSON,
            "0::/system.slice/sync@alice.service\n",
            CloserRefusal::OutsideSession,
        ),
        (PERSON, "", CloserRefusal::CannotRead),
        ("", SESSION, CloserRefusal::CannotRead),
    ];
    for (place, (status, cgroup, refusal)) in cases.into_iter().enumerate() {
        program.write("status", PERSON);
        program.write("cgroup", SESSION);
        let mut order = program.order();
        program.write("status", status);
        program.write("cgroup", cgroup);
        if let Some(observed) = observe(program.dir.path(), program.pid()) {
            order = CloseOrder::new(program.pid(), &observed);
        }
        assert_eq!(program.close(&order), refused(refusal), "case {place}");
    }
    program.assert_untouched();
}

#[test]
fn a_program_that_is_never_closed_is_left_alone() {
    let programs = tempfile::tempdir().expect("tempdir");
    // Not `sleep` under another name: where one program is all the coreutils, it goes by its name and ends at once.
    let bash = ["/usr/bin/bash", "/bin/bash"].into_iter();
    let bash = bash.map(Path::new).find(|path| path.exists());
    for name in ["orca", "swaylock", "gnome-shell", "xterm"] {
        let path = programs.path().join(name);
        symlink(bash.expect("bash"), &path).expect("link");
        let mut program = Program::start(Command::new(path).args(["-c", "read line"]));
        let never = refused(CloserRefusal::NeverClosed);
        assert_eq!(program.close(&program.order()), never, "{name}");
        program.assert_untouched();
    }
}

#[test]
fn a_program_that_becomes_another_one_while_it_is_held_gets_no_second_signal() {
    let mut program = Program::shell(BECOMES_ANOTHER);
    let closer = program.closer(Duration::from_secs(1));
    assert_eq!(closer.close(&program.order()), CloserAnswer::Changed);
    program.assert_untouched();
    let name = fs::read_to_string(program.file("comm")).expect("name");
    assert_eq!(name, "sleep\n");
}

#[test]
fn a_program_that_gets_more_rights_while_it_is_held_gets_no_second_signal() {
    for (file, text, refusal) in [
        (
            "status",
            "Uid:\t1000\t0\t0\t0\n",
            CloserRefusal::OtherAccount,
        ),
        (
            "cgroup",
            "0::/system.slice/x.service\n",
            CloserRefusal::OutsideSession,
        ),
    ] {
        let mut program = Program::shell(STUBBORN);
        let order = program.order();
        let closer = program.closer(Duration::from_secs(1));
        let answer = thread::scope(|scope| {
            let answer = scope.spawn(|| closer.close(&order));
            thread::sleep(Duration::from_millis(300));
            program.write(file, text);
            answer.join().expect("answer")
        });
        assert_eq!(answer, refused(refusal));
        program.assert_untouched();
    }
}

#[test]
fn a_process_that_ended_is_gone_and_a_thread_is_not_a_process() {
    let mut program = Program::sleep();
    let order = program.order();
    program.child.kill().expect("kill");
    // Until somebody waits for it, its files are still there.
    let held = HeldProcess::open(order.pid).expect("a hold");
    assert!(held.has_ended_within(PATIENCE));
    assert_eq!(program.close(&order), CloserAnswer::AlreadyGone);
    program.child.wait().expect("wait");
    assert_eq!(program.close(&order), CloserAnswer::AlreadyGone);

    let of_a_thread = thread::spawn(|| {
        let link = fs::read_link("/proc/thread-self").expect("link");
        let number = link.file_name().expect("number").to_string_lossy();
        HeldProcess::open(number.parse().expect("number")).err()
    });
    let error = of_a_thread.join().expect("join");
    // And not that it is gone.
    assert!(error.is_some_and(|err| err != Errno::SRCH), "{error:?}");
}

/// Sends `message` as a client that has the path of the socket, and returns the answer.
fn ask(message: &[u8], owner: impl FnOnce(&Path)) -> CloserAnswer {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("closer.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let mut client = UnixStream::connect(&path).expect("connect");
    let (mut stream, _) = listener.accept().expect("accept");
    owner(&path);
    client.write_all(message).expect("send");
    answer(&mut stream, &Closer::default()).expect("answer")
}

#[test]
fn only_one_whole_line_is_an_order() {
    let malformed = refused(CloserRefusal::Malformed);
    let start = Instant::now();
    let long = vec![b' '; MAX_CLOSER_REQUEST_BYTES + 1];
    let two_lines = b"{\"version\":1,\"request\":\"self_test\"}\n{}\n";
    for message in [&b"\n"[..], b"close everything\n", &long, two_lines] {
        assert_eq!(ask(message, |_| {}), malformed);
    }
    let other = b"{\"version\":2}\n";
    assert_eq!(ask(other, |_| {}), refused(CloserRefusal::UnknownVersion));
    assert!(start.elapsed() < ORDER_TIME, "it waited for more");
}

#[test]
fn a_connection_that_sends_no_whole_order_ends_by_itself() {
    let start = Instant::now();
    let message = b"{\"version\":1,\"request\":\"self_test\"}";
    assert_eq!(ask(message, |_| {}), refused(CloserRefusal::TooSlow));
    assert!(start.elapsed() < 5 * ORDER_TIME);
}

#[test]
fn an_order_from_an_account_that_does_not_own_the_socket_is_refused() {
    // Another owner needs root, so a file of root takes the place of the socket. `make test/deb` tries another caller.
    let message = b"{\"version\":1,\"request\":\"self_test\"}\n";
    let mine = tempfile::tempdir().expect("tempdir");
    let owner = |path: &Path| fs::metadata(path).expect("metadata").st_uid();
    assert_ne!(
        owner(mine.path()),
        owner(Path::new("/")),
        "run this as an ordinary user"
    );
    let answer = ask(message, |path| {
        fs::remove_file(path).expect("remove");
        symlink("/", path).expect("link");
    });
    assert_eq!(answer, refused(CloserRefusal::Caller));

    let (mut stream, _client) = UnixStream::pair().expect("a pair without a path");
    let answer = super::answer(&mut stream, &Closer::default()).expect("answer");
    assert_eq!(answer, refused(CloserRefusal::Caller));
}
