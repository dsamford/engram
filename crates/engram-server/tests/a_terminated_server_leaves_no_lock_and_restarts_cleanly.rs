#![allow(clippy::disallowed_methods)]
//! A server stopped by a termination signal — a pod stop or `systemctl stop`
//! (SIGTERM), Ctrl-C (SIGINT), Ctrl-Break on Windows — leaves its data
//! directory unlocked, and starts again on it at once.
//!
//! The stop used to close the audit trail and call `std::process::exit`,
//! which runs no destructors: the data directory's `LOCK` stayed behind,
//! naming a process that no longer ran. Where liveness cannot be proven (any
//! platform but Linux) the next start was refused until someone deleted it,
//! so every routine restart needed a human. Releasing it is only safe once
//! nothing can write under it, so the stop now finishes the database first —
//! what it was given answered, the WAL synced, every thread joined — and
//! then lets go of the lock.
//!
//! On Windows the signal is Ctrl-Break, sent to the server's own process
//! group from a console attached to it.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_audit::{BeaconStore, FileBeacons};
use engram_bolt::client::Client;
use engram_cypher::Value;
use engram_store::dirlock::LOCK_FILE;
use engram_test_tls::pki;

#[path = "../../engram-graph/tests/support/older_range_file.rs"]
mod older_range_file;

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let r = std::env::temp_dir().join(format!("engram-term-lock-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(r.join(d)).expect("dir");
        }
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The server's configuration: its keys, its trail exported as JSON Lines,
/// and the harness's `[tls]`, as a deployment serves.
fn config_text(r: &Root) -> String {
    format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
        lit(&r.p("conf/keystore")),
        lit(&r.p("conf/unlock")),
        lit(&r.p("audit")),
        lit(&r.p("beacons/beacons")),
        lit(&r.p("export/audit.jsonl")),
        pki().tls_section(),
    )
}

/// A server running, with the lines it says on stderr.
struct Running {
    child: Child,
    said: Receiver<String>,
    lines: Vec<String>,
}

impl Running {
    fn start(r: &Root) -> Running {
        Running::start_with(r, &["--data-dir".into(), r.p("data").into()])
    }

    /// [`Running::start`], with `args` in place of `--data-dir DIR`.
    fn start_with(r: &Root, args: &[std::ffi::OsString]) -> Running {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.arg("127.0.0.1:0")
            .arg("--config")
            .arg(r.p("conf/engram.toml"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // A process group of its own, so Ctrl-Break reaches the server and
        // nothing else, and a console with no window to deliver it through.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().expect("spawn the server");
        let stderr = child.stderr.take().expect("stderr");
        let (tx, said) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Running {
            child,
            said,
            lines: Vec::new(),
        }
    }

    fn drain(&mut self) {
        while let Ok(l) = self.said.try_recv() {
            self.lines.push(l);
        }
    }

    fn transcript(&mut self) -> String {
        self.drain();
        self.lines.join("\n")
    }

    /// The address it listens on, once its audit trail is running: the
    /// configuration's record is the trail's first.
    fn ready(&mut self, r: &Root) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            self.drain();
            let addr = self
                .lines
                .iter()
                .find_map(|l| l.split("listening on bolt+s://").nth(1))
                .and_then(|a| a.trim().parse::<SocketAddr>().ok());
            let trail = std::fs::read_to_string(r.p("export/audit.jsonl")).unwrap_or_default();
            if let Some(a) = addr {
                if trail.contains("\"event\":\"config\"") {
                    return a;
                }
            }
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                panic!("the server exited ({status}) before it served:\n{}", self.transcript());
            }
            assert!(Instant::now() < deadline, "the server never served:\n{}", self.transcript());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Send the termination signal, and wait for the process to end.
    fn terminate(&mut self) -> std::process::ExitStatus {
        signal(&self.child);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                panic!("the server did not stop within 60 s of its signal:\n{}", self.transcript());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// SIGTERM, as a pod stop sends it.
#[cfg(unix)]
fn signal(child: &Child) {
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success(), "kill -TERM failed: {sent}");
}

/// Ctrl-Break, sent to the server's process group from its own console: a
/// PowerShell attaches to that console and raises the event there, the one
/// way to deliver it without code of this test's own calling Win32.
#[cfg(windows)]
fn signal(child: &Child) {
    let pid = child.id();
    let script = format!(
        "$sig = '[DllImport(\"kernel32.dll\")] public static extern bool FreeConsole(); \
         [DllImport(\"kernel32.dll\")] public static extern bool AttachConsole(uint p); \
         [DllImport(\"kernel32.dll\")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'\n\
         $k = Add-Type -MemberDefinition $sig -Name Ctl -Namespace EngramTest -PassThru\n\
         [void]$k::FreeConsole()\n\
         if (-not $k::AttachConsole({pid})) {{ exit 2 }}\n\
         if (-not $k::GenerateConsoleCtrlEvent(1, {pid})) {{ exit 3 }}\n\
         exit 0\n"
    );
    let sent = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .output()
        .expect("run powershell");
    assert!(
        sent.status.success(),
        "Ctrl-Break could not be sent ({}): {}",
        sent.status,
        String::from_utf8_lossy(&sent.stderr)
    );
}

fn count(c: &mut Client, cypher: &str) -> i64 {
    match c.query(cypher).expect("the query runs").first() {
        Some(Value::Int(n)) => *n,
        Some(Value::List(row)) => match row.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("expected one integer, got {other:?}"),
        },
        other => panic!("expected one integer, got {other:?}"),
    }
}

fn beaconed(r: &Root) -> u64 {
    FileBeacons::new(r.p("beacons/beacons"))
        .latest()
        .expect("read the beacons")
        .map_or(0, |b| b.len)
}

#[test]
fn a_terminated_server_leaves_no_lock_and_restarts_cleanly() {
    let r = Root::new("restart");
    std::fs::write(r.p("conf/engram.toml"), config_text(&r)).expect("write the configuration");
    let lock = r.p("data").join(LOCK_FILE);

    let mut first = Running::start(&r);
    let addr = first.ready(&r);
    assert!(lock.exists(), "a serving server holds no lock on its data directory");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for i in 0..5 {
        c.run(&format!("CREATE (:Kept {{n: {i}}})")).expect("an acknowledged write");
    }
    drop(c);
    let before = beaconed(&r);
    let status = first.terminate();
    let said = first.transcript();
    assert!(status.success(), "the server did not stop cleanly on its signal: {status}\n{said}");
    assert!(
        !lock.exists(),
        "the stopped server left its data directory's LOCK ({}): the next start is refused as if \
         another server held it\n{said}",
        lock.display()
    );
    assert!(beaconed(&r) > before, "the stop published no beacon for its last records:\n{said}");
    drop(first);

    // The restart: the same directory, at once, with everything the first
    // server acknowledged.
    let mut second = Running::start(&r);
    let addr = second.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect to the restarted server");
    assert_eq!(count(&mut c, "MATCH (k:Kept) RETURN count(k)"), 5, "{}", second.transcript());
    c.run("CREATE (:Kept {n: 5})").expect("the restarted server takes writes");
    drop(c);
    let status = second.terminate();
    let said = second.transcript();
    assert!(status.success(), "the restarted server did not stop cleanly: {status}\n{said}");
    assert!(!lock.exists(), "the restarted server's stop left its LOCK:\n{said}");
}

/// AN INDEX THAT HOLDS A VALUE WITH NO ORDER IS LOADED FROM ITS FILE by the
/// next start, a process that has made no graph as it opens the directory: the
/// file says by which zone table its keys were made, and a server that opened
/// before it had one refused the file and built the index again at every start.
#[test]
fn a_restarted_server_loads_an_index_that_holds_a_boolean() {
    let r = Root::new("flagged");
    std::fs::write(r.p("conf/engram.toml"), config_text(&r)).expect("write the configuration");
    let args: Vec<std::ffi::OsString> = vec!["--paged-dir".into(), r.p("paged").into()];

    let mut first = Running::start_with(&r, &args);
    let addr = first.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for q in [
        "CREATE INDEX crate_k FOR (n:Crate) ON (n.k)",
        // More than are read with no index sought.
        "UNWIND range(1, 1000) AS i CREATE (:Crate {k: CASE WHEN i = 7 THEN true ELSE i END})",
        "MATCH (n:Crate {k: 8}) RETURN n.k",
        "CALL engram.checkpoint()",
    ] {
        c.run(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    drop(c);
    let status = first.terminate();
    let said = first.transcript();
    assert!(status.success(), "the server did not stop cleanly on its signal: {status}\n{said}");
    drop(first);

    let mut second = Running::start_with(&r, &args);
    let addr = second.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect to the restarted server");
    let held = [("true", 1), ("8", 1), ("7", 0), ("false", 0)];
    for (k, rows) in held {
        assert_eq!(count(&mut c, &format!("MATCH (n:Crate {{k: {k}}}) RETURN count(n)")), rows, "k = {k}");
    }
    drop(c);
    let said = second.transcript();
    assert!(said.contains("range-index sidecars at the open: 1 of 1 loaded"), "the index's file was not loaded:\n{said}");
}

/// THE START AFTER AN UPGRADE: a file of version 3, which did not count what it
/// left out, is loaded and its index serves; behind the start it is built again,
/// said as it begins and as it ends, and the stop writes the file of today's
/// version, so that the start after has nothing to build again.
#[test]
fn a_newer_server_builds_an_older_versions_index_again_in_the_background() {
    let r = Root::new("older");
    // In the clear, for the test to write the older file.
    let text = format!("[encryption]\nat_rest = false\n\n{}", config_text(&r));
    std::fs::write(r.p("conf/engram.toml"), text).expect("write the configuration");
    let args: Vec<std::ffi::OsString> = vec!["--paged-dir".into(), r.p("paged").into()];
    let stop = |mut server: Running| {
        let status = server.terminate();
        let said = server.transcript();
        assert!(status.success(), "the server did not stop cleanly on its signal: {status}\n{said}");
    };

    let mut first = Running::start_with(&r, &args);
    let addr = first.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for q in [
        "CREATE INDEX crate_k FOR (n:Crate) ON (n.k)",
        "UNWIND range(1, 1000) AS i CREATE (:Crate {k: CASE WHEN i = 7 THEN true ELSE i END})",
        "MATCH (n:Crate {k: 8}) RETURN n.k",
        "CALL engram.checkpoint()",
    ] {
        c.run(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    drop(c);
    stop(first);
    let file = std::fs::read_dir(r.p("paged"))
        .expect("the paged directory")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "idx"))
        .expect("the premise: the stop wrote the index's file");
    older_range_file::as_version_3(&file);

    const BEGUN: &str = "1 index(es) from an older version are built again in the background";
    const ENDED: &str = "1 index(es) from an older version were built again in the background";
    let mut second = Running::start_with(&r, &args);
    let addr = second.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect to the newer server");
    let holds = |c: &mut Client| {
        for (k, rows) in [("true", 1), ("8", 1), ("7", 0)] {
            assert_eq!(count(c, &format!("MATCH (n:Crate {{k: {k}}}) RETURN count(n)")), rows, "k = {k}");
        }
    };
    holds(&mut c);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !second.transcript().contains(ENDED) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let said = second.transcript();
    assert!(said.contains("range-index sidecars at the open: 1 of 1 loaded"), "the premise: the older file serves:\n{said}");
    assert!(said.contains(BEGUN) && said.contains(ENDED), "the older index was not built again:\n{said}");
    holds(&mut c);
    drop(c);
    stop(second);
    assert_eq!(older_range_file::version_and_left_out(&file), ('5', 0), "the stop left the older file");

    let mut third = Running::start_with(&r, &args);
    let addr = third.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect to the restarted server");
    holds(&mut c);
    drop(c);
    std::thread::sleep(Duration::from_secs(1));
    let said = third.transcript();
    assert!(said.contains("range-index sidecars at the open: 1 of 1 loaded"), "the new file is not loaded:\n{said}");
    assert!(!said.contains("from an older version"), "it is built again at every start:\n{said}");
}

/// A FILE A START REFUSES IS WRITTEN AGAIN BY ITS STOP, on a store nobody
/// writes to: its head names the graph's segments as they stand, which says
/// nothing of what is in it. A file of version 3 with a key in a named zone
/// doesn't say by which zone table it was made, and no start takes it.
#[test]
fn a_file_a_start_refused_is_written_again_at_its_stop() {
    let r = Root::new("refused");
    let text = format!("[encryption]\nat_rest = false\n\n{}", config_text(&r));
    std::fs::write(r.p("conf/engram.toml"), text).expect("write the configuration");
    let args: Vec<std::ffi::OsString> = vec!["--paged-dir".into(), r.p("paged").into()];
    let find = "MATCH (n:Crate) WHERE n.at = datetime('2030-01-01T00:07:00[Europe/Paris]') RETURN count(n)";
    // One server from its start to its stop: what it said.
    let turn = |statements: &[&str]| {
        let mut server = Running::start_with(&r, &args);
        let addr = server.ready(&r);
        let mut c = engram_test_tls::connect(addr).expect("connect");
        for q in statements {
            c.run(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        }
        assert_eq!(count(&mut c, find), 1, "{}", server.transcript());
        drop(c);
        let status = server.terminate();
        let said = server.transcript();
        assert!(status.success(), "the server did not stop cleanly on its signal: {status}\n{said}");
        said
    };
    turn(&[
        "CREATE INDEX crate_at FOR (n:Crate) ON (n.at)",
        "UNWIND range(1, 1000) AS i \
         CREATE (:Crate {at: datetime('2030-01-01T00:00:00[Europe/Paris]') + duration({minutes: i})})",
        "CALL engram.checkpoint()",
    ]);
    let file = std::fs::read_dir(r.p("paged"))
        .expect("the paged directory")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "idx"))
        .expect("the premise: the stop wrote the index's file");
    older_range_file::as_version_3(&file);

    let said = turn(&[]);
    assert!(said.contains("range-index sidecars at the open: 0 of 1 loaded"), "the premise: the file is refused:\n{said}");
    assert_eq!(older_range_file::version_and_left_out(&file), ('5', 0), "the stop left the file its start refused:\n{said}");
    let said = turn(&[]);
    assert!(said.contains("range-index sidecars at the open: 1 of 1 loaded"), "the next start refuses it again:\n{said}");
}

/// The same for a paged store whose log is kept apart (`--wal-dir`): the log
/// directory is locked as the data directory is, and its lock goes with the
/// data directory's at the stop, once nothing that could write is running.
/// Left behind, it named a process that no longer ran, and the next start
/// took it over as left by a holder that died.
#[test]
fn a_terminated_paged_server_leaves_no_lock_on_its_log_directory() {
    let r = Root::new("waldir");
    std::fs::write(r.p("conf/engram.toml"), config_text(&r)).expect("write the configuration");
    let (dir, wal) = (r.p("paged"), r.p("wal"));
    let args: Vec<std::ffi::OsString> = vec!["--paged-dir".into(), dir.clone().into(), "--wal-dir".into(), wal.clone().into()];
    let (lock, wal_lock) = (dir.join(LOCK_FILE), wal.join(LOCK_FILE));

    let mut first = Running::start_with(&r, &args);
    let addr = first.ready(&r);
    assert!(lock.exists() && wal_lock.exists(), "the premise: a serving server holds both locks");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for i in 0..5 {
        c.run(&format!("CREATE (:Kept {{n: {i}}})")).expect("an acknowledged write");
    }
    drop(c);
    let status = first.terminate();
    let said = first.transcript();
    assert!(status.success(), "the server did not stop cleanly on its signal: {status}\n{said}");
    assert!(!lock.exists(), "the stopped server left its data directory's LOCK:\n{said}");
    assert!(
        !wal_lock.exists(),
        "the stopped server left its log directory's LOCK ({}), naming a process that no longer runs\n{said}",
        wal_lock.display()
    );
    drop(first);

    // The restart: no lock to take over, and everything acknowledged.
    let mut second = Running::start_with(&r, &args);
    let addr = second.ready(&r);
    let mut c = engram_test_tls::connect(addr).expect("connect to the restarted server");
    assert_eq!(count(&mut c, "MATCH (k:Kept) RETURN count(k)"), 5, "{}", second.transcript());
    drop(c);
    let status = second.terminate();
    let said = second.transcript();
    assert!(
        !said.contains("was taken over"),
        "the restart took over a lock the stopped server left:\n{said}"
    );
    assert!(status.success(), "the restarted server did not stop cleanly: {status}\n{said}");
    assert!(!lock.exists() && !wal_lock.exists(), "the restarted server's stop left a LOCK:\n{said}");
}
