#![allow(clippy::disallowed_methods)]
//! A write-ahead log that refused a write — the data's, or the audit
//! trail's — stops the server, rather than leaving it up refusing every
//! write while it goes on answering reads.
//!
//! # What this guards
//!
//! The log is fail-stop: after one write, flush or sync fails, it refuses
//! every later one (engram-log's latch), so nothing after the failure is ever
//! acknowledged. But nothing read the latch. A refused append is a panic on
//! the worker, which the binary's policy — abort, so a restart recovers the
//! durable prefix — left alone: the worker dropped that one session and
//! served on. Every later write was refused, every read answered, from a
//! database that could no longer make anything durable, and a liveness probe
//! saw a healthy process. The audit trail's log shares the latch, and a trail
//! whose log refused a write refuses every record from then on, so every
//! audited statement was refused, by a server that stayed up.
//!
//! Now either log's refusal takes the process's one stop: the database stops
//! answering at once, what it was given is answered or withheld, its audit
//! trail is beaconed if it still can be, every thread joins, the data
//! directory's lock is released, and the process exits with status 3. A
//! restart recovers exactly what was acknowledged.
//!
//! The data log's failure is the real one, in-process: the store is told
//! its durability is lost, which latches the log exactly as a write the disk
//! refused does (`Store::declare_durability_lost`). Through the binary, on
//! Windows, the log's own writes are made to fail: the test takes a lock on
//! the file, and Windows refuses every write another handle makes to a
//! locked range. Either way the database serves TLS, as a deployment does.

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use engram_bolt::client::Client;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::control::FatalPolicy;
use engram_server::host::{Host, HostOptions};
use engram_server::process::{EXIT_LOG_REFUSED, serve_until_stopped};
use engram_store::Store;
use engram_store::dirlock::{DirLock, LOCK_FILE};
use engram_test_tls::pki;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-latched-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn count(client: &mut Client, cypher: &str) -> i64 {
    match client.query(cypher).expect("the query runs").first() {
        Some(Value::Int(n)) => *n,
        Some(Value::List(row)) => match row.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("expected one integer, got {other:?}"),
        },
        other => panic!("expected one integer, got {other:?}"),
    }
}

/// Authentication off, and the harness's TLS, as a deployment's database is
/// configured.
fn tls() -> Option<Arc<SecurityConfig>> {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    Some(Arc::new(sec))
}

/// How many `label` nodes the directory holds, opened afresh.
fn held(wal: PathBuf, label: &str) -> i64 {
    let host = Host::start(
        move || (Store::open_wal(&wal).expect("the WAL opens"), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            security: tls(),
            read_timeout: None,
            ..ServerConfig::default()
        },
        HostOptions {
            fatal: FatalPolicy::Poison,
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the directory opens again");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(served.tls(), "the reopened database serves TLS");
    let mut c = engram_test_tls::connect(served.local_addr()).expect("connect to the reopened database");
    let n = count(&mut c, &format!("MATCH (x:{label}) RETURN count(x)"));
    drop(c);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
    n
}

#[test]
fn a_latched_wal_stops_the_server_rather_than_dropping_writes() {
    let dir = TmpDir::new("data");
    let wal = dir.0.join("engram.wal");
    let lock = DirLock::acquire(&dir.0, &format!("pid {}", std::process::id())).expect("lock the directory");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (opened, store) = channel::<Store>();
    let at = wal.clone();
    // The binary's serve: its policy is to end the process on a durability
    // failure, through its stop.
    let serving = std::thread::spawn(move || {
        serve_until_stopped(
            listener,
            move || {
                let s = Store::open_wal(&at).expect("the WAL opens");
                opened.send(s.clone()).expect("hand the store over");
                (s, Realm(1), Namespace(1))
            },
            ServerConfig {
                workers: 2,
                security: tls(),
                read_timeout: None,
                ..ServerConfig::default()
            },
            HostOptions {
                fatal: FatalPolicy::Abort,
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
            Some(lock),
        )
    });
    let store = store.recv_timeout(Duration::from_secs(60)).expect("the store opened");

    let mut writer = engram_test_tls::connect(addr).expect("connect");
    for i in 0..10 {
        writer.run(&format!("CREATE (:Kept {{n: {i}}})")).expect("an acknowledged write");
    }

    // The disk goes, and the next write meets it.
    assert!(store.declare_durability_lost("injected: the volume is gone"));
    assert!(writer.run("CREATE (:Lost {n: 1})").is_err(), "a write the log refused was acknowledged");

    // The server stops: it does not serve on, refusing every write.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !serving.is_finished() {
        if Instant::now() >= deadline {
            let answered = engram_test_tls::connect(addr)
                .ok()
                .and_then(|mut c| c.query("MATCH (k:Kept) RETURN count(k)").ok())
                .is_some();
            panic!(
                "the server stayed up with its write-ahead log refusing every write (a read after the \
                 failure was {}answered)",
                if answered { "" } else { "not " }
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stopped = serving.join().expect("the serve did not panic").expect("the database booted");
    assert_eq!(stopped.exit_code(), EXIT_LOG_REFUSED, "{stopped:?}");
    assert!(stopped.why.contains("the volume is gone"), "the reason is kept: {stopped:?}");
    assert!(stopped.report.still_running.is_empty(), "left running: {:?}", stopped.report.still_running);
    assert!(stopped.lock_released, "{stopped:?}");
    assert!(
        !dir.0.join(LOCK_FILE).exists(),
        "the stopped server left its data directory's LOCK"
    );
    drop(writer);
    drop(store);

    // The restart has everything acknowledged, and nothing that was not.
    assert_eq!(held(wal.clone(), "Kept"), 10);
    assert_eq!(held(wal, "Lost"), 0);
}

/// The health check says what the stop does: a database whose log refuses
/// every write, or that is poisoned, is not `ok`.
#[test]
fn a_latched_wal_fails_the_health_check() {
    let dir = TmpDir::new("health");
    let store = Store::open_wal(&dir.0.join("engram.wal")).expect("the WAL opens");
    let ctl = engram_server::control::Control::new();
    assert_eq!(engram_server::metrics::health(&store, &ctl), ("200 OK", "ok\n".to_string()));
    assert!(store.declare_durability_lost("injected: the volume is gone"));
    let (status, body) = engram_server::metrics::health(&store, &ctl);
    assert!(status.starts_with("503"), "a latched log answered {status}");
    assert!(body.contains("the volume is gone"), "{body}");

    let poisoned = Store::new();
    ctl.poison("injected: poisoned by its owner");
    let (status, body) = engram_server::metrics::health(&poisoned, &ctl);
    assert!(status.starts_with("503") && body.contains("poisoned by its owner"), "{status} {body}");
}

/// The binary, its log's writes refused by the disk (Windows: a lock the
/// test holds on the file refuses every write another handle makes to it).
#[cfg(windows)]
mod through_the_binary {
    use std::io::{BufRead, BufReader};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    use engram_server::process::EXIT_LOG_REFUSED;
    use engram_store::dirlock::LOCK_FILE;

    use super::TmpDir;

    fn lit(p: &Path) -> String {
        format!("'{}'", p.display())
    }

    struct Running {
        child: Child,
        said: Receiver<String>,
        lines: Vec<String>,
    }

    impl Running {
        fn start(root: &Path, extra: &[&str]) -> Running {
            for d in ["conf", "audit", "beacons", "export"] {
                std::fs::create_dir_all(root.join(d)).expect("dir");
            }
            let text = format!(
                "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
                 [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
                lit(&root.join("conf/keystore")),
                lit(&root.join("conf/unlock")),
                lit(&root.join("audit")),
                lit(&root.join("beacons/beacons")),
                lit(&root.join("export/audit.jsonl")),
                engram_test_tls::pki().tls_section(),
            );
            std::fs::write(root.join("conf/engram.toml"), text).expect("write the configuration");
            let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
                .arg("127.0.0.1:0")
                .arg("--config")
                .arg(root.join("conf/engram.toml"))
                .arg("--data-dir")
                .arg(root.join("data"))
                .args(extra)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn the server");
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

        fn transcript(&mut self) -> String {
            while let Ok(l) = self.said.try_recv() {
                self.lines.push(l);
            }
            self.lines.join("\n")
        }

        fn ready(&mut self, root: &Path) -> SocketAddr {
            let deadline = Instant::now() + Duration::from_secs(90);
            loop {
                let said = self.transcript();
                let addr = said
                    .lines()
                    .find_map(|l| l.split("listening on bolt+s://").nth(1))
                    .and_then(|a| a.trim().parse::<SocketAddr>().ok());
                let trail = std::fs::read_to_string(root.join("export/audit.jsonl")).unwrap_or_default();
                if let (Some(a), true) = (addr, trail.contains("\"event\":\"config\"")) {
                    return a;
                }
                if let Some(status) = self.child.try_wait().expect("try_wait") {
                    panic!("the server exited ({status}) before it served:\n{said}");
                }
                assert!(Instant::now() < deadline, "the server never served:\n{said}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        /// The status it exits with within `within`, or a panic saying it
        /// stayed up.
        fn exits(&mut self, within: Duration, what: &str) -> std::process::ExitStatus {
            let deadline = Instant::now() + within;
            loop {
                if let Some(status) = self.child.try_wait().expect("try_wait") {
                    return status;
                }
                if Instant::now() >= deadline {
                    panic!("the server stayed up after {what}:\n{}", self.transcript());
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

    /// Lock `file` against every other handle's writes.
    fn refuse_writes_to(file: &Path) -> std::fs::File {
        let f = std::fs::OpenOptions::new().read(true).open(file).expect("open the log to lock it");
        f.lock().expect("lock the log");
        f
    }

    fn stopped_cleanly_with_the_lock_released(run: &mut Running, root: &Path, what: &str) {
        let status = run.exits(Duration::from_secs(60), what);
        let said = run.transcript();
        assert_eq!(status.code(), Some(EXIT_LOG_REFUSED), "{what}: exited {status}, not by the stop:\n{said}");
        assert!(
            !root.join("data").join(LOCK_FILE).exists(),
            "{what}: the stopped server left its data directory's LOCK:\n{said}"
        );
    }

    #[test]
    fn the_binary_stops_when_its_data_log_refuses_a_write() {
        let root = TmpDir::new("bin-data");
        let mut run = Running::start(&root.0, &[]);
        let addr = run.ready(&root.0);
        let mut c = engram_test_tls::connect(addr).expect("connect");
        c.run("CREATE (:Kept {n: 1})").expect("an acknowledged write");
        let held = refuse_writes_to(&root.0.join("data/engram.wal"));
        assert!(c.run("CREATE (:Lost {n: 1})").is_err(), "a write the disk refused was acknowledged");
        stopped_cleanly_with_the_lock_released(&mut run, &root.0, "its write-ahead log refused a write");
        drop(held);
    }

    #[test]
    fn the_binary_stops_when_its_audit_log_refuses_a_write() {
        let root = TmpDir::new("bin-audit");
        let mut run = Running::start(&root.0, &[]);
        let addr = run.ready(&root.0);
        let held = refuse_writes_to(&root.0.join("audit/audit.wal"));
        // A session's opening record is the trail's next write.
        let _c = engram_test_tls::connect(addr).ok();
        stopped_cleanly_with_the_lock_released(&mut run, &root.0, "its audit trail's log refused a write");
        drop(held);
    }
}
