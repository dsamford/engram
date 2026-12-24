#![allow(clippy::disallowed_methods)]
//! A server that is asked to stop writes, last of all, the files its next start
//! adopts its declared range indexes from (ledger L-2707).
//!
//! A file names the segments its index was written over. A compaction given
//! later writes merges them, and no start adopts the file; a server under
//! writes renews its files an hour apart, and writes none in its first ten
//! minutes. So the start after a clean stop, which every upgrade is, built each
//! index again. Here the maintenance thread never ticks, so that no file is
//! written but by the stop.
//!
//! The process's stop is once a process (`serve_until_stopped`), so each server
//! is a process of its own: this test's binary again, running
//! [`a_server_of_its_own`] alone.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::{Mutex, mpsc::channel};
use std::time::{Duration, Instant};

#[cfg(unix)]
use engram_audit::{AuditEvent, BeaconStore, FileBeacons};
use engram_graph::counters::{RANGE_INDEXES_BUILT_WITH_NO_FILE, RANGE_SIDECARS_ADOPTED, RANGE_SIDECARS_REFUSED_OLDER_SET_GONE};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
#[cfg(unix)]
use engram_server::audit::{self, AuditHandle, BootReport};
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_server::process::{EXIT_STOPPED, Stopped, ask_stop, serve_until_stopped};
#[cfg(unix)]
use engram_server::{RANGE_FILES_AT_STOP_PHASE, SIGNALLED_STOP_BOUND};
use engram_store::Store;
use engram_store::dirlock::{DirLock, LOCK_FILE};
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const LABELS: [&str; 3] = ["Crate", "Pallet", "Shelf"];

/// What the child is told: its root, and what it does there.
const ROOT: &str = "ENGRAM_TEST_FILES_AT_STOP_ROOT";
const STEP: &str = "ENGRAM_TEST_FILES_AT_STOP_STEP";

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let p = std::env::temp_dir().join(format!("engram-files-at-stop-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("paged")).expect("scratch dir");
        Root(p)
    }
    fn paged(&self) -> PathBuf {
        self.0.join("paged")
    }
    /// The range-index files a stop left.
    fn files(&self) -> usize {
        std::fs::read_dir(self.paged())
            .expect("the paged directory")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("idx-") && n.ends_with(".idx"))
            .count()
    }
    /// What the child said, by line.
    fn said(&self) -> String {
        std::fs::read_to_string(self.0.join("said")).unwrap_or_default()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(paged: &Path, cache: &Arc<BlockCache>) -> ServerConfig {
    ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        compact_after_segments: usize::MAX,
        maintenance_tick: Duration::from_secs(3_600),
        paged_dir: Some(paged.to_path_buf()),
        paged_spill_cache: Some(Arc::clone(cache)),
        ..ServerConfig::default()
    }
}

fn open(paged: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(paged, 8 << 20, &paged.join("engram.wal")).expect("open the paged directory")
}

fn run(addr: SocketAddr, statements: &[String]) {
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for q in statements {
        c.run(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
}

fn each(text: impl Fn(&str) -> String) -> Vec<String> {
    LABELS.iter().map(|l| text(l)).collect()
}

/// The labels, their declared indexes, each held once sought, and rows of them:
/// more than the 512 under which a label is read and no index is sought.
fn load(addr: SocketAddr) {
    run(addr, &each(|l| format!("CREATE INDEX {}_k FOR (n:{l}) ON (n.k)", l.to_lowercase())));
    run(addr, &each(|l| format!("UNWIND range(1, 1000) AS i CREATE (:{l} {{k: i}})")));
    run(addr, &each(|l| format!("MATCH (n:{l} {{k: 7}}) RETURN n.k")));
    run(addr, &["CALL engram.checkpoint()".to_string()]);
}

/// Serve the paged directory of `root` until stopped, as the binary does, `work`
/// running beside it and ending with the ask to stop.
fn serve(root: &Path, work: impl FnOnce(SocketAddr, &Store, &Arc<BlockCache>)) -> Stopped {
    let paged = root.join("paged");
    let lock = DirLock::acquire(&paged, &format!("pid {}", std::process::id())).expect("lock the directory");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (store, cache) = open(&paged);
    let cfg = config(&paged, &cache);
    let served = store.clone();
    let serving = std::thread::spawn(move || {
        serve_until_stopped(
            listener,
            move || (served, Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
            Some(lock),
        )
    });
    work(addr, &store, &cache);
    drop((store, cache));
    serving.join().expect("the serving thread").expect("the server served")
}

/// The child: one server, from its start to its process's end. Nothing where
/// the test's binary is run as itself.
#[test]
fn a_server_of_its_own() {
    let (Ok(root), Ok(step)) = (std::env::var(ROOT), std::env::var(STEP)) else {
        return;
    };
    let root = PathBuf::from(root);
    let said = |line: String| {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(root.join("said")).expect("said");
        writeln!(f, "{line}").expect("said");
    };
    let stopped = match step.as_str() {
        "load" => serve(&root, |addr, _, _| {
            load(addr);
            ask_stop(EXIT_STOPPED, "the test's");
        }),
        #[cfg(unix)]
        "hold" => held(&root, &said),
        round => serve(&root, |addr, store, cache| {
            let round: u32 = round.parse().expect("a round");
            // Answered, so its warm is over.
            run(addr, &["RETURN 1".to_string()]);
            let counts: Vec<String> =
                [&RANGE_SIDECARS_ADOPTED, &RANGE_SIDECARS_REFUSED_OLDER_SET_GONE, &RANGE_INDEXES_BUILT_WITH_NO_FILE]
                    .map(|c| c.load(Relaxed).to_string())
                    .to_vec();
            said(format!("adopted, gone, built with none: {}", counts.join(" ")));
            let mut c = engram_test_tls::connect(addr).expect("connect");
            if round > 1 {
                for l in LABELS {
                    let old = round - 1;
                    for (k, rows) in [(old, 0), (old + 1000, 1), (old + 5000, 1)] {
                        let q = format!("MATCH (n:{l} {{k: {k}}}) RETURN n.k");
                        assert_eq!(c.run(&q).expect("a seek"), rows, "round {round}: {q}");
                    }
                }
            }
            drop(c);
            run(addr, &each(|l| format!("MATCH (n:{l} {{k: {round}}}) SET n.k = {round} + 1000")));
            run(addr, &["CALL engram.checkpoint()".to_string()]);
            store.compact_paged_to_dir(&root.join("paged"), cache).expect("the full compaction");
            run(addr, &each(|l| format!("CREATE (:{l} {{k: {round} + 5000}})")));
            ask_stop(EXIT_STOPPED, "the test's");
        }),
    };
    std::process::exit(stopped.exit_code());
}

/// The server whose stop is held as it comes to its files: past the bound of an
/// orderly stop, by a signal's stop, beside a second audit trail.
#[cfg(unix)]
fn held(root: &Path, said: &dyn Fn(String)) -> Stopped {
    engram_server::stop_on_termination_signals().expect("the signals");
    let (_trail, wal, beacons) = trail_with_records(&root.join("trail"));
    let lock = root.join("paged").join(LOCK_FILE);
    serve(root, |addr, store, _| {
        load(addr);
        let (told, tell) = channel::<String>();
        let told = Mutex::new(told);
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == RANGE_FILES_AT_STOP_PHASE {
                let scan = engram_log::Wal::scan_file(&wal).expect("read the chain");
                let len = scan.anchor.first_seq + scan.entries.len() as u64;
                let attested = FileBeacons::new(&beacons).latest().expect("read the beacons").map_or(0, |b| b.len);
                let line = format!("trail closed: {}; locked: {}", attested == len, lock.exists());
                let _ = told.lock().unwrap_or_else(|e| e.into_inner()).send(line);
                std::thread::sleep(SIGNALLED_STOP_BOUND + Duration::from_secs(4));
            }
        })));
        let sent = Command::new("kill").args(["-TERM", &std::process::id().to_string()]).status().expect("run kill");
        assert!(sent.success(), "{sent}");
        said(tell.recv_timeout(Duration::from_secs(60)).unwrap_or_else(|_| "the stop never came to its files".into()));
    })
}

/// An audit trail over `at`, three records durable on it and not attested yet;
/// and where its chain and its beacons are.
#[cfg(unix)]
fn trail_with_records(at: &Path) -> (AuditHandle, PathBuf, PathBuf) {
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(at.join(d)).expect("dir");
    }
    let lit = |p: &str| format!("'{}'", at.join(p).display());
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
    );
    let sec = SecurityConfig::parse(&text).expect("parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let trail =
        audit::start(&sec.audit, &sec.audit_place().expect("the trail has a place"), ring, boot).expect("the trail");
    for i in 0..3 {
        trail
            .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
    }
    (trail, at.join("audit/audit.wal"), at.join("beacons/beacons"))
}

/// Run `step` in a process of its own: how it ended, and how long it took.
fn child(root: &Root, step: &str) -> (ExitStatus, Duration) {
    let began = Instant::now();
    let status = Command::new(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", "a_server_of_its_own", "--nocapture", "--test-threads", "1"])
        .env(ROOT, &root.0)
        .env(STEP, step)
        .stdin(Stdio::null())
        .status()
        .expect("run the server's process");
    (status, began.elapsed())
}

/// WRITES, A COMPACTION THAT MERGES THEM, MORE WRITES, A CLEAN STOP, twice over
/// behind a first stop minutes after its start: each start after one adopts
/// every declared index, refuses no file, and builds none.
#[test]
fn a_clean_stop_leaves_every_range_index_file_the_next_start_adopts() {
    let root = Root::new("adopted");
    for step in ["load", "1", "2", "3"] {
        let (status, _) = child(&root, step);
        assert!(status.success(), "the server of step {step} did not stop cleanly: {status}\n{}", root.said());
        assert!(!root.paged().join(LOCK_FILE).exists(), "the stop of step {step} left its lock");
    }
    let all = LABELS.len();
    let adopted = format!("adopted, gone, built with none: {all} 0 0\n").repeat(3);
    assert_eq!(root.said(), adopted, "a start after a clean stop did not adopt every declared range index");
    assert_eq!(root.files(), all);
}

/// THE FILES TAKE LONGER THAN AN ORDERLY STOP MAY: held past that bound as it
/// comes to them, a signalled stop still ends with status 0, all its files
/// written and its lock released; and by then every audit trail is closed, the
/// directory still locked.
#[cfg(unix)]
#[test]
fn a_stop_that_writes_its_files_past_the_orderly_bound_ends_with_all_of_them() {
    let root = Root::new("held");
    let (status, took) = child(&root, "hold");
    let said = root.said();
    assert!(took > SIGNALLED_STOP_BOUND, "the premise: the stop was held past the bound: {took:?}\n{said}");
    assert!(said.contains("trail closed: true"), "an audit trail was open as the files were written: {said}");
    assert!(said.contains("locked: true"), "the directory was let go of before its files were written: {said}");
    assert!(
        status.success() && root.files() == LABELS.len() && !root.paged().join(LOCK_FILE).exists(),
        "a stop still writing its files was ended as one that hangs: {status}, {} file(s)\n{said}",
        root.files()
    );
}

/// NONE WHILE SOMETHING STILL RUNS, and none by an embedding's own shutdown: a
/// database closed writes them only when it is asked, once nothing of it runs.
/// What they are made of is let go of then, and by a plain shutdown at once.
#[test]
fn a_stop_with_something_still_running_writes_no_file_and_an_embeddings_only_when_asked() {
    let root = Root::new("running");
    let (store, cache) = open(&root.paged());
    let host = Host::start(
        move || (store, Realm(1), Namespace(1)),
        config(&root.paged(), &cache),
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    load(served.local_addr());
    assert_eq!(host.write_index_files(), None, "a database that serves wrote its stop's files");
    let (runs, ends) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU64::new(0)));
    let (going, ended) = (Arc::clone(&runs), Arc::clone(&ends));
    host.control().must_spawn("stuck", None, move || {
        while going.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
        ended.store(1, Relaxed);
    });
    let report = host.shutdown_for_index_files(Duration::from_millis(100));
    let while_it_runs = (host.write_index_files(), root.files());
    runs.store(false, Relaxed);
    let again = host.shutdown_for_index_files(Duration::from_secs(20));
    let kept = (!host.graphs().is_empty(), host.store().durability_lost());
    let after = root.files();
    let asked = (host.write_index_files(), root.files());
    assert!(!report.still_running.is_empty(), "the premise: something still ran: {report:?}");
    assert_eq!(while_it_runs, (None, 0), "a stop with something still running wrote files");
    assert!(again.still_running.is_empty() && ends.load(Relaxed) == 1, "{again:?}");
    assert_eq!(after, 0, "an embedding's shutdown wrote files it was not asked for");
    assert_eq!(kept, (true, None), "the stop let go of what its files are made of");
    assert_eq!(asked, (Some(LABELS.len()), LABELS.len()), "a stop asked for its files wrote others than it should");
    let let_go = host.graphs().is_empty() && host.store().durability_lost().is_some();
    assert!(let_go, "the stop kept what its files were made of");
    assert_eq!(host.write_index_files(), None, "files were written of a database let go of");
}
