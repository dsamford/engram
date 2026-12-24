//! A full paged compaction its volume has no room for is declined before it
//! starts, and counted and said as declined, not as a compaction started
//! (ledger L-2128). Judged inside the compaction, the decline came after the
//! maintenance pass had counted it in `engram_server_paged_compactions_total`,
//! logged "paged compaction started by …" and, in the background mode,
//! started a thread for it; and while the volume stayed short every storage
//! pass did all of it again, with a warning each time, on a volume already
//! out of room. A decline now waits before the room is judged again, a wait
//! that doubles, and the compaction runs once the volume has room.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::{COMPACTIONS_DECLINED_FOR_ROOM, HISTORY_PURGES_DECLINED_FOR_ROOM, PAGED_COMPACTIONS};
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// Authentication off and the harness's TLS: the server is configured as a
/// deployment's is.
fn security() -> Option<Arc<SecurityConfig>> {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    Some(Arc::new(sec))
}

/// The counters, the free-space reader and the log sink are the process's:
/// the tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-room-declined-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A server, stopped when it is dropped.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    /// A paged server that seals often and asks a compaction past two
    /// segments, its maintenance ticking every 25 ms.
    fn paged(dir: &std::path::Path) -> Served {
        Served::paged_over(dir, Store::new())
    }

    /// [`Served::paged`] over `store`.
    fn paged_over(dir: &std::path::Path, store: Store) -> Served {
        let paged = dir.join("paged");
        std::fs::create_dir_all(&paged).expect("paged dir");
        let cfg = ServerConfig {
            security: security(),
            workers: 1,
            seal_after_versions: 64,
            compact_after_segments: 2,
            maintenance_tick: Duration::from_millis(25),
            paged_dir: Some(paged),
            paged_spill_cache: Some(engram_store::paged::BlockCache::new(8 << 20)),
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (store, Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }

    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// A DECLINED COMPACTION IS COUNTED AS DECLINED, NEVER AS STARTED, AND IS
/// JUDGED AGAIN ONLY AFTER A WAIT. A volume reading a megabyte free under a
/// store that keeps asking for a compaction: no compaction is counted, a
/// handful of declines are (each wait doubling from the 25 ms tick, so a
/// second and a half holds at most about six), and once the volume reads a
/// terabyte free the compaction runs.
///
/// The second and a half is counted from the end of the creates, not from
/// the server's start: a decline made while the creates ran is in neither
/// that window nor its bound, so a slow run of the creates (a loaded
/// machine's TLS round trips) adds no decline the bound counts. Without the
/// wait a pass on every 25 ms tick would decline about sixty there.
#[test]
fn a_compaction_declined_for_room_is_counted_as_declined_and_never_as_started() {
    let _serial = serial();
    let dir = scratch("one");
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1 << 20)));
    let server = Served::paged(&dir);
    let started = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let declined = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed);
    let mut c = server.connect();
    for i in 0..600 {
        c.run(&format!("CREATE (:C {{k: {i}}})")).expect("create");
    }
    let window_from = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let counted = PAGED_COMPACTIONS.load(Ordering::Relaxed) - started;
    let now = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed);
    let said = now - declined;
    let in_window = now - window_from;
    assert!(said >= 1, "no compaction was declined for room: the fixture asked none");
    assert_eq!(counted, 0, "{counted} compaction(s) declined for room were counted as started ({said} declined)");
    assert!(
        in_window <= 8,
        "{in_window} declines in the second and a half after the creates: a decline was judged again at every pass, with no wait"
    );
    // Room again: the compaction runs, once the wait is over.
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1 << 40)));
    let deadline = Instant::now() + Duration::from_secs(20);
    while PAGED_COMPACTIONS.load(Ordering::Relaxed) == started {
        assert!(Instant::now() < deadline, "the volume had room again, and no compaction ran");
        c.run("CREATE (:C {k: -1})").expect("create");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(c);
    drop(server);
    engram_store::set_volume_free_space_for_test(None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every line written while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A HISTORY PURGE DECLINED FOR ROOM IS SAID BY ITS DECLINE ALONE, NEVER AS A
/// PASS THAT DID NOT FINISH (L-2128's re-review). A purge whose compaction
/// its volume had no room for was recorded as a failed pass, so the next
/// turn of the maintenance loop said "the history purge's pass did not
/// finish" at every decline, beside the decline's own line: no pass ran, and
/// the unthrottled line undid the decline's throttle, the first ten and
/// every thousandth. A purge asked of a store whose volume reads a megabyte
/// free is declined again on the purge's wait, each decline said by its own
/// line and none as a pass that did not finish.
#[test]
fn a_history_purge_declined_for_room_is_said_by_its_decline_alone() {
    let _serial = serial();
    let dir = scratch("purge");
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1 << 20)));
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let store = Store::new();
    let server = Served::paged_over(&dir, store.clone());
    let purges = HISTORY_PURGES_DECLINED_FOR_ROOM.load(Ordering::Relaxed);
    store.request_history_purge();
    let deadline = Instant::now() + Duration::from_secs(20);
    while HISTORY_PURGES_DECLINED_FOR_ROOM.load(Ordering::Relaxed) < purges + 3 {
        assert!(Instant::now() < deadline, "the history purge was not declined for room three times");
        std::thread::sleep(Duration::from_millis(25));
    }
    // A turn of the loop past the third decline, where a pass said to have
    // failed would be said.
    std::thread::sleep(Duration::from_millis(200));
    drop(server);
    engram_observe::log::set_sink(was);
    engram_store::set_volume_free_space_for_test(None);
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let declined = lines.iter().filter(|l| l.contains("a history purge's paged compaction declined")).count();
    let failed: Vec<&String> = lines.iter().filter(|l| l.contains("the history purge's pass did not finish")).collect();
    assert!(declined >= 3, "the purge's declines were not said by their own line: {lines:?}");
    assert!(
        failed.is_empty(),
        "a history purge declined for room was said {} time(s) as a pass that did not finish: {failed:?}",
        failed.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
