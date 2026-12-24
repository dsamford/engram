#![allow(clippy::disallowed_methods)]
//! A history purge a reader's pin holds below its cut waits, and runs once
//! the pin goes (ledgers L-2095 and L-2111), on a `--data-dir` server and a
//! `--paged-dir` one. An explicit transaction pins a point; an `ENCRYPT` of
//! a populated property then asks the purge that takes the property's old
//! plaintext versions from the store. While the transaction is open the
//! maintenance thread starts no pass for the purge (its pre-check): the
//! purge stays owed and recorded beside the log, the history-purge counter
//! does not move, no compaction runs for it, and the wait is said once. A
//! pass now would retire against the pinned point, keep the plaintext as the
//! newest version at or below it, and, on a paged store, rewrite every
//! segment for nothing at each backoff. Once the transaction commits, the
//! next pass serves the purge, and the old plaintext is gone. The wait is
//! visible while it lasts (ledger L-2110): a gauge says how long the owed
//! purge has been held, and its line names the point the oldest pin holds
//! and how far behind the clock it stands.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

/// The counters and the log sink are the process's: the layouts take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-purge-pin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets", "data"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Realm 7's administrator and a user, served over TLS, as a deployment is.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    for (who, realms, roles) in [("tad", "[7]", "[\"tenant_admin:7\"]"), ("alice", "[7]", "[]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// The two layouts a durable server's store takes.
#[derive(Debug, Clone, Copy)]
enum Layout {
    /// `--data-dir`: a resident store over its write-ahead log.
    DataDir,
    /// `--paged-dir`: segment files beside the log.
    PagedDir,
}

/// A server over `data` in `layout`, sealing at rest, whose maintenance
/// ticks fast and compacts for nothing but a purge.
fn serve(sec: SecurityConfig, data: &Path, layout: Layout) -> (SocketAddr, Store) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let wal = data.join("engram.wal");
    let mut cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        seal_after_versions: 64,
        compact_after_segments: usize::MAX,
        tombstone_ratio: 1.0,
        maintenance_tick: Duration::from_millis(100),
        ..ServerConfig::default()
    };
    let store = match layout {
        Layout::DataDir => Store::open_wal_with(&wal, Some(at_rest)).expect("open the data directory"),
        Layout::PagedDir => {
            let (store, cache) =
                Store::open_paged_dir_with_wal_with(data, 4 << 20, &wal, Some(at_rest)).expect("open paged");
            cfg.paged_dir = Some(data.to_path_buf());
            cfg.paged_spill_cache = Some(cache);
            store
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let served = store.clone();
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (served, Realm(7), Namespace(1)), cfg);
    });
    (addr, store)
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A TLS session logged on as `who`.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL, asserting success.
fn ok(sock: &mut Stream, q: &str) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "{q}: {f:?}");
    loop {
        match read_one(sock).0 {
            0x71 => {}
            0x70 => return,
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

/// A message with no fields but its extras, answered SUCCESS.
fn bare(sock: &mut Stream, tag: u8, fields: Vec<Pack>, what: &str) {
    sock.write_all(&msg(tag, fields)).expect(what);
    let (got, f) = read_one(sock);
    assert_eq!(got, 0x70, "{what}: {f:?}");
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The server's lines, kept.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Puts the sink the test replaced back, however the test ends.
struct SinkGuard(Option<Option<Arc<dyn engram_observe::log::LogSink>>>);

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if let Some(was) = self.0.take() {
            engram_observe::log::set_sink(was);
        }
    }
}

/// How long the purge owed has been held by a pin, as the metrics surface
/// exports it: 0 for none.
fn held_ms() -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix("engram_server_history_purge_held_ms ")?.trim().parse().ok())
        .expect("how long a history purge has been held is exported")
}

/// Realm 7's node records.
fn nodes() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
    }
}

/// Under realm 7's graph's view, as the store requires of a reader once its
/// server has booted.
fn in_graph_7<T>(f: impl FnOnce() -> T) -> T {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(7), Namespace(1)), f)
}

/// How many of realm 7's node records the store holds, as they stood at
/// `ts`, with `marker`, a salary in the clear, in them.
fn in_the_clear_at(store: &Store, ts: u64, marker: &[u8]) -> usize {
    let prefix = nodes();
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    in_graph_7(|| {
        store.for_each_key_span(&prefix, &[], u64::MAX, &mut |body| {
            bodies.push(body.to_vec());
            true
        })
    });
    in_graph_7(|| {
        bodies
            .iter()
            .filter_map(|b| store.get_at(&prefix, b, ts))
            .filter(|bytes| bytes.windows(marker.len()).any(|w| w == marker))
            .count()
    })
}

/// The purge waits for the pin, and runs once it goes, on `layout`.
fn the_purge_waits_for_the_pin_and_runs_once_it_goes(layout: Layout) {
    let d = Dirs::new(match layout {
        Layout::DataDir => "data",
        Layout::PagedDir => "paged",
    });
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let _sink = SinkGuard(Some(engram_observe::log::set_sink(Some(
        Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>
    ))));
    let said = |needle: &str| {
        lines.0.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|l| l.contains(needle)).count()
    };
    let data = d.p("data");
    let (addr, store) = serve(config(&d), &data, layout);
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO staff",
        "GRANT ROLE staff TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    let marker = format!("PURGE-PIN-SALARY-{}", std::process::id());
    let mut alice = session(addr, "alice");
    ok(&mut alice, &format!("UNWIND range(1, 100) AS i CREATE (:P {{i: i, salary: '{marker}-' + toString(i)}})"));
    // The pin: an explicit transaction, its snapshot taken by a read.
    let mut pinned = session(addr, "alice");
    bare(&mut pinned, 0x11, vec![map(&[])], "BEGIN");
    ok(&mut pinned, "MATCH (n:P) RETURN count(n)");
    let at = store.now_ts();
    assert_eq!(in_the_clear_at(&store, at, marker.as_bytes()), 100, "the premise: the salaries in the clear");

    let purges = counters::HISTORY_PURGES.load(Ordering::Relaxed);
    let compactions = counters::PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let record = engram_store::history_purge_record(&data.join("engram.wal"));
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    wait_until("the purge asked and recorded", Duration::from_secs(30), || record.exists());
    // Twenty ticks and more with the pin standing: a pass at each backoff,
    // were one let start, would have run.
    std::thread::sleep(Duration::from_millis(2500));
    assert!(record.exists(), "the purge the pin holds is not recorded as owed beside the log ({layout:?})");
    assert_eq!(
        counters::HISTORY_PURGES.load(Ordering::Relaxed),
        purges,
        "a purge was counted done while a pin held it below its cut ({layout:?})"
    );
    assert_eq!(
        counters::PAGED_COMPACTIONS.load(Ordering::Relaxed),
        compactions,
        "a compaction ran for the purge while a pin held it below its cut ({layout:?})"
    );
    assert_eq!(
        said("held below its cut") + said("history purge's pass did not finish"),
        0,
        "a pass ran for the purge while a pin held it below its cut, and was tried again ({layout:?})"
    );
    assert_eq!(said("the history purge waits"), 1, "the wait was not said once ({layout:?})");
    let line = lines
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|l| l.contains("the history purge waits"))
        .cloned()
        .expect("the wait's line");
    assert!(
        line.contains("the oldest pin holds point") && line.contains("commit(s) behind"),
        "the wait's line does not name the pinned point: {line}"
    );
    let held = held_ms();
    assert!(held >= 1000, "the purge held for 2.5 s is exported as held {held} ms ({layout:?})");
    assert_eq!(
        in_the_clear_at(&store, at, marker.as_bytes()),
        100,
        "the pinned point's versions went while the pin stood ({layout:?})"
    );

    // The pin goes: the next pass serves the purge, and the plaintext goes.
    bare(&mut pinned, 0x12, vec![map(&[])], "COMMIT");
    wait_until("the purge, once the pin went", Duration::from_secs(60), || {
        counters::HISTORY_PURGES.load(Ordering::Relaxed) > purges && !record.exists()
    });
    assert_eq!(held_ms(), 0, "a purge served is still exported as held ({layout:?})");
    assert_eq!(
        in_the_clear_at(&store, at, marker.as_bytes()),
        0,
        "the purge was served and the store still holds the salaries in the clear ({layout:?})"
    );
}

#[test]
fn a_history_purge_a_pin_holds_waits_and_runs_once_the_pin_goes_on_a_data_directory() {
    let _serial = serial();
    the_purge_waits_for_the_pin_and_runs_once_it_goes(Layout::DataDir);
}

#[test]
fn a_history_purge_a_pin_holds_waits_and_runs_once_the_pin_goes_on_a_paged_directory() {
    let _serial = serial();
    the_purge_waits_for_the_pin_and_runs_once_it_goes(Layout::PagedDir);
}
