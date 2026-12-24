// Real threads and a real clock: whether one realm's maintenance waits for
// another's is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! One realm's derived-structure refresh does not wait for another realm's
//! (remediation plan G4-fair-share, F139.c).
//!
//! The refresh was one thread visiting the realms in turn, so a realm whose
//! pass took long — many namespaces' catch-ups, a rebuild of a large label —
//! held every realm after it until it was done, on every pass. Each realm's
//! pass now runs on a thread of the maintenance pool, a realm on at most one
//! at a time, so the others' passes go on beside it.
//!
//! Realm 1's pass is made to take as long as the test says: a refresh hook on
//! its graph waits until it is let go. Meanwhile realm 2's membership
//! snapshot is made stale, and its refresh must bring it current.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RefreshReport, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

/// The refresh tick: a pass is due this often.
const TICK: Duration = Duration::from_millis(20);
/// How long realm 2's refresh may take to bring its snapshot current while
/// realm 1's pass is held: many ticks, on a loaded machine. A pass that waits
/// for realm 1's never does.
const BOUND: Duration = Duration::from_secs(10);
/// The most realm 1's pass is ever held, so a failing run still ends.
const HOLD_AT_MOST: Duration = Duration::from_secs(60);

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RESET: u8 = 0x0F;
const SUCCESS: u8 = 0x70;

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

/// The tag of each message in one reply.
fn tags(bytes: &[u8]) -> Vec<u8> {
    let (mut out, mut payload, mut at) = (Vec::new(), Vec::new(), 0);
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                match Decoder::new(&payload).decode() {
                    Ok(Pack::Struct { tag, .. }) => out.push(tag),
                    _ => panic!("an undecodable message"),
                }
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// An in-process session bound to `(realm, ns)`: its HELLO names the
/// coordinate, which opens that graph (a database without security serves
/// any it is asked for).
fn session_on(host: &Host, realm: u32, ns: u32) -> Connection {
    let c = host.connect().expect("an in-process connection");
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv().expect("version").len(), 4, "the version");
    let mut replies = VecDeque::new();
    c.send(msg(
        HELLO,
        vec![map(&[
            ("user_agent", Value::Str("slow-realm-maintenance-test/1".into())),
            ("realm", Value::Int(i64::from(realm))),
            ("namespace", Value::Int(i64::from(ns))),
        ])],
    ))
    .expect("hello");
    replies.extend(tags(&c.recv_timeout(Duration::from_secs(30)).expect("HELLO's reply")));
    assert_eq!(replies.pop_front(), Some(SUCCESS), "HELLO on ({realm}, {ns})");
    c.send(msg(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    replies.extend(tags(&c.recv_timeout(Duration::from_secs(30)).expect("LOGON's reply")));
    assert_eq!(replies.pop_front(), Some(SUCCESS), "LOGON on ({realm}, {ns})");
    c
}

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("run");
}

/// How many members `g`'s `label` has, read under the graph's own key view:
/// once the server's boot completes, its store refuses a read with no view.
fn members(g: &Graph, label: &str) -> usize {
    g.under_maintenance_view(|| g.members(Some(label)).expect("members").len())
        .expect("the graph's view")
}

/// `g`'s membership snapshot of `label` as published, read under the
/// graph's own key view.
fn snapshot(g: &Graph, label: &str) -> Option<(u64, Vec<u64>)> {
    g.under_maintenance_view(|| g.members_snapshot_for_test(label)).expect("the graph's view")
}

// ─── The hook ───────────────────────────────────────────────────────────────

#[derive(Default)]
struct Watch {
    state: Mutex<WatchState>,
    cv: Condvar,
}

#[derive(Default)]
struct WatchState {
    /// Realm 1's next pass waits at its start while this is set.
    hold_realm_1: bool,
    /// Realm 1's pass is waiting now.
    realm_1_held: bool,
    /// Realm 1's passes that ended.
    realm_1_ended: usize,
    /// What each of realm 2's passes caught up, in order.
    realm_2: Vec<usize>,
}

impl Watch {
    fn hook(self: &Arc<Self>) -> engram_graph::RefreshHook {
        let watch = Arc::clone(self);
        Arc::new(move |g: &Graph, report: Option<&RefreshReport>| {
            let mut st = watch.state.lock().unwrap_or_else(|e| e.into_inner());
            match (g.realm(), report) {
                (Realm(1), None) if st.hold_realm_1 => {
                    st.realm_1_held = true;
                    watch.cv.notify_all();
                    let until = Instant::now() + HOLD_AT_MOST;
                    while st.hold_realm_1 && Instant::now() < until {
                        st = watch.cv.wait_timeout(st, Duration::from_millis(50)).unwrap_or_else(|e| e.into_inner()).0;
                    }
                    st.realm_1_held = false;
                }
                (Realm(1), Some(_)) => st.realm_1_ended += 1,
                (Realm(2), Some(r)) => st.realm_2.push(r.members_caught_up),
                _ => {}
            }
            watch.cv.notify_all();
        })
    }

    fn set_hold(&self, on: bool) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).hold_realm_1 = on;
        self.cv.notify_all();
    }

    /// Whether `done` came to hold of the state within `within`.
    fn within(&self, within: Duration, done: impl Fn(&WatchState) -> bool) -> bool {
        let deadline = Instant::now() + within;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !done(&st) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            st = self.cv.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

#[test]
fn a_slow_realms_maintenance_pass_does_not_hold_another_realms_pass() {
    let watch = Arc::new(Watch::default());
    let hook = watch.hook();
    let cfg = ServerConfig {
        workers: 2,
        derived_refresh: true,
        // The refresh on its tick alone: no worker's commit count asks.
        refresh_after_writes: 0,
        maintenance_tick: TICK,
        configure_graph: Some(Arc::new(move |g: &Graph| g.set_refresh_hook_for_test(Some(Arc::clone(&hook))))),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let sessions = [session_on(&host, 1, 1), session_on(&host, 2, 1)];
    let graphs = host.graphs();
    let find = |r: u32| graphs.iter().find(|g| g.realm() == Realm(r)).cloned().expect("the graph is held");
    let (realm_1, realm_2) = (find(1), find(2));
    for g in [&realm_1, &realm_2] {
        run(g, "UNWIND range(1, 100) AS i CREATE (:L {k: i})");
        assert_eq!(members(g, "L"), 100);
    }

    // Realm 1's next pass begins and does not end.
    watch.set_hold(true);
    assert!(
        watch.within(BOUND, |st| st.realm_1_held),
        "realm 1's refresh never began: the maintenance did not run at all"
    );
    let before = watch.state.lock().unwrap_or_else(|e| e.into_inner()).realm_2.len();
    // Realm 2's snapshot goes stale, for its refresh to bring current.
    run(&realm_2, "UNWIND range(101, 200) AS i CREATE (:L {k: i})");
    let served = watch.within(BOUND, |st| st.realm_2[before.min(st.realm_2.len())..].iter().any(|&n| n > 0));
    let realm_2_passes = watch.state.lock().unwrap_or_else(|e| e.into_inner()).realm_2.len() - before;
    let still_held = watch.state.lock().unwrap_or_else(|e| e.into_inner()).realm_1_held;
    watch.set_hold(false);
    assert!(
        served,
        "realm 2's refresh did not bring its snapshot current in {BOUND:?} ({realm_2_passes} pass(es) of it ended) \
         while realm 1's pass was held: one realm's slow pass held another realm's"
    );
    assert!(still_held, "realm 1's pass was let go before realm 2's was seen: the test proves nothing");

    // Realm 1's pass, let go, ends: the slow realm is delayed by nothing but
    // its own work.
    let ended = watch.state.lock().unwrap_or_else(|e| e.into_inner()).realm_1_ended;
    assert!(
        watch.within(BOUND, |st| st.realm_1_ended > ended),
        "realm 1's held pass never ended once it was let go"
    );
    drop(sessions);
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.complete(), "the database closed with every maintenance thread joined: {report:?}");
}

/// Label-log entries one realm's refresh pass may fold in membership
/// catch-ups while more than one realm is held: four whole label logs
/// (`CATCH_UP_ENTRIES_PER_REALM_PER_PASS`).
const ALLOWANCE: usize = 4 * engram_graph::LABEL_LOG_CAP;

/// While another realm is held a realm's catch-ups are metered, whether or
/// not any realm waits for a thread of the pool. What one pass's allowance
/// puts off is the realm's next pass's, and that pass runs on a thread the
/// pool has free at once: it waited for the next ask, which comes only after
/// thousands of commits, or for the tick, five seconds by default, while the
/// realm's readers caught the labels up on their own query threads.
#[test]
fn catch_ups_the_allowance_put_off_do_not_wait_for_the_next_tick() {
    const NAMESPACES: u32 = 6;
    const LABELS: [&str; 4] = ["A", "B", "C", "D"];
    // Under the label log's cap, so each label is caught up, never rebuilt.
    const BURST: usize = 15_000;
    // Far longer than a pass, and far shorter than the tick.
    const CAUGHT_UP_WITHIN: Duration = Duration::from_secs(60);
    let cfg = ServerConfig {
        workers: 2,
        derived_refresh: true,
        // A batch a worker runs once the clock has moved asks for a pass.
        refresh_after_writes: 1,
        // Past the test's length: a pass runs only when it is asked for.
        maintenance_tick: Duration::from_secs(3_600),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let mut sessions: Vec<Connection> = (1..=NAMESPACES).map(|ns| session_on(&host, 1, ns)).collect();
    sessions.push(session_on(&host, 2, 1));
    let graphs = host.graphs();
    let find = |r: u32, n: u32| {
        graphs.iter().find(|g| g.coordinate() == (Realm(r), Namespace(n))).cloned().expect("the graph is held")
    };
    let realm_1: Vec<Arc<Graph>> = (1..=NAMESPACES).map(|ns| find(1, ns)).collect();
    let labels = LABELS.join(":");
    for g in realm_1.iter().chain(std::iter::once(&find(2, 1))) {
        run(g, &format!("CREATE (:{labels} {{k: 0}})"));
        for l in LABELS {
            assert_eq!(members(g, l), 1, "the snapshot to go stale");
        }
    }
    let due = NAMESPACES as usize * LABELS.len() * BURST;
    assert!(due > ALLOWANCE, "the premise: realm 1's catch-ups are more than one pass's allowance");
    for g in &realm_1 {
        run(g, &format!("UNWIND range(1, {BURST}) AS i CREATE (:{labels} {{k: i}})"));
    }
    // One ask: a turn of realm 2's session, now that the burst has moved the
    // clock.
    let realm_2 = sessions.last().expect("realm 2's session");
    realm_2.send(msg(RESET, vec![])).expect("reset");
    assert_eq!(
        tags(&realm_2.recv_timeout(Duration::from_secs(30)).expect("RESET's reply")),
        [SUCCESS],
        "RESET on realm 2"
    );
    // Each snapshot as published: never built or caught up by this look.
    let behind = || -> usize {
        realm_1
            .iter()
            .flat_map(|g| LABELS.iter().map(move |l| (g, l)))
            .filter(|(g, l)| snapshot(g, l).map_or(0, |(_, ids)| ids.len()) != BURST + 1)
            .count()
    };
    let deadline = Instant::now() + CAUGHT_UP_WITHIN;
    while behind() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let left = behind();
    drop(sessions);
    let report = host.shutdown(Duration::from_secs(30));
    assert_eq!(
        left, 0,
        "{left} of realm 1's {} labels were still behind {CAUGHT_UP_WITHIN:?} after the one ask: the catch-ups its \
         pass's allowance put off waited for the next tick with the pool's threads free",
        NAMESPACES as usize * LABELS.len()
    );
    assert!(report.complete(), "the database closed: {report:?}");
}

/// The derived sidecars in `dir`.
fn sidecars(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "dsc")).count())
        .unwrap_or(0)
}

/// In a paged directory the sidecars of two realms resting at once are
/// written on the persist pool, a realm a thread, and both reach the disk:
/// the storage thread waits for each realm's write and counts it.
#[test]
fn two_realms_resting_at_once_have_their_sidecars_written_beside_each_other() {
    let dir = std::env::temp_dir().join(format!("engram-two-realms-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let cfg = ServerConfig {
        workers: 2,
        seal_after_versions: 64,
        maintenance_tick: Duration::from_millis(25),
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(8 << 20)),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let sessions = [session_on(&host, 1, 1), session_on(&host, 2, 1)];
    let graphs = host.graphs();
    for r in [1, 2] {
        let g = graphs.iter().find(|g| g.realm() == Realm(r)).cloned().expect("the graph is held");
        run(&g, "UNWIND range(1, 400) AS i CREATE (:P {k: i})");
        // A published snapshot, so each graph has derived bases to persist.
        assert_eq!(members(&g, "P"), 400);
    }
    // Both rest from here: each graph settles and is idle, and its sidecar is
    // written by a tick — the two at once, once both are ready on one.
    let deadline = Instant::now() + Duration::from_secs(60);
    while sidecars(&dir) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let written = sidecars(&dir);
    let pooled = host.control().thread_names().iter().any(|n| n.starts_with("derived-persist"));
    drop(sessions);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(written, 2, "both realms' sidecars were not written while both rested");
    assert!(pooled, "no persist pool thread was started: the two realms' sidecars were never written at once");
    assert!(report.complete(), "the database closed with the persist pool joined: {report:?}");
}
