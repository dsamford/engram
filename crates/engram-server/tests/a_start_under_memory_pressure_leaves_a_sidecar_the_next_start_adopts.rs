#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A start whose warm meets memory pressure still writes the derived sidecar
//! for the sealed set it stands on, so a process killed before the pressure
//! passes leaves a file the next start adopts (the review of ledger L-2064).
//!
//! A start that adopted a file named for the segment files its open found,
//! and then sealed what it replayed, stands on another sealed set: its boot
//! writes the file for that set once its warm has brought the bases current,
//! since the file on disk names a set no later start finds (ledger L-2006).
//! Under the pressure the warm met, that write was handed to the maintenance
//! thread, which wrote it only once the pressure had passed or five minutes
//! were up. A loaded server's warm ends with the reclaim at work, and it was killed
//! 80 s, about 9 minutes and about 24 minutes after it was ready: a kill
//! before the write left only the file for the old set, which the next start
//! refused, and that start adopted nothing and warmed every structure again,
//! under the same pressure. The boot now writes the file at once, holding
//! what the warm left, and the maintenance thread rewrites it once the
//! pressure is over.
//!
//! The server is configured as production is: TLS, no development profile.
//! The pressure is the reclaim's flag, which is the process's: this file
//! holds one test.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-start-pressure-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

fn stmt(g: &engram_graph::Graph, src: &str) {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || engram_graph::run_query(g, &q, std::collections::BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// Every file of `from`, copied into `to`: a directory as a kill left it.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).expect("copy");
        }
    }
}

/// A server over the paged directory `dir`, with authentication off and the
/// harness's TLS, its store opened by the caller.
fn paged_config(dir: &std::path::Path, cache: Arc<engram_store::paged::BlockCache>) -> engram_server::ServerConfig {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        // No settled tick runs while a start is looked at: what the start
        // leaves on disk is its boot's alone.
        maintenance_tick: Duration::from_secs(3600),
        ..engram_server::ServerConfig::default()
    }
}

/// How many members of `P` the default graph of `host` serves.
fn served_members(host: &engram_server::host::Host) -> Option<usize> {
    host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).map(|g| {
        g.under_maintenance_view(|| g.members(Some("P")).map(|m| m.len()))
            .and_then(|r| r)
            .expect("the served membership of P")
    })
}

/// How many members of `P` the rows of `store` hold, read by a graph that
/// adopted nothing.
fn held_members(store: &Store) -> usize {
    let rows = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
    rows.under_maintenance_view(|| rows.members(Some("P")).map(|m| m.len()))
        .and_then(|r| r)
        .expect("the membership of P the store's rows hold")
}

/// A paged directory at `paged`, as an unclean stop leaves it: the default
/// graph's rows in segment files, a derived sidecar a compaction persisted,
/// and a commit the log alone holds, never sealed.
fn an_unclean_stop_after_a_sidecar(paged: &std::path::Path) {
    let wal = paged.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(paged, 8 << 20, &wal).expect("open");
    let g = Arc::new(engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)));
    for i in 0..8i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 4 == 3 {
            store.seal();
            let (_, upto) = store.spill_sealed_into_reporting(paged, &cache).expect("spill");
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint the log");
            }
        }
    }
    let _ = g.members(Some("P")).expect("the membership of P");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, paged, &cache).expect("compaction");
    stmt(&g, "CREATE (:P {id: 8})");
    store.sync_pending().expect("the commit is durable in the log");
    // Killed: nothing sealed, spilled or checkpointed since.
}

/// The refusals a start's adoption of the default graph's sidecar counts.
const REFUSALS: [&str; 4] = [
    "graph.derived sidecar refused: vintage",
    "graph.derived sidecar refused: store is newer",
    "graph.derived sidecar refused: the store is behind its stamp",
    "graph.derived sidecar refused: unreadable",
];

/// A start's counters, the members of `P` its default graph serves and those
/// the store's rows hold, and the host.
type Started = (std::collections::BTreeMap<String, u64>, Option<usize>, usize, engram_server::host::Host);

/// A start of `store` with `cfg`; `dir` is removed when it refuses to serve.
fn started(store: Store, cfg: engram_server::ServerConfig, dir: &std::path::Path) -> Started {
    use engram_server::host::{Host, HostOptions};
    let probe = store.clone();
    // The boot runs on this thread, so what it counts is counted here.
    let (started, boot) =
        engram_observe::with_trace(|| Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()));
    let host = match started {
        Ok(host) => host,
        Err(e) => {
            let _ = std::fs::remove_dir_all(dir);
            panic!("the start refused to serve: {e}");
        }
    };
    let (served, held) = (served_members(&host), held_members(&probe));
    (boot.counters().clone(), served, held, host)
}

/// That a start adopted the default graph's sidecar, refusing nothing of it,
/// and serves as the store's rows do.
fn adopted_whole(counters: &std::collections::BTreeMap<String, u64>, served: Option<usize>, held: usize, start: &str) {
    for refusal in REFUSALS {
        assert_eq!(
            counters.get(refusal).copied().unwrap_or(0),
            0,
            "{start} refused the default graph's sidecar ({refusal}): {counters:?}"
        );
    }
    assert!(
        counters.get("graph.membership snapshots adopted from disk").copied().unwrap_or(0) > 0,
        "{start} adopted no membership from the sidecar: {counters:?}"
    );
    assert_eq!(served, Some(held), "{start} serves otherwise than the store's rows");
}

/// The memory reclaim at work, as its wakes say it to every build, until
/// dropped.
struct Pressure;

impl Pressure {
    fn on() -> Pressure {
        engram_graph::build_budget::RECLAIM_ACTIVE.store(true, SeqCst);
        Pressure
    }
}

impl Drop for Pressure {
    fn drop(&mut self) {
        engram_graph::build_budget::RECLAIM_ACTIVE.store(false, SeqCst);
    }
}

/// A START WHOSE WARM MEETS MEMORY PRESSURE, KILLED BEFORE THE PRESSURE
/// PASSES, LEAVES A SIDECAR THE NEXT START ADOPTS. The start adopts the file
/// by the segment files its open found and seals what it replayed; the
/// reclaim is at work through its warm and still is when the directory is
/// taken as a kill leaves it. The next start, the pressure gone, adopts the
/// file for the set it finds and serves what the store's rows hold.
#[test]
fn a_start_killed_under_the_memory_pressure_its_warm_met_leaves_a_sidecar_the_next_start_adopts() {
    let dir = scratch("killed-under-pressure");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    an_unclean_stop_after_a_sidecar(&paged);

    let killed = dir.join("killed");
    {
        let (store, cache) =
            Store::open_paged_dir_with_wal(&paged, 8 << 20, &paged.join("engram.wal")).expect("reopen");
        assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the commit");
        let pressure = Pressure::on();
        let (counters, served, held, host) = started(store, paged_config(&paged, cache), &dir);
        adopted_whole(&counters, served, held, "the start under pressure");
        assert!(
            engram_graph::build_budget::RECLAIM_ACTIVE.load(SeqCst),
            "the premise: the pressure holds when the start is killed"
        );
        copy_dir(&paged, &killed);
        drop(pressure);
        let _ = host.shutdown(Duration::from_secs(5));
    }

    let (store, cache) =
        Store::open_paged_dir_with_wal(&killed, 8 << 20, &killed.join("engram.wal")).expect("reopen the copy");
    let (counters, served, held, host) = started(store, paged_config(&killed, cache), &dir);
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(held, 9, "the premise: the store's rows hold the label's nine members");
    adopted_whole(&counters, served, held, "the start after the one killed under pressure");
}
