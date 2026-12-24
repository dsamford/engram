#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A start's warm that meets the reclaim line (80% of the ceiling) builds no
//! structure its readers would build for themselves, and keeps what the start
//! adopted (ledger L-2064).
//!
//! Past the line the reclaim lets go of what the engine holds for speed, and
//! a build there is memory the reclaim takes back: no adjacency table is
//! built past it, by a warm or a reader, and every declared range or
//! composite index is built under it or declined. The warm still built the
//! membership of every label in the store, whether or not a statement read
//! the label, through a rebuild nothing declines: on a loaded server the start's
//! warm ran past the line through cycles 6 to 8 and built every label's
//! membership the shrunk sidecar lacked, and the reclaim let go of them
//! again. Now the start adopts what the one before it adopted unless it was
//! written to since (every persist carries what the reclaim let go of), so a
//! warm past the line builds what fits under it and leaves the rest to the
//! readers that need it; under the line it builds every membership, as
//! before.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets. A start whose warm runs past the line builds no membership
//! and no adjacency table, and a reader over TLS is answered all the same; a
//! start of the same rows under the line builds the labels' memberships in its
//! warm. Neither builds the fulltext index before the server answers: a
//! start's warm leaves it for after the server serves (ledger L-2664), and a
//! reader of it is answered all the same. The server is configured as a
//! deployment is: TLS, no development profile. The governor is the
//! process's: this file holds one test.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// The ceiling: 1 GiB. Its reclaim line is 819.2 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader reads it.
static BASE: AtomicU64 = AtomicU64::new(0);

fn read() -> Option<usize> {
    usize::try_from(BASE.load(Relaxed)).ok()
}

/// What a warm is counted as when it builds a membership.
const MEMBERSHIP_BUILT: &str = "graph.membership snapshots built";

/// What a build of an adjacency table past the line is counted as, declined.
const ADJACENCY_DECLINED: &str = "graph.adjacency table not built: the process is past its memory ceiling's low-water mark";

/// What a build of a fulltext index is counted as.
const FULLTEXT_BUILT: &str = "graph.term index built";

/// What a structure a warm leaves to its first reader is counted as.
const LEFT_TO_A_READER: &str = "graph.warm left a structure to its first reader: the process is past its build line";

/// A store holding two labels' nodes, related, and a fulltext index declared
/// over one of them.
fn rows() -> Store {
    let store = Store::new();
    let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
    let q = engram_cypher::parse_statement(
        "UNWIND range(1, 40) AS i CREATE (:P {k: i, s: 'alpha'})-[:R]->(:Q {k: i})",
    )
    .expect("parse");
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || engram_graph::run_query(&g, &q, std::collections::BTreeMap::new()));
    r.expect("the fixture's rows");
    g.commit_owned(txn).expect("the fixture commits");
    let declare = engram_cypher::parse_any("CREATE FULLTEXT INDEX p_s FOR (n:P) ON EACH [n.s]").expect("parse");
    engram_graph::run_stmt(&g, &declare, std::collections::BTreeMap::new()).expect("the fixture's fulltext index");
    store
}

/// A server over an in-memory store, governed through the test's reader, its
/// authentication off and the harness's TLS.
fn config() -> engram_server::ServerConfig {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut first = engram_server::ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        memory_ceiling_off: false,
        memory_ceiling_unenforced: false,
        ..engram_server::ServerConfig::default()
    }
}

/// A start of `store`, and what its boot counted: the warm runs on this
/// thread, so what it counts is counted here.
fn started(store: Store) -> (std::collections::BTreeMap<String, u64>, engram_server::host::Host) {
    use engram_server::host::{Host, HostOptions};
    let cfg = config();
    let (started, boot) =
        engram_observe::with_trace(|| Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()));
    (boot.counters().clone(), started.unwrap_or_else(|e| panic!("the start refused to serve: {e}")))
}

/// Wait up to `secs` seconds for `done`.
fn within(secs: u64, done: impl Fn() -> bool) -> bool {
    let began = std::time::Instant::now();
    while !done() {
        if began.elapsed() > Duration::from_secs(secs) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// A WARM PAST THE RECLAIM LINE BUILDS NOTHING ITS READERS WOULD BUILD FOR
/// THEMSELVES, AND A WARM UNDER IT BUILDS THE MEMBERSHIPS. Past the line, as
/// the governor samples it, the start's warm builds no label's membership
/// and no adjacency table, and leaves them to their readers: a reader of each
/// label, and of the fulltext index, over TLS is answered with its forty
/// members. Under the line, a start of the same rows builds both labels'
/// memberships in its warm. Neither warm builds the fulltext index: a start
/// leaves it for after the server serves (ledger L-2664). The warm past the
/// line built every label's membership and every fulltext index, through
/// builds nothing declines.
#[test]
fn a_warm_past_the_reclaim_line_builds_nothing_its_readers_would_build_for_themselves() {
    // Past the reclaim line through the warm, as the governor samples it.
    BASE.store(CEILING_MB * MIB * 85 / 100, Relaxed);
    let _ = config();
    assert!(
        within(10, || engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) >= CEILING_MB * 85 / 100),
        "the premise: the governor sampled the process past the reclaim line"
    );
    let (past, host) = started(rows());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    let answers: Vec<_> = ["P", "Q"]
        .iter()
        .map(|l| c.query(&format!("MATCH (n:{l}) RETURN count(n) AS n")).expect("a reader's count"))
        .collect();
    let searched = c
        .query("CALL db.index.fulltext.queryNodes('p_s', 'alpha') YIELD node RETURN count(node) AS n")
        .expect("a reader's fulltext search");
    drop(c);
    handle.shutdown(Duration::from_secs(5));
    let _ = host.shutdown(Duration::from_secs(5));

    // Under the line, the same rows.
    BASE.store(CEILING_MB * MIB / 2, Relaxed);
    assert!(
        within(10, || engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) < CEILING_MB * 80 / 100),
        "the premise: the governor sampled the process back under the reclaim line"
    );
    let (under, host) = started(rows());
    let _ = host.shutdown(Duration::from_secs(5));
    BASE.store(0, Relaxed);

    let forty = vec![engram_cypher::Value::List(vec![engram_cypher::Value::Int(40)].into())];
    assert_eq!(
        answers,
        vec![forty.clone(), forty.clone()],
        "a reader over TLS was not answered with each label's members"
    );
    assert_eq!(searched, forty, "a reader's fulltext search over TLS was not answered with the label's members");
    assert!(
        past.get(ADJACENCY_DECLINED).copied().unwrap_or(0) > 0,
        "the premise: the warm past the line was not told it was past it: {past:?}"
    );
    assert_eq!(
        past.get(MEMBERSHIP_BUILT).copied().unwrap_or(0),
        0,
        "a warm past the reclaim line built memberships its readers would build for themselves: {past:?}"
    );
    assert_eq!(
        past.get(FULLTEXT_BUILT).copied().unwrap_or(0),
        0,
        "a warm past the reclaim line built a fulltext index, whose build nothing declines: {past:?}"
    );
    // Three, one fewer than when the warm built the fulltext index too: the
    // membership of every node and of each label, P and Q. The warm no
    // longer looks at the fulltext index at all (ledger L-2664): the server
    // builds it once it serves, or its first reader does.
    assert_eq!(
        past.get(LEFT_TO_A_READER).copied().unwrap_or(0),
        3,
        "a warm past the reclaim line did not leave exactly the three memberships to their readers: {past:?}"
    );
    assert!(
        under.get(MEMBERSHIP_BUILT).copied().unwrap_or(0) >= 2,
        "a warm under the reclaim line did not build the labels' memberships: {under:?}"
    );
    assert_eq!(
        under.get(FULLTEXT_BUILT).copied().unwrap_or(0),
        0,
        "a start's warm built the declared fulltext index before the server answered: {under:?}"
    );
    assert_eq!(
        under.get(LEFT_TO_A_READER).copied().unwrap_or(0),
        0,
        "a warm under the reclaim line left a structure to its readers: {under:?}"
    );
}
