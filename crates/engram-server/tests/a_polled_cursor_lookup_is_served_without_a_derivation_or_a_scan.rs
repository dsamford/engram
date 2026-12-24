#![allow(clippy::disallowed_methods)]
//! The Poller's cursor lookup is served without a derivation or a
//! scan (ledgers L-2166 and L-2167).
//!
//! On a loaded server `MATCH (c:Gorse {orgId: $orgId, repoId:
//! $repoId, branch: $branch}) RETURN c.cinderSeason AS rev` was
//! 89.6% of engram's time: 256,110 calls, p50 4.36 ms against Neo4j's 0.65.
//! Its three keys are a uniqueness constraint's, `gorse_key`.
//! Two causes, one test each:
//!
//! - L-2167: a uniqueness constraint holds markers, one row per tuple naming
//!   its owner, and no index, so a lookup on exactly its keys was planned
//!   from a derived index or a scan. Its markers answer it with one read.
//! - L-2166: the composite over the same keys (a loaded server's store lists one,
//!   written beside the constraint when it was ported) was judged stale by
//!   any write of `orgId` or `repoId`, which most of the platform's labels
//!   carry, and derived again, past the memory ceiling's low-water mark
//!   declined, about 133,000 times an hour. A write on other labels' nodes
//!   leaves it current.
//!
//! The composite's tests declare the index alone, where the ledger named a
//! uniqueness constraint's composite: with L-2167 a lookup on exactly a
//! constraint's keys is answered from its markers, and reaches no composite.
//!
//! The memory figures are the process's, so the tests run one at a time and
//! put them back. Each server is configured as production's is, over TLS.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::Value;
use engram_graph::counters::{
    COMPOSITE_DERIVATIONS_DECLINED, COMPOSITES_CARRIED_THEIR_LABEL_WRITTEN, COMPOSITES_CAUGHT_UP_OVER_OTHER_LABELS,
    COMPOSITES_DERIVED_FIRST,
    COMPOSITES_DERIVED_PAST_THEIR_LOGS_BOUND, COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN, COMPOSITES_DERIVED_THEIR_LOG_GONE,
    COMPOSITES_DERIVED_WITHOUT_A_CATCH_UP, SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS,
};
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::pki;

/// The cursors: ten organisations, a thousand repositories, a branch each.
/// The composite's derivation over them reserves more than a small build.
const CURSORS: i64 = 20_000;

/// The ceiling the second half of each test holds memory past the
/// low-water mark of (80%), under the high-water mark (90%).
const CEILING_MB: u64 = 1_000;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

struct Served {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
}

impl Served {
    fn start() -> Served {
        let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            workers: 2,
            warm_caches: false,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (Store::new(), Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, addr }
    }

    fn stop(self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// The process's memory sampled at 85% of [`CEILING_MB`] — past the
/// low-water mark, where builds that are not small are declined — until it
/// is dropped, which puts back what was there.
struct PastTheLowWaterMark([u64; 4]);

impl PastTheLowWaterMark {
    fn hold() -> PastTheLowWaterMark {
        PastTheLowWaterMark([
            MEMORY_MAX_MB.swap(CEILING_MB, Relaxed),
            MEMORY_RSS_MB.swap(CEILING_MB * 85 / 100, Relaxed),
            MEMORY_CACHE_ROOM_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
        ])
    }
}

impl Drop for PastTheLowWaterMark {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0[0], Relaxed);
        MEMORY_RSS_MB.store(self.0[1], Relaxed);
        MEMORY_CACHE_ROOM_MB.store(self.0[2], Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.0[3], Relaxed);
    }
}

/// The composites derived, for any cause, and declined.
fn derivations() -> (u64, u64) {
    (
        COMPOSITES_DERIVED_FIRST.load(Relaxed)
            + COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN.load(Relaxed)
            + COMPOSITES_DERIVED_THEIR_LOG_GONE.load(Relaxed)
            + COMPOSITES_DERIVED_PAST_THEIR_LOGS_BOUND.load(Relaxed)
            + COMPOSITES_DERIVED_WITHOUT_A_CATCH_UP.load(Relaxed),
        COMPOSITE_DERIVATIONS_DECLINED.load(Relaxed),
    )
}

/// A row of one column, as the client hands a row back.
fn one(v: Value) -> Value {
    Value::List(vec![v].into())
}

fn cursor(i: i64) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("orgId".to_string(), Value::Str(format!("org{}", i % 10)));
    p.insert("repoId".to_string(), Value::Str(format!("repo{}", i % 1000)));
    p.insert("branch".to_string(), Value::Str(format!("b{i}")));
    p
}

const POLL: &str =
    "MATCH (c:Gorse {orgId: $orgId, repoId: $repoId, branch: $branch}) RETURN c.cinderSeason";

fn the_cursors(c: &mut engram_bolt::client::Client) {
    c.run(&format!(
        "UNWIND range(1, {CURSORS}) AS i CREATE (:Gorse {{orgId: 'org' + toString(i % 10), repoId: 'repo' + \
         toString(i % 1000), branch: 'b' + toString(i), cinderSeason: 'rev' + toString(i)}})"
    ))
    .expect("the cursors");
}

/// Writes of `orgId` and `repoId` on other labels' nodes, as most of the
/// platform's writes are.
fn writes_on_other_labels(c: &mut engram_bolt::client::Client) {
    c.run("UNWIND range(1, 50) AS i CREATE (:Repository {orgId: 'org' + toString(i % 10), repoId: 'repo' + toString(i)})")
        .expect("repositories");
    c.run("MATCH (r:Repository) WHERE r.repoId = 'repo7' SET r.orgId = 'org-moved', r.repoId = 'repo-moved'")
        .expect("a repository moved");
}

/// A LOOKUP ON EXACTLY A UNIQUENESS CONSTRAINT'S KEYS IS ONE READ OF ITS
/// MARKERS (ledger L-2167): the three-key poll, a MERGE on the same keys and
/// a single-key constraint's lookup are each answered from the markers, with
/// no index built or derived, before and after writes on other labels'
/// nodes with memory past the low-water mark.
#[test]
fn a_lookup_on_a_uniqueness_constraints_keys_is_answered_from_its_markers() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Served::start();
    let mut c = engram_test_tls::connect(s.addr).expect("connect");
    c.run(
        "CREATE CONSTRAINT gorse_key IF NOT EXISTS FOR (c:Gorse) REQUIRE (c.orgId, c.repoId, \
         c.branch) IS UNIQUE",
    )
    .expect("the platform's constraint");
    c.run("CREATE CONSTRAINT item_id IF NOT EXISTS FOR (n:Item) REQUIRE n.id IS UNIQUE").expect("a single-key constraint");
    the_cursors(&mut c);
    c.run("UNWIND range(1, 2000) AS i CREATE (:Item {id: 'i' + toString(i), name: 'item ' + toString(i)})").expect("items");

    let (built, derived) = (engram_store::INDEX_BUILDS.load(Relaxed), derivations());
    let marked = SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS.load(Relaxed);
    let polled = c.query_with(POLL, cursor(7)).expect("the poller's poll");
    let merged = c
        .query_with(
            "MERGE (c:Gorse {orgId: $orgId, repoId: $repoId, branch: $branch}) ON MATCH SET \
             c.cinderSeason = 'rev7-next' RETURN c.cinderSeason",
            cursor(7),
        )
        .expect("the poller's advance");
    let mut item = BTreeMap::new();
    item.insert("id".to_string(), Value::Str("i7".into()));
    let named = c.query_with("MATCH (n:Item {id: $id}) RETURN n.name", item).expect("an item by its key");
    let marked_before_writes = SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS.load(Relaxed) - marked;
    // What the lookups built, counted over the lookups alone: the writes on
    // other labels' nodes find their own nodes by an undeclared property.
    let built = engram_store::INDEX_BUILDS.load(Relaxed) - built;

    writes_on_other_labels(&mut c);
    let held = PastTheLowWaterMark::hold();
    let marked = SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS.load(Relaxed);
    let built_after = engram_store::INDEX_BUILDS.load(Relaxed);
    let after_writes = c.query_with(POLL, cursor(8)).expect("the poll past the low-water mark");
    let built = built + (engram_store::INDEX_BUILDS.load(Relaxed) - built_after);
    let marked_after_writes = SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS.load(Relaxed) - marked;
    drop(held);
    let cursors = c.query("MATCH (c:Gorse) RETURN count(c)").expect("the cursors counted");
    // The constraint's own index, listed as Neo4j lists it, and a second
    // index on its schema refused as Neo4j refuses it.
    let owner = c
        .query("SHOW INDEXES YIELD name, type, owningConstraint WHERE name = 'gorse_key' RETURN owningConstraint")
        .expect("the constraint's index listed");
    let second = c
        .run("CREATE INDEX cursor_again FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)")
        .map_err(|e| e.to_string());
    let quietly = c
        .run("CREATE INDEX cursor_again IF NOT EXISTS FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)")
        .map_err(|e| e.to_string());
    let listed = c.query("SHOW INDEXES YIELD name RETURN name").expect("the listing");
    let derived = {
        let now = derivations();
        (now.0 - derived.0, now.1 - derived.1)
    };
    drop(c);
    s.stop();

    assert_eq!(polled, vec![one(Value::Str("rev7".into()))], "the poll's answer");
    assert_eq!(merged, vec![one(Value::Str("rev7-next".into()))], "the MERGE matched the cursor");
    assert_eq!(named, vec![one(Value::Str("item 7".into()))], "the item's answer");
    assert_eq!(after_writes, vec![one(Value::Str("rev8".into()))], "the poll's answer past the low-water mark");
    assert_eq!(cursors, vec![one(Value::Int(CURSORS))], "the MERGE made no cursor");
    assert_eq!(
        marked_before_writes, 3,
        "the poll, the MERGE and the item's lookup were not each answered from their constraint's markers"
    );
    assert_eq!(marked_after_writes, 1, "the poll past the low-water mark was not answered from the markers");
    assert_eq!(built, 0, "a lookup on a uniqueness constraint's keys built a range index");
    assert_eq!(derived, (0, 0), "a lookup on a uniqueness constraint's keys derived (or was declined) a composite");
    assert_eq!(
        owner,
        vec![one(Value::Str("gorse_key".into()))],
        "SHOW INDEXES did not list the constraint's own index with its owning constraint"
    );
    let refused = second.expect_err("a second index on a uniqueness constraint's schema was made");
    assert!(
        refused.contains("There is a uniqueness constraint on (:Gorse {orgId, repoId, branch}), so an index is already created that matches this"),
        "the refusal Neo4j gives: {refused}"
    );
    assert!(quietly.is_ok(), "IF NOT EXISTS on a constraint's schema: {quietly:?}");
    assert!(
        !listed.contains(&one(Value::Str("cursor_again".into()))),
        "an index on a constraint's schema was made: {listed:?}"
    );
}

/// A DECLARED COMPOSITE IS NOT DERIVED AGAIN FOR WRITES ON OTHER LABELS'
/// NODES (ledger L-2166). The composite over the cursor's keys is derived by
/// its first seek; writes of `orgId` and `repoId` on other labels' nodes
/// follow, then the poll with memory past the low-water mark, where a
/// derivation of this size is declined: it is served by the composite as it
/// stands, caught up over those writes, with no derivation. A write on the
/// cursor's own label is derived again, and counted by its cause.
#[test]
fn a_declared_composite_is_current_across_writes_on_other_labels_nodes() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Served::start();
    let mut c = engram_test_tls::connect(s.addr).expect("connect");
    c.run(
        "CREATE INDEX gorse_key IF NOT EXISTS FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)",
    )
    .expect("the composite a loaded server's store lists");
    the_cursors(&mut c);
    let first = COMPOSITES_DERIVED_FIRST.load(Relaxed);
    assert_eq!(c.query_with(POLL, cursor(7)).expect("the first poll"), vec![one(Value::Str("rev7".into()))]);
    assert_eq!(COMPOSITES_DERIVED_FIRST.load(Relaxed) - first, 1, "the fixture: the first poll derived the composite");

    writes_on_other_labels(&mut c);
    let (derived, caught_up) = (derivations(), COMPOSITES_CAUGHT_UP_OVER_OTHER_LABELS.load(Relaxed));
    let held = PastTheLowWaterMark::hold();
    let polled = c.query_with(POLL, cursor(8)).expect("the poll past the low-water mark");
    drop(held);
    let derived = {
        let now = derivations();
        (now.0 - derived.0, now.1 - derived.1)
    };
    let caught_up = COMPOSITES_CAUGHT_UP_OVER_OTHER_LABELS.load(Relaxed) - caught_up;

    // A write on the cursor's own label: the cursor written is carried into
    // the composite, which is not derived again (ledger L-2183).
    let (own, carried) =
        (COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN.load(Relaxed), COMPOSITES_CARRIED_THEIR_LABEL_WRITTEN.load(Relaxed));
    c.run(
        "CREATE (:Gorse {orgId: 'org-new', repoId: 'repo-new', branch: 'main', cinderSeason: \
         'rev-new'})",
    )
    .expect("a new cursor");
    let mut new = BTreeMap::new();
    new.insert("orgId".to_string(), Value::Str("org-new".into()));
    new.insert("repoId".to_string(), Value::Str("repo-new".into()));
    new.insert("branch".to_string(), Value::Str("main".into()));
    let found = c.query_with(POLL, new).expect("the new cursor's poll");
    let (own, carried) = (
        COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN.load(Relaxed) - own,
        COMPOSITES_CARRIED_THEIR_LABEL_WRITTEN.load(Relaxed) - carried,
    );
    drop(c);
    s.stop();

    assert_eq!(polled, vec![one(Value::Str("rev8".into()))], "the poll's answer past the low-water mark");
    assert_eq!(
        derived,
        (0, 0),
        "writes on other labels' nodes made the cursor's composite be derived again (derived, declined)"
    );
    assert_eq!(caught_up, 1, "the composite was not caught up over the writes on other labels' nodes");
    assert_eq!(found, vec![one(Value::Str("rev-new".into()))], "the new cursor's poll");
    assert_eq!(
        (own, carried),
        (0, 1),
        "a write on the cursor's label was not carried into the composite (derived for that cause, carried)"
    );
}

/// A COMPOSITE A WRITE OF ITS OWN LABEL LEFT STALE IS DERIVED AGAIN PAST THE
/// LOW-WATER MARK, NOT DECLINED (ledger L-2166, and its review), when the
/// write is of more of its nodes than a catch-up carries (ledger L-2183:
/// 4,100 new cursors, past its 4,096). Its
/// derivation replaces the composite its slot still holds and serves: judged
/// at its whole peak against the high-water mark, as a hot rebuild is, it is
/// made with memory held past the low-water mark (85% of the ceiling, under
/// the high-water mark's 90%), counted as derived for a write of its label,
/// and declined nowhere. Judged as a new build there, it was declined, and
/// each poll after a write of the cursor's label took the per-key path.
#[test]
fn a_composite_its_own_labels_write_left_stale_is_derived_again_past_the_low_water_mark() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Served::start();
    let mut c = engram_test_tls::connect(s.addr).expect("connect");
    c.run(
        "CREATE INDEX gorse_key IF NOT EXISTS FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)",
    )
    .expect("the composite a loaded server's store lists");
    the_cursors(&mut c);
    let first = COMPOSITES_DERIVED_FIRST.load(Relaxed);
    assert_eq!(c.query_with(POLL, cursor(7)).expect("the first poll"), vec![one(Value::Str("rev7".into()))]);
    assert_eq!(COMPOSITES_DERIVED_FIRST.load(Relaxed) - first, 1, "the fixture: the first poll derived the composite");

    // A repository's first cursors, more than a catch-up carries: a write
    // of the composite's properties on nodes of its own label.
    c.run(
        "UNWIND range(1, 4100) AS i CREATE (:Gorse {orgId: 'org-new', repoId: 'repo-new', branch: 'main' + \
         toString(i), cinderSeason: 'rev-new' + toString(i)})",
    )
    .expect("new cursors");
    let (own, declined) = (COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN.load(Relaxed), COMPOSITE_DERIVATIONS_DECLINED.load(Relaxed));
    let held = PastTheLowWaterMark::hold();
    let mut new = BTreeMap::new();
    new.insert("orgId".to_string(), Value::Str("org-new".into()));
    new.insert("repoId".to_string(), Value::Str("repo-new".into()));
    new.insert("branch".to_string(), Value::Str("main4100".into()));
    let polled = c.query_with(POLL, new).expect("the poll past the low-water mark");
    drop(held);
    let (own, declined) = (
        COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN.load(Relaxed) - own,
        COMPOSITE_DERIVATIONS_DECLINED.load(Relaxed) - declined,
    );
    drop(c);
    s.stop();

    assert_eq!(polled, vec![one(Value::Str("rev-new4100".into()))], "the poll's answer past the low-water mark");
    assert_eq!(
        (own, declined),
        (1, 0),
        "the composite a write of its own label left stale was not derived again past the low-water mark while the \
         one it replaces served (derived for that cause, declined)"
    );
}
