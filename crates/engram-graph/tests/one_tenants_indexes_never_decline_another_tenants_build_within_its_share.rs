#![allow(clippy::disallowed_methods)]
//! One tenant's indexes take no other tenant's room for a build (the
//! owner's item 48: fairness, tested at 10,000 tenants).
//!
//! The memory a build is reserved against is the process's, and it was
//! first come, first served: a tenant that declared hundreds of indexes over
//! large labels had them built by its warm, its seeks and the settled tick's
//! persist, and held for ever, up to the line builds are held to, and so did
//! a tenant seeking ad-hoc properties, up to 256 undeclared indexes with no
//! byte bound. Every other tenant's builds were then declined and its seeks
//! scanned, for as long as the first tenant's indexes stood.
//!
//! Now each graph holds a share of the process's derived-index bytes, as it
//! holds a share of the adjacency entry budget (remediation plan M40): the
//! server divides the whole among the realms it holds graphs for, and a
//! realm's share among its graphs. What a graph's indexes hold, declared and
//! undeclared, and what its builds in flight reserve count against its share.
//! A build past it first lets go of the graph's own undeclared indexes,
//! least recently used first, and is declined when that is not enough; a
//! declared index is never let go of. No tenant's build makes room from
//! another tenant's indexes: what one tenant keeps does not move with what
//! another runs (remediation plan M39).
//!
//! The governor's sample is the process's (the server publishes it), and a
//! test has no sampler: each test here sets the sample to what the indexes
//! built so far hold, as the governor would read it, under one lock.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, builds_in_flight, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const MIB: u64 = 1024 * 1024;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling and sampled memory, set for one test and put back.
struct Ceiling {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Ceiling {
    fn set(ceiling_mb: u64, sampled_mb: u64) -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.load(Relaxed),
            MEMORY_RSS_MB.load(Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
        );
        MEMORY_MAX_MB.store(ceiling_mb, Relaxed);
        let c = Ceiling { _held: held, was };
        c.sampled(sampled_mb);
        c
    }

    /// The governor's sample, in MiB, taken as the governor takes one: what
    /// builds published since its last is in it (L-1975).
    fn sampled(&self, mb: u64) {
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        MEMORY_RSS_MB.store(mb, Relaxed);
    }
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
    }
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

/// `rows` nodes of `label`, each with an integer under every one of `props`.
fn nodes(g: &Graph, label: &str, rows: i64, props: &[String]) {
    for i in 0..rows {
        let m: BTreeMap<String, Value> = props.iter().map(|p| (p.clone(), Value::Int(i))).collect();
        g.create_node(&[label.to_string()], &m).expect("a node");
    }
}

fn index_bytes(g: &Graph) -> u64 {
    g.memory_report().range_index_bytes as u64
}

/// The tenants held, each with one graph: what the server divides the
/// process's derived-index bytes among.
const TENANTS: u32 = 10_000;
/// Each tenant's share, as the server hands it: the whole over the tenants.
const SHARE: usize = 2 * 1024;
/// Rows of each other tenant's label: its build's peak fits its share.
const SMALL: i64 = 10;
/// Rows of tenant 1's label, and the indexes it declares over it: what they
/// hold together is past the whole of every tenant's shares.
const BIG: i64 = 40_000;
const DECLARED: usize = 12;

/// At 10,000 tenants one tenant's declarations decline no other tenant's
/// build within its share. Tenant 1 declares twelve indexes over a label of
/// 40,000 rows, more than every tenant's shares together, and its warm
/// builds what fits its own share and no more; the 9,999 other tenants each
/// build their one declared index, within theirs, and none is declined.
#[test]
fn at_ten_thousand_tenants_one_tenants_declarations_decline_no_other_tenants_build_within_its_share() {
    let whole = SHARE as u64 * TENANTS as u64;
    // A ceiling whose low-water mark, the line builds are held to, leaves
    // exactly the whole of the shares above a base the governor samples.
    let base_mb = 64u64;
    let ceiling_mb = (base_mb * MIB + whole).div_ceil(MIB) * 100 / 80 + 1;
    let ceiling = Ceiling::set(ceiling_mb, base_mb);
    let store = Store::new();
    let props: Vec<String> = (0..DECLARED).map(|i| format!("p{i}")).collect();
    let big = Graph::new(store.clone(), Realm(1), Namespace(1));
    big.set_derived_index_budget(SHARE);
    for p in &props {
        ddl(&big, &format!("CREATE INDEX big_{p} FOR (n:Big) ON (n.{p})"));
    }
    nodes(&big, "Big", BIG, &props);
    let _ = big.warm();
    let held = index_bytes(&big);
    assert!(
        held <= SHARE as u64,
        "tenant 1's declared indexes hold {held} bytes past its share of {SHARE}: one tenant's warm took the room \
         every other tenant's builds are held to"
    );
    // The governor's sample counts what tenant 1 holds.
    ceiling.sampled(base_mb + held.div_ceil(MIB));
    let declined_before = builds_in_flight().declined;
    let mut not_built = Vec::new();
    for r in 2..=TENANTS {
        let g = Graph::new(store.clone(), Realm(r), Namespace(1));
        g.set_derived_index_budget(SHARE);
        ddl(&g, "CREATE INDEX small_k FOR (n:Small) ON (n.k)");
        nodes(&g, "Small", SMALL, &["k".to_string()]);
        let seek = g.index_probe_eq_scoped("k", &Value::Int(3), None, Some("Small")).expect("a seek");
        if seek.is_none() || g.memory_report().range_indexes != 1 {
            not_built.push(r);
        }
    }
    assert!(
        not_built.is_empty(),
        "{} of {} tenants had their build within its share declined beside tenant 1's {DECLARED} declarations \
         (the first: {:?})",
        not_built.len(),
        TENANTS - 1,
        &not_built[..not_built.len().min(5)]
    );
    assert!(
        builds_in_flight().declined >= declined_before,
        "the decline count went backwards"
    );
    drop(ceiling);
}

/// Another tenant's UNDECLARED indexes hold no room a declared build within
/// its share needs. Tenant 1 seeks ad-hoc properties over a large label, as
/// many as the cache keeps of undeclared indexes; within its share it lets
/// its own least recently used go to build the next. Tenant 2's declared
/// build within its share is then admitted, where tenant 1's ad-hoc indexes
/// held the room before.
#[test]
fn another_tenants_undeclared_indexes_hold_no_room_a_declared_build_within_its_share_needs() {
    const TWO_SHARE: usize = 4 * MIB as usize;
    let whole = 2 * TWO_SHARE as u64;
    let base_mb = 64u64;
    let ceiling_mb = (base_mb * MIB + whole).div_ceil(MIB) * 100 / 80 + 1;
    let ceiling = Ceiling::set(ceiling_mb, base_mb);
    let store = Store::new();
    let adhoc = Graph::new(store.clone(), Realm(1), Namespace(1));
    adhoc.set_derived_index_budget(TWO_SHARE);
    let props: Vec<String> = (0..24).map(|i| format!("u{i}")).collect();
    nodes(&adhoc, "Wide", 20_000, &props);
    for p in &props {
        // Each seek's index fits the share alone; together they do not.
        let _ = adhoc.index_probe_eq_scoped(p, &Value::Int(3), None, Some("Wide")).expect("an ad-hoc seek");
    }
    assert!(
        index_bytes(&adhoc) <= TWO_SHARE as u64,
        "tenant 1's undeclared indexes hold {} bytes past its share of {TWO_SHARE}",
        index_bytes(&adhoc)
    );
    // The governor's next sample counts what tenant 1 holds.
    ceiling.sampled(base_mb + index_bytes(&adhoc).div_ceil(MIB));
    let declared = Graph::new(store.clone(), Realm(2), Namespace(1));
    declared.set_derived_index_budget(TWO_SHARE);
    ddl(&declared, "CREATE INDEX t_k FOR (n:T) ON (n.k)");
    // Its build's peak is most of its share.
    nodes(&declared, "T", 15_000, &["k".to_string()]);
    let seek = declared.index_probe_eq_scoped("k", &Value::Int(3), None, Some("T")).expect("a seek");
    assert_eq!(
        seek.map(|ids| ids.len()),
        Some(1),
        "tenant 2's declared build within its share was declined: tenant 1's ad-hoc indexes held the room"
    );
    drop(ceiling);
}

/// A graph of realm 1 over a store sealed at rest, `secret` encrypted on it:
/// a person `b` with a `secret`, `bulk` nodes after it, more of the graph's
/// log than a change-feed query reads back from its start, and a person `c`.
fn a_secret_behind_a_history(bulk: usize) -> (Store, Graph) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    ring.provision(Realm(1), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(1), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    blind(&g, "CREATE (:P {name: 'b', secret: 1})");
    blind(&g, &format!("UNWIND range(1, {bulk}) AS i CREATE (:Q {{i: i}})"));
    // A position names its commit, which a query reads from its start: one
    // after the bulk.
    blind(&g, "CREATE (:P {name: 'c'})");
    (store, g)
}

/// `q` run by a session that holds no DECRYPT, committed.
fn blind(g: &Graph, q: &str) {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        g.with_columns(&ColumnGrants::default(), || run_query(g, &stmt, BTreeMap::new()))
            .expect("keys")
            .0
            .unwrap_or_else(|e| panic!("{q}: {e}"));
    });
    g.commit_owned(txn).expect("commit");
}

/// The feed after `from`, read by a session that holds no DECRYPT.
fn blind_feed(g: &Graph, from: &str) -> Result<Vec<engram_graph::ChangeEvent>, engram_graph::GraphError> {
    g.with_columns(&ColumnGrants::default(), || g.cdc_query(from, &[], false, 100)).expect("keys").0
}

/// At 10,000 tenants ONE TENANT'S CHANGE-FEED INDEX of its log declines no
/// other tenant's build within its share (ledger L-1923, the owner's item
/// 48). A session that withholds a property reads the before-images a
/// compaction took from a log kept whole through its graph's index of that
/// log by key, which is held to the graph's share of the derived-index bytes
/// as its indexes are. Tenant 1's feed reads through a history whose index
/// is past its share at first: the index is not kept, and the read takes
/// the bounded pass, refused past its budget, by name, as before. With a
/// share that holds it, it is built within the share and answers the read.
/// The 9,999 other tenants each build their one declared index within
/// theirs beside it, and none is declined.
#[test]
fn at_ten_thousand_tenants_one_tenants_change_feed_index_declines_no_other_tenants_build_within_its_share() {
    /// Tenant 1's history: past what a query reads back, and past the
    /// pass's budget, held to one chunk.
    const BULK: usize = engram_graph::CDC_PRIOR_SCAN + 3 * 4_096;
    /// A share that holds tenant 1's index of that history.
    const FEED_SHARE: usize = 32 * MIB as usize;
    let whole = SHARE as u64 * (TENANTS as u64 - 1) + FEED_SHARE as u64;
    let base_mb = 64u64;
    let ceiling_mb = (base_mb * MIB + whole).div_ceil(MIB) * 100 / 80 + 1;
    let ceiling = Ceiling::set(ceiling_mb, base_mb);
    let (store, feed) = a_secret_behind_a_history(BULK);
    let from = feed.cdc_current().expect("current");
    // A write to `secret` alone, whose before-image — `b`'s creation — lies
    // further back than the scan reads, and a compaction that retires it.
    blind(&feed, "MATCH (b:P {name: 'b'}) SET b.secret = 2");
    blind(&feed, "CREATE (:P {name: 'd'})");
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    engram_graph::set_cdc_whole_log_scan_for_test(Some(4_096));

    // Its index past its share: not kept, and the read refused by name.
    feed.set_derived_index_budget(SHARE);
    let refused = blind_feed(&feed, &from);
    let held = feed.memory_report().range_index_bytes as u64;
    assert!(held <= SHARE as u64, "tenant 1's change-feed index holds {held} bytes past its share of {SHARE}");
    match refused {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "refused as another failure: {e}"),
        Ok(got) => panic!("a read whose index did not fit its share was answered past the pass's budget: {} events", got.len()),
    }

    // A share that holds it: built within it, and the read answered.
    feed.set_derived_index_budget(FEED_SHARE);
    let answered = blind_feed(&feed, &from);
    engram_graph::set_cdc_whole_log_scan_for_test(None);
    let answered = answered.unwrap_or_else(|e| panic!("a read whose index fits its share was refused: {e}"));
    assert_eq!(answered.len(), 1, "the session without DECRYPT sees the creation of `d` alone: {} events", answered.len());
    let held = feed.memory_report().range_index_bytes as u64;
    assert!(
        held > 0 && held <= FEED_SHARE as u64,
        "tenant 1's change-feed index holds {held} bytes, against its share of {FEED_SHARE}"
    );
    // The governor's sample counts what tenant 1 holds.
    ceiling.sampled(base_mb + held.div_ceil(MIB));

    let others = Store::new();
    let mut not_built = Vec::new();
    for r in 2..=TENANTS {
        let g = Graph::new(others.clone(), Realm(r), Namespace(1));
        g.set_derived_index_budget(SHARE);
        ddl(&g, "CREATE INDEX small_k FOR (n:Small) ON (n.k)");
        nodes(&g, "Small", SMALL, &["k".to_string()]);
        let seek = g.index_probe_eq_scoped("k", &Value::Int(3), None, Some("Small")).expect("a seek");
        if seek.is_none() || g.memory_report().range_indexes != 1 {
            not_built.push(r);
        }
    }
    assert!(
        not_built.is_empty(),
        "{} of {} tenants had their build within its share declined beside tenant 1's change-feed index (the first: \
         {:?})",
        not_built.len(),
        TENANTS - 1,
        &not_built[..not_built.len().min(5)]
    );
    drop(ceiling);
}
