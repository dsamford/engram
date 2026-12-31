#![allow(clippy::disallowed_methods)]
//! A constraint an explicit transaction's COMMIT built, and could not drop as
//! it failed, is held until it is dropped (ledger L-2370).
//!
//! A COMMIT builds its transaction's new constraints before the commit that
//! decides it; one that fails drops what it built. When that drop is refused
//! — the realm's key withdrawn mid-build, so the drop's read of the row is
//! refused too — the constraint stays. It must stay this COMMIT's: left out of
//! every `SHOW`, never built on by the resume or the maintenance, which would
//! bring a constraint online whose client was told nothing of it stands, and
//! dropped by the maintenance once its keys are back, the intent row with it.
//! And a name the maintenance frees is free: a constraint declared under it
//! afterwards is never taken for the COMMIT's.
//!
//! The harness is a_constraint_left_building_by_a_refused_drop_is_built_once_its_keys_are_back.rs's:
//! a sealed realm whose key leaves the ring, and whose key table stops
//! answering, from inside a build. A revert that drops one constraint and has
//! another's drop refused is not made here: the refusal is latched in the
//! COMMIT's key view, so every drop after it is refused alike.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::{ColumnGrants, Graph, GraphTxn, RunError};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-commit-held-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `q`, a statement of its own run by a session holding no grant.
fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&ColumnGrants::default(), || engram_graph::run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows))
        .expect("keys")
        .0
}

/// `q` inside `txn`, an explicit transaction.
fn inside(g: &Graph, txn: GraphTxn, q: &str) -> GraphTxn {
    let (txn, r) = g.with_txn(txn, || run(g, q));
    r.unwrap_or_else(|e| panic!("`{q}` in a transaction: {e}"));
    txn
}

/// `txn`'s COMMIT under a key view, as a server's COMMIT runs under its
/// session's: a read the view refuses is latched in it, never answered from
/// ciphertext.
fn commit(g: &Graph, txn: GraphTxn) -> Result<(), engram_graph::GraphError> {
    let mut out = None;
    let _ = g.under_maintenance_view(|| out = Some(g.commit_owned(txn)));
    out.expect("the view was had: the keys were there as the COMMIT began")
}

/// The constraints `SHOW CONSTRAINTS` lists.
fn constraints(g: &Graph) -> Vec<String> {
    run(g, "SHOW CONSTRAINTS YIELD name")
        .expect("show")
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        })
        .collect()
}

/// A graph of realm 7 over a paged store sealed at rest, 1,500 `:K` nodes in
/// it, with a constraint made first; its ring and its key table.
fn sealed_graph(dir: &TmpDir) -> (Graph, Arc<KeyRing>, Arc<MemoryKeyTable>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    ring.provision(Realm(7), 1).expect("tenant key");
    let writer = Graph::new(store.clone(), Realm(7), Namespace(1));
    run(&writer, "UNWIND range(1, 1500) AS v CREATE (:K {v: v})").expect("the nodes");
    drop(writer);
    let _cache = store.into_paged(&dir.0, 64 << 10).expect("into paged");
    let g = Graph::new(store, Realm(7), Namespace(1));
    run(&g, "CREATE CONSTRAINT q_v FOR (n:Q) REQUIRE n.v IS UNIQUE").expect("the constraint made first");
    (g, ring, table)
}

/// A hook that takes the realm's key away from inside a build: out of the
/// ring, and the table that would give it back answering nothing.
fn keys_gone(ring: &Arc<KeyRing>, table: &Arc<MemoryKeyTable>) -> engram_graph::schema::ConstraintBuildHook {
    let (gone, offline) = (Arc::clone(ring), Arc::clone(table));
    Box::new(move |_: &Graph| {
        gone.evict(Realm(7));
        offline.set_offline(true);
    })
}

/// What the resume says, run as a boot runs it, under the maintenance view.
fn resumed(g: &Graph) -> Vec<String> {
    let mut lines = Vec::new();
    let _ = g.under_maintenance_view(|| lines = g.resume_constraint_builds().expect("the resume"));
    lines
}

/// What the maintenance step says, run as it runs it.
fn retried(g: &Graph) -> Vec<String> {
    g.under_maintenance_view(|| g.retry_constraint_builds_left_building()).unwrap_or_default()
}

#[test]
fn a_commits_failed_build_whose_drop_is_refused_is_held_until_the_maintenance_drops_it() {
    let dir = TmpDir::new("one");
    let (g, ring, table) = sealed_graph(&dir);
    let txn = inside(&g, g.open_txn(), "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
    engram_graph::schema::set_constraint_build_hook_for_test(Some(keys_gone(&ring, &table)));
    let r = commit(&g, txn);
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    assert!(r.is_err(), "the premise: the COMMIT failed with its keys gone");
    table.set_offline(false);

    // Held: not shown, and not built on by the resume.
    assert!(!constraints(&g).contains(&"k_v".to_string()), "a held constraint is not shown");
    let lines = resumed(&g);
    assert!(!lines.iter().any(|l| l.contains("k_v")), "the resume left it to the COMMIT's recovery: {lines:?}");
    assert!(!constraints(&g).contains(&"k_v".to_string()), "nor brought online by it");

    // Keys back: the maintenance drops it, and the intent with it.
    let lines = retried(&g);
    assert!(lines.iter().any(|l| l.contains("dropped the constraint `k_v`")), "{lines:?}");
    assert!(g.recover_schema_intents().is_empty(), "the intent is gone");

    // The name is free, and made afresh once.
    run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE").expect("made afresh");
    assert_eq!(constraints(&g).iter().filter(|n| *n == "k_v").count(), 1);
}

#[test]
fn a_revert_whose_drops_are_refused_holds_both_and_a_name_it_frees_is_free() {
    let dir = TmpDir::new("two");
    let (g, ring, table) = sealed_graph(&dir);
    let txn = inside(&g, g.open_txn(), "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
    // Over the same 1,500 nodes, so its build reads what the keys seal.
    let txn = inside(&g, txn, "CREATE CONSTRAINT k_w FOR (n:K) REQUIRE n.w IS UNIQUE");
    // k_v builds whole; k_w's build has the keys taken from it, its drop
    // refused, and the revert's drop of k_v after it as well.
    let second = keys_gone(&ring, &table);
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
        engram_graph::schema::set_constraint_build_hook_for_test(Some(second));
    })));
    let r = commit(&g, txn);
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    assert!(r.is_err(), "the premise: the COMMIT failed with its keys gone");
    table.set_offline(false);

    let shown = constraints(&g);
    assert!(!shown.contains(&"k_v".to_string()) && !shown.contains(&"k_w".to_string()), "both held: {shown:?}");

    // Keys back: the maintenance drops both, and the intent with them.
    let lines = retried(&g);
    for name in ["k_v", "k_w"] {
        assert!(lines.iter().any(|l| l.contains(&format!("dropped the constraint `{name}`"))), "{name}: {lines:?}");
    }
    assert!(g.recover_schema_intents().is_empty(), "the intent is gone");

    // Another session's constraint under a freed name is its own: a recovery
    // after it leaves it standing.
    run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE").expect("Z's constraint");
    assert!(g.recover_schema_intents().is_empty());
    let _ = retried(&g);
    assert!(constraints(&g).contains(&"k_v".to_string()), "Z's constraint stands");
}
