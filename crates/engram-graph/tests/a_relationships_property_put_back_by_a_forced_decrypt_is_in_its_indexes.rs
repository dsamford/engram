//! `DECRYPT FORCE` takes a property out of the catalogue first and then puts its values back, batch by batch. An index
//! over relationships declared meanwhile is let, and reads a value still sealed as none. It is carried on from there: a
//! question between two batches finds what the batches before it put back, and one after the last finds all.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const R: Realm = Realm(7);
/// More than one batch of the rewrite, and fewer than two.
const N: i64 = 300;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(g: &Graph, src: &str) -> i64 {
    match run(g, src)[0][0] {
        Value::Int(n) => n,
        ref other => panic!("`{src}`: {other:?}"),
    }
}

/// `N` relationships `SENT` whose `mark` is `value`, sealed; and the column as it was, its property out of the
/// catalogue, as a `DECRYPT FORCE` leaves them before it rewrites the first.
fn sealed(value: &str) -> (Graph, ColumnDef) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(R, 1).expect("tenant key");
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), R, Namespace(1));
    run(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:Quay)-[:SENT {{k: i, mark: {value}}}]->(:Quay)"));
    let keys = vec![ring.create_column_key(R, 1).expect("column key")];
    let column = |state| ColumnDef { mode: Mode::Randomized, keys: keys.clone(), audit_reads: false, state };
    let mut catalog = ColumnCatalog::default();
    catalog.columns.insert("mark".into(), column(ColumnPhase::Pending));
    g.set_columns(catalog).expect("encrypted");
    g.encrypt_existing("mark").expect("its backfill");
    g.set_columns(ColumnCatalog::default()).expect("the property leaves the catalogue");
    let def = column(ColumnPhase::Active);
    (g, def)
}

/// `declare`s an index over `mark`, holding `value` in each relationship, before the rewrite's first batch, and `ask`s
/// it then and before the second: how many it finds each time.
fn found_as_it_is_rewritten(value: &str, declare: &str, ask: &'static str) -> (Graph, i64, i64) {
    let (g, def) = sealed(value);
    run(&g, declare);
    let before = count(&g, ask);
    let between = Arc::new(AtomicI64::new(-1));
    let seen = Arc::clone(&between);
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
        let seen = Arc::clone(&seen);
        g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| seen.store(count(g, ask), Ordering::SeqCst))));
    })));
    assert_eq!(g.decrypt_existing("mark", &def).expect("decrypted"), N as u64, "the premise: each was sealed");
    (g, before, between.load(Ordering::SeqCst))
}

fn finds_what_was_put_back(value: &str, declare: &str, ask: &'static str) {
    let (g, before, between) = found_as_it_is_rewritten(value, declare, ask);
    assert_eq!(before, 0, "the premise: nothing is in the clear before the first batch");
    assert!(between > 0 && between < N, "what a batch put back is not in the index built before it: {between}: `{ask}`");
    assert_eq!(count(&g, ask), N, "what the rewrite put back is not in the index: `{ask}`");
}

#[test]
fn a_full_text_index_finds_each_relationship_as_it_is_put_back() {
    finds_what_was_put_back(
        "'a green lantern'",
        "CREATE FULLTEXT INDEX marks FOR ()-[r:SENT]-() ON EACH [r.mark]",
        "CALL db.index.fulltext.queryRelationships('marks', 'lantern') YIELD relationship RETURN count(relationship) AS n",
    );
}

#[test]
fn a_vector_index_finds_each_relationship_as_it_is_put_back() {
    finds_what_was_put_back(
        "[1.0, 0.5]",
        "CREATE VECTOR INDEX marks FOR ()-[r:SENT]-() ON r.mark OPTIONS {indexConfig: {`vector.dimensions`: 2}}",
        "CALL db.index.vector.queryRelationships('marks', 1000, [1.0, 0.5]) YIELD relationship RETURN count(relationship) AS n",
    );
}

#[test]
fn a_range_index_finds_each_relationship_as_it_is_put_back() {
    finds_what_was_put_back(
        "'lantern'",
        "CREATE INDEX marks FOR ()-[r:SENT]-() ON (r.mark)",
        "MATCH ()-[r:SENT]->() WHERE r.mark = 'lantern' RETURN count(r) AS n",
    );
}

/// Whatever was built of the property while the rewrite ran is let go of at its end, by the name the rewrite was given:
/// the catalogue has it no more.
#[test]
fn an_index_built_as_the_rewrite_ran_is_let_go_of_at_its_end() {
    let (g, ..) = found_as_it_is_rewritten(
        "'a green lantern'",
        "CREATE FULLTEXT INDEX marks FOR ()-[r:SENT]-() ON EACH [r.mark]",
        "CALL db.index.fulltext.queryRelationships('marks', 'lantern') YIELD relationship RETURN count(relationship) AS n",
    );
    let held = g.relationship_fulltext_index_stats("marks");
    assert!(held.is_none(), "an index built under a forced decrypt outlived it: {held:?}");
}
