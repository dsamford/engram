//! A write whose record would pass the store's bound is refused by name and
//! leaves its entity as it was: a SET of one property and of several (one
//! write of the entity), a CREATE of a node and of a relationship, and a
//! label added to a record already past a lowered bound; in a transaction,
//! as the server runs an autocommit statement, and under bulk ingest, where
//! nothing rolls back (ledger L-2402). In a transaction the write is refused
//! at the statement, not at its commit, as the store's put refuses it when
//! the write is buffered, with or without the graph's check. Under bulk
//! ingest the record is judged before its constraint's markers move and
//! before a label's membership row goes in: a check at the store's put alone
//! moved the markers first, and a twin of the value the node still holds was
//! then taken; and it counted the label and wrote its membership row first,
//! and the label's count read 1 for a node whose record lacks the label.
//! Each write passes the bound by
//! its record, a pad of three quarters of it beside a value of a third, so
//! each value, and the marker key that carries it, is within it. The bound
//! runs at 1 MiB through the store's lever.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BOUND: usize = 1 << 20;

fn run(g: &Graph, src: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    run_stmt(g, &stmt, params).map(|a| a.rows).map_err(|e| e.to_string())
}

/// `src` run in a transaction of its own, committed if it answers and
/// rolled back if it fails, as the server runs an autocommit statement; a
/// refusal at the commit is told apart from one at the statement.
fn in_txn(g: &Graph, src: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let txn = g.open_txn();
    let (txn, answer) = g.with_txn(txn, || run(g, src, params));
    match answer {
        Ok(rows) => g.commit_owned(txn).map(|()| rows).map_err(|e| format!("at the commit: {e}")),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e)
        }
    }
}

fn text(c: char, len: usize) -> Value {
    Value::Str(c.to_string().repeat(len))
}

fn counted(trace: &engram_observe::Trace, what: &str) -> u64 {
    trace.counters().get(what).copied().unwrap_or(0)
}

fn refused(r: Result<Vec<Vec<Value>>, String>, what: &str) {
    let e = r.expect_err(what);
    assert!(e.contains("past the store's bound"), "{what}: {e}");
    assert!(!e.starts_with("at the commit"), "{what}: refused at the commit, not at the statement: {e}");
}

/// The writes, each past the bound, in a transaction each or under bulk
/// ingest, and what is left after them.
fn refused_and_as_it_was(bulk: bool) {
    let store = Store::new();
    store.set_max_record_bytes(BOUND);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE CONSTRAINT u FOR (n:Big) REQUIRE n.s IS UNIQUE", &[]).expect("constraint");
    let pad = [("p", text('p', BOUND * 3 / 4))];
    run(&g, "CREATE (:Big {s: 'x', k: 1, pad: $p}), (:Free {s: 'x', k: 1, pad: $p})", &pad).expect("create");
    if bulk {
        g.set_bulk_ingest(true).expect("bulk on");
    }
    let t = [("t", text('y', BOUND / 3)), pad[0].clone()];
    let write = |src: &str| if bulk { run(&g, src, &t) } else { in_txn(&g, src, &t) };
    let ((), trace) = engram_observe::with_trace(|| {
        refused(write("MATCH (n:Big) SET n.s = $t"), "a SET past the bound was taken");
        refused(write("MATCH (n:Free) SET n.k = 2, n.s = $t"), "a SET of several past the bound was taken");
        refused(write("CREATE (:Fresh {s: $t, pad: $p})"), "a CREATE past the bound was taken");
        refused(
            write("MATCH (n:Free) CREATE (n)-[:R {s: $t, pad: $p}]->(n)"),
            "a relationship past the bound was taken",
        );
    });
    assert_eq!(counted(&trace, "store.a record past the bound was refused"), 4, "bulk {bulk}");
    for label in ["Big", "Free"] {
        assert_eq!(
            run(&g, &format!("MATCH (n:{label}) RETURN n.s, n.k"), &[]).expect("read"),
            vec![vec![Value::Str("x".into()), Value::Int(1)]],
            "{label}, bulk {bulk}: the entity is not as it was"
        );
    }
    assert_eq!(
        run(&g, "MATCH (n:Fresh) RETURN count(n)", &[]).expect("count"),
        vec![vec![Value::Int(0)]],
        "bulk {bulk}"
    );
    assert_eq!(
        run(&g, "MATCH ()-[r:R]->() RETURN count(r)", &[]).expect("count"),
        vec![vec![Value::Int(0)]],
        "bulk {bulk}"
    );
    let twin = run(&g, "CREATE (:Big {s: 'x'})", &[]).expect_err("a twin of the value the node holds was taken");
    assert!(twin.contains("already exists"), "bulk {bulk}: {twin}");
    // A label added to a record already past a lowered bound is refused
    // before its membership row: the label's scan finds nothing, its count
    // is 0, and the record keeps the labels it had.
    store.set_max_record_bytes(BOUND / 2);
    refused(write("MATCH (n:Free) SET n:Added"), "a label past the bound was taken");
    store.set_max_record_bytes(BOUND);
    assert_eq!(
        run(&g, "MATCH (n:Added) RETURN count(n)", &[]).expect("count"),
        vec![vec![Value::Int(0)]],
        "bulk {bulk}: the label's count moved"
    );
    assert_eq!(
        run(&g, "MATCH (n:Added) RETURN n.k", &[]).expect("scan"),
        Vec::<Vec<Value>>::new(),
        "bulk {bulk}: the label's scan found the node"
    );
    assert_eq!(
        run(&g, "MATCH (n:Free) RETURN labels(n)", &[]).expect("labels"),
        vec![vec![Value::List(std::sync::Arc::new(vec![Value::Str("Free".into())]))]],
        "bulk {bulk}"
    );
    if bulk {
        g.set_bulk_ingest(false).expect("bulk off");
    }
    assert_eq!(g.verify_constraint_markers().expect("fsck"), Vec::<String>::new(), "bulk {bulk}");
    // Within the bound, the same writes are taken.
    let small = [("t", text('y', BOUND / 8))];
    run(&g, "MATCH (n:Big) SET n.s = $t", &small).expect("a SET within the bound");
    run(&g, "MATCH (n:Free) SET n.k = 2, n.s = $t", &small).expect("a SET of several within the bound");
}

#[test]
fn a_write_past_the_bound_in_a_transaction_is_refused_at_its_statement_and_its_entity_is_as_it_was() {
    refused_and_as_it_was(false);
}

#[test]
fn a_write_past_the_bound_under_bulk_ingest_is_refused_before_its_markers_move() {
    refused_and_as_it_was(true);
}
