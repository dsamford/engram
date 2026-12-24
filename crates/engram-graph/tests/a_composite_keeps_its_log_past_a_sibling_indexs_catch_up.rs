#![allow(clippy::disallowed_methods)]
//! A composite keeps its parts' change logs past their catch-ups (ledger
//! L-2679), held or being derived.
//!
//! A property's change log is shared by every structure derived from the
//! property, and its pruner keeps what the oldest of them still needs. The
//! composites over the property were not among them. A single-key index over
//! one of a composite's properties, on its label or another, caught up after
//! a write and pruned the log behind its own stamp, past the composite's, and
//! the composite's next look found its log gone and derived it again from its
//! label; and a derivation whose parts were caught up above its stamp while
//! it ran published a composite its logs no longer reached.
//!
//! Held here: the composite over `:L (p4, p5)` carries a node of its label
//! written after such catch-ups, with no derivation, held or first being
//! derived; and a statement that writes by the pair of `:C (rid, k)`, after
//! each commit of a writer of the label and a seek of the declared index over
//! `k`, derives its composite once.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use engram_graph::{Graph, run_stmt, set_build_reserved_hook_for_test};

const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &engram_cypher::parse_any(src).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    g.begin_txn().expect("begin");
    let rows = run(g, src);
    g.commit_txn().expect("commit");
    rows
}

/// The ids the composite over `:L (p4, p5)` answers for the pair, and what
/// the probe counted.
fn probe(g: &Graph, p4: &str, p5: &str) -> (Option<Vec<u64>>, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| {
        g.index_probe_composite(
            "L",
            &["p4".to_string(), "p5".to_string()],
            &[Value::Str(p4.into()), Value::Str(p5.into())],
            None,
        )
        .expect("the probe")
    })
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 1,000 `:L {p4, p5}` under the composite `(p4, p5)` and declared indexes
/// over `:L (p4)` and `:L (p5)`, and 600 `:M {p5}` under a declared index
/// over `:M (p5)`: one property, two labels, each past the size a seek takes
/// its index at. The single-key indexes built, so that the composite's
/// derivation is the first build a probe reserves for.
fn world() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    for ddl in [
        "CREATE INDEX l_pair FOR (v:L) ON (v.p4, v.p5)",
        "CREATE INDEX l_p4 FOR (v:L) ON (v.p4)",
        "CREATE INDEX l_p5 FOR (v:L) ON (v.p5)",
        "CREATE INDEX m_p5 FOR (m:M) ON (m.p5)",
    ] {
        run(&g, ddl);
    }
    commit(&g, "UNWIND range(0, 999) AS i CREATE (:L {p4: 'a' + toString(i % 10), p5: 'b' + toString(i)})");
    commit(&g, "UNWIND range(0, 599) AS i CREATE (:M {p5: 'm' + toString(i)})");
    assert_eq!(run(&g, "MATCH (v:L {p4: 'a3'}) RETURN count(v) AS n"), vec![vec![Value::Int(100)]], "the fixture");
    assert_eq!(run(&g, "MATCH (v:L {p5: 'b3'}) RETURN count(v) AS n"), vec![vec![Value::Int(1)]], "the fixture");
    assert_eq!(run(&g, "MATCH (m:M {p5: 'm3'}) RETURN count(m) AS n"), vec![vec![Value::Int(1)]], "the fixture");
    g
}

/// A node of `:M` written; the composite's own part over `p5` sought, caught
/// up past the composite's stamp, its log kept for the older index over
/// `:M (p5)`; then that one sought, caught up, and the log pruned behind
/// both: past the composite's stamp, where no consumer was older.
fn catch_up_both(g: &Graph, n: &str) {
    commit(g, &format!("CREATE (:M {{p5: '{n}'}})"));
    assert_eq!(run(g, "MATCH (v:L {p5: 'b3'}) RETURN count(v) AS n"), vec![vec![Value::Int(1)]], "the fixture");
    assert_eq!(run(g, &format!("MATCH (m:M {{p5: '{n}'}}) RETURN count(m) AS n")), vec![vec![Value::Int(1)]], "the fixture");
}

/// A HELD COMPOSITE KEEPS ITS LOG PAST ITS PARTS' CATCH-UPS: the composite
/// derived; its part and another label's index over `p5` caught up past its
/// stamp; a node of its label written; its next look carries the node, and
/// derives nothing.
#[test]
fn a_held_composite_keeps_its_log_past_its_parts_catch_ups() {
    let g = world();
    let (ids, c) = probe(&g, "a7", "b7");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the fixture: the pair's node");
    assert_eq!(count(&c, DERIVED), 1, "the fixture: the composite was not derived first: {c:?}");
    catch_up_both(&g, "m-held");
    commit(&g, "CREATE (:L {p4: 'a1', p5: 'fresh'})");
    let (ids, c) = probe(&g, "a1", "fresh");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the composite did not answer the node written since its stamp");
    assert_eq!(
        (count(&c, DERIVED), count(&c, CARRIED)),
        (0, 1),
        "the held composite found its log gone after its parts' catch-ups and was derived again: {c:?}"
    );
}

/// A COMPOSITE DERIVED WHILE ITS PARTS ARE CAUGHT UP KEEPS ITS LOG: its first
/// derivation, its bytes reserved, waits while on another thread a node of
/// `:M` is written and both indexes over `p5` are caught up past its stamp;
/// the composite it publishes carries a node of its label written after, and
/// derives nothing.
#[test]
fn a_composite_derived_while_its_part_is_caught_up_keeps_its_log() {
    let g = world();
    let beside = Arc::clone(&g);
    set_build_reserved_hook_for_test(Some(Box::new(move || {
        std::thread::scope(|s| {
            s.spawn(|| catch_up_both(&beside, "m-during")).join().expect("the writer");
        });
    })));
    let (ids, c) = probe(&g, "a7", "b7");
    set_build_reserved_hook_for_test(None);
    assert_eq!(ids.map(|v| v.len()), Some(1), "the fixture: the pair's node");
    assert_eq!(count(&c, DERIVED), 1, "the fixture: the composite was not derived first: {c:?}");
    commit(&g, "CREATE (:L {p4: 'a1', p5: 'after'})");
    let (ids, c) = probe(&g, "a1", "after");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the composite did not answer the node written after it");
    assert_eq!(
        count(&c, DERIVED),
        0,
        "the composite derived beside its part's catch-up found its log gone and was derived again: {c:?}"
    );
}

/// A STATEMENT THAT WRITES BY THE PAIR, beside a writer of the label and a
/// seek of the declared index over `k`: `MATCH (v:C {rid, k, x}) SET …`, `x`
/// under no index, after each commit of the writer and each seek by `k`
/// alone. The composite is derived by the first and carried by every one
/// after, and each answers its node.
#[test]
fn a_write_by_the_pair_after_each_single_key_seek_derives_its_composite_once() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in ["CREATE INDEX c_pair FOR (v:C) ON (v.rid, v.k)", "CREATE INDEX c_k FOR (v:C) ON (v.k)"] {
        run(&g, ddl);
    }
    commit(&g, "UNWIND range(0, 2999) AS i CREATE (:C {rid: 'r' + toString(i % 10), k: 'k' + toString(i), x: i})");
    let write = |i: i64| {
        engram_observe::with_counters(|| {
            commit(
                &g,
                &format!("MATCH (v:C {{rid: 'r{}', k: 'k{i}', x: {i}}}) SET v.seen = true RETURN count(v) AS n", i % 10),
            )
        })
    };
    let (rows, c) = write(3);
    assert_eq!(rows, vec![vec![Value::Int(1)]], "the fixture: the pair's node");
    assert_eq!(count(&c, DERIVED), 1, "the fixture: the composite was not derived first: {c:?}");
    let (mut derived, mut carried) = (0, 0);
    for b in 0..40i64 {
        commit(&g, &format!("UNWIND range(0, 19) AS i CREATE (:C {{rid: 'w', k: 'w{b}-' + toString(i), x: -1}})"));
        let seek = format!("MATCH (v:C {{k: 'k{}'}}) RETURN count(v) AS n", b * 7);
        assert_eq!(run(&g, &seek), vec![vec![Value::Int(1)]], "the fixture: the seek by k");
        let (rows, c) = write(b * 7 + 3);
        assert_eq!(rows, vec![vec![Value::Int(1)]], "the write by the pair did not find its node");
        derived += count(&c, DERIVED);
        carried += count(&c, CARRIED);
    }
    println!("40 writes by the pair: the composite derived {derived} and carried {carried} times");
    assert_eq!(
        derived, 0,
        "after a seek by k caught its index up, the composite found its log gone and was derived {derived} times in 40 writes"
    );
}
