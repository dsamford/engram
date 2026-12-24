// The held commit's bounded waits read the wall clock; nothing here runs in
// the simulation.
#![allow(clippy::disallowed_methods)]
//! A COMPOSITE DERIVED BESIDE A COMMIT THAT HAS NOT RECORDED YET HOLDS THE
//! COMMIT'S TUPLE ONCE IT HAS (ledger L-2565).
//!
//! A commit makes its rows visible and then records what it changed. A
//! composite index is derived from the indexes of its keys, each judged
//! current by its property's epoch, and a commit visible and not recorded has
//! moved no epoch: the indexes answer without it. Were the derivation stamped
//! at a clock that covers the commit, and the commit recorded before the
//! composite is published, the composite would stand at or above the
//! property's epoch without the commit's tuple, judged current: every seek
//! of the two keys would miss the node, and a MERGE of them make a second
//! one, until the node is written again.
//!
//! The commit is held at its record (`set_commit_record_hook_for_test`), a
//! count of the two keys derives the composite, and the commit is let go and
//! waited for inside the derivation, once the keys' indexes have been looked
//! at and before the composite is published
//! (`set_build_reserved_hook_for_test`).

use std::collections::BTreeMap;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DERIVED: &str = "graph.composite index derived";
const SOUGHT: &str = "interp.columnar covered count sought a composite";
const CRATES: i64 = 1_500;
const MOVER: i64 = CRATES - 1;
const WAIT: Duration = Duration::from_secs(120);

const COUNT: &str = "MATCH (c:Crate {hue: 'opal', berth: 'b-opal'}) RETURN count(c) AS k";
const LISTING: &str = "MATCH (c:Crate {hue: 'opal', berth: 'b-opal'}) RETURN c.n AS n";
/// The same count from the records: no index serves a call over a key.
const BY_RECORDS: &str =
    "MATCH (c:Crate) WHERE toUpper(c.hue) = 'OPAL' AND toUpper(c.berth) = 'B-OPAL' RETURN count(c) AS k";

fn run(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn commit(g: &Graph, src: &str) {
    g.begin_txn().expect("begin");
    run(g, src);
    g.commit_txn().expect("commit");
}

/// `src` run as an autocommitted statement is: a transaction of its own,
/// which its server opens and commits.
fn autocommit(g: &Graph, src: &str) {
    let (txn, ()) = g.with_autocommit_txn(g.open_txn(), || run(g, src));
    g.commit_owned(txn).expect("autocommit");
}

/// The one integer `src` answers, and what the run counted.
fn count(g: &Graph, src: &str) -> (i64, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    });
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => (*n, trace.counters().clone()),
            other => panic!("`{src}`: not a count: {other:?}"),
        },
        other => panic!("`{src}`: not one row: {other:?}"),
    }
}

fn of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `:Crate` nodes under a composite on (hue, berth), each key's own index
/// built and the composite not derived; the mover holds `before`.
fn yard(before: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_label_scoped_indexes(true);
    run(&g, "CREATE INDEX crate_tuple IF NOT EXISTS FOR (c:Crate) ON (c.hue, c.berth)");
    commit(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Crate {{n: i, hue: 'h' + toString(i % 9), berth: 'b' + toString(i % 7)}})",
            CRATES - 1
        ),
    );
    commit(&g, &format!("MATCH (c:Crate {{n: {MOVER}}}) SET {before}"));
    for one in ["{hue: 'opal'}", "{berth: 'b-opal'}"] {
        let (_, c) = count(&g, &format!("MATCH (c:Crate {one}) RETURN count(c) AS k"));
        assert_eq!(of(&c, DERIVED), 0, "set-up: the composite was derived before the commit");
    }
    g
}

/// The composite derived while the commit of `set` is visible and not
/// recorded, the commit recorded before the composite is published.
fn derive_beside(g: &Graph, set: &str) {
    let (visible_tx, visible_rx) = channel::<()>();
    let (release_tx, release_rx) = channel::<()>();
    let (done_tx, done_rx) = channel::<()>();
    let (recorded_tx, recorded_rx) = channel::<()>();
    let (visible_tx, release_rx) = (Mutex::new(visible_tx), Mutex::new(release_rx));
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = visible_tx.lock().expect("the hook's sender").send(());
        let _ = release_rx.lock().expect("the hook's receiver").recv_timeout(WAIT);
    })));
    let write = format!("MATCH (c:Crate {{n: {MOVER}}}) SET {set}");
    std::thread::scope(|s| {
        s.spawn(|| {
            commit(g, &write);
            let _ = done_tx.send(());
        });
        visible_rx.recv_timeout(WAIT).expect("set-up: the commit never became visible");
        set_build_reserved_hook_for_test(Some(Box::new(move || {
            let _ = release_tx.send(());
            if done_rx.recv_timeout(WAIT).is_ok() {
                let _ = recorded_tx.send(());
            }
        })));
        // The commit is another session's and is not acknowledged: this
        // count may hold its node or not.
        let (n, c) = count(g, COUNT);
        // Dropped unfired, it lets the commit go.
        set_build_reserved_hook_for_test(None);
        assert!(n == 0 || n == 1, "{n} nodes of one");
        assert_eq!(of(&c, DERIVED), 1, "set-up: the composite was not derived: {c:#?}");
        recorded_rx.try_recv().expect("set-up: the commit was not recorded inside the derivation");
    });
    g.set_commit_record_hook_for_test(None);
}

const SHAPES: [(&str, &str); 3] = [
    ("c.hue = 'dull', c.berth = 'b-opal'", "c.hue = 'opal'"),
    ("c.hue = 'opal', c.berth = 'b-dull'", "c.berth = 'b-opal'"),
    ("c.hue = 'dull', c.berth = 'b-dull'", "c.hue = 'opal', c.berth = 'b-opal'"),
];

#[test]
fn a_seek_of_two_keys_finds_what_a_commit_gave_a_node_while_the_composite_was_derived() {
    let mut wrong = Vec::new();
    for (before, set) in SHAPES {
        let g = yard(before);
        derive_beside(&g, set);
        assert_eq!(count(&g, BY_RECORDS).0, 1, "set-up: the records hold the mover");
        let (n, c) = count(&g, COUNT);
        assert!(of(&c, SOUGHT) >= 1, "set-up: the count sought no composite: {c:#?}");
        assert_eq!(of(&c, DERIVED), 0, "the composite was derived again, not brought up to the commit: {c:#?}");
        if n != 1 {
            wrong.push(format!("counted {n} for 1, `{set}` over `{before}`"));
        }
        // On a graph of its own: the count brought that one's up to date.
        let g = yard(before);
        derive_beside(&g, set);
        let q = parse_statement(LISTING).expect("parse the listing");
        let rows = run_query(&g, &q, BTreeMap::new()).expect("the listing").rows;
        if rows != vec![vec![Value::Int(MOVER)]] {
            wrong.push(format!("listed {rows:?}, `{set}` over `{before}`"));
        }
    }
    assert!(wrong.is_empty(), "the composite was kept without the commit's tuple:\n{}", wrong.join("\n"));
}

#[test]
fn a_merge_of_two_keys_makes_no_second_node_after_the_composite_was_derived_beside_the_first() {
    let mut wrong = Vec::new();
    type Way = (&'static str, fn(&Graph, &str));
    let ways: [Way; 3] =
        [("an explicit transaction", commit), ("autocommit", autocommit), ("a direct write", run)];
    for (before, set) in SHAPES {
        for (way, merge) in ways {
            let g = yard(before);
            derive_beside(&g, set);
            // Begun after the commit was acknowledged.
            merge(&g, "MERGE (c:Crate {hue: 'opal', berth: 'b-opal'})");
            let n = count(&g, BY_RECORDS).0;
            if n != 1 {
                wrong.push(format!("{n} nodes for 1 in {way}, `{set}` over `{before}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "a MERGE made a second node:\n{}", wrong.join("\n"));
}

/// A tuple the commit took away is not kept either.
#[test]
fn a_seek_of_two_keys_drops_what_a_commit_took_from_a_node_while_the_composite_was_derived() {
    let mut wrong = Vec::new();
    for set in ["c.hue = 'dull'", "c.berth = 'b-dull'"] {
        let g = yard("c.hue = 'opal', c.berth = 'b-opal'");
        derive_beside(&g, set);
        assert_eq!(count(&g, BY_RECORDS).0, 0, "set-up: no record holds both");
        let n = count(&g, COUNT).0;
        if n != 0 {
            wrong.push(format!("{n} for 0, `{set}`"));
        }
    }
    assert!(wrong.is_empty(), "the composite kept a tuple no node holds:\n{}", wrong.join("\n"));
}
