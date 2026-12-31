//! A WALK HOLDS ITS ENDS TO THE MEMBERSHIP ITS LABEL'S COLUMNS WERE FETCHED
//! BESIDE.
//!
//! A cached column is in step with its label's members. Of a node outside the
//! label it may hold a value, from before the node left or because the node
//! lies in the label's id span, and a write to that node is passed over; of a
//! node made since it holds none. A commit that gives such a node the label
//! while a walk is under way makes it a member with a wrong entry, and a walk
//! that asks the label afresh at each end, over columns it fetched at its
//! first, answers a value replaced before the statement began, or null for a
//! property the node has always had.
//!
//! The commit is another session's, on a thread of its own, made inside the
//! walk by a hook: at the read of an end's record, where the pattern names no
//! label, and at the read of a window's relationship properties, where it
//! names one and the start has more relationships than a window holds. No end
//! is asked at one place alone: the commit is made at each such read in turn.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt, set_node_read_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counters = BTreeMap<String, u64>;

const LABELLED: &str = "interp.matcher bound a hop end from the label's cached columns";
const UNLABELLED: &str = "interp.matcher bound an unlabelled hop end from a label's cached columns";
/// What the other session commits inside the walk.
const JOIN: &str = "MATCH (x:Feed) SET x:Item";
/// Past what one window of a hop holds.
const WIDE: i64 = 4_600;

fn run(g: &Graph, src: &str) -> Rows {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn commit(g: &Graph, src: &str) {
    let (txn, ()) = g.with_autocommit_txn(g.open_txn(), || {
        run(g, src);
    });
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// [`JOIN`], whole, by another session while this thread stands in a walk.
fn join_elsewhere(g: &Graph) {
    std::thread::scope(|s| {
        std::thread::Builder::new().stack_size(16 << 20).spawn_scoped(s, || commit(g, JOIN)).expect("a thread");
    });
}

/// How a node comes to be outside the label with a wrong entry, or none, in
/// the label's column.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Road {
    /// It lay in the label's id span as the column was read, and was written
    /// since.
    InTheSpan,
    /// It was a member as the column was read, left, and was written since.
    HasLeft,
    /// It was made since the column was read.
    MadeSince,
}

const ROADS: [Road; 3] = [Road::InTheSpan, Road::HasLeft, Road::MadeSince];

/// Reads the whole label's column of `p`, which the cache keeps, and folds
/// into it what was noted since.
fn warm(g: &Graph) {
    run(g, "MATCH (e:Item) WITH e.p AS p, count(*) AS n RETURN p, n ORDER BY p");
    assert!(
        g.cached_prop_columns().iter().any(|(l, p, _)| l == "Item" && p == "p"),
        "set-up: no column of Item.p is kept"
    );
}

/// A hub of `ends` `:Item` nodes with `p` 0, and two `:Feed` nodes among them,
/// brought where `road` says. Neither holds 1 or null once this returns.
fn corpus(road: Road, ends: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    let first = if road == Road::MadeSince { "Item {p: 0}" } else { "Feed {f: 1, p: 1}" };
    commit(&g, "CREATE (:Hub {h: 1})");
    commit(&g, "CREATE (:Item {p: 0})");
    commit(&g, &format!("CREATE (:{first})"));
    commit(&g, &format!("UNWIND range(1, {ends}) AS k CREATE (:Item {{p: 0}})"));
    commit(&g, &format!("CREATE (:{first})"));
    commit(&g, "CREATE (:Item {p: 0})");
    commit(&g, "MATCH (h:Hub), (e) WHERE e:Item OR e:Feed CREATE (h)-[:HAS {w: 1}]->(e)");
    match road {
        Road::InTheSpan => warm(&g),
        Road::HasLeft => {
            commit(&g, JOIN);
            warm(&g);
            commit(&g, "MATCH (x:Feed) REMOVE x:Item");
            warm(&g);
        }
        Road::MadeSince => {
            warm(&g);
            for f in [3, 4] {
                commit(&g, &format!("MATCH (h:Hub) CREATE (h)-[:HAS {{w: 1}}]->(:Feed {{f: {f}, p: 1}})"));
            }
        }
    }
    commit(&g, "MATCH (x:Feed) SET x.p = 2");
    g
}

/// Sets the hook of a read of an end's record: [`JOIN`] at the `at`-th.
fn at_a_nodes_read(reads: &Rc<Cell<u32>>, at: u32) {
    let reads = Rc::clone(reads);
    set_node_read_hook_for_test(Some(Box::new(move |g: &Graph, _: u64| {
        reads.set(reads.get() + 1);
        if reads.get() == at {
            join_elsewhere(g);
        }
    })));
}

/// Sets the hook of a read of properties, which runs once and is set again
/// until the `at`-th: [`JOIN`] there.
fn at_a_windows_read(reads: &Rc<Cell<u32>>, at: u32) {
    let reads = Rc::clone(reads);
    engram_graph::columns::set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        reads.set(reads.get() + 1);
        if reads.get() == at {
            join_elsewhere(g);
        } else {
            at_a_windows_read(&reads, at);
        }
    })));
}

/// `src` over each road, with [`JOIN`] at each read in turn that `set` counts.
/// `bound` counts the ends bound from the columns.
fn judge(ends: i64, src: &str, bound: &str, most: u32, set: fn(&Rc<Cell<u32>>, u32)) {
    let mut wrong: Vec<String> = Vec::new();
    for road in ROADS {
        let mut asked = 0;
        let mut last = String::from("not run");
        for at in 1..=most {
            let g = corpus(road, ends);
            let reads = Rc::new(Cell::new(0u32));
            set(&reads, at);
            let (rows, c): (Rows, Counters) = engram_observe::with_counters(|| run(&g, src));
            set_node_read_hook_for_test(None);
            engram_graph::columns::set_statement_read_race_hook_for_test(None);
            // Which road the statement took, for whoever finds the set-up gone.
            let road_taken: Vec<String> = c.iter().filter(|(k, _)| k.starts_with("interp.")).map(|(k, n)| format!("{n} {k}")).collect();
            last = format!("{} reads at read {at}; {}", reads.get(), road_taken.join("; "));
            if reads.get() < at {
                break;
            }
            asked += u32::from(c.get(bound).copied().unwrap_or(0) > 0);
            let old: Vec<&Value> = rows.iter().filter_map(|r| r.first()).filter(|v| matches!(v, Value::Int(1) | Value::Null)).collect();
            if !old.is_empty() {
                wrong.push(format!("{road:?}, joined at read {at}: {old:?}"));
            }
            let after = run(&g, src);
            let old = after.iter().filter_map(|r| r.first()).filter(|v| matches!(v, Value::Int(1) | Value::Null)).count();
            assert_eq!(old, 0, "{road:?}, joined at read {at}: the next statement reads an old value");
        }
        assert!(asked > 0, "set-up: no walk of {road:?} was joined with its ends bound from the columns: {last}");
    }
    assert!(wrong.is_empty(), "a walk answered a value its node did not hold as it ran: {}", wrong.join("; "));
}

#[test]
fn an_unlabelled_end_given_the_label_in_the_walk_is_read_from_its_record() {
    // Undirected, with a relationship's property and an order no column gives: the matcher's.
    let src = "MATCH (h:Hub {h: 1})-[r:HAS]-(e) RETURN e.p AS p, r.w AS w ORDER BY w DESC, toInteger(p) ASC";
    judge(40, src, UNLABELLED, 6, at_a_nodes_read);
}

#[test]
fn a_labelled_end_given_the_label_in_the_walk_is_not_bound_from_the_walks_columns() {
    judge(
        WIDE,
        "MATCH (h:Hub {h: 1})-[r:HAS]-(e:Item) WHERE coalesce(e.p, 1) = 1 RETURN e.p AS p, r.w AS w ORDER BY w DESC, toInteger(p) ASC",
        LABELLED,
        10,
        at_a_windows_read,
    );
}
