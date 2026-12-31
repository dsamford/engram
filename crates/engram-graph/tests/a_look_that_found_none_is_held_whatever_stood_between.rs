//! A transaction that looked for a node, found none and made it is refused where another
//! made one: with the commit window long past its snapshot, and where the other's commit
//! was visible as it began and had not yet told the graph's indexes, its memberships, its
//! adjacency and its counts.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{COMMITS_THAT_WALKED, Store};

/// The counts of the process: one test at a time.
static ONE: Mutex<()> = Mutex::new(());

type Rows = Vec<Vec<Value>>;
/// When each transaction began, the transaction, and what its look answered.
type Kept = Arc<Mutex<Vec<(&'static str, GraphTxn, Rows)>>>;

fn asked(g: &Graph, src: &str) -> Result<Rows, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Rows {
    asked(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn within(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Rows) {
    g.with_txn(txn, || run(g, src))
}

fn refused(g: &Graph, txn: GraphTxn) -> bool {
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

fn commit(g: &Graph, src: &str) {
    let (txn, _) = within(g, g.open_txn(), src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// Twenty `Job`s, an index on their status that is at hand, and a window of `window` keys.
/// Every name a statement here uses has its token, and what each look reads is built: by
/// one outside a transaction and by one in it, which may take another road.
fn graph(window: usize, indexed: bool) -> Graph {
    let store = Store::new();
    store.set_commit_window_capacity(window);
    let g = Graph::new(store, Realm(1), Namespace(1));
    if indexed {
        run(&g, "CREATE INDEX job_status FOR (n:Job) ON (n.status)");
    }
    run(&g, "UNWIND range(1, 20) AS k CREATE (:Job {k: k, status: 'done', owner: 'a'})");
    run(&g, "CREATE (:Job {k: 0, status: 'waiting', owner: 'a'})");
    run(&g, "CREATE (:Far {i: 0}), (:Rare {k: 0})-[:UP]->(:Rare {k: 0})");
    run(&g, "MATCH (n:Rare) DETACH DELETE n");
    g.set_precision_locking(true);
    for _ in 0..2 {
        for look in [
            "MATCH (n:Job {status: 'none'}) RETURN n.k",
            "MATCH (n:Job) WHERE n.status = 'none' RETURN n.k",
            "MATCH (n:Rare) RETURN count(n) AS k",
            "MATCH (a:Job {k: 0})-[:UP]->(b:Job) RETURN b.k AS k",
        ] {
            run(&g, look);
            let (txn, _) = within(&g, g.open_txn(), look);
            g.rollback_owned(txn);
        }
    }
    g
}

const MAKE: &str = "CREATE (:Job {k: 99, status: 'wanted', owner: 'a'})";
const BY_WHERE: &str = "MATCH (n:Job) WHERE n.status = 'wanted' RETURN n.k AS k";
const BY_MAP: &str = "MATCH (n:Job {status: 'wanted'}) RETURN n.k AS k";
const OTHERS: &str = "CREATE (:Job {k: 98, status: 'wanted', owner: 'b'})";
const FAR: &str = "CREATE (:Far {i: 1})";

/// Whether a look saw the other's: anything but a count of none (0) and one's own (99).
fn saw(rows: &Rows) -> bool {
    rows.iter().flatten().any(|v| !matches!(v, Value::Int(0 | 99)))
}

/// OLDER THAN THE WINDOW: none of it is left when the transaction commits, and it is
/// refused as with the window; and it stands beside a node it did not look for.
#[test]
fn a_look_older_than_the_window_is_still_held() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let taken = "MATCH (n:Job) WHERE n.status = 'waiting' WITH n ORDER BY n.k LIMIT 3 SET n.status = 'taken'";
    for (what, statements, beside, refuses) in [
        ("none found, by a WHERE", vec![BY_WHERE, MAKE], OTHERS, true),
        ("none found, by a map", vec![BY_MAP, MAKE], OTHERS, true),
        ("found by a WHERE and written", vec![taken], "CREATE (:Job {k: 1, status: 'waiting', owner: 'b'})", true),
        ("none found, another's status", vec![BY_WHERE, MAKE], "CREATE (:Job {k: 98, status: 'other'})", false),
        ("found and written, another's status", vec![taken], "CREATE (:Job {k: 1, status: 'other'})", false),
    ] {
        for (window, walks) in [(5, true), (65_536, false)] {
            let g = graph(window, true);
            let mut txn = g.open_txn();
            for src in &statements {
                (txn, _) = within(&g, txn, src);
            }
            run(&g, beside);
            for i in 0..30 {
                run(&g, &format!("CREATE (:Far {{i: {i}}})"));
            }
            let walked = COMMITS_THAT_WALKED.load(Relaxed);
            assert_eq!(refused(&g, txn), refuses, "{what}, a window of {window}");
            assert_eq!(COMMITS_THAT_WALKED.load(Relaxed) > walked, walks, "the premise: {what}, a window of {window}");
        }
    }
}

/// What a transaction looks for, what another makes of it, and what it makes itself where
/// it was told there was none. A MERGE makes it as it looks.
const LOOKS: [(&str, &str, &str, Option<&str>); 6] = [
    ("a WHERE", BY_WHERE, OTHERS, Some(MAKE)),
    ("a map", BY_MAP, OTHERS, Some(MAKE)),
    (
        "a page",
        "MATCH (n:Job) WHERE n.status = 'wanted' RETURN n.k AS k ORDER BY n.k LIMIT 1",
        OTHERS,
        Some(MAKE),
    ),
    (
        "a MERGE",
        "MERGE (n:Job {status: 'wanted'}) ON CREATE SET n.k = 99 RETURN n.k AS k",
        OTHERS,
        None,
    ),
    (
        "a count",
        "MATCH (n:Rare) RETURN count(n) AS k",
        "CREATE (:Rare {k: 98})",
        Some("CREATE (:Rare {k: 99})"),
    ),
    (
        "a hop",
        "MATCH (a:Job {k: 0})-[:UP]->(b:Job) RETURN b.k AS k",
        "MATCH (a:Job {k: 0}), (b:Job {k: 1}) CREATE (a)-[:UP]->(b)",
        Some("MATCH (a:Job {k: 0}), (b:Job {k: 2}) CREATE (a)-[:UP]->(b)"),
    ),
];

/// A transaction that began and looked while `theirs` was visible and not yet recorded, and
/// what it was told.
fn looked_beside(g: &Graph, look: &'static str, theirs: impl FnOnce(&Graph)) -> (GraphTxn, Rows) {
    let held: Kept = Arc::default();
    let keep = Arc::clone(&held);
    g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
        let (txn, rows) = within(g, g.open_txn(), look);
        keep.lock().unwrap_or_else(|e| e.into_inner()).push(("", txn, rows));
    })));
    theirs(g);
    let one = held.lock().unwrap_or_else(|e| e.into_inner()).pop();
    let (_, txn, rows) = one.expect("the look was made in the window");
    (txn, rows)
}

/// THE OTHER'S COMMIT IS VISIBLE AND NOT YET RECORDED as the transaction begins: its node
/// is under the transaction's snapshot, so no commit after it brings it, and the index, the
/// label's members, the adjacency and the counts do not hold it yet, so the look says there
/// is none. The transaction makes a second, and is refused: from the window, and from the
/// store where the window has gone by.
#[test]
fn a_node_the_look_could_not_see_yet_is_no_none() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut second = Vec::new();
    let mut none = Vec::new();
    let walked = COMMITS_THAT_WALKED.load(Relaxed);
    for window in [65_536, 5] {
        for indexed in [true, false] {
            for (what, look, theirs, mine) in LOOKS {
                let what = format!("{what}, an index: {indexed}, a window of {window}");
                let g = graph(window, indexed);
                let (mut txn, rows) = looked_beside(&g, look, |g| commit(g, theirs));
                if saw(&rows) {
                    println!("VERDICT {what}: it saw the node");
                    g.rollback_owned(txn);
                    continue;
                }
                none.push(what.clone());
                if let Some(mine) = mine {
                    (txn, _) = within(&g, txn, mine);
                }
                if window == 5 {
                    for _ in 0..30 {
                        run(&g, FAR);
                    }
                }
                let held = refused(&g, txn);
                println!("VERDICT {what}: told none, {}", if held { "refused" } else { "made a SECOND" });
                if !held {
                    second.push(what);
                }
            }
        }
    }
    assert!(second.is_empty(), "told there was none beside one that was there, and made a second: {second:#?}");
    assert!(
        none.iter().any(|w| w.starts_with("a WHERE, an index: true")),
        "the premise: a look by the index was told there was none: {none:#?}"
    );
    assert!(COMMITS_THAT_WALKED.load(Relaxed) > walked, "the premise: a commit past the window walked");
}

/// A WRITE OUTSIDE A TRANSACTION is visible row by row and records at its end: the same.
#[test]
fn a_node_a_direct_write_is_still_making_is_no_none() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for look in [BY_WHERE, BY_MAP] {
        let g = graph(65_536, true);
        let (txn, rows) = looked_beside(&g, look, |g| {
            run(g, OTHERS);
        });
        if saw(&rows) {
            g.rollback_owned(txn);
            continue;
        }
        let (txn, _) = within(&g, txn, MAKE);
        assert!(refused(&g, txn), "`{look}`: told there was none beside one being made, and made a second");
    }
}

/// TWO COMMITS UNDER WAY, the later recorded before the earlier: a transaction that begins
/// while both are, and one that begins when the later is done and the earlier is not, are
/// held from below the earlier. Each of the two makes the node in turn.
#[test]
fn of_two_commits_under_way_the_earlier_is_the_mark() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut second = Vec::new();
    let mut none = 0;
    for (what, earlier, later) in [("the earlier makes it", OTHERS, FAR), ("the later makes it", FAR, OTHERS)] {
        let g = graph(65_536, true);
        let kept: Kept = Arc::default();
        let keep = Arc::clone(&kept);
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
            let both = Arc::clone(&keep);
            g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
                let (txn, rows) = within(g, g.open_txn(), BY_WHERE);
                both.lock().unwrap_or_else(|e| e.into_inner()).push(("both under way", txn, rows));
            })));
            commit(g, later);
            let (txn, rows) = within(g, g.open_txn(), BY_WHERE);
            keep.lock().unwrap_or_else(|e| e.into_inner()).push(("the later done", txn, rows));
        })));
        commit(&g, earlier);
        let kept = std::mem::take(&mut *kept.lock().unwrap_or_else(|e| e.into_inner()));
        assert_eq!(kept.len(), 2, "the premise: {what}: a look with both under way and one with the later done");
        for (when, txn, rows) in kept {
            if saw(&rows) {
                g.rollback_owned(txn);
                continue;
            }
            none += 1;
            let (txn, _) = within(&g, txn, MAKE);
            if !refused(&g, txn) {
                second.push(format!("{what}, {when}"));
            }
        }
    }
    assert!(second.is_empty(), "held from past a commit still under way, and made a second: {second:#?}");
    assert!(none > 0, "the premise: a look was told there was none");
}

/// THE SAME FROM TWO THREADS: another's commit stands on its own thread with its rows
/// visible and not recorded, a later one of this thread's records and is done, and a
/// transaction begins, looks and makes its own. It is refused once the other has recorded,
/// and while it has not.
#[test]
fn a_commit_that_stands_on_another_thread_is_below_the_mark() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for recorded_first in [true, false] {
        let g = graph(65_536, true);
        let (in_it, is_in_it) = std::sync::mpsc::channel::<()>();
        let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
        let (in_it, may_go_on) = (Mutex::new(in_it), Mutex::new(may_go_on));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
            let _ = in_it.lock().unwrap_or_else(|e| e.into_inner()).send(());
            // Ends as well where the other end is gone with a panic.
            let _ = may_go_on.lock().unwrap_or_else(|e| e.into_inner()).recv();
        })));
        let held = std::thread::scope(|s| {
            // Moved in, so that a panic here lets the other go on.
            let go_on = go_on;
            let other = s.spawn(|| commit(&g, OTHERS));
            is_in_it.recv().expect("the other stands in its window");
            commit(&g, FAR);
            let (txn, rows) = within(&g, g.open_txn(), BY_WHERE);
            assert!(!saw(&rows), "the premise: told there was none: {rows:?}");
            let (txn, _) = within(&g, txn, MAKE);
            if recorded_first {
                drop(go_on);
                other.join().expect("the other commits");
                refused(&g, txn)
            } else {
                let held = refused(&g, txn);
                drop(go_on);
                other.join().expect("the other commits");
                held
            }
        });
        assert!(held, "made a second beside one on another thread (recorded first: {recorded_first})");
    }
}

/// A MERGE BESIDE A COMMIT THAT STANDS ON ANOTHER THREAD does not wait for it. By a declared
/// index it is told there is none and makes its own, its commit is refused, and run again once
/// the other has recorded it finds the other's node. By its label's walk, which reads the
/// store, and under a uniqueness constraint, by the value's marker, it takes the other's node
/// at once. One node of the value each way.
#[test]
fn a_merge_beside_a_commit_on_another_thread_makes_no_second_node() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let merge = "MERGE (n:Job {status: 'wanted'}) ON CREATE SET n.k = 99 RETURN n.k AS k";
    let there = |g: &Graph| run(g, "MATCH (n:Job) WHERE n.status = 'wanted' RETURN n.k AS k ORDER BY k");
    let mut told_none = Vec::new();
    for by in ["a declared index", "the label's walk", "a uniqueness constraint"] {
        let g = graph(65_536, by == "a declared index");
        if by == "a uniqueness constraint" {
            run(&g, "MATCH (n:Job) SET n.status = n.status + toString(n.k)");
            run(&g, "CREATE CONSTRAINT job_status FOR (n:Job) REQUIRE n.status IS UNIQUE");
        }
        let (in_it, is_in_it) = std::sync::mpsc::channel::<()>();
        let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
        let (in_it, may_go_on) = (Mutex::new(in_it), Mutex::new(may_go_on));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
            let _ = in_it.lock().unwrap_or_else(|e| e.into_inner()).send(());
            // Ends as well where the other end is gone with a panic.
            let _ = may_go_on.lock().unwrap_or_else(|e| e.into_inner()).recv();
        })));
        std::thread::scope(|s| {
            // Moved in, so that a panic here lets the other go on.
            let go_on = go_on;
            let other = s.spawn(|| commit(&g, OTHERS));
            is_in_it.recv().expect("the other stands in its window");
            let (txn, rows) = within(&g, g.open_txn(), merge);
            let none = !saw(&rows);
            let held = refused(&g, txn);
            println!("VERDICT a MERGE by {by}: told none: {none}, refused: {held}");
            if none {
                told_none.push(by);
            }
            drop(go_on);
            other.join().expect("the other commits");
        });
        let nodes = there(&g);
        assert_eq!(
            nodes,
            vec![vec![Value::Int(98)]],
            "a MERGE by {by} beside a commit on another thread left {} nodes of one value",
            nodes.len()
        );
        let (txn, rows) = within(&g, g.open_txn(), merge);
        assert_eq!(rows, vec![vec![Value::Int(98)]], "by {by}: run again it finds the other's");
        assert!(!refused(&g, txn), "by {by}: run again it stands");
        assert_eq!(there(&g).len(), 1, "by {by}: run again it makes none");
    }
    assert_eq!(told_none, ["a declared index"], "the premise: whose look had not heard of the other's node");
}

/// A RELATIONSHIP BETWEEN TWO NODES THE ROW HAS BOUND, by MERGE: found missing beside a
/// commit of another's that is visible and not yet recorded, or made before another's is
/// committed. The MERGE's own is refused and one is left, whether its pattern has a
/// direction, none, or a map. The look goes by the type's adjacency table, which is told of
/// a commit as it records.
#[test]
fn a_merge_between_two_bound_nodes_makes_no_second_relationship() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let theirs = "MATCH (a:Job {k: 0}), (b:Job {k: 1}) CREATE (a)-[:UP {w: 1}]->(b)";
    let there = "MATCH (:Job {k: 0})-[r:UP]->(:Job {k: 1}) RETURN r.mine AS mine";
    let (mut second, mut told_none) = (Vec::new(), 0);
    for (what, merge) in [
        ("one way", "MATCH (a:Job {k: 0}), (b:Job {k: 1}) MERGE (a)-[r:UP]->(b) ON CREATE SET r.mine = 99 RETURN r.mine AS k"),
        ("either way", "MATCH (a:Job {k: 0}), (b:Job {k: 1}) MERGE (a)-[r:UP]-(b) ON CREATE SET r.mine = 99 RETURN r.mine AS k"),
        ("by a map", "MATCH (a:Job {k: 0}), (b:Job {k: 1}) MERGE (a)-[r:UP {w: 1}]->(b) ON CREATE SET r.mine = 99 RETURN r.mine AS k"),
    ] {
        for unrecorded in [true, false] {
            let g = graph(65_536, true);
            g.set_degree_table_after(0);
            run(&g, "MATCH (a:Job {k: 2}), (b:Job) WHERE b.k > 2 CREATE (a)-[:UP {w: 1}]->(b)");
            for _ in 0..2 {
                // The table at hand: a MERGE that finds its relationship.
                let warm = merge.replace("{k: 0}", "{k: 2}").replace("{k: 1}", "{k: 3}");
                let (txn, rows) = within(&g, g.open_txn(), &warm);
                assert_eq!(rows, vec![vec![Value::Null]], "the premise: {what}: it finds one there is");
                g.rollback_owned(txn);
            }
            let (txn, rows) = if unrecorded {
                looked_beside(&g, merge, |g| commit(g, theirs))
            } else {
                let looked = within(&g, g.open_txn(), merge);
                commit(&g, theirs);
                looked
            };
            let none = rows == vec![vec![Value::Int(99)]];
            let held = refused(&g, txn);
            println!("VERDICT {what}, the other's unrecorded: {unrecorded}: told none: {none}, refused: {held}");
            told_none += usize::from(none && unrecorded);
            let left = run(&g, there).len();
            if left != 1 {
                second.push(format!("{what}, the other's unrecorded: {unrecorded}: {left} relationships"));
            }
        }
    }
    assert!(second.is_empty(), "a MERGE between two bound nodes made a second relationship: {second:#?}");
    assert!(told_none > 0, "the premise: a look by the table was told there was none");
}

/// A UNIQUENESS CONSTRAINT IN THE SAME WINDOW: no second node of the value, whichever way it
/// is asked for: the statement is refused by the constraint, or the commit is.
#[test]
fn a_unique_value_is_not_made_twice_beside_a_commit_not_yet_recorded() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let make = "CREATE (:Job {k: 99, tag: 7})";
    for (look, mine) in [
        ("MATCH (n:Job) WHERE n.tag = 7 RETURN n.k AS k", Some(make)),
        ("MATCH (n:Job {tag: 7}) RETURN n.k AS k", Some(make)),
        ("MERGE (n:Job {tag: 7}) ON CREATE SET n.k = 99 RETURN n.k AS k", None),
    ] {
        let g = graph(65_536, true);
        run(&g, "CREATE CONSTRAINT job_tag FOR (n:Job) REQUIRE n.tag IS UNIQUE");
        run(&g, "CREATE (:Job {k: 50, tag: 6})");
        for _ in 0..2 {
            run(&g, "MATCH (n:Job {tag: 5}) RETURN n.k");
        }
        let (txn, rows) = looked_beside(&g, look, |g| commit(g, "CREATE (:Job {k: 98, tag: 7})"));
        let (txn, made) = match mine {
            Some(mine) => g.with_txn(txn, || asked(&g, mine)),
            None => (txn, Ok(Rows::new())),
        };
        let by = match made {
            Ok(_) => {
                if refused(&g, txn) {
                    "refused by its commit"
                } else {
                    "it stood"
                }
            }
            Err(RunError::Graph(GraphError::ConstraintViolation(_))) => {
                g.rollback_owned(txn);
                "refused by the constraint"
            }
            Err(e) => panic!("`{look}`: {e:?}"),
        };
        println!("VERDICT `{look}`: it saw the node: {}; {by}", saw(&rows));
        let there = run(&g, "MATCH (n:Job) WHERE n.tag = 7 RETURN n.k AS k");
        assert_eq!(there, vec![vec![Value::Int(98)]], "`{look}`: a second node of a unique value");
    }
}

/// WHAT STANDS: beside a commit under way that makes nothing it looks for, and after one that
/// made it, has recorded and was found.
#[test]
fn a_look_beside_a_commit_of_something_else_stands() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let g = graph(65_536, true);
    let (txn, rows) = looked_beside(&g, BY_WHERE, |g| commit(g, "CREATE (:Job {k: 97, status: 'other'})"));
    assert!(!saw(&rows), "{rows:?}");
    let (txn, _) = within(&g, txn, MAKE);
    assert!(!refused(&g, txn), "a commit of another status under way refused it");
    commit(&g, OTHERS);
    let take = "MATCH (n:Job) WHERE n.status = 'wanted' SET n.status = 'taken' RETURN n.k AS k";
    let (txn, rows) = within(&g, g.open_txn(), take);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(!refused(&g, txn), "a commit that had recorded before it began refused it");
}
