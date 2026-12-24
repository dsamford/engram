//! A column the warm gathers once a start listens answers as the rows do
//! beside its statements (ledger L-2657).
//!
//! A start rebuilds its working set's columns once it listens, while
//! statements run (`Graph::warm_prop_column_within_room`). Each test holds
//! the warm's gathering between its parts with the graph's column-gather
//! hook, where another thread writes or reads:
//!
//! - writes made while a column is gathered, to a member already read, to
//!   one not reached yet, a deletion and a new member, leave the column the
//!   warm keeps a step behind, so it answers as the records do: the warm
//!   reads its stamp before the members, and the keep takes the column as
//!   current only where no commit moved the stamp since;
//! - a statement that wants the column while it is gathered reads its rows,
//!   answering right and keeping no column of its own; the warm then keeps
//!   it, and a warm of a column the cache holds current gathers nothing;
//! - a column whose last measured bytes pass the room the cache has beside
//!   the columns it holds is left out before it is read, one that grows past
//!   that room as it is gathered is given up, and the statement's column
//!   held beside it stays; a warm whose server is stopping keeps nothing.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, MergeRaceHook, WarmedColumn, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The items, created in order and numbered from 1.
const ITEMS: i64 = 3_000;

/// The column cache's budget: under it the warm gathers 1,024 members a
/// part, so the items' column is three parts.
const BUDGET: usize = 320 * 1_024;

/// A column's keep, as a statement's trace counts it.
const KEPT: &str = "graph.property column kept";

/// What a read of the items' `p` answers: how many, their sum, the least and
/// the most.
const AGGREGATE: &str = "MATCH (n:Item) RETURN count(n.p) AS c, sum(n.p) AS s, min(n.p) AS lo, max(n.p) AS hi";

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
    run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}")).rows
}

fn items() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_budget(BUDGET);
    run(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{p: i}})"));
    g
}

/// [`AGGREGATE`] read from the records alone, the columnar paths off.
fn by_the_records(g: &Graph) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let r = rows(g, AGGREGATE);
    g.set_columnar_scans(true);
    r
}

/// The bytes the cache holds of `label`'s value column of `prop`.
fn held_bytes(g: &Graph, label: &str, prop: &str) -> u64 {
    g.prop_columns_to_list()
        .iter()
        .filter(|c| c.label == label && c.prop == prop && !c.presence && c.held)
        .map(|c| c.bytes)
        .sum()
}

/// Run `work` on another thread while this one stands inside the warm's
/// gathering, and wait for it. Work that cannot finish there, stopped by
/// something the warming thread holds, would wait for ever: the process ends
/// with a line saying so instead.
fn beside<R: Send>(g: &Graph, work: impl FnOnce(&Graph) -> R + Send) -> R {
    let (done, finished) = std::sync::mpsc::channel::<R>();
    std::thread::scope(|s| {
        s.spawn(move || {
            let _ = done.send(work(g));
        });
        match finished.recv_timeout(std::time::Duration::from_secs(120)) {
            Ok(r) => r,
            Err(_) => {
                eprintln!("work beside the warm did not finish in two minutes: the warming thread holds what it needs");
                std::process::exit(101);
            }
        }
    })
}

/// WRITES WHILE THE WARM GATHERS: after the gathering's first part, another
/// thread writes the first item (read already), the last (not reached yet),
/// deletes the second and makes a new one. The warm keeps the column, and a
/// read of it answers as the records do.
#[test]
fn a_write_while_the_warm_gathers_leaves_the_column_answering_as_the_rows() {
    let g = items();
    let wrote = Arc::new(Mutex::new(false));
    let hook: MergeRaceHook = {
        let wrote = Arc::clone(&wrote);
        Arc::new(move |g: &Graph| {
            beside(g, |g| {
                run(g, "MATCH (n:Item {p: 1}) SET n.p = -1");
                run(g, &format!("MATCH (n:Item {{p: {ITEMS}}}) SET n.p = -{ITEMS}"));
                run(g, "MATCH (n:Item {p: 2}) DELETE n");
                run(g, "CREATE (:Item {p: 0})");
            });
            *wrote.lock().unwrap_or_else(|e| e.into_inner()) = true;
        })
    };
    // One worker's server, none of which may wait for the warm's turn where
    // gathers take turns (ledger L-2708): the statements beside it are those past
    // the waiters' bound, as every one is where they take none.
    engram_graph::serve_with(1);
    g.set_gathers_in_turn(true);
    g.set_column_gather_hook_for_test(false, Some(hook));
    let warmed = g.warm_prop_column_within_room("Item", "p", false, 0, &|| false);
    assert!(*wrote.lock().unwrap_or_else(|e| e.into_inner()), "the fixture: the warm's gathering did not reach the hook");
    assert!(matches!(warmed, WarmedColumn::Kept(_)), "the fixture: the warm kept no column: {warmed:?}");
    let records = by_the_records(&g);
    assert_eq!(
        (records.len(), records[0][0].clone(), records[0][2].clone(), records[0][3].clone()),
        (1, Value::Int(ITEMS), Value::Int(-ITEMS), Value::Int(ITEMS - 1)),
        "the fixture: the records after the writes"
    );
    assert_eq!(rows(&g, AGGREGATE), records, "the column the warm kept answered other rows than the records");
}

/// A STATEMENT BESIDE THE WARM: after the gathering's first part, another
/// thread reads the items' `p` whole. It answers as the records do and keeps
/// no column; the warm keeps it then, a read of it answers the same, and a
/// warm of it again gathers nothing.
#[test]
fn a_statement_wanting_a_column_the_warm_is_gathering_reads_the_rows() {
    let g = items();
    let expected = by_the_records(&g);
    type Seen = Arc<Mutex<Option<(Vec<Vec<Value>>, u64)>>>;
    let seen: Seen = Arc::new(Mutex::new(None));
    let hook: MergeRaceHook = {
        let seen = Arc::clone(&seen);
        Arc::new(move |g: &Graph| {
            let got = beside(g, |g| {
                let (r, t) = engram_observe::with_trace(|| rows(g, AGGREGATE));
                (r, t.counters().get(KEPT).copied().unwrap_or(0))
            });
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(got);
        })
    };
    // One worker's server, none of which may wait for the warm's turn where
    // gathers take turns (ledger L-2708): the statements beside it are those past
    // the waiters' bound, as every one is where they take none.
    engram_graph::serve_with(1);
    g.set_gathers_in_turn(true);
    g.set_column_gather_hook_for_test(false, Some(hook));
    let warmed = g.warm_prop_column_within_room("Item", "p", false, 0, &|| false);
    let (answer, kept) = seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the fixture: the warm's gathering did not reach the hook");
    assert_eq!(kept, 0, "a statement beside the warm gathered the column a second time and kept it");
    assert_eq!(answer, expected, "a statement beside the warm answered other rows than the records");
    assert!(matches!(warmed, WarmedColumn::Kept(_)), "the warm kept no column beside the statement: {warmed:?}");
    assert_eq!(rows(&g, AGGREGATE), expected, "the column the warm kept answered other rows than the records");
    assert_eq!(
        g.warm_prop_column_within_room("Item", "p", false, 0, &|| false),
        WarmedColumn::Held,
        "the warm gathered again a column the cache holds current"
    );
}

/// A STATEMENT BESIDE A READING OF SEVERAL COLUMNS (ledger L-2701): the
/// items' `p` and `q` are read together, and a statement that wants `q`
/// meanwhile reads its rows, keeping no column; both are kept then.
#[test]
fn a_statement_wanting_the_second_of_the_columns_the_warm_is_reading_reads_the_rows() {
    const OF_Q: &str = "MATCH (n:Item) RETURN count(n.q) AS c, sum(n.q) AS s, min(n.q) AS lo, max(n.q) AS hi";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_budget(BUDGET);
    run(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{p: i, q: i * 2}})"));
    let expected = vec![vec![
        Value::Int(ITEMS),
        Value::Int(ITEMS * (ITEMS + 1)),
        Value::Int(2),
        Value::Int(2 * ITEMS),
    ]];
    type Seen = Arc<Mutex<Option<(Vec<Vec<Value>>, u64)>>>;
    let seen: Seen = Arc::new(Mutex::new(None));
    let hook: MergeRaceHook = {
        let seen = Arc::clone(&seen);
        Arc::new(move |g: &Graph| {
            let got = beside(g, |g| {
                let (r, t) = engram_observe::with_trace(|| rows(g, OF_Q));
                (r, t.counters().get(KEPT).copied().unwrap_or(0))
            });
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(got);
        })
    };
    // One worker's server, none of which may wait for the warm's turn where
    // gathers take turns (ledger L-2708): the statements beside it are those past
    // the waiters' bound, as every one is where they take none.
    engram_graph::serve_with(1);
    g.set_gathers_in_turn(true);
    g.set_column_gather_hook_for_test(false, Some(hook));
    let warmed = g.warm_label_columns_within_room(
        "Item",
        &[("p".to_string(), false, 1), ("q".to_string(), false, 1)],
        &|| false,
    );
    let (answer, kept) = seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the fixture: the warm's gathering did not reach the hook");
    assert_eq!(kept, 0, "a statement beside the warm gathered the column a second time and kept it");
    assert_eq!(answer, expected, "a statement beside the warm answered other rows than the records");
    assert!(warmed.iter().all(|w| matches!(w, WarmedColumn::Kept(_))), "the warm did not keep both: {warmed:?}");
    assert_eq!(rows(&g, OF_Q), expected, "the column the warm kept answered other rows than the records");
}

/// THE ROOM BESIDE THE HELD COLUMNS: a statement keeps the items' column; a
/// wider label's column, whose last measured bytes pass the room left beside
/// it, is left out unread, and with no figure is given up as it grows past
/// that room. The statement's column stays held. A warm told its server is
/// stopping keeps nothing, and the same column then fits and is kept.
#[test]
fn a_column_past_the_room_beside_the_held_ones_is_left_out_and_lets_none_go() {
    let g = items();
    run(&g, "UNWIND range(1, 8000) AS i CREATE (:Wide {q: i})");
    run(&g, "UNWIND range(1, 10) AS i CREATE (:Small {r: i})");
    assert_eq!(rows(&g, "MATCH (n:Item) RETURN max(n.p) AS m"), vec![vec![Value::Int(ITEMS)]], "the fixture");
    let item_bytes = held_bytes(&g, "Item", "p");
    assert!(item_bytes > 0, "the fixture: the statement kept no column of the items");
    let room = (BUDGET as u64).saturating_sub(item_bytes);
    assert_eq!(
        g.warm_prop_column_within_room("Wide", "q", false, room + 1, &|| false),
        WarmedColumn::NoRoom,
        "a column whose last measured bytes pass the room beside the held columns was not left out"
    );
    assert_eq!(
        g.warm_prop_column_within_room("Wide", "q", false, 0, &|| false),
        WarmedColumn::NotKept,
        "a column that grew past the room beside the held columns as it was gathered was kept"
    );
    assert_eq!(held_bytes(&g, "Item", "p"), item_bytes, "the warm let a statement's column go");
    assert_eq!(
        g.warm_prop_column_within_room("Small", "r", false, 0, &|| true),
        WarmedColumn::NotKept,
        "a warm whose server is stopping kept a column"
    );
    assert!(
        matches!(g.warm_prop_column_within_room("Small", "r", false, 0, &|| false), WarmedColumn::Kept(_)),
        "the control: a column that fits was not kept"
    );
}
