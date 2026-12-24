#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! An element taken from a list is read by the WITH that takes it (ledger
//! L-2440).
//!
//! A node gathered into a list (`collect(n) AS ms`) is bound, at its MATCH,
//! with the properties the statement reads of an element of the list
//! (ledger L-2126). What the WITH that takes the element out reads of it in its
//! own ORDER BY, WHERE, SKIP and LIMIT was not counted: in a statement that
//! writes, `WITH ms[i] AS m, i + 1 AS rank WHERE m.now = rank SET m.hit = 1`
//! read `now` as null and wrote the wrong nodes. Nor was a read by the WITH
//! that passes the list on under a new name. A read after a clause the walk
//! does not read through (a MERGE), which it counted as nothing, answered
//! right all the same; its test holds the answer. Each statement here runs on a fresh
//! fixture, unsealed and sealed, as a write and, where it can, as a read: the
//! answer and the nodes written are the ones the statement names.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// One write statement in its own transaction, as the Bolt loop runs it: its
/// rows.
fn write(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(result) => {
            g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
            result.rows
        }
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// One read statement: its rows.
fn read(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Ten `:Letter {owner: 'u1', n: 0..9}` made by one CREATE; `now` set later
/// on three of them (n 0 to 1, n 1 to 9, n 5 to 2), and n 5 labelled
/// `:Starred`. Sealed when `sealed`, so a read may take the columnar lane.
fn fixture(sealed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    write(&g, "UNWIND range(0, 9) AS k CREATE (:Letter {owner: 'u1', n: k})");
    for (n, now) in [(0, 1), (1, 9), (5, 2)] {
        write(&g, &format!("MATCH (x:Letter {{owner: 'u1', n: {n}}}) SET x.now = {now}"));
    }
    write(&g, "MATCH (x:Letter {owner: 'u1', n: 5}) SET x:Starred");
    if sealed {
        g.shared_store().seal();
    }
    g
}

/// The ten letters in the order of `n`, gathered, and an index over them.
const C: &str = "MATCH (n:Letter {owner: 'u1'}) WITH n ORDER BY n.n WITH collect(n) AS ms \
                 UNWIND range(0, size(ms) - 1) AS i";

fn int(v: i64) -> Value {
    Value::Int(v)
}

/// The `n` of every letter with `prop` set, ascending.
fn marked(g: &Graph, prop: &str) -> Vec<i64> {
    read(g, &format!("MATCH (x:Letter) WHERE x.{prop} IS NOT NULL RETURN x.n ORDER BY x.n"))
        .into_iter()
        .map(|r| match r.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("a row of marked letters was {other:?}"),
        })
        .collect()
}

/// Run `f` on a fresh fixture, unsealed and sealed.
fn each(f: impl Fn(&Graph, &str)) {
    for sealed in [false, true] {
        let g = fixture(sealed);
        f(&g, if sealed { "sealed" } else { "unsealed" });
    }
}

/// THE WHERE OF THE WITH THAT TAKES `ms[i]` READS THE ELEMENT. The letter at
/// rank 1 holds `now` 1; no other holds its rank. As a read the WHERE keeps
/// one row; as a write it keeps the same row, and only that letter is written.
/// Its negation keeps the other nine.
#[test]
fn the_where_of_the_with_that_takes_an_indexed_element_reads_it() {
    each(|g, how| {
        let shape = format!("{C} WITH ms[i] AS m, i + 1 AS rank WHERE m.now = rank");
        assert_eq!(read(g, &format!("{shape} RETURN count(m)")), vec![vec![int(1)]], "{how}: the read");
        assert_eq!(write(g, &format!("{shape} SET m.hit = 1 RETURN count(m)")), vec![vec![int(1)]], "{how}: the write");
        assert_eq!(marked(g, "hit"), vec![0], "{how}: the write landed on other letters than the one its WHERE kept");
        let other = format!("{C} WITH ms[i] AS m, i + 1 AS rank WHERE m.now IS NULL OR m.now <> rank SET m.p1 = rank RETURN count(m)");
        assert_eq!(write(g, &other), vec![vec![int(9)]], "{how}: the negation");
        assert_eq!(marked(g, "p1"), vec![1, 2, 3, 4, 5, 6, 7, 8, 9], "{how}: the negation wrote other letters");
    });
}

/// A CONSTANT INDEX, `head` AND `last` ARE READ ALIKE. `ms[0]` and `head(ms)`
/// are the letter n 0, which holds `now` 1; `last(ms)` is n 9, which holds no
/// `now`.
#[test]
fn a_constant_index_head_and_last_are_read_by_their_with() {
    each(|g, how| {
        let one = "MATCH (n:Letter {owner: 'u1'}) WITH n ORDER BY n.n WITH collect(n) AS ms \
                   WITH ms[0] AS m WHERE m.now = 1 SET m.v7 = 1 RETURN count(m)";
        assert_eq!(write(g, one), vec![vec![int(1)]], "{how}: ms[0]");
        assert_eq!(marked(g, "v7"), vec![0], "{how}: ms[0] wrote another letter");
        let ends = "MATCH (n:Letter {owner: 'u1'}) WITH n ORDER BY n.n WITH collect(n) AS ms \
                    WITH head(ms) AS f, last(ms) AS l WHERE f.now = 1 AND l.now IS NULL \
                    SET f.first = true, l.last = true RETURN f.n, l.n";
        assert_eq!(write(g, ends), vec![vec![int(0), int(9)]], "{how}: head and last");
        assert_eq!((marked(g, "first"), marked(g, "last")), (vec![0], vec![9]), "{how}: head and last wrote others");
    });
}

/// THE ORDER BY OF THE WITH THAT TAKES THE ELEMENT READS IT. The largest
/// `now` is n 1's, 9: ordered by it, the first row is n 1, as a read and as a
/// write.
#[test]
fn the_order_by_of_the_with_that_takes_an_element_reads_it() {
    each(|g, how| {
        let shape = format!("{C} WITH ms[i] AS m ORDER BY coalesce(m.now, -1) DESC LIMIT 1");
        assert_eq!(read(g, &format!("{shape} RETURN m.n")), vec![vec![int(1)]], "{how}: the read");
        assert_eq!(write(g, &format!("{shape} SET m.top = true RETURN m.n")), vec![vec![int(1)]], "{how}: the write");
        assert_eq!(marked(g, "top"), vec![1], "{how}: the write marked another letter");
    });
}

/// A LABEL TEST IN THE WHERE OF THE WITH THAT TAKES THE ELEMENT. Only n 5 is
/// `:Starred`.
#[test]
fn a_label_test_by_the_with_that_takes_an_element_reads_it() {
    each(|g, how| {
        let src = format!("{C} WITH ms[i] AS m WHERE m:Starred AND m.now = 2 SET m.s = 1 RETURN m.n");
        assert_eq!(write(g, &src), vec![vec![int(5)]], "{how}");
        assert_eq!(marked(g, "s"), vec![5], "{how}: the write marked another letter");
    });
}

/// A LIST PASSED ON UNDER A NEW NAME IS READ BY THE WITH THAT RENAMES IT.
/// `ys[0]` is n 0, which holds `now` 1, so the WHERE keeps the list and all
/// ten are written.
#[test]
fn a_list_passed_on_under_a_new_name_is_read_by_its_with() {
    each(|g, how| {
        let src = "MATCH (n:Letter {owner: 'u1'}) WITH n ORDER BY n.n WITH collect(n) AS ms \
                   WITH ms AS ys WHERE ys[0].now = 1 UNWIND ys AS m SET m.r = 1 RETURN count(m)";
        assert_eq!(write(g, src), vec![vec![int(10)]], "{how}");
        assert_eq!(marked(g, "r").len(), 10, "{how}");
    });
}

/// A CLAUSE THE WALK DOES NOT READ THROUGH READS THE ELEMENT IN FULL. After a
/// MERGE, `m.now` is read by a SET: three of the ten tallies take a `now`.
/// This answered right before the walk read the element in full too; the
/// test holds the answer there.
#[test]
fn an_element_read_after_a_merge_is_read_in_full() {
    each(|g, how| {
        let src = format!("{C} WITH ms[i] AS m, i + 1 AS rank MERGE (t:Tally {{k: rank}}) SET t.now = m.now RETURN count(t)");
        assert_eq!(write(g, &src), vec![vec![int(10)]], "{how}");
        assert_eq!(
            read(g, "MATCH (t:Tally) WHERE t.now IS NOT NULL RETURN t.k, t.now ORDER BY t.k"),
            vec![vec![int(1), int(1)], vec![int(2), int(9)], vec![int(6), int(2)]],
            "{how}: the tallies took other values than their letters'"
        );
    });
}
