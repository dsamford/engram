//! Columns lined up while writers commit: an answer made of one cached column is of one commit's state, whole, and no
//! answer is of one older than the last that had ended as the statement began; by many readers of one column at once,
//! with work the size of a column done outside the cache's lock and under it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REEDS: i64 = 20_000;
const READERS: usize = 4;
const READS: usize = 60;
/// Under every `p` that counts commits, and over every other's.
const COUNTED_FROM: i64 = 1_000_000;

/// The sum over the label, which every commit leaves as it was, and how many it was made of.
const SUM: &str = "MATCH (e:Reed) WHERE e.p > -9000000 AND e.p < 9000000 RETURN sum(e.p) AS s, count(e.p) AS c";
/// The latest commit of the first writer, by the column alone.
const LATEST: &str = "MATCH (e:Reed) WHERE e.p >= 1000000 AND e.p < 9000000 RETURN max(e.p) AS m, count(e.p) AS c";

/// Whether an answer was made of the cached column, lined up with the label's members for it or found so.
fn of_the_column(c: &BTreeMap<String, u64>) -> bool {
    ["graph.property column aligned", "graph.property column served aligned"].iter().any(|k| c.contains_key(*k))
}

fn ints(g: &Graph, q: &str) -> (Vec<i64>, BTreeMap<String, u64>) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    let rows = r.unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows;
    let of = rows[0].iter().map(|v| if let Value::Int(i) = v { *i } else { panic!("`{q}`: {v:?}") });
    (of.collect(), c)
}

/// `p` of the two moved by `by`, one up and one down, in one commit.
fn moved(g: &Graph, (up, was_up): (u64, i64), (down, was_down): (u64, i64), by: i64) {
    g.begin_txn().expect("begin");
    g.set_prop(true, up, "p", &Value::Int(was_up + by)).expect("the write");
    g.set_prop(true, down, "p", &Value::Int(was_down - by)).expect("the write");
    g.commit_txn().expect("commit");
}

fn beside_writers(outside: bool) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    g.set_column_work_outside_lock(outside);
    let ids: Vec<u64> = (0..REEDS)
        .map(|k| {
            let p = if k == 0 { COUNTED_FROM } else { k % 100 };
            g.create_node(&["Reed".to_string()], &BTreeMap::from([("p".to_string(), Value::Int(p))])).expect("a reed")
        })
        .collect();
    let (sum, _) = ints(&g, SUM);
    let (stop, ended) = (AtomicBool::new(false), AtomicI64::new(0));
    // Ends the writers however the readers do.
    struct Ends<'a>(&'a AtomicBool);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
        }
    }
    let of_columns = std::thread::scope(|s| {
        let (g, ids, stop, ended, sum) = (&g, &ids, &stop, &ended, &sum);
        let _ends = Ends(stop);
        // One counts its commits in `p`; another moves values about the label.
        s.spawn(move || {
            let mut commits = 0;
            while !stop.load(SeqCst) {
                commits += 1;
                moved(g, (ids[0], COUNTED_FROM), (ids[1], 1), commits);
                ended.store(commits, SeqCst);
            }
        });
        s.spawn(move || {
            let mut by = 0;
            while !stop.load(SeqCst) {
                by = (by + 1) % 40;
                let (up, down) = (2 + by as usize * 7, 9_000 + by as usize * 11);
                moved(g, (ids[up], up as i64 % 100), (ids[down], down as i64 % 100), by);
            }
        });
        let readers: Vec<_> = (0..READERS)
            .map(|reader| {
                s.spawn(move || {
                    let mut of_columns = 0;
                    for turn in 0..READS {
                        let (now, c) = ints(g, SUM);
                        // A walk of the records reads each as it comes to it, commits landing between.
                        if of_the_column(&c) {
                            assert_eq!(&now, sum, "reader {reader}, {turn}: a sum of two commits' states");
                            of_columns += 1;
                        }
                        let had_ended = ended.load(SeqCst);
                        let (latest, _) = ints(g, LATEST);
                        assert_eq!(latest[1], 1, "reader {reader}, {turn}: one reed counts commits");
                        assert!(
                            latest[0] >= COUNTED_FROM + had_ended,
                            "reader {reader}, {turn}: an answer older than commit {had_ended}: {}",
                            latest[0] - COUNTED_FROM
                        );
                    }
                    of_columns
                })
            })
            .collect();
        readers.into_iter().map(|r| r.join().expect("a reader")).sum::<u64>()
    });
    assert!(ended.load(SeqCst) > 0, "the premise: a writer committed");
    assert!(of_columns > 0, "the premise: answers were made of the column beside the writers");
    assert_eq!(ints(&g, SUM).0, sum, "once the writers have ended");
}

#[test]
fn each_answer_is_of_one_commit_and_no_older_than_the_last() {
    beside_writers(true);
}

#[test]
fn and_with_the_work_done_under_the_lock() {
    beside_writers(false);
}
