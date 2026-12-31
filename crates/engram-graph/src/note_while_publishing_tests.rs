//! A whole label's column gathered as a commit of its graph publishes
//! (`Graph::begin_column_gather`). The commit is held by a hook, with its rows
//! visible and its step not taken, before it makes its plan of what it changed
//! or after. Every answer is held to a twin that keeps no column and took the
//! same writes in the order of their stamps.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{Graph, run_query, run_stmt};

const KEPT: &str = "graph.property column kept";
const SERVED: &str = "graph.property column served";
const BESIDE: &str = "graph.property column gather noted beside a commit still publishing";
const READ_AGAIN: &str = "graph.property column note read again: stamped before a note the column folded";

const SUM: &str = "MATCH (c:Crate) WHERE c.weight >= 0 RETURN sum(c.weight) AS s, count(c) AS n";
const MAKE: &str = "CREATE (:Crate {weight: 70000})";
/// Longer than any hold here lasts: a test that fails ends all the same.
const PATIENCE: Duration = Duration::from_secs(60);

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

fn run(g: &Graph, q: &str) -> Rows {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

fn counted(g: &Graph, q: &str) -> (Rows, Counts) {
    let (rows, t) = engram_observe::with_trace(|| run(g, q));
    (rows, t.counters().clone())
}

fn n(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 of `:Crate`, and 2,000 of `:Barrel` that have a `weight` too. The
/// barrels' column is kept, so a commit carries each `weight` it writes; the
/// crates' is cold.
fn world(cache: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:Crate {weight: i}), (:Barrel {weight: i})");
    let (_, c) = counted(&g, "MATCH (b:Barrel) WHERE b.weight >= 0 RETURN sum(b.weight) AS s");
    assert_eq!(n(&c, KEPT) >= 1, cache, "the fixture: the barrels' column: {c:#?}");
    g
}

/// What a commit here writes.
#[derive(Clone, Copy, Debug)]
enum Write {
    /// A crate's `weight`.
    Weigh(i64),
    /// One crate more ([`MAKE`]).
    Make,
    /// Nothing of the crates.
    Elsewhere,
}

fn commit(g: &Graph, write: Write) {
    let first = g.members_all(&["Crate".to_string()]).expect("members").iter().next().expect("a crate");
    g.begin_txn().expect("begin");
    let made =
        |q: &str| drop(run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).expect("made"));
    match write {
        Write::Weigh(w) => g.set_prop(true, first, "weight", &Value::Int(w)).expect("the write"),
        Write::Make => made(MAKE),
        Write::Elsewhere => made("CREATE (:Lamp {watts: 7})"),
    }
    g.commit_txn().expect("commit");
}

/// Where a commit is held, its rows visible.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Held {
    BeforeItsPlan,
    AfterItsPlan,
}

/// `write` committed on a thread of its own and held at `at`, while `beside`
/// runs here: what lets the commit go on, and what tells that it has ended.
fn beside_a_commit<T>(g: &Graph, at: Held, write: Write, beside: impl FnOnce(Sender<()>, Receiver<()>) -> T) -> T {
    let (there, came) = channel::<()>();
    let (go, gone) = channel::<()>();
    let (ended, end) = channel::<()>();
    let hold = (Mutex::new(there), Mutex::new(gone));
    let hold = move || {
        let _ = hold.0.lock().expect("the sender").send(());
        let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
    };
    match at {
        Held::BeforeItsPlan => g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| hold()))),
        Held::AfterItsPlan => g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| hold()))),
    }
    std::thread::scope(|s| {
        s.spawn(move || {
            commit(g, write);
            let _ = ended.send(());
        });
        came.recv_timeout(PATIENCE).expect("the commit is held");
        beside(go, end)
    })
}

/// The crates' column gathered while the commit is held, which goes on once the
/// column is read and before it is kept, or once the statement has ended.
fn gathered_beside(g: &Graph, at: Held, write: Write, ends_within: bool) -> (Rows, Counts) {
    beside_a_commit(g, at, write, |go, end| {
        if ends_within {
            let (go, end) = (Mutex::new(go), Mutex::new(end));
            g.set_column_gather_hook_for_test(
                true,
                Some(Arc::new(move |_: &Graph| {
                    let _ = go.lock().expect("the sender").send(());
                    end.lock()
                        .expect("the receiver")
                        .recv_timeout(PATIENCE)
                        .expect("the commit ends within the gather");
                })),
            );
            counted(g, SUM)
        } else {
            let got = counted(g, SUM);
            let _ = go.send(());
            end.recv_timeout(PATIENCE).expect("the commit ends");
            got
        }
    })
}

/// KEPT, AND RIGHT: the commit had made no plan, so it notes what it changed on
/// the gather, or on the column where that was kept first. The next statement
/// is served from it, and answers what the commit wrote.
#[test]
fn a_gather_begun_as_a_commit_publishes_is_kept_in_step_with_it() {
    for write in [Write::Weigh(90_000), Write::Make] {
        for ends_within in [true, false] {
            let what = format!("{write:?}, the commit ending within the gather: {ends_within}");
            let (g, twin) = (world(true), world(false));
            let before = run(&twin, SUM);
            commit(&twin, write);
            let after = run(&twin, SUM);
            let (rows, c) = gathered_beside(&g, Held::BeforeItsPlan, write, ends_within);
            assert!(rows == before || rows == after, "{what}: neither before the commit nor after it: {rows:?}");
            assert_eq!(n(&c, KEPT), 1, "a gather begun as a commit published was not kept: {what}: {c:#?}");
            assert_eq!(n(&c, BESIDE), 1, "the fixture: the commit was not publishing as the gather began: {c:#?}");
            for _ in 0..2 {
                let (rows, c) = counted(&g, SUM);
                assert_eq!(rows, after, "{what}: the column kept lacks the commit");
                assert_eq!(n(&c, KEPT), 0, "{what}: gathered again: {c:#?}");
                assert!(n(&c, SERVED) >= 1, "{what}: not served from the column: {c:#?}");
            }
        }
    }
}

/// THROWN AWAY where the commit had made its plan and wrote the column's
/// property or its label's membership: it knew of no such column, and noted
/// nothing on it. A commit that wrote neither is stepped past.
#[test]
fn a_gather_whose_commit_had_made_its_plan_is_kept_only_where_it_wrote_nothing_of_it() {
    for (write, lost) in [(Write::Weigh(90_000), true), (Write::Make, true), (Write::Elsewhere, false)] {
        for ends_within in [true, false] {
            let what = format!("{write:?}, the commit ending within the gather: {ends_within}");
            let (g, twin) = (world(true), world(false));
            commit(&twin, write);
            let (_, c) = gathered_beside(&g, Held::AfterItsPlan, write, ends_within);
            assert_eq!(n(&c, BESIDE), 1, "the fixture: the commit was not publishing as the gather began: {c:#?}");
            let (rows, c) = counted(&g, SUM);
            assert_eq!(
                n(&c, KEPT) >= 1,
                lost,
                "a gather whose commit knew nothing of it was taken for one in step, or the other way: {what}: {c:#?}"
            );
            assert_eq!(rows, run(&twin, SUM), "{what}: the next statement");
        }
    }
}

/// NEVER A VALUE OLDER THAN A COMMIT THAT WAS VISIBLE. A crate is weighed by a
/// commit held as it publishes, and then by a second, stamped later, that ends.
/// The gather begins after both and reads the second's. The first takes its step
/// last, and its note carries what the second replaced: the crate is read again.
#[test]
fn a_commit_stamped_below_what_the_gather_read_does_not_set_its_value_back() {
    for ends_within in [true, false] {
        let (g, twin) = (world(true), world(false));
        commit(&twin, Write::Weigh(80_000));
        commit(&twin, Write::Weigh(90_000));
        let after = run(&twin, SUM);
        let (rows, c) = beside_a_commit(&g, Held::BeforeItsPlan, Write::Weigh(80_000), |go, end| {
            commit(&g, Write::Weigh(90_000));
            if ends_within {
                let (go, end) = (Mutex::new(go), Mutex::new(end));
                g.set_column_gather_hook_for_test(
                    true,
                    Some(Arc::new(move |_: &Graph| {
                        let _ = go.lock().expect("the sender").send(());
                        end.lock().expect("the receiver").recv_timeout(PATIENCE).expect("the first commit ends");
                    })),
                );
                counted(&g, SUM)
            } else {
                let got = counted(&g, SUM);
                let _ = go.send(());
                end.recv_timeout(PATIENCE).expect("the first commit ends");
                got
            }
        });
        assert_eq!((n(&c, BESIDE), n(&c, KEPT)), (1, 1), "the fixture: gathered beside the first, and kept: {c:#?}");
        assert_eq!(rows, after, "the statement that gathered read a crate as it was before the second commit");
        let (rows, c) = counted(&g, SUM);
        assert_eq!(rows, after, "a column was set back to what an earlier commit wrote: {c:#?}");
        assert_eq!((n(&c, KEPT), n(&c, READ_AGAIN)), (0, 1), "the first commit's note was not read again: {c:#?}");
    }
}
