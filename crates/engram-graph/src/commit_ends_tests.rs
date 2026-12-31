//! A read of nodes whose columns the cache holds, begun as a commit publishes,
//! waits for the commit and is served from the cache; and what it answers is never
//! older than the commit. A column not served for another reason is waited for by
//! nobody, and is copied no oftener than by a read that never waits. By who waits
//! and what is read, and by no clock.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::waits::{self, Waits};
use crate::{FOLD_HOOK, FoldAt, Graph, PropColumn, RunError, batch, commit_ends, run_query};

const CACHE: &str = "interp.columnar column read served from the property-column cache";
const LOOKED_UP: &str = "interp.pipeline bound-var columns looked up in the cached label column";
const WAITED: &str = "graph.a read of columns held waited for a commit to end";
const IN_VAIN: &str = "graph.a read of columns held waited for a commit in vain";

const RESTRICTED: &str = "interp.columnar cached column restricted to the population";
const COPIED_HELD: &str = "graph.property column fold copied its column: a statement held it";
const PAST_ITS_COPIES: &str = "graph.property column serve walked its label past its copies";
const DECLINED: &str = "graph.property column fold declined: its reader may not copy the column";
const NOT_SERVED: &str = "graph.property column read walked past a commit still publishing";

/// The ways a read comes to columns held. Three are walks asked for by name, so that
/// no plan's choice stands between the test and them.
#[derive(Clone, Copy, Debug)]
enum Road {
    /// A statement: over the whole label, filtering a hop's ends, or ranking them.
    Asked(&'static str),
    /// The whole label's column, as a stage reads it.
    Columns,
    /// A filter over 500 nodes given, less than an eighth of the label.
    Part,
    /// A filter over the nodes of two labels.
    Several,
}

const WHOLE: Road = Road::Asked("MATCH (c:Crate) RETURN max(c.k) AS m");
const REACHED: Road =
    Road::Asked("MATCH (s:Stack)-[:HOLDS]->(c:Crate) WHERE c.k >= 0 RETURN count(c) AS n, max(c.k) AS m");
const RANKED: Road = Road::Asked("MATCH (s:Stack)-[:HOLDS]->(c:Crate) RETURN c.k AS k ORDER BY k DESC LIMIT 3");

/// Each road, a counter that says it was taken and served from the cache, and its
/// answer before and after the commit: the greatest `k`, or how many have one past
/// 5,999.
const ROADS: [(Road, &str, i64, i64); 6] = [
    (WHOLE, CACHE, 6_000, 70_000),
    (Road::Columns, CACHE, 6_000, 70_000),
    (Road::Part, RESTRICTED, 1, 2),
    (Road::Several, CACHE, 1, 2),
    (REACHED, RESTRICTED, 6_000, 70_000),
    (RANKED, LOOKED_UP, 6_000, 70_000),
];

/// Three hundred nodes an index finds: their rows are read by themselves, a record
/// each, and no column is.
const SOUGHT: &str =
    "MATCH (c:Crate) WHERE c.shelf = 3 AND c.k >= 0 AND c.fill <> 'none' RETURN count(c.k) AS n, max(c.k) AS m";
const TOGETHER: &str = "graph.nodes read together by projected reads";

const CRATES: i64 = 6_000;
/// Longer than any hold here lasts: a test that fails ends all the same.
const PATIENCE: Duration = Duration::from_secs(60);

type Counts = BTreeMap<String, u64>;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

fn named(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

/// What `road` answers: the last value of its first row, or what it found.
fn go(g: &Graph, road: Road) -> Value {
    let filtered = |labels: &[&str], over: Option<Arc<Vec<u64>>>| {
        let past = engram_cypher::parse_expression("c.k > 5999").expect("parses");
        let ids = batch::filter_ids_strict(g, &named(labels), "c", &past, &BTreeMap::new(), over).expect("read");
        Value::Int(ids.expect("a filter by columns").len() as i64)
    };
    match road {
        Road::Asked(q) => run(g, q)[0].last().expect("a value").clone(),
        Road::Columns => {
            let cols = batch::label_value_columns(g, "Crate", &named(&["k"]), &BTreeMap::new()).expect("read");
            let k = |v: &Value| if let Value::Int(i) = v { *i } else { 0 };
            Value::Int(cols.expect("a column")[0].entries().iter().map(|(_, v)| k(v)).max().unwrap_or(0))
        }
        Road::Part => {
            let ids = g.members_ids(Some("Crate")).expect("members");
            filtered(&["Crate"], Some(Arc::new(ids[ids.len() - 500..].to_vec())))
        }
        Road::Several => filtered(&["Crate", "Sturdy"], None),
    }
}

fn n(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `road`, on a thread whose reads wait `looks`, and which counts itself in `waits`.
fn read(g: &Graph, road: Road, looks: u32, waits: &'static Waits) -> (Value, Counts) {
    waits::here_for_test(waits);
    commit_ends::looks_for_test(looks);
    let (got, t) = engram_observe::with_trace(|| go(g, road));
    (got, t.counters().clone())
}

/// Crates on twenty shelves, most of them sturdy, 200 of them in one stack; and their
/// columns kept but for `tag`'s.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_gathers_in_turn(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    let ddl = |q: &str| {
        crate::run_stmt(&g, &engram_cypher::parse_any(q).expect("parses"), BTreeMap::new()).expect("made");
    };
    ddl("CREATE INDEX crate_shelf FOR (c:Crate) ON (c.shelf)");
    ddl(&format!("UNWIND range(1, {CRATES}) AS i CREATE (:Crate {{k: i, shelf: i % 20, fill: 'some', tag: i}})"));
    ddl("MATCH (c:Crate) WHERE c.k > 1000 SET c:Sturdy");
    ddl("CREATE (:Stack)");
    ddl("MATCH (s:Stack) MATCH (c:Crate) WHERE c.k > 5800 CREATE (s)-[:HOLDS]->(c)");
    for p in ["k", "shelf", "fill"] {
        run(&g, &format!("MATCH (c:Crate) RETURN max(c.{p}) AS m"));
        assert!(g.prop_column("Crate", p, false).is_some(), "the fixture: the column of {p} is kept");
    }
    // Each road once, for the columns it reads, and once more, served from them.
    for (road, served, before, _) in ROADS {
        go(&g, road);
        let (got, t) = engram_observe::with_trace(|| go(&g, road));
        assert_eq!(got, Value::Int(before), "the fixture: {road:?}");
        assert!(n(t.counters(), served) >= 1, "the fixture: {road:?} did not take its road: {:#?}", t.counters());
    }
    g
}

/// `k` of the crate at `at` set to `to`, by a commit.
fn write(g: &Graph, at: usize, to: i64) {
    let id = g.members_ids(Some("Crate")).expect("members")[at];
    g.begin_txn().expect("begin");
    g.set_prop(true, id, "k", &Value::Int(to)).expect("the write");
    g.commit_txn().expect("commit");
}

/// The commit of `k = 70000` on one crate that every road here reads, held once
/// its rows are visible, while `beside` runs: what lets it go on.
fn beside_a_commit<T>(g: &Graph, beside: impl FnOnce(Sender<()>) -> T) -> T {
    beside_a_commit_of(g, |g| write(g, 5_982, 70_000), beside)
}

/// The commit `writes` makes, held as [`beside_a_commit`]'s is.
fn beside_a_commit_of<T>(g: &Graph, writes: impl FnOnce(&Graph) + Send, beside: impl FnOnce(Sender<()>) -> T) -> T {
    let (there, came): (Sender<()>, Receiver<()>) = channel();
    let (go, gone) = channel::<()>();
    let hold = (Mutex::new(there), Mutex::new(gone));
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
        let _ = hold.0.lock().expect("the sender").send(());
        let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
    })));
    std::thread::scope(|s| {
        s.spawn(move || writes(g));
        came.recv_timeout(PATIENCE).expect("the commit is held");
        beside(go)
    })
}

/// The commit goes on once a read waits for it: each of the reads is served from
/// the cache, and the commit's value is in the answer.
#[test]
fn a_read_of_columns_held_waits_for_the_commit_and_is_served_with_what_it_wrote() {
    static WAITS: Waits = Waits::new();
    for (road, served, _, after) in ROADS {
        let g = world();
        let g = &g;
        let (got, c) = beside_a_commit(g, |go| {
            std::thread::scope(|s| {
                let asking = s.spawn(move || read(g, road, 60_000, &WAITS));
                while WAITS.now() == 0 && !asking.is_finished() {
                    std::thread::yield_now();
                }
                let _ = go.send(());
                asking.join().expect("the read")
            })
        });
        assert_eq!(n(&c, WAITED), 1, "it read the records as the commit published: {road:?}: {c:#?}");
        assert_eq!(n(&c, IN_VAIN), 0, "{road:?}: {c:#?}");
        assert!(n(&c, served) >= 1, "the cache did not serve it: {road:?}: {c:#?}");
        assert_eq!(got, Value::Int(after), "an answer older than a commit that was visible: {road:?}");
    }
}

/// A commit that publishes on and on: the read waits its looks, reads the records,
/// and answers, the visible commit in it. And one with no patience does not wait.
#[test]
fn a_read_whose_patience_ends_reads_the_records() {
    static WAITS: Waits = Waits::new();
    for (road, _, _, after) in ROADS {
        for looks in [0, 3] {
            let g = world();
            let g = &g;
            let (got, c) = beside_a_commit(g, |go| {
                let got =
                    std::thread::scope(|s| s.spawn(move || read(g, road, looks, &WAITS)).join()).expect("the read");
                let _ = go.send(());
                got
            });
            assert_eq!(n(&c, WAITED), n(&c, IN_VAIN), "{road:?}, {looks} looks: {c:#?}");
            assert_eq!(n(&c, WAITED) >= 1, looks > 0, "{road:?}, {looks} looks: {c:#?}");
            assert_eq!(got, Value::Int(after), "{road:?}");
            assert_eq!(WAITS.now(), 0, "a place was not given back");
        }
    }
}

/// A SEEK THAT READS ITS NODES' ROWS DOES NOT WAIT: it reads no column, held or not.
#[test]
fn a_seek_of_few_nodes_reads_their_rows_beside_the_commit() {
    static WAITS: Waits = Waits::new();
    let g = world();
    let g = &g;
    let (got, c) = beside_a_commit(g, |go| {
        let read = std::thread::scope(|s| s.spawn(move || read(g, Road::Asked(SOUGHT), 60_000, &WAITS)).join());
        let _ = go.send(());
        read.expect("the read")
    });
    assert!(n(&c, TOGETHER) >= 1, "the premise, its nodes' rows are read: {c:#?}");
    assert_eq!(n(&c, WAITED), 0, "{c:#?}");
    assert_eq!(got, Value::Int(70_000));
}

/// A STOPPED STATEMENT IS NOT ASKED AGAIN: its stop is looked at before anything is
/// waited for, the column is asked for once at most, and it ends there.
#[test]
fn a_stopped_read_is_not_asked_again() {
    static WAITS: Waits = Waits::new();
    for in_turn in [true, false] {
        let g = world();
        g.set_gathers_in_turn(in_turn);
        let g = &g;
        let (got, c) = beside_a_commit(g, |go| {
            let read = std::thread::scope(|s| {
                s.spawn(|| {
                    waits::here_for_test(&WAITS);
                    commit_ends::looks_for_test(60_000);
                    let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
                    let (got, t) = engram_observe::with_trace(|| {
                        crate::with_cancel(Some(stop), || {
                            batch::label_value_columns(g, "Crate", &named(&["k"]), &BTreeMap::new()).map(|_| ())
                        })
                    });
                    (got, t.counters().clone())
                })
                .join()
            });
            let _ = go.send(());
            read.expect("the read")
        });
        assert!(matches!(got, Err(RunError::Cancelled)), "a stopped read went on: {got:?}");
        assert_eq!(n(&c, WAITED), 0, "a stopped read waited: {c:#?}");
        assert!(n(&c, NOT_SERVED) <= 1, "a stopped read asked again: {c:#?}");
    }
}

/// A STORE JUST OPENED IS NOT COUNTED FOR IT: a first read of a label, its columns cold
/// and nobody publishing, reads the label and not every row there is to learn how long
/// it would wait. Where gathers take turns the store is counted all the same, before
/// anything of the wait: a small label takes no turn, and its count says which is small.
#[test]
fn a_first_read_of_a_store_just_opened_counts_nothing_to_learn_how_long_to_wait() {
    let store = Store::new();
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&writer, "UNWIND range(1, 3000) AS i CREATE (:Crate:Sturdy {k: i})");
    drop(writer);
    for in_turn in [false, true] {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_columnar_scans(true);
        g.set_gathers_in_turn(in_turn);
        assert!(g.stats.borrow().is_none(), "the premise: nothing counted the store before the read");
        let read = batch::label_value_columns(&g, "Crate", &named(&["k"]), &BTreeMap::new()).expect("read");
        assert_eq!(read.expect("a column")[0].entries().len(), 3_000);
        assert!(in_turn || g.stats.borrow().is_none(), "the store was counted before a read that needs no count");
    }
}

/// Every counter of the cache's columns.
fn of_the_columns(c: &Counts) -> Counts {
    c.iter().filter(|(k, _)| k.starts_with("graph.property column")).map(|(k, v)| (k.clone(), *v)).collect()
}

/// `road` read with the column of `k` held by a statement, one commit's note pending
/// on it, a commit landing within each copy of it, and each copy that lands held.
fn beside_commits_within_its_copies(g: &Graph, road: Road, looks: Option<u32>) -> (Value, Counts) {
    let label = if matches!(road, Road::Several) { "Sturdy" } else { "Crate" };
    let held = g.prop_column(label, "k", false).expect("the column is held");
    write(g, 5_900, 1);
    let key = (g.label_token_peek(label).expect("the label"), g.prop_token_peek("k").expect("the property"), false);
    let read = std::thread::scope(|s| {
        s.spawn(move || {
            if let Some(looks) = looks {
                commit_ends::looks_for_test(looks);
            }
            let mut writes = 0;
            let mut landed: Vec<PropColumn> = Vec::new();
            FOLD_HOOK.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| match at {
                    FoldAt::Merging { .. } => {
                        writes += 1;
                        std::thread::scope(|s| {
                            s.spawn(|| write(g, 5_700 + writes, 2));
                        });
                    }
                    FoldAt::Landed => {
                        if let Some(e) = g.columns_lock().entries.get(&key) {
                            landed.push(e.col.clone());
                        }
                    }
                    FoldAt::Read => {}
                }));
            });
            let (got, t) = engram_observe::with_trace(|| go(g, road));
            FOLD_HOOK.with(|h| *h.borrow_mut() = None);
            (got, t.counters().clone())
        })
        .join()
        .expect("the read")
    });
    drop(held);
    read
}

/// NOT SERVED FOR ANOTHER REASON, a copy it may not make or its copies lost to
/// commits, a read does at once what one that never waits does, on every road: the
/// same serves, folds, copies and walks, and the same answer.
#[test]
fn a_read_declined_for_another_reason_does_what_one_that_never_waits_does() {
    for in_turn in [true, false] {
        for (road, ..) in ROADS {
            let one = |looks: u32| {
                let g = world();
                g.set_gathers_in_turn(in_turn);
                beside_commits_within_its_copies(&g, road, Some(looks))
            };
            let ((never, without), (got, with)) = (one(0), one(60_000));
            assert!(
                n(&without, DECLINED) + n(&without, PAST_ITS_COPIES) >= 1,
                "the premise, a column was declined: {road:?}: {without:#?}"
            );
            assert_eq!(n(&with, WAITED), 0, "{road:?}: {with:#?}");
            assert_eq!(
                of_the_columns(&with),
                of_the_columns(&without),
                "it did more than a read that never waits, {road:?}, gathers in turn {in_turn}"
            );
            assert_eq!(got, never, "{road:?}");
        }
    }
}

/// A LARGE COLUMN UNDER COMMITS THAT LAND WITHOUT A PAUSE, held by a statement: two
/// copies and one walk, as with the wait off, by a read that would wait two seconds.
#[test]
fn a_large_column_under_steady_commits_is_copied_twice_and_no_more() {
    for in_turn in [true, false] {
        for looks in [Some(0), None] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_columnar_scans(true);
            g.set_gathers_in_turn(in_turn);
            g.set_prop_column_restamp(true);
            g.set_prop_column_fold(true);
            run(&g, "UNWIND range(1, 17000) AS i CREATE (:Crate {k: i, fill: 'some'})");
            go(&g, Road::Columns);
            let (got, c) = beside_commits_within_its_copies(&g, Road::Columns, looks);
            assert_eq!(
                (n(&c, COPIED_HELD), n(&c, PAST_ITS_COPIES), n(&c, WAITED)),
                (2, 1, 0),
                "copies, walks and waits, the wait at {looks:?} and gathers in turn {in_turn}: {c:#?}"
            );
            assert_eq!(got, Value::Int(17_000));
        }
    }
}

/// SENT BACK BY COMMIT AFTER COMMIT, each begun as its copy lands and still publishing
/// as it asks: the read waits for them, and its serves together copy the column no
/// oftener than one may.
#[test]
fn a_read_sent_back_by_commit_after_commit_copies_no_oftener_than_one_serve_may() {
    static WAITS: Waits = Waits::new();
    let g = Arc::new(world());
    let held = g.prop_column("Crate", "k", false).expect("the column is held");
    write(&g, 5_900, 1);
    let key = (g.label_token_peek("Crate").expect("the label"), g.prop_token_peek("k").expect("the property"), false);
    // What lets each commit go on, and each commit.
    let going: Arc<Mutex<Vec<Sender<()>>>> = Arc::default();
    let commits: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>> = Arc::default();
    let reader = {
        let (g, going, commits) = (Arc::clone(&g), Arc::clone(&going), Arc::clone(&commits));
        std::thread::spawn(move || {
            waits::here_for_test(&WAITS);
            commit_ends::looks_for_test(60_000);
            let (ours, mut begun, mut landed) = (Arc::clone(&g), 0usize, Vec::<PropColumn>::new());
            FOLD_HOOK.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
                    if at != FoldAt::Landed {
                        return;
                    }
                    if let Some(e) = g.columns_lock().entries.get(&key) {
                        landed.push(e.col.clone());
                    }
                    if begun == 6 {
                        return;
                    }
                    begun += 1;
                    let ((there, came), (go, gone)) = (channel::<()>(), channel::<()>());
                    let hold = (Mutex::new(there), Mutex::new(gone));
                    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                        let _ = hold.0.lock().expect("the sender").send(());
                        let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
                    })));
                    let (g, at) = (Arc::clone(&ours), 5_700 + begun);
                    commits.lock().expect("the commits").push(std::thread::spawn(move || write(&g, at, 2)));
                    came.recv_timeout(PATIENCE).expect("the commit is held");
                    going.lock().expect("the senders").push(go);
                }));
            });
            let (got, t) = engram_observe::with_trace(|| go(&g, Road::Columns));
            FOLD_HOOK.with(|h| *h.borrow_mut() = None);
            (got, t.counters().clone())
        })
    };
    let let_go = || going.lock().expect("the senders").drain(..).for_each(|go| {
        let _ = go.send(());
    });
    while !reader.is_finished() {
        if WAITS.now() > 0 {
            let_go();
        }
        std::thread::yield_now();
    }
    let_go();
    let (got, c) = reader.join().expect("the read");
    for commit in commits.lock().expect("the commits").drain(..) {
        commit.join().expect("a commit");
    }
    drop(held);
    assert!(n(&c, WAITED) >= 2, "the premise, it was sent back by more commits than one: {c:#?}");
    let copies = n(&c, COPIED_HELD);
    assert_eq!(copies, 2, "{copies} copies of the column were made by one read: {c:#?}");
    assert_eq!(got, Value::Int(6_000));
}

/// How long a read waits, by the nodes it would read.
#[test]
fn a_read_of_few_nodes_waits_little_and_one_of_many_two_seconds() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (nodes, looks) in [(0, 0), (249, 0), (250, 1), (10_000, 40), (16_383, 65), (16_384, 2_000), (1_430_000, 2_000)]
    {
        assert_eq!(commit_ends::Patience::of(&g, nodes).looks, looks, "a read of {nodes} nodes");
    }
}

/// Who does not wait: one in a transaction, one with a column that is not held, one
/// for whom no place is left, one that is stopped. Each would wait for ever here.
#[test]
fn who_would_gain_nothing_or_may_not_wait_does_not() {
    static WAITS: Waits = Waits::new();
    static NONE_LEFT: Waits = Waits::new();
    NONE_LEFT.serve(1);
    let g = world();
    let g = &g;
    let (in_txn, cold, crowded, stopped) = beside_a_commit(g, |go| {
        let on_its_own = |f: &(dyn Fn() -> Counts + Sync)| std::thread::scope(|s| s.spawn(f).join()).expect("a read");
        let in_txn = on_its_own(&|| {
            g.begin_txn().expect("begin");
            let c = read(g, Road::Part, 600_000, &WAITS).1;
            g.rollback_txn();
            c
        });
        let cold = on_its_own(&|| {
            waits::here_for_test(&WAITS);
            commit_ends::looks_for_test(600_000);
            let one_is_cold = ["k".to_string(), "tag".to_string()];
            let (_, t) = engram_observe::with_trace(|| {
                commit_ends::before_columns_are_read(g, "Crate", &one_is_cold, &[], 5_000);
            });
            t.counters().clone()
        });
        let crowded = on_its_own(&|| read(g, Road::Part, 600_000, &NONE_LEFT).1);
        let stopped = on_its_own(&|| {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
            waits::here_for_test(&WAITS);
            commit_ends::looks_for_test(600_000);
            let (_, t) = engram_observe::with_trace(|| {
                crate::with_cancel(Some(stop), || {
                    commit_ends::before_columns_are_read(g, "Crate", &["k".to_string()], &[], 5_000);
                });
            });
            t.counters().clone()
        });
        let _ = go.send(());
        (in_txn, cold, crowded, stopped)
    });
    assert_eq!(n(&in_txn, WAITED), 0, "a transaction's snapshot aged as it waited");
    assert_eq!(n(&cold, WAITED), 0, "it waited though a column it reads was not held: {cold:#?}");
    assert_eq!(n(&crowded, WAITED), 0, "it waited with no place left");
    assert!(
        n(&crowded, "graph.a read of columns held did not wait for a commit: half the workers wait") >= 1,
        "{crowded:#?}"
    );
    assert_eq!((n(&stopped, WAITED), n(&stopped, IN_VAIN)), (0, 0), "{stopped:#?}");
}

/// Conditions of two held columns, asked by a statement that returns a third.
const ASKED: Road =
    Road::Asked("MATCH (c:Crate) WHERE c.k > 5999 AND c.shelf >= 0 RETURN c.fill AS f, c.k AS k ORDER BY k DESC");
const OVER_HELD: &str = "interp.columnar projection predicate evaluated column-at-a-time";
const BY_THE_WALK: &str = "interp.columnar walk judged a batch of its members";

/// [`world`], [`ASKED`]'s columns lined up.
fn lined_up() -> Graph {
    let g = world();
    for _ in 0..2 {
        go(&g, ASKED);
    }
    let (got, t) = engram_observe::with_trace(|| go(&g, ASKED));
    assert_eq!((got, n(t.counters(), OVER_HELD)), (Value::Int(6_000), 1), "the fixture: {:#?}", t.counters());
    g
}

/// A STATEMENT WAITS FOR THE COMMIT and asks its conditions over the held columns,
/// the commit's value among them; as it waits it holds nothing a commit or another
/// reader wants. With the switch off it walks.
#[test]
fn a_statement_waits_for_the_commit_and_asks_over_the_held_columns() {
    static WAITS: Waits = Waits::new();
    for on in [true, false] {
        let g = lined_up();
        g.set_wait_by_price(on);
        let g = &g;
        let (got, c) = beside_a_commit(g, |go| {
            std::thread::scope(|s| {
                let asking = s.spawn(move || read(g, ASKED, 60_000, &WAITS));
                while WAITS.now() == 0 && !asking.is_finished() {
                    std::thread::yield_now();
                }
                if WAITS.now() > 0 {
                    assert!(g.prop_columns.try_lock().is_ok(), "it waits with the cache's lock");
                    assert!(g.lining_up.try_take().is_some(), "it waits with the turn to line a column up");
                }
                let _ = go.send(());
                asking.join().expect("the statement")
            })
        });
        assert_eq!(got, Value::Int(70_000), "an answer older than a commit that was visible, switched {on}");
        assert_eq!((n(&c, WAITED), n(&c, IN_VAIN)), (1, 0), "switched {on}: {c:#?}");
        let roads = (n(&c, OVER_HELD), n(&c, BY_THE_WALK) > 0);
        assert_eq!(roads, if on { (1, false) } else { (0, true) }, "the road it took, switched {on}: {c:#?}");
    }
}

/// A COMMIT THAT HANGS costs a statement one wait: not one for the columns and one
/// for the records, nor one for each. It walks then, and answers.
#[test]
fn a_commit_that_hangs_is_waited_for_once() {
    static WAITS: Waits = Waits::new();
    let g = lined_up();
    let g = &g;
    let ((got, c), looked) = beside_a_commit(g, |go| {
        let read = std::thread::scope(|s| {
            s.spawn(move || (read(g, ASKED, 5, &WAITS), commit_ends::LOOKED.with(std::cell::Cell::get))).join()
        });
        let _ = go.send(());
        read.expect("the statement")
    });
    assert_eq!(looked, 5, "the looks a statement took, of 5 it may in all: {c:#?}");
    assert_eq!((n(&c, WAITED), n(&c, IN_VAIN)), (1, 1), "a commit that hangs was waited for again: {c:#?}");
    assert_eq!(got, Value::Int(70_000));
    assert_eq!(WAITS.now(), 0, "a place was not given back");
}

/// ONCE A STATEMENT, not once a label or a column: one over two labels, five of
/// whose columns are held, waits no longer beside a commit that hangs than one over
/// one. With the switch off each of its reads waits for itself.
#[test]
fn a_statement_over_two_labels_waits_once_for_a_commit_that_hangs() {
    static WAITS: Waits = Waits::new();
    const BOTH: &str = "MATCH (c:Crate) WHERE c.k > 5999 AND c.shelf >= 0 RETURN c.fill AS f, c.k AS k \
                        UNION ALL MATCH (b:Barrel) WHERE b.k > 2999 AND b.shelf >= 0 RETURN b.fill AS f, b.k AS k";
    for on in [false, true] {
        let g = lined_up();
        run(&g, "UNWIND range(1, 3000) AS i CREATE (:Barrel {k: i, shelf: i % 20, fill: 'some'})");
        for p in ["k", "shelf", "fill"] {
            run(&g, &format!("MATCH (b:Barrel) RETURN max(b.{p}) AS m"));
        }
        for _ in 0..3 {
            assert_eq!(run(&g, BOTH).len(), 2, "the fixture");
        }
        for (label, p) in [("Crate", "k"), ("Crate", "shelf"), ("Barrel", "k"), ("Barrel", "shelf"), ("Barrel", "fill")] {
            assert!(g.prop_column(label, p, false).is_some(), "the fixture: the column of {label}.{p} is kept");
        }
        g.set_wait_by_price(on);
        let g = &g;
        let (rows, looked) = beside_a_commit(g, |go| {
            let read = std::thread::scope(|s| {
                s.spawn(move || {
                    waits::here_for_test(&WAITS);
                    commit_ends::looks_for_test(5);
                    (run(g, BOTH), commit_ends::LOOKED.with(std::cell::Cell::get))
                })
                .join()
            });
            let _ = go.send(());
            read.expect("the statement")
        });
        let mut found: Vec<i64> = rows.iter().map(|r| if let Value::Int(k) = r[1] { k } else { 0 }).collect();
        found.sort_unstable();
        assert_eq!(found, [3_000, 6_000, 70_000], "switched {on}");
        if on {
            assert_eq!(looked, 5, "the looks a statement over two labels took, of 5 it may in all");
        } else {
            assert!(looked > 5, "the premise: only one read of the statement waits: {looked}");
        }
    }
}

/// BY THE CLOCK where the looks come late: ten seconds have gone at the first, and
/// the statement waits no more.
#[test]
fn a_wait_ends_by_the_clock_too() {
    static WAITS: Waits = Waits::new();
    let g = lined_up();
    let g = &g;
    let (got, looked) = beside_a_commit(g, |go| {
        let read = std::thread::scope(|s| {
            s.spawn(move || {
                let mut now = 0;
                crate::spent::CLOCK_FOR_TEST.with(|c| {
                    *c.borrow_mut() = Some(Box::new(move || {
                        now += 10_000_000;
                        now
                    }));
                });
                let (got, _) = read(g, ASKED, 2_000, &WAITS);
                (got, commit_ends::LOOKED.with(std::cell::Cell::get))
            })
            .join()
        });
        let _ = go.send(());
        read.expect("the statement")
    });
    assert_eq!(looked, 1, "the looks a statement took once its time was up");
    assert_eq!(got, Value::Int(70_000));
}

/// A STOP WHILE IT WAITS is heard at its next look.
#[test]
fn a_statement_stopped_as_it_waits_waits_no_more() {
    static WAITS: Waits = Waits::new();
    let g = lined_up();
    let g = &g;
    let (got, c) = beside_a_commit(g, |go| {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let theirs = Arc::clone(&stop);
        let read = std::thread::scope(|s| {
            let asking = s.spawn(move || {
                waits::here_for_test(&WAITS);
                commit_ends::looks_for_test(3_000);
                let Road::Asked(q) = ASKED else { unreachable!("a statement") };
                let q = engram_cypher::parse_statement(q).expect("parses");
                let (got, t) = engram_observe::with_trace(|| {
                    crate::with_cancel(Some(theirs), || run_query(g, &q, BTreeMap::new()).map(|r| r.rows))
                });
                (got, t.counters().clone())
            });
            while WAITS.now() == 0 && !asking.is_finished() {
                std::thread::yield_now();
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            asking.join()
        });
        let _ = go.send(());
        read.expect("the statement")
    });
    assert!(matches!(got, Err(RunError::Cancelled)), "a stopped statement went on: {got:?}");
    assert_eq!((n(&c, WAITED), n(&c, IN_VAIN)), (1, 0), "a stopped statement waited on: {c:#?}");
}

/// WITH NO PLACE LEFT among the workers that may wait, a statement walks at once.
#[test]
fn a_statement_with_no_place_to_wait_in_walks() {
    static NONE_LEFT: Waits = Waits::new();
    NONE_LEFT.serve(1);
    let g = lined_up();
    let g = &g;
    let (got, c) = beside_a_commit(g, |go| {
        let read = std::thread::scope(|s| s.spawn(move || read(g, ASKED, 3_000, &NONE_LEFT)).join());
        let _ = go.send(());
        read.expect("the statement")
    });
    assert_eq!(n(&c, WAITED), 0, "a statement waited with no place left: {c:#?}");
    assert_eq!(got, Value::Int(70_000));
}

/// THE PRICE: a walk's nodes times what one takes, two seconds at the most, and
/// nothing under a look.
#[test]
fn a_wait_is_worth_what_the_walk_would_take() {
    for (a_node, nodes, looks) in [
        (200, 1_430_000, 286),
        (200, 4_999, 0),
        (200, 5_000, 1),
        (4_000, 1_430_000, 2_000),
        (1, 1_430_000, 1),
        (1, 900_000, 0),
    ] {
        commit_ends::a_node_takes_for_test(a_node);
        assert_eq!(commit_ends::price_of_a_walk(nodes), looks, "{nodes} nodes at {a_node} ns");
    }
}

/// A statement whose rows each say what their predicate was asked of.
const FOUND: [&str; 3] = [
    // The items of the walk the predicate reads.
    "MATCH (c:Crate) WHERE coalesce(c.k, 0) > 5999 RETURN c.k AS k",
    // The same, handed on.
    "MATCH (c:Crate) WHERE coalesce(c.k, 0) > 5999 WITH c.k AS k RETURN k",
    // Items read for the rows found.
    "MATCH (c:Crate) WHERE coalesce(c.k, 0) > 5999 RETURN c.k AS k, c.fill AS f",
];

/// A ROW SATISFIES ITS PREDICATE BY THE VALUES IN IT. The columns are cold: a commit
/// lands once they are read, before they are kept and judged. It gives one crate a
/// value that passes, whose row was read before, and takes it from one whose row is
/// read after.
#[test]
fn a_row_satisfies_its_predicate_by_its_own_values() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    for q in FOUND {
        for (at, to) in [(0, 70_000), (5_999, 1)] {
            let g = world();
            g.forget_all_cached();
            let landed = Arc::new(AtomicBool::new(false));
            let once = Arc::clone(&landed);
            g.set_column_gather_hook_for_test(
                true,
                Some(Arc::new(move |g: &Graph| {
                    if !once.swap(true, SeqCst) {
                        std::thread::scope(|s| {
                            s.spawn(|| write(g, at, to));
                        });
                    }
                })),
            );
            let rows = run(&g, q);
            g.set_column_gather_hook_for_test(true, None);
            assert!(landed.load(SeqCst), "the premise: a commit landed as `{q}` read its columns");
            for r in rows {
                assert!(matches!(r[0], Value::Int(k) if k > 5_999), "a row its own predicate is false of: {r:?}: `{q}`");
            }
        }
    }
}

/// Nothing satisfies it but what holds no `k`, and every crate has one.
const HAS_NONE: &str = "coalesce(c.k, -1) = -1";

/// A DELETED NODE IS NOT FOUND for having no value in the columns: a commit deletes a
/// crate between the reading of the members and of their columns, or as the statement
/// waits for it.
#[test]
fn a_node_deleted_meanwhile_is_not_counted() {
    static WAITS: Waits = Waits::new();
    const AGAIN: &str = "interp.a label's members were read again: a commit changed them as its columns were lined up";
    fn delete(g: &Graph) {
        let id = g.members_ids(Some("Crate")).expect("members")[10];
        g.begin_txn().expect("begin");
        g.delete_node(id, true).expect("the delete");
        g.commit_txn().expect("commit");
    }
    /// How many `road` finds.
    fn found(g: &Graph, road: usize) -> usize {
        let returns = match road {
            0 => {
                let rows = run(g, &format!("MATCH (c:Crate) WHERE {HAS_NONE} RETURN count(*) AS n"));
                return if let Value::Int(n) = rows[0][0] { n as usize } else { usize::MAX };
            }
            1 => "coalesce(c.k, -1) AS k, count(*) AS n",
            2 => "c.fill AS f",
            _ => {
                let pred = engram_cypher::parse_expression(HAS_NONE).expect("parses");
                let ids = batch::filter_ids_strict(g, &named(&["Crate"]), "c", &pred, &BTreeMap::new(), None);
                return ids.expect("read").expect("a filter by columns").len();
            }
        };
        run(g, &format!("MATCH (c:Crate) WHERE {HAS_NONE} RETURN {returns}")).len()
    }
    for road in 0..4 {
        let g = world();
        assert_eq!(found(&g, road), 0, "the premise: every crate has a `k`");
        // A note to fold: the delete lands as it is, the members read before. A value
        // the crate doesn't hold already: the same one again would be no write.
        write(&g, 20, 80_000);
        assert!(g.columns_lock().entries.values().any(|e| !e.pending.is_empty()), "the premise: a note is pending");
        let mut once = true;
        FOLD_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
                if at == FoldAt::Read && std::mem::take(&mut once) {
                    std::thread::scope(|s| {
                        s.spawn(|| delete(g));
                    });
                }
            }));
        });
        let (n_found, t) = engram_observe::with_trace(|| found(&g, road));
        FOLD_HOOK.with(|h| *h.borrow_mut() = None);
        assert_eq!(n_found, 0, "a deleted node was counted, road {road}");
        assert!(n(t.counters(), AGAIN) >= 1, "the premise: a delete between the members and the columns, road {road}");

        let g = world();
        let g = &g;
        let n_found = beside_a_commit_of(g, delete, |go| {
            std::thread::scope(|s| {
                let asking = s.spawn(move || {
                    waits::here_for_test(&WAITS);
                    commit_ends::looks_for_test(60_000);
                    found(g, road)
                });
                while WAITS.now() == 0 && !asking.is_finished() {
                    std::thread::yield_now();
                }
                let _ = go.send(());
                asking.join().expect("the statement")
            })
        });
        assert_eq!(n_found, 0, "a node deleted by the commit it waited for was counted, road {road}");
    }
}

/// WHAT A STATEMENT HAS WAITED COMES OFF THE PRICE of its next walk, whatever it waited
/// for: over a second label, or beside another commit. The next statement has it whole.
#[test]
fn what_a_statement_waited_comes_off_the_price_of_its_next_walk() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    commit_ends::a_node_takes_for_test(50);
    for _ in 0..2 {
        let _statement = crate::interp::StatementScope::enter();
        for (left, waits) in [(71, 30), (41, 40), (1, 5), (0, 0)] {
            assert_eq!(commit_ends::worth_waiting(&g, 1_430_000), left, "what a walk is worth after the waits before it");
            commit_ends::note_waited(&g, waits);
        }
    }
}

/// A PAGE IS FULL where the label has the rows for it: a commit takes some of the rows
/// found out of the condition before their items are read. With no LIMIT a row fewer
/// is right, and nothing is asked again.
#[test]
fn a_page_a_commit_took_a_row_from_is_full_all_the_same() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    const DECLINED: &str = "interp.columnar projection declined a page a commit had taken a row from";
    // The first of the label and the first of its last batch: a search that stops
    // early begins at either end.
    const TAKEN: [usize; 2] = [3, 4_099];
    for (limit, rows, declines) in [(" LIMIT 50", 50, 1), ("", CRATES as usize - 2, 0)] {
        let g = world();
        g.forget_all_cached();
        let landed = Arc::new(AtomicBool::new(false));
        let once = Arc::clone(&landed);
        g.set_column_gather_hook_for_test(
            true,
            Some(Arc::new(move |g: &Graph| {
                if !once.swap(true, SeqCst) {
                    std::thread::scope(|s| {
                        s.spawn(|| TAKEN.iter().for_each(|at| write(g, *at, -1)));
                    });
                }
            })),
        );
        let q = format!("MATCH (c:Crate) WHERE coalesce(c.k, 0) > 0 RETURN c.k AS k, c.fill AS f{limit}");
        let (got, t) = engram_observe::with_trace(|| run(&g, &q));
        g.set_column_gather_hook_for_test(true, None);
        assert!(landed.load(SeqCst), "the premise: a commit landed as `{q}` read its columns");
        assert!(got.iter().all(|r| matches!(r[0], Value::Int(k) if k > 0)), "a row its own predicate is false of: `{q}`");
        assert_eq!(got.len(), rows, "a page cut short: `{q}`");
        assert_eq!(n(t.counters(), DECLINED), declines, "how often the general plan was asked: `{q}`");
    }
}
