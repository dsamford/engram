// Real threads: a second commit on another thread, landing inside the first
// commit's window, is the behaviour under test, and the wide lane's executor
// runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A cached column holds the value the LATER of two commits wrote to one
//! member's property, whichever of the two takes its step of the commit
//! sequence first.
//!
//! A commit that touches a cached column notes the nodes it changed on the
//! column at its step, with what it wrote (ledgers L-2217, L-2340), and a
//! fold takes a node's last note, in the order the notes were written, as
//! its value. The notes are written in step order, under the cache's lock,
//! and a commit takes its step after its rows are visible.
//! A second commit that begins once the first's rows are visible reads the
//! first's value, so nothing conflicts, commits at a later timestamp, and can
//! take its step first. The first commit's note then replaced the second's,
//! and the fold put back the value the second commit had replaced, while the
//! member's record held the second's.
//!
//! The order is forced with the commit-window hook
//! (`Graph::set_commit_window_hook_for_test`): commit A, setting the member's
//! `score` to `A_SETS`, is held inside its window, once its rows are visible
//! and before its step, while commit B, on another thread, begins, sets the
//! same `score` to `B_SETS`, commits at a later timestamp and takes its step.
//! Then A takes its step. The record holds `B_SETS`, and a sum the column
//! answers must be the records' sum.
//!
//! Three arms, one test each: the re-stamp off; the re-stamp on and the fold
//! off; both on, which is what carries a column across a commit that touches
//! it by noting what the commit wrote. Each with the property indexed (its
//! column kept with an epoch pair) and not, in every lane, and each prints
//! what the reads after the commits cost, summed over the cases that served
//! the sum from the column before them: served, or retired and walked again.
//! It cannot pass by never ordering the steps so: B's step is taken while A's
//! window is open, B's timestamp is after A's, and the column is held when
//! A's window opens in every lane that served the sum from it before the
//! commits.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counters = BTreeMap<String, u64>;

const SERVED: &str = "graph.property column served";
const NOTED: &str = "graph.property column delta noted";
const FOLDED: &str = "graph.property column folded its pending delta";
const FROM_WRITES: &str = "graph.property column folded nodes from what their commits left";
const BY_READING: &str = "graph.property column folded nodes by reading them";
const KEPT: &str = "graph.property column kept";
const KEPT_IN_STEP: &str = "graph.property column kept in step with the commits that landed while it was read";
const RETIRED_BY_A_COMMIT: &str = "graph.property column retired by a commit";
const RETIRED_PAST_THE_BOUND: &str = "graph.property column retired past the fold bound";
const NOT_SERVED_DELTA: &str = "graph.property column not served: a delta noted since its fold";
const WALKED_PUBLISHING: &str = "graph.property column read walked past a commit still publishing";

/// What an arm's cost is read from: whether a read was served, or found the
/// column retired (or not to be served) and walked the label, keeping a new
/// column; and what the commits noted and retired.
const COST: [&str; 12] = [
    SERVED,
    KEPT,
    KEPT_IN_STEP,
    RETIRED_BY_A_COMMIT,
    RETIRED_PAST_THE_BOUND,
    NOT_SERVED_DELTA,
    WALKED_PUBLISHING,
    NOTED,
    FOLDED,
    FROM_WRITES,
    BY_READING,
    "graph.property column re-stamped past an untouching commit",
];

/// The `:Item` members: `key` and `score` both `i`, for `i` in `0..MEMBERS`.
const MEMBERS: i64 = 1_000;
/// The member both commits write.
const WRITTEN_KEY: usize = 7;
/// What the earlier commit, A, sets its `score` to, and the later, B.
const A_SETS: i64 = 100;
const B_SETS: i64 = 200;

/// A sum a cached column of `Item.score` answers.
const SUM: &str = "MATCH (i:Item) RETURN sum(i.score) AS s";

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
struct Lane {
    columnar: bool,
    count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    wide: bool,
    bind_at_the_breaker: bool,
    late_projection: bool,
}

/// Every lane: each switch on and off.
const LANES: [Lane; 32] = {
    let first = Lane {
        columnar: true,
        count_fold: true,
        wide: false,
        bind_at_the_breaker: true,
        late_projection: true,
    };
    let mut out = [first; 32];
    let mut m = 0;
    while m < 32 {
        out[m] = Lane {
            columnar: m & 1 == 0,
            count_fold: m & 2 == 0,
            wide: m & 4 != 0,
            bind_at_the_breaker: m & 8 == 0,
            late_projection: m & 16 == 0,
        };
        m += 1;
    }
    out
};

fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(Workers(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

/// `width` workers over scoped threads drawing morsels from one cursor, as
/// the server's executor does; a worker traces into a trace of its own, and
/// its counters are added to the caller's.
struct Workers(usize);

impl ScopedExec for Workers {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let threads = self.0.min(n).max(1);
        if threads <= 1 {
            (0..n).for_each(f);
            return;
        }
        let cursor = AtomicUsize::new(0);
        let drain = || {
            loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            }
        };
        let traced = engram_observe::tracing();
        let counted: Vec<Counters> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        if traced {
                            engram_observe::with_trace(drain).1.counters().clone()
                        } else {
                            drain();
                            Counters::new()
                        }
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        for (k, by) in counted.into_iter().flatten() {
            engram_observe::count(&k, by);
        }
    }
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e}"));
}

/// One statement's integer answer and its trace's counters.
fn read(g: &Graph, src: &str) -> (i64, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (rows, t) = engram_observe::with_trace(|| {
        run_query(g, &q, BTreeMap::new())
            .unwrap_or_else(|e| panic!("run {src}: {e}"))
            .rows
    });
    let n = match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{src}: not one integer: {other:?}"),
        },
        other => panic!("{src}: not one row: {other:?}"),
    };
    (n, t.counters().clone())
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A member's `score` as its record holds it, `None` where there is no node.
fn score_of(g: &Graph, id: u64) -> Option<i64> {
    match g.node(id).unwrap_or_else(|e| panic!("the record of {id}: {e}")) {
        Some(Value::Node { props, .. }) => match props.get("score") {
            Some(Value::Int(n)) => Some(*n),
            other => panic!("the score of {id}: {other:?}"),
        },
        Some(other) => panic!("the record of {id}: {other:?}"),
        None => None,
    }
}

/// The sum of `ids`' scores, from their records.
fn record_sum(g: &Graph, ids: &[u64]) -> i64 {
    ids.iter().filter_map(|&id| score_of(g, id)).sum()
}

/// The column settings a test runs under.
#[derive(Clone, Copy, Debug)]
struct Arm {
    restamp: bool,
    fold: bool,
}

/// The `:Item` members, under `arm`'s settings; `Item.score` declared and
/// its index built where `indexed`, so a column of it is kept with an epoch
/// pair.
fn corpus(arm: Arm, indexed: bool) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(arm.restamp);
    g.set_prop_column_fold(arm.fold);
    let ids: Vec<u64> = (0..MEMBERS)
        .map(|i| {
            let props = BTreeMap::from([("key".to_string(), Value::Int(i)), ("score".to_string(), Value::Int(i))]);
            g.create_node(&["Item".to_string()], &props).expect("an item")
        })
        .collect();
    if indexed {
        ddl(&g, "CREATE INDEX item_score FOR (i:Item) ON (i.score)");
        // The log a property's epoch reads is made by its index's BUILD,
        // which runs on a seek: a counted equality over the property seeks it.
        assert_eq!(read(&g, "MATCH (i:Item) WHERE i.score = 5 RETURN count(i) AS n").0, 1);
        assert_eq!(g.range_index_len_for_test("score", Some("Item")), Some(MEMBERS as usize), "the index over score");
    }
    (g, ids)
}

/// What the two commits did, as the hook and the second commit's thread saw
/// it.
#[derive(Debug)]
struct Steps {
    /// A's timestamp, as the hook was told it.
    a_ts: u64,
    /// The commit sequence as A's window opened: A has not stepped.
    seq_held: u64,
    /// Whether the cache held the `Item.score` column then.
    held: bool,
    /// B's commit: refused, or its timestamp (the graph's commit point once
    /// it returned, A not yet noted) and the sequence then.
    b: Result<(u64, u64), String>,
    /// B's commit's counters.
    b_counters: Counters,
}

/// Commit A, `score` of `x` set to `A_SETS`, in a transaction of its own,
/// and inside its window commit B, `score` of `x` set to `B_SETS`, on
/// another thread. Answers what the steps were, if A opened a window, and
/// A's commit's counters.
fn a_held_while_b_commits(g: &Graph, x: u64) -> (Option<Steps>, Counters) {
    let (ask, asked) = channel::<()>();
    let (tell, told) = channel::<(Result<(u64, u64), String>, Counters)>();
    let slot: Arc<Mutex<Option<Steps>>> = Arc::new(Mutex::new(None));
    let mut a_counters = Counters::new();
    std::thread::scope(|s| {
        s.spawn(move || {
            // Nothing asked: A opened no window, and its hook went.
            if asked.recv().is_err() {
                return;
            }
            let (b, t) = engram_observe::with_trace(|| -> Result<(u64, u64), String> {
                g.begin_txn().map_err(|e| format!("begin: {e}"))?;
                if let Err(e) = g.set_prop(true, x, "score", &Value::Int(B_SETS)) {
                    g.rollback_txn();
                    return Err(format!("set: {e}"));
                }
                g.commit_txn().map_err(|e| format!("commit: {e}"))?;
                Ok((g.commit_point(), g.commit_seq()))
            });
            let _ = tell.send((b, t.counters().clone()));
        });
        g.begin_txn().expect("begin A");
        g.set_prop(true, x, "score", &Value::Int(A_SETS)).expect("A's set");
        // Armed only now, so that A's commit is the next one.
        let (ask, told, held) = (Mutex::new(ask), Mutex::new(told), Arc::clone(&slot));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, ts: u64| {
            let seq_held = g.commit_seq();
            let column = g.cached_prop_columns().iter().any(|(l, p, presence)| l == "Item" && p == "score" && !presence);
            ask.lock().expect("ask").send(()).expect("B's thread is waiting");
            let (b, b_counters) = told
                .lock()
                .expect("told")
                .recv_timeout(Duration::from_secs(120))
                .expect("B's commit inside A's window");
            *held.lock().expect("held") = Some(Steps {
                a_ts: ts,
                seq_held,
                held: column,
                b,
                b_counters,
            });
        })));
        let (committed, t) = engram_observe::with_trace(|| g.commit_txn());
        // Disarmed, should A have opened no window: B's thread then finds
        // nothing asked and ends, before anything here can fail.
        g.set_commit_window_hook_for_test(None);
        committed.expect("A's commit");
        a_counters = t.counters().clone();
    });
    let steps = slot.lock().expect("held").take();
    (steps, a_counters)
}

/// One case's outcome: whether the lane served the sum from the column
/// before the commits, a line saying what was seen, what failed, and the
/// counters of the two commits and of the two reads after them.
struct Case {
    took_column: bool,
    line: String,
    failures: Vec<String>,
    commits: Counters,
    first: Counters,
    second: Counters,
}

fn add(to: &mut Counters, from: &Counters) {
    for (k, v) in from {
        *to.entry(k.clone()).or_insert(0) += v;
    }
}

/// The `COST` counters `c` holds, the ones at zero left out.
fn cost_of(c: &Counters) -> String {
    let held: Vec<String> =
        COST.iter().filter(|k| count_of(c, k) > 0).map(|k| format!("{k}: {}", count_of(c, k))).collect();
    if held.is_empty() {
        "none".to_string()
    } else {
        held.join("; ")
    }
}

fn case(arm: Arm, indexed: bool, lane: Lane) -> Case {
    let at = format!("{arm:?}, {}, {lane:?}", if indexed { "indexed" } else { "not indexed" });
    let mut failures = Vec::new();
    let (g, ids) = corpus(arm, indexed);
    in_lane(&g, lane);
    let x = ids[WRITTEN_KEY];

    // Warm: the first read keeps the column, the second is served from it.
    let want = record_sum(&g, &ids);
    let (cold, _) = read(&g, SUM);
    assert_eq!(cold, want, "{at}: the sum before the commits, cold");
    let (warm, c) = read(&g, SUM);
    assert_eq!(warm, want, "{at}: the sum before the commits, warm");
    let took_column = count_of(&c, SERVED) > 0;

    let (steps, a_counters) = a_held_while_b_commits(&g, x);
    let seq_end = g.commit_seq();
    let record = score_of(&g, x);
    let records = record_sum(&g, &ids);
    let (first, c1) = read(&g, SUM);
    let (second, c2) = read(&g, SUM);

    let mut commits = a_counters.clone();
    if let Some(s) = &steps {
        add(&mut commits, &s.b_counters);
    }
    let line = match &steps {
        None => {
            failures.push(format!("{at}: setup: A opened no window"));
            format!("{at}: took column {took_column}: A opened no window")
        }
        Some(s) => {
            match &s.b {
                Err(e) => failures.push(format!("{at}: setup: B was refused inside A's window: {e}")),
                Ok((b_ts, seq_after_b)) => {
                    if *b_ts <= s.a_ts {
                        failures.push(format!("{at}: setup: B's timestamp {b_ts} is not after A's {}", s.a_ts));
                    }
                    if *seq_after_b != s.seq_held + 1 {
                        failures.push(format!(
                            "{at}: setup: B did not step while A was held: the sequence {} as A was held, \
                             {seq_after_b} after B",
                            s.seq_held
                        ));
                    }
                }
            }
            if seq_end != s.seq_held + 2 {
                failures.push(format!("{at}: setup: the sequence {} as A was held, {seq_end} after both", s.seq_held));
            }
            if took_column && !s.held {
                failures.push(format!("{at}: setup: the column was not held as A's window opened"));
            }
            format!(
                "{at}: took column {took_column}: B {:?} after A at {}; record {record:?}; sum {first} then {second} \
                 against the records' {records}; A noted {}, B noted {}; first read served {}, folded {}, \
                 from writes {}, by reading {}; second read served {}",
                s.b,
                s.a_ts,
                count_of(&a_counters, NOTED),
                count_of(&s.b_counters, NOTED),
                count_of(&c1, SERVED),
                count_of(&c1, FOLDED),
                count_of(&c1, FROM_WRITES),
                count_of(&c1, BY_READING),
                count_of(&c2, SERVED),
            )
        }
    };
    if record != Some(B_SETS) {
        failures.push(format!("{at}: the record holds {record:?}, not the later commit's {B_SETS}"));
    }
    for (n, got, c) in [("first", first, &c1), ("second", second, &c2)] {
        if got != records {
            failures.push(format!(
                "{at}: the {n} sum after both commits answered {got}, the records {records} \
                 (served {}, folded {}, from writes {}, by reading {})",
                count_of(c, SERVED),
                count_of(c, FOLDED),
                count_of(c, FROM_WRITES),
                count_of(c, BY_READING)
            ));
        }
    }
    Case {
        took_column,
        line,
        failures,
        commits,
        first: c1,
        second: c2,
    }
}

/// Every case of `arm`: the property indexed and not, in every lane. Prints
/// each case's line, then what the commits and the reads after them cost,
/// summed over the cases that served the sum from the column before the
/// commits, the property indexed and not apart.
fn in_every_lane(arm: Arm) {
    let mut took = 0;
    let mut failures = Vec::new();
    for indexed in [false, true] {
        let (mut taking, mut commits, mut first, mut second) = (0usize, Counters::new(), Counters::new(), Counters::new());
        for lane in LANES {
            let c = case(arm, indexed, lane);
            eprintln!("{}", c.line);
            if c.took_column {
                taking += 1;
                add(&mut commits, &c.commits);
                add(&mut first, &c.first);
                add(&mut second, &c.second);
            }
            failures.extend(c.failures);
        }
        took += taking;
        let of = if indexed { "indexed" } else { "not indexed" };
        eprintln!("cost {arm:?}, {of}, over the {taking} case(s) that served the sum from the column before the commits:");
        eprintln!("cost: the two commits: {}", cost_of(&commits));
        eprintln!("cost: the first read after them: {}", cost_of(&first));
        eprintln!("cost: the second read: {}", cost_of(&second));
    }
    eprintln!("{arm:?}: {took} of {} cases served the sum from the column before the commits", 2 * LANES.len());
    assert!(took > 0, "{arm:?}: no lane served the sum from the column, so this proves nothing");
    assert!(failures.is_empty(), "{arm:?}: {} failure(s):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn a_column_holds_the_later_commits_value_with_the_restamp_off() {
    in_every_lane(Arm {
        restamp: false,
        fold: true,
    });
}

#[test]
fn a_column_holds_the_later_commits_value_with_the_restamp_on_and_the_fold_off() {
    in_every_lane(Arm {
        restamp: true,
        fold: false,
    });
}

#[test]
fn a_column_holds_the_later_commits_value_with_the_restamp_and_the_fold_on() {
    in_every_lane(Arm {
        restamp: true,
        fold: true,
    });
}
