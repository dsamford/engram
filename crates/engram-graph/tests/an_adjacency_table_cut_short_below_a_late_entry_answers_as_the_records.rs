// Real threads: the commit the schedule holds in its window runs on a thread
// of its own, and the wide lane's executor runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! An adjacency table the maintenance pass repaired only part of the way,
//! across a commit that recorded its change late, answers as the records do
//! (ledger L-2550b).
//!
//! A commit's change-log entries are recorded once its rows are visible, and
//! an entry recorded after a later-stamped one is filed at the log's epoch,
//! its own stamp kept beside it (`ChangeLog::record`). The maintenance pass
//! repairs a stale table within a row budget (`Graph::refresh_stale_derived_within`):
//! past the budget it keeps the log's entries in the order of their LOG
//! stamps, whole stamps at a time, and publishes the table at the last one
//! kept, the cut (`Graph::adj_repair_change_set`). An entry filed above the
//! cut is left out though its own stamp is below it, so the table stands at
//! the cut without that commit's relationship.
//!
//! The schedule: the `:LINK` out-side table is built. W1 (stamp t1) makes a
//! relationship from node a1 and is held in its window
//! (`Graph::set_commit_window_hook_for_test`), its rows visible and its
//! entries not recorded. W2 (t2) makes one from a2 and records; the type's
//! epoch is t2, which a reader of the type reads then. W3 (t3) makes one
//! from a3 and records. W1 is released and records: own stamp t1, filed at
//! t3. The pass then repairs the table within one row: it keeps t2's entry,
//! a2's, and stands at t2.
//!
//! - The table at t2 may lack W1's relationship, stamped t1 and filed at t3:
//!   it must be marked partial, and a reader whose epoch is t2 must not take
//!   it as current (`snap.at >= epoch` alone would).
//! - A read of a1's row alone, from that table, stale as a whole: the change
//!   filter must not clear the node by its own stamp, t1, at or below the
//!   table's; it is noted at t3, the stamp its log filed it at, and the read
//!   goes to the log. The row must hold W1's relationship, read through the
//!   graph's own accessor and by a statement in every lane.
//!
//! Each read's road is checked from the counters that read alone moved
//! (`engram_observe::with_counters`); a read off its road, or a schedule
//! whose stamps or cut are not as written, fails the setup, never the
//! comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::Scope;
use std::time::Duration;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

type Counters = BTreeMap<String, u64>;

/// The `:Syn` nodes.
const SYNS: i64 = 64;
/// The corpus's `:LINK` relationships, `key` k to k + 1 for k below this.
const LINK_COUNT: i64 = 16;
/// The writers' relationships, by their ends' keys: none from a node the
/// corpus links from, and each from a node of its own.
const W1_LINK: (usize, usize) = (40, 41);
const W2_LINK: (usize, usize) = (50, 51);
const W3_LINK: (usize, usize) = (52, 53);

/// The pass's repair cut short to the log's first stamp.
const TRUNCATED: &str = "graph.adjacency repair truncated to a row budget";
/// A single node's row served from a table stale as a whole.
const SERVED_UNMOVED: [&str; 2] =
    ["graph.adjacency change filter cleared a node", "graph.adjacency stale table served an unmoved node"];
/// A table brought to the epoch by the read: a road that answers from the rows.
const BROUGHT_CURRENT: [&str; 3] =
    ["graph.adjacency tables repaired", "graph.adjacency tables built", "graph.adjacency tables reused"];
const TABLES_BUILT: &str = "graph.adjacency tables built";
/// The change filter sent a node to the log for a change filed late (ledger
/// L-2550b).
const SENT_TO_THE_LOG: &str = "graph.adjacency change filter sent a node to the log for a change filed late";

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

/// Put `g` in `lane`, every switch set either way.
fn lane_on(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    } else {
        g.set_exec(None);
        g.set_parallel_min_rows(256);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

/// A statement's rows and the counters its run moved.
fn rows(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows)
}

/// The integers of a statement's one-column rows, in its order.
fn ints(g: &Graph, src: &str) -> (Vec<i64>, Counters) {
    let (answer, c) = rows(g, src);
    let out = answer
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{src}: not one integer: {other:?}"),
        })
        .collect();
    (out, c)
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn any_of(c: &Counters, ks: &[&str]) -> u64 {
    ks.iter().map(|k| count_of(c, k)).sum()
}

/// The counters of `c` whose names begin with `graph.adjacency`, for a line.
fn moved(c: &Counters) -> BTreeMap<String, u64> {
    c.iter().filter(|(k, _)| k.starts_with("graph.adjacency")).map(|(k, v)| (k.clone(), *v)).collect()
}

/// `writes` in a transaction of the thread's own: committed, or rolled back
/// and refused.
fn in_txn(g: &Graph, writes: impl FnOnce() -> Result<(), GraphError>) -> Result<(), String> {
    g.begin_txn().map_err(|e| format!("begin: {e}"))?;
    if let Err(e) = writes() {
        g.rollback_txn();
        return Err(format!("write: {e}"));
    }
    g.commit_txn().map_err(|e| format!("commit: {e}"))
}

/// A setup failure where `what` did not commit.
fn ended(what: &str, r: Result<(), String>) -> Option<String> {
    r.err().map(|e| format!("setup: {what} did not commit: {e}"))
}

// ------------------------------------------------------- held commits --

/// What a held commit's window or its thread tells the test.
enum Event {
    InWindow(u64),
    Done(Result<(), String>),
}

/// How long a commit or the test waits for the other.
const WAIT: Duration = Duration::from_secs(300);

/// A commit begun on a thread of its own, held in its window where it
/// reached one.
struct Held {
    what: &'static str,
    /// Its stamp, as its window was told it: `None` where it ended without
    /// one.
    ts: Option<u64>,
    events: Receiver<Event>,
    release: Option<Sender<()>>,
    /// How it ended, once it has.
    ended: Option<Result<(), String>>,
}

impl Held {
    /// Release it where it is held, and wait for it to end: how it ended.
    fn release(&mut self) -> Result<(), String> {
        if let Some(r) = &self.ended {
            return r.clone();
        }
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        let r = match self.events.recv_timeout(WAIT) {
            Ok(Event::Done(r)) => r,
            Ok(Event::InWindow(_)) => panic!("{} opened a second window", self.what),
            Err(e) => panic!("{} did not end once released: {e}", self.what),
        };
        self.ended = Some(r.clone());
        r
    }
}

/// Begin `commit` on a thread of `s` with the commit-window hook armed for
/// it, and wait until it is held in its window, its rows visible and its
/// entries not recorded, or has ended. The hook is disarmed before this
/// returns, so no later commit is held by it.
fn hold<'scope, 'env: 'scope>(
    s: &'scope Scope<'scope, 'env>,
    g: &'env Graph,
    what: &'static str,
    commit: impl FnOnce(&Graph) -> Result<(), String> + Send + 'scope,
) -> Held {
    let (tell, events) = channel::<Event>();
    let (release, released) = channel::<()>();
    let done = tell.clone();
    let (tell, released) = (Mutex::new(tell), Mutex::new(released));
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, ts: u64| {
        let _ = tell.lock().unwrap_or_else(|e| e.into_inner()).send(Event::InWindow(ts));
        // Released, or the test gone: either way the commit goes on.
        let _ = released.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(WAIT);
    })));
    s.spawn(move || {
        let r = commit(g);
        let _ = done.send(Event::Done(r));
    });
    let mut held = Held {
        what,
        ts: None,
        events,
        release: Some(release),
        ended: None,
    };
    match held.events.recv_timeout(WAIT) {
        Ok(Event::InWindow(ts)) => held.ts = Some(ts),
        Ok(Event::Done(r)) => held.ended = Some(r),
        Err(e) => panic!("{what} neither reached its window nor ended: {e}"),
    }
    g.set_commit_window_hook_for_test(None);
    held
}

// ------------------------------------------------------------ the cut --

/// The corpus and what the schedule left.
struct Cut {
    g: Graph,
    link: u32,
    /// The node W1's relationship leaves.
    a1: u64,
    /// A node of the corpus no writer touched after the table was built.
    unmoved: u64,
    /// W1's relationship.
    w1: Option<u64>,
    /// Every relationship the store should hold of the type: the corpus's
    /// and the writers'.
    rels: Vec<u64>,
    /// W1's stamp, as its window was told it.
    t1: Option<u64>,
    /// The clock once W2 committed, and the type's epoch then.
    t2: u64,
    epoch_at_t2: u64,
    /// The clock once W3 committed.
    t3: u64,
    /// The table's stamp before the schedule and after the pass.
    built_at: Option<u64>,
    cut_at: Option<u64>,
    setup: Vec<String>,
}

impl Cut {
    fn line(&self) -> String {
        format!(
            "W1 stamped {:?}, W2 {} (the type's epoch then {}), W3 {}; the table built at {:?}, cut at {:?}, the \
             type's epoch now {}",
            self.t1,
            self.t2,
            self.epoch_at_t2,
            self.t3,
            self.built_at,
            self.cut_at,
            self.g.adjacency_epoch_for_test(&[self.link])
        )
    }

    /// The stamp the type's out-side table is published at.
    fn table_at(&self) -> Option<u64> {
        self.g.adj_table_parts_for_test(b'O', &Some(vec![self.link])).map(|p| p.at)
    }

    /// The relationships the type's out-side table holds in `node`'s row, as
    /// it is published.
    fn table_row(&self, node: u64) -> Option<BTreeSet<u64>> {
        let p = self.g.adj_table_parts_for_test(b'O', &Some(vec![self.link]))?;
        if let Some(row) = p.overlay.get(&node) {
            return Some(row.iter().map(|e| e.rel).collect());
        }
        let n = usize::try_from(node).expect("an id");
        let (Some(&lo), Some(&hi)) = (p.offsets.get(n), p.offsets.get(n + 1)) else {
            return Some(BTreeSet::new());
        };
        Some(p.entries[lo as usize..hi as usize].iter().map(|e| e.rel).collect())
    }

    /// The type's relationships out of `node` as the store holds them, each
    /// read from its record.
    fn records_out_of(&self, node: u64) -> BTreeSet<u64> {
        self.rels
            .iter()
            .copied()
            .filter(|&id| match self.g.rel(id).unwrap_or_else(|e| panic!("the relationship {id}: {e}")) {
                Some(r) => r.src == node && r.rel_type == "LINK",
                None => false,
            })
            .collect()
    }
}

/// Where a row answered stands apart from the records': `None` where it does
/// not.
fn apart(got: &BTreeSet<u64>, want: &BTreeSet<u64>) -> Option<String> {
    (got != want).then(|| {
        format!(
            "{} answered, the records {}; only in the answer {:?}, only in the records {:?}",
            got.len(),
            want.len(),
            got.difference(want).collect::<Vec<_>>(),
            want.difference(got).collect::<Vec<_>>()
        )
    })
}

/// Make `src -> dst` of the type in a transaction of its own, noting its id.
fn make_link(g: &Graph, made: &Mutex<Vec<u64>>, src: u64, dst: u64) -> Result<(), String> {
    in_txn(g, || {
        let r = g.create_rel(src, "LINK", dst, &BTreeMap::new())?;
        made.lock().expect("made").push(r);
        Ok(())
    })
}

/// The corpus, its table, and the schedule up to the pass's cut repair.
fn cut() -> Cut {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.begin_txn().expect("begin the corpus");
    rows(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Syn {{key: i}})", SYNS - 1));
    g.commit_txn().expect("commit the corpus's nodes");
    g.begin_txn().expect("begin the corpus's links");
    rows(&g, &format!("MATCH (a:Syn) WHERE a.key < {LINK_COUNT} MATCH (b:Syn {{key: a.key + 1}}) CREATE (a)-[:LINK]->(b)"));
    g.commit_txn().expect("commit the corpus's links");
    let (by_key, _) = rows(&g, "MATCH (s:Syn) RETURN s.key AS k, id(s) AS id ORDER BY k");
    let syns: Vec<u64> = by_key
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(_), Value::Int(id)] => *id as u64,
            other => panic!("a node's key and id: {other:?}"),
        })
        .collect();
    assert_eq!(syns.len(), SYNS as usize, "the corpus's nodes");
    let (links, _) = ints(&g, "MATCH ()-[r:LINK]->() RETURN id(r) AS id ORDER BY id");
    assert_eq!(links.len(), LINK_COUNT as usize, "the corpus's links");
    let link = g.type_token_peek("LINK").expect("the type's token");
    let mut setup = Vec::new();
    // A table for the type at its first asking, the partition being small:
    // built by a read of one node's row.
    g.set_degree_table_after(0);
    let (_, built) = engram_observe::with_counters(|| g.adjacent_slim(syns[0], Dir::Out, &Some(vec![link])));
    let built_at = g.adj_table_parts_for_test(b'O', &Some(vec![link])).map(|p| p.at);
    if count_of(&built, TABLES_BUILT) == 0 || built_at.is_none() {
        setup.push(format!(
            "setup: the type's out-side table was not built before the schedule ({built_at:?}); it moved {:?}",
            moved(&built)
        ));
    }
    let made: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    let (a1, b1) = (syns[W1_LINK.0], syns[W1_LINK.1]);
    let (a2, b2) = (syns[W2_LINK.0], syns[W2_LINK.1]);
    let (a3, b3) = (syns[W3_LINK.0], syns[W3_LINK.1]);
    let made_ref = &made;
    let (t1, w1, t2, epoch_at_t2, t3) = std::thread::scope(|s| {
        let mut first = hold(s, &g, "W1", move |g: &Graph| make_link(g, made_ref, a1, b1));
        let w1 = made.lock().expect("made").first().copied();
        setup.extend(ended("W2", make_link(&g, &made, a2, b2)));
        let t2 = g.now_ts();
        // What a reader of the type reads as its epoch now, W1's
        // relationship visible.
        let epoch_at_t2 = g.adjacency_epoch_for_test(&[link]);
        setup.extend(ended("W3", make_link(&g, &made, a3, b3)));
        let t3 = g.now_ts();
        setup.extend(ended("W1", first.release()));
        (first.ts, w1, t2, epoch_at_t2, t3)
    });
    // The pass within one row: the log's first stamp, W2's, and no more.
    let (_, pass) = engram_observe::with_counters(|| g.refresh_stale_derived_within(1, 0, &|| 0));
    let cut_at = g.adj_table_parts_for_test(b'O', &Some(vec![link])).map(|p| p.at);
    let rels: Vec<u64> = links.iter().map(|&id| id as u64).chain(made.lock().expect("made").iter().copied()).collect();
    let mut c = Cut {
        g,
        link,
        a1,
        unmoved: syns[0],
        w1,
        rels,
        t1,
        t2,
        epoch_at_t2,
        t3,
        built_at,
        cut_at,
        setup,
    };
    let ordered = matches!((c.built_at, c.t1), (Some(b), Some(t1)) if b < t1 && t1 < c.t2 && c.t2 < c.t3);
    if !ordered || c.epoch_at_t2 != c.t2 || c.w1.is_none() {
        let line = format!("setup: the stamps are not the schedule's: {}", c.line());
        c.setup.push(line);
    }
    if count_of(&pass, TRUNCATED) == 0 || c.cut_at != Some(c.t2) {
        let line = format!(
            "setup: the pass did not cut the table's repair short at W2's stamp: {}; it moved {:?}",
            c.line(),
            moved(&pass)
        );
        c.setup.push(line);
    }
    c
}

fn report(what: &str, setup: &[String], failures: &[String]) {
    eprintln!("{what}: {} setup failure(s), {} read(s) apart from the records", setup.len(), failures.len());
    for line in setup.iter().chain(failures).take(40) {
        eprintln!("  {line}");
    }
    assert!(setup.is_empty(), "{what}: the schedule did not run as written:\n{}", setup.join("\n"));
    assert!(
        failures.is_empty(),
        "{what}: {} read(s) apart from the records:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ---------------------------------------------------------------- tests --

#[test]
fn a_table_cut_short_below_a_late_entry_is_no_readers_current_table() {
    let c = cut();
    let mut setup = c.setup.clone();
    let mut failures = Vec::new();
    let want = c.records_out_of(c.a1);
    // At its cut the table may lack W1's relationship: it is marked partial,
    // and a reader whose epoch was read at W2's stamp, with W1's relationship
    // committed, does not take it as current.
    if c.table_row(c.a1).is_none() {
        failures.push(format!("the :LINK table is gone after the pass; {}", c.line()));
    }
    if c.g.adj_table_partial_for_test(b'O', &Some(vec![c.link])) != Some(true) {
        failures.push(format!("the :LINK table the pass cut short is not marked partial; {}", c.line()));
    }
    if c.g.adj_table_current_at_for_test(b'O', &Some(vec![c.link]), c.epoch_at_t2) != Some(false) {
        failures.push(format!(
            "a reader whose epoch {} was read at W2's stamp, with W1's relationship committed, takes the table cut \
             short below it as current: a1's row there {:?}, the records {want:?}; {}",
            c.epoch_at_t2,
            c.table_row(c.a1),
            c.line()
        ));
    }
    // A reader of the type's population at its epoch now brings the table to
    // it: the exposure lasts until the next repair.
    let (_, counters) = rows(&c.g, "MATCH (a)-[r:LINK]->(b) RETURN sum(a.key) AS s, count(r) AS n");
    let now = c.g.adjacency_epoch_for_test(&[c.link]);
    if c.table_at().is_none_or(|at| at < now) {
        setup.push(format!(
            "setup: the read of the population did not bring the table to the type's epoch {now} (at {:?}); it \
             moved {:?}",
            c.table_at(),
            moved(&counters)
        ));
    } else if let Some(apart) = c.table_row(c.a1).and_then(|got| apart(&got, &want)) {
        failures.push(format!(
            "the :LINK table brought to the type's epoch (at {:?}): a1's row {apart}; {}",
            c.table_at(),
            c.line()
        ));
    }
    report("the :LINK table cut short", &setup, &failures);
}

#[test]
fn a_single_node_read_of_a_table_cut_short_below_a_late_entry_answers_as_the_records() {
    let c = cut();
    let g = &c.g;
    let mut setup = c.setup.clone();
    let mut failures = Vec::new();
    let want = c.records_out_of(c.a1);
    // Reads 1 and 2: a1's row alone, through the graph's accessor. Read 1
    // meets the table stale as a whole: its single-node road either serves
    // the row as the table stands, the node cleared by the change filter, or
    // is sent to the log for a change filed late (ledger L-2550b); read 2
    // reads what read 1 left.
    for k in 1..=2 {
        let (got, counters) = engram_observe::with_counters(|| g.adjacent_slim(c.a1, Dir::Out, &Some(vec![c.link])));
        let got: BTreeSet<u64> = got.iter().map(|e| e.rel).collect();
        let served_stale = any_of(&counters, &SERVED_UNMOVED) > 0 && any_of(&counters, &BROUGHT_CURRENT) == 0;
        let sent_to_the_log = count_of(&counters, SENT_TO_THE_LOG) > 0;
        if k == 1 && !served_stale && !sent_to_the_log {
            setup.push(format!(
                "setup: read 1 of a1's row did not take the single-node road of a table stale as a whole; it moved \
                 {:?}; {}",
                moved(&counters),
                c.line()
            ));
        }
        if let Some(apart) = apart(&got, &want) {
            failures.push(format!(
                "a1's :LINK row, read {k} from the table at {:?}: {apart}; {}",
                c.table_at(),
                c.line()
            ));
        }
    }
    // Every lane, by a statement: each lane's road is reported, and a lane
    // that brings the table to the epoch leaves the next lanes nothing to
    // miss.
    let src = format!("MATCH (a)-[r:LINK]->(b) WHERE id(a) = {} RETURN id(r) AS id ORDER BY id", c.a1);
    for lane in LANES {
        lane_on(g, lane);
        let (got, counters) = ints(g, &src);
        let got: BTreeSet<u64> = got.into_iter().map(|id| id as u64).collect();
        if let Some(apart) = apart(&got, &want) {
            failures.push(format!(
                "{lane:?}: a1's :LINK relationships by a statement, the table at {:?}: {apart}; it moved {:?}; {}",
                c.table_at(),
                moved(&counters),
                c.line()
            ));
        }
    }
    report("a single node's row of the :LINK table cut short", &setup, &failures);
}

#[test]
fn an_unmoved_node_of_a_table_cut_short_is_still_served_without_the_log() {
    // The filter noted at the filing stamp costs a node no writer touched
    // nothing: its row is served from the table as it stands, cleared by the
    // filter, with no read of the log and no repair (ledger L-2550b).
    let c = cut();
    let g = &c.g;
    let mut setup = c.setup.clone();
    let mut failures = Vec::new();
    let want = c.records_out_of(c.unmoved);
    if want.is_empty() {
        setup.push(format!("setup: the unmoved node has no relationship to read; {}", c.line()));
    }
    let (got, counters) = engram_observe::with_counters(|| g.adjacent_slim(c.unmoved, Dir::Out, &Some(vec![c.link])));
    let got: BTreeSet<u64> = got.iter().map(|e| e.rel).collect();
    if count_of(&counters, "graph.adjacency change filter cleared a node") == 0
        || count_of(&counters, SENT_TO_THE_LOG) > 0
        || any_of(&counters, &BROUGHT_CURRENT) > 0
    {
        failures.push(format!(
            "the unmoved node's row was not served by the filter from the table as it stands: it moved {:?}; {}",
            moved(&counters),
            c.line()
        ));
    }
    if let Some(apart) = apart(&got, &want) {
        failures.push(format!("the unmoved node's :LINK row: {apart}; {}", c.line()));
    }
    report("an unmoved node of the :LINK table cut short", &setup, &failures);
}

#[test]
fn a_whole_repair_replaces_the_table_cut_short_at_its_own_stamp() {
    // A writer H registered at the clock W2 left, and held in its window
    // throughout, clamps the pass's publish and every repair's to W2's stamp:
    // the pass's table cut short stands there, and a reader's whole repair
    // lands at the same stamp. The whole table must replace the cut one
    // (ledger L-2550b); once H ends, one repair brings it to the epoch and
    // the next read takes it as it stands.
    //
    // H writes `key`, a name the corpus holds: a name its commit minted would
    // be three dictionary writes before its fence, each moving the clock, and
    // H would register above W2's stamp and clamp nothing to it. The value is
    // one the node does not hold, or H would have nothing to commit and open no
    // window; no row of the type leaves from the node. H's commit is
    // stamped next after W2's, which says its fence registered at the clock
    // W2 left.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.begin_txn().expect("begin the corpus");
    rows(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Syn {{key: i}})", SYNS - 1));
    g.commit_txn().expect("commit the corpus's nodes");
    g.begin_txn().expect("begin the corpus's links");
    rows(&g, &format!("MATCH (a:Syn) WHERE a.key < {LINK_COUNT} MATCH (b:Syn {{key: a.key + 1}}) CREATE (a)-[:LINK]->(b)"));
    g.commit_txn().expect("commit the corpus's links");
    let (by_key, _) = rows(&g, "MATCH (s:Syn) RETURN s.key AS k, id(s) AS id ORDER BY k");
    let syns: Vec<u64> = by_key
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(_), Value::Int(id)] => *id as u64,
            other => panic!("a node's key and id: {other:?}"),
        })
        .collect();
    let link = g.type_token_peek("LINK").expect("the type's token");
    let types = Some(vec![link]);
    g.set_degree_table_after(0);
    let _ = g.adjacent_slim(syns[0], Dir::Out, &types);
    let mut setup = Vec::new();
    let mut failures = Vec::new();
    let made: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    let (a1, b1) = (syns[W1_LINK.0], syns[W1_LINK.1]);
    let (a2, b2) = (syns[W2_LINK.0], syns[W2_LINK.1]);
    let (a3, b3) = (syns[W3_LINK.0], syns[W3_LINK.1]);
    let held_node = syns[SYNS as usize - 1];
    let made_ref = &made;
    let population = "MATCH (a)-[r:LINK]->(b) RETURN sum(a.key) AS s, count(r) AS n";
    std::thread::scope(|s| {
        let mut first = hold(s, &g, "W1", move |g: &Graph| make_link(g, made_ref, a1, b1));
        setup.extend(ended("W2", make_link(&g, &made, a2, b2)));
        let t2 = g.now_ts();
        let mut holder = hold(s, &g, "H", move |g: &Graph| {
            in_txn(g, || g.set_prop(true, held_node, "key", &Value::Int(SYNS)))
        });
        if holder.ts != Some(t2 + 1) {
            setup.push(format!(
                "setup: H was not held in its window stamped next after W2's {t2}: its stamp {:?}, ended {:?}",
                holder.ts, holder.ended
            ));
        }
        setup.extend(ended("W3", make_link(&g, &made, a3, b3)));
        setup.extend(ended("W1", first.release()));
        let (_, pass) = engram_observe::with_counters(|| g.refresh_stale_derived_within(1, 0, &|| 0));
        let at = || g.adj_table_parts_for_test(b'O', &types).map(|p| p.at);
        if count_of(&pass, TRUNCATED) == 0
            || at() != Some(t2)
            || g.adj_table_partial_for_test(b'O', &types) != Some(true)
        {
            setup.push(format!(
                "setup: the pass did not leave a table cut short at W2's stamp {t2} with H held (at {:?}); it moved {:?}",
                at(),
                moved(&pass)
            ));
        }
        // A whole repair by a reader, clamped by H to W2's stamp.
        let (_, read) = rows(&g, population);
        if count_of(&read, "graph.adjacency tables repaired") == 0 {
            setup.push(format!("setup: the population's read did not repair the table; it moved {:?}", moved(&read)));
        }
        if at() != Some(t2) || g.adj_table_partial_for_test(b'O', &types) != Some(false) {
            failures.push(format!(
                "the whole repair at W2's stamp {t2} did not replace the table cut short there: the table at {:?}, \
                 partial {:?}; it moved {:?}",
                at(),
                g.adj_table_partial_for_test(b'O', &types),
                moved(&read)
            ));
        }
        // A second repair of the same table in the same read, at the same
        // stamp, loses its publish to the first, whole to whole: no failure.
        // The whole repair losing to the cut one is the table above, still
        // partial.
        setup.extend(ended("H", holder.release()));
    });
    // H ended: one repair brings the table to the epoch, and the next read
    // takes it as it stands.
    let (_, once) = rows(&g, population);
    let (_, next) = rows(&g, population);
    if count_of(&once, "graph.adjacency tables repaired") == 0 && count_of(&once, "graph.adjacency tables reused") == 0 {
        failures.push(format!("the read after H ended neither repaired nor reused the table; it moved {:?}", moved(&once)));
    }
    if count_of(&next, "graph.adjacency tables repaired") > 0 {
        failures.push(format!("the next read repaired the table again; it moved {:?}", moved(&next)));
    }
    report("a whole repair over the table cut short", &setup, &failures);
}
