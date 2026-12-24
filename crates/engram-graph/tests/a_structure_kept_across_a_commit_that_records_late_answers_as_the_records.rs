// Real threads: the commits each schedule holds in their windows run on
// threads of their own, and the wide lane's executor runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A commit that records its changes after a later-stamped commit of its
//! graph, while another writer is still in flight, leaves no derived
//! structure answering apart from the records (ledger L-2550).
//!
//! A commit's change-log entries are recorded once its rows are visible, and
//! an entry recorded after a later-stamped one is filed at the log's epoch,
//! its own stamp kept beside it (`ChangeLog::record`). A catch-up publishes
//! at the log's epoch clamped below every writer in flight (`Graph::fenced`),
//! which can stand below an entry the catch-up has just applied. Three
//! structures, each driven through the schedule that would leave it apart
//! from the records:
//!
//! - the label's membership (`Graph::members`), caught up from the label's
//!   log;
//! - the label's trigram index over `text`, caught up from the property's
//!   log;
//! - the `:LINK` relationship population, built from the type's adjacency
//!   table and kept at the type's adjacency epoch.
//!
//! The membership's schedule and the trigram index's: W1 (stamp t1) writes
//! node n and is held in its window (`Graph::set_commit_window_hook_for_test`),
//! its rows visible and its entries not recorded. W2 (t2) writes n again and
//! records. The fence holder, a commit of a write no structure here reads,
//! registers as a writer in flight at the clock t2 (`Graph::commit_fence`)
//! and is held in its window. W3 (t3) writes another node of the structure
//! and records, so the log's epoch is t3. W1 is released and records: its
//! own stamp t1, filed at t3. Read 1 catches up across all three and
//! publishes below the epoch, fenced by the holder; read 2 catches up from
//! there, the holder still in flight; the holder is released; read 3 catches
//! up again, and read 4 reads what read 3 left.
//!
//! The population's schedule: W0 makes a `:LINK` relationship and records,
//! so the next read builds the type's table and the population from it; W1
//! makes another and is held; W2 makes a third and records, so the type's
//! epoch is t2; a read with W1 held builds the population from the type's
//! table, repaired from the log without W1's rows; W1 records, and the
//! epoch stays t2. Read 1 and read 2 come after it.
//!
//! The trigram index's corpus holds a label past the size under which a
//! seek probes no index (`PROPERTY_SEEK_MIN_LABEL`, 512 nodes).
//!
//! Each read after W1 has recorded is judged against the records, each node
//! and relationship read from the store, and so is every lane's read after
//! the schedule. Each numbered read's road is checked from the counters that
//! read alone moved (`engram_observe::with_counters`): the trigram index
//! caught up at reads 1 to 3 and answered as it stood at read 4, never
//! built; the population answered by the hop aggregate, from the one kept or
//! from the type's table, never walked. A read off its road fails the setup,
//! never the comparison. The graph's defaults throughout otherwise: the
//! re-stamp is off, so no cached column is noted at a step.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::Scope;
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

type Counters = BTreeMap<String, u64>;

/// One commit's writes, made in its transaction.
type Write<'a> = &'a (dyn Fn(&Graph) -> Result<(), GraphError> + Sync);

/// The `:Syn` nodes, of `key` 0 up, each of `text` `plain<key>`.
const SYNS: i64 = 64;
/// The `:Syn` nodes of the trigram index's corpus: a seek probes an index
/// only for a label of 512 nodes or more, and the `:Mark` keys stay above
/// them.
const TEXT_SYNS: i64 = 960;
/// The `:Mark` nodes, of `key` from [`MARK_KEY`], none of them `:Syn`.
const MARKS: i64 = 4;
const MARK_KEY: i64 = 1_000;
/// The corpus's `:LINK` relationships: `:Syn` `i` to `i + 1` for each `i`
/// below this, of `v` `i`.
const LINK_COUNT: i64 = 16;

/// The `:Syn` node W1 and W2 both write: its label, or its `text`.
const N_KEY: usize = 7;
/// The `:Syn` node whose `text` W3 writes.
const M_KEY: usize = 9;
/// The `:Mark` node W3 gives the label `:Syn`.
const JOINS: usize = 0;
/// The `:Mark` node whose `v` the fence holder writes.
const HOLDS: usize = 1;
/// The ends, by `key`, of the relationships the population's W0, W1 and W2
/// make, and their `v`.
const W0_LINK: (usize, usize, i64) = (30, 31, 300);
const W1_LINK: (usize, usize, i64) = (40, 41, 500);
const W2_LINK: (usize, usize, i64) = (50, 51, 600);

/// The texts the trigram index's W1, W2 and W3 write, and what a read
/// looks for in each.
const W1_TEXT: &str = "one alpha";
const W2_TEXT: &str = "two beta";
const W3_TEXT: &str = "three gamma";
const FRAGMENTS: [&str; 3] = ["alpha", "beta", "gamma"];
/// What W2 wrote and W1's replaced value lacks: the read each step makes.
const W2_FRAGMENT: &str = "beta";

/// A catch-up's publish clamped below a writer in flight.
const FENCED: &str = "graph.publish stamp fenced below an in-flight writer";
const MEMBERS_CAUGHT_UP: &str = "graph.membership snapshots caught up";
/// A read that went through the label's trigram index: one of these moves,
/// whichever lane it took.
const TRIGRAM_PROBED: [&str; 3] = [
    "interp.seed probed a trigram index",
    "interp.seed sought a trigram index",
    "interp.columnar seek probed a declared trigram index",
];
/// A read that found the label's trigram index at a stamp it answers from as
/// it stands.
const TRIGRAM_AS_IT_STOOD: [&str; 2] = ["graph.trigram index cache hit", "graph.trigram index still current"];
/// A read that built the label's trigram index, or took one built for it: a
/// road that reads the store and catches nothing up.
const TRIGRAM_BUILT: [&str; 3] = [
    "graph.trigram index built",
    "graph.trigram index built by another worker",
    "graph.a view of a transaction's snapshot took a trigram index from its graph",
];
const POP_BUILT: &str = "graph.relationship populations built";
const POP_FROM_TABLE: &str = "graph.relationship population read from its types' adjacency table";
/// A population read from the type's rows, not from its table.
const POP_WALKED: &str = "graph.relationship population adjacency rows walked";
const POP_NO_TABLE: &str = "graph.relationship population took no table: a node id is past the tables' bound";
/// The recogniser whose answer comes only from the type's population
/// (`Graph::rel_members`): it declines where there is none.
const HOP_AGGREGATE: &str = "interp.recogniser claimed: a columnar hop aggregate";
const TABLE_REPAIRED: &str = "graph.adjacency tables repaired";
const TABLES_BUILT: &str = "graph.adjacency tables built";

const MEMBERS_READ: &str = "MATCH (s:Syn) RETURN s.key AS k ORDER BY k";
/// The population's road: an aggregate over the type's relationships, with
/// a sum beside the count so that the count store does not answer it.
const LINKS_READ: &str = "MATCH (a)-[r:LINK]->(b) RETURN sum(a.key) AS s, count(r) AS n";
const VALUES_READ: &str = "MATCH ()-[r:LINK]->() RETURN sum(r.v) AS v";

/// What each read of the membership's and the trigram index's schedules
/// follows.
const WHEN: [&str; 4] = [
    "the first catch-up after W1 recorded, the fence holder in flight",
    "the second catch-up, the fence holder in flight",
    "the first catch-up after the fence holder recorded",
    "after read 3",
];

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

/// Put `g` in `lane`, every switch set either way, so that lanes can follow
/// one another on one graph.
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

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e}"));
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
            [Value::Null] => 0,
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

/// The counters of `c` whose names begin with one of `prefixes`, for a
/// failure's line.
fn moved(c: &Counters, prefixes: &[&str]) -> BTreeMap<String, u64> {
    c.iter()
        .filter(|(k, _)| prefixes.iter().any(|p| k.starts_with(p)))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

/// The road one read of the trigram index took, from the counters that read
/// alone moved: how many of its probes answered from the index caught up,
/// how many from the index as it stood, and how many builds it made or took.
/// Every road out of `Graph::ensure_trigram_index_scoped` counts itself but
/// the catch-up, so the catch-ups are the probes the others leave; a probe
/// whose query declined counts in none, so that is a floor.
fn trigram_road(c: &Counters) -> (u64, u64, u64) {
    let (stood, built) = (any_of(c, &TRIGRAM_AS_IT_STOOD), any_of(c, &TRIGRAM_BUILT));
    (count_of(c, TRIGRAM_PROBED[0]).saturating_sub(stood + built), stood, built)
}

/// Where one read of the population did not take the population's road,
/// from the counters that read alone moved: the hop aggregate answered it,
/// from no walk of the type's rows, and a population it built came from the
/// type's table. `built`: whether it must have built one (`Some(true)`),
/// must have answered from the one kept (`Some(false)`), or either.
fn off_the_population_road(c: &Counters, built: Option<bool>) -> Option<String> {
    let made = count_of(c, POP_BUILT) > 0;
    let on = count_of(c, HOP_AGGREGATE) > 0
        && count_of(c, POP_WALKED) == 0
        && count_of(c, POP_NO_TABLE) == 0
        && (!made || count_of(c, POP_FROM_TABLE) > 0)
        && built.is_none_or(|b| b == made);
    (!on).then(|| format!("{:?}", moved(c, &["graph.relationship population", "graph.adjacency", "interp.recogniser"])))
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

fn syn() -> [String; 1] {
    ["Syn".to_string()]
}

/// The corpus: [`SYNS`] `:Syn` nodes (the trigram index's, [`TEXT_SYNS`]),
/// [`MARKS`] `:Mark` nodes and [`LINK_COUNT`] `:LINK` relationships, with each
/// node's id and `key`.
struct Corpus {
    g: Graph,
    /// The `:Syn` nodes' ids, by `key`.
    syns: Vec<u64>,
    /// The `:Mark` nodes' ids, by `key` less [`MARK_KEY`].
    marks: Vec<u64>,
    /// The corpus's `:LINK` relationships' ids.
    links: Vec<u64>,
    /// Each node's `key`, by id.
    keys: BTreeMap<u64, i64>,
}

impl Corpus {
    fn nodes(&self) -> Vec<u64> {
        self.syns.iter().chain(&self.marks).copied().collect()
    }

    /// The records of every node and of the corpus's relationships and
    /// `made`.
    fn records(&self, made: &[u64]) -> Records {
        let rels: Vec<u64> = self.links.iter().chain(made).copied().collect();
        records(&self.g, &self.nodes(), &rels)
    }

    /// The label's membership as `Graph::members` answers it, as the
    /// members' keys ascending (an id the corpus does not hold as `-1`),
    /// and the counters the read moved.
    fn member_keys(&self) -> (Vec<i64>, Counters) {
        let (ids, c) =
            engram_observe::with_counters(|| self.g.members_ids(Some("Syn")).expect("the label's membership"));
        let mut keys: Vec<i64> = ids.iter().map(|id| self.keys.get(id).copied().unwrap_or(-1)).collect();
        keys.sort_unstable();
        (keys, c)
    }

    /// The stamp the label's membership is published at.
    fn members_at(&self) -> Option<u64> {
        self.g.members_snapshot_for_test("Syn").map(|(at, _)| at)
    }
}

fn ids_by_key(g: &Graph, src: &str, n: i64) -> Vec<u64> {
    let (by_key, _) = rows(g, src);
    let ids: Vec<u64> = by_key
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(_), Value::Int(id)] => *id as u64,
            other => panic!("a node's key and id: {other:?}"),
        })
        .collect();
    assert_eq!(ids.len(), n as usize, "{src}");
    ids
}

fn corpus() -> Corpus {
    corpus_of(SYNS)
}

/// The corpus, of `n_syns` `:Syn` nodes.
fn corpus_of(n_syns: i64) -> Corpus {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.begin_txn().expect("begin the corpus");
    rows(
        &g,
        &format!("UNWIND range(0, {}) AS i CREATE (:Syn {{key: i, text: 'plain' + toString(i)}})", n_syns - 1),
    );
    rows(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Mark {{key: {MARK_KEY} + i, v: 0}})", MARKS - 1));
    g.commit_txn().expect("commit the corpus's nodes");
    g.begin_txn().expect("begin the corpus's links");
    rows(
        &g,
        &format!(
            "MATCH (a:Syn) WHERE a.key < {LINK_COUNT} MATCH (b:Syn {{key: a.key + 1}}) CREATE (a)-[:LINK {{v: a.key}}]->(b)"
        ),
    );
    g.commit_txn().expect("commit the corpus's links");
    let syns = ids_by_key(&g, "MATCH (s:Syn) RETURN s.key AS k, id(s) AS id ORDER BY k", n_syns);
    let marks = ids_by_key(&g, "MATCH (m:Mark) RETURN m.key AS k, id(m) AS id ORDER BY k", MARKS);
    let (links, _) = ints(&g, "MATCH ()-[r:LINK]->() RETURN id(r) AS id ORDER BY id");
    let links: Vec<u64> = links.into_iter().map(|id| id as u64).collect();
    assert_eq!(links.len(), LINK_COUNT as usize, "the corpus's links");
    let mut keys = BTreeMap::new();
    for (k, &id) in syns.iter().enumerate() {
        keys.insert(id, k as i64);
    }
    for (k, &id) in marks.iter().enumerate() {
        keys.insert(id, MARK_KEY + k as i64);
    }
    Corpus {
        g,
        syns,
        marks,
        links,
        keys,
    }
}

/// The nodes and relationships as the store holds them now, each read from
/// its record; the ones gone left out.
#[derive(Debug, Default)]
struct Records {
    /// Each node's labels and properties.
    nodes: BTreeMap<u64, (BTreeSet<String>, BTreeMap<String, Value>)>,
    /// Each relationship's type, properties and source node.
    rels: BTreeMap<u64, (String, BTreeMap<String, Value>, u64)>,
}

fn records(g: &Graph, nodes: &[u64], rels: &[u64]) -> Records {
    let mut out = Records::default();
    for &id in nodes {
        match g.node(id).unwrap_or_else(|e| panic!("the record of {id}: {e}")) {
            Some(Value::Node { labels, props, .. }) => {
                out.nodes.insert(id, (labels.into_iter().collect(), props));
            }
            Some(other) => panic!("the record of {id}: {other:?}"),
            None => {}
        }
    }
    for &id in rels {
        if let Some(r) = g.rel(id).unwrap_or_else(|e| panic!("the relationship {id}: {e}")) {
            out.rels.insert(id, (r.rel_type, r.props, r.src));
        }
    }
    out
}

fn int_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        _ => 0,
    }
}

impl Records {
    /// The keys of the `:Syn` nodes `keep` takes by their properties,
    /// ascending.
    fn syn_keys_where(&self, keep: impl Fn(&BTreeMap<String, Value>) -> bool) -> Vec<i64> {
        let mut out: Vec<i64> = self
            .nodes
            .values()
            .filter(|(labels, props)| labels.contains("Syn") && keep(props))
            .map(|(_, props)| int_of(props.get("key")))
            .collect();
        out.sort_unstable();
        out
    }

    /// The keys of the `:Syn` nodes.
    fn members(&self) -> Vec<i64> {
        self.syn_keys_where(|_| true)
    }

    /// The keys of the `:Syn` nodes whose `text` holds `fragment`.
    fn found(&self, fragment: &str) -> Vec<i64> {
        self.syn_keys_where(|props| matches!(props.get("text"), Some(Value::Str(s)) if s.contains(fragment)))
    }

    /// The `:LINK` relationships: how many, the sum of their sources' keys,
    /// and the sum of their `v`.
    fn links(&self) -> (i64, i64, i64) {
        let of: Vec<(i64, i64)> = self
            .rels
            .values()
            .filter(|(t, _, _)| t == "LINK")
            .map(|(_, props, src)| {
                let key = self.nodes.get(src).map_or(0, |(_, p)| int_of(p.get("key")));
                (key, int_of(props.get("v")))
            })
            .collect();
        (of.len() as i64, of.iter().map(|(k, _)| k).sum(), of.iter().map(|(_, v)| v).sum())
    }
}

/// Where an answer of keys stands apart from the records': `None` where it
/// does not.
fn apart(got: &[i64], want: &[i64]) -> Option<String> {
    if got == want {
        return None;
    }
    let (g, w): (BTreeSet<i64>, BTreeSet<i64>) = (got.iter().copied().collect(), want.iter().copied().collect());
    Some(format!(
        "{} answered, the records {}; only in the answer {:?}, only in the records {:?}",
        got.len(),
        want.len(),
        g.difference(&w).collect::<Vec<_>>(),
        w.difference(&g).collect::<Vec<_>>()
    ))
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
/// returns, so no later commit is held by it. A `Held` dropped unreleased
/// lets its commit go on.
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

/// The stamps of the membership's and the trigram index's schedules.
#[derive(Clone, Copy, Debug, Default)]
struct Stamps {
    /// W1's, as its window was told it.
    w1: Option<u64>,
    /// The clock once W2 committed: W2's stamp.
    w2: u64,
    /// The clock as the fence holder began, where it registered.
    fence: u64,
    /// The fence holder's, as its window was told it.
    holder: Option<u64>,
    /// The clock once W3 committed: W3's stamp, the log's epoch.
    w3: u64,
}

impl Stamps {
    fn line(&self) -> String {
        format!(
            "W1 stamped {:?}, W2 {}, the fence holder registered at the clock {} and stamped {:?}, W3 {}",
            self.w1, self.w2, self.fence, self.holder, self.w3
        )
    }

    /// The setup's failure where the stamps are not in the schedule's order.
    fn out_of_order(&self) -> Option<String> {
        let ordered = match (self.w1, self.holder) {
            (Some(t1), Some(tv)) => t1 < self.w2 && self.w2 <= self.fence && self.fence < tv && tv < self.w3,
            _ => false,
        };
        (!ordered).then(|| format!("setup: the stamps are not the schedule's: {}", self.line()))
    }
}

/// The schedule of the membership and the trigram index: W1 held, W2
/// recorded, the fence holder held, W3 recorded, W1 released, reads 1 and 2,
/// the holder released, reads 3 and 4. `w1`, `w2` and `w3` are each
/// commit's writes; `read` reads the structure at each of the four, given
/// the read's number, 1 up, and the stamps. Answers the stamps and the
/// setup's failures.
fn schedule(
    c: &Corpus,
    w1: Write<'_>,
    w2: Write<'_>,
    w3: Write<'_>,
    mut read: impl FnMut(usize, &Stamps),
) -> (Stamps, Vec<String>) {
    let g = &c.g;
    let holds = c.marks[HOLDS];
    let mut st = Stamps::default();
    let mut setup = Vec::new();
    std::thread::scope(|s| {
        let mut first = hold(s, g, "W1", move |g: &Graph| in_txn(g, || w1(g)));
        st.w1 = first.ts;
        setup.extend(ended("W2", in_txn(g, || w2(g))));
        st.w2 = g.now_ts();
        st.fence = g.now_ts();
        let mut holder = hold(s, g, "the fence holder", move |g: &Graph| {
            in_txn(g, || g.set_prop(true, holds, "v", &Value::Int(1)))
        });
        st.holder = holder.ts;
        setup.extend(ended("W3", in_txn(g, || w3(g))));
        st.w3 = g.now_ts();
        setup.extend(ended("W1", first.release()));
        setup.extend(st.out_of_order());
        for k in 1..=4 {
            if k == 3 {
                setup.extend(ended("the fence holder", holder.release()));
            }
            read(k, &st);
        }
    });
    (st, setup)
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
fn a_membership_caught_up_twice_behind_a_writer_in_flight_keeps_the_member_a_later_commit_gave_back() {
    let c = corpus();
    let g = &c.g;
    let (n, joins) = (c.syns[N_KEY], c.marks[JOINS]);
    // Built before the schedule, so that it catches up across it.
    let (built, _) = c.member_keys();
    assert_eq!(built, c.records(&[]).members(), "the membership before the schedule");
    let built_at = c.members_at();
    let mut failures = Vec::new();
    let mut fenced = Vec::new();
    let (st, mut setup) = schedule(
        &c,
        &move |g: &Graph| g.remove_labels(n, &syn()),
        &move |g: &Graph| g.add_labels(n, &syn()),
        &move |g: &Graph| g.add_labels(joins, &syn()),
        |k, st| {
            let (keys, counters) = c.member_keys();
            let at = c.members_at();
            if k == 1 {
                let below = at.is_some_and(|at| at < st.w3);
                if count_of(&counters, MEMBERS_CAUGHT_UP) == 0 || count_of(&counters, FENCED) == 0 || !below {
                    fenced.push(format!(
                        "setup: read 1 did not catch the membership up and publish it below the label's epoch {}, \
                         fenced by the holder: its snapshot at {at:?}; it moved {:?}",
                        st.w3,
                        moved(&counters, &["graph.membership", "graph.publish"])
                    ));
                }
            }
            if let Some(apart) = apart(&keys, &c.records(&[]).members()) {
                failures.push(format!(
                    "the label's membership, read {k} ({}): {apart}; its snapshot at {at:?}, built at {built_at:?}; {}",
                    WHEN[k - 1],
                    st.line()
                ));
            }
        },
    );
    setup.extend(fenced);
    let want = c.records(&[]).members();
    let at = c.members_at();
    for lane in LANES {
        lane_on(g, lane);
        let (keys, _) = ints(g, MEMBERS_READ);
        if let Some(apart) = apart(&keys, &want) {
            failures.push(format!(
                "{lane:?}: the label's membership, read by a statement after the schedule: {apart}; its snapshot \
                 at {at:?}; {}",
                st.line()
            ));
        }
    }
    report("the label's membership", &setup, &failures);
}

#[test]
fn a_trigram_index_caught_up_twice_behind_a_writer_in_flight_keeps_the_text_a_later_commit_wrote() {
    let c = corpus_of(TEXT_SYNS);
    let g = &c.g;
    ddl(g, "CREATE TEXT INDEX syn_text FOR (s:Syn) ON (s.text)");
    let (n, m) = (c.syns[N_KEY], c.syns[M_KEY]);
    let found = |fragment: &str| {
        ints(g, &format!("MATCH (s:Syn) WHERE s.text CONTAINS '{fragment}' RETURN s.key AS k ORDER BY k"))
    };
    // Built before the schedule, so that it catches up across it.
    let mut setup = Vec::new();
    let recs = c.records(&[]);
    for f in FRAGMENTS {
        let (keys, counters) = found(f);
        assert_eq!(keys, recs.found(f), "'{f}' before the schedule");
        if any_of(&counters, &TRIGRAM_PROBED) == 0 {
            setup.push(format!(
                "setup: the read of '{f}' before the schedule did not probe the trigram index; it moved {:?}",
                moved(&counters, &["graph.trigram", "interp.seed", "interp.columnar seek", "interp.recogniser"])
            ));
        }
    }
    let mut failures = Vec::new();
    let mut fenced = Vec::new();
    let (st, schedule_setup) = schedule(
        &c,
        &move |g: &Graph| g.set_prop(true, n, "text", &Value::Str(W1_TEXT.into())),
        &move |g: &Graph| g.set_prop(true, n, "text", &Value::Str(W2_TEXT.into())),
        &move |g: &Graph| g.set_prop(true, m, "text", &Value::Str(W3_TEXT.into())),
        |k, st| {
            let (keys, counters) = found(W2_FRAGMENT);
            if any_of(&counters, &TRIGRAM_PROBED) == 0 {
                fenced.push(format!("setup: read {k} did not probe the trigram index"));
            }
            // Reads 1 to 3 catch the index up, read 1 and read 2 from below
            // the epoch, read 3 to it; read 4 answers from what read 3 left.
            // None builds it, which would answer from the store.
            let (caught_up, stood, built) = trigram_road(&counters);
            let wanted = if k <= 3 { caught_up } else { stood };
            if built > 0 || wanted == 0 {
                fenced.push(format!(
                    "setup: read {k} did not {} the trigram index: {caught_up} probe(s) caught up, {stood} \
                     answered from it as it stood, {built} build(s); it moved {:?}",
                    if k <= 3 { "catch up" } else { "answer from what read 3 left of" },
                    moved(&counters, &["graph.trigram", "interp.seed", "interp.columnar seek"])
                ));
            }
            if k == 1 && count_of(&counters, FENCED) == 0 {
                fenced.push(format!(
                    "setup: read 1's catch-up was not fenced below the property's epoch {} by the holder; it moved \
                     {:?}",
                    st.w3,
                    moved(&counters, &["graph.trigram", "graph.publish", "interp.seed"])
                ));
            }
            if let Some(apart) = apart(&keys, &c.records(&[]).found(W2_FRAGMENT)) {
                failures.push(format!(
                    "the trigram index over Syn.text, read {k} ({}): '{W2_FRAGMENT}', which W2 wrote over W1's \
                     '{W1_TEXT}': {apart}; {}",
                    WHEN[k - 1],
                    st.line()
                ));
            }
        },
    );
    setup.extend(schedule_setup);
    setup.extend(fenced);
    let recs = c.records(&[]);
    for lane in LANES {
        lane_on(g, lane);
        for f in FRAGMENTS {
            let (keys, _) = found(f);
            if let Some(apart) = apart(&keys, &recs.found(f)) {
                failures.push(format!(
                    "{lane:?}: the trigram index over Syn.text, '{f}' read by a statement after the schedule: \
                     {apart}; {}",
                    st.line()
                ));
            }
        }
    }
    report("the trigram index", &setup, &failures);
}

#[test]
fn a_relationship_population_read_while_a_commit_is_held_answers_its_relationship_once_it_records() {
    let c = corpus();
    let g = &c.g;
    // A table for the type at its first asking, the partition being small.
    g.set_degree_table_after(0);
    let link = g.type_token_peek("LINK").expect("the type's token");
    let table_at = || g.adj_table_parts_for_test(b'O', &Some(vec![link])).map(|p| p.at);
    let epoch = || g.adjacency_epoch_for_test(&[link]);
    let made: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    let made_now = || made.lock().expect("made").clone();
    let read = || -> ((i64, i64), Counters) {
        let (answer, counters) = rows(g, LINKS_READ);
        let got = match answer.as_slice() {
            [row] => match row.as_slice() {
                [Value::Int(s), Value::Int(n)] => (*n, *s),
                [Value::Null, Value::Int(n)] => (*n, 0),
                other => panic!("the links' sum and count: {other:?}"),
            },
            other => panic!("the links' sum and count: not one row: {other:?}"),
        };
        (got, counters)
    };
    let mut setup = Vec::new();
    // W0: the corpus's own reads keep a population walked before the table
    // was let in, at the type's epoch then; a change of the type moves the
    // epoch, so the next read builds the population again.
    let (a0, b0) = (c.syns[W0_LINK.0], c.syns[W0_LINK.1]);
    setup.extend(ended(
        "W0",
        in_txn(g, || {
            let r = g.create_rel(a0, "LINK", b0, &BTreeMap::from([("v".to_string(), Value::Int(W0_LINK.2))]))?;
            made.lock().expect("made").push(r);
            Ok(())
        }),
    ));
    // Built before the schedule, from the type's table built then: the
    // table has to be repaired across the schedule.
    for k in 0..2 {
        let (got, counters) = read();
        let (n, keys, _) = c.records(&made_now()).links();
        assert_eq!(got, (n, keys), "the population before the schedule, read {k}");
        if k == 0
            && (count_of(&counters, POP_BUILT) == 0
                || count_of(&counters, POP_FROM_TABLE) == 0
                || count_of(&counters, TABLES_BUILT) == 0)
        {
            setup.push(format!(
                "setup: the population before the schedule was not built from the type's table built for it; it \
                 moved {:?}",
                moved(&counters, &["graph.relationship population", "graph.adjacency", "interp.recogniser"])
            ));
        }
        // Read 0 builds the population; read 1 answers from the one kept.
        if let Some(off) = off_the_population_road(&counters, Some(k == 0)) {
            setup.push(format!(
                "setup: the population's read {k} before the schedule did not {} through the population; it \
                 moved {off}",
                if k == 0 { "build one" } else { "answer from the one kept" }
            ));
        }
    }
    let built_at = table_at();
    if built_at.is_none() {
        setup.push("setup: no table of the type was held before the schedule".to_string());
    }
    let (a1, b1) = (c.syns[W1_LINK.0], c.syns[W1_LINK.1]);
    let (a2, b2) = (c.syns[W2_LINK.0], c.syns[W2_LINK.1]);
    let made_ref = &made;
    let (w1, w2, in_window) = std::thread::scope(|s| {
        let mut first = hold(s, g, "W1", move |g: &Graph| {
            in_txn(g, || {
                let r = g.create_rel(a1, "LINK", b1, &BTreeMap::from([("v".to_string(), Value::Int(W1_LINK.2))]))?;
                made_ref.lock().expect("made").push(r);
                Ok(())
            })
        });
        setup.extend(ended(
            "W2",
            in_txn(g, || {
                let r = g.create_rel(a2, "LINK", b2, &BTreeMap::from([("v".to_string(), Value::Int(W2_LINK.2))]))?;
                made_ref.lock().expect("made").push(r);
                Ok(())
            }),
        ));
        let w2 = g.now_ts();
        // With W1 held: not judged against the records, which hold W1's
        // relationship from its window on.
        let (got, counters) = read();
        let in_window = format!(
            "with W1 held the population answered (count, sources' keys) {got:?}, built from the type's table at \
             {:?} under the epoch {}",
            table_at(),
            epoch()
        );
        if count_of(&counters, POP_BUILT) == 0
            || count_of(&counters, POP_FROM_TABLE) == 0
            || count_of(&counters, TABLE_REPAIRED) == 0
        {
            setup.push(format!(
                "setup: the read with W1 held did not build the population from the type's table repaired from \
                 its log; it moved {:?}",
                moved(&counters, &["graph.relationship population", "graph.adjacency", "interp.recogniser"])
            ));
        }
        if let Some(off) = off_the_population_road(&counters, Some(true)) {
            setup.push(format!("setup: the read with W1 held did not build one through the population; it moved {off}"));
        }
        setup.extend(ended("W1", first.release()));
        (first.ts, w2, in_window)
    });
    if w1.is_none_or(|t1| t1 >= w2) {
        setup.push(format!("setup: the stamps are not the schedule's: W1 stamped {w1:?}, W2 {w2}"));
    }
    let stamps = format!("W1 stamped {w1:?}, W2 {w2}; the table built at {built_at:?}; {in_window}");
    let mut failures = Vec::new();
    for k in 1..=2 {
        let (got, counters) = read();
        // Read 1 answers from the population the held read kept, or builds
        // one from the table repaired across W1's entries where none was
        // kept; read 2 answers from the one kept by then.
        if let Some(off) = off_the_population_road(&counters, if k == 1 { None } else { Some(false) }) {
            setup.push(format!("setup: the population's read {k} after W1 recorded did not go through the population; it moved {off}"));
        }
        let (n, keys, _) = c.records(&made_now()).links();
        if got != (n, keys) {
            failures.push(format!(
                "the :LINK population, read {k} after W1 recorded: (count, sources' keys) {got:?}, the records \
                 {:?}; the type's table at {:?}, its epoch {}; {stamps}",
                (n, keys),
                table_at(),
                epoch()
            ));
        }
    }
    let (n, keys, values) = c.records(&made_now()).links();
    for lane in LANES {
        lane_on(g, lane);
        let (got, _) = read();
        if got != (n, keys) {
            failures.push(format!(
                "{lane:?}: the :LINK population after the schedule: (count, sources' keys) {got:?}, the records \
                 {:?}; {stamps}",
                (n, keys)
            ));
        }
        let (got, _) = ints(g, VALUES_READ);
        if got != [values] {
            failures.push(format!(
                "{lane:?}: the :LINK population's sum of v after the schedule: {got:?}, the records {values}; {stamps}"
            ));
        }
    }
    report("the :LINK population", &setup, &failures);
}
