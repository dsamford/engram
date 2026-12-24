//! Commits held in their windows, and the reads that judge what a graph's
//! cached columns and its other derived structures answer after them, for
//! the tests of commits that take their steps out of the order of their
//! stamps (ledger L-2545).
//!
//! A commit takes its step of its graph's commit sequence once its rows are
//! visible, and a commit begun after another's rows were visible can take its
//! step first. The commit-window hook (`Graph::set_commit_window_hook_for_test`)
//! holds a commit there, its rows visible and its step not taken, for as long
//! as a test likes.
//!
//! The corpus is `MEMBERS` `:Item` nodes, member `i` holding `key` and
//! `score` `i`, `code` and `mark` `10_000 + i`, `tag` one of four letters and
//! `name` `n<i>`, and `LINK_COUNT` `:LINK` relationships, `i` to `i + 1`, of
//! weight `w` `i`. `code` has a declared index, `(tag, name)` a declared
//! composite one, and `mark` none: a seek of it builds the label's
//! undeclared index.
//!
//! Test code only; a test file includes it by path, beside
//! `support/morsel_exec.rs`, which it names as `crate::morsel_exec`.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::morsel_exec::TestExec;

pub type Counters = BTreeMap<String, u64>;

pub const SERVED: &str = "graph.property column served";
pub const NOTED: &str = "graph.property column delta noted";
pub const FOLDED: &str = "graph.property column folded its pending delta";
pub const FROM_WRITES: &str = "graph.property column folded nodes from what their commits left";
pub const BY_READING: &str = "graph.property column folded nodes by reading them";
pub const PASSED_OVER: &str =
    "graph.property column note passed over: a later-stamped note of its node came before it";
pub const READ_AGAIN: &str = "graph.property column note read again: stamped before a note the column folded";
pub const STEPPED_OUT_OF_ORDER: &str = "graph.commit stepped after a later-stamped commit of its graph";
pub const BESIDE_ANOTHER: &str = "graph.commit began publishing beside another commit of its graph";

/// The counters a read through a range index, declared or not, moves: one
/// of them at least, whether it finds the index current, catches it up or
/// builds it.
pub const RANGE: [&str; 9] = [
    "graph.range index builds",
    "graph.range index built by another worker",
    "graph.range index cache hit",
    "graph.range index still current",
    "graph.range index caught up",
    "graph.range index caught up behind the build guard",
    "graph.range index republished",
    "graph.range index nodes carried by key",
    "graph.range index nodes carried by body",
];
/// What a seek of an undeclared key moves besides.
pub const UNDECLARED: &str = "interp.undeclared seek probed its smallest label's index";
/// The counters a read through a composite index moves.
pub const COMPOSITE: [&str; 6] = [
    "graph.composite index cache hit",
    "graph.composite index still current",
    "graph.composite index derived",
    "graph.composite index derived by another worker",
    "graph.composite index carried its own label's written nodes",
    "graph.composite index caught up over writes to other labels' nodes",
];
/// The counters a read through a label's membership moves.
pub const MEMBERSHIP: [&str; 7] = [
    "graph.membership snapshots built",
    "graph.membership snapshots built by another worker",
    "graph.membership snapshots caught up",
    "graph.membership snapshots caught up behind the build guard",
    "graph.membership snapshots current",
    "graph.membership snapshots still current",
    "graph.membership snapshots republished",
];
/// The counters a read of a relationship population moves.
pub const POPULATION: [&str; 3] = [
    "graph.relationship populations built",
    "graph.relationship population read from its types' adjacency table",
    "graph.relationship population adjacency rows walked",
];

/// The `:Item` members.
pub const MEMBERS: i64 = 1_000;
/// The `:LINK` relationships of the corpus.
pub const LINK_COUNT: i64 = 100;
/// The member every commit of a test writes.
pub const WRITTEN_KEY: i64 = 7;

/// A sum a cached column of `Item.score` answers, and a count beside it.
pub const SUM: &str = "MATCH (i:Item) RETURN sum(i.score) AS s";
pub const COUNT: &str = "MATCH (i:Item) RETURN count(i) AS n";

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
pub struct Lane {
    pub columnar: bool,
    pub count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    pub wide: bool,
    pub bind_at_the_breaker: bool,
    pub late_projection: bool,
}

/// Every lane: each switch on and off.
pub const LANES: [Lane; 32] = {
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

pub fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

pub fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e}"));
}

/// A statement's rows and the counters its run moved.
pub fn rows_with(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| {
        run_query(g, &q, params.clone()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows
    })
}

/// A statement's one integer answer and the counters its run moved.
pub fn int_with(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (i64, Counters) {
    let (rows, c) = rows_with(g, src, params);
    let n = match rows.as_slice() {
        [row] => match row.first() {
            Some(Value::Int(n)) => *n,
            Some(Value::Null) => 0,
            other => panic!("{src}: not an integer: {other:?}"),
        },
        other => panic!("{src}: not one row: {other:?}"),
    };
    (n, c)
}

pub fn int(g: &Graph, src: &str) -> (i64, Counters) {
    int_with(g, src, &BTreeMap::new())
}

pub fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// What `c` holds of the counters `of`, summed.
pub fn any_of(c: &Counters, of: &[&str]) -> u64 {
    of.iter().map(|k| count_of(c, k)).sum()
}

pub fn add(to: &mut Counters, from: &Counters) {
    for (k, v) in from {
        *to.entry(k.clone()).or_insert(0) += v;
    }
}

/// The corpus, the re-stamp and the fold on as `restamp` and `fold` say;
/// `Item.score` declared and its index built where `indexed`, so a column
/// of it is kept with an epoch pair. Answers the graph and its members' ids
/// by `key`, and the corpus relationships' ids.
pub fn corpus(restamp: bool, fold: bool, indexed: bool) -> (Graph, Vec<u64>, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(restamp);
    g.set_prop_column_fold(fold);
    g.begin_txn().expect("begin the corpus");
    rows_with(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Item {{key: i, score: i, code: 10000 + i, mark: 10000 + i, \
             tag: ['a', 'b', 'c', 'd'][i % 4], name: 'n' + toString(i)}})",
            MEMBERS - 1
        ),
        &BTreeMap::new(),
    );
    g.commit_txn().expect("commit the corpus's members");
    g.begin_txn().expect("begin the corpus's links");
    rows_with(
        &g,
        &format!(
            "MATCH (a:Item) WHERE a.key < {LINK_COUNT} MATCH (b:Item {{key: a.key + 1}}) \
             CREATE (a)-[:LINK {{w: a.key}}]->(b)"
        ),
        &BTreeMap::new(),
    );
    g.commit_txn().expect("commit the corpus's links");
    ddl(&g, "CREATE INDEX item_code FOR (i:Item) ON (i.code)");
    ddl(&g, "CREATE INDEX item_tag_name FOR (i:Item) ON (i.tag, i.name)");
    if indexed {
        ddl(&g, "CREATE INDEX item_score FOR (i:Item) ON (i.score)");
        // The log a property's epoch reads is made by its index's BUILD,
        // which runs on a seek: a counted equality over the property seeks it.
        assert_eq!(int(&g, "MATCH (i:Item) WHERE i.score = 5 RETURN count(i) AS n").0, 1);
        assert_eq!(g.range_index_len_for_test("score", Some("Item")), Some(MEMBERS as usize), "the index over score");
    }
    let (by_key, _) = rows_with(&g, "MATCH (i:Item) RETURN i.key AS k, id(i) AS id ORDER BY k", &BTreeMap::new());
    let ids: Vec<u64> = by_key
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(_), Value::Int(id)] => *id as u64,
            other => panic!("a member's key and id: {other:?}"),
        })
        .collect();
    assert_eq!(ids.len(), MEMBERS as usize, "the corpus's members");
    let (links, _) = rows_with(&g, "MATCH ()-[r:LINK]->() RETURN id(r) AS id ORDER BY id", &BTreeMap::new());
    let links: Vec<u64> = links
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(id)] => *id as u64,
            other => panic!("a link's id: {other:?}"),
        })
        .collect();
    assert_eq!(links.len(), LINK_COUNT as usize, "the corpus's links");
    (g, ids, links)
}

/// One commit's work, run on a thread of its own: it opens what it commits
/// in, writes and commits, and answers whether it committed.
pub type Commit<'a> = &'a (dyn Fn(&Graph) -> Result<(), String> + Sync);

/// What a commit of [`commit_held_and_step_in`] did.
#[derive(Debug, Default)]
pub struct HeldCommit {
    /// Its stamp, as its hook was told it: `None` where it opened no window.
    pub ts: Option<u64>,
    /// Whether it committed, or why not.
    pub outcome: Option<Result<(), String>>,
    /// The counters its thread moved.
    pub counters: Counters,
}

impl HeldCommit {
    pub fn committed(&self) -> bool {
        matches!(self.outcome, Some(Ok(())))
    }
}

enum Event {
    InWindow(u64),
    Done(Result<(), String>, Counters),
}

/// The controller's ends of one commit's thread: what it tells, its start,
/// its release, and the hook to arm for it.
struct CommitThread {
    events: Receiver<Event>,
    begin: Sender<()>,
    release: Option<Sender<()>>,
    hook: Option<(Sender<Event>, Receiver<()>)>,
}

/// How long a commit or its controller waits for the other.
const WAIT: Duration = Duration::from_secs(300);

/// Run `commits`, each begun once the one before it is held in its window,
/// its rows visible and its step not taken, or has ended: so their stamps are
/// in the order of `commits`, and each one's reads see every row the ones
/// before it wrote. The commit-window hook is armed for each in turn, as it
/// is consumed by its first use. Then release the held commits in `order`
/// (indexes into `commits`, each once), waiting for each to finish, and
/// after each call `at_gap` with its index and how many are still held.
pub fn commit_held_and_step_in(
    g: &Graph,
    commits: &[Commit<'_>],
    order: &[usize],
    mut at_gap: impl FnMut(usize, usize),
) -> Vec<HeldCommit> {
    let n = commits.len();
    let mut sorted = order.to_vec();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..n).collect::<Vec<_>>(), "the release order {order:?} names each commit once");
    let mut out: Vec<HeldCommit> = (0..n).map(|_| HeldCommit::default()).collect();
    std::thread::scope(|s| {
        let mut threads: Vec<CommitThread> = Vec::with_capacity(n);
        for &commit in commits {
            let (event_tx, event_rx) = channel::<Event>();
            let (begin_tx, begin_rx) = channel::<()>();
            let (release_tx, release_rx) = channel::<()>();
            let done = event_tx.clone();
            s.spawn(move || {
                // Nothing begun: the controller ended before this commit.
                if begin_rx.recv().is_err() {
                    return;
                }
                let (r, c) = engram_observe::with_counters(|| commit(g));
                let _ = done.send(Event::Done(r, c));
            });
            threads.push(CommitThread {
                events: event_rx,
                begin: begin_tx,
                release: Some(release_tx),
                hook: Some((event_tx, release_rx)),
            });
        }
        let mut held = vec![false; n];
        for (i, t) in threads.iter_mut().enumerate() {
            let (tell, release) = t.hook.take().expect("each hook is armed once");
            let (tell, release) = (Mutex::new(tell), Mutex::new(release));
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, ts: u64| {
                let _ = tell.lock().unwrap_or_else(|e| e.into_inner()).send(Event::InWindow(ts));
                // Released, or the controller gone: either way the commit
                // goes on.
                let _ = release.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(WAIT);
            })));
            t.begin.send(()).expect("the commit's thread waits to begin");
            match t.events.recv_timeout(WAIT) {
                Ok(Event::InWindow(ts)) => {
                    out[i].ts = Some(ts);
                    held[i] = true;
                }
                Ok(Event::Done(r, c)) => {
                    out[i].outcome = Some(r);
                    out[i].counters = c;
                }
                Err(e) => panic!("commit {i} neither reached its window nor ended: {e}"),
            }
        }
        // A commit that ended without a window left its hook armed.
        g.set_commit_window_hook_for_test(None);
        let mut still = held.iter().filter(|h| **h).count();
        for &j in order {
            if held[j] {
                if let Some(release) = threads[j].release.take() {
                    let _ = release.send(());
                }
                match threads[j].events.recv_timeout(WAIT) {
                    Ok(Event::Done(r, c)) => {
                        out[j].outcome = Some(r);
                        out[j].counters = c;
                    }
                    Ok(Event::InWindow(_)) => panic!("commit {j} opened a second window"),
                    Err(e) => panic!("commit {j} did not end once released: {e}"),
                }
                still -= 1;
            }
            at_gap(j, still);
        }
    });
    out
}

/// `writes` in a transaction of the thread's own: committed, or rolled back
/// and refused.
pub fn in_txn(g: &Graph, writes: impl FnOnce() -> Result<(), GraphError>) -> Result<(), String> {
    g.begin_txn().map_err(|e| format!("begin: {e}"))?;
    if let Err(e) = writes() {
        g.rollback_txn();
        return Err(format!("write: {e}"));
    }
    g.commit_txn().map_err(|e| format!("commit: {e}"))
}

/// How many of the commits released in `order` step after a commit stamped
/// later than they are: each one released after a higher index.
pub fn out_of_stamp_order(order: &[usize]) -> u64 {
    (0..order.len()).filter(|&p| order[..p].iter().any(|&q| q > order[p])).count() as u64
}

/// A node as its record holds it: its labels and properties.
#[derive(Clone, Debug)]
pub struct Rec {
    pub labels: BTreeSet<String>,
    pub props: BTreeMap<String, Value>,
}

/// The records of `nodes` and `rels` as the store holds them now, the ones
/// gone left out.
#[derive(Debug, Default)]
pub struct Records {
    pub nodes: BTreeMap<u64, Rec>,
    /// Each relationship's type, properties and source node.
    pub rels: BTreeMap<u64, (String, BTreeMap<String, Value>, u64)>,
}

pub fn records(g: &Graph, nodes: &[u64], rels: &[u64]) -> Records {
    let mut out = Records::default();
    for &id in nodes {
        match g.node(id).unwrap_or_else(|e| panic!("the record of {id}: {e}")) {
            Some(Value::Node { labels, props, .. }) => {
                out.nodes.insert(id, Rec { labels: labels.into_iter().collect(), props });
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

impl Records {
    /// The `:Item` members.
    pub fn members(&self) -> impl Iterator<Item = (&u64, &Rec)> {
        self.nodes.iter().filter(|(_, r)| r.labels.contains("Item"))
    }

    /// The members' sum of `score`.
    pub fn sum(&self) -> i64 {
        self.members()
            .filter_map(|(_, r)| match r.props.get("score") {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            })
            .sum()
    }

    pub fn count(&self) -> i64 {
        self.members().count() as i64
    }

    /// The members whose `prop` is `v`.
    pub fn count_where(&self, prop: &str, v: &Value) -> i64 {
        self.members().filter(|(_, r)| r.props.get(prop) == Some(v)).count() as i64
    }

    /// The members whose `tag` and `name` are `tag` and `name`.
    pub fn count_tag_name(&self, tag: &str, name: &str) -> i64 {
        let (t, n) = (Value::Str(tag.into()), Value::Str(name.into()));
        self.members().filter(|(_, r)| r.props.get("tag") == Some(&t) && r.props.get("name") == Some(&n)).count() as i64
    }

    /// The `:LINK` relationships: how many, the sum of their sources' keys,
    /// and their weights' sum.
    pub fn links(&self) -> (i64, i64, i64) {
        let int = |v: Option<&Value>| match v {
            Some(Value::Int(n)) => *n,
            _ => 0,
        };
        let of: Vec<(i64, i64)> = self
            .rels
            .values()
            .filter(|(t, _, _)| t == "LINK")
            .map(|(_, p, src)| (int(self.nodes.get(src).and_then(|r| r.props.get("key"))), int(p.get("w"))))
            .collect();
        (of.len() as i64, of.iter().map(|(k, _)| k).sum(), of.iter().map(|(_, w)| w).sum())
    }

    /// The members' keys, ascending.
    pub fn keys(&self) -> Vec<i64> {
        let mut out: Vec<i64> = self
            .members()
            .filter_map(|(_, r)| match r.props.get("key") {
                Some(Value::Int(k)) => Some(*k),
                _ => None,
            })
            .collect();
        out.sort_unstable();
        out
    }
}

/// The derived structures a read of [`read_structures`] goes through.
pub const STRUCTURES: [&str; 5] = [
    "the declared index over code",
    "the undeclared index over mark",
    "the composite index over (tag, name)",
    "the label's membership",
    "the :LINK population",
];

/// What the derived structures that catch up from a log answered after a
/// schedule, against the records: each line of `apart` a structure that
/// answered apart from them, and `through` how many of the reads of each of
/// [`STRUCTURES`] went through it, as its counters say. A lane may answer a
/// read by another way, so a test asks that each was gone through somewhere.
#[derive(Debug, Default)]
pub struct Structures {
    pub apart: Vec<String>,
    pub through: BTreeMap<&'static str, u64>,
}

impl Structures {
    pub fn add(&mut self, other: Structures) {
        self.apart.extend(other.apart);
        for (k, v) in other.through {
            *self.through.entry(k).or_insert(0) += v;
        }
    }

    /// Each of [`STRUCTURES`] no read went through.
    pub fn never_through(&self) -> Vec<&'static str> {
        STRUCTURES.iter().copied().filter(|s| self.through.get(s).copied().unwrap_or(0) == 0).collect()
    }
}

/// Read, against the records:
///
/// - a seek of the declared index over `code`, for each of `codes`;
/// - a seek of `mark`, which no index is declared over, for each of `marks`;
/// - a seek of the composite index over `(tag, name)`, for each of
///   `tag_names`;
/// - the label's membership, as the members' keys;
/// - the `:LINK` population, as its count and its weights' sum.
pub fn read_structures(
    g: &Graph,
    recs: &Records,
    codes: &[i64],
    marks: &[i64],
    tag_names: &[(&str, &str)],
) -> Structures {
    let mut out = Structures::default();
    let mut went = |what: &'static str, c: &Counters, of: &[&str]| {
        if any_of(c, of) > 0 {
            *out.through.entry(what).or_insert(0) += 1;
        }
    };
    let mut apart = Vec::new();
    let mut seek = |what: &'static str, src: &str, params: BTreeMap<String, Value>, want: i64, of: &[&str]| {
        let (got, c) = int_with(g, src, &params);
        if got != want {
            apart.push(format!("{what} {params:?}: {got}, the records {want}"));
        }
        went(what, &c, of);
    };
    for &v in codes {
        seek(
            STRUCTURES[0],
            "MATCH (i:Item) WHERE i.code = $v RETURN count(i) AS n",
            BTreeMap::from([("v".to_string(), Value::Int(v))]),
            recs.count_where("code", &Value::Int(v)),
            &RANGE,
        );
    }
    for &v in marks {
        seek(
            STRUCTURES[1],
            "MATCH (i:Item) WHERE i.mark = $v RETURN count(i) AS n",
            BTreeMap::from([("v".to_string(), Value::Int(v))]),
            recs.count_where("mark", &Value::Int(v)),
            &RANGE,
        );
    }
    for &(t, n) in tag_names {
        seek(
            STRUCTURES[2],
            "MATCH (i:Item {tag: $t, name: $n}) RETURN count(i) AS n",
            BTreeMap::from([("t".to_string(), Value::Str(t.into())), ("n".to_string(), Value::Str(n.into()))]),
            recs.count_tag_name(t, n),
            &COMPOSITE,
        );
    }
    let (keys, c) = rows_with(g, "MATCH (i:Item) RETURN i.key AS k ORDER BY k", &BTreeMap::new());
    went(STRUCTURES[3], &c, &MEMBERSHIP);
    let keys: Vec<i64> = keys
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(k)] => *k,
            other => panic!("a member's key: {other:?}"),
        })
        .collect();
    let want = recs.keys();
    if keys != want {
        let got: BTreeSet<i64> = keys.iter().copied().collect();
        let records: BTreeSet<i64> = want.iter().copied().collect();
        apart.push(format!(
            "{}: {} members, the records {}; only in the answer {:?}, only in the records {:?}",
            STRUCTURES[3],
            keys.len(),
            want.len(),
            got.difference(&records).collect::<Vec<_>>(),
            records.difference(&got).collect::<Vec<_>>()
        ));
    }
    // The population's own shape, an aggregate over its sources, and its
    // relationships' weights, each read through it.
    let (keyed, c) = rows_with(g, "MATCH (a)-[r:LINK]->(b) RETURN sum(a.key) AS s, count(r) AS n", &BTreeMap::new());
    went(STRUCTURES[4], &c, &POPULATION);
    let (w, c) = int(g, "MATCH ()-[r:LINK]->() RETURN sum(r.w) AS w");
    went(STRUCTURES[4], &c, &POPULATION);
    let got = match keyed.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(s), Value::Int(n)] => (*n, *s, w),
            [Value::Null, Value::Int(n)] => (*n, 0, w),
            other => panic!("the links' sum and count: {other:?}"),
        },
        other => panic!("the links' sum and count: not one row: {other:?}"),
    };
    if got != recs.links() {
        apart.push(format!(
            "{}: (count, sources' keys, weights) {got:?}, the records {:?}",
            STRUCTURES[4],
            recs.links()
        ));
    }
    out.apart = apart;
    out
}

/// Read every structure [`read_structures`] reads once, so that each is
/// built before a schedule and has to catch up across it.
pub fn warm_structures(g: &Graph, recs: &Records) {
    let read = read_structures(g, recs, &[10_000 + WRITTEN_KEY], &[10_000 + WRITTEN_KEY], &[("d", "n7")]);
    assert!(read.apart.is_empty(), "the structures before any commit:\n{}", read.apart.join("\n"));
}
