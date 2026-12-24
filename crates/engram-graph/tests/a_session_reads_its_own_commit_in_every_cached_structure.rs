// Real threads: a writer on another worker held inside its commit's window
// while this thread reads is the behaviour under test, and the wide lane's
// executor runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A session reads its own commit in every cached structure, while another
//! writer is held inside its commit's window (ledger L-2544, its acceptance).
//!
//! A commit makes its rows visible, then records what it changed; between the
//! two the graph has no vintage, and a read judged by the graph's commits
//! waits, walks, or is judged by the keys it reads. Each case here holds a
//! writer beside the session in that window with the commit-window hook
//! (`Graph::set_commit_window_hook_for_test`): on another thread, a
//! transaction of its own that creates an `:Elsewhere` node, a label no
//! statement here reads. The session, this thread, then commits its own write
//! in a transaction of its own and reads: first the written record, then each
//! statement through the structure, then every record the statements range
//! over. Each answer must be the one the records give, the session's own write
//! in it, since its commit had returned before it asked; and again once the
//! writer beside is let go.
//!
//! The structures, corpora, writes, lanes and warm reads are those of
//! `a_cached_structure_answers_as_its_records_inside_a_commits_window`, one
//! test a row of design-L2544-L2547.md's table:
//! - columns: a seek's rows and an aggregate (rows 4 and 5);
//! - a label's membership, and a hop's end-label test (rows 6 and 7);
//! - range indexes: declared (row 11), undeclared (row 10), and the index an
//!   ordered top-k walks (row 12);
//! - a composite (row 14), a node vector index (row 17), fulltext over the
//!   term index and over the label (row 16);
//! - a relationship range read with its population (row 21), adjacency
//!   tables (row 20), and a zero count (row 9);
//! - the second set: a trigram (row 15) and a relationship vector index (row
//!   18).
//!
//! Each write kind a structure can be changed by, with the re-stamp off and
//! on, in every lane. A case whose writer beside was not held in its window,
//! and the graph publishing, from before the session's first read to after
//! its last proves nothing, and is a setup failure; one whose session commit
//! waited out the writer beside stops the rest.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RelRow, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counters = BTreeMap<String, u64>;
type Rows = Vec<Vec<i64>>;

/// The `:Item` members, `key` `0..MEMBERS`: past the 1,024 relationships the
/// adjacency tables' gate asks for, where the chain of links is made.
const MEMBERS: i64 = 1_200;
/// The member a set, a delete or a label removal writes.
const TARGET: usize = 7;
/// The value a write puts where a statement looks for it.
const NEW: i64 = 5_000;
/// The vector a write puts, and the one the target member holds before.
const Q: [f64; 4] = [1.0, 0.0, 0.0, 0.0];
const Q2: [f64; 4] = [0.0, 0.0, 0.0, 1.0];
/// How long the writer beside is held in its window before it goes on, and
/// how long the session waits for it to open.
const WINDOW_WAIT: Duration = Duration::from_secs(30);

const SERVED: &str = "graph.property column served";
const MEMBERS_CURRENT: &str = "graph.membership snapshots current";
const MEMBERS_STILL: &str = "graph.membership snapshots still current";
const MEMBERS_BUILT: &str = "graph.membership snapshots built";
/// A label's ids walked from its committed membership rows, by key.
const LABEL_WALKED: &str = "graph.label member ids walked";
const RANGE_HIT: &str = "graph.range index cache hit";
const RANGE_STILL: &str = "graph.range index still current";
const POP_BUILT: &str = "graph.relationship populations built";
const POP_FROM_TABLE: &str = "graph.relationship population read from its types' adjacency table";

/// The ordered top-k's statement: a neighbourhood of two hops collected,
/// then each friend's messages before a date, the first 20 by date.
const TOP_K: &str = "MATCH (root:Person {id: 10})-[:KNOWS*1..2]-(friend:Person) \
     WHERE NOT friend = root \
     WITH collect(DISTINCT friend) AS friends UNWIND friends AS friend \
     MATCH (friend)<-[:HAS_CREATOR]-(message:Message) \
     WHERE message.creationDate < 5000 \
     RETURN friend.id AS personId, message.id AS commentOrPostId, \
            message.creationDate AS commentOrPostCreationDate \
     ORDER BY commentOrPostCreationDate DESC, message.id ASC LIMIT 20";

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

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn add(into: &mut Counters, from: &Counters) {
    for (k, v) in from {
        *into.entry(k.clone()).or_default() += v;
    }
}

fn vector(v: &[f64]) -> Value {
    Value::List(Arc::new(v.iter().copied().map(Value::Float).collect()))
}

fn str_value(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// A literal a write puts.
#[derive(Clone, Copy, Debug)]
enum Lit {
    Int(i64),
    Str(&'static str),
    Vector([f64; 4]),
}

impl Lit {
    fn value(self) -> Value {
        match self {
            Lit::Int(n) => Value::Int(n),
            Lit::Str(s) => str_value(s),
            Lit::Vector(v) => vector(&v),
        }
    }
}

/// The write a commit makes, in a transaction of its own.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Write {
    /// The rig's properties of the target member set.
    Set,
    /// A member created with the new values.
    Create,
    /// The target member deleted, with its relationships.
    Delete,
    /// The `:Other` node, holding the new values, given `:Item`.
    AddLabel,
    /// The target member's `:Item` taken away.
    RemoveLabel,
    /// A link from member 5 to member 9 created, `w` the new value.
    CreateRel,
    /// The link from member 5 to member 6 deleted.
    DeleteRel,
    /// The rig's properties of the link from member 5 to member 6 set.
    SetRel,
    /// A `:Lone` node created, where none was.
    CreateLone,
}

/// What a case's graph holds before its commit.
#[derive(Clone, Copy, Debug)]
enum Corpus {
    /// The members and the `:Other` node; with `rels`, a chain of `:LINK`s
    /// from each member to the next, and one from member 6 to `:Other`.
    Items { rels: bool },
    /// Fifteen people who know each other and 81 messages they wrote.
    TopK,
}

/// A statement and what the records say it answers, or a label's membership
/// read directly.
enum Ask {
    Stmt {
        src: &'static str,
        oracle: fn(&Recs) -> Rows,
    },
    Members {
        label: &'static str,
    },
}

fn stmt(src: &'static str, oracle: fn(&Recs) -> Rows) -> Ask {
    Ask::Stmt { src, oracle }
}

impl Ask {
    fn name(&self) -> String {
        match self {
            Ask::Stmt { src, .. } => (*src).to_string(),
            Ask::Members { label } => format!("the membership of :{label}"),
        }
    }

    fn oracle(&self, r: &Recs) -> Rows {
        sorted(match self {
            Ask::Stmt { oracle, .. } => oracle(r),
            Ask::Members { label } => r
                .nodes
                .iter()
                .filter(|n| n.has(label))
                .map(|n| vec![n.id as i64])
                .collect(),
        })
    }
}

/// One structure's sweep.
struct Rig {
    name: &'static str,
    corpus: Corpus,
    /// Fulltext indexes stamped term-frequency, so their reads scan the label.
    tf: bool,
    ddl: &'static [&'static str],
    /// Statements run once after the DDL, before the warm reads.
    prime: &'static [&'static str],
    asks: Vec<Ask>,
    /// What a `Set` writes to the target member.
    set: &'static [(&'static str, Lit)],
    /// What a `SetRel` writes to the link from member 5 to member 6.
    rel_set: &'static [(&'static str, Lit)],
    writes: &'static [Write],
    /// Counters any of which, over the warm reads, shows the structure was
    /// built or served.
    warm_shows: &'static [&'static str],
}

/// What a rig's warm reads must show: the proof that its cases tested what
/// the rig names.
#[derive(Clone, Copy)]
enum Proof {
    /// One of the rig's `warm_shows`: the structure built or served.
    Took,
    /// The structure built (one of these) and served from (one of the rig's
    /// `warm_shows`), both in one case's warm reads: the cold read builds it,
    /// the warm read is answered from it.
    BuiltAndServed(&'static [&'static str]),
    /// No cached structure: the read takes the committed rows themselves. The
    /// rig's `warm_shows` show that path ran; none of these, a structure's
    /// counters, may fire while warming, and one that does is a setup
    /// failure.
    NoStructure(&'static [&'static str]),
}

/// A node's record.
struct NodeRec {
    id: u64,
    labels: Vec<String>,
    props: BTreeMap<String, Value>,
}

fn int_of(props: &BTreeMap<String, Value>, k: &str) -> Option<i64> {
    match props.get(k) {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

impl NodeRec {
    fn has(&self, label: &str) -> bool {
        self.labels.iter().any(|l| l == label)
    }

    fn int(&self, k: &str) -> Option<i64> {
        int_of(&self.props, k)
    }

    fn text(&self, k: &str) -> Option<&str> {
        match self.props.get(k) {
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn key(&self) -> i64 {
        self.int("key").unwrap_or(i64::MIN)
    }
}

/// The records a case's statements range over, read one by one.
struct Recs {
    nodes: Vec<NodeRec>,
    rels: Vec<RelRow>,
}

impl Recs {
    /// The `key` of each node of `label` that `pred` holds of.
    fn keys(&self, label: &str, pred: impl Fn(&NodeRec) -> bool) -> Rows {
        self.nodes
            .iter()
            .filter(|n| n.has(label) && pred(n))
            .map(|n| vec![n.key()])
            .collect()
    }

    fn node(&self, id: u64) -> Option<&NodeRec> {
        self.nodes.iter().find(|n| n.id == id)
    }

    fn links(&self) -> impl Iterator<Item = &RelRow> + '_ {
        self.rels.iter().filter(|r| r.rel_type == "LINK")
    }

    /// The `w` of each link `pred` holds of.
    fn link_ws(&self, pred: impl Fn(&RelRow) -> bool) -> Rows {
        self.links()
            .filter(|r| pred(r))
            .map(|r| vec![int_of(&r.props, "w").unwrap_or(i64::MIN)])
            .collect()
    }

    /// The keys a hop over `:LINK` reaches from the member keyed `from`,
    /// its end of label `end` where one is named.
    fn hop(&self, from: i64, end: Option<&str>) -> Rows {
        let starts: BTreeSet<u64> = self
            .nodes
            .iter()
            .filter(|n| n.has("Item") && n.int("key") == Some(from))
            .map(|n| n.id)
            .collect();
        self.links()
            .filter(|r| starts.contains(&r.src))
            .filter_map(|r| self.node(r.dst))
            .filter(|n| match end {
                None => true,
                Some(l) => n.has(l),
            })
            .map(|n| vec![n.key()])
            .collect()
    }
}

fn count(rows: Rows) -> Rows {
    vec![vec![rows.len() as i64]]
}

fn has_token(text: Option<&str>, token: &str) -> bool {
    text.is_some_and(|t| {
        t.split(|c: char| !c.is_alphanumeric())
            .any(|w| w.eq_ignore_ascii_case(token))
    })
}

fn sorted(mut rows: Rows) -> Rows {
    rows.sort();
    rows
}

/// What the ordered top-k answers over the records: the friends within two
/// hops of the person whose `id` is 10, their messages before 5000, the
/// first 20 by date, latest first, ties by message id.
fn top_k(r: &Recs) -> Rows {
    let person: BTreeMap<u64, i64> = r
        .nodes
        .iter()
        .filter(|n| n.has("Person"))
        .filter_map(|n| n.int("id").map(|v| (n.id, v)))
        .collect();
    let Some(root) = person.iter().find(|(_, v)| **v == 10).map(|(k, _)| *k) else {
        return Vec::new();
    };
    let mut adj: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for k in r.rels.iter().filter(|k| {
        k.rel_type == "KNOWS" && person.contains_key(&k.src) && person.contains_key(&k.dst)
    }) {
        adj.entry(k.src).or_default().insert(k.dst);
        adj.entry(k.dst).or_default().insert(k.src);
    }
    let near = adj.get(&root).cloned().unwrap_or_default();
    let mut friends = near.clone();
    for f in &near {
        if let Some(more) = adj.get(f) {
            friends.extend(more.iter().copied());
        }
    }
    friends.remove(&root);
    let mut rows: Rows = Vec::new();
    for c in r
        .rels
        .iter()
        .filter(|c| c.rel_type == "HAS_CREATOR" && friends.contains(&c.dst))
    {
        let Some(m) = r.node(c.src) else { continue };
        if !m.has("Message") {
            continue;
        }
        let (Some(id), Some(date)) = (m.int("id"), m.int("creationDate")) else {
            continue;
        };
        if date < 5_000 {
            rows.push(vec![person[&c.dst], id, date]);
        }
    }
    rows.sort_by(|x, y| y[2].cmp(&x[2]).then(x[1].cmp(&y[1])));
    rows.truncate(20);
    rows
}

fn props(key: i64, name: &str, a: &str, b: &str, text: &str, e: &[f64]) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("key".to_string(), Value::Int(key)),
        ("score".to_string(), Value::Int(key)),
        ("seen".to_string(), Value::Int(key)),
        ("tag".to_string(), str_value("t")),
        ("name".to_string(), str_value(name)),
        ("a".to_string(), str_value(a)),
        ("b".to_string(), str_value(b)),
        ("text".to_string(), str_value(text)),
        ("e".to_string(), vector(e)),
    ])
}

/// Member `i`: every property `i` or named by it, its vector at right
/// angles to `Q`, the target's `Q2`.
fn member(i: i64) -> BTreeMap<String, Value> {
    let t = i as f64;
    let e = if i == TARGET as i64 {
        Q2
    } else {
        [0.0, t.cos(), t.sin(), 0.5]
    };
    props(
        i,
        &format!("n{i:04}"),
        &format!("a{i}"),
        &format!("b{i}"),
        &format!("word{i} common"),
        &e,
    )
}

/// The new values: what a create, the `:Other` node, and a set put.
fn fresh() -> BTreeMap<String, Value> {
    props(NEW, "z5000", "a5000", "b5000", "zebra", &Q)
}

fn link(w: i64) -> BTreeMap<String, Value> {
    let t = w as f64;
    BTreeMap::from([
        ("w".to_string(), Value::Int(w)),
        ("e".to_string(), vector(&[0.0, t.cos(), t.sin(), 0.5])),
    ])
}

fn message(id: i64, date: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("id".to_string(), Value::Int(id)),
        ("creationDate".to_string(), Value::Int(date)),
    ])
}

/// A case's graph, the nodes and relationships it made in order, and its
/// `:Other` node (the top message, for the top-k corpus).
struct Fixture {
    g: Graph,
    nodes: Vec<u64>,
    rels: Vec<u64>,
    other: u64,
}

fn items(g: Graph, rels: bool) -> Fixture {
    let item = vec!["Item".to_string()];
    let mut nodes: Vec<u64> = (0..MEMBERS)
        .map(|i| g.create_node(&item, &member(i)).expect("a member"))
        .collect();
    let other = g
        .create_node(&["Other".to_string()], &fresh())
        .expect("the other node");
    nodes.push(other);
    let mut rel_ids = Vec::new();
    if rels {
        for (i, pair) in nodes[..MEMBERS as usize].windows(2).enumerate() {
            rel_ids.push(
                g.create_rel(pair[0], "LINK", pair[1], &link(i as i64))
                    .expect("a link"),
            );
        }
        rel_ids.push(
            g.create_rel(nodes[6], "LINK", other, &link(6_001))
                .expect("the link to the other node"),
        );
    }
    Fixture {
        g,
        nodes,
        rels: rel_ids,
        other,
    }
}

fn top_k_corpus(g: Graph) -> Fixture {
    let person: Vec<u64> = (0..15i64)
        .map(|i| {
            g.create_node(
                &["Person".to_string()],
                &BTreeMap::from([("id".to_string(), Value::Int(i))]),
            )
            .expect("a person")
        })
        .collect();
    let none = BTreeMap::new();
    let mut rels = Vec::new();
    for (i, &p) in person.iter().enumerate() {
        rels.push(
            g.create_rel(p, "KNOWS", person[(i + 1) % 15], &none)
                .expect("knows"),
        );
        rels.push(
            g.create_rel(p, "KNOWS", person[(i + 4) % 15], &none)
                .expect("a chord"),
        );
    }
    let mut nodes = person.clone();
    for i in 0..80i64 {
        let id = g
            .create_node(
                &["Message".to_string()],
                &message(7_000 - i, 1_000 + (i * 37) % 4_200),
            )
            .expect("a message");
        rels.push(
            g.create_rel(id, "HAS_CREATOR", person[(i as usize * 11) % 15], &none)
                .expect("its creator"),
        );
        nodes.push(id);
    }
    let top = g
        .create_node(&["Message".to_string()], &message(8_000, 4_998))
        .expect("the top message");
    rels.push(
        g.create_rel(top, "HAS_CREATOR", person[11], &none)
            .expect("its creator"),
    );
    nodes.push(top);
    Fixture {
        g,
        nodes,
        rels,
        other: top,
    }
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(
        g,
        &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")),
        BTreeMap::new(),
    )
    .unwrap_or_else(|e| panic!("run {src}: {e}"));
}

fn build(rig: &Rig, restamp: bool) -> Fixture {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(restamp);
    if rig.tf {
        g.set_bm25_by_default(false);
    }
    let f = match rig.corpus {
        Corpus::Items { rels } => items(g, rels),
        Corpus::TopK => top_k_corpus(g),
    };
    for src in rig.ddl.iter().chain(rig.prime) {
        ddl(&f.g, src);
    }
    f
}

fn recs(g: &Graph, nodes: &[u64], rels: &[u64]) -> Recs {
    Recs {
        nodes: nodes
            .iter()
            .filter_map(|&id| match g.node(id) {
                Ok(Some(Value::Node { labels, props, .. })) => Some(NodeRec { id, labels, props }),
                _ => None,
            })
            .collect(),
        rels: rels
            .iter()
            .filter_map(|&id| g.rel(id).ok().flatten())
            .collect(),
    }
}

fn ints(rows: &[Vec<Value>]) -> Result<Rows, String> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    Value::Int(n) => Ok(*n),
                    Value::Null => Ok(i64::MIN),
                    other => Err(format!("not an integer: {other:?}")),
                })
                .collect::<Result<Vec<i64>, String>>()
        })
        .collect()
}

/// One read: its sorted answer, or why it had none, and its trace's counters.
fn run_ask(g: &Graph, a: &Ask) -> (Result<Rows, String>, Counters) {
    let (got, t) = engram_observe::with_trace(|| match a {
        Ask::Stmt { src, .. } => match parse_any(src) {
            Err(e) => Err(format!("parse: {e}")),
            Ok(s) => match run_stmt(g, &s, BTreeMap::new()) {
                Err(e) => Err(format!("run: {e}")),
                Ok(r) => ints(&r.rows),
            },
        },
        Ask::Members { label } => g
            .members(Some(*label))
            .map(|m| m.iter().map(|id| vec![id as i64]).collect::<Rows>())
            .map_err(|e| format!("members: {e}")),
    });
    (got.map(sorted), t.counters().clone())
}

fn differ(got: &Rows, want: &Rows) -> String {
    let g: BTreeSet<&Vec<i64>> = got.iter().collect();
    let w: BTreeSet<&Vec<i64>> = want.iter().collect();
    let only_got: Vec<_> = g.difference(&w).take(5).collect();
    let only_want: Vec<_> = w.difference(&g).take(5).collect();
    format!(
        "{} row(s) against the records' {}; only in the answer {only_got:?}, only in the records {only_want:?}",
        got.len(),
        want.len()
    )
}

fn said(got: &Result<Rows, String>, want: &Rows) -> String {
    match got {
        Ok(g) if g == want => format!("as the records ({} row(s))", g.len()),
        Ok(g) => format!("WRONG: {}", differ(g, want)),
        Err(e) => format!("FAILED: {e}"),
    }
}

/// The record the reader reads first.
#[derive(Clone, Copy, Debug)]
enum Probe {
    Node(u64),
    Rel(u64),
}

fn fingerprint(g: &Graph, p: Probe) -> String {
    match p {
        Probe::Node(id) => format!("{:?}", g.node(id).ok().flatten()),
        Probe::Rel(id) => format!("{:?}", g.rel(id).ok().flatten()),
    }
}

/// The record a write changes that exists before it: none for a create.
fn target(f: &Fixture, rig: &Rig, w: Write) -> Option<Probe> {
    match (rig.corpus, w) {
        (_, Write::Create | Write::CreateRel | Write::CreateLone) => None,
        (Corpus::TopK, _) => Some(Probe::Node(f.other)),
        (_, Write::Set | Write::Delete | Write::RemoveLabel) => Some(Probe::Node(f.nodes[TARGET])),
        (_, Write::AddLabel) => Some(Probe::Node(f.other)),
        (_, Write::DeleteRel | Write::SetRel) => Some(Probe::Rel(f.rels[5])),
    }
}

/// What a write made and the record it changed.
struct Wrote {
    probe: Probe,
    nodes: Vec<u64>,
    rels: Vec<u64>,
}

fn write(f: &Fixture, rig: &Rig, w: Write) -> Wrote {
    let g = &f.g;
    let mut nodes = Vec::new();
    let mut rels = Vec::new();
    let probe = match (rig.corpus, w) {
        (Corpus::TopK, Write::Create) => {
            let id = g
                .create_node(&["Message".to_string()], &message(9_000, 4_999))
                .expect("the message");
            rels.push(
                g.create_rel(id, "HAS_CREATOR", f.nodes[11], &BTreeMap::new())
                    .expect("its creator"),
            );
            nodes.push(id);
            Probe::Node(id)
        }
        (Corpus::TopK, Write::Delete) => {
            g.delete_node(f.other, true).expect("the delete");
            Probe::Node(f.other)
        }
        (Corpus::TopK, Write::Set) => {
            g.set_prop(true, f.other, "creationDate", &Value::Int(4_999))
                .expect("the set");
            Probe::Node(f.other)
        }
        (Corpus::TopK, other) => panic!("{other:?} is not written to the top-k corpus"),
        (_, Write::Set) => {
            for (p, v) in rig.set {
                g.set_prop(true, f.nodes[TARGET], p, &v.value())
                    .expect("the set");
            }
            Probe::Node(f.nodes[TARGET])
        }
        (_, Write::Create) => {
            let id = g
                .create_node(&["Item".to_string()], &fresh())
                .expect("the create");
            nodes.push(id);
            Probe::Node(id)
        }
        (_, Write::Delete) => {
            g.delete_node(f.nodes[TARGET], true).expect("the delete");
            Probe::Node(f.nodes[TARGET])
        }
        (_, Write::AddLabel) => {
            g.add_labels(f.other, &["Item".to_string()])
                .expect("the label added");
            Probe::Node(f.other)
        }
        (_, Write::RemoveLabel) => {
            g.remove_labels(f.nodes[TARGET], &["Item".to_string()])
                .expect("the label removed");
            Probe::Node(f.nodes[TARGET])
        }
        (_, Write::CreateRel) => {
            let mut p = link(NEW);
            p.insert("e".to_string(), vector(&Q));
            let id = g
                .create_rel(f.nodes[5], "LINK", f.nodes[9], &p)
                .expect("the link");
            rels.push(id);
            Probe::Rel(id)
        }
        (_, Write::DeleteRel) => {
            g.delete_rel(f.rels[5]).expect("the link deleted");
            Probe::Rel(f.rels[5])
        }
        (_, Write::SetRel) => {
            for (p, v) in rig.rel_set {
                g.set_prop(false, f.rels[5], p, &v.value())
                    .expect("the link's set");
            }
            Probe::Rel(f.rels[5])
        }
        (_, Write::CreateLone) => {
            let lone = BTreeMap::from([("key".to_string(), Value::Int(NEW))]);
            let id = g
                .create_node(&["Lone".to_string()], &lone)
                .expect("the lone node");
            nodes.push(id);
            Probe::Node(id)
        }
    };
    Wrote { probe, nodes, rels }
}

/// What the session saw while the writer beside was held in its window.
#[derive(Default)]
struct Beside {
    /// Whether the graph had no vintage, a commit publishing, before the
    /// session's first read and after its last.
    publishing_before: bool,
    publishing_after: bool,
    /// Whether the writer beside was still held in its window when the
    /// session's last read ended.
    held_after: bool,
    /// The written record, read FIRST.
    probe: String,
    /// Each statement's answer, and the records' answer read after them.
    answers: Vec<Result<Rows, String>>,
    records: Vec<Rows>,
    counters: Counters,
    /// Why the session has no answers.
    failed: Option<String>,
}

/// Hold a writer beside the session inside its commit's window, on another
/// thread: a transaction of its own creating an `:Elsewhere` node. Then, on
/// this thread, commit `w` in a transaction of its own and read every
/// statement and the records; then let the writer beside go.
fn own_commit_beside_a_held_writer(rig: &Rig, f: &Fixture, w: Write) -> (Beside, Option<Wrote>) {
    let g = &f.g;
    let (entered_tx, entered) = channel::<()>();
    let (release, released) = channel::<()>();
    let held = Arc::new(AtomicBool::new(false));
    let mut seen = Beside::default();
    let mut wrote: Option<Wrote> = None;
    std::thread::scope(|s| {
        let held_in = Arc::clone(&held);
        let beside = s.spawn(move || {
            g.begin_txn().expect("the writer beside: begin");
            let props = BTreeMap::from([("k".to_string(), Value::Int(NEW))]);
            g.create_node(&["Elsewhere".to_string()], &props)
                .expect("the writer beside's node");
            let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
            let fired = Arc::new(AtomicBool::new(false));
            let fired_in = Arc::clone(&fired);
            // Armed only now, so that this transaction's commit is the next
            // one: the session commits only once this window is open.
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                if fired_in.swap(true, Ordering::SeqCst) {
                    return;
                }
                held_in.store(true, Ordering::SeqCst);
                let _ = entered_tx.lock().expect("entered").send(());
                let _ = released.lock().expect("released").recv_timeout(WINDOW_WAIT);
                held_in.store(false, Ordering::SeqCst);
            })));
            let committed = g.commit_txn();
            g.set_commit_window_hook_for_test(None);
            (
                committed.map_err(|e| format!("{e:?}")),
                fired.load(Ordering::SeqCst),
            )
        });
        if entered.recv_timeout(WINDOW_WAIT).is_err() {
            seen.failed = Some("the writer beside opened no window".to_string());
        } else {
            g.begin_txn().expect("begin");
            let done = write(f, rig, w);
            match g.commit_txn() {
                Err(e) => seen.failed = Some(format!("the session's commit: {e:?}")),
                Ok(()) => {
                    seen.publishing_before = g.commits_since_open().is_none();
                    seen.probe = fingerprint(g, done.probe);
                    for a in &rig.asks {
                        let (got, c) = run_ask(g, a);
                        add(&mut seen.counters, &c);
                        seen.answers.push(got);
                    }
                    let mut nodes = f.nodes.clone();
                    nodes.extend(&done.nodes);
                    let mut rels = f.rels.clone();
                    rels.extend(&done.rels);
                    let r = recs(g, &nodes, &rels);
                    seen.records = rig.asks.iter().map(|a| a.oracle(&r)).collect();
                    seen.publishing_after = g.commits_since_open().is_none();
                    seen.held_after = held.load(Ordering::SeqCst);
                }
            }
            wrote = Some(done);
        }
        let _ = release.send(());
        let (committed, fired) = beside.join().expect("the writer beside");
        let beside_failed = match committed {
            Err(e) => Some(format!("the writer beside's commit: {e}")),
            Ok(()) if !fired => Some("the writer beside's commit opened no window".to_string()),
            Ok(()) => None,
        };
        if seen.failed.is_none() {
            seen.failed = beside_failed;
        }
    });
    (seen, wrote)
}

/// One case's outcome.
struct Case {
    /// Whether the warm reads built or served the structure.
    took: bool,
    line: String,
    setup: Vec<String>,
    wrong: Vec<String>,
    timed_out: bool,
}

fn case(rig: &Rig, proof: Proof, restamp: bool, lane: Lane, w: Write) -> Case {
    let at = format!(
        "{}: restamp {}, {w:?}, {lane:?}",
        rig.name,
        if restamp { "on" } else { "off" }
    );
    let mut setup = Vec::new();
    let mut wrong = Vec::new();
    let f = build(rig, restamp);
    in_lane(&f.g, lane);

    // Warm: each statement read twice, each time as the records answer.
    let mut warm = Counters::new();
    for pass in ["cold", "warm"] {
        let r = recs(&f.g, &f.nodes, &f.rels);
        for a in &rig.asks {
            let (got, c) = run_ask(&f.g, a);
            add(&mut warm, &c);
            let want = a.oracle(&r);
            if got.as_ref() != Ok(&want) {
                setup.push(format!(
                    "{at}: {} before the commit ({pass}): {}",
                    a.name(),
                    said(&got, &want)
                ));
            }
        }
    }
    let shows = |keys: &[&str]| keys.iter().map(|k| count_of(&warm, k)).sum::<u64>();
    let served = shows(rig.warm_shows);
    let (took, proved) = match proof {
        Proof::Took => (served > 0, format!("took the structure {}", served > 0)),
        Proof::BuiltAndServed(built) => {
            let built = shows(built);
            (
                built > 0 && served > 0,
                format!(
                    "built the structure {} ({built}), served it {} ({served})",
                    built > 0,
                    served > 0
                ),
            )
        }
        Proof::NoStructure(structure) => {
            let consulted = shows(structure);
            if consulted > 0 {
                setup.push(format!(
                    "{at}: setup: a structure's counters fired while warming ({consulted}), where the read takes the \
                     committed rows"
                ));
            }
            (
                served > 0 && consulted == 0,
                format!(
                    "no cached structure: the committed rows read {} ({served}), a structure consulted {} ({consulted})",
                    served > 0,
                    consulted > 0
                ),
            )
        }
    };

    let before = target(&f, rig, w).map_or_else(|| "None".to_string(), |p| fingerprint(&f.g, p));
    let (seen, wrote) = own_commit_beside_a_held_writer(rig, &f, w);
    let mut timed_out = false;
    let mut told = Vec::new();
    if let Some(why) = &seen.failed {
        timed_out = true;
        setup.push(format!("{at}: setup: {why}"));
    }
    let Some(wrote) = wrote else {
        return Case {
            took,
            line: format!("{at}: {proved}: the session did not commit"),
            setup,
            wrong,
            timed_out,
        };
    };
    let after = fingerprint(&f.g, wrote.probe);
    if before == after {
        setup.push(format!(
            "{at}: setup: the write changed nothing the session could see: {after}"
        ));
    }
    if seen.failed.is_none() {
        if !(seen.publishing_before && seen.publishing_after) {
            setup.push(format!(
                "{at}: setup: no commit was publishing as the session read (before its reads {}, after them {})",
                seen.publishing_before, seen.publishing_after
            ));
        }
        if !seen.held_after {
            // The session's commit or reads waited the writer beside out:
            // every case after would wait as long.
            timed_out = true;
            setup.push(format!(
                "{at}: setup: the writer beside was not held in its window through the session's reads"
            ));
        }
        if seen.probe != after {
            setup.push(format!(
                "{at}: setup: the session did not read its own write first: {}",
                seen.probe
            ));
        }
        for (i, ((a, got), want)) in rig
            .asks
            .iter()
            .zip(&seen.answers)
            .zip(&seen.records)
            .enumerate()
        {
            told.push(format!("a{i} {}", said(got, want)));
            if got.as_ref() != Ok(want) {
                wrong.push(format!(
                    "{at}: {} after the session's own commit, the writer beside in its window: {}",
                    a.name(),
                    said(got, want)
                ));
            }
        }
        let consulted: u64 = rig
            .warm_shows
            .iter()
            .map(|k| count_of(&seen.counters, k))
            .sum();
        told.push(format!("structure counters in the reads {consulted}"));
    }

    // Once the commit is recorded, the answers are the records'.
    let mut nodes = f.nodes.clone();
    nodes.extend(&wrote.nodes);
    let mut rels = f.rels.clone();
    rels.extend(&wrote.rels);
    let r = recs(&f.g, &nodes, &rels);
    for a in &rig.asks {
        let (got, _) = run_ask(&f.g, a);
        let want = a.oracle(&r);
        if got.as_ref() != Ok(&want) {
            wrong.push(format!(
                "{at}: {} after the commit: {}",
                a.name(),
                said(&got, &want)
            ));
        }
    }
    let line = format!(
        "{at}: {proved}: beside the writer in its window {}",
        told.join("; ")
    );
    Case {
        took,
        line,
        setup,
        wrong,
        timed_out,
    }
}

/// Every write, the re-stamp off and on, every lane: every failure is said,
/// then the test fails if there were any.
fn in_every_lane(rig: Rig) {
    in_every_lane_proving(rig, Proof::Took);
}

/// [`in_every_lane`], its warm reads held to `proof`.
fn in_every_lane_proving(rig: Rig, proof: Proof) {
    in_every_lane_proving_restamps(rig, proof, &[false, true]);
}

/// [`in_every_lane_proving`] with the re-stamp off, on, or both, as
/// `restamps` names: the two slowest rigs run each half as a test of its
/// own, side by side, every case of the rig run by one of the two.
fn in_every_lane_proving_restamps(rig: Rig, proof: Proof, restamps: &[bool]) {
    for (i, a) in rig.asks.iter().enumerate() {
        eprintln!("{}: a{i} is {}", rig.name, a.name());
    }
    let (mut cases, mut took, mut wrong_cases) = (0, 0, 0);
    let mut setup = Vec::new();
    let mut wrong = Vec::new();
    let mut by_write: BTreeMap<String, usize> = BTreeMap::new();
    'all: for &w in rig.writes {
        for &restamp in restamps {
            for lane in LANES {
                let c = case(&rig, proof, restamp, lane, w);
                eprintln!("{}", c.line);
                cases += 1;
                took += usize::from(c.took);
                if !c.wrong.is_empty() {
                    wrong_cases += 1;
                    *by_write
                        .entry(format!(
                            "{w:?}, restamp {}",
                            if restamp { "on" } else { "off" }
                        ))
                        .or_default() += 1;
                }
                setup.extend(c.setup);
                wrong.extend(c.wrong);
                if c.timed_out {
                    eprintln!(
                        "{}: the writer beside was not held through a case; the remaining cases are not run",
                        rig.name
                    );
                    break 'all;
                }
            }
        }
    }
    for l in &setup {
        eprintln!("setup failure: {l}");
    }
    for l in &wrong {
        eprintln!("answered unlike the records: {l}");
    }
    let (proved, unproved) = match proof {
        Proof::Took => (
            "took the structure while warming",
            "no case built or served the structure while warming",
        ),
        Proof::BuiltAndServed(_) => (
            "built the structure and were served from it while warming",
            "no case both built the structure and was served from it while warming",
        ),
        Proof::NoStructure(_) => (
            "read the committed rows with no structure consulted while warming",
            "no case showed its read taking the committed rows while warming",
        ),
    };
    eprintln!(
        "{}: {wrong_cases} of {cases} cases answered unlike the records ({by_write:?}); {took} {proved}; {} setup \
         failure(s)",
        rig.name,
        setup.len()
    );
    if !rig.warm_shows.is_empty() {
        assert!(took > 0, "{}: {unproved}, so this proves nothing", rig.name);
    }
    assert!(
        setup.is_empty() && wrong.is_empty(),
        "{}: {} setup failure(s); {wrong_cases} of {cases} cases answered unlike the records",
        rig.name,
        setup.len()
    );
}

const NODE_WRITES: &[Write] = &[
    Write::Set,
    Write::Create,
    Write::Delete,
    Write::AddLabel,
    Write::RemoveLabel,
];
const REL_WRITES: &[Write] = &[
    Write::CreateRel,
    Write::DeleteRel,
    Write::SetRel,
    Write::Delete,
];

#[test]
fn a_columns_rows_and_aggregates_hold_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "columns",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &[
            "CREATE INDEX item_key FOR (i:Item) ON (i.key)",
            "CREATE INDEX item_score FOR (i:Item) ON (i.score)",
        ],
        // The log a property's epoch reads is made by its index's build,
        // which runs on a seek.
        prime: &[
            "MATCH (i:Item) WHERE i.score = 5 RETURN count(i) AS n",
            "MATCH (i:Item) WHERE i.key = 5 RETURN count(i) AS n",
        ],
        asks: vec![
            stmt("MATCH (i:Item) WHERE i.key = 7 RETURN i.score AS s", |r| {
                r.nodes
                    .iter()
                    .filter(|n| n.has("Item") && n.key() == 7)
                    .map(|n| vec![n.int("score").unwrap_or(i64::MIN)])
                    .collect()
            }),
            stmt("MATCH (i:Item) RETURN sum(i.score) AS s", |r| {
                vec![vec![
                    r.nodes
                        .iter()
                        .filter(|n| n.has("Item"))
                        .filter_map(|n| n.int("score"))
                        .sum::<i64>(),
                ]]
            }),
            stmt(
                "MATCH (i:Item) WHERE i.score % 2 = 0 RETURN count(i) AS n",
                |r| count(r.keys("Item", |n| n.int("score").is_some_and(|s| s % 2 == 0))),
            ),
        ],
        set: &[("score", Lit::Int(NEW))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[SERVED],
    });
}

#[test]
fn a_labels_membership_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "membership",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &[],
        prime: &[],
        asks: vec![
            Ask::Members { label: "Item" },
            stmt("MATCH (i:Item) RETURN i.key AS k", |r| {
                r.keys("Item", |_| true)
            }),
        ],
        set: &[],
        rel_set: &[],
        writes: &[
            Write::Create,
            Write::Delete,
            Write::AddLabel,
            Write::RemoveLabel,
        ],
        warm_shows: &[MEMBERS_CURRENT, MEMBERS_STILL],
    });
}

/// The hop's end label is tested against the label's membership snapshot,
/// whichever path the matcher takes (`members` or the borrowed
/// `members_ref`, both counted at a hit as `MEMBERS_CURRENT` or
/// `MEMBERS_STILL`). A counted rejection of a non-member end is not the
/// proof: in the step-0 sweep no case's warm reads counted one, though the
/// window's answers show the membership consulted.
#[test]
fn a_hops_end_label_test_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane_proving(
        Rig {
            name: "membership borrowed by a hop",
            corpus: Corpus::Items { rels: true },
            tf: false,
            ddl: &[],
            prime: &[],
            asks: vec![stmt(
                "MATCH (a:Item {key: 6})-[:LINK]->(b:Item) RETURN b.key AS k",
                |r| r.hop(6, Some("Item")),
            )],
            set: &[],
            rel_set: &[],
            writes: &[Write::AddLabel, Write::RemoveLabel, Write::Delete],
            warm_shows: &[MEMBERS_CURRENT, MEMBERS_STILL],
        },
        Proof::BuiltAndServed(&[MEMBERS_BUILT]),
    );
}

#[test]
fn a_declared_range_seek_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "declared range index",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &[
            "CREATE INDEX item_key FOR (i:Item) ON (i.key)",
            "CREATE INDEX item_name FOR (i:Item) ON (i.name)",
        ],
        prime: &[],
        asks: vec![
            stmt("MATCH (i:Item) WHERE i.key = 5000 RETURN i.key AS k", |r| {
                r.keys("Item", |n| n.key() == NEW)
            }),
            stmt("MATCH (i:Item) WHERE i.key = 7 RETURN i.key AS k", |r| {
                r.keys("Item", |n| n.key() == 7)
            }),
            stmt("MATCH (i:Item {key: 5000}) RETURN count(i) AS n", |r| {
                count(r.keys("Item", |n| n.key() == NEW))
            }),
            stmt(
                "MATCH (i:Item) WHERE i.key >= 4990 RETURN i.key AS k",
                |r| r.keys("Item", |n| n.key() >= 4_990),
            ),
            stmt(
                "MATCH (i:Item) WHERE i.name STARTS WITH 'z' RETURN i.key AS k",
                |r| {
                    r.keys("Item", |n| {
                        n.text("name").is_some_and(|s| s.starts_with('z'))
                    })
                },
            ),
        ],
        set: &[("key", Lit::Int(NEW))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[RANGE_HIT, RANGE_STILL],
    });
}

#[test]
fn an_undeclared_seek_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "undeclared range index",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &[],
        prime: &[],
        asks: vec![
            stmt("MATCH (i:Item {seen: 5000}) RETURN i.key AS k", |r| {
                r.keys("Item", |n| n.int("seen") == Some(NEW))
            }),
            stmt("MATCH (i:Item {seen: 7}) RETURN i.key AS k", |r| {
                r.keys("Item", |n| n.int("seen") == Some(7))
            }),
            stmt(
                "MATCH (i:Item) WHERE i.seen = 5000 RETURN i.key AS k",
                |r| r.keys("Item", |n| n.int("seen") == Some(NEW)),
            ),
        ],
        set: &[("seen", Lit::Int(NEW))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[RANGE_HIT, RANGE_STILL],
    });
}

#[test]
fn an_index_ordered_top_k_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "index-ordered top-k",
        corpus: Corpus::TopK,
        tf: false,
        ddl: &[],
        prime: &[],
        asks: vec![stmt(TOP_K, top_k)],
        set: &[],
        rel_set: &[],
        writes: &[Write::Set, Write::Create, Write::Delete],
        warm_shows: &["interp.pipeline index-ordered topk served stage 2"],
    });
}

#[test]
fn a_composite_seek_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "composite index",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &["CREATE INDEX item_ab FOR (i:Item) ON (i.a, i.b)"],
        prime: &[],
        asks: vec![
            stmt(
                "MATCH (i:Item {a: 'a5000', b: 'b5000'}) RETURN i.key AS k",
                |r| {
                    r.keys("Item", |n| {
                        n.text("a") == Some("a5000") && n.text("b") == Some("b5000")
                    })
                },
            ),
            stmt("MATCH (i:Item {a: 'a7', b: 'b7'}) RETURN i.key AS k", |r| {
                r.keys("Item", |n| {
                    n.text("a") == Some("a7") && n.text("b") == Some("b7")
                })
            }),
            stmt(
                "MATCH (i:Item {a: 'a5000', b: 'b5000'}) RETURN count(i) AS n",
                |r| {
                    count(r.keys("Item", |n| {
                        n.text("a") == Some("a5000") && n.text("b") == Some("b5000")
                    }))
                },
            ),
        ],
        set: &[("a", Lit::Str("a5000")), ("b", Lit::Str("b5000"))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[
            "interp.columnar seek probed a declared composite",
            "interp.seed probed a declared composite",
            "interp.columnar covered count sought a composite",
            "graph.composite index derived",
            "graph.composite index cache hit",
            "graph.composite index still current",
        ],
    });
}

#[test]
fn a_node_vector_query_holds_its_own_commit_beside_a_held_writer() {
    // Only an identical vector scores above 0.99 under any metric, and the
    // node holding `Q` is the one keyed `NEW` (`Q2`, the target), so the
    // records answer by key.
    in_every_lane(Rig {
        name: "node vector index",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &["CREATE VECTOR INDEX emb FOR (i:Item) ON i.e"],
        prime: &[],
        asks: vec![
            stmt(
                "CALL db.index.vector.queryNodes('emb', 5, [1.0, 0.0, 0.0, 0.0]) YIELD node, score \
                 WITH node, score WHERE score > 0.99 RETURN node.key AS k",
                |r| r.keys("Item", |n| n.key() == NEW),
            ),
            stmt(
                "CALL db.index.vector.queryNodes('emb', 5, [0.0, 0.0, 0.0, 1.0]) YIELD node, score \
                 WITH node, score WHERE score > 0.99 RETURN node.key AS k",
                |r| r.keys("Item", |n| n.key() == TARGET as i64),
            ),
        ],
        set: &[("key", Lit::Int(NEW)), ("e", Lit::Vector(Q))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[
            "graph.vector index still current",
            "graph.vector exact index cached",
            "graph.vector ann index builds",
            "graph.vector index incrementally maintained",
        ],
    });
}

fn fulltext_asks() -> Vec<Ask> {
    vec![
        stmt(
            "CALL db.index.fulltext.queryNodes('ft', 'zebra') YIELD node RETURN node.key AS k",
            |r| r.keys("Item", |n| has_token(n.text("text"), "zebra")),
        ),
        stmt(
            "CALL db.index.fulltext.queryNodes('ft', 'word7') YIELD node RETURN node.key AS k",
            |r| r.keys("Item", |n| has_token(n.text("text"), "word7")),
        ),
    ]
}

#[test]
fn a_bm25_fulltext_query_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "fulltext over the term index",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &["CREATE FULLTEXT INDEX ft FOR (i:Item) ON EACH [i.text]"],
        prime: &[],
        asks: fulltext_asks(),
        set: &[("text", Lit::Str("zebra"))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[
            "graph.term index cache hit",
            "graph.fulltext answered from the index",
        ],
    });
}

/// A term-frequency fulltext index is answered by a scan of its label that
/// walks the label's committed membership rows by key (`nodes_by_label`,
/// `label_ids`, `walk_ids`) and reads each node's record: no cached
/// structure is built or consulted, so the row is a control, and its warm
/// reads must show the walk and no membership snapshot.
fn term_frequency_rig() -> Rig {
    Rig {
        name: "fulltext over the label",
        corpus: Corpus::Items { rels: false },
        tf: true,
        ddl: &["CREATE FULLTEXT INDEX ft FOR (i:Item) ON EACH [i.text]"],
        prime: &[],
        asks: fulltext_asks(),
        set: &[("text", Lit::Str("zebra"))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[LABEL_WALKED],
    }
}

const TERM_FREQUENCY_PROOF: Proof = Proof::NoStructure(&[MEMBERS_BUILT, MEMBERS_CURRENT, MEMBERS_STILL]);

#[test]
fn a_term_frequency_fulltext_query_holds_its_own_commit_beside_a_held_writer_restamp_off() {
    in_every_lane_proving_restamps(term_frequency_rig(), TERM_FREQUENCY_PROOF, &[false]);
}

#[test]
fn a_term_frequency_fulltext_query_holds_its_own_commit_beside_a_held_writer_restamp_on() {
    in_every_lane_proving_restamps(term_frequency_rig(), TERM_FREQUENCY_PROOF, &[true]);
}

fn population() -> Ask {
    stmt(
        "MATCH (a)-[r:LINK]->(b) RETURN sum(r.w) AS s, count(r) AS n",
        |r| {
            let ws: Vec<i64> = r.links().filter_map(|l| int_of(&l.props, "w")).collect();
            vec![vec![ws.iter().sum::<i64>(), ws.len() as i64]]
        },
    )
}

#[test]
fn a_relationship_range_read_and_population_hold_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "relationship range index and population",
        corpus: Corpus::Items { rels: true },
        tf: false,
        ddl: &["CREATE INDEX link_w FOR ()-[r:LINK]-() ON (r.w)"],
        prime: &[],
        asks: vec![
            stmt(
                "MATCH ()-[r:LINK]->() WHERE r.w = 5000 RETURN r.w AS k",
                |r| r.link_ws(|l| int_of(&l.props, "w") == Some(NEW)),
            ),
            population(),
        ],
        set: &[],
        rel_set: &[("w", Lit::Int(NEW))],
        writes: REL_WRITES,
        warm_shows: &[POP_BUILT, POP_FROM_TABLE],
    });
}

fn adjacency_rig() -> Rig {
    Rig {
        name: "adjacency table",
        corpus: Corpus::Items { rels: true },
        tf: false,
        ddl: &[],
        prime: &[],
        // The population first: on a graph with no build thread it builds
        // the type's table at its first reading, and the others read it.
        asks: vec![
            population(),
            stmt("MATCH (a)-[r:LINK]->(b) RETURN r.w AS k", |r| {
                r.link_ws(|_| true)
            }),
            stmt(
                "MATCH (a:Item {key: 5})-[:LINK]->(b) RETURN b.key AS k",
                |r| r.hop(5, None),
            ),
        ],
        set: &[],
        rel_set: &[("w", Lit::Int(NEW))],
        writes: REL_WRITES,
        warm_shows: &[
            "graph.adjacency tables built",
            "graph.adjacency visit served by a table",
            "graph.rel-driven seed walked the adjacency table",
        ],
    }
}

#[test]
fn an_adjacency_table_holds_its_own_commit_beside_a_held_writer_restamp_off() {
    in_every_lane_proving_restamps(adjacency_rig(), Proof::Took, &[false]);
}

#[test]
fn an_adjacency_table_holds_its_own_commit_beside_a_held_writer_restamp_on() {
    in_every_lane_proving_restamps(adjacency_rig(), Proof::Took, &[true]);
}

#[test]
fn a_zero_label_count_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "zero label count",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &[],
        prime: &[],
        asks: vec![
            stmt("MATCH (l:Lone) RETURN count(l) AS n", |r| {
                count(r.keys("Lone", |_| true))
            }),
            stmt("MATCH (l:Lone) RETURN l.key AS k", |r| {
                r.keys("Lone", |_| true)
            }),
        ],
        set: &[],
        rel_set: &[],
        writes: &[Write::CreateLone],
        warm_shows: &[],
    });
}

#[test]
fn second_set_a_trigram_seek_holds_its_own_commit_beside_a_held_writer() {
    in_every_lane(Rig {
        name: "trigram index (second set)",
        corpus: Corpus::Items { rels: false },
        tf: false,
        ddl: &["CREATE TEXT INDEX item_name_text FOR (i:Item) ON (i.name)"],
        prime: &[],
        asks: vec![
            stmt(
                "MATCH (i:Item) WHERE i.name CONTAINS 'z50' RETURN i.key AS k",
                |r| {
                    r.keys("Item", |n| {
                        n.text("name").is_some_and(|s| s.contains("z50"))
                    })
                },
            ),
            stmt(
                "MATCH (i:Item) WHERE i.name CONTAINS '0007' RETURN i.key AS k",
                |r| {
                    r.keys("Item", |n| {
                        n.text("name").is_some_and(|s| s.contains("0007"))
                    })
                },
            ),
        ],
        set: &[("name", Lit::Str("z5000"))],
        rel_set: &[],
        writes: NODE_WRITES,
        warm_shows: &[
            "graph.trigram index cache hit",
            "graph.trigram index still current",
        ],
    });
}

#[test]
fn second_set_a_relationship_vector_query_holds_its_own_commit_beside_a_held_writer() {
    // The link holding `Q` is the one whose `w` is `NEW`, as for nodes.
    in_every_lane(Rig {
        name: "relationship vector index (second set)",
        corpus: Corpus::Items { rels: true },
        tf: false,
        ddl: &["CREATE VECTOR INDEX rv FOR ()-[r:LINK]-() ON r.e"],
        prime: &[],
        asks: vec![stmt(
            "CALL db.index.vector.queryRelationships('rv', 5, [1.0, 0.0, 0.0, 0.0]) YIELD relationship, score \
             WITH relationship, score WHERE score > 0.99 RETURN relationship.w AS k",
            |r| r.link_ws(|l| int_of(&l.props, "w") == Some(NEW)),
        )],
        set: &[],
        rel_set: &[("w", Lit::Int(NEW)), ("e", Lit::Vector(Q))],
        writes: REL_WRITES,
        warm_shows: &[
            "graph.relationship vector index still current",
            "graph.vector exact index cached",
            "graph.vector index still current",
        ],
    });
}
