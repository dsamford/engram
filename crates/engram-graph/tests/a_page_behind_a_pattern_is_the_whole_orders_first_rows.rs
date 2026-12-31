#![allow(clippy::disallowed_methods)]
//! THE PAGE OF `MATCH .. (f)-->(m) .. ORDER BY m.day .. LIMIT k` IS CUT FROM ALL THE ROWS THERE ARE, whether the road
//! that is there for it (`Graph::set_ordered_page_behind`) gathers it a part of the rows before the last hop at a
//! time or walks an index over the first key.
//!
//! Over drawn graphs and statements each answer is held to TWO others: the same statement with the road off, and a
//! plain model, which makes every row from lists of nodes and relationships, sorts them by the statement's keys and
//! cuts. The keys of a page are the model's, place by place, and its rows are rows there are, none more often than
//! it is there. So which of the rows stand that tie with the page's first or last is left open, and nothing else.
//!
//! THREE SETTINGS: a graph that is written to between two statements; a transaction, after its own writes; and beside
//! another session that commits without a pause. There a statement reads what is committed as it runs, so a page may
//! hold some of before and some of after. It is held to all that was committed while it ran: each row by relationships
//! that were there, with values its nodes had; every row that nothing touched, and that comes before the last on
//! the page, is on it; those are in their order. A page of no one state is counted as mixed.
//!
//! In a transaction that has written neither way of the road is taken, as no columnar one is: what is held there is
//! that it is not, and that every answer has the transaction's own writes.
//!
//! A read whose nodes and relationships are deleted under it at each of its nine runs is answered the conflict, by
//! either road, and a server hands that to its client. Such a one is counted, and asked again with the other session
//! at rest, where it has to be answered, and rightly.
//!
//! Which road was taken is told by its counters. `ENGRAM_SEED` gives another seed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::pipeline::always_walk_for_the_first_rows_for_test;
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SEED: u64 = 0x5e7_0a9e;

const GATHERED: &str = "interp.pipeline first rows behind a set gathered";
const IN_PARTS: &str = "interp.pipeline first rows behind a set gathered a part at a time";
const WALKED: &str = "interp.pipeline first rows behind a set by an index";
const GAVE_UP: &str = "interp.pipeline first rows: the walk was given up, every end is gathered";
const MOVED: &str = "interp.pipeline first rows: an end moved as the index was walked, every end is gathered";
const RUN_AGAIN: &str = "interp.a read met an entity another's commit took, and was run again";

type Params = BTreeMap<String, Value>;

// ─── The draw ───────────────────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn of(parts: &[u64]) -> Rng {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for p in parts {
            r.0 ^= p.wrapping_mul(0xff51_afd7_ed55_8ccd);
            r.below(2);
            r.below(2);
        }
        r
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }

    /// True `n` times in a hundred.
    fn in_100(&mut self, n: usize) -> bool {
        self.below(100) < n
    }

    fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())].clone()
    }
}

fn seed() -> u64 {
    let Ok(text) = std::env::var("ENGRAM_SEED") else {
        return SEED;
    };
    let read = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    read.unwrap_or_else(|e| panic!("ENGRAM_SEED `{text}`: {e}"))
}

/// The kinds a graph's `day` is of. The last holds every kind.
const LOTS: usize = 6;

/// A `day`: few of them, so that many tie; or none.
fn a_day(rng: &mut Rng, lot: usize) -> Option<Value> {
    let n = rng.below(6) as i64;
    match lot {
        0 => Some(Value::Int(n)),
        1 => Some(rng.pick(&[
            Value::Float(-0.0),
            Value::Float(0.0),
            Value::Int(0),
            Value::Float(f64::NAN),
            Value::Float(2.5),
            Value::Int(2),
            Value::Float(2.0),
            Value::Float(-1.5),
        ])),
        2 => Some(Value::Str(format!("day {n}"))),
        3 => Some(a_zoned(n)),
        4 => (n > 1).then_some(Value::Int(n)),
        _ => match rng.below(9) {
            0 | 1 => Some(Value::Int(n)),
            2 => Some(Value::Float(n as f64 + 0.5)),
            3 => Some(Value::Float(f64::NAN)),
            4 => Some(Value::Str(format!("day {n}"))),
            5 => Some(Value::Bool(n > 2)),
            6 => Some(Value::List(Arc::new((0..=n % 3).map(Value::Int).collect()))),
            7 => Some(if n > 2 { a_zoned(n) } else { Value::Date(20_000 + n) }),
            _ => None,
        },
    }
}

/// One instant in two, under two offsets.
fn a_zoned(n: i64) -> Value {
    Value::DateTime { epoch_seconds: 1_000 + n / 2, nanos: 0, offset_seconds: 3_600 * (n % 2) as i32, zone: None }
}

fn a_tag(rng: &mut Rng) -> Option<Value> {
    rng.pick(&[None, Some(Value::Int(0)), Some(Value::Int(1)), Some(Value::Float(1.0)), Some(Value::Int(2))])
}

// ─── The order and the conditions, written out here ─────────────────────────

/// Where a kind stands in ORDER BY: numbers, texts, booleans, dates, zoned dates, lists, and null last.
fn kind(v: &Value) -> u8 {
    match v {
        Value::Int(_) | Value::Float(_) => 0,
        Value::Str(_) => 1,
        Value::Bool(_) => 2,
        Value::Date(_) => 3,
        Value::DateTime { .. } => 4,
        Value::List(_) => 5,
        Value::Null => 6,
        other => panic!("the model has no order for {other:?}"),
    }
}

/// A number small enough to be told as a float.
fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// ORDER BY's order of two values: total. Every NaN is one, above all numbers; -0.0 is below 0.0 and 0, which tie.
fn in_order(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Str(a), Value::Str(b)) => a.cmp(b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Date(a), Value::Date(b)) => a.cmp(b),
        (
            Value::DateTime { epoch_seconds: a, offset_seconds: of_a, .. },
            Value::DateTime { epoch_seconds: b, offset_seconds: of_b, .. },
        ) => (a, of_a).cmp(&(b, of_b)),
        (Value::List(a), Value::List(b)) => {
            let first = a.iter().zip(b.iter()).map(|(x, y)| in_order(x, y)).find(|o| o.is_ne());
            first.unwrap_or(a.len().cmp(&b.len()))
        }
        _ => match (number(a), number(b)) {
            (Some(a), Some(b)) => match (a.is_nan(), b.is_nan()) {
                (false, false) => a.total_cmp(&b),
                (a, b) => a.cmp(&b),
            },
            _ => kind(a).cmp(&kind(b)),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn text(self) -> &'static str {
        match self {
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
        }
    }

    fn turned(self) -> Op {
        match self {
            Op::Lt => Op::Gt,
            Op::Le => Op::Ge,
            Op::Gt => Op::Lt,
            Op::Ge => Op::Le,
        }
    }
}

/// Whether `v op c` is true: of two kinds, of a null or of a NaN it is not.
fn is_true(v: &Value, op: Op, c: &Value) -> bool {
    let order = match (number(v), number(c)) {
        (Some(a), Some(b)) => a.partial_cmp(&b),
        _ if kind(v) == kind(c) && !matches!(v, Value::Null) => Some(in_order(v, c)),
        _ => None,
    };
    order.is_some_and(|o| match op {
        Op::Lt => o.is_lt(),
        Op::Le => o.is_le(),
        Op::Gt => o.is_gt(),
        Op::Ge => o.is_ge(),
    })
}

// ─── A graph in plain lists ─────────────────────────────────────────────────

type Props = BTreeMap<&'static str, Value>;

#[derive(Clone, Debug)]
struct Node {
    id: u64,
    labels: Vec<&'static str>,
    /// `no`, its own, which nothing changes; `day`, `rank` and `tag`, where it has them.
    props: Props,
    there: bool,
}

#[derive(Clone, Debug)]
struct Rel {
    id: u64,
    ty: &'static str,
    from: usize,
    to: usize,
    props: Props,
    there: bool,
}

#[derive(Clone, Default)]
struct State {
    nodes: Vec<Node>,
    rels: Vec<Rel>,
}

/// One write, by the places of what it writes: one commit where nothing else is open.
#[derive(Clone, Debug)]
enum Write {
    Node(Node),
    Rel(Rel),
    Set { node: usize, key: &'static str, to: Option<Value> },
    Cut(usize),
    /// The node with its relationships.
    Sink(usize),
}

fn value(props: &Props, key: &str) -> Value {
    props.get(key).cloned().unwrap_or(Value::Null)
}

fn owned(props: &Props) -> BTreeMap<String, Value> {
    props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

impl State {
    fn write(&mut self, w: &Write) {
        match w {
            Write::Node(n) => self.nodes.push(n.clone()),
            Write::Rel(r) => self.rels.push(r.clone()),
            Write::Set { node, key, to } => {
                match to {
                    Some(v) => self.nodes[*node].props.insert(*key, v.clone()),
                    None => self.nodes[*node].props.remove(key),
                };
            }
            Write::Cut(rel) => self.rels[*rel].there = false,
            Write::Sink(node) => {
                self.nodes[*node].there = false;
                self.rels.iter_mut().filter(|r| r.from == *node || r.to == *node).for_each(|r| r.there = false);
            }
        }
    }

    /// `w` in the graph too.
    fn commit(&mut self, g: &Graph, w: &Write) {
        self.write(w);
        match w {
            Write::Node(n) => {
                let labels: Vec<String> = n.labels.iter().map(|l| l.to_string()).collect();
                let id = g.create_node(&labels, &owned(&n.props)).expect("a node is made");
                self.nodes.last_mut().expect("just made").id = id;
            }
            Write::Rel(r) => {
                let (from, to) = (self.nodes[r.from].id, self.nodes[r.to].id);
                let id = g.create_rel(from, r.ty, to, &owned(&r.props)).expect("a relationship is made");
                self.rels.last_mut().expect("just made").id = id;
            }
            Write::Set { node, key, to } => {
                g.set_prop(true, self.nodes[*node].id, key, to.as_ref().unwrap_or(&Value::Null)).expect("a property is set");
            }
            Write::Cut(rel) => {
                g.delete_rel(self.rels[*rel].id).expect("a relationship is deleted");
            }
            Write::Sink(node) => {
                g.delete_node(self.nodes[*node].id, true).expect("a node is deleted");
            }
        }
    }

    fn a_node(&self, rng: &mut Rng, label: &'static str, lot: usize) -> Write {
        let mut labels = vec![label];
        if label == "Entry" && rng.in_100(30) {
            labels.push("Kept");
        }
        let mut props = Props::from([("no", Value::Int(self.nodes.len() as i64))]);
        for (key, v) in [("day", a_day(rng, lot)), ("rank", a_day(rng, LOTS - 1)), ("tag", a_tag(rng))] {
            props.extend(v.map(|v| (key, v)));
        }
        Write::Node(Node { id: 0, labels, props, there: true })
    }

    fn a_rel(&self, rng: &mut Rng, ty: &'static str, from: usize, to: usize) -> Write {
        let props = Props::from([("no", Value::Int(self.rels.len() as i64)), ("hour", Value::Int(rng.below(5) as i64))]);
        Write::Rel(Rel { id: 0, ty, from, to, props, there: true })
    }

    /// The nodes there are of `label`.
    fn of(&self, label: &str) -> Vec<usize> {
        (0..self.nodes.len()).filter(|&i| self.nodes[i].there && self.nodes[i].labels.contains(&label)).collect()
    }

    /// A write to a graph that keeps about its size, and neither its first three sailors nor a node a statement
    /// begins at is deleted.
    fn a_write(&self, rng: &mut Rng, lot: usize) -> Write {
        let (sailors, entries) = (self.of("Sailor"), self.of("Entry"));
        let rels: Vec<usize> = (0..self.rels.len()).filter(|&i| self.rels[i].there).collect();
        match rng.below(100) {
            0..=39 => {
                let of = if rng.in_100(80) { &entries } else { &sailors };
                Write::Set { node: rng.pick(of), key: "day", to: a_day(rng, lot) }
            }
            40..=47 => Write::Set { node: rng.pick(&entries), key: "tag", to: a_tag(rng) },
            48..=52 => Write::Set { node: rng.pick(&sailors), key: "rank", to: a_day(rng, LOTS - 1) },
            53..=57 => self.a_node(rng, "Entry", lot),
            58..=61 if entries.len() > 12 => Write::Sink(rng.pick(&entries)),
            62..=80 if rels.len() > 30 => Write::Cut(rng.pick(&rels)),
            // Often to the node made last.
            n => {
                let to = if n % 2 == 0 { entries[entries.len() - 1] } else { rng.pick(&entries) };
                let (from, other) = (rng.pick(&sailors), rng.pick(&sailors));
                if rng.in_100(20) { self.a_rel(rng, "KNOWS", from, other) } else { self.a_rel(rng, "SIGNED", from, to) }
            }
        }
    }
}

fn new_graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// Sailors who know each other and have signed entries: a hub, loops, the same twice over, both ways round. In a
/// `crowd` 1,300 sailors each know the first, who are more rows than a part has.
fn drawn(rng: &mut Rng, lot: usize, crowd: bool) -> (Graph, State) {
    let (g, mut s) = (new_graph(), State::default());
    if rng.in_100(50) {
        g.set_degree_table_after(0);
    }
    let few = 7 + rng.below(12);
    for _ in 0..if crowd { 1_300 } else { few } {
        let w = s.a_node(rng, "Sailor", lot);
        s.commit(&g, &w);
    }
    let sailors = s.of("Sailor");
    for _ in 0..18 + rng.below(40) {
        let w = s.a_node(rng, "Entry", lot);
        s.commit(&g, &w);
    }
    let entries = s.of("Entry");
    let mut rels: Vec<(&'static str, usize, usize)> = Vec::new();
    if crowd {
        rels.extend(sailors[1..].iter().map(|&i| if i % 2 == 0 { ("KNOWS", 0, i) } else { ("KNOWS", i, 0) }));
        rels.extend((0..900).map(|_| ("SIGNED", rng.pick(&sailors), rng.pick(&entries))));
    } else {
        rels.extend((0..few * 2).map(|_| ("KNOWS", rng.pick(&sailors), rng.pick(&sailors))));
        for &e in &entries {
            // The first is the hub.
            for _ in 0..rng.pick(&[0, 1, 1, 2, 3]) {
                rels.push(("SIGNED", if rng.in_100(30) { 0 } else { rng.pick(&sailors) }, e));
            }
        }
    }
    rels.extend([("KNOWS", 1, 1), ("KNOWS", 1, 2), ("KNOWS", 2, 1), ("KNOWS", 1, 2)]);
    rels.extend([("SIGNED", 1, entries[0]), ("SIGNED", 1, entries[0]), ("SIGNED", 2, entries[1])]);
    for (ty, from, to) in rels {
        let w = s.a_rel(rng, ty, from, to);
        s.commit(&g, &w);
    }
    (g, s)
}

/// Have the build thread's turn make the indexes a walk may want.
fn have_the_indexes_built(g: &Graph) {
    g.set_index_build_on_thread(true);
    for (label, prop) in [(Some("Entry"), "day"), (Some("Sailor"), "day"), (None, "day"), (Some("Entry"), "no")] {
        g.ask_for_range_index(label, prop);
    }
    g.build_asked_range_indexes(&|| false);
    g.set_index_build_on_thread(false);
}

// ─── A statement, and what the model makes of it ────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    Out,
    In,
    Both,
}

#[derive(Clone, Debug)]
struct Step {
    types: Vec<&'static str>,
    way: Way,
}

/// What a condition or a key reads: a node of the pattern by its place, or the last hop's relationship.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Of {
    Node(usize),
    Last,
}

#[derive(Clone, Debug)]
enum Cond {
    Is { of: Of, prop: &'static str, op: Op, to: Value, turned: bool },
    IsThere { prop: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Form {
    Plain,
    /// `coalesce(.., 0)`.
    Coalesced,
    /// `toInteger(..)` of a number.
    Whole,
}

#[derive(Clone, Debug)]
struct Key {
    node: usize,
    prop: &'static str,
    form: Form,
    desc: bool,
}

/// How the last hop is asked behind the rest.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Behind {
    OnePath,
    /// As a path of its own in the same MATCH.
    TwoPaths,
    /// In a stage of its own, each source as often as it was reached, or once.
    AStage { once: bool },
}

#[derive(Clone, Debug)]
struct Ask {
    /// `no` of the node it begins at.
    start: Option<i64>,
    before: Vec<Step>,
    last: Step,
    end: Vec<&'static str>,
    behind: Behind,
    /// Whether the last relationship has a name and is returned.
    named: bool,
    conds: Vec<Cond>,
    keys: Vec<Key>,
    skip: usize,
    limit: usize,
}

const NAMES: [&str; 4] = ["q", "p", "f", "m"];

/// One row: its nodes from the first that is returned to the end, and the last hop's relationship.
struct Row {
    nodes: Vec<usize>,
    rel: usize,
}

impl Ask {
    /// How many nodes there are before the end.
    fn sources(&self) -> usize {
        self.before.len() + 1
    }

    fn name(&self, node: usize) -> &'static str {
        NAMES[NAMES.len() - 1 - self.sources() + node]
    }

    /// The first node that is there behind the last hop.
    fn first_told(&self) -> usize {
        if matches!(self.behind, Behind::AStage { .. }) { self.sources() - 1 } else { 0 }
    }

    fn text(&self) -> (String, Params) {
        let mut params = Params::new();
        let step = |s: &Step, name: &str| {
            let inner = format!("[{name}:{}]", s.types.join("|"));
            match s.way {
                Way::Out => format!("-{inner}->"),
                Way::In => format!("<-{inner}-"),
                Way::Both => format!("-{inner}-"),
            }
        };
        let map = self.start.map_or("", |no| {
            params.insert("start".into(), Value::Int(no));
            " {no: $start}"
        });
        let mut first = format!("({}:Sailor{map})", self.name(0));
        for (i, s) in self.before.iter().enumerate() {
            first += &format!("{}({})", step(s, ""), self.name(i + 1));
        }
        let end: String = self.end.iter().map(|l| format!(":{l}")).collect();
        let last = format!("{}(m{end})", step(&self.last, if self.named { "r" } else { "" }));
        let pattern = match self.behind {
            Behind::OnePath => format!("MATCH {first}{last}"),
            Behind::TwoPaths => format!("MATCH {first}, (f){last}"),
            Behind::AStage { once } => format!("MATCH {first} WITH {}f MATCH (f){last}", if once { "DISTINCT " } else { "" }),
        };
        let conds: Vec<String> = self
            .conds
            .iter()
            .enumerate()
            .map(|(i, c)| match c {
                Cond::Is { of, prop, op, to, turned } => {
                    params.insert(format!("c{i}"), to.clone());
                    let of = match of {
                        Of::Node(n) => self.name(*n),
                        Of::Last => "r",
                    };
                    if *turned { format!("$c{i} {} {of}.{prop}", op.turned().text()) } else { format!("{of}.{prop} {} $c{i}", op.text()) }
                }
                Cond::IsThere { prop } => format!("m.{prop} IS NOT NULL"),
            })
            .collect();
        let conds = if conds.is_empty() { String::new() } else { format!(" WHERE {}", conds.join(" AND ")) };
        let mut told: Vec<String> = (self.first_told()..=self.sources()).map(|n| format!("{}.no AS n{n}", self.name(n))).collect();
        if self.named {
            told.push("r.no AS by".into());
        }
        told.extend(self.keys.iter().enumerate().map(|(i, k)| format!("{}.{} AS k{i}", self.name(k.node), k.prop)));
        let keys: Vec<String> = self
            .keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let of = format!("{}.{}", self.name(k.node), k.prop);
                let key = match k.form {
                    // By its column's name or as it is written there.
                    Form::Plain if (i + self.keys.len()).is_multiple_of(2) => format!("k{i}"),
                    Form::Plain => of,
                    Form::Coalesced => format!("coalesce({of}, 0)"),
                    Form::Whole => format!("toInteger({of})"),
                };
                format!("{key}{}", if k.desc { " DESC" } else { "" })
            })
            .collect();
        let skip = if self.skip > 0 { format!(" SKIP {}", self.skip) } else { String::new() };
        (format!("{pattern}{conds} RETURN {} ORDER BY {}{skip} LIMIT {}", told.join(", "), keys.join(", "), self.limit), params)
    }

    /// Every row there is in `s`, in no order. `once`: a pattern takes a relationship once.
    fn rows(&self, s: &State, once: bool) -> Vec<Row> {
        let mut at: Vec<Vec<usize>> = vec![Vec::new(); s.nodes.len()];
        for (i, r) in s.rels.iter().enumerate().filter(|(_, r)| r.there) {
            at[r.from].push(i);
            if r.from != r.to {
                at[r.to].push(i);
            }
        }
        // Each relationship from `node` by `step`, and where it leads.
        let hops = |node: usize, step: &Step| -> Vec<(usize, usize)> {
            let mut out = Vec::new();
            for &i in &at[node] {
                let r = &s.rels[i];
                if !step.types.contains(&r.ty) {
                    continue;
                }
                if r.from == node && step.way != Way::In {
                    out.push((i, r.to));
                }
                // A loop is met once, whichever way it is asked.
                if r.to == node && (step.way == Way::In || (step.way == Way::Both && r.from != r.to)) {
                    out.push((i, r.from));
                }
            }
            out
        };
        let begins = |i: &usize| self.start.is_none_or(|no| value(&s.nodes[*i].props, "no") == Value::Int(no));
        let mut paths: Vec<(Vec<usize>, Vec<usize>)> = s.of("Sailor").into_iter().filter(begins).map(|i| (vec![i], Vec::new())).collect();
        for step in &self.before {
            let mut longer = Vec::new();
            for (nodes, used) in &paths {
                for (rel, to) in hops(nodes[nodes.len() - 1], step) {
                    if !(once && used.contains(&rel)) {
                        longer.push(([nodes.as_slice(), &[to]].concat(), [used.as_slice(), &[rel]].concat()));
                    }
                }
            }
            paths = longer;
        }
        if let Behind::AStage { once } = self.behind {
            // The names before `f` are gone, and so is what was gone over.
            for (nodes, used) in &mut paths {
                let f = nodes[nodes.len() - 1];
                nodes.iter_mut().for_each(|n| *n = f);
                used.clear();
            }
            if once {
                let mut seen = BTreeSet::new();
                paths.retain(|(nodes, _)| seen.insert(nodes[0]));
            }
        }
        let mut rows = Vec::new();
        for (nodes, used) in &paths {
            for (rel, to) in hops(nodes[nodes.len() - 1], &self.last) {
                if once && used.contains(&rel) || !self.end.iter().all(|l| s.nodes[to].labels.contains(l)) {
                    continue;
                }
                rows.push(Row { nodes: [nodes.as_slice(), &[to]].concat(), rel });
            }
        }
        rows
    }

    /// Whether `row` passes every condition in `s`.
    fn passes(&self, s: &State, row: &Row) -> bool {
        self.conds.iter().all(|c| match c {
            Cond::Is { of: Of::Node(n), prop, op, to, .. } => is_true(&value(&s.nodes[row.nodes[*n]].props, prop), *op, to),
            Cond::Is { of: Of::Last, prop, op, to, .. } => is_true(&value(&s.rels[row.rel].props, prop), *op, to),
            Cond::IsThere { prop } => s.nodes[row.nodes[self.sources()]].props.contains_key(prop),
        })
    }

    /// Which nodes and which relationship a row is of, as its first columns tell them.
    fn whose(&self, s: &State, row: &Row) -> Vec<String> {
        let mut told: Vec<String> = row.nodes[self.first_told()..].iter().map(|n| format!("{:?}", value(&s.nodes[*n].props, "no"))).collect();
        if self.named {
            told.push(format!("{:?}", value(&s.rels[row.rel].props, "no")));
        }
        told
    }

    /// All its rows in `s`, by its keys: of each the keys, and the columns as they are printed.
    fn sorted(&self, s: &State) -> Vec<(Vec<Value>, Vec<String>)> {
        let mut rows: Vec<(Vec<Value>, Vec<String>)> = self
            .rows(s, true)
            .iter()
            .filter(|row| self.passes(s, row))
            .map(|row| {
                let raw: Vec<Value> = self.keys.iter().map(|k| value(&s.nodes[row.nodes[k.node]].props, k.prop)).collect();
                let mut told = self.whose(s, row);
                told.extend(raw.iter().map(|v| format!("{v:?}")));
                let by = raw.into_iter().zip(&self.keys).map(|(v, k)| if k.form == Form::Coalesced && matches!(v, Value::Null) { Value::Int(0) } else { v });
                (by.collect(), told)
            })
            .collect();
        rows.sort_by(|a, b| self.compared(&a.0, &b.0));
        rows
    }

    /// Two rows' keys, in the order the statement asks.
    fn compared(&self, a: &[Value], b: &[Value]) -> Ordering {
        let each = self.keys.iter().zip(a.iter().zip(b)).map(|(k, (a, b))| if k.desc { in_order(b, a) } else { in_order(a, b) });
        each.into_iter().find(|o| o.is_ne()).unwrap_or(Ordering::Equal)
    }

    /// Draw one over `s`, whose `day`s are of `lot`. `beside`: a session commits meanwhile, and nothing is skipped.
    fn drawn(rng: &mut Rng, s: &State, lot: usize, crowd: bool, beside: bool) -> Ask {
        let steps = if crowd { rng.pick(&[0, 1, 1]) } else { rng.pick(&[0, 1, 1, 1, 2]) };
        let way = |rng: &mut Rng| rng.pick(&[Way::Out, Way::Out, Way::In, Way::Both]);
        let before: Vec<Step> = (0..steps)
            .map(|_| {
                let types = if !crowd && rng.in_100(15) { vec!["KNOWS", "SIGNED"] } else { vec!["KNOWS"] };
                Step { types, way: if crowd { Way::Both } else { way(rng) } }
            })
            .collect();
        // Back to where it came from only by another relationship; in a crowd that is by none.
        let last = match rng.below(10) {
            0..=5 => Step { types: vec!["SIGNED"], way: rng.pick(&[Way::Out, Way::Out, Way::Out, Way::Both]) },
            6..=8 => Step { types: vec!["KNOWS", "SIGNED"], way: rng.pick(&[Way::Both, Way::Both, Way::Out]) },
            _ => Step { types: vec!["KNOWS"], way: way(rng) },
        };
        let end = match rng.below(10) {
            _ if last.types == ["KNOWS"] => rng.pick(&[vec!["Sailor"], vec![]]),
            0..=5 => vec!["Entry"],
            6 => vec!["Entry", "Kept"],
            _ => vec![],
        };
        let start = if crowd && steps > 0 { Some(0) } else { rng.pick(&[None, None, Some(0), Some(1)]) };
        let behind = match rng.below(20) {
            0..=13 => Behind::OnePath,
            14..=16 => Behind::TwoPaths,
            n => Behind::AStage { once: n % 2 == 0 },
        };
        let (f, m) = (before.len(), before.len() + 1);
        let named = rng.in_100(40);
        let mut conds = Vec::new();
        let a_bound = |rng: &mut Rng| loop {
            // A list has no order among other kinds that a condition could ask, and a boolean none of its own.
            match a_day(rng, lot) {
                Some(Value::List(_) | Value::Bool(_)) | None => {}
                Some(v) => break v,
            }
        };
        let op = |rng: &mut Rng| rng.pick(&[Op::Lt, Op::Le, Op::Gt, Op::Ge]);
        let bounds: &[usize] = if beside { &[1, 1, 2] } else { &[0, 1, 1, 2] };
        for _ in 0..rng.pick(bounds) {
            conds.push(if rng.in_100(25) {
                Cond::IsThere { prop: "day" }
            } else {
                Cond::Is { of: Of::Node(m), prop: "day", op: op(rng), to: a_bound(rng), turned: rng.in_100(30) }
            });
        }
        match rng.below(100) {
            0..=7 => conds.push(Cond::Is { of: Of::Node(m), prop: "no", op: op(rng), to: Value::Int(rng.below(s.nodes.len()) as i64), turned: false }),
            8..=22 => conds.push(Cond::Is { of: Of::Node(f), prop: "no", op: op(rng), to: Value::Int(rng.below(12) as i64), turned: rng.in_100(30) }),
            23..=28 if named => conds.push(Cond::Is { of: Of::Last, prop: "hour", op: op(rng), to: Value::Int(rng.below(5) as i64), turned: false }),
            _ => {}
        }
        let mut keys = vec![Key { node: m, prop: "day", form: Form::Plain, desc: rng.in_100(50) }];
        for _ in 0..rng.below(3) {
            let (node, prop, form) = rng.pick(&[
                (f, "no", Form::Plain),
                (f, "rank", Form::Plain),
                (f, "tag", Form::Coalesced),
                (m, "no", Form::Plain),
                (m, "no", Form::Whole),
                (m, "tag", Form::Plain),
                (m, "tag", Form::Coalesced),
            ]);
            keys.push(Key { node, prop, form, desc: rng.in_100(50) });
        }
        let mut ask = Ask { start, before, last, end, behind, named, conds, keys, skip: 0, limit: 0 };
        let all = ask.sorted(s).len();
        ask.limit = match rng.below(20) {
            0 => 0,
            1 | 2 => 1,
            3 => all,
            4 => all + 1 + rng.below(9),
            5 => all.saturating_sub(1),
            _ => 2 + rng.below(9),
        };
        if !beside && rng.in_100(30) {
            ask.skip = if rng.in_100(10) { all } else { 1 + rng.below(6) };
        }
        ask
    }
}

// ─── What an answer is held to ──────────────────────────────────────────────

/// The rows as they are printed, for a NaN is no NaN's equal; or a refusal's words.
type Told = Result<Vec<Vec<String>>, String>;

fn answered(g: &Graph, src: &str, params: &Params) -> Told {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let r = run_stmt(g, &s, params.clone()).map_err(|e| e.to_string())?;
    Ok(r.rows.iter().map(|row| row.iter().map(|v| format!("{v:?}")).collect()).collect())
}

/// The road's answer and what it counted, and the answer without it.
fn both_roads(g: &Graph, src: &str, params: &Params, walk: bool) -> (Told, BTreeMap<String, u64>, Told) {
    let (on, c) = by_the_road(g, src, params, walk);
    (on, c, without_it(g, src, params))
}

fn by_the_road(g: &Graph, src: &str, params: &Params, walk: bool) -> (Told, BTreeMap<String, u64>) {
    always_walk_for_the_first_rows_for_test(walk);
    let told = engram_observe::with_counters(|| answered(g, src, params));
    always_walk_for_the_first_rows_for_test(false);
    told
}

fn without_it(g: &Graph, src: &str, params: &Params) -> Told {
    g.set_ordered_page_behind(false);
    let off = answered(g, src, params);
    g.set_ordered_page_behind(true);
    off
}

/// `page` against `all` the rows, sorted: the keys place by place, and each row one there is, no oftener than it is.
fn is_cut_from(ask: &Ask, all: &[(Vec<Value>, Vec<String>)], page: &[Vec<String>]) -> Result<(), String> {
    let from = ask.skip.min(all.len());
    let want = &all[from..from.saturating_add(ask.limit).min(all.len())];
    if page.len() != want.len() {
        return Err(format!("{} rows and not {}", page.len(), want.len()));
    }
    let mut left: BTreeMap<&[String], (&[Value], usize)> = BTreeMap::new();
    for (keys, told) in all {
        left.entry(told).or_insert((keys, 0)).1 += 1;
    }
    for (at, (row, (keys, wanted))) in page.iter().zip(want).enumerate() {
        let Some((has, times)) = left.get_mut(row.as_slice()) else {
            return Err(format!("row {at} is none there is: {row:?}"));
        };
        if ask.compared(has, keys).is_ne() {
            return Err(format!("row {at} is {row:?}, whose keys are not those of {wanted:?}"));
        }
        if *times == 0 {
            return Err(format!("row {at} stands more often than it is there: {row:?}"));
        }
        *times -= 1;
    }
    Ok(())
}

// ─── The count ──────────────────────────────────────────────────────────────

#[derive(Default)]
struct Tally {
    setting: &'static str,
    seed: u64,
    answered: u64,
    refused: BTreeMap<String, u64>,
    gathered: u64,
    parts: u64,
    walked: u64,
    gave_up: u64,
    moved: u64,
    /// Statements by what they are drawn for.
    met: BTreeMap<&'static str, u64>,
    wrong: Vec<String>,
}

impl Tally {
    fn of(setting: &'static str) -> Tally {
        Tally { setting, seed: seed(), ..Tally::default() }
    }

    fn met(&mut self, what: &'static str, is: bool) {
        *self.met.entry(what).or_default() += u64::from(is);
    }

    fn roads(&mut self, c: &BTreeMap<String, u64>) {
        let has = |k: &str| u64::from(c.get(k).copied().unwrap_or(0) > 0);
        self.gathered += has(GATHERED);
        self.parts += has(IN_PARTS);
        self.walked += has(WALKED);
        self.gave_up += has(GAVE_UP);
        self.moved += has(MOVED);
    }

    /// What there was to get wrong in `ask`, whose rows are `all`.
    fn drawn(&mut self, ask: &Ask, s: &State, all: &[(Vec<Value>, Vec<String>)]) {
        let (from, to) = (ask.skip, ask.skip + ask.limit);
        let ties = |at: usize| at > 0 && at < all.len() && ask.compared(&all[at - 1].0, &all[at].0).is_eq();
        self.met("a tie over the page's edge", ask.limit > 0 && (ties(from) || ties(to)));
        self.met("the first key alone ties there", ask.limit > 0 && to > 0 && to < all.len() && in_order(&all[to - 1].0[0], &all[to].0[0]).is_eq() && !ties(to));
        self.met("a row twice over", all.windows(2).any(|w| w[0].1 == w[1].1));
        self.met("a relationship gone over twice turned away", !ask.before.is_empty() && ask.rows(s, false).len() > ask.rows(s, true).len());
        self.met("LIMIT 0", ask.limit == 0);
        self.met("LIMIT at or past all", ask.limit > 0 && to >= all.len());
        self.met("SKIP", ask.skip > 0);
        self.met("a null key on the page", all.iter().skip(from).take(ask.limit).any(|(k, _)| matches!(k[0], Value::Null)));
        self.met("no row", all.is_empty());
        self.met("two hops before", ask.before.len() == 2);
        self.met("a stage of its own", matches!(ask.behind, Behind::AStage { .. }));
        self.met("a condition on the relationship", ask.conds.iter().any(|c| matches!(c, Cond::Is { of: Of::Last, .. })));
    }

    fn wrong(&mut self, whose: &str, src: &str, params: &Params, why: &str, page: &Told) {
        self.wrong.push(format!("{whose}: {why}\n  `{src}` {params:?}\n  gave {page:?}"));
    }

    /// Say what was counted, and fail where an answer was wrong. Answers too few of are too few whoever is right.
    fn tell(&self, least: u64) {
        let of = self.setting;
        let refused: u64 = self.refused.values().sum();
        let kinds: Vec<String> = self.refused.iter().map(|(k, n)| format!("{n} {k}")).collect();
        println!(
            "COUNTED {of} answered-both {} refused-both {refused} ({}) hard-case {} seed {:#x}",
            self.answered,
            kinds.join("; "),
            self.met.get("a tie over the page's edge").copied().unwrap_or(0),
            self.seed
        );
        println!(
            "COUNTED-MORE {of}: gathered {} (in parts {}), by the index {}, walks given up {}, an end moved {}",
            self.gathered, self.parts, self.walked, self.gave_up, self.moved
        );
        println!("COUNTED-MORE {of}: {}", self.met.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", "));
        assert!(self.wrong.is_empty(), "{of}: {} wrong, the first of them:\n{}", self.wrong.len(), self.wrong[..self.wrong.len().min(4)].join("\n"));
        assert_eq!(refused, 0, "{of}: every statement drawn is one that can be answered: {kinds:?}");
        assert!(self.answered >= least, "{of}: only {} answered by both", self.answered);
    }
}

/// Ask `ask` of `g`, which holds `s` and nothing else moves in, of both roads, and hold each to the model.
fn hold(g: &Graph, s: &State, ask: &Ask, walk: bool, where_: &str, t: &mut Tally) {
    let (src, params) = ask.text();
    let all = ask.sorted(s);
    let (on, c, off) = both_roads(g, &src, &params, walk);
    t.roads(&c);
    match (&on, &off) {
        (Ok(page), Ok(whole)) => {
            t.answered += 1;
            t.drawn(ask, s, &all);
            t.met("another choice among ties than without the road", page != whole);
            for (whose, told) in [("the road", page), ("without the road", whole)] {
                if let Err(why) = is_cut_from(ask, &all, told) {
                    t.wrong(whose, &src, &params, &format!("{where_}: {why}; counted {c:?}"), &Ok(told.clone()));
                }
            }
        }
        (Err(a), Err(b)) if a == b => *t.refused.entry(a.clone()).or_default() += 1,
        _ => t.wrong("one road alone", &src, &params, &format!("{where_}: refused, and without the road {off:?}"), &on),
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

/// A graph that is written to between two statements, with the indexes there, behind the writes, declared and not
/// built, or none.
#[test]
fn a_page_is_cut_from_all_the_rows() {
    let mut t = Tally::of("a graph at rest");
    for at in 0..44u64 {
        let rng = &mut Rng::of(&[seed(), 1, at]);
        let (lot, crowd) = (((at + at / 9) % LOTS as u64) as usize, at % 9 == 8);
        let (g, mut s) = drawn(rng, lot, crowd);
        // Three graphs in four have the indexes; of the others every second declares one, which nobody has built.
        let indexed = at % 4 != 3;
        if at % 8 == 3 {
            run_stmt(&g, &parse_any("CREATE INDEX FOR (m:Entry) ON (m.day)").expect("an index's statement"), Params::new()).expect("an index");
        }
        for turn in 0..16 {
            if turn % 4 == 0 && indexed {
                have_the_indexes_built(&g);
            }
            let ask = Ask::drawn(rng, &s, lot, crowd, false);
            hold(&g, &s, &ask, rng.in_100(85), &format!("graph {at}, statement {turn}"), &mut t);
            for _ in 0..rng.below(4) {
                let w = s.a_write(rng, lot);
                s.commit(&g, &w);
            }
        }
    }
    t.tell(600);
    assert!(t.gathered * 5 >= t.answered && t.walked * 5 >= t.answered, "one way of the road is hardly taken");
    assert!(t.parts > 0, "no page was gathered in more than one part");
    for what in ["a tie over the page's edge", "the first key alone ties there", "a row twice over", "a relationship gone over twice turned away", "a null key on the page"] {
        assert!(t.met[what] > 0, "never met: {what}");
    }
}

/// Inside a transaction that has written, which is rolled back: the road is never taken, and every answer is right.
#[test]
fn a_page_in_a_transaction_holds_its_own_writes() {
    let mut t = Tally::of("a transaction after its own writes");
    for at in 0..14u64 {
        let rng = &mut Rng::of(&[seed(), 2, at]);
        let (lot, crowd) = ((at % LOTS as u64) as usize, at == 13);
        let (g, first) = drawn(rng, lot, crowd);
        have_the_indexes_built(&g);
        let mut s = first.clone();
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            for turn in 0..16 {
                for _ in 0..if turn == 0 { 12 } else { rng.below(3) } {
                    let w = s.a_write(rng, lot);
                    s.commit(&g, &w);
                }
                let ask = Ask::drawn(rng, &s, lot, crowd, false);
                hold(&g, &s, &ask, true, &format!("graph {at}, statement {turn}"), &mut t);
            }
        });
        g.rollback_owned(txn);
        // And nothing of it is left.
        for turn in 0..2 {
            let ask = Ask::drawn(rng, &first, lot, crowd, false);
            let (src, params) = ask.text();
            let page = by_the_road(&g, &src, &params, true).0;
            let held = page.as_ref().map_err(Clone::clone).and_then(|p| is_cut_from(&ask, &ask.sorted(&first), p));
            if let Err(why) = held {
                t.wrong("the road", &src, &params, &format!("graph {at}, {turn} after the rollback: {why}"), &page);
            }
        }
    }
    t.tell(200);
    assert_eq!((t.gathered, t.walked), (0, 0), "the road reads what is committed, and was taken over the transaction's own writes");
}

/// What was committed while a statement ran: the graph as it began, and the writes since.
struct Window {
    base: State,
    writes: Vec<Write>,
}

/// The most states an answer is looked for in one by one.
const ONE_BY_ONE: usize = 24;

impl Window {
    /// Whether `page` is of one state.
    fn is_of_one_state(&self, ask: &Ask, page: &[Vec<String>]) -> bool {
        let mut s = self.base.clone();
        let mut left = self.writes.iter().take(ONE_BY_ONE);
        loop {
            if is_cut_from(ask, &ask.sorted(&s), page).is_ok() {
                return true;
            }
            match left.next() {
                Some(w) => s.write(w),
                None => return false,
            }
        }
    }

    /// `page` held to all that was committed.
    fn holds(&self, ask: &Ask, page: &[Vec<String>]) -> Result<(), String> {
        // All that was there at any time, and what nothing touched.
        let (mut any, mut steady) = (self.base.clone(), self.base.clone());
        let mut values: BTreeMap<(usize, &'static str), Vec<Value>> = BTreeMap::new();
        for w in &self.writes {
            match w {
                Write::Node(n) => {
                    any.nodes.push(n.clone());
                    steady.nodes.push(Node { there: false, ..n.clone() });
                }
                Write::Rel(r) => {
                    any.rels.push(r.clone());
                    steady.rels.push(Rel { there: false, ..r.clone() });
                }
                Write::Set { node, key, to } => {
                    values.entry((*node, *key)).or_default().push(to.clone().unwrap_or(Value::Null));
                    steady.write(&Write::Sink(*node));
                }
                Write::Cut(_) | Write::Sink(_) => steady.write(w),
            }
        }
        let had = |node: usize, prop: &'static str| -> Vec<Value> {
            let since = values.get(&(node, prop)).into_iter().flatten().cloned();
            std::iter::once(value(&any.nodes[node].props, prop)).chain(since).collect()
        };
        // Each row by nodes and relationships that were there, no oftener than they lead to it, with values they had.
        let mut there: BTreeMap<Vec<String>, (Vec<usize>, usize)> = BTreeMap::new();
        for row in ask.rows(&any, true) {
            let could = ask.conds.iter().all(|c| match c {
                Cond::Is { of: Of::Node(n), prop, op, to, .. } => had(row.nodes[*n], prop).iter().any(|v| is_true(v, *op, to)),
                Cond::Is { of: Of::Last, .. } => ask.passes_the_last(&any, &row),
                Cond::IsThere { prop } => had(row.nodes[ask.sources()], prop).iter().any(|v| !matches!(v, Value::Null)),
            });
            if could {
                there.entry(ask.whose(&any, &row)).or_insert_with(|| (row.nodes.clone(), 0)).1 += 1;
            }
        }
        let whose = ask.sources() + 1 - ask.first_told() + usize::from(ask.named);
        for row in page {
            let (told, keys) = row.split_at(whose);
            let Some((nodes, times)) = there.get_mut(told) else {
                return Err(format!("a row that never was: {row:?}"));
            };
            if *times == 0 {
                return Err(format!("a row more often than it ever was: {row:?}"));
            }
            *times -= 1;
            for (k, cell) in ask.keys.iter().zip(keys) {
                if !had(nodes[k.node], k.prop).iter().any(|v| format!("{v:?}") == *cell) {
                    return Err(format!("a value it never had, {cell}: {row:?}"));
                }
            }
        }
        // Those nothing touched: in their order, and none missing that comes before the last on the page.
        let untouched = ask.sorted(&steady);
        let mut left: BTreeMap<&[String], (&[Value], usize)> = BTreeMap::new();
        for (keys, told) in &untouched {
            left.entry(told).or_insert((keys, 0)).1 += 1;
        }
        let mut last: Option<&[Value]> = None;
        for row in page {
            let Some((keys, times)) = left.get_mut(row.as_slice()) else {
                continue;
            };
            if last.is_some_and(|l| ask.compared(l, keys).is_gt()) {
                return Err(format!("out of its order, though nothing touched it: {row:?}"));
            }
            last = Some(*keys);
            *times = times.saturating_sub(1);
        }
        let is_full = page.len() >= ask.limit;
        for (told, (keys, times)) in &left {
            let must = if is_full { last.is_some_and(|l| ask.compared(keys, l).is_lt()) } else { true };
            if *times > 0 && must {
                return Err(format!("{times} missing of a row nothing touched, before the page's last: {told:?}"));
            }
        }
        Ok(())
    }
}

/// What reads came to whose nodes or relationships another session deleted as they ran, of one road.
#[derive(Default)]
struct Raced {
    /// Runs made again, and the most of them in a read that was answered.
    again: u64,
    most: u64,
    /// Reads answered the conflict: of each, the deletes committed while it ran.
    given_up: Vec<usize>,
}

/// What a read is answered that met something gone at each of its runs.
fn the_conflict() -> String {
    RunError::Graph(GraphError::TxnConflict).to_string()
}

impl Ask {
    /// Whether the conditions on the last relationship, which nothing changes, are true of `row`'s.
    fn passes_the_last(&self, s: &State, row: &Row) -> bool {
        self.conds.iter().all(|c| match c {
            Cond::Is { of: Of::Last, prop, op, to, .. } => is_true(&value(&s.rels[row.rel].props, prop), *op, to),
            _ => true,
        })
    }
}

/// Beside a session that commits without a pause, each write a commit of its own.
#[test]
fn a_page_beside_a_writer_is_of_what_was_committed() {
    let mut t = Tally::of("beside a session that commits");
    let (mut commits, mut windows, mut still, mut mixed) = ([0u64; 2], [0u64; 2], [0u64; 2], [0u64; 2]);
    let (mut asked, mut raced) = (0usize, [Raced::default(), Raced::default()]);
    for at in 0..6u64 {
        let rng = &mut Rng::of(&[seed(), 3, at]);
        let lot = (at % LOTS as u64) as usize;
        let (g, first) = drawn(rng, lot, false);
        // Each write is told of before it is committed, and counted once it is.
        let (told, ended, stop) = (Mutex::new(Vec::<Write>::new()), AtomicUsize::new(0), AtomicBool::new(false));
        // It commits without a pause for as long as a statement runs; the model has no part in that.
        let asking = AtomicBool::new(false);
        std::thread::scope(|on| {
            on.spawn(|| {
                let (mut s, mut rng) = (first.clone(), Rng::of(&[seed(), 4, at]));
                while !stop.load(SeqCst) {
                    if !asking.load(SeqCst) {
                        std::thread::yield_now();
                        continue;
                    }
                    let w = s.a_write(&mut rng, lot);
                    told.lock().expect("the writes").push(w.clone());
                    s.commit(&g, &w);
                    ended.fetch_add(1, SeqCst);
                }
            });
            // The writer ends, whatever becomes of this thread.
            struct Ends<'a>(&'a AtomicBool);
            impl Drop for Ends<'_> {
                fn drop(&mut self) {
                    self.0.store(true, SeqCst);
                }
            }
            let _ends = Ends(&stop);
            let (mut base, mut upto) = (first.clone(), 0);
            for turn in 0..40 {
                asked += 1;
                if turn % 2 == 0 {
                    have_the_indexes_built(&g);
                }
                let mut roads = Vec::new();
                let mut ask = None;
                for with_it in [true, false] {
                    let from = ended.load(SeqCst);
                    told.lock().expect("the writes")[upto..from].iter().for_each(|w| base.write(w));
                    upto = from;
                    let ask = ask.get_or_insert_with(|| Ask::drawn(rng, &base, lot, false, true));
                    let (src, params) = ask.text();
                    asking.store(true, SeqCst);
                    let one = || if with_it { by_the_road(&g, &src, &params, true) } else { engram_observe::with_counters(|| without_it(&g, &src, &params)) };
                    let (page, c) = one();
                    let writes = told.lock().expect("the writes")[from..].to_vec();
                    asking.store(false, SeqCst);
                    if with_it {
                        t.roads(&c);
                    }
                    let (race, again) = (&mut raced[usize::from(!with_it)], c.get(RUN_AGAIN).copied().unwrap_or(0));
                    race.again += again;
                    if page.is_ok() {
                        race.most = race.most.max(again);
                    }
                    let gave_up = page == Err(the_conflict());
                    let deletes = writes.iter().filter(|w| matches!(w, Write::Cut(_) | Write::Sink(_))).count();
                    roads.push((page, Window { base: base.clone(), writes }));
                    if gave_up {
                        race.given_up.push(deletes);
                        let where_ = format!("graph {at}, statement {turn}, answered the conflict after {again} runs more and {deletes} deletes");
                        // The other session ends the write it is at, and makes no more than one after it.
                        let quiet = loop {
                            let from = ended.load(SeqCst);
                            if told.lock().expect("the writes").len() > from {
                                std::thread::yield_now();
                                continue;
                            }
                            let page = one().0;
                            if told.lock().expect("the writes").len() == from {
                                told.lock().expect("the writes")[upto..from].iter().for_each(|w| base.write(w));
                                upto = from;
                                break page;
                            }
                        };
                        let held = quiet.as_ref().map_err(|e| format!("refused, {e}")).and_then(|p| is_cut_from(ask, &ask.sorted(&base), p));
                        if let Err(why) = held {
                            t.wrong(["without the road", "the road"][usize::from(with_it)], &src, &params, &format!("{where_}; asked again with nothing moving: {why}"), &quiet);
                        }
                        if deletes == 0 {
                            t.wrong("the conflict", &src, &params, &format!("{where_}: nothing was deleted that it could have met gone"), &quiet);
                        }
                    }
                }
                let ask = ask.expect("drawn");
                let (src, params) = ask.text();
                match (&roads[0].0, &roads[1].0) {
                    (Ok(_), Ok(_)) => t.answered += 1,
                    // Counted, and held to what it is answered at rest, above.
                    (a, b) if [a, b].into_iter().all(|r| r.as_ref().err().is_none_or(|e| *e == the_conflict())) => {}
                    (Err(a), Err(_)) => *t.refused.entry(a.clone()).or_default() += 1,
                    (a, b) => t.wrong("one road alone", &src, &params, &format!("graph {at}, statement {turn}: refused, and without the road {b:?}"), a),
                }
                for (i, (page, window)) in roads.iter().enumerate() {
                    let Ok(rows) = page else { continue };
                    let whose = ["the road", "without the road"][i];
                    commits[i] += window.writes.len() as u64;
                    windows[i] += u64::from(!window.writes.is_empty());
                    if window.writes.is_empty() {
                        still[i] += 1;
                        if let Err(why) = is_cut_from(&ask, &ask.sorted(&window.base), rows) {
                            t.wrong(whose, &src, &params, &format!("graph {at}, statement {turn}, nothing committed meanwhile: {why}"), page);
                        }
                        continue;
                    }
                    mixed[i] += u64::from(!window.is_of_one_state(&ask, rows));
                    if let Err(why) = window.holds(&ask, rows) {
                        t.wrong(whose, &src, &params, &format!("graph {at}, statement {turn}, {} commits meanwhile: {why}", window.writes.len()), page);
                    }
                }
                if is_answered(&roads) {
                    t.drawn(&ask, &roads[0].1.base, &ask.sorted(&roads[0].1.base));
                }
            }
        });
        // Quiet again: nothing kept beside the commits is left over.
        let mut s = first;
        told.lock().expect("the writes").iter().for_each(|w| s.write(w));
        for turn in 0..6 {
            let ask = Ask::drawn(rng, &s, lot, false, false);
            let (src, params) = ask.text();
            let page = by_the_road(&g, &src, &params, true).0;
            let held = page.as_ref().map_err(Clone::clone).and_then(|p| is_cut_from(&ask, &ask.sorted(&s), p));
            if let Err(why) = held {
                t.wrong("the road", &src, &params, &format!("graph {at}, {turn} once it is quiet: {why}"), &page);
            }
        }
    }
    for (i, whose) in ["the road", "without the road"].into_iter().enumerate() {
        println!(
            "COUNTED-MORE beside a session that commits, {whose}: {} statements with a commit meanwhile, {} commits in them, {} with none; mixed of states {}",
            windows[i], commits[i], still[i], mixed[i]
        );
        let Raced { again, most, given_up } = &raced[i];
        println!(
            "COUNTED-MORE beside a session that commits, {whose}: run again {again} times, at most {most} in a read that was answered; answered the conflict {} of {asked}, with so many deletes meanwhile {given_up:?}",
            given_up.len()
        );
    }
    t.tell(200);
    assert!(raced.iter().all(|r| r.given_up.len() * 10 <= asked), "a read beside the commits is too often answered the conflict");
    assert!(windows[0] * 2 > t.answered, "the other session hardly ever commits while the road is asked");
    assert!(t.gathered * 5 >= t.answered && t.walked > 0, "one way of the road is not taken beside the commits");
}

/// Whether the road's own page is one that was answered.
fn is_answered(roads: &[(Told, Window)]) -> bool {
    roads.first().is_some_and(|(page, _)| page.is_ok())
}

/// MANY PARTS: 3,000 rows before the last hop, each with 300 ends, are 900,000 rows; a part is of some 262,000. The
/// 9,000 that differ stand a hundred times each, and the page's edge cuts through one's hundred.
#[test]
fn a_page_of_many_parts_is_cut_from_all_the_rows() {
    const TIMES: usize = 100;
    let g = new_graph();
    let node = |label: &str, no: i64, day: i64| {
        let props = BTreeMap::from([("no".to_string(), Value::Int(no)), ("day".to_string(), Value::Int(day))]);
        g.create_node(&[label.to_string()], &props).expect("a node")
    };
    let (hub, none) = (node("Sailor", 0, 0), BTreeMap::new());
    let mut all: Vec<(i64, i64, i64)> = Vec::new();
    for f in 1..=30i64 {
        let sailor = node("Sailor", f, 0);
        for _ in 0..TIMES {
            g.create_rel(hub, "KNOWS", sailor, &none).expect("knows");
        }
        for j in 0..300i64 {
            // The best stand with the last of the sailors.
            let (no, day) = (f * 1_000 + j, (f * 300 + j * 7) / 5);
            g.create_rel(sailor, "SIGNED", node("Entry", no, day), &none).expect("signed");
            all.push((day, no, f));
        }
    }
    for (order, desc, skip, limit) in [("m.day DESC, m.no", true, 0usize, 250usize), ("m.day, m.no", false, 130, 5)] {
        all.sort_by_key(|&(day, no, _)| (if desc { -day } else { day }, no));
        let src = format!("MATCH (p:Sailor {{no: 0}})-[:KNOWS]->(f)-[:SIGNED]->(m:Entry) RETURN f.no AS f_no, m.no AS m_no ORDER BY {order} SKIP {skip} LIMIT {limit}");
        let want: Vec<Vec<String>> =
            (skip..skip + limit).map(|i| all[i / TIMES]).map(|(_, no, f)| vec![format!("{:?}", Value::Int(f)), format!("{:?}", Value::Int(no))]).collect();
        let (page, c) = by_the_road(&g, &src, &Params::new(), false);
        let parts = c.get(IN_PARTS).copied().unwrap_or(0) + 1;
        println!("COUNTED-MORE many parts: {parts} parts, SKIP {skip} LIMIT {limit}, ORDER BY {order}");
        assert!(parts >= 4, "the premise: many parts: {c:?}");
        assert_eq!(page, Ok(want), "not the first rows of all there are: `{src}`");
    }
}
