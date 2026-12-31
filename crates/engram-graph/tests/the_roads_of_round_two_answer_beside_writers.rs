#![allow(clippy::disallowed_methods)]
//! FOUR ROADS BESIDE A SESSION THAT COMMITS WITHOUT A PAUSE: a hop from a few nodes, a node's degree
//! from a table, a hop whose ends are known before their records are read, and a list of constants, over
//! drawn graphs, asked outside a transaction, in one at its snapshot, and in one that has written.
//!
//! Every answer, the road's and the general plan's, is held to a plain model of each state committed
//! between its statement's beginning and its end, a transaction's own writes laid over each:
//! - at a SNAPSHOT it is of one state, and all a transaction's answers are of the same one;
//! - ELSEWHERE a statement reads what is committed as it runs, node by node, so beside a commit it may
//!   hold some of what was before and some of what came after. An answer of no one state is counted as
//!   mixed, and is a red only where nothing was committed meanwhile. One that looks like a state from
//!   before its statement is counted too: a mix can, a count above all.
//!
//! WHERE A STATEMENT ORDERS, its rows are held to that order: those of one key in any, and of those a LIMIT
//! cuts, any that are there, each as often as it is there.
//!
//! A STATEMENT MAY BE ANSWERED THE CONFLICT where what it had matched is deleted under it: outside a
//! transaction once it has been run again some times, and in one that can write at the first it meets, for
//! there it is run once. It is no red by itself. The same is asked again, in the same place and by the same
//! plan, with the other session at rest: there it has to be answered, and rightly. The conflict is a red where
//! nothing was deleted while the statement ran, at a snapshot, and where more than one in ten of a plan's
//! statements is answered it. Any other refusal is a red: nothing drawn here raises.
//!
//! Once the other session has ended, every statement asked outside is asked again and held to the last
//! state: nothing a road kept beside the commits is left over.
//!
//! The other session writes to every other node and to its own; the transaction writes to the rest, and
//! rolls back. `ENGRAM_SEED` gives another seed; what the threads make of it differs from run to run.
//!
//! WHAT IT TAKES IS BOUNDED: the other session takes away as much as it makes, and waits where it is some
//! commits past the beginning of the statement that runs; the states no answer is held to go; a statement of
//! more than [`ROWS_MOST`] rows is drawn anew. So many graphs are at work at once as `ENGRAM_THREADS` says, 8
//! where it says nothing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SEED: u64 = 0x9b_c4a7;

type Props = BTreeMap<&'static str, Value>;
type Params = BTreeMap<String, Value>;
type Rows = Vec<Vec<Value>>;

// ─── The roads ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Road {
    Few,
    Degree,
    Ends,
    Lists,
}

const ROADS: [Road; 4] = [Road::Few, Road::Degree, Road::Ends, Road::Lists];

impl Road {
    fn name(self) -> &'static str {
        match self {
            Road::Few => "few",
            Road::Degree => "degree",
            Road::Ends => "ends",
            Road::Lists => "lists",
        }
    }

    /// Its graphs, and the statements of a turn.
    fn share(self) -> (u64, u64) {
        match self {
            Road::Few => (2, 12),
            Road::Degree => (6, 14),
            Road::Ends => (6, 14),
            Road::Lists => (6, 14),
        }
    }

    /// The counters that say it was taken.
    fn taken_by(self) -> &'static [&'static str] {
        match self {
            Road::Few => &["interp.a hop's aggregate was matched from a few nodes and not scanned"],
            Road::Degree => &[
                "graph.degree tables built",
                "graph.degree table built before a statement asked it of many nodes",
                FROM_A_TABLE,
            ],
            Road::Ends => &[
                "graph.constant end set resolved",
                "graph.constant end set served from the memo",
                "interp.matcher bound a hop end from the resolved end set",
                "interp.expansion skipped a peer outside the resolved end set before its frame",
                "interp.expansion read only the edges to a known peer",
                "interp.expansion skipped a non-member peer before its frame",
                "interp.hop to a known end set skipped a start none of its ends reaches",
                "interp.hop to a known end set read the near nodes its ends reach",
                "interp.a hop to an end no node is found nothing",
            ],
            Road::Lists => &[
                "interp.recogniser claimed: a columnar aggregate",
                "interp.recogniser claimed: a columnar projection",
                "interp.recogniser claimed: the columnar pipeline",
                "interp.recogniser claimed: a columnar hop aggregate",
                "cypher.IN tested a held list in place",
                "cypher.IN looked a scalar up in its held list's sorted values",
            ],
        }
    }
}

/// An event, not a counter: a trace holds it.
const FROM_A_TABLE: &str = "graph.degree answered from a table";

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

    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    /// True `n` times in a hundred.
    fn in_100(&mut self, n: u64) -> bool {
        self.below(100) < n
    }

    fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize].clone()
    }
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn list(of: Vec<Value>) -> Value {
    Value::List(Arc::new(of))
}

/// A value of a property that holds every kind, or `None`, where the property is missing.
fn of_any_kind(rng: &mut Rng) -> Option<Value> {
    match rng.below(12) {
        0 | 1 => None,
        2..=5 => Some(Value::Int(1 + rng.below(4) as i64)),
        6 => Some(Value::Float(1.0)),
        7 => Some(Value::Float(2.0)),
        8 => Some(Value::Float(2.5)),
        9 => Some(text(rng.pick(&["1", "2", "a"]))),
        10 => Some(Value::Bool(rng.in_100(50))),
        _ => Some(list(vec![Value::Int(1), Value::Int(2)])),
    }
}

const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];

fn a_name(rng: &mut Rng) -> Option<Value> {
    match rng.below(20) {
        0..=2 => None,
        3 => Some(Value::Int(3)),
        4 => Some(Value::Float(3.0)),
        _ => Some(text(rng.pick(&NAMES))),
    }
}

// ─── A graph, and the same in plain lists ───────────────────────────────────

#[derive(Clone)]
struct Knot {
    id: u64,
    labels: Vec<&'static str>,
    props: Props,
    there: bool,
}

#[derive(Clone)]
struct Rope {
    id: u64,
    ty: &'static str,
    from: usize,
    to: usize,
    props: Props,
    there: bool,
}

/// The graph as the model has it.
#[derive(Clone)]
struct State {
    knots: Vec<Knot>,
    /// Without the ballast's, which touch no node a statement starts at.
    ropes: Vec<Rope>,
    /// The first node that is no ballast, and those after it by what they were made as.
    small: usize,
    sailors: Vec<usize>,
    ports: Vec<usize>,
}

struct Yard {
    g: Arc<Graph>,
    s: State,
    /// How it was made, for a red.
    making: Vec<String>,
    /// The next number: every node and relationship has its own, `no`.
    next: i64,
    /// Places in the lists whose node, or relationship, the other session deleted, for its next.
    free_knots: Vec<usize>,
    free_ropes: Vec<usize>,
    /// How many nodes and relationships were deleted, a node's own with it as one.
    gone: u64,
}

/// `of` put in a free place of `all`, or behind the last: where.
fn put<T>(all: &mut Vec<T>, free: &mut Vec<usize>, of: T) -> usize {
    match free.pop() {
        Some(at) => {
            all[at] = of;
            at
        }
        None => {
            all.push(of);
            all.len() - 1
        }
    }
}

/// Nodes and relationships beside the drawn ones, for the road that is there for a graph of more
/// than 65,536 relationships: they are between `Crate`s and of the type HAULS.
const CRATES: usize = 3_000;
const BALLAST: usize = 66_000;
/// The relationships of the one `Bosun` there: more than a thirty-second of them all.
const OF_THE_GIANT: usize = 2_300;
/// The relationships that make a hub of a node.
const HUB: usize = 25;

fn owned(props: &Props) -> BTreeMap<String, Value> {
    props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

impl Yard {
    fn knot(&mut self, labels: &[&'static str], mut props: Props) -> usize {
        props.insert("no", Value::Int(self.next));
        self.next += 1;
        let names: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        let id = self.g.create_node(&names, &owned(&props)).expect("a node is made");
        let said = (!labels.contains(&"Crate")).then(|| format!("{labels:?} {props:?}"));
        let at = put(&mut self.s.knots, &mut self.free_knots, Knot { id, labels: labels.to_vec(), props, there: true });
        self.making.extend(said.map(|said| format!("node {at} {said}")));
        at
    }

    fn rope(&mut self, from: usize, ty: &'static str, to: usize, rng: &mut Rng, told: bool) -> usize {
        let mut props = Props::new();
        if let Some(v) = of_any_kind(rng) {
            props.insert("load", v);
        }
        if rng.in_100(75) {
            props.insert("tons", Value::Int(rng.below(7) as i64));
        }
        props.insert("no", Value::Int(self.next));
        self.next += 1;
        let id = self.g.create_rel(self.s.knots[from].id, ty, self.s.knots[to].id, &owned(&props)).expect("a relationship is made");
        let said = told.then(|| format!("{from}-{ty}->{to} {props:?}"));
        let at = put(&mut self.s.ropes, &mut self.free_ropes, Rope { id, ty, from, to, props, there: true });
        self.making.extend(said.map(|said| format!("relationship {at} {said}")));
        at
    }

    fn cut(&mut self, rope: usize) {
        if self.s.ropes[rope].there {
            self.g.delete_rel(self.s.ropes[rope].id).expect("a relationship is deleted");
            self.s.ropes[rope].there = false;
            self.gone += 1;
            self.making.push(format!("relationship {rope} deleted"));
        }
    }

    fn sink(&mut self, knot: usize) {
        if self.s.knots[knot].there {
            self.g.delete_node(self.s.knots[knot].id, true).expect("a node is deleted");
            self.s.knots[knot].there = false;
            self.gone += 1;
            for r in self.s.ropes.iter_mut().filter(|r| r.from == knot || r.to == knot) {
                r.there = false;
            }
            self.making.push(format!("node {knot} deleted with its relationships"));
        }
    }

    /// Any drawn node that is there; in the graph with the ballast a crate half the time.
    fn any(&self, rng: &mut Rng) -> usize {
        if self.s.small > 0 && rng.in_100(50) {
            return rng.below(self.s.small as u64) as usize;
        }
        loop {
            let at = self.s.small + rng.below((self.s.knots.len() - self.s.small) as u64) as usize;
            if self.s.knots[at].there {
                return at;
            }
        }
    }

    fn made(road: Road, rng: &mut Rng) -> Yard {
        let mut y = Yard {
            g: Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1))),
            s: State { knots: Vec::new(), ropes: Vec::new(), small: 0, sailors: Vec::new(), ports: Vec::new() },
            making: Vec::new(),
            next: 0,
            free_knots: Vec::new(),
            free_ropes: Vec::new(),
            gone: 0,
        };
        let mut declared = vec![
            "CREATE INDEX FOR (s:Sailor) ON (s.no)",
            "CREATE INDEX FOR (s:Sailor) ON (s.name)",
            "CREATE INDEX FOR (p:Port) ON (p.name)",
        ];
        if rng.in_100(50) {
            declared.push("CREATE INDEX FOR (s:Sailor) ON (s.rank)");
        }
        for ddl in declared {
            run_stmt(&y.g, &parse_any(ddl).expect("an index's statement"), Params::new()).expect("an index");
            y.making.push(ddl.to_string());
        }
        if road == Road::Few {
            for _ in 0..CRATES {
                y.knot(&["Crate"], Props::new());
            }
            let none = BTreeMap::new();
            for i in 0..BALLAST {
                let (from, to) = (y.s.knots[i % CRATES].id, y.s.knots[(i * 7 + i / CRATES + 131) % CRATES].id);
                y.g.create_rel(from, "HAULS", to, &none).expect("a relationship is made");
            }
            y.making.push(format!("nodes 0 to {} [\"Crate\"], {BALLAST} relationships HAULS between them, without properties", CRATES - 1));
            y.s.small = CRATES;
        }
        // One Bosun; it is the hub no plan has for a few where there is a ballast.
        let bosun = y.knot(&["Bosun"], Props::new());
        if road == Road::Few {
            for i in 0..OF_THE_GIANT {
                y.rope(bosun, "HAULS", (i * 13) % CRATES, rng, false);
            }
            y.making.push(format!("{OF_THE_GIANT} relationships HAULS from {bosun} to nodes under {CRATES}"));
        }
        for _ in 0..16 + rng.below(24) {
            let labels: &[&'static str] = if rng.in_100(25) { &["Sailor", "Cook"] } else { &["Sailor"] };
            let mut p = Props::new();
            for (k, v) in [("rank", of_any_kind(rng)), ("name", a_name(rng))] {
                if let Some(v) = v {
                    p.insert(k, v);
                }
            }
            let at = y.knot(labels, p);
            y.s.sailors.push(at);
        }
        for _ in 0..8 + rng.below(10) {
            let mut p = Props::new();
            for (k, v) in [("rank", of_any_kind(rng)), ("name", a_name(rng))] {
                if let Some(v) = v {
                    p.insert(k, v);
                }
            }
            let at = y.knot(&["Port"], p);
            y.s.ports.push(at);
        }
        for _ in 0..2 {
            y.knot(&[], Props::new());
        }
        // The hard ones: a hub, loops, the same twice, and both ways.
        let (s, p) = (y.s.sailors.clone(), y.s.ports.clone());
        for i in 0..HUB + 12 {
            let to = y.any(rng);
            y.rope(s[0], if i % 3 == 0 { "LASHES" } else { "HAULS" }, to, rng, true);
        }
        for ty in ["HAULS", "LASHES", "HAULS"] {
            y.rope(s[1], ty, s[1], rng, true);
            y.rope(s[2], ty, p[0], rng, true);
            y.rope(s[3], ty, p[1], rng, true);
            y.rope(p[1], ty, s[3], rng, true);
        }
        for &at in &s[4..] {
            for _ in 0..rng.below(7) {
                let to = if rng.in_100(60) { rng.pick(&p) } else { y.any(rng) };
                let ty = rng.pick(&["HAULS", "HAULS", "LASHES"]);
                if rng.in_100(70) {
                    y.rope(at, ty, to, rng, true);
                } else {
                    y.rope(to, ty, at, rng, true);
                }
            }
        }
        y.changed(rng);
        y
    }

    /// What another session commits.
    fn changed(&mut self, rng: &mut Rng) {
        let (s, p) = (self.s.sailors.clone(), self.s.ports.clone());
        for _ in 0..4 {
            let (from, to) = (rng.pick(&s), rng.pick(&p));
            if self.s.knots[from].there && self.s.knots[to].there {
                let ty = rng.pick(&["HAULS", "LASHES"]);
                self.rope(from, ty, to, rng, true);
            }
        }
        for _ in 0..3 {
            let at = rng.below(self.s.ropes.len() as u64) as usize;
            self.cut(at);
        }
        // Not the first few, which are the hard ones.
        let gone = if rng.in_100(60) { s[4 + rng.below(s.len() as u64 - 4) as usize] } else { p[2 + rng.below(p.len() as u64 - 2) as usize] };
        self.sink(gone);
        let at = rng.pick(&s);
        if self.s.knots[at].there {
            if let Some(v) = a_name(rng) {
                self.g.set_prop(true, self.s.knots[at].id, "name", &v).expect("a property is set");
                self.making.push(format!("node {at} name = {v:?}"));
                self.s.knots[at].props.insert("name", v);
            }
        }
    }
}

// ─── A statement: its text, and what the model makes of it ──────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Var {
    N,
    R,
    M,
}

impl Var {
    fn name(self) -> &'static str {
        match self {
            Var::N => "n",
            Var::R => "r",
            Var::M => "m",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Out,
    In,
    Both,
}

/// Three-valued: `None` is a comparison with null.
type Truth3 = Option<bool>;

/// `=`, as openCypher has it.
fn same(a: &Value, b: &Value) -> Truth3 {
    match (a, b) {
        (Value::Null, _) | (_, Value::Null) => None,
        (Value::Int(x), Value::Int(y)) => Some(x == y),
        (Value::Int(x), Value::Float(y)) | (Value::Float(y), Value::Int(x)) => Some(*x as f64 == *y),
        (Value::Float(x), Value::Float(y)) => Some(x == y),
        (Value::Str(x), Value::Str(y)) => Some(x == y),
        (Value::Bool(x), Value::Bool(y)) => Some(x == y),
        (Value::List(x), Value::List(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            let each: Vec<Truth3> = x.iter().zip(y.iter()).map(|(a, b)| same(a, b)).collect();
            if each.contains(&Some(false)) {
                Some(false)
            } else if each.contains(&None) {
                None
            } else {
                Some(true)
            }
        }
        _ => Some(false),
    }
}

fn is_in(needle: &Value, of: &Value) -> Truth3 {
    let Value::List(items) = of else {
        return None;
    };
    let each: Vec<Truth3> = items.iter().map(|i| same(needle, i)).collect();
    if each.contains(&Some(true)) {
        Some(true)
    } else if each.contains(&None) {
        None
    } else {
        Some(false)
    }
}

/// A value as a statement writes it.
fn literal(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Str(s) => format!("'{s}'"),
        Value::Float(f) => format!("{f:?}"),
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::List(items) => format!("[{}]", items.iter().map(literal).collect::<Vec<_>>().join(", ")),
        other => panic!("no literal is drawn of {other:?}"),
    }
}

/// `v` as a literal, or as a parameter.
fn written(v: &Value, param: bool, ps: &mut Params) -> String {
    if !param {
        return literal(v);
    }
    let name = format!("p{}", ps.len());
    ps.insert(name.clone(), v.clone());
    format!("${name}")
}

/// `COUNT { (n)-[:T]->(:L) WHERE q.tons > k }`.
#[derive(Clone)]
struct Degree {
    types: Vec<&'static str>,
    way: Way,
    end: Option<&'static str>,
    over: Option<i64>,
}

fn typed(types: &[&'static str]) -> String {
    if types.is_empty() { String::new() } else { format!(":{}", types.join("|")) }
}

fn arrow(inside: &str, way: Way) -> String {
    match way {
        Way::Out => format!("-[{inside}]->"),
        Way::In => format!("<-[{inside}]-"),
        Way::Both => format!("-[{inside}]-"),
    }
}

impl Degree {
    fn text(&self) -> String {
        let end = self.end.map(|l| format!(":{l}")).unwrap_or_default();
        let (named, where_) = match self.over {
            Some(k) => ("q", format!(" WHERE q.tons > {k}")),
            None => ("", String::new()),
        };
        format!("COUNT {{ (n){}({end}){where_} }}", arrow(&format!("{named}{}", typed(&self.types)), self.way))
    }

    fn of(&self, y: &State, n: usize) -> i64 {
        steps(y, n, &self.types, self.way, true)
            .into_iter()
            .filter(|(r, m)| {
                self.end.is_none_or(|l| y.knots[*m].labels.contains(&l))
                    && self.over.is_none_or(|k| matches!(y.ropes[*r].props.get("tons"), Some(Value::Int(t)) if *t > k))
            })
            .count() as i64
    }
}

/// The relationships of `n` and their other ends; a loop once whichever way it is read. Those that
/// are gone, where `there` is false.
fn steps(y: &State, n: usize, types: &[&'static str], way: Way, there: bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (i, r) in y.ropes.iter().enumerate() {
        if r.there != there || !(types.is_empty() || types.contains(&r.ty)) {
            continue;
        }
        if r.from == n && way != Way::In {
            out.push((i, r.to));
        } else if r.to == n && way != Way::Out {
            out.push((i, r.from));
        }
    }
    out
}

#[derive(Clone)]
enum Cond {
    Eq(Var, &'static str, Value, bool),
    Over(Var, &'static str, i64),
    In(Var, &'static str, Value, bool),
    IsNull(Var, &'static str),
    DegreeOver(Degree, i64),
    Not(Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    And(Box<Cond>, Box<Cond>),
}

/// A row of the model: the start, and the relationship and the end where there are any.
#[derive(Clone, Copy)]
struct Row {
    n: usize,
    hop: Option<(usize, usize)>,
}

fn read(y: &State, row: Row, var: Var, prop: &str) -> Value {
    let props = match (var, row.hop) {
        (Var::N, _) => Some(&y.knots[row.n].props),
        (Var::R, Some((r, _))) => Some(&y.ropes[r].props),
        (Var::M, Some((_, m))) => Some(&y.knots[m].props),
        _ => None,
    };
    props.and_then(|p| p.get(prop)).cloned().unwrap_or(Value::Null)
}

impl Cond {
    fn text(&self, ps: &mut Params) -> String {
        match self {
            Cond::Eq(v, p, x, param) => format!("{}.{p} = {}", v.name(), written(x, *param, ps)),
            Cond::Over(v, p, k) => format!("{}.{p} > {k}", v.name()),
            Cond::In(v, p, x, param) => format!("{}.{p} IN {}", v.name(), written(x, *param, ps)),
            Cond::IsNull(v, p) => format!("{}.{p} IS NULL", v.name()),
            Cond::DegreeOver(d, k) => format!("{} > {k}", d.text()),
            Cond::Not(c) => format!("NOT ({})", c.text(ps)),
            Cond::Or(a, b) => format!("({} OR {})", a.text(ps), b.text(ps)),
            Cond::And(a, b) => format!("({} AND {})", a.text(ps), b.text(ps)),
        }
    }

    fn holds(&self, y: &State, row: Row) -> Truth3 {
        match self {
            Cond::Eq(v, p, x, _) => same(&read(y, row, *v, p), x),
            Cond::Over(v, p, k) => match read(y, row, *v, p) {
                Value::Int(i) => Some(i > *k),
                Value::Float(f) => Some(f > *k as f64),
                _ => None,
            },
            Cond::In(v, p, x, _) => is_in(&read(y, row, *v, p), x),
            Cond::IsNull(v, p) => Some(matches!(read(y, row, *v, p), Value::Null)),
            Cond::DegreeOver(d, k) => Some(d.of(y, row.n) > *k),
            Cond::Not(c) => c.holds(y, row).map(|t| !t),
            Cond::Or(a, b) => match (a.holds(y, row), b.holds(y, row)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            Cond::And(a, b) => match (a.holds(y, row), b.holds(y, row)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
        }
    }
}

/// `(n:L {k: v})`.
#[derive(Clone, Default)]
struct NodeOf {
    label: Option<&'static str>,
    map: Vec<(&'static str, Value, bool)>,
}

impl NodeOf {
    fn label(l: &'static str) -> NodeOf {
        NodeOf { label: Some(l), map: Vec::new() }
    }

    fn with(l: &'static str, k: &'static str, v: Value, param: bool) -> NodeOf {
        NodeOf { label: Some(l), map: vec![(k, v, param)] }
    }

    fn text(&self, var: &str, ps: &mut Params) -> String {
        let label = self.label.map(|l| format!(":{l}")).unwrap_or_default();
        if self.map.is_empty() {
            return format!("({var}{label})");
        }
        let map: Vec<String> = self.map.iter().map(|(k, v, param)| format!("{k}: {}", written(v, *param, ps))).collect();
        format!("({var}{label} {{{}}})", map.join(", "))
    }

    /// Whether the node is one, were it there.
    fn fits(&self, k: &Knot) -> bool {
        self.label.is_none_or(|l| k.labels.contains(&l))
            && self.map.iter().all(|(p, v, _)| same(k.props.get(p).unwrap_or(&Value::Null), v) == Some(true))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// One MATCH with one WHERE.
    One,
    /// The start's MATCH and then the hop's.
    Two,
    Optional,
    /// `MATCH p = ..`.
    Path,
}

#[derive(Clone)]
struct Hop {
    types: Vec<&'static str>,
    way: Way,
    /// The end written first.
    turned: bool,
    end: NodeOf,
    cond: Option<Cond>,
    form: Form,
    /// `*1..2`, and no `r`.
    far: bool,
    /// A second hop's text. The model has none of these two.
    more: Option<String>,
}

#[derive(Clone)]
enum Col {
    Is(Var, &'static str),
    Degree(Degree),
    Rows,
    Count(Var, &'static str),
    Kinds(Var, &'static str),
    Sum(Var, &'static str),
    SumOfDegrees(Degree),
    Least(Var, &'static str),
    Most(Var, &'static str),
    /// In no order: compared as a multiset.
    Gathered(Var, &'static str),
}

impl Col {
    fn text(&self) -> String {
        let of = |v: &Var, p: &str| format!("{}.{p}", v.name());
        match self {
            Col::Is(v, p) => of(v, p),
            Col::Degree(d) => d.text(),
            Col::Rows => "count(*)".into(),
            Col::Count(v, p) => format!("count({})", of(v, p)),
            Col::Kinds(v, p) => format!("count(DISTINCT {})", of(v, p)),
            Col::Sum(v, p) => format!("sum({})", of(v, p)),
            Col::SumOfDegrees(d) => format!("sum({})", d.text()),
            Col::Least(v, p) => format!("min({})", of(v, p)),
            Col::Most(v, p) => format!("max({})", of(v, p)),
            Col::Gathered(v, p) => format!("collect({})", of(v, p)),
        }
    }

    fn folds(&self) -> bool {
        !matches!(self, Col::Is(..) | Col::Degree(_))
    }
}

#[derive(Clone, Default)]
struct Out {
    cols: Vec<(Col, &'static str)>,
    distinct: bool,
    /// Columns, each with whether it goes down.
    order: Vec<(usize, bool)>,
    limit: Option<usize>,
    /// `WITH .. RETURN ..`.
    by_with: bool,
}

impl Out {
    fn of(cols: &[(Col, &'static str)]) -> Out {
        Out { cols: cols.to_vec(), ..Out::default() }
    }

    fn paged(mut self, order: &[(usize, bool)], limit: Option<usize>) -> Out {
        self.order = order.to_vec();
        self.limit = limit;
        self
    }

    fn ties(mut self, by: usize, down: bool) -> Out {
        self.order = vec![(by, down)];
        self
    }

    fn cols(&self) -> impl Iterator<Item = &Col> {
        self.cols.iter().map(|(c, _)| c)
    }

    fn folds(&self) -> bool {
        self.cols().any(Col::folds)
    }

    fn text(&self) -> String {
        let items: Vec<String> = self.cols.iter().map(|(c, n)| format!("{} AS {n}", c.text())).collect();
        let names: Vec<&str> = self.cols.iter().map(|(_, n)| *n).collect();
        let distinct = if self.distinct { "DISTINCT " } else { "" };
        let mut out = if self.by_with {
            format!("WITH {distinct}{} RETURN {}", items.join(", "), names.join(", "))
        } else {
            format!("RETURN {distinct}{}", items.join(", "))
        };
        if !self.order.is_empty() {
            let by: Vec<String> = self.order.iter().map(|(i, down)| format!("{}{}", names[*i], if *down { " DESC" } else { "" })).collect();
            out.push_str(&format!(" ORDER BY {}", by.join(", ")));
        }
        if let Some(k) = self.limit {
            out.push_str(&format!(" LIMIT {k}"));
        }
        out
    }
}

struct Ask {
    start: NodeOf,
    cond: Option<Cond>,
    hop: Option<Hop>,
    out: Out,
}

impl Ask {
    fn text(&self) -> (String, Params) {
        let mut ps = Params::new();
        let start = self.start.text("n", &mut ps);
        let where_ = |cs: Vec<String>| if cs.is_empty() { String::new() } else { format!(" WHERE {}", cs.join(" AND ")) };
        let first: Vec<String> = self.cond.iter().map(|c| c.text(&mut ps)).collect();
        let Some(h) = &self.hop else {
            return (format!("MATCH {start}{} {}", where_(first), self.out.text()), ps);
        };
        let inside = if h.far { format!("{}*1..2", typed(&h.types)) } else { format!("r{}", typed(&h.types)) };
        let end = h.end.text("m", &mut ps);
        let pattern = |start: &str| {
            let hop = if h.turned {
                let back = match h.way {
                    Way::Out => Way::In,
                    Way::In => Way::Out,
                    Way::Both => Way::Both,
                };
                format!("{end}{}{start}", arrow(&inside, back))
            } else {
                format!("{start}{}{end}", arrow(&inside, h.way))
            };
            format!("{hop}{}", h.more.as_deref().unwrap_or(""))
        };
        let second: Vec<String> = h.cond.iter().map(|c| c.text(&mut ps)).collect();
        let (one, out) = (pattern(&start), self.out.text());
        let src = match h.form {
            Form::One => format!("MATCH {one}{} {out}", where_(first.into_iter().chain(second).collect())),
            Form::Path => format!("MATCH p = {one}{} {out}", where_(first.into_iter().chain(second).collect())),
            Form::Two => format!("MATCH {start}{} MATCH {}{} {out}", where_(first), pattern("(n)"), where_(second)),
            Form::Optional => format!("MATCH {start}{} OPTIONAL MATCH {}{} {out}", where_(first), pattern("(n)"), where_(second)),
        };
        (src, ps)
    }

    /// The starts, those that are gone with them where `there` is false.
    fn starts(&self, y: &State, there: bool) -> Vec<usize> {
        (y.small..y.knots.len())
            .filter(|&n| y.knots[n].there == there && self.start.fits(&y.knots[n]))
            .filter(|&n| self.cond.as_ref().is_none_or(|c| c.holds(y, Row { n, hop: None }) == Some(true)))
            .collect()
    }

    /// The model's rows, or `None` where it has none of this statement.
    fn model(&self, y: &State) -> Option<Rows> {
        let raising = |c: &Col| matches!(c, Col::Sum(_, "load"));
        let past_it = self.hop.as_ref().is_some_and(|h| h.far || h.more.is_some());
        if past_it || self.out.cols().any(raising) {
            return None;
        }
        Some(self.out.model(y, &self.rows(y)))
    }

    /// The matches: of the first hop alone where there is more than it.
    fn rows(&self, y: &State) -> Vec<Row> {
        let mut rows: Vec<Row> = Vec::new();
        for n in self.starts(y, true) {
            let Some(h) = &self.hop else {
                rows.push(Row { n, hop: None });
                continue;
            };
            let before = rows.len();
            for hop in steps(y, n, &h.types, h.way, true) {
                let row = Row { n, hop: Some(hop) };
                if h.end.fits(&y.knots[hop.1]) && h.cond.as_ref().is_none_or(|c| c.holds(y, row) == Some(true)) {
                    rows.push(row);
                }
            }
            if rows.len() == before && h.form == Form::Optional {
                rows.push(Row { n, hop: None });
            }
        }
        rows
    }
}

impl Out {
    /// Every row, in its order, those too that a LIMIT leaves out.
    fn model(&self, y: &State, rows: &[Row]) -> Rows {
        let plain = |c: &Col, row: Row| match c {
            Col::Is(v, p) => read(y, row, *v, p),
            Col::Degree(d) => Value::Int(d.of(y, row.n)),
            _ => Value::Null,
        };
        let mut out: Rows = Vec::new();
        if self.folds() {
            let mut groups: BTreeMap<Vec<String>, Vec<Row>> = BTreeMap::new();
            for &row in rows {
                let key: Vec<String> = self.cols().filter(|c| !c.folds()).map(|c| told(&plain(c, row), true)).collect();
                groups.entry(key).or_default().push(row);
            }
            if groups.is_empty() && self.cols().all(Col::folds) {
                groups.insert(Vec::new(), Vec::new());
            }
            for of in groups.values() {
                out.push(self.cols().map(|c| if c.folds() { folded(y, c, of) } else { plain(c, of[0]) }).collect());
            }
        } else {
            let mut seen = BTreeSet::new();
            for &row in rows {
                let r: Vec<Value> = self.cols().map(|c| plain(c, row)).collect();
                if !self.distinct || seen.insert(r.iter().map(|v| told(v, true)).collect::<Vec<_>>()) {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| self.by_keys(a, b));
        out
    }
}

fn folded(y: &State, c: &Col, rows: &[Row]) -> Value {
    let values = |v: &Var, p: &str| -> Vec<Value> {
        rows.iter().map(|r| read(y, *r, *v, p)).filter(|v| !matches!(v, Value::Null)).collect()
    };
    let numbers = |v: &Var, p: &str| -> Vec<i64> {
        values(v, p).iter().map(|v| if let Value::Int(i) = v { *i } else { panic!("no fold is drawn over {v:?}") }).collect()
    };
    let or_null = |i: Option<i64>| i.map_or(Value::Null, Value::Int);
    match c {
        Col::Rows => Value::Int(rows.len() as i64),
        Col::Count(v, p) => Value::Int(values(v, p).len() as i64),
        Col::Kinds(v, p) => Value::Int(values(v, p).iter().map(|v| told(v, true)).collect::<BTreeSet<_>>().len() as i64),
        Col::Sum(v, p) => Value::Int(numbers(v, p).iter().sum()),
        Col::SumOfDegrees(d) => Value::Int(rows.iter().map(|r| d.of(y, r.n)).sum()),
        Col::Least(v, p) => or_null(numbers(v, p).into_iter().min()),
        Col::Most(v, p) => or_null(numbers(v, p).into_iter().max()),
        Col::Gathered(v, p) => list(values(v, p)),
        Col::Is(..) | Col::Degree(_) => Value::Null,
    }
}

/// A value as it is compared: by its kind and itself. `loosely`, 1 and 1.0 are one, as they are to
/// DISTINCT and to a group's key, which is written as whichever a plan met first.
fn told(v: &Value, loosely: bool) -> String {
    match v {
        Value::Float(f) if loosely && f.fract() == 0.0 => format!("Int({})", *f as i64),
        Value::List(items) => format!("[{}]", items.iter().map(|i| told(i, loosely)).collect::<Vec<_>>().join(", ")),
        other => format!("{other:?}"),
    }
}

/// The order of ORDER BY: numbers, texts, booleans, lists, null.
fn in_order(a: &Value, b: &Value) -> Ordering {
    let place = |v: &Value| match v {
        Value::Int(_) | Value::Float(_) => 0,
        Value::Str(_) => 1,
        Value::Bool(_) => 2,
        // Of numbers alone, here: by their items and then by length.
        Value::List(_) => 3,
        Value::Null => 4,
        other => panic!("no {other:?} is drawn"),
    };
    let number = |v: &Value| match v {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        _ => 0.0,
    };
    place(a).cmp(&place(b)).then_with(|| match (a, b) {
        (Value::List(x), Value::List(y)) => {
            let first = x.iter().zip(y.iter()).map(|(a, b)| in_order(a, b)).find(|o| o.is_ne());
            first.unwrap_or_else(|| x.len().cmp(&y.len()))
        }
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        _ => number(a).partial_cmp(&number(b)).expect("no NaN is drawn"),
    })
}

impl Out {
    fn by_keys(&self, a: &[Value], b: &[Value]) -> Ordering {
        self.order.iter().fold(Ordering::Equal, |by, (i, down)| {
            let one = in_order(&a[*i], &b[*i]);
            by.then(if *down { one.reverse() } else { one })
        })
    }

    /// A row as it is compared.
    fn told(&self, row: &[Value]) -> Vec<String> {
        let loosely = self.distinct || self.folds();
        let cells = self.cols().zip(row).map(|(c, v)| match (c, v) {
            (Col::Gathered(..), Value::List(items)) => {
                let mut each: Vec<String> = items.iter().map(|i| told(i, loosely)).collect();
                each.sort();
                each.join(", ")
            }
            _ => told(v, loosely),
        });
        cells.collect()
    }

    /// Whether `got` is what is promised of `all`, every row there is in its order: as many as there are to be
    /// had, and at each place a row of the key that belongs there, none more often than it is there. Where
    /// nothing is ordered all are of one key.
    fn holds(&self, got: &Rows, all: &Rows) -> bool {
        let to = all.len().min(self.limit.unwrap_or(usize::MAX));
        if got.len() != to || got.iter().any(|r| r.len() != self.cols.len()) {
            return false;
        }
        let mut begins = 0;
        while begins < to {
            let ends = begins + all[begins..].iter().take_while(|r| self.by_keys(r, &all[begins]).is_eq()).count();
            let mut left: BTreeMap<Vec<String>, usize> = BTreeMap::new();
            for r in &all[begins..ends] {
                *left.entry(self.told(r)).or_default() += 1;
            }
            for r in &got[begins..ends.min(to)] {
                match left.get_mut(&self.told(r)) {
                    Some(n) if *n > 0 => *n -= 1,
                    _ => return false,
                }
            }
            begins = ends;
        }
        true
    }
}

// ─── The statements each road is asked ──────────────────────────────────────

/// A list as statements have them: with null, with 2.0 for 2, empty, both 1 and 1.0, long, of
/// strings alone, a list in it, and null for the list.
fn a_list(rng: &mut Rng, names: bool) -> Value {
    let ints = |of: &[i64]| of.iter().map(|i| Value::Int(*i)).collect::<Vec<_>>();
    let strings = |of: &[&str]| of.iter().map(|s| text(s)).collect::<Vec<_>>();
    let at = if names && rng.in_100(60) { 100 + rng.below(4) } else { rng.below(12) };
    list(match at {
        100 => strings(&["a", "c"]),
        101 => strings(&["b", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "e"]),
        102 => strings(&["x0", "x1", "x2", "x3", "x4", "x5", "d", "a"]).into_iter().chain([Value::Null]).collect(),
        103 => strings(&["a", "a", "b", "b", "a", "b", "a", "b", "c", "x"]),
        0 => Vec::new(),
        1 => ints(&[1, 3]),
        2 => vec![Value::Int(2), Value::Null],
        3 => vec![Value::Float(2.0), Value::Float(2.5)],
        4 => vec![Value::Int(1), Value::Float(1.0)],
        5 => strings(&["1", "2", "3", "4", "5", "6", "7", "8", "a"]),
        6 => (2..42).map(Value::Int).collect(),
        7 => (0..20).map(|i| Value::Float(i as f64 * 2.5)).chain([Value::Null, text("2")]).collect(),
        8 => return Value::Null,
        9 => vec![list(ints(&[1, 2])), text("a"), Value::Bool(true)],
        10 => vec![Value::Null],
        _ => vec![list(vec![Value::Float(1.0), Value::Int(2)]), Value::Int(1), text("1")],
    })
}

/// A property every kind is in, another, or the number a node has alone.
fn a_prop(rng: &mut Rng, var: Var) -> &'static str {
    match var {
        Var::R => rng.pick(&["load", "load", "tons"]),
        _ => rng.pick(&["rank", "rank", "name"]),
    }
}

fn a_cond(rng: &mut Rng, vars: &[Var], lists: bool, deep: u32) -> Cond {
    let var = rng.pick(vars);
    let prop = a_prop(rng, var);
    if deep > 0 && rng.in_100(35) {
        let a = Box::new(a_cond(rng, vars, lists, deep - 1));
        return match rng.below(5) {
            0 | 1 => Cond::Not(a),
            2 | 3 => Cond::Or(a, Box::new(a_cond(rng, vars, false, deep - 1))),
            _ => Cond::And(a, Box::new(a_cond(rng, vars, false, deep - 1))),
        };
    }
    if lists || rng.in_100(30) {
        let param = rng.in_100(50);
        return Cond::In(var, prop, a_list(rng, prop == "name"), param);
    }
    match rng.below(4) {
        0 => Cond::Over(var, prop, 1 + rng.below(3) as i64),
        1 => Cond::IsNull(var, prop),
        2 => Cond::Eq(var, prop, rng.pick(&[Value::Int(2), Value::Float(1.0), text("a")]), rng.in_100(50)),
        _ => Cond::Over(var, "no", if var == Var::R { 40 } else { 12 }),
    }
}

/// The start of a pattern: by a key, one that is gone or nobody's among them, by a list of keys, by
/// a label of many, of a few, of one and of none.
fn a_start(rng: &mut Rng, y: &Yard, whole: u64) -> (NodeOf, Option<Cond>) {
    let no = |rng: &mut Rng| {
        let at = match rng.below(10) {
            0 => return Value::Int(9_999_999),
            1..=4 => y.s.sailors[rng.below(4) as usize],
            _ => rng.pick(&y.s.sailors),
        };
        y.s.knots[at].props["no"].clone()
    };
    if rng.in_100(whole) {
        let cond = rng.in_100(35).then(|| a_cond(rng, &[Var::N], false, 1));
        return (NodeOf::label("Sailor"), cond);
    }
    match rng.below(12) {
        0..=3 => {
            let v = no(rng);
            (NodeOf::with("Sailor", "no", v, rng.in_100(50)), None)
        }
        4 | 5 => {
            let of = list((0..1 + rng.below(5)).map(|_| no(rng)).collect());
            (NodeOf::label("Sailor"), Some(Cond::In(Var::N, "no", of, rng.in_100(50))))
        }
        6 => {
            let a = Cond::Eq(Var::N, "no", no(rng), false);
            (NodeOf::label("Sailor"), Some(Cond::Or(Box::new(a), Box::new(a_cond(rng, &[Var::N], false, 0)))))
        }
        // A map and a WHERE.
        7 => {
            let v = no(rng);
            (NodeOf::with("Sailor", "no", v, true), Some(a_cond(rng, &[Var::N], false, 0)))
        }
        8 => (NodeOf::label("Cook"), None),
        9 => (NodeOf::with("Sailor", "name", text(rng.pick(&NAMES)), rng.in_100(50)), None),
        10 => (NodeOf::label("Bosun"), None),
        _ => (NodeOf::label("Ghost"), None),
    }
}

/// `TOWS` is a type nothing is of.
fn some_types(rng: &mut Rng, untyped: u64) -> Vec<&'static str> {
    if rng.in_100(untyped) {
        return Vec::new();
    }
    rng.pick(&[vec!["HAULS"], vec!["HAULS"], vec!["LASHES"], vec!["HAULS", "LASHES"], vec!["HAULS", "TOWS"], vec!["TOWS"]])
}

fn a_way(rng: &mut Rng, both: u64) -> Way {
    if rng.in_100(both) { Way::Both } else { rng.pick(&[Way::Out, Way::Out, Way::In]) }
}

fn a_limit(rng: &mut Rng) -> Option<usize> {
    rng.in_100(40).then(|| 1 + rng.below(6) as usize)
}

/// What is returned of a hop. `r` is not there behind a hop of more steps than one.
fn out_of_a_hop(rng: &mut Rng, folds: u64, r: bool) -> Out {
    use Col::*;
    use Var::*;
    let down = rng.in_100(50);
    if !r {
        return match rng.below(3) {
            0 => Out::of(&[(Rows, "many"), (Kinds(M, "no"), "others")]),
            1 => Out::of(&[(Is(N, "no"), "who"), (Rows, "many")]).paged(&[(0, down)], a_limit(rng)),
            _ => Out::of(&[(Is(N, "no"), "who"), (Is(M, "no"), "whom")]),
        };
    }
    let mut out = if rng.in_100(folds) {
        match rng.below(13) {
            0 => Out::of(&[(Rows, "many"), (Count(R, "load"), "filled"), (Sum(R, "tons"), "heavy")]),
            1 | 2 => Out::of(&[(Is(N, "no"), "who"), (Count(R, "load"), "filled"), (Most(R, "tons"), "most")]).paged(&[(0, down)], a_limit(rng)),
            3 => Out::of(&[(Is(M, "name"), "called"), (Rows, "many"), (Least(R, "no"), "least")]).paged(&[(2, down)], a_limit(rng)),
            4 => Out::of(&[(Is(M, "name"), "called"), (Rows, "many"), (Least(R, "no"), "least")]).ties(1, down),
            5 | 6 => Out::of(&[(Is(R, "load"), "burden"), (Rows, "many")]),
            7 => Out::of(&[(Is(R, "load"), "burden"), (Rows, "many"), (Sum(R, "tons"), "heavy")]).ties(0, down),
            8 => Out::of(&[(Kinds(R, "load"), "kinds"), (Kinds(M, "no"), "others")]),
            9 => Out::of(&[(Is(N, "no"), "who"), (Gathered(R, "no"), "ropes")]),
            10 => Out::of(&[(Is(M, "rank"), "grade"), (Is(R, "tons"), "heavy"), (Rows, "many")]),
            11 => Out::of(&[(Count(R, "no"), "many"), (Count(M, "name"), "filled"), (Least(R, "tons"), "least")]),
            // Over a string among them it raises.
            _ => Out::of(&[(Sum(R, "load"), "heavy"), (Rows, "many")]),
        }
    } else {
        match rng.below(6) {
            0 | 1 => Out::of(&[(Is(N, "no"), "who"), (Is(R, "no"), "rope"), (Is(M, "no"), "whom"), (Is(M, "rank"), "grade")]).paged(&[(0, down), (1, false)], a_limit(rng)),
            2 => Out::of(&[(Is(N, "no"), "who"), (Is(R, "load"), "burden"), (Is(M, "name"), "called")]),
            3 => Out::of(&[(Is(R, "load"), "burden"), (Is(R, "no"), "rope")]).ties(0, down),
            4 => Out { distinct: true, ..Out::of(&[(Is(M, "name"), "called")]) },
            _ => Out { distinct: true, ..Out::of(&[(Is(M, "rank"), "grade"), (Is(N, "name"), "called")]) }.ties(0, down),
        }
    };
    out.by_with = rng.in_100(20);
    out
}

fn out_of_a_node(rng: &mut Rng) -> Out {
    use Col::*;
    use Var::*;
    let down = rng.in_100(50);
    let mut out = match rng.below(9) {
        0 | 1 => Out::of(&[(Is(N, "no"), "who"), (Is(N, "rank"), "grade"), (Is(N, "name"), "called")]).paged(&[(0, down)], a_limit(rng)),
        2 => Out::of(&[(Is(N, "no"), "who"), (Is(N, "name"), "called")]),
        3 => Out::of(&[(Is(N, "rank"), "grade"), (Is(N, "no"), "who")]).ties(0, down),
        4 => Out::of(&[(Rows, "many"), (Count(N, "rank"), "filled")]),
        5 => Out::of(&[(Is(N, "rank"), "grade"), (Rows, "many"), (Least(N, "no"), "least")]).paged(&[(2, down)], a_limit(rng)),
        6 => Out { distinct: true, ..Out::of(&[(Is(N, "name"), "called")]) },
        7 => Out::of(&[(Least(N, "no"), "least"), (Most(N, "no"), "most"), (Kinds(N, "rank"), "kinds"), (Gathered(N, "no"), "all_of_them")]),
        _ => Out::of(&[(Is(N, "name"), "called"), (Rows, "many")]).ties(1, down),
    };
    out.by_with = rng.in_100(15);
    out
}

fn a_degree(rng: &mut Rng) -> Degree {
    Degree {
        types: some_types(rng, 35),
        way: a_way(rng, 30),
        // Beside the road: an end with a label, a condition on the relationship.
        end: rng.in_100(10).then(|| rng.pick(&["Port", "Cook", "Ghost"])),
        over: rng.in_100(8).then(|| rng.below(5) as i64),
    }
}

fn drawn(road: Road, rng: &mut Rng, y: &Yard) -> Ask {
    match road {
        Road::Few => {
            let (start, cond) = a_start(rng, y, 25);
            let of_all = start.label == Some("Bosun");
            let form = match rng.below(100) {
                0..=61 => Form::One,
                62..=87 => Form::Two,
                88..=95 => Form::Optional,
                _ => Form::Path,
            };
            // Two steps by the type of the ballast are of thousands.
            let far = !of_all && rng.in_100(3);
            let types = if far { vec!["LASHES"] } else { some_types(rng, 87) };
            let end = match rng.below(10) {
                0..=5 => NodeOf::default(),
                6 | 7 => NodeOf::label("Port"),
                8 => NodeOf::with("Port", "name", text(rng.pick(&NAMES)), rng.in_100(50)),
                _ => NodeOf::label("Crate"),
            };
            let cond_of_it = (!far && rng.in_100(35)).then(|| a_cond(rng, &[Var::R, Var::R, Var::M], false, 1));
            let hop = Hop { types, way: a_way(rng, 5), turned: rng.in_100(35), end, cond: cond_of_it, form, far, more: None };
            Ask { start, cond, out: out_of_a_hop(rng, 90, !far), hop: Some(hop) }
        }
        Road::Degree => {
            let (start, mut cond) = a_start(rng, y, 65);
            if rng.in_100(35) {
                let asked = Cond::DegreeOver(a_degree(rng), rng.below(4) as i64);
                cond = Some(match rng.below(4) {
                    0 => Cond::Not(Box::new(asked)),
                    1 => Cond::Or(Box::new(asked), Box::new(a_cond(rng, &[Var::N], false, 0))),
                    _ => asked,
                });
            }
            // Beside the road: the same count by a hop.
            if rng.in_100(12) {
                let form = rng.pick(&[Form::Optional, Form::Two]);
                let hop = Hop { types: some_types(rng, 35), way: a_way(rng, 30), turned: false, end: NodeOf::default(), cond: None, form, far: false, more: None };
                let out = Out::of(&[(Col::Is(Var::N, "no"), "who"), (Col::Count(Var::R, "no"), "many")]).paged(&[(0, false)], a_limit(rng));
                return Ask { start, cond, hop: Some(hop), out };
            }
            let who = (Col::Is(Var::N, "no"), "who");
            let (d, e) = (a_degree(rng), a_degree(rng));
            let down = rng.in_100(50);
            let mut out = match rng.below(9) {
                0 | 1 => Out::of(&[who, (Col::Degree(d), "many")]).paged(&[(0, down)], a_limit(rng)),
                2 => Out::of(&[who, (Col::Degree(d), "many")]).paged(&[(1, down), (0, false)], a_limit(rng)),
                3 => Out::of(&[who, (Col::Degree(d), "many")]).ties(1, down),
                4 => Out::of(&[who, (Col::Degree(d), "many"), (Col::Degree(e), "others")]),
                5 => Out::of(&[(Col::SumOfDegrees(d), "many"), (Col::Rows, "of_them")]),
                6 => Out::of(&[(Col::SumOfDegrees(d), "many"), (Col::SumOfDegrees(e), "others")]),
                7 => Out::of(&[(Col::Degree(d), "many"), (Col::Rows, "of_them")]),
                _ => Out { distinct: true, ..Out::of(&[(Col::Degree(d), "many")]) }.ties(0, down),
            };
            out.by_with = rng.in_100(20);
            Ask { start, cond, hop: None, out }
        }
        Road::Ends => {
            let (start, cond) = a_start(rng, y, 60);
            let name = |rng: &mut Rng| text(rng.pick(&["a", "b", "c", "d", "e", "nobody"]));
            let end = match rng.below(100) {
                0..=64 => NodeOf::with("Port", "name", name(rng), rng.in_100(50)),
                65..=70 => NodeOf::with("Sailor", "name", name(rng), rng.in_100(50)),
                // Beside it: a value that is no string, a null, two keys, a key no index has, a label alone.
                71..=74 => NodeOf::with("Port", "name", rng.pick(&[Value::Int(3), Value::Float(3.0), Value::Null]), rng.in_100(50)),
                75..=79 => NodeOf { label: Some("Port"), map: vec![("name", name(rng), false), ("rank", Value::Int(2), false)] },
                80..=83 => NodeOf::with("Port", "rank", rng.pick(&[Value::Int(1), Value::Float(2.0)]), rng.in_100(50)),
                84..=91 => NodeOf::label("Port"),
                92..=94 => NodeOf::label("Bosun"),
                95 | 96 => NodeOf::label("Ghost"),
                _ => NodeOf::default(),
            };
            let form = match rng.below(100) {
                0..=39 => Form::Optional,
                40..=69 => Form::One,
                70..=92 => Form::Two,
                _ => Form::Path,
            };
            let far = rng.in_100(7);
            let turned = !far && rng.in_100(20);
            let more = (!far && !turned && rng.in_100(12)).then(|| {
                format!("{}(z:Port {{name: '{}'}})", arrow(&format!("q{}", typed(&some_types(rng, 20))), a_way(rng, 20)), rng.pick(&NAMES))
            });
            // Where a second hop leads to a known end, the first one's end is any.
            let end = if more.is_some() && rng.in_100(60) { NodeOf::default() } else { end };
            let cond_of_it = (!far && rng.in_100(30)).then(|| a_cond(rng, &[Var::R, Var::M], false, 1));
            let hop = Hop { types: some_types(rng, 30), way: a_way(rng, 25), turned, end, cond: cond_of_it, form, far, more };
            Ask { start, cond, out: out_of_a_hop(rng, 45, !far), hop: Some(hop) }
        }
        Road::Lists => {
            let start = match rng.below(20) {
                0..=14 => NodeOf::label("Sailor"),
                15 => NodeOf::default(),
                16 => NodeOf::label("Cook"),
                17 => NodeOf::label("Bosun"),
                18 => NodeOf::label("Ghost"),
                _ => NodeOf::with("Sailor", "name", text("a"), true),
            };
            let asked = a_cond(rng, &[Var::N], true, 2);
            let cond = Some(asked);
            if rng.in_100(20) {
                let cond_of_it = Some(a_cond(rng, &[Var::R, Var::M], true, 1));
                let form = rng.pick(&[Form::One, Form::One, Form::Two, Form::Optional]);
                let hop = Hop { types: some_types(rng, 20), way: a_way(rng, 15), turned: false, end: NodeOf::default(), cond: cond_of_it, form, far: false, more: None };
                return Ask { start, cond: cond.filter(|_| rng.in_100(50)), out: out_of_a_hop(rng, 50, true), hop: Some(hop) };
            }
            Ask { start, cond, hop: None, out: out_of_a_node(rng) }
        }
    }
}

/// The relationships among the nodes of before that the other session keeps, and the pairs of its own nodes.
const ITS_ROPES: usize = 12;
const ITS_PAIRS: usize = 3;

/// What the other session has made, which it alone deletes.
#[derive(Default)]
struct Rivals {
    ropes: Vec<usize>,
    /// A sailor, a port and the relationship between them.
    pairs: Vec<(usize, usize, usize)>,
    /// The nodes that are its to change: every other one of those that were there before it.
    sailors: Vec<usize>,
    ports: Vec<usize>,
}

/// The nodes of a graph just made that the other session changes, and those it never touches: its are
/// the odd ones.
fn whose(y: &State, of: &[usize], its: bool) -> Vec<usize> {
    of.iter().copied().filter(|at| (at % 2 == 1) == its && y.knots[*at].there).collect()
}

impl Yard {
    /// What one commit of the other session writes: values, a label, relationships among its nodes, and
    /// nodes of its own that come and go.
    fn rival(&mut self, of: &mut Rivals, rng: &mut Rng) {
        for (knots, key) in [(&of.sailors, "rank"), (&of.sailors, "name"), (&of.ports, "name")] {
            let at = rng.pick(knots);
            let v = if key == "rank" { of_any_kind(rng) } else { a_name(rng) };
            self.g.set_prop(true, self.s.knots[at].id, key, v.as_ref().unwrap_or(&Value::Null)).expect("a property is set");
            match v {
                Some(v) => self.s.knots[at].props.insert(key, v),
                None => self.s.knots[at].props.remove(key),
            };
        }
        for _ in 0..2 {
            let (from, to) = (rng.pick(&of.sailors), rng.pick(&of.ports));
            let ty = rng.pick(&["HAULS", "LASHES"]);
            of.ropes.push(self.rope(from, ty, to, rng, false));
        }
        // As many go as come, so that the graph is no larger after a thousand commits.
        while of.ropes.len() > ITS_ROPES {
            let at = of.ropes.swap_remove(rng.below(of.ropes.len() as u64) as usize);
            self.cut(at);
            self.free_ropes.push(at);
        }
        let at = rng.pick(&of.sailors);
        let (id, cook) = (self.s.knots[at].id, ["Cook".to_string()]);
        if self.s.knots[at].labels.contains(&"Cook") {
            self.g.remove_labels(id, &cook).expect("a label is taken");
            self.s.knots[at].labels.retain(|l| *l != "Cook");
        } else {
            self.g.add_labels(id, &cook).expect("a label is put on");
            self.s.knots[at].labels.push("Cook");
        }
        if of.pairs.len() < ITS_PAIRS {
            let mut p = Props::new();
            if let Some(v) = a_name(rng) {
                p.insert("name", v);
            }
            let (sailor, port) = (self.knot(&["Sailor"], p.clone()), self.knot(&["Port"], p));
            let rope = self.rope(sailor, "HAULS", port, rng, false);
            of.pairs.push((sailor, port, rope));
        } else if rng.in_100(50) {
            let (sailor, port, rope) = of.pairs.swap_remove(rng.below(of.pairs.len() as u64) as usize);
            self.sink(sailor);
            self.sink(port);
            self.free_knots.extend([sailor, port]);
            self.free_ropes.push(rope);
        }
        // Said of each commit, they would be the whole of memory.
        self.making.clear();
    }
}

// ─── A transaction's own writes, laid over any state ────────────────────────

/// A write by the ids of what it writes: the other session's nodes take places in the lists meanwhile.
#[derive(Clone)]
enum Op {
    Knot(Knot),
    Rope { rope: Rope, from: u64, to: u64 },
    Set { id: u64, key: &'static str, v: Option<Value> },
    NoLonger { id: u64, label: &'static str },
    Cut(u64),
    Sink(u64),
}

/// `base` with a transaction's writes over it.
fn laid_over(base: &State, ops: &[Op]) -> State {
    let mut y = base.clone();
    let mut at: BTreeMap<u64, usize> = y.knots.iter().enumerate().map(|(i, k)| (k.id, i)).collect();
    for op in ops {
        match op {
            Op::Knot(k) => {
                at.insert(k.id, y.knots.len());
                y.knots.push(k.clone());
            }
            Op::Rope { rope, from, to } => y.ropes.push(Rope { from: at[from], to: at[to], ..rope.clone() }),
            Op::Set { id, key, v } => {
                let props = &mut y.knots[at[id]].props;
                match v {
                    Some(v) => props.insert(*key, v.clone()),
                    None => props.remove(key),
                };
            }
            Op::NoLonger { id, label } => y.knots[at[id]].labels.retain(|l| l != label),
            Op::Cut(id) => y.ropes.iter_mut().filter(|r| r.id == *id).for_each(|r| r.there = false),
            Op::Sink(id) => {
                let gone = at[id];
                y.knots[gone].there = false;
                y.ropes.iter_mut().filter(|r| r.from == gone || r.to == gone).for_each(|r| r.there = false);
            }
        }
    }
    y
}

/// What the transaction on this thread writes, all of it to nodes the other session never touches and to
/// its own: `first` is the graph before the other session began.
fn own_writes(g: &Graph, first: &State, rng: &mut Rng, next: &mut i64) -> Vec<Op> {
    let mut ops: Vec<Op> = Vec::new();
    let (sailors, ports) = (whose(first, &first.sailors, false), whose(first, &first.ports, false));
    let id_of = |at: usize| first.knots[at].id;
    let mut number = || {
        *next += 1;
        Value::Int(*next)
    };
    for _ in 0..2 {
        let mut made: Vec<u64> = Vec::new();
        for label in ["Sailor", "Port"] {
            let mut props = Props::from([("no", number())]);
            for (k, v) in [("rank", of_any_kind(rng)), ("name", a_name(rng))] {
                if let Some(v) = v {
                    props.insert(k, v);
                }
            }
            let id = g.create_node(&[label.to_string()], &owned(&props)).expect("a node is made");
            made.push(id);
            ops.push(Op::Knot(Knot { id, labels: vec![label], props, there: true }));
        }
        let (old_sailor, old_port) = (id_of(rng.pick(&sailors)), id_of(rng.pick(&ports)));
        for (from, to) in [(made[0], made[1]), (made[0], old_port), (old_sailor, made[1]), (old_sailor, old_port)] {
            let ty = rng.pick(&["HAULS", "HAULS", "LASHES"]);
            let mut props = Props::from([("no", number())]);
            if let Some(v) = of_any_kind(rng) {
                props.insert("load", v);
            }
            if rng.in_100(75) {
                props.insert("tons", Value::Int(rng.below(7) as i64));
            }
            let id = g.create_rel(from, ty, to, &owned(&props)).expect("a relationship is made");
            ops.push(Op::Rope { rope: Rope { id, ty, from: 0, to: 0, props, there: true }, from, to });
        }
    }
    for _ in 0..3 {
        for (knots, key) in [(&sailors, "rank"), (&sailors, "name"), (&ports, "name")] {
            let id = id_of(rng.pick(knots));
            let v = if key == "rank" { of_any_kind(rng) } else { a_name(rng) };
            g.set_prop(true, id, key, v.as_ref().unwrap_or(&Value::Null)).expect("a property is set");
            ops.push(Op::Set { id, key, v });
        }
    }
    // Those between two nodes that are not the other's.
    let its: Vec<u64> = first.ropes.iter().filter(|r| r.there && r.from % 2 == 0 && r.to % 2 == 0).map(|r| r.id).collect();
    let cut: BTreeSet<u64> = (0..3).filter(|_| !its.is_empty()).map(|_| rng.pick(&its)).collect();
    for id in cut {
        g.delete_rel(id).expect("a relationship is deleted");
        ops.push(Op::Cut(id));
    }
    let (one, gone) = (id_of(sailors[0]), id_of(sailors[sailors.len() - 1]));
    g.remove_labels(one, &["Sailor".to_string()]).expect("a label is taken");
    ops.push(Op::NoLonger { id: one, label: "Sailor" });
    if gone != one {
        g.delete_node(gone, true).expect("a node is deleted");
        ops.push(Op::Sink(gone));
    }
    ops
}

// ─── The states committed, as they come ─────────────────────────────────────

/// Every state the other session has committed or is committing, by its number, while a statement may
/// still be held to it.
struct States {
    /// Put here before its commit begins.
    by_number: RwLock<BTreeMap<u64, Arc<State>>>,
    /// The last whose commit has ended.
    ended: AtomicU64,
    /// The first the reader still asks for, and the last, beside the newest.
    wanted: AtomicU64,
    wanted_to: AtomicU64,
    /// The last whose commit had ended as the reader's last statement began.
    began: AtomicU64,
    /// How much each commit deletes, by its number; told before it begins.
    deleted: RwLock<Vec<u64>>,
    /// Odd: the other session is to rest. A number of its own each time.
    rest: AtomicU64,
    /// The last of those numbers at which it rested.
    rested: AtomicU64,
}

/// How many commits the other session goes on past the beginning of a statement.
const AHEAD: u64 = 12;

/// The most rows of a statement.
const ROWS_MOST: usize = 10_000;

/// How many states before a statement's start an answer is looked for in, where it is of none since.
const BEFORE: u64 = 12;

impl States {
    fn of(first: State) -> States {
        States {
            by_number: RwLock::new(BTreeMap::from([(0, Arc::new(first))])),
            ended: AtomicU64::new(0),
            wanted: AtomicU64::new(0),
            wanted_to: AtomicU64::new(u64::MAX),
            began: AtomicU64::new(0),
            deleted: RwLock::new(vec![0]),
            rest: AtomicU64::new(0),
            rested: AtomicU64::new(0),
        }
    }

    /// The number a statement that begins now can see at the least.
    fn now(&self) -> u64 {
        self.ended.load(SeqCst)
    }

    /// How much was deleted by the commits after `from`, with one that is being committed.
    fn deleted_after(&self, from: u64) -> u64 {
        self.deleted.read().expect("what was deleted").iter().skip(from as usize + 1).sum()
    }

    /// The other session rests between two commits from here until [`States::go_on`].
    fn rest(&self, it_has_ended: impl Fn() -> bool) {
        let this = self.rest.fetch_add(1, SeqCst) + 1;
        while self.rested.load(SeqCst) != this {
            assert!(!it_has_ended(), "the other session ended by itself");
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    fn go_on(&self) {
        self.rest.fetch_add(1, SeqCst);
    }

    /// Those from `from` on, with one that is being committed.
    fn since(&self, from: u64) -> Vec<(u64, Arc<State>)> {
        self.by_number.read().expect("the states").range(from..).map(|(n, s)| (*n, Arc::clone(s))).collect()
    }
}

/// The other session: commit upon commit until `stop`. How many.
fn commits_without_pause(mut y: Yard, states: &States, stop: &AtomicBool, mut rng: Rng) -> u64 {
    let mut of = Rivals { sailors: whose(&y.s, &y.s.sailors, true), ports: whose(&y.s, &y.s.ports, true), ..Rivals::default() };
    let g = Arc::clone(&y.g);
    let mut n = 0;
    let (knots, ropes) = (y.s.knots.len() + 2 * ITS_PAIRS, y.s.ropes.len() + ITS_ROPES + 2 + ITS_PAIRS);
    while !stop.load(SeqCst) {
        let rest = states.rest.load(SeqCst);
        if rest % 2 == 1 {
            // It goes on only once it has read another number.
            states.rested.store(rest, SeqCst);
            std::thread::sleep(Duration::from_micros(100));
            continue;
        }
        if n >= states.began.load(SeqCst) + AHEAD {
            std::thread::sleep(Duration::from_micros(100));
            continue;
        }
        n += 1;
        g.begin_txn().expect("begin");
        let gone = y.gone;
        y.rival(&mut of, &mut rng);
        states.deleted.write().expect("what was deleted").push(y.gone - gone);
        {
            let mut all = states.by_number.write().expect("the states");
            all.insert(n, Arc::new(y.s.clone()));
            // Those no statement will be held to go.
            let from = states.wanted.load(SeqCst).saturating_sub(BEFORE);
            let to = states.wanted_to.load(SeqCst);
            // The last committed stays, and the one that is being committed.
            all.retain(|at, _| (from..=to).contains(at) || *at + 1 >= n);
        }
        if rng.in_100(30) {
            // A while in its window: its rows visible, and its graph not told.
            let turns = rng.below(2_000);
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| (0..turns).for_each(|_| std::thread::yield_now()))));
        }
        g.commit_txn().expect("nobody else commits");
        states.ended.store(n, SeqCst);
    }
    let of = (y.s.knots.len(), y.s.ropes.len());
    assert!(of.0 <= knots && of.1 <= ropes, "the graph grew with the {n} commits: {of:?}, and {knots} and {ropes} are the most");
    n
}

// ─── Asked ──────────────────────────────────────────────────────────────────

/// The levers a statement is run under.
#[derive(Clone, Copy, Debug)]
struct Levers {
    columnar: bool,
    seek: bool,
    /// Which end a pattern is walked from is the planner's, or the one written first.
    chooses_its_end: bool,
    degree_table_after: u64,
}

impl Levers {
    fn of(road: Road, rng: &mut Rng) -> Levers {
        let new = Levers { columnar: true, seek: true, chooses_its_end: true, degree_table_after: 1_024 };
        match road {
            Road::Few => new,
            Road::Degree => Levers { columnar: rng.in_100(50), degree_table_after: rng.pick(&[0, 0, 4]), ..new },
            Road::Ends => Levers { columnar: rng.in_100(25), chooses_its_end: rng.in_100(30), ..new },
            Road::Lists => Levers { columnar: rng.in_100(80), ..new },
        }
    }

    /// The general plan. In the graph with the ballast it keeps the choice of an end and the seek of
    /// a key: from the other end it would walk every relationship for each statement.
    fn general(road: Road) -> Levers {
        let few = road == Road::Few;
        Levers { columnar: false, seek: few, chooses_its_end: few, degree_table_after: u64::MAX }
    }

    fn set(self, g: &Graph) {
        g.set_columnar_scans(self.columnar);
        g.set_property_seek(self.seek);
        g.set_hop_reversal(self.chooses_its_end);
        g.set_selective_anchor(self.chooses_its_end);
        g.set_bound_end_seek(self.chooses_its_end);
        g.set_hop_from_relationships(self.chooses_its_end);
        g.set_degree_table_after(self.degree_table_after);
    }
}

/// The rows, or the error's words, and whether the road was taken. `g` is the graph, or the view of its
/// past.
fn run(g: &Graph, road: Road, levers: Levers, src: &str, ps: &Params) -> (Result<Rows, String>, bool) {
    levers.set(g);
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("a drawn statement is no statement: `{src}`: {e}"));
    let ask = || run_stmt(g, &stmt, ps.clone());
    let (answer, taken) = if road == Road::Degree {
        let (answer, trace) = engram_observe::with_trace(ask);
        let taken = trace.sometimes_hit().contains(FROM_A_TABLE) || road.taken_by().iter().any(|k| trace.counters().contains_key(*k));
        (answer, taken)
    } else {
        let (answer, counts) = engram_observe::with_counters(ask);
        (answer, road.taken_by().iter().any(|k| counts.contains_key(*k)))
    };
    (answer.map(|r| r.rows).map_err(|e| e.to_string()), taken)
}

/// Where a statement is asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    /// By itself.
    Outside,
    /// In a transaction that has not written, of the view of its snapshot.
    Snapshot,
    /// In one that has written.
    Writing,
}

const PLACES: [(Place, &str); 3] =
    [(Place::Outside, "outside"), (Place::Snapshot, "in a transaction, its snapshot"), (Place::Writing, "in a transaction with its writes")];

/// The two a statement is answered by.
const PLANS: [&str; 2] = ["the road", "the general plan"];

/// What a statement is answered where what it had matched was deleted under it.
fn the_conflict() -> String {
    RunError::Graph(GraphError::TxnConflict).to_string()
}

#[derive(Default, Clone, Copy)]
struct Told {
    asked: u64,
    /// Statements answered by both plans beside the other session.
    both: u64,
    taken: u64,
    /// By [`PLANS`], those answered the conflict; and of them those that were answered with the other
    /// session at rest, and rightly.
    conflicts: [u64; 2],
    at_rest: [u64; 2],
    /// Answers, of either plan: of one state since the statement began, with nothing committed
    /// meanwhile and with something.
    of_one: u64,
    of_one_of_several: u64,
    /// Of none of the states since, and something was committed meanwhile: read node by node, some
    /// before a commit and some after it.
    mixed: u64,
    /// Of no state since and of one before.
    older: u64,
}

#[derive(Default)]
struct Tally {
    /// By [`PLACES`].
    told: [Told; 3],
    /// Asked once more when the other session had ended.
    quiet: u64,
    commits: u64,
    reds: Vec<String>,
}

/// What an answer is of.
enum Of {
    /// Of these; and whether there were several it might have been of.
    One(BTreeSet<u64>, bool),
    Mixed,
    Older,
    /// Nothing was committed meanwhile, and it is not of the state there was.
    Wrong,
}

/// `rows` held to every state since `least`, or to those of them `among`, each with the transaction's own
/// writes over it.
fn held(ask: &Ask, rows: &Rows, states: &States, least: u64, among: Option<&BTreeSet<u64>>, own: &[Op]) -> Of {
    let mut since = states.since(least);
    since.retain(|(n, _)| among.is_none_or(|a| a.contains(n)));
    let is = |s: &State| {
        let model = if own.is_empty() { ask.model(s) } else { ask.model(&laid_over(s, own)) };
        ask.out.holds(rows, &model.expect("a statement the model has"))
    };
    let of: BTreeSet<u64> = since.iter().filter(|(_, s)| is(s)).map(|(n, _)| *n).collect();
    if !of.is_empty() {
        return Of::One(of, since.len() > 1);
    }
    if since.len() == 1 {
        return Of::Wrong;
    }
    match states.since(least.saturating_sub(BEFORE)).iter().rev().find(|(n, s)| *n < least && is(s)) {
        Some(_) => Of::Older,
        None => Of::Mixed,
    }
}

/// A statement the model has whole: nothing here is held to the general plan alone, which reads at
/// another time.
fn drawn_whole(road: Road, rng: &mut Rng, y: &Yard) -> Ask {
    loop {
        let ask = drawn(road, rng, y);
        if ask.model(&y.s).is_some() && ask.rows(&y.s).len() <= ROWS_MOST {
            return ask;
        }
    }
}

/// Graph `yard` of `road`, asked beside a session that commits without a pause: outside, in a
/// transaction at its snapshot, and in one that writes, by turns.
fn asked(seed: u64, road: Road, yard: u64) -> Tally {
    let of = |what: u64, i: u64| Rng::of(&[seed, road as u64, yard, what, i]);
    let y = Yard::made(road, &mut of(0, 0));
    if road == Road::Degree && !yard.is_multiple_of(3) {
        y.g.set_adj_table_max_entries(0);
    }
    let g = Arc::clone(&y.g);
    let first = y.s.clone();
    let making = y.making.join("; ");
    let states = States::of(first.clone());
    let stop = AtomicBool::new(false);
    let mut t = Tally::default();
    let mut asks: Vec<(Ask, Levers)> = Vec::new();
    /// The other session ends with this one, whatever ends it.
    struct Stops<'a>(&'a AtomicBool);
    impl Drop for Stops<'_> {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
        }
    }
    std::thread::scope(|s| {
        let other = {
            let (states, stop, rng) = (&states, &stop, of(1, 0));
            s.spawn(move || commits_without_pause(y, states, stop, rng))
        };
        {
            let _stops = Stops(&stop);
            let mut numbers = 5_000_000;
            // Drawn from the state of now, and the transaction's own nodes with it.
            let looked = |s: State| Yard { g: Arc::clone(&g), s, making: Vec::new(), next: 0, free_knots: Vec::new(), free_ropes: Vec::new(), gone: 0 };
            for turn in 0..TURNS {
                let (place, _) = PLACES[(turn % 3) as usize];
                let mut rng = of(2, turn);
                // Before it is asked which is the last: what comes after that one is kept.
                states.wanted_to.store(u64::MAX, SeqCst);
                let begun = states.now();
                states.wanted.store(begun, SeqCst);
                states.began.store(begun, SeqCst);
                let (txn, at) = g.open_txn_at();
                // Every state the snapshot may be of: that of one commit, the same for all it answers.
                let mut may_be: BTreeSet<u64> = states.since(begun).iter().map(|(n, _)| *n).collect();
                if let (Place::Snapshot, Some(last)) = (place, may_be.last()) {
                    states.wanted_to.store(*last, SeqCst);
                }
                let view = (place == Place::Snapshot).then(|| g.view_at_snapshot(&at).expect("a view of the snapshot"));
                let (mut txn, own) = if place == Place::Writing {
                    g.with_txn(txn, || own_writes(&g, &first, &mut rng, &mut numbers))
                } else {
                    (txn, Vec::new())
                };
                for _ in 0..road.share().1 {
                    let least = if place == Place::Snapshot { begun } else { states.now() };
                    states.wanted.store(least, SeqCst);
                    let now = states.since(least).pop().expect("the last state").1;
                    let ask = drawn_whole(road, &mut rng, &looked(laid_over(&now, &own)));
                    let levers = Levers::of(road, &mut rng);
                    let (src, ps) = ask.text();
                    let mut answers = Vec::new();
                    for (plan, levers) in [(PLANS[0], levers), (PLANS[1], Levers::general(road))] {
                        // Where it is answered the conflict, what was deleted while it ran.
                        let mut met: Option<u64> = None;
                        let (answer, taken, is) = loop {
                            let now = states.now();
                            let least = if place == Place::Snapshot { begun } else { now };
                            states.wanted.store(least, SeqCst);
                            states.began.store(now, SeqCst);
                            let (answer, taken) = match (&view, place) {
                                (Some((view, _hold)), _) => {
                                    let (back, got) = g.with_txn(txn, || run(view, road, levers, &src, &ps));
                                    txn = back;
                                    got
                                }
                                (None, Place::Outside) => run(&g, road, levers, &src, &ps),
                                _ => {
                                    let (back, got) = g.with_txn(txn, || run(&g, road, levers, &src, &ps));
                                    txn = back;
                                    got
                                }
                            };
                            let deleted = states.deleted_after(least);
                            // Held at once, while the states it may be of are kept.
                            let is = answer.as_ref().ok().map(|rows| held(&ask, rows, &states, least, (place == Place::Snapshot).then_some(&may_be), &own));
                            if met.is_none() && place != Place::Snapshot && answer.as_ref().err() == Some(&the_conflict()) {
                                met = Some(deleted);
                                states.rest(|| other.is_finished());
                                continue;
                            }
                            break (answer, taken, is);
                        };
                        if met.is_some() {
                            states.go_on();
                        }
                        answers.push((plan, levers, answer, taken, is, met));
                    }
                    let told = &mut t.told[(turn % 3) as usize];
                    let said = |what: String, i: usize| {
                        let (plan, levers, answer, ..) = &answers[i];
                        format!(
                            "{what}\n  {place:?}, turn {turn} of graph {yard} of the road `{}`: `{src}`\n  parameters: {ps:?}\n  {plan}, {levers:?}: \
                             {answer:?}\n  the graph as the other session began: {making}",
                            road.name()
                        )
                    };
                    told.asked += 1;
                    for (i, (.., met)) in answers.iter().enumerate() {
                        told.conflicts[i] += u64::from(met.is_some());
                        if *met == Some(0) {
                            t.reds.push(said("THE CONFLICT, AND NOTHING WAS DELETED WHILE IT RAN; asked again at rest".into(), i));
                        }
                    }
                    match (&answers[0].2, &answers[1].2) {
                        (Ok(_), Ok(_)) => {
                            let beside = answers.iter().all(|(.., met)| met.is_none());
                            told.both += u64::from(beside);
                            told.taken += u64::from(beside && answers[0].3);
                            for (i, (.., is, met)) in answers.iter().enumerate() {
                                match is.as_ref().expect("an answer") {
                                    // Of the one state there is while the other session rests.
                                    Of::One(..) if met.is_some() => told.at_rest[i] += 1,
                                    Of::One(of, several) => {
                                        told.of_one += u64::from(!several);
                                        told.of_one_of_several += u64::from(*several);
                                        if place == Place::Snapshot {
                                            // What is left is what its other answers may be of.
                                            may_be = may_be.intersection(of).copied().collect();
                                            if may_be.is_empty() {
                                                t.reds.push(said(format!("TWO ANSWERS OF ONE SNAPSHOT ARE OF TWO STATES, this one of {of:?}"), i));
                                                may_be = of.clone();
                                            }
                                        }
                                    }
                                    _ if place == Place::Snapshot => {
                                        t.reds.push(said(format!("A SNAPSHOT OF NO ONE STATE IT MAY BE OF, {may_be:?}"), i));
                                    }
                                    Of::Wrong => t.reds.push(said("NOTHING WAS COMMITTED MEANWHILE, and the answer is not the model's".into(), i)),
                                    // A mix of two states can be a third to look at, a count above all.
                                    Of::Older => told.older += 1,
                                    Of::Mixed => told.mixed += 1,
                                }
                            }
                        }
                        (Err(_), Err(_)) => t.reds.push(said("BOTH PLANS REFUSE, and nothing in it raises".into(), 0)),
                        (Err(_), Ok(_)) => t.reds.push(said("ONE PLAN REFUSES AND THE OTHER ANSWERS".into(), 0)),
                        (Ok(_), Err(_)) => t.reds.push(said("ONE PLAN REFUSES AND THE OTHER ANSWERS".into(), 1)),
                    }
                    if place == Place::Outside {
                        asks.push((ask, levers));
                    }
                }
                g.rollback_owned(txn);
            }
        }
        t.commits = other.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
    });
    // In the quiet: what the roads kept beside the commits is of the last one now.
    let last = states.since(states.now()).pop().expect("the last state").1;
    for (ask, levers) in &asks {
        let (src, ps) = ask.text();
        let model = ask.model(&last).expect("a statement the model has");
        for (plan, levers) in [("the road", *levers), ("the general plan", Levers::general(road))] {
            let (answer, _) = run(&g, road, levers, &src, &ps);
            if !answer.as_ref().is_ok_and(|rows| ask.out.holds(rows, &model)) {
                t.reds.push(format!(
                    "IN THE QUIET AFTER {} COMMITS {plan} is not the model's\n  graph {yard} of the road `{}`: `{src}`\n  parameters: {ps:?}\n  \
                     {levers:?}: {answer:?}\n  every row by the model: {model:?}",
                    t.commits,
                    road.name()
                ));
            }
        }
        t.quiet += 1;
    }
    t
}

/// Turns of a graph: a third of them in each place.
const TURNS: u64 = 9;

/// The stack of a thread that asks: a debug build's statements are deep.
const STACK: usize = 32 << 20;

#[test]
fn the_roads_of_round_two_answer_beside_writers() {
    let seed = std::env::var("ENGRAM_SEED").ok().map_or(SEED, |s| s.trim().parse().expect("ENGRAM_SEED is a number"));
    let threads: usize = std::env::var("ENGRAM_THREADS").ok().map_or(8, |s| s.trim().parse().expect("ENGRAM_THREADS is a number"));
    println!("ENGRAM_SEED={seed} ENGRAM_THREADS={threads}");
    let mut tallies: BTreeMap<Road, Tally> = BTreeMap::new();
    let mut reds: Vec<String> = Vec::new();
    // Taken one after another, by as many threads as there may be.
    let jobs: Vec<(Road, u64)> = ROADS.into_iter().flat_map(|road| (0..road.share().0).map(move |yard| (road, yard))).collect();
    let (next, done) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            let work = || {
                while let Some(&(road, yard)) = jobs.get(next.fetch_add(1, SeqCst)) {
                    let made = catch_unwind(AssertUnwindSafe(|| asked(seed, road, yard)));
                    done.lock().unwrap_or_else(|e| e.into_inner()).push((road, yard, made));
                }
            };
            std::thread::Builder::new().stack_size(STACK).spawn_scoped(s, work).expect("a thread");
        }
    });
    {
        let mut done = done.into_inner().unwrap_or_else(|e| e.into_inner());
        done.sort_by_key(|(road, yard, _)| (*road, *yard));
        for (road, yard, made) in done {
            match made {
                Ok(t) => {
                    let all = tallies.entry(road).or_default();
                    for (a, b) in all.told.iter_mut().zip(t.told) {
                        a.both += b.both;
                        a.taken += b.taken;
                        a.asked += b.asked;
                        a.conflicts.iter_mut().zip(b.conflicts).for_each(|(a, b)| *a += b);
                        a.at_rest.iter_mut().zip(b.at_rest).for_each(|(a, b)| *a += b);
                        a.of_one += b.of_one;
                        a.of_one_of_several += b.of_one_of_several;
                        a.mixed += b.mixed;
                        a.older += b.older;
                    }
                    all.quiet += t.quiet;
                    all.commits += t.commits;
                    if let Some(first) = t.reds.first() {
                        reds.push(format!("{first}\n  ({} of this graph's answers are red)", t.reds.len()));
                    }
                }
                Err(p) => {
                    let said = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()));
                    reds.push(format!("graph {yard} of the road `{}` ended in a panic: {}", road.name(), said.unwrap_or_default()));
                }
            }
        }
    }
    let mut line = String::from("COUNTED");
    let (mut both, mut beside) = (0, 0);
    for road in ROADS {
        let t = tallies.remove(&road).unwrap_or_default();
        line.push_str(&format!(" | {}: {} commits beside, {} asked again in the quiet;", road.name(), t.commits, t.quiet));
        for ((place, name), w) in PLACES.iter().zip(t.told) {
            line.push_str(&format!(
                " {name}: answered by both {}, taken {}, answered the conflict {:?} of {} (the road, the general plan) and rightly at rest {:?}, of one state {}, of one of several {}, mixed {}, older {};",
                w.both, w.taken, w.conflicts, w.asked, w.at_rest, w.of_one, w.of_one_of_several, w.mixed, w.older
            ));
            for (plan, n) in PLANS.iter().zip(w.conflicts) {
                if n * 10 > w.asked {
                    reds.push(format!("`{}`, {name}: {plan} is answered the conflict {n} times of {}, more than one in ten", road.name(), w.asked));
                }
            }
            both += w.both;
            if *place != Place::Snapshot {
                beside += w.of_one_of_several;
            }
        }
        if t.told[0].taken == 0 {
            reds.push(format!("the road `{}` was never taken beside a writer", road.name()));
        }
        if road == Road::Few && t.told.iter().map(|w| w.both).sum::<u64>() < 150 {
            reds.push("fewer than 150 of the shapes of `few` were answered by both".into());
        }
    }
    println!("{line}");
    if both < 2_000 {
        reds.push(format!("{both} statements were answered by both, and 2,000 are asked for"));
    }
    // Were next to all answers a mix, next to nothing would have been held to a state.
    if beside < 200 {
        reds.push(format!("{beside} answers outside a snapshot were of one of several states: too few to say anything"));
    }
    assert!(reds.is_empty(), "ENGRAM_SEED={seed}: {} reds\n\n{}", reds.len(), reds.join("\n\n"));
}

/// A TIE IS IN ANY ORDER, AND A WRONG ORDER IS STILL TOLD. Of drawn statements, cut at each length up to 8: the
/// model's page holds; with two rows of one key changed about, or one at the cut changed for another of its
/// key, it holds still; with two rows of two keys changed about, a row of a later key in it, or a row in it
/// once more than it is there, it doesn't. No plan is asked.
#[test]
fn a_wrong_order_is_told_and_a_tie_is_none() {
    let row = |name: Value, many: i64, least: i64| vec![name, Value::Int(many), Value::Int(least)];
    let (a, none, c) = (row(text("a"), 17, 36), row(Value::Null, 65, 36), row(text("c"), 18, 37));
    let cols = [(Col::Is(Var::M, "name"), "called"), (Col::Rows, "many"), (Col::Least(Var::R, "no"), "least")];
    let out = Out::of(&cols).paged(&[(2, false)], Some(3));
    let all = vec![none.clone(), a.clone(), c.clone()];
    assert!(out.holds(&vec![a.clone(), none.clone(), c.clone()], &all) && out.holds(&all, &all), "a tie in either order");
    assert!(!out.holds(&vec![a.clone(), c.clone(), none.clone()], &all), "a row behind one of a later key");
    assert!(!out.holds(&vec![a.clone(), a.clone(), c.clone()], &all), "a tied row twice, and the other not at all");
    let one = Out { limit: Some(1), ..out.clone() };
    assert!(one.holds(&vec![a], &all) && one.holds(&vec![none], &all) && !one.holds(&vec![c], &all), "a cut inside a tie");

    // Ties changed about, and at the cut; keys changed about, a later key, a row too often.
    let mut met = [0u64; 5];
    for road in [Road::Degree, Road::Ends, Road::Lists] {
        for yard in 0..3 {
            let of = |what: u64, i: u64| Rng::of(&[SEED, road as u64, yard, what, i]);
            let y = Yard::made(road, &mut of(0, 0));
            for i in 0..40 {
                let ask = drawn_whole(road, &mut of(2, i), &y);
                let all = ask.model(&y.s).expect("a statement the model has");
                if ask.out.order.is_empty() {
                    continue;
                }
                for k in 1..=all.len().min(8) {
                    let out = Out { limit: Some(k), ..ask.out.clone() };
                    let page: Rows = all[..k].to_vec();
                    let src = ask.text().0;
                    assert!(out.holds(&page, &all), "the model's own page, {k} of `{src}`");
                    for at in 1..k {
                        let mut other = page.clone();
                        other.swap(at - 1, at);
                        let tied = out.by_keys(&all[at - 1], &all[at]).is_eq();
                        met[if tied { 0 } else { 2 }] += 1;
                        assert_eq!(out.holds(&other, &all), tied, "rows {} and {at} changed about, {k} of `{src}`", at - 1);
                    }
                    for beyond in k..all.len().min(12) {
                        let mut other = page.clone();
                        other[k - 1] = all[beyond].clone();
                        let tied = out.by_keys(&all[k - 1], &all[beyond]).is_eq();
                        met[if tied { 1 } else { 3 }] += 1;
                        assert_eq!(out.holds(&other, &all), tied, "row {beyond} at the cut, {k} of `{src}`");
                    }
                    let there = all.iter().filter(|r| out.told(r) == out.told(&page[0])).count();
                    if there < k {
                        let mut other = page.clone();
                        other[..=there].fill(page[0].clone());
                        met[4] += 1;
                        assert!(!out.holds(&other, &all), "row 0 once more than it is there, {k} of `{src}`");
                    }
                }
            }
        }
    }
    println!("COUNTED a tie changed about {}, at the cut {}; two keys changed about {}, a later key {}, a row too often {}", met[0], met[1], met[2], met[3], met[4]);
    assert!(met.iter().all(|n| *n >= 10), "too few of a kind to say anything: {met:?}");
}
