//! A declared key bounded two or more times by the conjuncts of one AND on
//! one variable, its bounds of one class, is sought as ONE range of its
//! index, the window the bounds leave, under the seek's cap and margin
//! (ledger L-2504). Each bound alone was probed and the narrowest kept, so
//! a narrow window between two bounds each wider than the cap sought
//! nothing and walked the label.
//!
//! Every statement runs with the window on and off
//! (`Graph::set_range_bound_window`), and on a copy of its label with no
//! index, and each answers the oracle computed here from the corpus:
//! - a seeded differential of windows over an integer, a float and a string
//!   key, each end `>`, `>=`, `<` or `<=` and written either way round, the
//!   window empty, one value wide or crossing the floats' zeroes and
//!   infinities, as rows, a count and a sum;
//! - a narrow window between two wide bounds is sought, where each bound
//!   alone was walked, and counted from its one range;
//! - a window past the seek's cap, or one its margin refuses, is walked;
//! - a contradictory window answers empty from its probe;
//! - three bounds on one key leave one window;
//! - bounds of two classes, a null bound and a NaN bound form no window;
//! - bounds under an OR or a NOT, a bound in an EXISTS body against the
//!   outer one, and one key bounded on two variables form no window;
//! - EXPLAIN names the window as the one seek of its index the run makes,
//!   and with the window off each bound, the most selective kept.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WINDOW: &str = "graph.index range probe took a window of a key's bounds";
const SEEK_WINDOW: &str = "interp.columnar seek probed a declared window";
const COVERED_WINDOW: &str = "interp.columnar covered count sought a window";
const TWO_CLASSES: &str = "graph.index range window declined: bounds of two classes";
const CHOSE: &str = "interp.columnar seek chose a declared scoped index";

/// What a member holds under the key.
#[derive(Clone, Debug)]
enum Held {
    Int(i64),
    Float(f64),
    Str(String),
    Absent,
}

/// One label's members, `(k, held)` in `k` order; the same members are
/// written under `{label}Bare`, which has no index.
struct Corpus {
    label: &'static str,
    prop: &'static str,
    members: Vec<(i64, Held)>,
}

fn stmt(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, p.clone())
            .unwrap_or_else(|e| panic!("run `{src}` with {p:?}: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// Whether `held <op> bound` is true, as Cypher compares: an integer with
/// an integer, a float with a float as IEEE does (NaN with nothing, the two
/// zeroes as one), an integer with a float as numbers, a string with a
/// string by its bytes, anything else null.
fn holds(op: &str, held: &Held, bound: &Value) -> bool {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let ord = match (held, bound) {
        (Held::Int(x), Value::Int(y)) => Some(x.cmp(y)),
        (Held::Float(x), Value::Float(y)) => x.partial_cmp(y),
        (Held::Int(x), Value::Float(y)) => (*x as f64).partial_cmp(y),
        (Held::Float(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)),
        (Held::Str(x), Value::Str(y)) => Some(x.as_bytes().cmp(y.as_bytes())),
        _ => None,
    };
    matches!(
        (op, ord),
        ("<", Some(Less)) | ("<=", Some(Less | Equal)) | (">", Some(Greater)) | (">=", Some(Greater | Equal))
    )
}

fn build(g: &Graph, c: &Corpus) {
    stmt(g, &format!("CREATE INDEX {}_{} FOR (n:{}) ON (n.{})", c.label.to_lowercase(), c.prop, c.label, c.prop));
    for label in [c.label.to_string(), format!("{}Bare", c.label)] {
        for (k, held) in &c.members {
            let mut m = BTreeMap::new();
            m.insert("k".to_string(), Value::Int(*k));
            let v = match held {
                Held::Int(i) => Some(Value::Int(*i)),
                Held::Float(f) => Some(Value::Float(*f)),
                Held::Str(s) => Some(Value::Str(s.clone())),
                Held::Absent => None,
            };
            if let Some(v) = v {
                m.insert(c.prop.to_string(), v);
            }
            g.create_node(&[label.as_str().into()], &m).expect("member");
        }
    }
}

/// Members of another kind beside the key's own class, on every label.
fn other_kind(k: i64) -> Option<Held> {
    if k % 97 == 0 {
        Some(Held::Str(format!("s-{k}")))
    } else if k % 89 == 0 {
        Some(Held::Absent)
    } else {
        None
    }
}

/// `notch`: 40,000 integers, one a value, from -20,000; each bound of a
/// window near the middle holds about 20,000, past the cap of a seek of
/// either use.
fn tallies() -> Corpus {
    let members = (0..40_000)
        .map(|k| (k, other_kind(k).unwrap_or(Held::Int(k - 20_000))))
        .collect();
    Corpus { label: "Tally", prop: "notch", members }
}

/// The float values the corpus holds once each, beside the quarters.
const SPECIAL_FLOATS: [f64; 10] = [
    -0.0,
    0.0,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
    -f64::NAN,
    f64::MAX,
    f64::MIN,
    f64::MIN_POSITIVE,
    -f64::MIN_POSITIVE,
];

/// `dram`: 4,000 floats, quarters three members a value with the zeroes of
/// both signs among them, and [`SPECIAL_FLOATS`].
fn flasks() -> Corpus {
    let members = (0..4_000)
        .map(|k| {
            let held = other_kind(k).unwrap_or_else(|| match k {
                1..=10 => Held::Float(SPECIAL_FLOATS[(k - 1) as usize]),
                _ => {
                    let f = ((k - 2_000) / 3) as f64 * 0.25;
                    Held::Float(if f == 0.0 && k % 2 == 1 { -0.0 } else { f })
                }
            });
            (k, held)
        })
        .collect();
    Corpus { label: "Flask", prop: "dram", members }
}

/// `leaf`: 4,000 strings `f-0000` to `f-3999`, in an order of their own.
fn folios() -> Corpus {
    let members = (0..4_000)
        .map(|k| (k, other_kind(k).unwrap_or_else(|| Held::Str(format!("f-{:04}", (k * 7) % 4_000)))))
        .collect();
    Corpus { label: "Folio", prop: "leaf", members }
}

/// `twist`: integers on even members, halves on odd ones.
fn spindles() -> Corpus {
    let members = (0..4_000)
        .map(|k| {
            let v = (k - 2_000) / 3;
            let held = other_kind(k).unwrap_or(if k % 2 == 0 { Held::Int(v) } else { Held::Float(v as f64 + 0.5) });
            (k, held)
        })
        .collect();
    Corpus { label: "Spindle", prop: "twist", members }
}

/// `mark`: 4,000 integers, one a value, from 0.
fn gauges() -> Corpus {
    Corpus { label: "Gauge", prop: "mark", members: (0..4_000).map(|k| (k, Held::Int(k))).collect() }
}

/// `rung`: 600 integers, one a value, from 0: past the seek's floor of 512
/// members, and small enough that a pair of them is cheap to walk.
fn pairs() -> Corpus {
    Corpus { label: "Pair", prop: "rung", members: (0..600).map(|k| (k, Held::Int(k))).collect() }
}

fn graph_of(corpora: &[&Corpus]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for c in corpora {
        build(&g, c);
    }
    g
}

/// One end of a window: the comparison written, the parameter it reads,
/// and whether it is written the other way round (`$lo < n.p`).
struct End {
    op: &'static str,
    param: &'static str,
    mirrored: bool,
}

impl End {
    fn text(&self, prop: &str) -> String {
        if self.mirrored {
            let flipped = match self.op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                _ => "<=",
            };
            format!("${} {flipped} n.{prop}", self.param)
        } else {
            format!("n.{prop} {} ${}", self.op, self.param)
        }
    }
}

/// What the runs of one window saw: the counters of its rows, count and
/// sum with the window on, and of the three with it off.
struct Seen {
    on: BTreeMap<String, u64>,
    off: BTreeMap<String, u64>,
    rows_on: BTreeMap<String, u64>,
}

fn add(into: &mut BTreeMap<String, u64>, from: &BTreeMap<String, u64>) {
    for (k, v) in from {
        *into.entry(k.clone()).or_insert(0) += v;
    }
}

/// `c`'s members inside every one of `ends` (each with its bound), as rows,
/// a count and a sum, with the window on and off and on the unindexed copy,
/// each held to the oracle.
fn answer(g: &Graph, c: &Corpus, ends: &[(End, Value)]) -> Seen {
    let inside: Vec<i64> = c
        .members
        .iter()
        .filter(|(_, held)| ends.iter().all(|(e, b)| holds(e.op, held, b)))
        .map(|(k, _)| *k)
        .collect();
    let rows: Vec<Vec<Value>> = inside.iter().map(|k| vec![Value::Int(*k)]).collect();
    let count = vec![vec![Value::Int(inside.len() as i64)]];
    let sum = vec![vec![Value::Int(inside.iter().sum())]];
    let p: BTreeMap<String, Value> = ends.iter().map(|(e, b)| (e.param.to_string(), b.clone())).collect();
    let pred = ends.iter().map(|(e, _)| e.text(c.prop)).collect::<Vec<_>>().join(" AND ");
    let mut seen = Seen { on: BTreeMap::new(), off: BTreeMap::new(), rows_on: BTreeMap::new() };
    for (label, on) in [(c.label.to_string(), true), (c.label.to_string(), false), (format!("{}Bare", c.label), true)] {
        g.set_range_bound_window(on);
        let base = format!("MATCH (n:{label}) WHERE {pred}");
        for (tail, want) in [
            ("RETURN n.k AS k ORDER BY k", &rows),
            ("RETURN count(n) AS c", &count),
            ("RETURN sum(n.k) AS s", &sum),
        ] {
            let src = format!("{base} {tail}");
            let (got, counters) = traced(g, &src, &p);
            assert_eq!(&got, want, "window {on}: `{src}` with {p:?}: {counters:?}");
            if label == c.label {
                add(if on { &mut seen.on } else { &mut seen.off }, &counters);
                if on && tail.starts_with("RETURN n.k") {
                    add(&mut seen.rows_on, &counters);
                }
            }
        }
    }
    g.set_range_bound_window(true);
    seen
}

/// A seeded generator, so every run draws the same windows.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A window's two ends: the lower `>` or `>=`, the upper `<` or `<=`,
    /// either written either way round.
    fn ends(&mut self) -> (End, End) {
        let lo = End { op: [">", ">="][self.below(2) as usize], param: "lo", mirrored: self.below(4) == 0 };
        let hi = End { op: ["<", "<="][self.below(2) as usize], param: "hi", mirrored: self.below(4) == 0 };
        (lo, hi)
    }
}

/// The differential: windows over each class of key, the window on and
/// off and unindexed alike, and the window sought for a share of them.
#[test]
fn windows_drawn_at_random_answer_alike_sought_or_walked() {
    let (t, f, s) = (tallies(), flasks(), folios());
    let g = graph_of(&[&t, &f, &s]);
    let mut d = Draw(0x5eed_2504);
    // Integers: near the middle, a window a few hundred wide, now and then
    // empty, one value wide, or upside down.
    let mut sought = 0;
    let rounds = 40;
    for _ in 0..rounds {
        let lo = d.below(1_200) as i64 - 600;
        let hi = match d.below(10) {
            0 => lo,
            1 => lo - 1 - d.below(50) as i64,
            _ => lo + d.below(400) as i64,
        };
        let (a, b) = d.ends();
        let seen = answer(&g, &t, &[(a, Value::Int(lo)), (b, Value::Int(hi))]);
        assert_eq!(count_of(&seen.off, WINDOW), 0, "no window with the lever off");
        if count_of(&seen.rows_on, SEEK_WINDOW) > 0 {
            sought += 1;
        }
    }
    assert!(sought * 2 >= rounds, "the integer windows sought: {sought} of {rounds}");
    // Floats: quarters, halves between them, the zeroes and the infinities.
    let pool: Vec<f64> = (-40..40)
        .map(|q| f64::from(q) * 0.125)
        .chain([0.0, -0.0, f64::INFINITY, f64::NEG_INFINITY, 1.0e300, -1.0e300])
        .collect();
    let mut sought = 0;
    for _ in 0..rounds {
        let lo = pool[d.below(pool.len() as u64) as usize];
        let hi = pool[d.below(pool.len() as u64) as usize];
        let (a, b) = d.ends();
        let seen = answer(&g, &f, &[(a, Value::Float(lo)), (b, Value::Float(hi))]);
        assert_eq!(count_of(&seen.off, WINDOW), 0, "no window with the lever off");
        if count_of(&seen.rows_on, SEEK_WINDOW) > 0 {
            sought += 1;
        }
    }
    assert!(sought * 4 >= rounds, "the float windows sought: {sought} of {rounds}");
    // Strings: names of the corpus and around them.
    let mut sought = 0;
    for _ in 0..rounds {
        let base = d.below(4_100);
        let lo = match d.below(8) {
            0 => "f-".to_string(),
            1 => "f-1".to_string(),
            _ => format!("f-{base:04}"),
        };
        let hi = match d.below(8) {
            0 => "g".to_string(),
            1 => format!("f-{:04}", base.saturating_sub(5)),
            _ => format!("f-{:04}", base + d.below(300)),
        };
        let (a, b) = d.ends();
        let seen = answer(&g, &s, &[(a, Value::Str(lo)), (b, Value::Str(hi))]);
        assert_eq!(count_of(&seen.off, WINDOW), 0, "no window with the lever off");
        if count_of(&seen.rows_on, SEEK_WINDOW) > 0 {
            sought += 1;
        }
    }
    assert!(sought * 4 >= rounds, "the string windows sought: {sought} of {rounds}");
}

/// `notch >= -100 AND notch < 100`: each bound holds about 20,000 members,
/// past the cap of a seek of either use, and the window 200. With the
/// window off neither bound is taken and the label is walked; on, the
/// window is sought, and the count is its one range.
#[test]
fn a_narrow_window_between_two_wide_bounds_is_sought_where_each_bound_alone_walked() {
    let t = tallies();
    let g = graph_of(&[&t]);
    let seen = answer(
        &g,
        &t,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(-100)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Int(100)),
        ],
    );
    assert!(count_of(&seen.rows_on, SEEK_WINDOW) >= 1, "the window sought: {:?}", seen.rows_on);
    assert!(count_of(&seen.rows_on, CHOSE) >= 1, "the window taken: {:?}", seen.rows_on);
    assert!(count_of(&seen.on, COVERED_WINDOW) >= 1, "the count from the window: {:?}", seen.on);
    assert_eq!(count_of(&seen.off, CHOSE), 0, "each bound alone is past the cap: {:?}", seen.off);
    assert_eq!(count_of(&seen.off, SEEK_WINDOW) + count_of(&seen.off, WINDOW), 0);
}

/// A window of about 17,600 of `notch`'s members, past the cap of a seek of
/// either use, is not taken from the index; a window of 2,500 of `mark`'s
/// 4,000, past a seek's cap for a record each and short of halving the
/// label for a walk over the ids, is not taken either. Both labels are
/// walked.
#[test]
fn a_window_past_the_seeks_cap_or_margin_is_walked() {
    let t = tallies();
    let g = graph_of(&[&t]);
    let seen = answer(
        &g,
        &t,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(-9_000)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Int(9_000)),
        ],
    );
    assert_eq!(count_of(&seen.rows_on, WINDOW), 0, "a window past the cap was taken: {:?}", seen.rows_on);
    assert_eq!(count_of(&seen.rows_on, CHOSE), 0, "{:?}", seen.rows_on);
    let c = gauges();
    let g = graph_of(&[&c]);
    let seen = answer(
        &g,
        &c,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(500)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Int(3_000)),
        ],
    );
    assert_eq!(count_of(&seen.on, CHOSE), 0, "a window past the margin was taken: {:?}", seen.on);
}

/// `notch >= 50 AND notch < 10` holds for no value: the window is sought and
/// answers no id. One value wide, `>= 5 AND <= 5`, it answers that value.
#[test]
fn a_contradictory_window_answers_empty_from_its_probe() {
    let t = tallies();
    let g = graph_of(&[&t]);
    let seen = answer(
        &g,
        &t,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(50)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Int(10)),
        ],
    );
    assert!(count_of(&seen.rows_on, WINDOW) >= 1, "the empty window probed: {:?}", seen.rows_on);
    let seen = answer(
        &g,
        &t,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(5)),
            (End { op: "<=", param: "hi", mirrored: true }, Value::Int(5)),
        ],
    );
    assert!(count_of(&seen.rows_on, CHOSE) >= 1, "the one-value window taken: {:?}", seen.rows_on);
}

/// `notch > -40 AND notch >= -30 AND notch < 30`: one window, [-30, 30).
#[test]
fn three_bounds_on_a_key_leave_one_window() {
    let t = tallies();
    let g = graph_of(&[&t]);
    let seen = answer(
        &g,
        &t,
        &[
            (End { op: ">", param: "a", mirrored: false }, Value::Int(-40)),
            (End { op: ">=", param: "b", mirrored: true }, Value::Int(-30)),
            (End { op: "<", param: "c", mirrored: false }, Value::Int(30)),
        ],
    );
    assert!(count_of(&seen.rows_on, SEEK_WINDOW) >= 1, "{:?}", seen.rows_on);
    assert!(count_of(&seen.rows_on, CHOSE) >= 1, "{:?}", seen.rows_on);
}

/// An integer and a float bound on one key are compared as numbers, and a
/// window of one class would miss the other's members: they form no window,
/// and each is probed as before, on a label of both classes and on one of
/// integers alone, whose float bound, written first, would leave a window
/// of no room were the classes' ranges merged. A null bound and a NaN bound
/// hold for nothing and form no window either.
#[test]
fn bounds_of_two_classes_a_null_and_a_nan_bound_form_no_window() {
    let (sp, f, c) = (spindles(), flasks(), gauges());
    let g = graph_of(&[&sp, &f, &c]);
    let seen = answer(
        &g,
        &c,
        &[
            (End { op: "<", param: "hi", mirrored: false }, Value::Float(10.5)),
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(3)),
        ],
    );
    assert!(count_of(&seen.on, TWO_CLASSES) >= 1, "{:?}", seen.on);
    assert_eq!(count_of(&seen.on, WINDOW), 0, "{:?}", seen.on);
    let seen = answer(
        &g,
        &c,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Null),
            (End { op: "<", param: "hi", mirrored: false }, Value::Int(10)),
        ],
    );
    assert_eq!(count_of(&seen.on, WINDOW) + count_of(&seen.on, TWO_CLASSES), 0, "{:?}", seen.on);
    let seen = answer(
        &g,
        &sp,
        &[
            (End { op: ">=", param: "lo", mirrored: false }, Value::Int(1)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Float(2.5)),
        ],
    );
    assert!(count_of(&seen.on, TWO_CLASSES) >= 1, "{:?}", seen.on);
    assert_eq!(count_of(&seen.on, WINDOW), 0, "{:?}", seen.on);
    let seen = answer(
        &g,
        &f,
        &[
            (End { op: ">", param: "lo", mirrored: false }, Value::Float(f64::NAN)),
            (End { op: "<", param: "hi", mirrored: false }, Value::Float(5.0)),
        ],
    );
    assert_eq!(count_of(&seen.on, WINDOW), 0, "{:?}", seen.on);
}

/// Rows of `src` against `want`, with the window on and off; the counters of
/// the run with it on.
fn rows_both_ways(g: &Graph, src: &str, want: &[Vec<Value>]) -> BTreeMap<String, u64> {
    let mut on = BTreeMap::new();
    for lever in [true, false] {
        g.set_range_bound_window(lever);
        let (got, counters) = traced(g, src, &BTreeMap::new());
        assert_eq!(got, want, "window {lever}: `{src}`: {counters:?}");
        if lever {
            on = counters;
        }
    }
    g.set_range_bound_window(true);
    on
}

/// Only the conjuncts of one AND on one variable form a window: a bound
/// under an OR or a NOT, one in an EXISTS body, and one key bounded on two
/// variables are each judged as written, and no window is probed.
#[test]
fn bounds_under_an_or_a_not_a_subquery_or_on_two_variables_form_no_window() {
    let (t, p) = (tallies(), pairs());
    let g = graph_of(&[&t, &p]);
    let ints = |f: &dyn Fn(i64) -> bool| -> Vec<Vec<Value>> {
        t.members
            .iter()
            .filter(|(_, h)| matches!(h, Held::Int(v) if f(*v)))
            .map(|(k, _)| vec![Value::Int(*k)])
            .collect()
    };
    let count = |n: usize| vec![vec![Value::Int(n as i64)]];
    // `> 19990 OR < -19990` is not the empty window [19991, -19990).
    let c = rows_both_ways(
        &g,
        "MATCH (n:Tally) WHERE n.notch > 19990 OR n.notch < -19990 RETURN count(n) AS c",
        &count(ints(&|v| !(-19_990..=19_990).contains(&v)).len()),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "an OR's bounds: {c:?}");
    let c = rows_both_ways(
        &g,
        "MATCH (n:Tally) WHERE n.notch > 19990 OR n.notch < -19990 RETURN n.k AS k ORDER BY k",
        &ints(&|v| !(-19_990..=19_990).contains(&v)),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "an OR's bounds, listed: {c:?}");
    // `NOT (>= 5) AND < 9` takes only the plain conjunct: one bound, no
    // window.
    let c = rows_both_ways(
        &g,
        "MATCH (n:Tally) WHERE NOT (n.notch >= 5) AND n.notch < 9 RETURN count(n) AS c",
        &count(ints(&|v| v < 5).len()),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "a NOT's bound: {c:?}");
    // A bound in an EXISTS body, on the outer variable and on the inner one,
    // over the 600 members, whose subquery each row runs.
    let rungs = |lo: i64, hi: i64| -> Vec<Vec<Value>> { (lo..hi).map(|k| vec![Value::Int(k)]).collect() };
    let c = rows_both_ways(
        &g,
        "MATCH (n:Pair) WHERE n.rung >= 10 AND EXISTS { MATCH (m:Pair) WHERE m.k = n.k AND n.rung < 20 } \
         RETURN n.k AS k ORDER BY k",
        &rungs(10, 20),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "a subquery's bound on the outer variable: {c:?}");
    let c = rows_both_ways(
        &g,
        "MATCH (n:Pair) WHERE n.rung >= 10 AND EXISTS { MATCH (m:Pair) WHERE m.k = n.k AND m.rung < 20 } \
         RETURN n.k AS k ORDER BY k",
        &rungs(10, 20),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "a subquery's own bound: {c:?}");
    // One key on two variables: `a.rung >= 590 AND b.rung < 10` is ten by
    // ten, never the empty window [590, 10).
    let c = rows_both_ways(
        &g,
        "MATCH (a:Pair), (b:Pair) WHERE a.rung >= 590 AND b.rung < 10 RETURN count(*) AS c",
        &count(100),
    );
    assert_eq!(count_of(&c, WINDOW), 0, "one key on two variables: {c:?}");
}

/// Every operator of a described plan, with its details, root first.
fn described(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<String> {
    fn walk(op: &PlanOperator, out: &mut Vec<String>) {
        out.push(format!("{} {}", op.operator, op.details.as_deref().unwrap_or("")));
        for c in &op.children {
            walk(c, out);
        }
    }
    let plan = describe(g, &parse_any(src).expect("parse"), p).unwrap_or_else(|e| panic!("EXPLAIN {src}: {e:?}"));
    let mut out = Vec::new();
    walk(&plan.root, &mut out);
    out
}

/// EXPLAIN describes the seek the run makes: with the window on, ONE seek
/// of the key's index, which the run takes; with it off, the most selective
/// of the key's bounds, each a seek of that index, decided at execution,
/// which the run declines for both bounds lie past the cap.
#[test]
fn explain_names_the_window_as_the_one_seek_the_run_makes() {
    let t = tallies();
    let g = graph_of(&[&t]);
    let src = "MATCH (n:Tally) WHERE n.notch >= $lo AND n.notch < $hi RETURN n.k AS k";
    let p = BTreeMap::from([("lo".to_string(), Value::Int(-100)), ("hi".to_string(), Value::Int(100))]);
    for on in [true, false] {
        g.set_range_bound_window(on);
        let plan = described(&g, src, &p);
        let seeks: Vec<&String> = plan.iter().filter(|o| o.starts_with("NodeIndexSeek")).collect();
        let (_, c) = traced(&g, src, &p);
        if on {
            assert_eq!(seeks.len(), 1, "one seek: {plan:#?}");
            assert!(!seeks[0].contains("the most selective of"), "the window, once: {plan:#?}");
            assert!(seeks[0].contains("notch"), "{plan:#?}");
            assert!(count_of(&c, CHOSE) >= 1, "the run takes the window: {c:?}");
        } else {
            assert_eq!(seeks.len(), 1, "{plan:#?}");
            assert!(seeks[0].contains("the most selective of"), "each bound: {plan:#?}");
            assert_eq!(count_of(&c, CHOSE), 0, "each bound alone is past the cap: {c:?}");
        }
    }
    g.set_range_bound_window(true);
}
