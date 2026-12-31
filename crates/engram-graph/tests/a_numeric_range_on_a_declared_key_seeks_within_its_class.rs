//! A range (`<`, `<=`, `>`, `>=`) on a declared key whose bound is an
//! integer or a float seeks the scoped index within the bound's class
//! (ledger L-2501), as a string bound does (fix 47). The index orders each
//! class as a run of its own, and a comparison with a value of another
//! class answers null, except an integer with a float, which a comparison
//! takes as numbers: so a numeric bound seeks only where the index holds no
//! member of the other numeric class, and declines otherwise.
//!
//! Every statement runs with the seek on and with it off
//! (`Graph::set_ordered_range_seek`), as rows and as a count, and both
//! answer the oracle computed here from the corpus:
//! - an integer key, beside strings and absent members, with duplicates and
//!   `i64::MIN` and `i64::MAX`, under every operator over a sweep of bounds,
//!   `i64`'s ends and their neighbours included;
//! - a float key with both zeroes, both infinities, NaNs of both signs,
//!   subnormals and `f64`'s ends, under every operator over bounds of both
//!   zeroes, both infinities, the ends and their neighbours;
//! - a bound of the other numeric class on either key, and either bound on
//!   a key holding both classes, which decline;
//! - a float key that takes an integer by a write, which declines until the
//!   integer is deleted;
//! - a NaN bound, which declines, and a temporal bound, whose range holds no number;
//! - with the seek off no numeric bound is probed, and a string bound still
//!   is; a narrow numeric range is the seek of a listing.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NUMERIC: &str = "graph.index range probe took a numeric bound";
const OTHER: &str = "graph.index range probe declined: the index holds the other numeric class";
const PROBES: &str = "graph.index range probes";
const SEEK: &str = "interp.columnar seek probed a declared range";
const COVERED: &str = "interp.columnar covered count sought a range";

const N: i64 = 4_000;
const OPS: [&str; 4] = ["<", "<=", ">", ">="];

/// What a member holds under the key.
#[derive(Clone, Copy, Debug)]
enum Held {
    Int(i64),
    Float(f64),
    Str,
    Absent,
}

/// One label's members, `(k, held)` in `k` order.
struct Corpus {
    label: &'static str,
    prop: &'static str,
    members: Vec<(i64, Held)>,
}

fn stmt(g: &Graph, src: &str, p: BTreeMap<String, Value>) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), p)
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn traced(g: &Graph, src: &str, b: &Value) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let p = BTreeMap::from([("b".to_string(), b.clone())]);
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, p)
            .unwrap_or_else(|e| panic!("run `{src}` with {b:?}: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn sum(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
    let mut out = a.clone();
    for (k, v) in b {
        *out.entry(k.clone()).or_insert(0) += v;
    }
    out
}

/// Whether `held <op> bound` is true, as Cypher compares: an integer with
/// an integer, a float with a float as IEEE does (NaN with nothing, the two
/// zeroes as one), an integer with a float as numbers (exact at the
/// magnitudes the cases cross), anything else null.
fn holds(op: &str, held: Held, bound: &Value) -> bool {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let ord = match (held, bound) {
        (Held::Int(x), Value::Int(y)) => Some(x.cmp(y)),
        (Held::Float(x), Value::Float(y)) => x.partial_cmp(y),
        (Held::Int(x), Value::Float(y)) => (x as f64).partial_cmp(y),
        (Held::Float(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)),
        _ => None,
    };
    matches!(
        (op, ord),
        ("<", Some(Less)) | ("<=", Some(Less | Equal)) | (">", Some(Greater)) | (">=", Some(Greater | Equal))
    )
}

fn build(g: &Graph, c: &Corpus) {
    stmt(
        g,
        &format!("CREATE INDEX {}_{} FOR (n:{}) ON (n.{})", c.label.to_lowercase(), c.prop, c.label, c.prop),
        BTreeMap::new(),
    );
    for (k, held) in &c.members {
        let mut m = BTreeMap::new();
        m.insert("k".to_string(), Value::Int(*k));
        let v = match held {
            Held::Int(i) => Some(Value::Int(*i)),
            Held::Float(f) => Some(Value::Float(*f)),
            Held::Str => Some(Value::Str(format!("s-{k}"))),
            Held::Absent => None,
        };
        if let Some(v) = v {
            m.insert(c.prop.to_string(), v);
        }
        g.create_node(&[c.label.into()], &m).expect("member");
    }
}

/// Strings and absent members beside the numeric ones, on every label.
fn other_kind(k: i64) -> Option<Held> {
    if k % 97 == 0 {
        Some(Held::Str)
    } else if k % 89 == 0 {
        Some(Held::Absent)
    } else {
        None
    }
}

/// `grade`: integers, three members a value, `i64`'s ends once each.
fn ingots() -> Corpus {
    let members = (0..N)
        .map(|k| {
            let held = other_kind(k).unwrap_or(match k {
                1 => Held::Int(i64::MIN),
                2 => Held::Int(i64::MAX),
                _ => Held::Int((k - N / 2) / 3),
            });
            (k, held)
        })
        .collect();
    Corpus { label: "Ingot", prop: "grade", members }
}

/// The float values the corpus holds once each, beside the sweep's.
const SPECIAL_FLOATS: [f64; 14] = [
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
    f64::from_bits(1),
    -f64::from_bits(1),
    1.0,
    -1.0,
];

/// `mass`: floats only, quarters three members a value with the zeroes of
/// both signs among them, and [`SPECIAL_FLOATS`].
fn pebbles() -> Corpus {
    let members = (0..N)
        .map(|k| {
            let held = other_kind(k).unwrap_or_else(|| match k {
                1..=14 => Held::Float(SPECIAL_FLOATS[(k - 1) as usize]),
                _ => {
                    let f = ((k - N / 2) / 3) as f64 * 0.25;
                    Held::Float(if f == 0.0 && k % 2 == 1 { -0.0 } else { f })
                }
            });
            (k, held)
        })
        .collect();
    Corpus { label: "Pebble", prop: "mass", members }
}

/// `span`: integers on even members, halves on odd ones.
fn spools() -> Corpus {
    let members = (0..N)
        .map(|k| {
            let v = (k - N / 2) / 3;
            let held = other_kind(k).unwrap_or(if k % 2 == 0 {
                Held::Int(v)
            } else {
                Held::Float(v as f64 + 0.5)
            });
            (k, held)
        })
        .collect();
    Corpus { label: "Spool", prop: "span", members }
}

fn graph_of(corpora: &[&Corpus]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for c in corpora {
        build(&g, c);
    }
    g
}

/// `c`'s members under `<op> b` as rows and as a count, with the seek on
/// and with it off, each held to the oracle; the counters of the two runs
/// with the seek on, and of the two with it off.
fn answer(
    g: &Graph,
    c: &Corpus,
    op: &str,
    b: &Value,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let want: Vec<Vec<Value>> = c
        .members
        .iter()
        .filter(|(_, held)| holds(op, *held, b))
        .map(|(k, _)| vec![Value::Int(*k)])
        .collect();
    let rows_src = format!("MATCH (n:{}) WHERE n.{} {op} $b RETURN n.k AS k ORDER BY k", c.label, c.prop);
    let count_src = format!("MATCH (n:{}) WHERE n.{} {op} $b RETURN count(n) AS c", c.label, c.prop);
    let mut seen = Vec::new();
    for on in [true, false] {
        g.set_ordered_range_seek(on);
        let (rows, rc) = traced(g, &rows_src, b);
        assert_eq!(rows, want, "rows, seek {on}: `{rows_src}` with {b:?}: {rc:?}");
        let (count, cc) = traced(g, &count_src, b);
        assert_eq!(
            count,
            vec![vec![Value::Int(want.len() as i64)]],
            "count, seek {on}: `{count_src}` with {b:?}: {cc:?}"
        );
        seen.push(sum(&rc, &cc));
    }
    g.set_ordered_range_seek(true);
    let off = seen.pop().expect("off");
    let on = seen.pop().expect("on");
    (on, off)
}

/// The bound is taken: the count is the index's range, and nothing
/// declined for the other class. Off, no numeric bound is probed.
fn assert_sought(on: &BTreeMap<String, u64>, off: &BTreeMap<String, u64>, what: &str) {
    assert!(count_of(on, NUMERIC) > 0, "{what}, on: {on:?}");
    assert!(count_of(on, COVERED) > 0, "{what}, on: {on:?}");
    assert_eq!(count_of(on, OTHER), 0, "{what}, on: {on:?}");
    assert_eq!(count_of(off, NUMERIC) + count_of(off, OTHER) + count_of(off, COVERED), 0, "{what}, off: {off:?}");
    assert_eq!(count_of(off, PROBES), 0, "{what}, off: {off:?}");
}

/// The bound declined for the other numeric class: nothing sought.
fn assert_declined_for_the_other_class(on: &BTreeMap<String, u64>, what: &str) {
    assert!(count_of(on, OTHER) > 0, "{what}: {on:?}");
    assert_eq!(count_of(on, NUMERIC) + count_of(on, COVERED) + count_of(on, SEEK), 0, "{what}: {on:?}");
}

#[test]
fn an_integer_bound_on_an_integer_key_seeks_its_class_under_every_operator() {
    let c = ingots();
    let g = graph_of(&[&c]);
    for b in [
        i64::MIN,
        i64::MIN + 1,
        -667,
        -666,
        -1,
        0,
        1,
        333,
        666,
        667,
        i64::MAX - 1,
        i64::MAX,
    ] {
        for op in OPS {
            let (on, off) = answer(&g, &c, op, &Value::Int(b));
            assert_sought(&on, &off, &format!("grade {op} {b}"));
        }
    }
}

#[test]
fn a_float_bound_on_a_float_key_seeks_its_class_under_every_operator() {
    let c = pebbles();
    let g = graph_of(&[&c]);
    let mut bounds = vec![
        -0.0,
        0.0,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
        f64::MIN,
        f64::MIN_POSITIVE,
        -f64::MIN_POSITIVE,
        f64::from_bits(1),
        -f64::from_bits(1),
        1.0,
        -1.0,
        0.25,
        0.125,
        -0.125,
        166.5,
        -166.5,
        1e300,
        -1e300,
    ];
    // The neighbours of each zero and each end of the range.
    bounds.extend([f64::MAX.next_down(), f64::MIN.next_up(), 1.0f64.next_up(), 1.0f64.next_down()]);
    for b in bounds {
        for op in OPS {
            let (on, off) = answer(&g, &c, op, &Value::Float(b));
            assert_sought(&on, &off, &format!("mass {op} {b:?}"));
        }
    }
}

/// `>= -Inf` is the whole float class less its NaNs, and `> +Inf` nothing;
/// either zero as a bound takes both zeroes or neither.
#[test]
fn the_ends_of_the_float_class_and_its_zeroes_are_exact() {
    let c = pebbles();
    let g = graph_of(&[&c]);
    let floats = c
        .members
        .iter()
        .filter(|(_, h)| matches!(h, Held::Float(f) if !f.is_nan()))
        .count() as i64;
    let zeroes = c
        .members
        .iter()
        .filter(|(_, h)| matches!(h, Held::Float(f) if *f == 0.0))
        .count() as i64;
    assert!(zeroes >= 4, "the corpus holds both zeroes, several times: {zeroes}");
    let count = |op: &str, b: f64| {
        let src = format!("MATCH (n:Pebble) WHERE n.mass {op} $b RETURN count(n) AS c");
        traced(&g, &src, &Value::Float(b)).0
    };
    assert_eq!(count(">=", f64::NEG_INFINITY), vec![vec![Value::Int(floats)]]);
    assert_eq!(count("<=", f64::INFINITY), vec![vec![Value::Int(floats)]]);
    assert_eq!(count(">", f64::INFINITY), vec![vec![Value::Int(0)]]);
    assert_eq!(count("<", f64::NEG_INFINITY), vec![vec![Value::Int(0)]]);
    for z in [0.0, -0.0] {
        let below = count("<", z);
        let at_or_below = count("<=", z);
        let (Value::Int(lt), Value::Int(le)) = (&below[0][0], &at_or_below[0][0]) else {
            panic!("{below:?} {at_or_below:?}");
        };
        assert_eq!(le - lt, zeroes, "bound {z:?}");
    }
}

#[test]
fn a_bound_of_the_other_numeric_class_declines_and_answers_the_same() {
    let (ingot, pebble) = (ingots(), pebbles());
    let g = graph_of(&[&ingot, &pebble]);
    for b in [-2.5, -0.0, 0.5, 333.0] {
        for op in OPS {
            let (on, _) = answer(&g, &ingot, op, &Value::Float(b));
            assert_declined_for_the_other_class(&on, &format!("grade {op} {b:?}"));
        }
    }
    for b in [-3, 0, 1, 166] {
        for op in OPS {
            let (on, _) = answer(&g, &pebble, op, &Value::Int(b));
            assert_declined_for_the_other_class(&on, &format!("mass {op} {b}"));
        }
    }
}

#[test]
fn a_key_holding_both_numeric_classes_declines_both_ways() {
    let c = spools();
    let g = graph_of(&[&c]);
    for b in [Value::Int(-4), Value::Int(0), Value::Int(1), Value::Float(0.5), Value::Float(-2.5), Value::Float(0.0)] {
        for op in OPS {
            let (on, _) = answer(&g, &c, op, &b);
            assert_declined_for_the_other_class(&on, &format!("span {op} {b:?}"));
        }
    }
}

/// The index follows a write: an integer written under a float key turns
/// the float bound away, and its deletion lets it seek again.
#[test]
fn a_float_key_that_takes_an_integer_declines_until_the_integer_is_gone() {
    let mut c = pebbles();
    let g = graph_of(&[&c]);
    let b = Value::Float(6.5);
    let (on, off) = answer(&g, &c, ">=", &b);
    assert_sought(&on, &off, "before the write");

    stmt(&g, "CREATE (:Pebble {k: $k, mass: 7})", BTreeMap::from([("k".to_string(), Value::Int(N))]));
    c.members.push((N, Held::Int(7)));
    let (on, _) = answer(&g, &c, ">=", &b);
    assert_declined_for_the_other_class(&on, "with an integer held");

    stmt(&g, "MATCH (n:Pebble {k: $k}) DELETE n", BTreeMap::from([("k".to_string(), Value::Int(N))]));
    c.members.pop();
    let (on, off) = answer(&g, &c, ">=", &b);
    assert_sought(&on, &off, "after the delete");
}

/// A NaN bound is no range of any class: it declines before the index is
/// looked at. A temporal bound is a range of its own kind, which holds no
/// number and no string. Nothing qualifies for either.
#[test]
fn a_nan_bound_declines_and_a_temporal_bound_seeks_no_number() {
    let (ingot, pebble) = (ingots(), pebbles());
    let g = graph_of(&[&ingot, &pebble]);
    for c in [&ingot, &pebble] {
        for op in OPS {
            let (on, _) = answer(&g, c, op, &Value::Float(f64::NAN));
            let what = format!("{} {op} NaN", c.prop);
            assert_eq!(count_of(&on, NUMERIC) + count_of(&on, OTHER) + count_of(&on, COVERED), 0, "{what}: {on:?}");
            let src = format!("MATCH (n:{}) WHERE n.{} {op} date('2026-01-01') RETURN count(n) AS c", c.label, c.prop);
            let (rows, tc) = traced(&g, &src, &Value::Null);
            assert_eq!(rows, vec![vec![Value::Int(0)]], "`{src}`");
            assert_eq!((count_of(&tc, NUMERIC) + count_of(&tc, OTHER), count_of(&tc, COVERED) > 0), (0, true), "`{src}`: {tc:?}");
        }
    }
}

/// The lever turns away numeric bounds only: a string bound on the same
/// key still seeks with it off.
#[test]
fn with_the_seek_off_a_string_bound_still_seeks() {
    let c = ingots();
    let g = graph_of(&[&c]);
    g.set_ordered_range_seek(false);
    let src = "MATCH (n:Ingot) WHERE n.grade >= $b RETURN count(n) AS c";
    let (rows, tc) = traced(&g, src, &Value::Str("s-3".into()));
    let want = c
        .members
        .iter()
        .filter(|(k, h)| matches!(h, Held::Str) && format!("s-{k}").as_str() >= "s-3")
        .count() as i64;
    assert_eq!(rows, vec![vec![Value::Int(want)]]);
    assert!(count_of(&tc, COVERED) > 0, "{tc:?}");
    assert_eq!(count_of(&tc, NUMERIC), 0, "{tc:?}");
}

/// A narrow numeric range is the seek of a listing and of an aggregate
/// over another property, not a walk of the label: the integer and the
/// float key alike.
#[test]
fn a_narrow_numeric_range_is_the_seek_of_a_listing_and_an_aggregate() {
    let (ingot, pebble) = (ingots(), pebbles());
    let g = graph_of(&[&ingot, &pebble]);
    for (c, b) in [(&ingot, Value::Int(660)), (&pebble, Value::Float(165.0))] {
        let (on, off) = answer(&g, c, ">=", &b);
        assert!(count_of(&on, SEEK) > 0, "{} >= {b:?}, on: {on:?}", c.prop);
        assert_eq!(count_of(&off, SEEK), 0, "{} >= {b:?}, off: {off:?}", c.prop);

        let want: i64 = c.members.iter().filter(|(_, h)| holds(">=", *h, &b)).map(|(k, _)| *k).sum();
        let src = format!("MATCH (n:{}) WHERE n.{} >= $b RETURN sum(n.k) AS s", c.label, c.prop);
        for on in [true, false] {
            g.set_ordered_range_seek(on);
            let (rows, tc) = traced(&g, &src, &b);
            assert_eq!(rows, vec![vec![Value::Int(want)]], "`{src}`, seek {on}: {tc:?}");
            assert_eq!(count_of(&tc, SEEK) > 0, on, "`{src}`, seek {on}: {tc:?}");
        }
        g.set_ordered_range_seek(true);
    }
}
