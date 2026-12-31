//! `engram.algo.knn` answers for each node the ones nearest to it, exactly: what
//! a plain loop over every pair gives, over many small graphs whose nodes hold
//! numbers, sets, vectors, something else or nothing. A node without a value to
//! compare is left out and counted. What it would cost is known before the values
//! are read, and past the ceiling the call is refused with the number. A property
//! the session may not read is refused in every form `nodeProperties` takes.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, ScopedExec, run_stmt,
    with_access, with_cancel,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_with(g, src, BTreeMap::new())
}

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    match run(g, src) {
        Err(e) => e.to_string(),
        Ok(rows) => panic!("`{src}` was answered: {rows:?}"),
    }
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// Numbers that look drawn and are the same each time.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// A value of each property, or something no property is compared by.
fn drawn(draw: &mut Draw, property: &str) -> Option<Value> {
    let other = draw.below(12);
    match other {
        0 => return None,
        1 => return Some(Value::Str("other".into())),
        2 => return Some(Value::List(Vec::new().into())),
        _ => {}
    }
    Some(match property {
        "age" if other == 3 => Value::Float(f64::NAN),
        "age" if other < 7 => Value::Float(draw.below(40) as f64 / 4.0),
        "age" => Value::Int(draw.below(10) as i64),
        "tags" => {
            let n = 1 + draw.below(5);
            Value::List((0..n).map(|_| Value::Int(draw.below(6) as i64)).collect::<Vec<_>>().into())
        }
        // The zero vector and those of one value throughout among them.
        _ => Value::List((0..3).map(|_| Value::Float(draw.below(3) as f64 - 1.0)).collect::<Vec<_>>().into()),
    })
}

/// One value as the plain loop compares it.
#[derive(Debug, Clone)]
enum Held {
    Number(f64),
    Set(BTreeSet<i64>),
    Vector(Vec<f64>),
}

fn held(v: &Value, property: &str) -> Option<Held> {
    match (v, property) {
        (Value::Int(i), "age") => Some(Held::Number(*i as f64)),
        (Value::Float(f), "age") if !f.is_nan() => Some(Held::Number(*f)),
        (Value::List(xs), "tags") if !xs.is_empty() => {
            Some(Held::Set(xs.iter().filter_map(|x| if let Value::Int(i) = x { Some(*i) } else { None }).collect()))
        }
        (Value::List(xs), "taste") if !xs.is_empty() => Some(Held::Vector(
            xs.iter().filter_map(|x| if let Value::Float(f) = x { Some(*f) } else { None }).collect(),
        )),
        _ => None,
    }
}

fn score(metric: &str, a: &Held, b: &Held) -> f64 {
    let of = |part: f64, whole: f64| if whole > 0.0 { part / whole } else { 0.0 };
    let dot = |x: &[f64], y: &[f64]| x.iter().zip(y).map(|(p, q)| p * q).sum::<f64>();
    match (a, b) {
        (Held::Number(x), Held::Number(y)) => 1.0 / (1.0 + (x - y).abs()),
        (Held::Set(x), Held::Set(y)) => {
            let shared = x.intersection(y).count() as f64;
            of(shared, if metric == "OVERLAP" { x.len().min(y.len()) } else { x.union(y).count() } as f64)
        }
        (Held::Vector(x), Held::Vector(y)) => match metric {
            "EUCLIDEAN" => 1.0 / (1.0 + x.iter().zip(y).map(|(p, q)| (p - q) * (p - q)).sum::<f64>().sqrt()),
            "PEARSON" => {
                let less = |xs: &[f64]| -> Vec<f64> {
                    let mean = xs.iter().sum::<f64>() / xs.len() as f64;
                    xs.iter().map(|x| if xs.iter().all(|y| *y == xs[0]) { 0.0 } else { *x - mean }).collect()
                };
                let (x, y) = (less(x), less(y));
                of(dot(&x, &y), (dot(&x, &x) * dot(&y, &y)).sqrt()).clamp(-1.0, 1.0)
            }
            _ => of(dot(x, y), (dot(x, x) * dot(y, y)).sqrt()).clamp(-1.0, 1.0),
        },
        other => panic!("two of one kind: {other:?}"),
    }
}

type Pair = (u64, u64, u64);

fn pairs(rows: Vec<Vec<Value>>) -> Vec<Pair> {
    rows.into_iter()
        .map(|r| match r.as_slice() {
            // One zero.
            [Value::Int(a), Value::Int(b), Value::Float(s)] => (*a as u64, *b as u64, (*s + 0.0).to_bits()),
            other => panic!("two ids and a score: {other:?}"),
        })
        .collect()
}

fn stream(config: &str) -> String {
    format!("CALL engram.algo.knn.stream({{{config}}}) YIELD node1, node2, similarity RETURN node1, node2, similarity")
}

#[test]
fn it_answers_what_a_plain_loop_over_every_pair_does() {
    const METRICS: [(&str, &[&str]); 3] = [
        ("age", &["DEFAULT"]),
        ("tags", &["DEFAULT", "JACCARD", "OVERLAP"]),
        ("taste", &["DEFAULT", "COSINE", "EUCLIDEAN", "PEARSON"]),
    ];
    let mut draw = Draw(3);
    let mut answered = 0usize;
    for round in 0..800 {
        let g = graph();
        let nodes: Vec<(u64, BTreeMap<String, Value>)> = (0..2 + draw.below(9))
            .map(|_| {
                let mut props = BTreeMap::new();
                for (p, _) in METRICS {
                    if let Some(v) = drawn(&mut draw, p) {
                        props.insert(p.to_string(), v);
                    }
                }
                (g.create_node(&["Reader".into()], &props).expect("node"), props)
            })
            .collect();
        let first = draw.below(3) as usize;
        let by: Vec<(&str, &str)> = METRICS
            .iter()
            .enumerate()
            .filter(|(i, _)| *i == first || draw.below(3) == 0)
            .map(|(_, (p, metrics))| (*p, metrics[round % metrics.len()]))
            .collect();
        let (most, cutoff) = (1 + draw.below(4) as usize, [0.0, 0.5, -1.0][draw.below(3) as usize]);

        let compared: Vec<(u64, Vec<Held>)> = nodes
            .iter()
            .filter_map(|(id, props)| {
                let values = by.iter().map(|(p, _)| props.get(*p).and_then(|v| held(v, p))).collect::<Option<_>>()?;
                Some((*id, values))
            })
            .collect();
        let mut want: Vec<Pair> = Vec::new();
        for (a, of_a) in &compared {
            let mut row: Vec<(u64, f64)> = Vec::new();
            for (b, of_b) in compared.iter().filter(|(b, _)| b != a) {
                let mut sum = 0.0;
                for ((_, metric), (x, y)) in by.iter().zip(of_a.iter().zip(of_b)) {
                    sum += score(metric, x, y);
                }
                row.push((*b, sum / by.len() as f64 + 0.0));
            }
            row.retain(|(_, s)| *s >= cutoff);
            row.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
            want.extend(row.into_iter().take(most).map(|(b, s)| (*a, b, s.to_bits())));
        }

        let named: Vec<String> = by.iter().map(|(p, m)| format!("{p}: '{m}'")).collect();
        let config = format!("nodeProperties: {{{}}}, topK: {most}, similarityCutoff: {cutoff:?}", named.join(", "));
        let got = pairs(ok(&g, &stream(&config)));
        assert_eq!(got, want, "graph {round}, not what every pair gives: {config} over {nodes:?}");
        answered += got.len();
        let stats = format!(
            "CALL engram.algo.knn.stats({{{config}}}) YIELD nodesCompared, nodesLeftOut, similarityPairs, exact \
             RETURN nodesCompared, nodesLeftOut, similarityPairs, exact"
        );
        let counts = [compared.len(), nodes.len() - compared.len(), want.len()].map(|n| Value::Int(n as i64));
        assert_eq!(ok(&g, &stats), vec![counts.into_iter().chain([Value::Bool(true)]).collect::<Vec<_>>()]);
    }
    assert!(answered > 2_000, "the graphs hold nodes to compare: {answered} pairs");
}

#[test]
fn a_node_without_a_value_is_left_out_and_counted() {
    let g = graph();
    ok(&g, "CREATE (:Reader {age: 1}), (:Reader {age: 3}), (:Reader), (:Reader {age: 'three'}), (:Reader {age: true})");
    let rows = ok(
        &g,
        "CALL engram.algo.knn.stats({nodeProperties: 'age'}) YIELD nodeCount, nodesCompared, nodesLeftOut \
         RETURN nodeCount, nodesCompared, nodesLeftOut",
    );
    assert_eq!(rows, vec![[5, 2, 3].map(Value::Int).to_vec()], "a node without the value is left out");
    let scores = ok(&g, "CALL engram.algo.knn.stream({nodeProperties: ['age']}) YIELD similarity RETURN similarity");
    assert_eq!(scores, vec![vec![Value::Float(1.0 / 3.0)]; 2]);
    assert!(ok(&g, &stream("nodeProperties: 'height'")).is_empty(), "nobody holds it");
}

/// A graph of `values`, one a node under `v`, each node's place among them as `k`.
fn valued(values: &[Value], order: impl Iterator<Item = usize>) -> Graph {
    let g = graph();
    for k in order {
        let props = [("k".to_string(), Value::Int(k as i64)), ("v".to_string(), values[k].clone())];
        g.create_node(&["Poem".into()], &props.into()).expect("node");
    }
    g
}

/// With no metric named, a list of whole numbers among vectors is a vector,
/// whether it is read first, last or between; and where all are whole, a set.
#[test]
fn what_a_list_is_compared_as_does_not_hang_on_which_node_is_read_first() {
    let whole = |xs: &[i64]| Value::List(xs.iter().map(|x| Value::Int(*x)).collect::<Vec<_>>().into());
    let parts = |xs: &[f64]| Value::List(xs.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into());
    let answer = |g: &Graph, by: &str| -> Vec<Vec<Value>> {
        let src = format!(
            "CALL engram.algo.knn.stream({{nodeProperties: {by}, similarityCutoff: -1}}) YIELD node1, node2, similarity \
             MATCH (p:Poem), (q:Poem) WHERE id(p) = node1 AND id(q) = node2 \
             RETURN p.k AS one, q.k AS other, similarity ORDER BY one, other"
        );
        ok(g, &src)
    };
    let values = [whole(&[2, 0, 2]), parts(&[0.2, 0.7, 0.1]), whole(&[0, 3, 1]), parts(&[0.9, 0.1, 0.0])];
    let named = answer(&valued(&values, 0..4), "{v: 'COSINE'}");
    assert_eq!(named.len(), 12);
    for first in 0..4 {
        let g = valued(&values, (0..4).map(|i| (first + i) % 4));
        assert_eq!(answer(&g, "'v'"), named, "another answer where the list of node {first} is read first");
    }
    // One left out for what else it lacks decides no more than any other.
    let g = valued(&values, 0..4);
    ok(&g, "MATCH (p:Poem) WHERE p.k > 0 SET p.age = 1");
    assert_eq!(answer(&g, "['v', 'age']").len(), 6);
    let sets = [whole(&[2, 1, 2]), whole(&[1, 2]), whole(&[2, 3])];
    for first in 0..3 {
        let g = valued(&sets, (0..3).map(|i| (first + i) % 3));
        assert_eq!(answer(&g, "'v'"), answer(&g, "{v: 'JACCARD'}"), "whole numbers alone are sets");
    }

    for (values, says) in [
        ([whole(&[1, 2]), parts(&[0.5, 1.0, 2.0])], "lists of two lengths under `v`"),
        ([Value::Int(1), whole(&[1, 2])], "name a metric"),
        ([Value::Float(0.5), parts(&[0.5])], "name a metric"),
    ] {
        for first in 0..2 {
            let e = refused(&valued(&values, [first, 1 - first].into_iter()), &stream("nodeProperties: 'v'"));
            assert!(e.contains(says), "{values:?}, {first} first: {e}");
        }
    }
}

/// Two whole numbers a float cannot tell apart are one apart, and a vector is
/// compared as the list of its numbers.
#[test]
fn a_value_is_compared_as_it_was_stored() {
    let g = graph();
    ok(&g, "CREATE (:Reader {k: 9007199254740992}), (:Reader {k: 9007199254740993})");
    let k = ok(&g, "CALL engram.algo.knn.stream({nodeProperties: 'k'}) YIELD similarity RETURN similarity");
    assert_eq!(k, vec![vec![Value::Float(0.5)]; 2]);
    ok(&g, "CREATE (:Poem {v: vector([3.0, 0.0], 2, FLOAT32)}), (:Poem {v: [3.0, 4.0]})");
    let v = "CALL engram.algo.knn.stream({nodeLabels: ['Poem'], nodeProperties: {v: 'EUCLIDEAN'}}) YIELD similarity";
    assert_eq!(ok(&g, &format!("{v} RETURN similarity")), vec![vec![Value::Float(0.2)]; 2]);
    // An angle does not depend on how long its sides are.
    for (label, long) in [("Long", "1e200"), ("Short", "1e-200")] {
        ok(&g, &format!("CREATE (:{label} {{v: [{long}, 0.0]}}), (:{label} {{v: [{long}, {long}]}})"));
        let rows = ok(
            &g,
            &format!(
                "CALL engram.algo.knn.stream({{nodeLabels: ['{label}'], nodeProperties: {{v: 'COSINE'}}}}) \
                 YIELD similarity RETURN similarity"
            ),
        );
        assert_eq!(rows.len(), 2, "{label}: {rows:?}");
        for row in &rows {
            assert!(matches!(row[0], Value::Float(s) if (s - 0.5f64.sqrt()).abs() < 1e-12), "{label}: {rows:?}");
        }
    }
}

struct Threads(usize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..self.0.min(n) {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Relaxed);
                        if i >= n {
                            return;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

/// `n` nodes of eight numbers each.
fn poems(n: i64) -> Graph {
    let g = graph();
    for i in 0..n {
        let v: Vec<Value> = (0..8).map(|k| Value::Float(((i * 7 + k * 13) % 11) as f64 - 5.5)).collect();
        g.create_node(&["Poem".into()], &[("v".to_string(), Value::List(v.into()))].into()).expect("node");
    }
    g
}

#[test]
fn it_is_the_same_to_the_bit_at_any_width() {
    let g = poems(300);
    let config = "nodeLabels: ['Poem'], nodeProperties: {v: 'PEARSON'}, similarityCutoff: -1, topK: 6";
    let alone = pairs(ok(&g, &stream(config)));
    assert_eq!(alone.len(), 1_800);
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    for width in [1, 3, 8] {
        g.set_exec(Some(Arc::new(Threads(width))));
        assert_eq!(pairs(ok(&g, &stream(config))), alone, "at width {width} another answer");
    }
}

/// An executor that has the statement told to stop while the `at`th thing it is
/// handed runs, and no longer: who doesn't hear it there answers.
struct Stops {
    flag: Arc<AtomicBool>,
    at: usize,
    handed: AtomicUsize,
}

impl Stops {
    fn at(at: usize) -> Arc<Stops> {
        Arc::new(Stops { flag: Arc::new(AtomicBool::new(false)), at, handed: AtomicUsize::new(0) })
    }
}

impl ScopedExec for Stops {
    fn width(&self) -> usize {
        2
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let here = self.handed.fetch_add(1, Relaxed) + 1 == self.at;
        self.flag.store(here, Relaxed);
        for i in 0..n {
            f(i);
        }
        self.flag.store(false, Relaxed);
    }
}

/// How many things `src` hands its executor, once its graph keeps what it can.
fn things_handed(g: &Graph, src: &str) -> usize {
    for _ in 0..2 {
        ok(g, src);
    }
    let counts = Stops::at(0);
    g.set_exec(Some(counts.clone()));
    ok(g, src);
    let handed = counts.handed.load(Relaxed);
    assert!(handed > 0, "THE CONTROL: the executor is handed nothing");
    handed
}

/// The pairs are the last thing the executor is handed.
#[test]
fn a_call_told_to_stop_among_its_pairs_answers_nothing() {
    let g = poems(400);
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    let src = "CALL engram.algo.knn.stats({nodeLabels: ['Poem'], nodeProperties: {v: 'COSINE'}, topK: 1}) \
               YIELD similarityPairs RETURN similarityPairs";
    let stops = Stops::at(things_handed(&g, src));
    g.set_exec(Some(stops.clone()));
    let stopped = with_cancel(Some(stops.flag.clone()), || run(&g, src));
    // Told to stop no longer by its end, the statement answers what the run said.
    let said = stopped.map(|rows| rows.len()).map_err(|e| e.to_string());
    assert!(
        said.as_ref().is_err_and(|e| e.contains("the statement was cancelled")),
        "a stop among the pairs was not heard: {said:?}"
    );
}

/// Ninety-nine lists of eight numbers and one of seven, the last: the price is
/// known with the first list, so it is asked before the others are looked at.
#[test]
fn a_list_is_priced_before_the_others_are_read() {
    let g = poems(99);
    let config = "nodeLabels: ['Poem'], nodeProperties: 'v', similarityCutoff: -1";
    let short = Value::List(vec![Value::Float(1.5); 7].into());
    g.create_node(&["Poem".into()], &[("v".to_string(), short)].into()).expect("node");
    g.set_algo_work_ceiling(9_999);
    let e = refused(&g, &stream(config));
    assert!(e.contains("10000 steps between pairs of nodes") && e.contains("ENGRAM_ALGO_WORK_CEILING"), "{e}");
    g.set_algo_work_ceiling(79_999);
    let e = refused(&g, &stream(config));
    assert!(e.contains("80000 steps between pairs of nodes"), "it is priced before the others are read: {e}");
    g.set_algo_work_ceiling(80_000);
    let e = refused(&g, &stream(config));
    assert!(e.contains("lists of two lengths under `v`") && !e.contains("1.5"), "{e}");
    ok(&g, "MATCH (p:Poem) WHERE size(p.v) = 7 SET p.v = p.v + [2.5]");
    assert_eq!(ok(&g, &stream(config)).len(), 1_000, "at the ceiling it is answered");
    g.set_algo_byte_ceiling(5_000);
    let e = refused(&g, &stream(config));
    assert!(e.contains("bytes of working set") && e.contains("ENGRAM_ALGO_BYTE_CEILING"), "{e}");
}

/// Fifty sets of four numbers: 2 x 50 x 200 steps.
#[test]
fn sets_are_priced_as_they_are_read() {
    let g = graph();
    ok(&g, "UNWIND range(1, 50) AS i CREATE (:Reader {tags: [i, i + 1, i + 2, i + 3]})");
    g.set_algo_work_ceiling(19_999);
    let e = refused(&g, &stream("nodeProperties: 'tags'"));
    assert!(e.contains("20000 steps between pairs of nodes"), "{e}");
    g.set_algo_work_ceiling(20_000);
    assert_eq!(ok(&g, &stream("nodeProperties: 'tags', topK: 1")).len(), 50);
}

#[test]
fn a_transaction_compares_what_it_wrote() {
    let g = graph();
    ok(&g, "CREATE (:Reader {age: 1})");
    g.begin_txn().expect("begin");
    ok(&g, "CREATE (:Reader {age: 2})");
    assert_eq!(ok(&g, &stream("nodeProperties: 'age'")).len(), 2);
    let kept = "CALL engram.algo.knn.mutate({nodeProperties: 'age', mutateKey: 'near'}) YIELD exact RETURN exact";
    assert!(refused(&g, kept).contains("cannot run in a transaction that has written"));
    g.rollback_txn();
    assert!(ok(&g, &stream("nodeProperties: 'age'")).is_empty(), "one node is nearest to nobody");
}

/// Each names `fee`.
const FORMS: [&str; 7] = [
    "'fee'",
    "['fee']",
    "['age', 'fee']",
    "{fee: 'DEFAULT'}",
    "{fee: 'COSINE', age: 'DEFAULT'}",
    "['age', {fee: 'DEFAULT'}]",
    "{age: {property: 'fee'}}",
];

/// The call with `named` as its `nodeProperties`, in each way it can be handed.
fn handed(named: &str) -> Vec<(String, BTreeMap<String, Value>)> {
    let value = ok(&graph(), &format!("RETURN {named} AS v"))[0][0].clone();
    let call = |config: &str| format!("CALL engram.algo.knn.stream({config}) YIELD node1 RETURN count(node1)");
    let whole = Value::Map([("nodeProperties".to_string(), value.clone())].into());
    vec![
        (call(&format!("{{nodeProperties: {named}}}")), BTreeMap::new()),
        (call("{nodeProperties: $named}"), [("named".to_string(), value)].into()),
        (call("$whole"), [("whole".to_string(), whole)].into()),
        (format!("WITH {named} AS named {}", call("{nodeProperties: named}")), BTreeMap::new()),
        (format!("WITH {{nodeProperties: {named}}} AS config {}", call("config")), BTreeMap::new()),
    ]
}

const MADE: &str = "CREATE (:Reader {age: 1, fee: 5}), (:Reader {age: 2, fee: 7})";

#[test]
fn nobody_is_ranked_by_a_property_the_session_may_not_read() {
    let g = graph();
    ok(&g, MADE);
    let blind = Arc::new(AccessScope { denied_props: BTreeSet::from(["fee".to_string()]), ..AccessScope::default() });
    let as_blind = |src: &str, params| with_access(Some(Arc::clone(&blind)), || run_with(&g, src, params));
    for named in FORMS {
        for (src, params) in handed(named) {
            match as_blind(&src, params) {
                Err(RunError::Forbidden(m)) => {
                    assert!(m.contains("`fee` is not readable by this session"), "`{src}`: {m}")
                }
                other => panic!("the session's hold let `{src}` by: {other:?}"),
            }
        }
    }
    for (src, params) in handed("{age: 'DEFAULT'}") {
        assert_eq!(as_blind(&src, params).expect("a property it reads"), vec![vec![Value::Int(2)]], "`{src}`");
    }
    // What a session that reads it kept is not there for one that does not.
    ok(
        &g,
        "CALL engram.algo.knn.mutate({nodeProperties: {fee: 'DEFAULT'}, mutateKey: 'near'}) YIELD exact RETURN exact",
    );
    let read = "CALL engram.algo.result.pairs({mutateKey: 'near'}) YIELD similarity RETURN count(similarity)";
    assert_eq!(ok(&g, read), vec![vec![Value::Int(2)]]);
    let e = as_blind(read, BTreeMap::new()).expect_err("withheld").to_string();
    assert!(e.contains("no cached result under `near`"), "{e}");
}

/// An encrypted property ranks nobody, for a session that opens it either: the
/// answer is an order over its values.
#[test]
fn nobody_is_ranked_by_an_encrypted_property() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut columns = ColumnCatalog::default();
    columns.columns.insert(
        "fee".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(columns).expect("columns");
    let opens = ColumnGrants { decrypt: ["fee".to_string()].into(), search: Default::default() };
    let closed = ColumnGrants { decrypt: Default::default(), search: Default::default() };
    let as_session = |grants: &ColumnGrants, src: &str, params| {
        g.with_columns(grants, || run_with(&g, src, params)).expect("keys").0
    };
    as_session(&opens, MADE, BTreeMap::new()).expect("made");
    for named in FORMS {
        for (src, params) in handed(named) {
            for grants in [&opens, &closed] {
                match as_session(grants, &src, params.clone()) {
                    Err(RunError::Semantic(m) | RunError::Forbidden(m)) => {
                        assert!(m.contains("names the encrypted property `fee`"), "`{src}`: {m}");
                    }
                    other => panic!("`{src}` ranked by an encrypted property: {other:?}"),
                }
            }
        }
    }
    for (src, params) in handed("'age'") {
        assert_eq!(as_session(&closed, &src, params).expect("a clear one"), vec![vec![Value::Int(2)]], "`{src}`");
    }
}

#[test]
fn what_is_not_done_here_is_refused_by_name() {
    let g = graph();
    ok(&g, MADE);
    for (config, says) in [
        ("topK: 3", "needs `nodeProperties`"),
        ("nodeProperties: 5", "`nodeProperties` must be a property's name"),
        ("nodeProperties: {age: 'NEAR'}", "a metric of `nodeProperties` must be"),
        ("nodeProperties: ['age', {age: 'DEFAULT'}]", "names a property twice"),
        ("nodeProperties: 'age', randomSeed: 42", "`randomSeed` changes nothing of an exact search"),
        ("nodeProperties: 'age', initialSampler: 'randomWalk'", "`initialSampler` is not offered"),
        ("nodeProperties: 'age', writeProperty: 'near'", "`writeProperty` changes nothing"),
        ("nodeProperties: 'age', maxIterations: 5", "`maxIterations` changes nothing"),
        ("nodeProperties: 'age', relationshipTypes: ['KNOWS']", "`relationshipTypes` changes nothing"),
        ("nodeProperties: 'age', topN: 3", "`topN` changes nothing"),
    ] {
        let e = refused(&g, &stream(config));
        assert!(e.contains(says), "{config}: {e}");
    }
    let e = refused(&g, "CALL engram.algo.pageRank.stream({nodeProperties: 'age'}) YIELD score RETURN score");
    assert!(e.contains("`nodeProperties` belongs to the algorithms that compare nodes"), "{e}");
}
