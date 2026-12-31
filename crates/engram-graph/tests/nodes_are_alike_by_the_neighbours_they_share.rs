//! `engram.algo.nodeSimilarity` answers what comparing every node with every
//! other would, though it only walks from a node to its neighbours and back: over
//! many small graphs, in each metric, weighted and not, with each of the cutoffs
//! and each of the ways to keep the best, and to the bit at any width. What it
//! would cost is known before a pair is looked at, and past the ceiling the call
//! is refused with the number.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, RunError, ScopedExec, run_stmt, with_access, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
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

/// Threads of its own for each call.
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

/// Numbers that look drawn and are the same each time.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// A graph of `n` nodes: their ids, and each relationship as it was made, by its
/// two ends' places and its weight.
struct Made {
    g: Graph,
    ids: Vec<u64>,
    rels: Vec<(usize, usize, i64)>,
}

fn made(draw: &mut Draw) -> Made {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let n = 2 + draw.below(9) as usize;
    let ids: Vec<u64> = (0..n).map(|_| g.create_node(&["Reader".into()], &BTreeMap::new()).expect("node")).collect();
    let mut rels = Vec::new();
    // Parallel ones and ones to the node itself among them.
    for _ in 0..draw.below(4 * n as u64) {
        let (a, b, w) = (draw.below(n as u64) as usize, draw.below(n as u64) as usize, draw.below(5) as i64);
        let mut props = BTreeMap::new();
        props.insert("w".to_string(), Value::Int(w));
        g.create_rel(ids[a], "BORROWED", ids[b], &props).expect("rel");
        rels.push((a, b, w));
    }
    Made { g, ids, rels }
}

/// What a call asks for.
#[derive(Debug, Clone, Copy)]
struct Asked {
    metric: &'static str,
    weighted: bool,
    /// How many each node keeps, and whether the least alike.
    each: (usize, bool),
    /// The same of all.
    all: Option<(usize, bool)>,
    cutoff: Option<f64>,
    degrees: Option<(usize, usize)>,
}

impl Asked {
    fn drawn(draw: &mut Draw) -> Asked {
        Asked {
            metric: ["JACCARD", "OVERLAP", "COSINE"][draw.below(3) as usize],
            weighted: draw.below(2) == 0,
            each: (1 + draw.below(5) as usize, draw.below(3) == 0),
            all: (draw.below(3) == 0).then(|| (1 + draw.below(6) as usize, draw.below(2) == 0)),
            cutoff: (draw.below(3) == 0).then(|| 0.25 * (1 + draw.below(4)) as f64),
            degrees: (draw.below(3) == 0).then(|| (1 + draw.below(2) as usize, 2 + draw.below(3) as usize)),
        }
    }

    fn config(&self) -> String {
        let mut c =
            format!("nodeLabels: ['Reader'], relationshipTypes: ['BORROWED'], similarityMetric: '{}'", self.metric);
        if self.weighted {
            c += ", relationshipWeightProperty: 'w'";
        }
        c += &format!(", {}: {}", if self.each.1 { "bottomK" } else { "topK" }, self.each.0);
        if let Some((n, lowest)) = self.all {
            c += &format!(", {}: {n}", if lowest { "bottomN" } else { "topN" });
        }
        if let Some(least) = self.cutoff {
            c += &format!(", similarityCutoff: {least:?}");
        }
        if let Some((fewest, most)) = self.degrees {
            c += &format!(", degreeCutoff: {fewest}, upperDegreeCutoff: {most}");
        }
        c
    }
}

type Pair = (u64, u64, u64);

/// Every node compared with every other, by the definition of each metric.
fn by_all_pairs(m: &Made, asked: &Asked) -> Vec<Pair> {
    let mut sets: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); m.ids.len()];
    for (a, b, w) in &m.rels {
        if asked.weighted {
            *sets[*a].entry(*b).or_insert(0.0) += *w as f64;
        } else {
            sets[*a].insert(*b, 1.0);
        }
    }
    let (fewest, most) = asked.degrees.unwrap_or((1, usize::MAX));
    let counts = |v: usize| sets[v].len() >= fewest && sets[v].len() <= most;
    let score = |a: &BTreeMap<usize, f64>, b: &BTreeMap<usize, f64>| -> f64 {
        let of = |s: &BTreeMap<usize, f64>, t: usize| s.get(&t).copied().unwrap_or(0.0);
        let any: BTreeSet<usize> = a.keys().chain(b.keys()).copied().collect();
        let least: f64 = any.iter().map(|t| of(a, *t).min(of(b, *t))).sum();
        let greatest: f64 = any.iter().map(|t| of(a, *t).max(of(b, *t))).sum();
        let (sum_a, sum_b): (f64, f64) = (a.values().sum(), b.values().sum());
        let (part, whole) = match asked.metric {
            "JACCARD" => (least, greatest),
            "OVERLAP" => (least, sum_a.min(sum_b)),
            _ => {
                let dot: f64 = any.iter().map(|t| of(a, *t) * of(b, *t)).sum();
                let square = |s: &BTreeMap<usize, f64>| s.values().map(|x| x * x).sum::<f64>();
                (dot, (square(a) * square(b)).sqrt())
            }
        };
        if whole > 0.0 { (part / whole).min(1.0) } else { 0.0 }
    };
    let better = |lowest: bool, x: f64, y: f64| if lowest { x.total_cmp(&y) } else { y.total_cmp(&x) };
    let mut kept: Vec<(usize, usize, f64)> = Vec::new();
    for a in (0..m.ids.len()).filter(|v| counts(*v)) {
        let mut row: Vec<(usize, usize, f64)> = (0..m.ids.len())
            .filter(|b| *b != a && counts(*b))
            .map(|b| (a, b, score(&sets[a], &sets[b])))
            .filter(|(_, _, s)| *s > 0.0 && *s >= asked.cutoff.unwrap_or(0.0))
            .collect();
        row.sort_by(|x, y| better(asked.each.1, x.2, y.2).then(x.1.cmp(&y.1)));
        row.truncate(asked.each.0);
        kept.extend(row);
    }
    if let Some((n, lowest)) = asked.all {
        let mut order: Vec<usize> = (0..kept.len()).collect();
        order.sort_by(|x, y| better(lowest, kept[*x].2, kept[*y].2).then(x.cmp(y)));
        order.truncate(n);
        order.sort_unstable();
        kept = order.into_iter().map(|i| kept[i]).collect();
    }
    kept.into_iter().map(|(a, b, s)| (m.ids[a], m.ids[b], s.to_bits())).collect()
}

fn pairs(rows: Vec<Vec<Value>>) -> Vec<Pair> {
    rows.into_iter()
        .map(|r| match r.as_slice() {
            [Value::Int(a), Value::Int(b), Value::Float(s)] => (*a as u64, *b as u64, s.to_bits()),
            other => panic!("two ids and a score: {other:?}"),
        })
        .collect()
}

fn stream(config: &str) -> String {
    format!(
        "CALL engram.algo.nodeSimilarity.stream({{{config}}}) YIELD node1, node2, similarity \
         RETURN node1, node2, similarity"
    )
}

#[test]
fn it_answers_what_comparing_every_pair_would() {
    let mut draw = Draw(7);
    let mut answered = 0usize;
    for round in 0..800 {
        let m = made(&mut draw);
        for _ in 0..2 {
            let asked = Asked::drawn(&mut draw);
            let want = by_all_pairs(&m, &asked);
            let got = pairs(ok(&m.g, &stream(&asked.config())));
            assert_eq!(got, want, "graph {round}, not what every pair gives: {asked:?} over {:?}", m.rels);
            answered += got.len();
        }
    }
    assert!(answered > 2_000, "the graphs hold nodes that are alike: {answered} pairs");
}

/// 0 is all for `topN` as for `bottomN`: written beside the other, it does not
/// take the other's place.
#[test]
fn a_count_of_nought_leaves_the_other_standing() {
    let g = library(20, 2);
    let of = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']";
    let all = ok(&g, &stream(of)).len();
    assert_eq!(ok(&g, &stream(&format!("{of}, topN: 0, bottomN: 0"))).len(), all);
    let most = ok(&g, &stream(&format!("{of}, topN: 3")));
    let least = ok(&g, &stream(&format!("{of}, bottomN: 3")));
    assert!(most.len() == 3 && least.len() == 3 && most != least, "{most:?} and {least:?}");
    assert_eq!(ok(&g, &stream(&format!("{of}, topN: 3, bottomN: 0"))), most, "a count of nought hid the other");
    assert_eq!(ok(&g, &stream(&format!("{of}, topN: 0, bottomN: 3"))), least, "a count of nought hid the other");
}

/// The other orientations are the projection's, and one built from rows is
/// compared as one read from the store.
#[test]
fn the_neighbours_are_the_projections() {
    let mut draw = Draw(11);
    let mut m = made(&mut draw);
    while m.rels.len() < 12 {
        m = made(&mut draw);
    }
    let asked = Asked { metric: "JACCARD", weighted: true, each: (4, false), all: None, cutoff: None, degrees: None };
    let forward = by_all_pairs(&m, &asked);
    for r in &mut m.rels {
        *r = (r.1, r.0, r.2);
    }
    let backward = by_all_pairs(&m, &asked);
    assert_ne!(forward, backward, "the fixture tells the two apart");
    assert_eq!(pairs(ok(&m.g, &stream(&format!("{}, orientation: 'REVERSE'", asked.config())))), backward);
    let rows = "MATCH (a:Reader)-[r:BORROWED]->(b:Reader) WITH collect({source: a, target: b, weight: r.w}) AS edges \
                CALL engram.algo.project({name: 'lent', nodeLabels: ['Reader'], edges: edges}) YIELD projection \
                CALL engram.algo.nodeSimilarity.stream({projection: projection, topK: 4}) YIELD node1, node2, similarity \
                RETURN node1, node2, similarity";
    assert_eq!(pairs(ok(&m.g, rows)), forward);
}

/// `readers` nodes of which each has the same `books` neighbours.
fn library(readers: usize, books: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let books: Vec<u64> =
        (0..books).map(|_| g.create_node(&["Book".into()], &BTreeMap::new()).expect("node")).collect();
    for i in 0..readers {
        let r = g.create_node(&["Reader".into()], &BTreeMap::new()).expect("node");
        for (k, b) in books.iter().enumerate() {
            // The first book is everybody's, the second every other reader's.
            if i % (k + 1) == 0 {
                g.create_rel(r, "BORROWED", *b, &BTreeMap::new()).expect("rel");
            }
        }
    }
    g
}

#[test]
fn it_is_the_same_to_the_bit_at_any_width() {
    let g = library(400, 9);
    let config = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], similarityMetric: 'COSINE', topK: 7";
    let alone = pairs(ok(&g, &stream(config)));
    assert!(alone.len() > 2_000, "{}", alone.len());
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    for width in [1, 3, 8] {
        g.set_exec(Some(Arc::new(Threads(width))));
        assert_eq!(pairs(ok(&g, &stream(config))), alone, "at width {width} another answer");
        assert_eq!(pairs(ok(&g, &stream(&format!("{config}, concurrency: 2")))), alone);
    }
}

/// 200 readers share one book and 100 of them another: 200 x 200 and 100 x 100
/// steps, counted before the first is taken.
#[test]
fn a_book_everybody_borrowed_is_priced_before_it_is_walked() {
    let g = library(200, 2);
    let config = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']";
    g.set_algo_work_ceiling(50_000);
    assert_eq!(ok(&g, &stream(config)).len(), 2_000, "at the ceiling it is answered");
    g.set_algo_work_ceiling(49_999);
    let e = refused(&g, &stream(config));
    assert!(e.contains("50000 steps over shared neighbours"), "the price is the steps it takes: {e}");
    assert!(e.contains("49999") && e.contains("ENGRAM_ALGO_WORK_CEILING"), "{e}");
    // The readers of two books are left out, and with them the second.
    let narrower = format!("{config}, upperDegreeCutoff: 1");
    assert_eq!(ok(&g, &stream(&narrower)).len(), 1_000, "narrowed it is under the ceiling");
}

#[test]
fn its_memory_and_its_rows_are_held_to_the_byte_ceiling() {
    let g = library(60, 1);
    let config = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], topK: 59";
    let stats =
        format!("CALL engram.algo.nodeSimilarity.stats({{{config}}}) YIELD similarityPairs RETURN similarityPairs");
    g.set_algo_byte_ceiling(600_000);
    assert_eq!(ok(&g, &stats), vec![vec![Value::Int(60 * 59)]]);
    let e = refused(&g, &stream(config));
    assert!(e.contains("bytes of rows to answer") && e.contains("ENGRAM_ALGO_BYTE_CEILING"), "{e}");
    g.set_algo_byte_ceiling(60_000);
    let e = refused(&g, &stats);
    assert!(e.contains("bytes of working set"), "{e}");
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
fn handed(g: &Graph, src: &str) -> usize {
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

/// Each set comes to more than half of what a float holds.
#[test]
fn two_sets_of_very_great_weight_are_still_alike() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE (b:Book), (:Reader)-[:BORROWED {fee: 1e308}]->(b), (:Reader)-[:BORROWED {fee: 1e308}]->(b)");
    let config = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], relationshipWeightProperty: 'fee'";
    let scores: Vec<f64> = pairs(ok(&g, &stream(config))).into_iter().map(|(_, _, s)| f64::from_bits(s)).collect();
    assert_eq!(scores, [1.0, 1.0]);
}

#[test]
fn a_call_told_to_stop_answers_nothing_and_keeps_nothing() {
    let g = library(400, 3);
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    let of = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']";
    let stats = format!("CALL engram.algo.nodeSimilarity.stats({{{of}}}) YIELD exact RETURN exact");
    // The pairs are the last thing the executor is handed.
    let stops = Stops::at(handed(&g, &stats));
    g.set_exec(Some(stops.clone()));
    let mutate = format!(
        "CALL engram.algo.nodeSimilarity.mutate({{{of}, mutateKey: 'alike'}}) YIELD similarityPairs RETURN similarityPairs"
    );
    let stopped = with_cancel(Some(stops.flag.clone()), || run(&g, &mutate));
    // Told to stop no longer by its end, the statement answers what the run said.
    let said = stopped.map(|rows| rows.len()).map_err(|e| e.to_string());
    assert!(
        said.as_ref().is_err_and(|e| e.contains("the statement was cancelled")),
        "a stop among the pairs was not heard: {said:?}"
    );
    g.set_exec(None);
    let e = refused(&g, "CALL engram.algo.result.pairs({mutateKey: 'alike'}) YIELD node1 RETURN node1");
    assert!(e.contains("no cached result"), "{e}");
}

/// Two readers of one book, one of whom borrowed another for more.
fn fees() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(
        &g,
        "CREATE (b:Book), (c:Book), (:Reader {k: 1})-[:BORROWED {fee: 2}]->(b), \
                (r:Reader {k: 2})-[:BORROWED {fee: 2}]->(b), (r)-[:BORROWED {fee: 6}]->(c)",
    );
    g
}

#[test]
fn what_is_kept_is_read_as_pairs_by_whom_it_may_be_served_to() {
    let g = fees();
    let of = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']";
    let keep = |key: &str, more: &str| {
        ok(
            &g,
            &format!(
                "CALL engram.algo.nodeSimilarity.mutate({{{of}{more}, mutateKey: '{key}'}}) \
                 YIELD mutateKey, nodeCount, nodesCompared, nodesLeftOut, similarityPairs, exact \
                 RETURN mutateKey, nodeCount, nodesCompared, nodesLeftOut, similarityPairs, exact"
            ),
        )
    };
    let receipt = |key: &str| {
        vec![vec![
            Value::Str(key.into()),
            Value::Int(4),
            Value::Int(2),
            Value::Int(2),
            Value::Int(2),
            Value::Bool(true),
        ]]
    };
    assert_eq!(keep("open", ""), receipt("open"));
    assert_eq!(keep("by_fee", ", relationshipWeightProperty: 'fee'"), receipt("by_fee"));
    let read =
        |key: &str| format!("CALL engram.algo.result.pairs({{mutateKey: '{key}'}}) YIELD similarity RETURN similarity");
    assert_eq!(ok(&g, &read("open")), vec![vec![Value::Float(0.5)]; 2]);
    assert_eq!(ok(&g, &read("by_fee")), vec![vec![Value::Float(0.25)]; 2]);
    let e = refused(&g, "CALL engram.algo.result.stream({mutateKey: 'open'}) YIELD value RETURN value");
    assert!(e.contains("read it by `engram.algo.result.pairs`"), "{e}");
    let degree = "CALL engram.algo.degree.mutate({nodeLabels: ['Reader'], mutateKey: 'degree'}) YIELD nodeCount";
    ok(&g, &format!("{degree} RETURN nodeCount"));
    assert!(refused(&g, &read("degree")).contains("read it by `engram.algo.result.stream`"));

    let blind = Arc::new(AccessScope { denied_props: BTreeSet::from(["fee".to_string()]), ..AccessScope::default() });
    with_access(Some(blind), || {
        assert_eq!(ok(&g, &read("open")).len(), 2);
        let (hidden, never) = (refused(&g, &read("by_fee")), refused(&g, &read("never")));
        assert_eq!(hidden.replace("by_fee", "never"), never, "a result withheld is told of");
        let listed = ok(&g, "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey");
        assert_eq!(listed, vec![vec![Value::Str("degree".into())], vec![Value::Str("open".into())]]);
        let e = refused(&g, &stream(&format!("{of}, relationshipWeightProperty: 'fee'")));
        assert!(e.contains("`fee` is not readable by this session"), "{e}");
    });
}

#[test]
fn stats_say_what_was_compared() {
    let g = fees();
    let rows = ok(
        &g,
        "CALL engram.algo.nodeSimilarity.stats({nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']}) \
         YIELD nodeCount, relationshipCount, nodesCompared, nodesLeftOut, similarityPairs, exact, similarityDistribution \
         RETURN nodeCount, relationshipCount, nodesCompared, nodesLeftOut, similarityPairs, exact, \
                similarityDistribution.min, similarityDistribution.max",
    );
    let half = Value::Float(0.5);
    let counts = [4, 3, 2, 2, 2].map(Value::Int);
    let want: Vec<Value> = counts.into_iter().chain([Value::Bool(true), half.clone(), half]).collect();
    assert_eq!(rows, vec![want]);
}

#[test]
fn what_would_change_nothing_or_mean_two_things_is_refused() {
    let g = fees();
    for (config, says) in [
        ("topK: 3, bottomK: 3", "one of them, not both"),
        ("topN: 3, bottomN: 3", "one of them, not both"),
        ("topK: 0", "`topK` must be at least 1"),
        ("topK: 1.5", "`topK` must be a whole number"),
        ("similarityCutoff: 0", "must be above 0"),
        ("similarityCutoff: 1.5", "at most 1"),
        ("degreeCutoff: 5, upperDegreeCutoff: 2", "`degreeCutoff` is above"),
        ("similarityMetric: 'PEARSON'", "must be JACCARD, OVERLAP or COSINE"),
        ("dampingFactor: 0.5", "`dampingFactor` changes nothing"),
        ("useComponents: true", "`useComponents` is not offered"),
        ("writeRelationshipType: 'ALIKE'", "`writeRelationshipType` changes nothing of `engram.algo"),
        ("sampleRate: 0.5", "`sampleRate` changes nothing"),
        ("topk: 3", "did you mean `topK`?"),
    ] {
        let e = refused(&g, &stream(config));
        assert!(e.contains(says), "{config}: {e}");
    }
    let e = refused(&g, "CALL engram.algo.pageRank.stream({topK: 3}) YIELD score RETURN score");
    assert!(e.contains("`topK` belongs to the algorithms that compare nodes"), "{e}");
    ok(&g, "MATCH (:Reader {k: 1})-[r:BORROWED]->() SET r.fee = -1");
    let e = refused(&g, &stream("relationshipTypes: ['BORROWED'], relationshipWeightProperty: 'fee'"));
    assert!(e.contains("none negative"), "{e}");
    // Squared, neither is a number a float holds: refused, and no pair left out
    // of the answer without a word.
    for fee in ["1e200", "1e-200"] {
        ok(&g, &format!("MATCH (:Reader {{k: 1}})-[r:BORROWED]->() SET r.fee = {fee}"));
        let weighted = "relationshipTypes: ['BORROWED'], relationshipWeightProperty: 'fee', similarityMetric: 'COSINE'";
        let e = refused(&g, &stream(weighted));
        assert!(e.contains("too large, or too near 0"), "{fee}: {e}");
    }
}
