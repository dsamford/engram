//! `engram.algo.knn` looks at every pair unless the call asks for an approximate
//! search. One that does is told that its answer is not exact, finds at least nine
//! in ten of the nearest over nodes in clusters and over nodes spread evenly,
//! answers the same each time and at any width, and is refused in the round that
//! would take it past the work ceiling, with nothing answered.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use engram_cypher::{Value, parse_any};
use engram_graph::cancel::with_cancel;
use engram_graph::{Graph, RunError, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Of a node's ten nearest, how many a search with every setting left alone must
/// find: fixed before one was run.
const FLOOR: f64 = 0.9;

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
        Ok(rows) => panic!("`{src}` was answered: {} rows", rows.len()),
    }
}

/// Numbers that look drawn and are the same each time.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    /// Between -1 and 1.
    fn side(&mut self) -> f64 {
        self.below(1_000_003) as f64 / 1_000_003.0 * 2.0 - 1.0
    }
}

fn poems(vectors: impl Iterator<Item = Vec<f64>>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for v in vectors {
        let v: Vec<Value> = v.into_iter().map(Value::Float).collect();
        g.create_node(&["Poem".into()], &[("v".to_string(), Value::List(v.into()))].into()).expect("node");
    }
    g
}

/// `n` nodes of eight numbers each, anywhere.
fn spread(n: usize) -> Graph {
    let mut draw = Draw(7);
    poems((0..n).map(|_| (0..8).map(|_| draw.side()).collect()))
}

/// `n` nodes in forty clusters.
fn clustered(n: usize) -> Graph {
    let mut draw = Draw(7);
    let middles: Vec<Vec<f64>> = (0..40).map(|_| (0..8).map(|_| draw.side()).collect()).collect();
    poems((0..n).map(|i| middles[i % 40].iter().map(|x| x + draw.side() * 0.05).collect()))
}

type Pair = (i64, i64, f64);

fn pairs(g: &Graph, config: &str) -> Vec<Pair> {
    let rows = ok(
        g,
        &format!(
            "CALL engram.algo.knn.stream({{{config}}}) YIELD node1, node2, similarity RETURN node1, node2, similarity"
        ),
    );
    rows.into_iter()
        .map(|r| match r.as_slice() {
            [Value::Int(a), Value::Int(b), Value::Float(s)] => (*a, *b, *s),
            other => panic!("two ids and a score: {other:?}"),
        })
        .collect()
}

/// Whether it was exact, and in how many rounds.
fn how(g: &Graph, config: &str) -> (bool, i64) {
    let rows =
        ok(g, &format!("CALL engram.algo.knn.stats({{{config}}}) YIELD exact, iterations RETURN exact, iterations"));
    match rows[0].as_slice() {
        [Value::Bool(exact), Value::Int(rounds)] => (*exact, *rounds),
        other => panic!("{other:?}"),
    }
}

const BY_V: &str = "nodeLabels: ['Poem'], nodeProperties: {v: 'COSINE'}, similarityCutoff: -1";

#[test]
fn it_finds_nine_in_ten_of_the_nearest() {
    for (what, g) in [("clusters", clustered(2_000)), ("spread evenly", spread(2_000))] {
        let nearest: BTreeSet<(i64, i64)> = pairs(&g, BY_V).into_iter().map(|(a, b, _)| (a, b)).collect();
        assert_eq!(nearest.len(), 20_000);
        assert_eq!(how(&g, BY_V), (true, 1), "nobody asked for less than every pair");
        for seed in [0, 1] {
            let config = format!("{BY_V}, sampleRate: 0.5, randomSeed: {seed}");
            let found = pairs(&g, &config);
            assert_eq!(found.len(), 20_000, "each node keeps ten");
            assert!(found.iter().all(|(a, b, _)| a != b), "nobody is near itself");
            let hit = found.iter().filter(|(a, b, _)| nearest.contains(&(*a, *b))).count();
            assert!(hit as f64 >= FLOOR * 20_000.0, "{what}, seed {seed}: found {hit} of the 20000 nearest");
            assert!(!how(&g, &config).0, "an approximate answer is called exact");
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

#[test]
fn it_is_the_same_each_time_and_at_any_width() {
    let g = spread(400);
    let config = format!("{BY_V}, deltaThreshold: 0.01, topK: 6, randomSeed: 11");
    let bits = |found: Vec<Pair>| found.into_iter().map(|(a, b, s)| (a, b, s.to_bits())).collect::<Vec<_>>();
    let alone = bits(pairs(&g, &config));
    assert_eq!(alone.len(), 2_400);
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    for width in [1, 3, 8] {
        g.set_exec(Some(Arc::new(Threads(width))));
        assert_eq!(bits(pairs(&g, &config)), alone, "at width {width} another answer");
    }
}

/// The steps a refusal names.
fn steps(refusal: &str) -> u64 {
    let (before, _) = refusal.split_once(" steps between pairs of nodes").unwrap_or_else(|| panic!("{refusal}"));
    let number = before.rsplit(' ').next().unwrap_or_default();
    number.parse().unwrap_or_else(|_| panic!("{refusal}"))
}

/// Each round is asked for with all that was spent before it. So a ceiling put at
/// what one refusal names lets that round by and refuses the next, and there are as
/// many refusals as rounds.
fn is_refused_round_by_round(g: &Graph, config: &str, first_draws: u64) {
    let (exact, rounds) = how(g, config);
    assert!(!exact && rounds > 2, "the premise: some rounds: {rounds}");
    let stats = format!("CALL engram.algo.knn.stats({{{config}}}) YIELD exact RETURN exact");
    g.set_algo_work_ceiling(first_draws - 1);
    assert_eq!(steps(&refused(g, &stats)), first_draws, "the first draws alone are too many");
    let (mut ceiling, mut refusals) = (first_draws, 0);
    loop {
        g.set_algo_work_ceiling(ceiling);
        match run(g, &stats) {
            Ok(_) => break,
            Err(e) => {
                let e = e.to_string();
                assert!(e.contains("ENGRAM_ALGO_WORK_CEILING") && e.contains("Nothing was computed"), "{e}");
                assert!(steps(&e) > ceiling, "{e}");
                ceiling = steps(&e);
                refusals += 1;
                assert!(refusals <= rounds, "more refusals than rounds");
            }
        }
    }
    assert_eq!(refusals, rounds, "what the rounds before took was forgotten");
}

/// Three hundred nodes of eight numbers, five drawn for each to begin with.
#[test]
fn it_is_refused_in_the_round_that_passes_the_ceiling() {
    is_refused_round_by_round(&spread(300), &format!("{BY_V}, sampleRate: 0.5, topK: 5"), 300 * 5 * 8);
}

/// Two hundred nodes of a few whole numbers each.
fn tagged() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut draw = Draw(5);
    for _ in 0..200 {
        let tags: BTreeSet<u64> = (0..6).map(|_| draw.below(40)).collect();
        let tags: Vec<Value> = tags.into_iter().map(|t| Value::Int(t as i64)).collect();
        g.create_node(&["Poem".into()], &[("tags".to_string(), Value::List(tags.into()))].into()).expect("node");
    }
    g
}

/// Sets have no one length, so what a round costs is counted of those it compares.
#[test]
fn sets_are_searched_and_priced_by_their_own_lengths() {
    let g = tagged();
    let of = "nodeProperties: {tags: 'JACCARD'}";
    let every: BTreeMap<(i64, i64), f64> =
        pairs(&g, &format!("{of}, topK: 199")).into_iter().map(|(a, b, s)| ((a, b), s)).collect();
    assert_eq!(every.len(), 200 * 199);
    let sum = |found: &[Pair]| found.iter().map(|(_, _, s)| s).sum::<f64>();
    let config = format!("{of}, topK: 5, sampleRate: 1");
    let (found, best) = (pairs(&g, &config), pairs(&g, &format!("{of}, topK: 5")));
    for (a, b, s) in &found {
        assert_eq!(every.get(&(*a, *b)), Some(s), "{a} and {b} are as alike as the exact search says");
    }
    assert!(sum(&found) >= FLOOR * sum(&best), "{} of {}", sum(&found), sum(&best));
    // Every node is drawn for with its own set, and those drawn have theirs, so
    // the first draws come to more than the least.
    g.set_algo_work_ceiling(5 * 200);
    let stats = format!("CALL engram.algo.knn.stats({{{config}}}) YIELD exact RETURN exact");
    let least = steps(&refused(&g, &stats));
    g.set_algo_work_ceiling(least);
    let first = steps(&refused(&g, &stats));
    assert!(first > least && first < 4 * least, "{first} beside {least}");
}

/// Of sets, what is drawn is counted one by one: more draws than the ceiling lets
/// by are refused before they are.
#[test]
fn more_draws_than_the_ceiling_are_refused_before_they_are_counted() {
    let g = tagged();
    g.set_algo_work_ceiling(10_000_000);
    let of = "nodeProperties: {tags: 'JACCARD'}, topK: 5, sampleRate: 0.5";
    for joins in [100_000u64, 1_000_000_000_000_000] {
        let e = refused(
            &g,
            &format!("CALL engram.algo.knn.stats({{{of}, randomJoins: {joins}}}) YIELD exact RETURN exact"),
        );
        let (named, draws) = (steps(&e), 200 * joins);
        assert!(named >= draws && named < draws + draws / 2, "every draw was counted before it was refused: {e}");
    }
}

#[test]
fn what_is_too_little_alike_is_not_answered() {
    let g = clustered(400);
    let asked = "nodeLabels: ['Poem'], nodeProperties: {v: 'COSINE'}, sampleRate: 0.5, topK: 15";
    let all = pairs(&g, &format!("{asked}, similarityCutoff: -1"));
    let alike: Vec<Pair> = all.iter().filter(|(_, _, s)| *s >= 0.95).copied().collect();
    assert!(!alike.is_empty() && alike.len() < all.len(), "the premise: some are and some are not");
    assert_eq!(pairs(&g, &format!("{asked}, similarityCutoff: 0.95")), alike, "a pair under the cutoff was answered");
}

/// Where each node keeps every other there is nothing to search for.
#[test]
fn a_few_nodes_are_compared_exactly() {
    let g = spread(9);
    let asked = format!("{BY_V}, sampleRate: 0.5, topK: 8");
    assert_eq!(how(&g, &asked), (true, 1));
    assert_eq!(pairs(&g, &asked), pairs(&g, &format!("{BY_V}, topK: 8")));
}

/// Three nodes that draw one each and are drawn for no more: one that drew itself
/// and that nobody drew has no neighbour, and the search does not say it is done.
#[test]
fn a_search_that_left_a_node_without_neighbours_has_not_converged() {
    let g = spread(3);
    let mut alone = 0;
    for seed in 0..60 {
        let config = format!("{BY_V}, topK: 1, sampleRate: 1, randomJoins: 0, randomSeed: {seed}");
        let stats = format!("CALL engram.algo.knn.stats({{{config}}}) YIELD converged RETURN converged");
        let all = pairs(&g, &config).len() == 3;
        assert_eq!(ok(&g, &stats), vec![vec![Value::Bool(all)]], "seed {seed}: a node without a neighbour, and it converged");
        alone += usize::from(!all);
    }
    assert!(alone > 0, "THE CONTROL: some node was left alone");
}

/// It holds more than the exact search does beside the values: who is asked for
/// whom, both ways about.
#[test]
fn what_it_holds_is_priced_before_it_is_held() {
    let g = spread(300);
    g.set_algo_byte_ceiling(70_000);
    assert!(how(&g, &format!("{BY_V}, topK: 5")).0, "the premise: an exact search fits");
    let stats = format!("CALL engram.algo.knn.stats({{{BY_V}, topK: 5, sampleRate: 0.5}}) YIELD exact RETURN exact");
    let e = refused(&g, &stats);
    assert!(e.contains("bytes of working set") && e.contains("ENGRAM_ALGO_BYTE_CEILING"), "{e}");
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

/// The rounds are the last things the executor is handed, one each: told to stop
/// in the first that asks neighbours, it hears it among the pairs.
#[test]
fn a_search_told_to_stop_answers_nothing() {
    let g = spread(400);
    g.set_algo_min_vertices(0);
    g.set_algo_parallel(true);
    let config = format!("{BY_V}, sampleRate: 0.5");
    let stats = format!("CALL engram.algo.knn.stats({{{config}}}) YIELD exact RETURN exact");
    let rounds = how(&g, &config).1 as usize;
    // One more than the rounds: the first is of what is drawn alone.
    let stops = Stops::at(handed(&g, &stats) + 1 - rounds);
    g.set_exec(Some(stops.clone()));
    let stopped = with_cancel(Some(stops.flag.clone()), || run(&g, &stats));
    // Told to stop no longer by its end, the statement answers what the run said.
    let said = stopped.map(|rows| rows.len()).map_err(|e| e.to_string());
    assert!(
        said.as_ref().is_err_and(|e| e.contains("the statement was cancelled")),
        "a stop among the pairs was not heard: {said:?}"
    );
}

#[test]
fn what_it_cannot_be_asked_is_refused_by_name() {
    let g = spread(3);
    for (config, says) in [
        ("sampleRate: 0", "`sampleRate` must be above 0"),
        ("sampleRate: 1.5", "`sampleRate` must be between 0 and 1"),
        ("deltaThreshold: 2", "`deltaThreshold` must be between 0 and 1"),
        ("sampleRate: 1, maxIterations: 0", "`maxIterations` must be at least 1"),
        ("sampleRate: 1, randomJoins: -1", "`randomJoins` must be at least 0"),
        ("sampleRate: 1, randomSeed: 0.5", "`randomSeed` must be a whole number"),
        ("sampleRate: 1, perturbationRate: 0.1", "`perturbationRate` is not offered"),
        ("randomJoins: 5", "`randomJoins` changes nothing of an exact search"),
        ("maxIterations: 5", "`maxIterations` changes nothing of an exact search"),
    ] {
        let e = refused(&g, &format!("CALL engram.algo.knn.stream({{{BY_V}, {config}}}) YIELD node1 RETURN node1"));
        assert!(e.contains(says), "{config}: {e}");
    }
    let e = refused(&g, "CALL engram.algo.pageRank.stream({sampleRate: 0.5}) YIELD score RETURN score");
    assert!(e.contains("`sampleRate` belongs to the algorithms that compare nodes"), "{e}");
}
