//! HOW HARD ONE VECTOR SEARCH LOOKS: `exact` compares every vector, whatever the
//! index holds them as, and `efSearch` says how many of the best a walk keeps.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::explain::describe;
use engram_graph::hnsw::Hnsw;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::search_effort::Look;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, RunError, VectorArm, VectorRestriction, run_stmt, set_node_read_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const N: usize = 600;
const WIDTH: usize = 12;

fn try_run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params.clone()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    try_run(g, src, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// Numbers without a pattern, the same each time.
fn drawn(seed: u64) -> Vec<f64> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..WIDTH)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            f64::from((x >> 40) as u32 & 0xffff) / 65_536.0 - 0.5
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().copied().map(Value::Float).collect::<Vec<_>>().into())
}

/// `N` nodes and a cosine index over them that is walked, held as `kind`.
fn graph(kind: &str) -> Graph {
    graph_of(kind, "")
}

/// [`graph`], its index with `more` of a configuration.
fn graph_of(kind: &str, more: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_vector_exact_max(20);
    run(
        &g,
        &format!("CREATE VECTOR INDEX scents FOR (h:Herb) ON h.scent WITH [h.dry] OPTIONS {{indexConfig: {{`vector.dimensions`: {WIDTH}, `vector.quantization.type`: '{kind}'{more}}}}}"),
        &BTreeMap::new(),
    );
    let all = Value::List((0..N).map(|i| list(&drawn(i as u64))).collect::<Vec<_>>().into());
    run(
        &g,
        "UNWIND range(0, size($all) - 1) AS i CREATE (:Herb {n: i, dry: i % 2 = 0, scent: $all[i]})",
        &BTreeMap::from([("all".to_string(), all)]),
    );
    g
}

/// The `k` nearest to `q` of those `of` takes, by comparing it with each.
fn nearest(q: &[f64], k: usize, of: impl Fn(usize) -> bool) -> Vec<i64> {
    let dot = |a: &[f64], b: &[f64]| a.iter().zip(b).map(|(a, b)| a * b).sum::<f64>();
    let mut by: Vec<(f64, i64)> = (0..N)
        .filter(|i| of(*i))
        .map(|i| {
            let v = drawn(i as u64);
            (dot(&v, q) / dot(&v, &v).sqrt(), i as i64)
        })
        .collect();
    by.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    by.into_iter().take(k).map(|b| b.1).collect()
}

fn found(g: &Graph, q: &[f64], options: &str) -> Vec<i64> {
    let src = format!("CALL engram.vector.search('scents', 10, $q, {options}) YIELD node, score RETURN node.n ORDER BY score DESC");
    run(g, &src, &BTreeMap::from([("q".to_string(), list(q))]))
        .into_iter()
        .map(|r| match r[0] {
            Value::Int(n) => n,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn an_exact_search_finds_the_nearest_there_are_whatever_the_index_holds() {
    for kind in ["none", "scalar", "binary"] {
        let g = graph(kind);
        for seed in 10_000..10_020 {
            let q = drawn(seed);
            assert_eq!(found(&g, &q, "{exact: true}"), nearest(&q, 10, |_| true), "an exact search misses one, held as {kind}");
            assert_eq!(
                found(&g, &q, "{exact: true, filter: {dry: true}}"),
                nearest(&q, 10, |i| i % 2 == 0),
                "an exact search among some misses one, held as {kind}"
            );
        }
    }
}

#[test]
fn the_plan_says_how_it_was_answered_and_a_wider_walk_finds_all() {
    let g = graph("none");
    let q = drawn(77_777);
    let ask = |look: Look| {
        let r = VectorRestriction { look, ..VectorRestriction::default() };
        let (hits, plan) = g.vector_search_restricted("scents", 10, &q, &r, false, false).expect("found");
        (hits.into_iter().map(|h| h.0).collect::<Vec<u64>>(), plan.arm)
    };
    let (exact, arm) = ask(Look { exact: true, ef: None });
    assert_eq!(arm, VectorArm::Exact, "an exact search walked the index");
    let (_, arm) = ask(Look::default());
    assert!(matches!(arm, VectorArm::Ann { .. }), "the index is not walked, so nothing here shows anything: {arm:?}");
    // Wider than there are vectors: the walk meets every one it can reach.
    let (wide, arm) = ask(Look { exact: false, ef: Some(3200) });
    assert!(matches!(arm, VectorArm::Ann { .. }), "{arm:?}");
    assert_eq!(wide, exact, "a walk as wide as the index misses one");
    // Narrower than what was asked for: it still answers as many.
    let (narrow, _) = ask(Look { exact: false, ef: Some(1) });
    assert_eq!(narrow.len(), 10, "a narrow walk answers fewer than were asked for");
}

/// Over many questions a walk that keeps few finds fewer of the nearest than one
/// that keeps many: the number that was asked for is the one used. Over an index of
/// few neighbours, for among many a walk of any width finds all of so few vectors:
/// that is asked of such a walk by itself first. A walk keeps no fewer than it is
/// to answer, whatever it was told: here ten, for the index has a search look for no
/// more than it is asked for, where another has it look for twice that.
#[test]
fn a_narrow_walk_finds_fewer_of_the_nearest_than_a_wide_one() {
    let right = |of: &dyn Fn(&[f64]) -> Vec<i64>| -> usize {
        (20_000..20_100)
            .map(|seed| {
                let q = drawn(seed);
                let due = nearest(&q, 10, |_| true);
                of(&q).iter().filter(|n| due.contains(n)).count()
            })
            .sum()
    };
    let single = |v: &[f64]| v.iter().map(|x| *x as f32).collect::<Vec<f32>>();
    let mut walked = Hnsw::with_params(WIDTH, 1, 4, 8, 200);
    for i in 0..N {
        walked.insert(i as u64, &single(&drawn(i as u64)));
    }
    let by_itself = |ef: usize| right(&|q| walked.search_with_ef(&single(q), 10, ef).into_iter().map(|(id, _)| id as i64).collect());
    let (narrow, wide) = (by_itself(1), by_itself(600));
    assert!(narrow + 50 < wide, "the premise: a narrow walk of these vectors misses some: {narrow} and {wide} of 1000");

    let g = graph_of("none", ", `vector.hnsw.m`: 4, `vector.default_search_expansion_factor`: 1");
    let asked = |ef: usize| right(&|q| found(&g, q, &format!("{{efSearch: {ef}}}")));
    let (narrow, wide) = (asked(1), asked(600));
    assert!(narrow + 50 < wide, "efSearch changes nothing: {narrow} and {wide} of 1000");
    for seed in 20_000..20_010 {
        let q = drawn(seed);
        assert_eq!(found(&g, &q, "{efSearch: 1}"), found(&g, &q, "{efSearch: 10}"), "a walk keeps fewer than it is to answer");
    }
}

#[test]
fn what_cannot_be_asked_is_refused_by_name() {
    let g = graph("none");
    let q = BTreeMap::from([("q".to_string(), list(&drawn(1)))]);
    for (options, says) in [
        ("{exact: 1}", "exact must be a boolean"),
        ("{efSearch: 0}", "efSearch is 1 to 3200, got 0"),
        ("{efSearch: 3201}", "efSearch is 1 to 3200, got 3201"),
        ("{efSearch: 'wide'}", "efSearch must be an integer"),
        ("{efSearch: 64.5}", "efSearch must be an integer"),
        ("{efSearch: 3201.0}", "efSearch is 1 to 3200, got 3201"),
        ("{exact: true, efSearch: 100}", "is exact or has an efSearch"),
        ("{efsearch: 100}", "`efsearch` is not a vector search option"),
    ] {
        let e = try_run(&g, &format!("CALL engram.vector.search('scents', 1, $q, {options}) YIELD id RETURN id"), &q).expect_err(options);
        assert!(e.to_string().contains(says), "{options} is refused otherwise: {e}");
    }
}

#[test]
fn explain_says_which_was_asked_for() {
    let g = graph("none");
    let params = BTreeMap::from([
        ("q".to_string(), list(&drawn(1))),
        ("wide".to_string(), Value::Int(900)),
        ("options".to_string(), Value::Map(BTreeMap::from([("exact".to_string(), Value::Bool(true))]))),
    ]);
    for (options, says) in [
        ("{exact: true}", Some("asked for: exact")),
        ("$options", Some("asked for: exact")),
        ("{efSearch: $wide}", Some("asked for: efSearch 900")),
        ("{efSearch: 900.0}", Some("asked for: efSearch 900")),
        ("{exact: false}", None),
    ] {
        let stmt = parse_any(&format!("CALL engram.vector.search('scents', 1, $q, {options}) YIELD id RETURN id")).expect("parsed");
        let plan = format!("{:?}", describe(&g, &stmt, &params).expect("explained"));
        match says {
            Some(says) => assert!(plan.contains(says), "EXPLAIN of {options} does not say it: {plan}"),
            None => assert!(!plan.contains("asked for:"), "{plan}"),
        }
    }
}

/// A node that goes once it was scored, and before it is read to be answered, takes
/// no place: the next nearest is there instead.
#[test]
fn an_exact_search_answers_as_many_as_there_are_though_one_goes_beside_it() {
    let g = graph("none");
    let q = drawn(30_000);
    let due = nearest(&q, 11, |_| true);
    let mut gone = false;
    set_node_read_hook_for_test(Some(Box::new(move |g: &Graph, id| {
        if !std::mem::replace(&mut gone, true) {
            std::thread::scope(|s| {
                s.spawn(|| run(g, &format!("MATCH (h:Herb) WHERE id(h) = {id} DELETE h"), &BTreeMap::new()));
            });
        }
    })));
    let there = found(&g, &q, "{exact: true}");
    set_node_read_hook_for_test(None);
    assert_eq!(run(&g, "MATCH (h:Herb) RETURN count(h)", &BTreeMap::new()), [[Value::Int(N as i64 - 1)]], "the premise: one went");
    assert_eq!(there, due[1..], "a node that went took a place in the answer");
}

/// What an exact search ranks is the whole index, and its statement is charged for
/// all of it that stands at once.
#[test]
fn an_exact_search_is_charged_for_all_it_ranks() {
    let g = graph("none");
    let q = BTreeMap::from([("q".to_string(), list(&drawn(50_000)))]);
    let peak = |options: &str| {
        run(&g, &format!("CALL engram.vector.search('scents', 1, $q, {options}) YIELD id RETURN id"), &q);
        last_statement_peak()
    };
    let before = (MEMORY_MAX_MB.swap(1000, Relaxed), STATEMENT_POOL.swap(1 << 30, Relaxed), STATEMENT_SHARE_FLOOR.swap(1 << 30, Relaxed));
    let walked = peak("{}");
    let (all, some) = (peak("{exact: true}"), peak("{exact: true, filter: {dry: true}}"));
    MEMORY_MAX_MB.store(before.0, Relaxed);
    STATEMENT_POOL.store(before.1, Relaxed);
    STATEMENT_SHARE_FLOOR.store(before.2, Relaxed);
    assert!(walked > 0, "no meter was there");
    let n = N as u64;
    assert!(all >= 16 * n, "{all} bytes for a score of each of {n} vectors");
    assert!(some >= 72 * n, "{some} bytes for the rows that pass, as their list grows, and a score of each");
}

/// Null is as if it was not said, and a whole float is the number it is.
#[test]
fn a_width_is_taken_as_a_driver_sends_it() {
    let g = graph("none");
    let q = drawn(40_000);
    assert_eq!(found(&g, &q, "{efSearch: 600.0}"), found(&g, &q, "{efSearch: 600}"));
    assert_eq!(found(&g, &q, "{exact: null, efSearch: null}"), found(&g, &q, "{}"));
    assert_eq!(found(&g, &q, "{exact: true, efSearch: null}"), nearest(&q, 10, |_| true));
}
