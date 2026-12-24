#![allow(non_snake_case)]
//! P1 — the planner's property sketches (`statistics.rs`).
//!
//! What the engine is held to:
//!
//! * the distinct count is within a few percent of the truth, and the row,
//!   holder and null counts are exact;
//! * the most common values carry their share of the rows, and an equality
//!   on a rare value is priced as rare;
//! * the histogram prices a range within a few points of the true share, on
//!   uniform and skewed data, numbers and strings;
//! * a sketch is REUSED across commits until a fifth of its rows change,
//!   and then rebuilt: decoupled from the commit epoch;
//! * with `set_planner_statistics` on, an inline property map is priced by
//!   its selectivity (off, it is a point lookup, as before);
//! * the lever changes no answer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn unit(x: u64) -> f64 {
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// `n` `:P` nodes: `id` unique; `grp` 500 values; `flag` 2; `status` 'open'
/// half the time, 'closed' 30%, else a unique string; `score` uniform in
/// 0..10,000; `skew` exponential-ish; `name` a string key; `half` on every
/// other node only.
fn load(g: &Graph, n: u64) {
    for i in 0..n {
        let r = splitmix(i);
        let mut p = BTreeMap::new();
        p.insert("id".to_string(), Value::Int(i as i64));
        p.insert("grp".to_string(), Value::Int((r % 500) as i64));
        p.insert("flag".to_string(), Value::Bool(r.is_multiple_of(2)));
        let u = unit(splitmix(r));
        let status = if u < 0.5 {
            "open".to_string()
        } else if u < 0.8 {
            "closed".to_string()
        } else {
            format!("x{i}")
        };
        p.insert("status".to_string(), Value::Str(status));
        p.insert("score".to_string(), Value::Int((splitmix(r ^ 1) % 10_000) as i64));
        let e = -(1.0 - unit(splitmix(r ^ 2))).ln() * 100.0;
        p.insert("skew".to_string(), Value::Float(e));
        p.insert("name".to_string(), Value::Str(format!("n{:05}", splitmix(r ^ 3) % 100_000)));
        if i % 2 == 0 {
            p.insert("half".to_string(), Value::Int(i as i64));
        }
        g.create_node(&["P".to_string()], &p).expect("node");
    }
}

fn share(g: &Graph, predicate: &str, n: u64) -> f64 {
    let r = run(g, &format!("MATCH (p:P) WHERE {predicate} RETURN count(*)"));
    let Value::Int(c) = r.rows[0][0] else { panic!("{:?}", r.rows) };
    c as f64 / n as f64
}

#[test]
fn the_counts_are_exact_and_the_distinct_count_is_within_a_few_percent() {
    let g = graph();
    load(&g, 20_000);
    for (prop, truth) in [("id", 20_000.0), ("grp", 500.0), ("flag", 2.0), ("half", 10_000.0)] {
        let s = g.property_stats("P", prop).expect("reads").expect("a sketch");
        assert_eq!(s.rows, 20_000, "{prop}");
        let held = if prop == "half" { 10_000 } else { 20_000 };
        assert_eq!(s.non_null, held, "{prop}");
        let err = (s.distinct - truth).abs() / truth;
        assert!(err < 0.05, "{prop}: distinct {} against {truth}", s.distinct);
    }
    let s = g.property_stats("P", "half").expect("reads").expect("a sketch");
    assert!((s.null_fraction() - 0.5).abs() < 1e-12);
    assert_eq!(g.property_stats("P", "never").expect("reads"), None);
    assert_eq!(g.property_stats("Nobody", "id").expect("reads"), None);
}

#[test]
fn the_most_common_values_carry_their_share() {
    let g = graph();
    load(&g, 20_000);
    let s = g.property_stats("P", "status").expect("reads").expect("a sketch");
    let open = share(&g, "p.status = 'open'", 20_000);
    let closed = share(&g, "p.status = 'closed'", 20_000);
    assert_eq!(s.most_common[0].0, Value::Str("open".into()));
    assert_eq!(s.most_common[1].0, Value::Str("closed".into()));
    assert!((s.equality(&Value::Str("open".into())) - open).abs() < 0.03, "{s:?}");
    assert!((s.equality(&Value::Str("closed".into())) - closed).abs() < 0.03);
    // A rare value is priced as rare: the rest shared among ~4,000 values.
    let rare = s.equality(&Value::Str("x12345".into()));
    assert!(rare > 0.0 && rare < 0.001, "{rare}");
    // An unknown value, the average share.
    assert!((s.equality_unknown() - 1.0 / s.distinct).abs() < 1e-12);
    // 1 = 1.0, as Cypher compares.
    let g2 = graph();
    for i in 0..300 {
        run(&g2, &format!("CREATE (:Q {{v: {}}})", if i % 3 == 0 { 1 } else { i }));
    }
    // And a few values of other types, which the sketch counts by tag.
    for (i, v) in ["1.5", "'x'", "[1, 2]", "2.5"].iter().enumerate() {
        run(&g2, &format!("CREATE (:Q {{v: {v}, k: {i}}})"));
    }
    let s = g2.property_stats("Q", "v").expect("reads").expect("a sketch");
    assert_eq!(s.equality(&Value::Float(1.0)), s.equality(&Value::Int(1)));
    assert!((s.equality(&Value::Int(1)) - 1.0 / 3.0).abs() < 0.05);
    // The column's types, in the encoder's own tag vocabulary (FC-10).
    let r = run(&g2, "CALL engram.stats.property('Q', 'v') YIELD types RETURN types");
    let Value::Map(types) = &r.rows[0][0] else { panic!("{:?}", r.rows) };
    assert_eq!(types.get("INT64"), Some(&Value::Int(300)));
    assert_eq!(types.get("FLOAT64"), Some(&Value::Int(2)));
    assert_eq!(types.get("STRING"), Some(&Value::Int(1)));
    assert_eq!(types.get("LIST"), Some(&Value::Int(1)));
}

#[test]
fn the_histogram_prices_ranges_within_a_few_points() {
    let g = graph();
    load(&g, 20_000);
    let score = g.property_stats("P", "score").expect("reads").expect("a sketch");
    let skew = g.property_stats("P", "skew").expect("reads").expect("a sketch");
    let name = g.property_stats("P", "name").expect("reads").expect("a sketch");
    let cases: Vec<(&PropertyStatsRef, Option<Value>, Option<Value>, String)> = vec![
        (&score, None, Some(Value::Int(2_500)), "p.score <= 2500".into()),
        (&score, Some(Value::Int(1_000)), Some(Value::Int(3_000)), "p.score >= 1000 AND p.score <= 3000".into()),
        (&score, Some(Value::Int(9_900)), None, "p.score >= 9900".into()),
        (&skew, None, Some(Value::Float(10.0)), "p.skew <= 10.0".into()),
        (&skew, Some(Value::Float(50.0)), Some(Value::Float(150.0)), "p.skew >= 50.0 AND p.skew <= 150.0".into()),
        (&skew, Some(Value::Float(400.0)), None, "p.skew >= 400.0".into()),
        (&name, None, Some(Value::Str("n25000".into())), "p.name <= 'n25000'".into()),
        (&name, Some(Value::Str("n50000".into())), Some(Value::Str("n60000".into())), "p.name >= 'n50000' AND p.name <= 'n60000'".into()),
    ];
    for (s, lo, hi, predicate) in cases {
        let est = s.range(lo.as_ref(), hi.as_ref()).expect("a histogram of the kind");
        let truth = share(&g, &predicate, 20_000);
        assert!((est - truth).abs() < 0.04, "{predicate}: {est} against {truth}");
    }
    // Bounds of another kind are not priced.
    assert_eq!(score.range(Some(&Value::Str("a".into())), None), None);
}

type PropertyStatsRef = Arc<engram_graph::PropertyStats>;

#[test]
fn a_sketch_is_reused_across_commits_until_a_fifth_of_it_changes() {
    let g = graph();
    load(&g, 5_000);
    let first = g.property_stats("P", "grp").expect("reads").expect("a sketch");
    // A few commits: the same sketch, not a rebuild per commit.
    for i in 0..20 {
        run(&g, &format!("MATCH (p:P {{id: {i}}}) SET p.grp = 999"));
    }
    run(&g, "CREATE (:P {id: -1, grp: 1})");
    let again = g.property_stats("P", "grp").expect("reads").expect("a sketch");
    assert!(Arc::ptr_eq(&first, &again), "reused across small change");
    // A fifth of the rows rewritten: rebuilt, and the new values show.
    run(&g, "MATCH (p:P) WHERE p.id < 1500 SET p.grp = 7");
    let rebuilt = g.property_stats("P", "grp").expect("reads").expect("a sketch");
    assert!(rebuilt.built_at > first.built_at);
    assert_eq!(rebuilt.most_common[0].0, Value::Int(7));
    assert!((rebuilt.equality(&Value::Int(7)) - 1_500.0 / 5_001.0).abs() < 0.03);
    // Membership churn counts too: more than a fifth of the label gone.
    run(&g, "MATCH (p:P) WHERE p.id >= 3500 DETACH DELETE p");
    let after = g.property_stats("P", "grp").expect("reads").expect("a sketch");
    assert!(after.built_at > rebuilt.built_at);
    assert_eq!(after.rows, 3_501);
}

fn path_of(src: &str) -> engram_cypher::stmt::PathPattern {
    let q = parse_statement(src).expect("parses");
    let engram_cypher::stmt::Query::Single(s) = &q else { panic!() };
    let engram_cypher::stmt::Clause::Match { pattern, .. } = &s.clauses[0] else { panic!() };
    pattern.paths[0].clone()
}

#[test]
fn with_the_lever_an_inline_map_is_priced_by_its_selectivity() {
    let g = graph();
    load(&g, 4_000);
    let ids: Vec<u64> = run(&g, "MATCH (p:P) RETURN id(p) ORDER BY p.id")
        .rows
        .iter()
        .map(|r| match r[0] {
            Value::Int(i) => i as u64,
            _ => panic!(),
        })
        .collect();
    for (i, id) in ids.iter().enumerate() {
        g.create_rel(*id, "R", ids[(i + 1) % ids.len()], &BTreeMap::new()).expect("rel");
    }
    let none = BTreeSet::new();
    let open = path_of("MATCH (a:P {status: 'open'}) RETURN a");
    let one = path_of("MATCH (a:P {id: 7}) RETURN a");
    let param = path_of("MATCH (a:P {grp: $g}) RETURN a");
    let far = path_of("MATCH (a:P)-[:R]->(b:P {id: 7}) RETURN a");
    // Off: a map is a point lookup at the start and nothing further along.
    assert_eq!(g.estimate_path_rows(&open, &none), 1.0);
    assert_eq!(g.estimate_path_rows(&one, &none), 1.0);
    assert_eq!(g.estimate_path_rows(&far, &none), 4_000.0);
    g.set_planner_statistics(true);
    let open_rows = g.estimate_path_rows(&open, &none);
    let truth = share(&g, "p.status = 'open'", 4_000) * 4_000.0;
    assert!((open_rows - truth).abs() < 0.05 * 4_000.0, "{open_rows} against {truth}");
    let one_rows = g.estimate_path_rows(&one, &none);
    assert!((0.5..2.0).contains(&one_rows), "{one_rows}");
    let param_rows = g.estimate_path_rows(&param, &none);
    assert!((4.0..12.0).contains(&param_rows), "{param_rows}: 4,000 over ~500 groups");
    let far_rows = g.estimate_path_rows(&far, &none);
    assert!((0.5..2.0).contains(&far_rows), "{far_rows}");
    g.set_planner_statistics(false);
    assert_eq!(g.estimate_path_rows(&open, &none), 1.0);
}

#[test]
fn the_lever_changes_no_answer() {
    let g = graph();
    load(&g, 3_000);
    // `(id, grp)` by `p.id`.
    let nodes: Vec<(u64, i64)> = run(&g, "MATCH (p:P) RETURN id(p), p.grp ORDER BY p.id")
        .rows
        .iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(id), Value::Int(grp)) => (*id as u64, *grp),
            other => panic!("{other:?}"),
        })
        .collect();
    for (i, (id, grp)) in nodes.iter().enumerate() {
        if i % 3 == 0 {
            g.create_rel(*id, "R", nodes[(i * 7 + 3) % 3_000].0, &BTreeMap::new()).expect("rel");
        }
        if *grp < 50 {
            g.create_rel(*id, "S", nodes[(i + 1) % 3_000].0, &BTreeMap::new()).expect("rel");
        }
    }
    let battery = [
        "MATCH (a:P {status: 'open'})-[:R]->(b:P {flag: true}) RETURN count(*)",
        "MATCH (a:P {id: 21})-[:R]->(b:P) RETURN b.id",
        "MATCH (a:P {status: 'closed'})-[:R]->(b:P)-[:S]->(c:P {id: 100}) RETURN a.id, c.id ORDER BY a.id",
        "MATCH (a:P)-[:R]->(b:P {grp: 7}) RETURN a.id ORDER BY a.id",
        "MATCH (a:P {grp: 3}), (a)-[:R]->(b:P), (b)-[:S]->(c:P {flag: false}) RETURN a.id, b.id, c.id ORDER BY a.id, b.id",
        "MATCH (c:P {id: 5})<-[:R]-(a:P {status: 'open'}) RETURN a.id ORDER BY a.id",
        "MATCH (a:P {flag: true})-[:R]->(b:P {flag: false})-[:R]->(c:P {status: 'open'}) RETURN count(DISTINCT c)",
    ];
    for q in battery {
        g.set_planner_statistics(false);
        let off = run(&g, q).rows;
        g.set_planner_statistics(true);
        let on = run(&g, q).rows;
        assert_eq!(on, off, "{q}");
    }
    // Where the sketches change a plan: a chain whose start seeds itself by
    // a map covering half the label is seeded from its terminal's `{id}`
    // instead. The same rows either way.
    let q = "MATCH (a:P {status: 'open'})-[:R]->(b:P {id: 21}) RETURN a.id ORDER BY a.id";
    let rerooted = |t: &engram_observe::Trace| {
        t.counters()
            .get("pipeline.chain rerooted by property statistics")
            .copied()
            .unwrap_or(0)
    };
    g.set_planner_statistics(false);
    let (off, t_off) = engram_observe::with_trace(|| run(&g, q).rows);
    g.set_planner_statistics(true);
    let (on, t_on) = engram_observe::with_trace(|| run(&g, q).rows);
    assert_eq!(on, off);
    assert_eq!(rerooted(&t_off), 0);
    assert_eq!(rerooted(&t_on), 1, "the sketches reroot the chain");
    // A near-tie keeps the source order: two maps of similar selectivity.
    let (_, t_tie) = engram_observe::with_trace(|| {
        run(&g, "MATCH (a:P {grp: 3})-[:R]->(b:P {grp: 4}) RETURN count(*)").rows
    });
    assert_eq!(rerooted(&t_tie), 0);

    // The procedure reports the sketch.
    let r = run(
        &g,
        "CALL engram.stats.property('P', 'status') YIELD rows, nonNull, distinct, mostCommon \
         RETURN rows, nonNull, mostCommon[0].value AS top",
    );
    assert_eq!(r.rows[0][0], Value::Int(3_000));
    assert_eq!(r.rows[0][1], Value::Int(3_000));
    assert_eq!(r.rows[0][2], Value::Str("open".into()));
    let r = run(&g, "CALL engram.stats.property('P', 'nothing') YIELD rows RETURN rows");
    assert!(r.rows.is_empty());
}
