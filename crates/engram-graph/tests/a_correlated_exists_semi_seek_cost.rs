#![allow(clippy::disallowed_methods)]
//! What a correlated `EXISTS` costs an outer row with its planned semi-seek,
//! against the general matcher and against the same lookups written as a
//! join (ledger L-2481).
//!
//! Planks 6,000, 150 of them in the outer list, each naming a Quill by
//! `ref` (one in 17 naming none); Quills 1,200,000 under a declared range
//! index on `key`, 28 in 40 live; then the index dropped and a uniqueness
//! constraint declared on `key`. Arms interleaved in one binary: the median,
//! fastest and slowest time a run over the rounds, and from a counted run
//! the store gets an outer row, projected ones among them.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! `ENGRAM_TEST_SEMI_SEEK=on` or `off` times that arm of the EXISTS alone
//! beside the join.

use std::collections::BTreeMap;
use std::time::Instant;

use engram_cypher::{Stmt, Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PLANKS: i64 = 6_000;
const QUILLS: i64 = 1_200_000;
const GROUP: i64 = 150;
const ROUNDS: usize = 21;
const RUNS: usize = 10;

const EXISTS: &str = "MATCH (p:Plank) WHERE p.k IN $ks AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN count(*) AS n";
const JOIN: &str = "MATCH (p:Plank) WHERE p.k IN $ks MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' RETURN count(*) AS n";

fn run(g: &Graph, q: &Stmt, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run_stmt(g, q, params.clone()).unwrap_or_else(|e| panic!("{e}")).rows
}

fn ok(g: &Graph, src: &str) {
    run(g, &parse_any(src).unwrap_or_else(|e| panic!("{src}: {e}")), &BTreeMap::new());
}

fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let step = 50_000;
    let mut lo = 0;
    while lo < QUILLS {
        let hi = (lo + step).min(QUILLS) - 1;
        ok(
            &g,
            &format!(
                "UNWIND range({lo}, {hi}) AS i CREATE (:Quill {{key: 'q-' + toString(i), status: CASE WHEN i % 40 < 28 THEN 'live' ELSE 'gone' END}})"
            ),
        );
        lo += step;
    }
    ok(&g, "CREATE RANGE INDEX quill_key FOR (q:Quill) ON (q.key)");
    ok(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Plank {{k: i / {GROUP}, ref: CASE WHEN i % 17 = 0 THEN 'none-' + toString(i) ELSE 'q-' + toString((i * 199 + 5) % {QUILLS}) END}})",
            PLANKS - 1
        ),
    );
    ok(&g, "CREATE INDEX plank_k FOR (p:Plank) ON (p.k)");
    g
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// The arms: (name, statement, semi-seek on).
fn arms() -> Vec<(&'static str, &'static str, bool)> {
    let mut out = Vec::new();
    match std::env::var("ENGRAM_TEST_SEMI_SEEK").as_deref() {
        Ok("off") => out.push(("EXISTS, general matcher", EXISTS, false)),
        Ok("on") => out.push(("EXISTS, semi-seek", EXISTS, true)),
        _ => {
            out.push(("EXISTS, semi-seek", EXISTS, true));
            out.push(("EXISTS, general matcher", EXISTS, false));
        }
    }
    out.push(("the join", JOIN, true));
    out
}

fn measure(g: &Graph, catalogue: &str) {
    let mut params = BTreeMap::new();
    params.insert("ks".to_string(), Value::List(vec![Value::Int(3)].into()));
    let arms = arms();
    let stmts: Vec<Stmt> = arms.iter().map(|(_, src, _)| parse_any(src).expect("parses")).collect();
    // The rows, and the warm-up: every arm answers the same count.
    let mut answer: Option<Vec<Vec<Value>>> = None;
    for (i, (name, _, on)) in arms.iter().enumerate() {
        g.set_exists_semi_seek(*on);
        for _ in 0..3 {
            run(g, &stmts[i], &params);
        }
        let rows = run(g, &stmts[i], &params);
        match &answer {
            None => answer = Some(rows),
            Some(a) => assert_eq!(&rows, a, "{catalogue}: {name}"),
        }
    }
    let rows_out = GROUP as f64;
    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
    for round in 0..ROUNDS {
        for (i, (_, _, on)) in arms.iter().enumerate() {
            g.set_exists_semi_seek(*on);
            for _ in 0..RUNS {
                let t = Instant::now();
                run(g, &stmts[i], &params);
                if round > 0 {
                    samples[i].push(t.elapsed().as_secs_f64() * 1e6);
                }
            }
        }
    }
    println!("{catalogue}: {} outer rows a run, answer {:?}", GROUP, answer.expect("answered"));
    for (i, (name, _, on)) in arms.iter().enumerate() {
        g.set_exists_semi_seek(*on);
        let (_, c) = engram_observe::with_counters(|| run(g, &stmts[i], &params));
        let c: BTreeMap<String, u64> = c.into_iter().collect();
        let gets = c.get("store.gets").copied().unwrap_or(0) as f64;
        let projected = c.get("store.projected gets").copied().unwrap_or(0) as f64;
        let (p50, lo, hi) = median(std::mem::take(&mut samples[i]));
        println!(
            "  {name:<24} p50 {p50:>9.1} us a run ({lo:.1} .. {hi:.1}), {:>6.2} us an outer row; store gets {gets:.0} a run ({projected:.0} projected), {:.2} ({:.2}) an outer row",
            p50 / rows_out,
            gets / rows_out,
            projected / rows_out
        );
        for k in [
            "interp.exists answered by a planned semi-seek",
            "interp.exists semi-seek read the marker's owner once",
            "interp.subquery seeded with a lean row",
            "interp.seed answered from a constraint's markers",
            "interp.seed answered by a declared index",
            "interp.seed sought a uniqueness constraint's markers",
            "interp.matcher carried a WHERE equality into its pattern map",
        ] {
            if let Some(n) = c.get(k) {
                println!("    {k}: {n}");
            }
        }
    }
    g.set_exists_semi_seek(true);
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_correlated_exists_costs_a_row_with_its_semi_seek() {
    let t = Instant::now();
    let g = estate();
    println!("estate built in {:.1} s", t.elapsed().as_secs_f64());
    measure(&g, "a range index on key");
    // A uniqueness constraint may not stand beside a declared index on its key.
    ok(&g, "DROP INDEX quill_key");
    ok(&g, "CREATE CONSTRAINT quill_key_unique FOR (q:Quill) REQUIRE q.key IS UNIQUE");
    measure(&g, "a uniqueness constraint on key");
}
