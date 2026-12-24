#![allow(clippy::disallowed_methods)]
//! What authorization below the statement costs (security milestone §8.1,
//! P1): one binary, arms interleaved, medians of 7 with ranges.
//!
//! - no scope, against an unrestricted one installed: they must be the same
//!   path;
//! - a scope denying a property the query does not return: the strip runs on
//!   every value built — P1's denied case, budgeted at 3% on a
//!   projection-heavy shape;
//! - a scope hiding a label: the pattern rewrite's cost, which P1 does not
//!   budget, reported.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

use std::sync::Arc;
use std::time::Instant;

use engram_cypher::{Query, parse_statement};
use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ROWS: usize = 20_000;

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn time(reps: usize, mut f: impl FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    t.elapsed().as_secs_f64() * 1e3 / reps as f64
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_authorization_below_the_statement_costs() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let load: Query = parse_statement(&format!(
        "UNWIND range(1, {ROWS}) AS i CREATE (:P {{a: i, b: toString(i), c: i * 2, d: 'x', e: true}})"
    ))
    .expect("parses");
    run_query(&g, &load, Default::default()).expect("load");
    let arms: Vec<(&str, Option<Arc<AccessScope>>)> = vec![
        ("no scope", None),
        ("unrestricted scope", Some(Arc::new(AccessScope::unrestricted()))),
        (
            "a property denied",
            Some(Arc::new(AccessScope {
                denied_props: ["zzz".to_string()].into_iter().collect(),
                ..AccessScope::default()
            })),
        ),
        (
            "a label hidden",
            Some(Arc::new(AccessScope {
                labels: Visibility {
                    only: None,
                    hidden: ["Q".to_string()].into_iter().collect(),
                },
                ..AccessScope::default()
            })),
        ),
    ];
    for (shape, q) in [
        ("RETURN n (20,000 nodes)", "MATCH (n:P) RETURN n"),
        ("RETURN n.a, n.b", "MATCH (n:P) RETURN n.a, n.b"),
    ] {
        let q = parse_statement(q).expect("parses");
        let mut samples: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        for round in 0..8 {
            for (i, (_, s)) in arms.iter().enumerate() {
                let t = time(3, || {
                    with_access(s.clone(), || run_query(&g, &q, Default::default())).expect("run");
                });
                if round > 0 {
                    samples[i].push(t);
                }
            }
        }
        let base = median(samples[0].clone()).0;
        for ((name, _), s) in arms.iter().zip(samples) {
            let (m, lo, hi) = median(s);
            println!(
                "{shape:26} {name:20} {m:8.2} ms ({lo:.2}-{hi:.2})  {:+.1}%",
                (m / base - 1.0) * 100.0
            );
        }
    }
}
