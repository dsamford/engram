#![allow(clippy::disallowed_methods)]
//! What reading another namespace costs (security milestone §7, §8.3): one
//! binary, arms interleaved, medians of 7 with ranges.
//!
//! - the single-namespace path, plainly and with a view installed — it must
//!   cost the same;
//! - a read of a corpus through `USE NAMESPACE` against the same read on the
//!   corpus itself — the price of the boundary, per row;
//! - the same small read as the view's width grows — the overlay-width
//!   measurement §8.3 asks for;
//! - the same reads when the source encrypts one property, which none of them
//!   names, against a source that encrypts nothing, through views of 1, 16
//!   and 256 sources (the remediation plan's M24, budget RP11: plan time
//!   only, nothing per row). A statement whose source encrypts something is
//!   held to that source's columns: it copies the grants of every source in
//!   its view, and looks at each `USE` body it carries in a `CALL`, before
//!   anything runs. The 10,000-row read's difference is given spread over its
//!   rows, the statement's plan time included, and net of the small read's
//!   difference at the same width, which is mostly that plan time.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::time::Instant;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Query, parse_statement};
use engram_graph::{
    ColumnDef, ColumnGrants, ColumnPhase, Federation, FederationView, Graph, Source, run_query, with_federation,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const ROWS: usize = 10_000;

fn q(s: &str) -> Query {
    parse_statement(s).expect("parses")
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// Microseconds per statement, `reps` statements.
fn time(reps: usize, mut f: impl FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    t.elapsed().as_secs_f64() * 1e6 / reps as f64
}

fn view(width: usize, system: &Arc<Graph>, store: &Store) -> Arc<Federation> {
    let mut coords = vec![(Realm(0), Namespace(5))];
    let mut sources = vec![Source::new(Arc::clone(system), ColumnGrants::default())];
    for i in 1..width {
        let ns = Namespace(1_000 + i as u32);
        coords.push((Realm(0), ns));
        sources.push(Source::new(Arc::new(Graph::new(store.clone(), Realm(0), ns)), ColumnGrants::default()));
    }
    Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: (Realm(7), Namespace(1)),
                system: coords.into(),
            },
            sources,
        )
        .expect("view"),
    )
}

/// The counter a statement's column check fires when it holds the statement
/// to the columns of every namespace in its view: what tells the encrypted
/// arm from the plain one.
const HELD_TO_SOURCES: &str = "columns.statements checked against the columns of every namespace in their view";

/// A store that seals at rest, as one with an encrypted column does; its
/// tenant graph; and its corpus, whose drugs carry a lot number that the
/// corpus encrypts when `sealed`. Both arms are built alike but for that.
fn corpus_beside(sealed: bool) -> (Store, Graph, Arc<Graph>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let tenant = Graph::new(store.clone(), Realm(7), Namespace(1));
    let system = Arc::new(Graph::new(store.clone(), Realm(0), Namespace(5)));
    let load = q(&format!(
        "UNWIND range(1, {ROWS}) AS i CREATE (:Caraway {{code: 'c' + toString(i % 100), rank: i, lot: 'l' + toString(i)}})"
    ));
    run_query(&system, &load, Default::default()).expect("corpus");
    if sealed {
        let _ = ring.provision(Realm(0), 1);
        let k = ring.create_column_key(Realm(0), 1).expect("column key");
        let mut cat = system.column_catalog();
        cat.columns.insert(
            "lot".to_string(),
            ColumnDef {
                mode: Mode::Randomized,
                keys: vec![k],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
        system.set_columns(cat).expect("columns");
    }
    (store, tenant, system)
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_reading_another_namespace_costs() {
    let store = Store::new();
    let tenant = Graph::new(store.clone(), Realm(7), Namespace(1));
    let system = Arc::new(Graph::new(store.clone(), Realm(0), Namespace(5)));
    let load = q(&format!("UNWIND range(1, {ROWS}) AS i CREATE (:Caraway {{code: 'c' + toString(i % 100), rank: i}})"));
    run_query(&system, &load, Default::default()).expect("corpus");
    let tload = q(&format!("UNWIND range(1, {ROWS}) AS i CREATE (:Islet {{rank: i}})"));
    run_query(&tenant, &tload, Default::default()).expect("tenant");

    // 1. The single-namespace path, with and without a view.
    let local = q("MATCH (p:Islet) WHERE p.rank < 50 RETURN p.rank");
    let fed = view(1, &system, &store);
    let (mut plain, mut viewed) = (Vec::new(), Vec::new());
    for r in 0..8 {
        let a = time(200, || {
            run_query(&tenant, &local, Default::default()).expect("run");
        });
        let b = time(200, || {
            with_federation(Some(Arc::clone(&fed)), || run_query(&tenant, &local, Default::default())).expect("run");
        });
        if r > 0 {
            plain.push(a);
            viewed.push(b);
        }
    }
    let ((pm, plo, phi), (vm, vlo, vhi)) = (median(plain), median(viewed));
    println!(
        "single namespace   plain {pm:8.1} µs ({plo:.1}-{phi:.1})   view installed {vm:8.1} µs ({vlo:.1}-{vhi:.1})   {:+.1}%",
        (vm / pm - 1.0) * 100.0
    );

    // 2. The boundary, per row: every drug, through USE and directly.
    let direct = q("MATCH (d:Caraway) RETURN d");
    let through = q("USE NAMESPACE 5 MATCH (d:Caraway) RETURN d");
    let (mut d_arm, mut u_arm) = (Vec::new(), Vec::new());
    for r in 0..8 {
        let a = time(10, || {
            run_query(&system, &direct, Default::default()).expect("run");
        });
        let b = time(10, || {
            with_federation(Some(Arc::clone(&fed)), || run_query(&tenant, &through, Default::default())).expect("run");
        });
        if r > 0 {
            d_arm.push(a);
            u_arm.push(b);
        }
    }
    let ((dm, dlo, dhi), (um, ulo, uhi)) = (median(d_arm), median(u_arm));
    println!(
        "{ROWS} nodes          direct {dm:8.0} µs ({dlo:.0}-{dhi:.0})   through USE {um:8.0} µs ({ulo:.0}-{uhi:.0})   {:+.1}%, {:.0} ns a row",
        (um / dm - 1.0) * 100.0,
        (um - dm) * 1000.0 / ROWS as f64
    );

    // 3. The view's width.
    let small = q("USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank");
    let views: Vec<(usize, Arc<Federation>)> = [1usize, 16, 256].iter().map(|w| (*w, view(*w, &system, &store))).collect();
    let mut by_width: Vec<Vec<f64>> = vec![Vec::new(); views.len()];
    for r in 0..8 {
        for (i, (_, v)) in views.iter().enumerate() {
            let t = time(50, || {
                with_federation(Some(Arc::clone(v)), || run_query(&tenant, &small, Default::default())).expect("run");
            });
            if r > 0 {
                by_width[i].push(t);
            }
        }
    }
    for ((w, _), samples) in views.iter().zip(by_width) {
        let (m, lo, hi) = median(samples);
        println!("view of {w:3} sources   {m:8.1} µs ({lo:.1}-{hi:.1}) a statement");
    }

    // 4. A source that encrypts one property, which no statement here names,
    // against one that encrypts nothing: the small read, as a whole statement
    // and as a CALL body, and a read of every drug's rank, the price per row.
    let shapes: [(&str, Query, usize); 3] = [
        ("small read", q("USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank"), 200),
        (
            "as a CALL body",
            q("CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank AS r } RETURN r"),
            200,
        ),
        ("10,000 rows", q("USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.rank"), 10),
    ];
    let widths = [1usize, 16, 256];
    // Each arm: its tenant, and its views of each width.
    let arms: Vec<(Graph, Vec<Arc<Federation>>)> = [false, true]
        .into_iter()
        .map(|sealed| {
            let (store, tenant, system) = corpus_beside(sealed);
            let views = widths.iter().map(|w| view(*w, &system, &store)).collect();
            (tenant, views)
        })
        .collect();
    // Each arm is what it says, in both directions: the encrypted one's
    // statement is held to its sources' columns and the plain one's is not,
    // and both answer the same rows.
    for (s, (name, stmt, _)) in shapes.iter().enumerate() {
        for (i, w) in widths.iter().enumerate() {
            let mut answers = Vec::new();
            for (a, (tenant, views)) in arms.iter().enumerate() {
                let (rows, trace) = engram_observe::with_trace(|| {
                    with_federation(Some(Arc::clone(&views[i])), || run_query(tenant, stmt, Default::default()))
                });
                let rows = rows.unwrap_or_else(|e| panic!("{name}, {w} sources: {e}")).rows;
                let held = trace.counters().get(HELD_TO_SOURCES).copied().unwrap_or(0);
                if a == 1 {
                    assert!(
                        held > 0,
                        "{name}, {w} sources: the encrypted arm's statement was not held to its sources' columns"
                    );
                } else {
                    assert_eq!(held, 0, "{name}, {w} sources: the plain arm's statement was held to its sources' columns");
                }
                answers.push(rows);
            }
            assert_eq!(answers[0], answers[1], "{name}, {w} sources: the arms answer differently");
            assert_eq!(answers[0].len(), if s == 2 { ROWS } else { 5 }, "{name}, {w} sources");
        }
    }
    // By shape, then width, then arm (none encrypted, one encrypted).
    let mut samples: Vec<Vec<[Vec<f64>; 2]>> = vec![vec![[Vec::new(), Vec::new()]; widths.len()]; shapes.len()];
    for r in 0..8 {
        for (s, (_, stmt, reps)) in shapes.iter().enumerate() {
            for i in 0..widths.len() {
                // Each round alternates which arm goes first.
                for k in 0..2 {
                    let a = (k + r) % 2;
                    let (tenant, views) = &arms[a];
                    let t = time(*reps, || {
                        with_federation(Some(Arc::clone(&views[i])), || run_query(tenant, stmt, Default::default()))
                            .expect("run");
                    });
                    if r > 0 {
                        samples[s][i][a].push(t);
                    }
                }
            }
        }
    }
    for (s, (name, _, _)) in shapes.iter().enumerate() {
        for (i, w) in widths.iter().enumerate() {
            let [plain, sealed] = samples[s][i].clone();
            let ((pm, plo, phi), (sm, slo, shi)) = (median(plain), median(sealed));
            let per_row = if s == 2 {
                let [p, e] = samples[0][i].clone();
                let small = median(e).0 - median(p).0;
                format!(
                    ", {:.1} ns a row with its plan time, {:.1} net of the small read's {small:+.2} µs",
                    (sm - pm) * 1000.0 / ROWS as f64,
                    (sm - pm - small) * 1000.0 / ROWS as f64
                )
            } else {
                String::new()
            };
            println!(
                "{name:<15} {w:3} sources   none encrypted {pm:8.1} µs ({plo:.1}-{phi:.1})   one encrypted {sm:8.1} µs ({slo:.1}-{shi:.1})   {:+.1}%, {:+.2} µs{per_row}",
                (sm / pm - 1.0) * 100.0,
                sm - pm
            );
        }
    }
}

/// What the federated column check costs by what a statement reads, against
/// what its view holds (L-1271): one binary, its two arms interleaved. The
/// check held a statement to every source of its view, whatever it named,
/// and copied every source's space for each body it read from one, so its
/// work grew with the view's width and, for a statement reading many
/// namespaces, with the square of them. `every source` is that, through the
/// A/B's lever (`set_federated_check_holds_every_source`); `read` holds a
/// statement to the namespaces it names, shared by its bodies.
///
/// Shapes: the small read as a whole statement and as a CALL body, through
/// views of 1, 16 and 256 sources (an engine caller's view, wider than the
/// statement); and the server's shape, whose view is exactly the namespaces
/// the statement names — N CALL bodies, each reading one of N namespaces.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_federated_column_check_costs_by_what_a_statement_reads() {
    let (store, tenant, system) = corpus_beside(true);
    let small = q("USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank");
    let body = q("CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank AS r } RETURN r");
    // The server's shape: N namespaces, the corpus among them, a body each.
    let bodies = |n: usize| -> (Query, Arc<Federation>) {
        let mut coords = vec![(Realm(0), Namespace(5))];
        let mut sources = vec![Source::new(Arc::clone(&system), ColumnGrants::default())];
        let mut text = String::from("CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'c7'}) WHERE d.rank < 500 RETURN d.rank AS r0 } ");
        for i in 1..n {
            let ns = Namespace(2_000 + i as u32);
            coords.push((Realm(0), ns));
            sources.push(Source::new(Arc::new(Graph::new(store.clone(), Realm(0), ns)), ColumnGrants::default()));
            text.push_str(&format!("CALL {{ USE NAMESPACE {} MATCH (x:Caraway) RETURN count(x) AS r{i} }} ", ns.0));
        }
        text.push_str("RETURN r0");
        let fed = Federation::new(FederationView::Overlay { primary: (Realm(7), Namespace(1)), system: coords.into() }, sources)
            .expect("view");
        (q(&text), Arc::new(fed))
    };
    let mut cases: Vec<(String, Query, Arc<Federation>, usize)> = Vec::new();
    for w in [1usize, 16, 256] {
        cases.push((format!("small read, view of {w:3}"), small.clone(), view(w, &system, &store), 200));
        cases.push((format!("as a CALL body, view of {w:3}"), body.clone(), view(w, &system, &store), 200));
    }
    for n in [16usize, 64] {
        let (stmt, fed) = bodies(n);
        cases.push((format!("{n} CALL bodies, view of {n}"), stmt, fed, if n > 16 { 20 } else { 50 }));
    }
    // Each arm answers the same rows, and is held to its sources' columns.
    for (name, stmt, fed, _) in &cases {
        let mut answers = Vec::new();
        for every in [true, false] {
            engram_graph::columns::set_federated_check_holds_every_source(every);
            let (rows, trace) =
                engram_observe::with_trace(|| with_federation(Some(Arc::clone(fed)), || run_query(&tenant, stmt, Default::default())));
            let rows = rows.unwrap_or_else(|e| panic!("{name}: {e}")).rows;
            assert!(trace.counters().get(HELD_TO_SOURCES).copied().unwrap_or(0) > 0, "{name}: not held to its sources' columns");
            answers.push(rows);
        }
        assert_eq!(answers[0], answers[1], "{name}: the arms answer differently");
        assert_eq!(answers[0].len(), 5, "{name}");
    }
    // By case, then arm (every source, read).
    let mut samples: Vec<[Vec<f64>; 2]> = vec![[Vec::new(), Vec::new()]; cases.len()];
    for r in 0..8 {
        for (c, (_, stmt, fed, reps)) in cases.iter().enumerate() {
            // Each round alternates which arm goes first.
            for k in 0..2 {
                let a = (k + r) % 2;
                engram_graph::columns::set_federated_check_holds_every_source(a == 0);
                let t = time(*reps, || {
                    with_federation(Some(Arc::clone(fed)), || run_query(&tenant, stmt, Default::default())).expect("run");
                });
                if r > 0 {
                    samples[c][a].push(t);
                }
            }
        }
    }
    engram_graph::columns::set_federated_check_holds_every_source(false);
    for ((name, ..), [every, read]) in cases.iter().zip(samples) {
        let ((em, elo, ehi), (rm, rlo, rhi)) = (median(every), median(read));
        println!(
            "{name:<28} every source {em:8.1} µs ({elo:.1}-{ehi:.1})   read {rm:8.1} µs ({rlo:.1}-{rhi:.1})   {:+.1}%, {:+.2} µs",
            (rm / em - 1.0) * 100.0,
            rm - em
        );
    }
}
