#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `refusalcost <corpus dir> [--rounds N] [--cache-mb M]` — what the
//! plaintext refusal costs the LSQB battery on a store sealed at rest, in
//! process (remediation plan §4, RP8; V12).
//!
//! RP8's budget is "within P3's noise". The refusal runs where a block of a
//! sealed store's file is decoded, so a warm graph, answering from what it
//! built, never pays it: the cost is the cold read's. This loads a corpus in
//! the `nodes.jsonl` / `rels.jsonl` form (`load_export`) into a store sealed
//! at rest, seals it into segments and pages them behind a small block cache
//! (8 MiB by default), and then, each round, opens a fresh graph over that
//! store for each arm and runs the nine LSQB counting queries on it cold —
//! every structure a query reads built again from blocks faulted in:
//!
//! - **sealed**: every block decoded refusing a value in the clear, as a
//!   serving build decodes it;
//! - **sealed, no refusal**: the same files decoded without it, engram-store's
//!   `plaintext-refusal-lever` pulled on the one thread that runs them.
//!
//! The arms read one store's files, alternate their order round by round,
//! and must answer the same counts. Before anything is timed each arm's
//! first query runs under a trace, and its decodes must count the arm's own
//! counter and never the other's. Medians of the rounds with their ranges,
//! per query and for the nine together.
//!
//! The lever is compiled in only by a measurement build:
//!
//! ```text
//! cargo run --release -p engram-bench --features plaintext-refusal-lever --bin refusalcost -- datasets/sf0.1
//! ```

#[cfg(not(feature = "plaintext-refusal-lever"))]
fn main() {
    eprintln!(
        "refusalcost pulls engram-store's plaintext-refusal lever, which only a measurement build holds: \
         build it with --features plaintext-refusal-lever"
    );
    std::process::exit(2);
}

#[cfg(feature = "plaintext-refusal-lever")]
fn main() {
    lever::main();
}

#[cfg(feature = "plaintext-refusal-lever")]
mod lever {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Instant;

    use engram_bench::catalogue::{Catalogue, Dialect, Status};
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_cypher::parse_any;
    use engram_cypher::stmt::Stmt;
    use engram_graph::{Graph, run_stmt};
    use engram_key::{Namespace, Realm};
    use engram_store::levers::{NOT_REFUSING, REFUSING, with_plaintext_refusal};
    use engram_store::{AtRest, Store};

    /// The arms: a name, and whether its decodes refuse a value in the clear.
    const ARMS: [(&str, bool); 2] = [("sealed", true), ("sealed, no refusal", false)];

    fn ring() -> Arc<KeyRing> {
        let rng = Arc::new(SystemKeyRng::new());
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ))
    }

    fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
        v.sort_by(f64::total_cmp);
        (v[v.len() / 2], v[0], v[v.len() - 1])
    }

    /// A graph over `store` that has built nothing yet.
    fn fresh(store: &Store) -> Graph {
        Graph::new(store.clone(), Realm(1), Namespace(1))
    }

    fn count(g: &Graph, q: &Stmt) -> Vec<Vec<engram_cypher::Value>> {
        run_stmt(g, q, BTreeMap::new()).expect("an LSQB query runs").rows
    }

    pub(super) fn main() {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let Some(dir) = argv.first().filter(|a| !a.starts_with("--")) else {
            eprintln!("usage: refusalcost <corpus dir> [--rounds N] [--cache-mb M]");
            std::process::exit(2);
        };
        let flag = |name: &str| argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1));
        let rounds: usize = flag("--rounds").and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(5);
        let cache_mb: usize = flag("--cache-mb").and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(8);

        let catalogue = Catalogue::load().expect("the compiled-in statement catalogue");
        let mut queries = Vec::new();
        for name in catalogue.lsqb_names().expect("the catalogue's LSQB queries") {
            let entry = catalogue.lsqb(&name, Dialect::Cypher).expect("an LSQB entry");
            if let Status::Unsupported(why) = entry.status {
                eprintln!("[refusalcost] {name}: not run, the catalogue says {why}");
                continue;
            }
            queries.push((name, parse_any(&entry.text).expect("an LSQB statement parses")));
        }

        let store = Store::with_at_rest(AtRest::new(ring(), Arc::new(|| 1)));
        let loaded = engram_bench::load_export(&fresh(&store), std::path::Path::new(dir));
        store.seal();
        let paged = std::env::temp_dir().join(format!("engram-refusalcost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&paged);
        std::fs::create_dir_all(&paged).expect("a scratch directory");
        store.into_paged(&paged, cache_mb << 20).expect("the sealed store pages");
        eprintln!(
            "[refusalcost] {} nodes, {} relationships, sealed at rest and paged behind a {cache_mb} MiB cache; \
             {rounds} rounds",
            loaded.nodes, loaded.rels
        );

        // Arm identity, both ways, on a cold graph each.
        let (first_name, first) = queries.first().expect("a query to run");
        for (arm, refusing) in ARMS {
            let g = fresh(&store);
            let (_, t) = engram_observe::with_trace(|| with_plaintext_refusal(refusing, || count(&g, first)));
            let fired = |c: &str| t.counters().get(c).copied().unwrap_or(0);
            let (own, other) = if refusing { (REFUSING, NOT_REFUSING) } else { (NOT_REFUSING, REFUSING) };
            assert!(
                fired(own) > 0 && fired(other) == 0,
                "{first_name}: the {arm} arm's decodes counted {} refusing and {} not",
                fired(REFUSING),
                fired(NOT_REFUSING)
            );
        }

        let mut times: BTreeMap<(String, usize), Vec<f64>> = BTreeMap::new();
        let mut answers: BTreeMap<String, Vec<Vec<engram_cypher::Value>>> = BTreeMap::new();
        for round in 0..rounds {
            let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let g = fresh(&store);
                let (_, refusing) = ARMS[arm];
                let all = Instant::now();
                with_plaintext_refusal(refusing, || {
                    for (name, q) in &queries {
                        let t = Instant::now();
                        let rows = count(&g, q);
                        times.entry((name.clone(), arm)).or_default().push(t.elapsed().as_secs_f64() * 1e3);
                        let want = answers.entry(name.clone()).or_insert_with(|| rows.clone());
                        assert_eq!(&rows, want, "{name}: the arms answer alike");
                    }
                });
                times.entry(("all nine, cold".into(), arm)).or_default().push(all.elapsed().as_secs_f64() * 1e3);
            }
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&paged);

        let names: Vec<String> = queries.iter().map(|(n, _)| n.clone()).chain(["all nine, cold".to_string()]).collect();
        for name in names {
            let ((a, alo, ahi), (b, blo, bhi)) =
                (median(times[&(name.clone(), 0)].clone()), median(times[&(name.clone(), 1)].clone()));
            let rows = answers.get(&name).map(|r| format!("{r:?}")).unwrap_or_default();
            eprintln!(
                "{name:<15} {rows:<20} sealed {a:>10.2} ms [{alo:.2}-{ahi:.2}]   no refusal {b:>10.2} ms \
                 [{blo:.2}-{bhi:.2}]   the refusal {:+.2} ms ({:+.2}%)",
                a - b,
                (a / b - 1.0) * 100.0
            );
            for (arm, value) in [(ARMS[0].0, a), (ARMS[1].0, b)] {
                println!(
                    "{{\"build\":\"plaintext refusal lever\",\"shape\":\"lsqb {name}\",\"arm\":\"{arm}\",\"value\":{value},\"unit\":\"ms\"}}"
                );
            }
        }
    }
}
