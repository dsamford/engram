#![allow(clippy::disallowed_methods)]
//! What column encryption costs a STATEMENT (security milestone §8.1, P9):
//! one binary, one store kind, rounds interleaved, medians with their range.
//! Every arm encrypts at rest; what differs is the column.
//!
//! - `plain` — no encrypted column.
//! - `other` — a column encrypted, and the statements never touch it: the
//!   budget there is zero.
//! - `searchable` — the statements write and read a `SEARCHABLE` `email`
//!   under `DECRYPT`: the budget is 15% on the write.
//!
//! Ignored by default — a measurement, not a gate:
//!
//! ```text
//! cargo test --release -p engram-graph --test column_statement_cost -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_statement;
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const N: usize = 5_000;
const ROUNDS: usize = 5;

fn graph(column: Option<&str>) -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(1), Namespace(1));
    if let Some(p) = column {
        ring.provision(Realm(1), 1).expect("tenant");
        let k = ring.create_column_key(Realm(1), 1).expect("column key");
        let mut cat = ColumnCatalog::default();
        cat.columns.insert(p.to_string(), ColumnDef { mode: Mode::Searchable, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
        g.set_columns(cat).expect("columns");
    }
    g
}

/// Per-statement nanoseconds for N creates, then N point reads.
fn arm(column: Option<&str>) -> (f64, f64) {
    let g = graph(column);
    let grants = ColumnGrants {
        decrypt: column.map(String::from).into_iter().collect(),
        search: Default::default(),
    };
    let run = |q: &str| {
        let stmt = parse_statement(q).expect("parses");
        g.with_columns(&grants, || run_query(&g, &stmt, BTreeMap::new()))
            .expect("keys")
            .0
            .expect("runs");
    };
    let t = Instant::now();
    for i in 0..N {
        run(&format!("CREATE (:Person {{id: {i}, name: 'person-{i}', email: 'p{i}@example.com', age: {}}})", i % 90));
    }
    let w = t.elapsed().as_nanos() as f64 / N as f64;
    let t = Instant::now();
    for i in 0..N {
        run(&format!("MATCH (n:Person {{id: {}}}) RETURN n.name, n.email", (i * 7919) % N));
    }
    let r = t.elapsed().as_nanos() as f64 / N as f64;
    (w, r)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore]
fn column_encryption_costs_what_its_budget_allows() {
    let arms: [(&str, Option<&str>); 3] = [("plain", None), ("other", Some("ssn")), ("searchable", Some("email"))];
    let mut w: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut r: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for _ in 0..ROUNDS {
        for (name, col) in arms {
            let (a, b) = arm(col);
            w.entry(name).or_default().push(a);
            r.entry(name).or_default().push(b);
        }
    }
    let (wp, _, _) = median(w["plain"].clone());
    let (rp, _, _) = median(r["plain"].clone());
    for (name, _) in arms {
        let (wm, wlo, whi) = median(w[name].clone());
        let (rm, rlo, rhi) = median(r[name].clone());
        println!(
            "{name:>10}: create {:>7.2} µs [{:.2}–{:.2}] ({:+.1}%), point read {:>7.2} µs [{:.2}–{:.2}] ({:+.1}%)",
            wm / 1000.0,
            wlo / 1000.0,
            whi / 1000.0,
            (wm / wp - 1.0) * 100.0,
            rm / 1000.0,
            rlo / 1000.0,
            rhi / 1000.0,
            (rm / rp - 1.0) * 100.0,
        );
    }
}
