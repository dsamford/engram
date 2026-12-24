#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! Encryption at rest changes no answer (security milestone §8.2, §10): the
//! same graph, built on a store that seals at rest and on one that does not,
//! both moved to PAGED storage behind a small cache — so every read faults
//! blocks off disk and opens them — answers every query identically, serial
//! and across a real multi-thread executor at several widths. Byte-identity
//! across widths is also a claim about the sealed read path: many workers
//! opening blocks at once, through one key ring.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

#[derive(Debug)]
struct TestExec {
    width: usize,
}

impl ScopedExec for TestExec {
    fn width(&self) -> usize {
        self.width
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let threads = self.width.min(n).max(1);
        if threads <= 1 {
            (0..n).for_each(f);
            return;
        }
        let cursor = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

const N: i64 = 80;

fn build(store: Store, dir: &std::path::Path) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    for p in 0..N {
        rows(
            &g,
            &format!("CREATE (:P {{id: {p}, name: 'person-{p:03}', score: {}, tag: 'tag{}'}})", (p * 37) % 101, p % 7),
        );
    }
    let edge = |ty: &str, a: i64, b: i64| {
        rows(&g, &format!("MATCH (x:P {{id: {a}}}), (y:P {{id: {b}}}) CREATE (x)-[:{ty} {{w: {}}}]->(y)", a + b));
    };
    for p in 0..N {
        edge("KNOWS", p, (p + 1) % N);
        edge("LIKES", p, (p + 3) % N);
        if p % 4 == 0 {
            edge("FOLLOWS", (p + 5) % N, p);
        }
    }
    // Off to disk, behind a cache far smaller than the graph: every read that
    // follows faults blocks in and (sealed) opens them.
    store.into_paged(dir, 64 << 10).expect("into paged");
    g
}

const QUERIES: &[&str] = &[
    "MATCH (a:P)-[:KNOWS]->(b:P)-[:LIKES]->(c:P) RETURN count(*) AS c",
    "MATCH (a:P)-[:LIKES]->(b:P)-[:KNOWS]->(c:P) RETURN a.id AS id, count(*) AS c",
    "MATCH (a:P)-[r:KNOWS]->(b:P) WHERE r.w > 60 RETURN a.name, b.name, r.w ORDER BY a.name",
    "MATCH (n:P) WHERE n.score >= 50 RETURN n.name, n.score ORDER BY n.score DESC, n.name LIMIT 20",
    "MATCH (n:P) WHERE n.name CONTAINS '-04' RETURN n.id ORDER BY n.id",
    "MATCH (n:P) RETURN n.tag AS tag, count(*) AS c, sum(n.score) AS s ORDER BY tag",
    "MATCH (a:P)-[:FOLLOWS]->(b:P) RETURN a.id, b.id ORDER BY a.id",
    "MATCH (n:P {id: 42}) RETURN n",
    "MATCH p = (a:P {id: 1})-[:KNOWS*1..4]->(b:P) RETURN length(p), b.id ORDER BY b.id",
];

fn answers(g: &Graph, width: Option<usize>) -> Vec<Vec<Vec<Value>>> {
    if let Some(w) = width {
        g.set_exec(Some(Arc::new(TestExec { width: w })));
        g.set_parallel_fold(true);
        g.set_parallel_min_rows(2);
    }
    let out = QUERIES.iter().map(|q| rows(g, q)).collect();
    g.set_parallel_fold(false);
    g.set_exec(None);
    out
}

#[test]
fn sealing_changes_no_answer_serial_or_parallel() {
    let root = std::env::temp_dir().join(format!("engram-sealed-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["plain", "sealed"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
    }
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let plain = build(Store::new(), &root.join("plain"));
    let sealed = build(Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1))), &root.join("sealed"));
    let expected = answers(&plain, None);
    assert!(expected.iter().all(|r| !r.is_empty()), "a query answered nothing: {expected:?}");
    assert_eq!(answers(&sealed, None), expected, "sealing changed a serial answer");
    for w in [2, 3, 4] {
        assert_eq!(answers(&plain, Some(w)), expected, "width {w} changed a plain answer");
        assert_eq!(answers(&sealed, Some(w)), expected, "width {w} changed a sealed answer");
    }
    // The sealed store's files hold none of the names written as values.
    for e in std::fs::read_dir(root.join("sealed")).expect("dir").flatten() {
        let bytes = std::fs::read(e.path()).expect("read");
        assert!(!bytes.windows(10).any(|w| w == b"person-042"), "{:?} holds a value in plaintext", e.path());
    }
    let _ = std::fs::remove_dir_all(&root);
}
