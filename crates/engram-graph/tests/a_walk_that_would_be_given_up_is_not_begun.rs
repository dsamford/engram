//! A label's columns, read whole: walked over the label's span, a property at a time, where the
//! walk may hold what it reads; and where the files say it may not, their records gathered at
//! once, instead of after a walk for each property that reads that much and is given up. The
//! answers are the same, and the columns are kept either way.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WALKS: &str = "store.column scans";
const NOT_BEGUN: &str = "interp.columnar column read skipped a span walk past the bytes it may hold";
const RECORDS: &str = "graph.column record-gather";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("engram_walk_given_up_{}_{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 3,000 leaves made side by side, each some 400 bytes: over a mebibyte together. Every fifth
/// has no `w`.
fn leaves(store: &Store) {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    for i in 0..3_000i64 {
        let mut of = BTreeMap::from([
            ("k".to_string(), Value::Int(i * 7_919 % 3_001)),
            ("fill".to_string(), Value::Str(format!("{i} {}", "words of a leaf ".repeat(24)))),
        ]);
        if i % 5 != 0 {
            of.insert("w".to_string(), Value::Int(i % 90));
        }
        g.create_node(&["Leaf".to_string()], &of).expect("a leaf");
    }
}

fn ask(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).expect("parses");
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
    (r.expect("answers").rows, t.counters().clone())
}

fn n(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const ASKED: [&str; 3] = [
    "MATCH (l:Leaf) RETURN max(l.k) AS k, sum(l.w) AS w",
    "MATCH (l:Leaf) WHERE l.w > 80 AND l.k < 900 RETURN l.k AS k, l.w AS w ORDER BY k",
    "MATCH (l:Leaf) WHERE l.w IS NULL RETURN count(l) AS n",
];

#[test]
fn a_label_wider_than_a_walk_may_hold_is_gathered_at_once() {
    let dir = Scratch::new();
    let store = Store::new();
    leaves(&store);
    let _cache = store.into_paged(&dir.0, 64 << 20).expect("in files");
    let mut answered: Vec<Vec<Vec<Vec<Value>>>> = Vec::new();
    for given_up in [false, true] {
        if given_up {
            store.set_column_scan_byte_budget(1 << 18);
        }
        // A graph of its own: nothing of the columns is held.
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_columnar_scans(true);
        let (rows, c) = ask(&g, ASKED[0]);
        if given_up {
            assert_eq!(n(&c, WALKS), 0, "a walk was begun that could only be given up: {c:#?}");
            assert!(n(&c, NOT_BEGUN) >= 2, "one for each property: {c:#?}");
            assert_eq!(n(&c, RECORDS), 1, "both properties from one read of each record: {c:#?}");
        } else {
            assert_eq!(n(&c, NOT_BEGUN), 0, "within its bytes a label is walked: {c:#?}");
            assert!(n(&c, WALKS) >= 2, "within its bytes a label is walked: {c:#?}");
        }
        // The columns are kept, and serve the next statement.
        let (_, again) = ask(&g, ASKED[0]);
        assert_eq!((n(&again, WALKS), n(&again, RECORDS)), (0, 0), "its columns were not kept: {again:#?}");
        let mut all = vec![rows];
        all.extend(ASKED[1..].iter().map(|q| ask(&g, q).0));
        g.set_columnar_scans(false);
        for (q, rows) in ASKED.iter().zip(&all) {
            assert_eq!(rows, &ask(&g, q).0, "the general plan's rows: {q}");
        }
        answered.push(all);
    }
    assert_eq!(answered[0], answered[1]);
}
