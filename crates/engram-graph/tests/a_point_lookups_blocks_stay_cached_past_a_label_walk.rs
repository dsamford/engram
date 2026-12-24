//! A point lookup's block stays in the block cache once it is read again
//! (ledger L-2173). A loaded server's point lookups by a declared key cost three to
//! seven times Neo4j's on the network volume with one store get and at most
//! one pread each: the cache missed 95.5% of its reads. Two admission faults
//! made it so. A block read again only after the probation queue let it go
//! re-entered probation and died there unread, every time; and a walk's
//! reads of a block's records, one by one in a row, counted as re-references
//! and promoted every block a label walk or an index build crossed into the
//! main queue over the working set. Measured on this corpus before the fix,
//! 400 lookups repeated missed 343 times a pass, and 399 after either walk.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-lookup-cache-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        TmpDir(d)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

#[test]
fn a_hot_set_of_point_lookups_is_kept_past_its_first_reads_and_past_a_label_walk() {
    let tmp = TmpDir::new("walk");
    let (realm, ns) = (Realm(1), Namespace(1));
    let store = Store::new();
    let g = Graph::new(store.clone(), realm, ns);
    run_stmt(
        &g,
        &parse_any("CREATE INDEX user_id FOR (n:User) ON (n.userId)").expect("parse"),
        BTreeMap::new(),
    )
    .expect("ddl");
    let none = BTreeMap::new();
    // 100,000 users, interleaved in creation with 200,000 other records.
    for chunk in 0..20 {
        let lo = chunk * 5_000;
        run(
            &g,
            &format!(
                "UNWIND range({lo}, {}) AS i CREATE (:User {{userId: 'user-' + toString(i), \
                 email: 'u' + toString(i) + '@example.com', p01: 'value one for ' + toString(i), \
                 p02: 'value two for ' + toString(i), p03: 'value three for ' + toString(i), \
                 p04: 'value four for ' + toString(i), p05: 'value five for ' + toString(i)}})",
                lo + 4_999
            ),
            &none,
        );
        run(
            &g,
            &format!(
                "UNWIND range({}, {}) AS i CREATE (:Other {{k: i, body: 'some other record body ' + toString(i)}})",
                chunk * 10_000,
                chunk * 10_000 + 9_999
            ),
            &none,
        );
    }
    drop(g);
    store.seal();
    let _cache = store.into_paged(&tmp.0, 8 * 1024 * 1024).expect("into_paged");
    let g = Graph::new(store.clone(), realm, ns);
    // A hot set of 100 users, read once a pass.
    let hot: Vec<u32> = (0..100u32).map(|i| i * 997 % 100_000).collect();
    let pass = |g: &Graph| -> u64 {
        let mut p = BTreeMap::new();
        let (_, trace) = engram_observe::with_trace(|| {
            for id in &hot {
                p.insert("id".to_string(), Value::Str(format!("user-{id}")));
                assert_eq!(run(g, "MATCH (u:User {userId: $id}) RETURN properties(u) AS p", &p).len(), 1);
            }
        });
        trace.counters().get("paged.block cache miss").copied().unwrap_or(0)
    };
    // Cold, then read again: the second pass admits them to the main queue.
    pass(&g);
    pass(&g);
    let warm = pass(&g);
    assert!(warm <= 5, "the hot set missed {warm} of 100 on its third pass");
    // A walk of the other label reading its records one by one, then a walk
    // of one of its columns.
    for walk in [
        "MATCH (o:Other) WITH properties(o) AS p WHERE p.k < 0 RETURN count(*) AS n",
        "MATCH (o:Other) WHERE o.body ENDS WITH 'zz' RETURN count(o) AS n",
    ] {
        assert_eq!(run(&g, walk, &none), vec![vec![Value::Int(0)]], "{walk}");
        let after = pass(&g);
        assert!(after <= 5, "after `{walk}` the hot set missed {after} of 100");
    }
}
