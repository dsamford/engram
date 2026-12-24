#![allow(clippy::disallowed_methods)]
//! A projection of a node written many times costs about what the same
//! projection of any other node of its label does (ledger L-2460).
//!
//! `MATCH (n:L {k: $k}) RETURN n.p` over a small label reads `n.p` as a
//! column of the label's span in the store, and each read of that span
//! copies, of every key in it, the one version the read's point takes from
//! each source. Here one node is stamped in twenty thousand transactions,
//! its history sealed into a paged segment, and its projection costs about
//! what the projection of a node written once does.

use std::collections::BTreeMap;
use std::time::Instant;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new() -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-projection-stamped-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Nodes of the label.
const NODES: i64 = 11;

/// Transactions that stamp the first node.
const STAMPS: i64 = 20_000;

/// Reads a timing takes the median of.
const SAMPLES: usize = 15;

fn params(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn write(g: &Graph, src: &str, p: BTreeMap<String, Value>) {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    g.begin_txn().expect("begin");
    run_stmt(g, &s, p).unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    g.commit_txn().expect("commit");
}

fn project(g: &Graph, k: &str) -> Vec<Vec<Value>> {
    let q = parse_statement("MATCH (n:L {k: $k}) RETURN n.p AS p").expect("parse");
    run_query(g, &q, params(&[("k", Value::Str(k.into()))])).expect("run").rows
}

/// The median of [`SAMPLES`] reads of node `k`'s projection, in microseconds.
fn median_us(g: &Graph, k: &str) -> u128 {
    let mut us: Vec<u128> = (0..SAMPLES)
        .map(|_| {
            let t = Instant::now();
            project(g, k);
            t.elapsed().as_micros()
        })
        .collect();
    us.sort_unstable();
    us[us.len() / 2]
}

/// A PROJECTION OF A NODE STAMPED IN TWENTY THOUSAND TRANSACTIONS, ITS
/// HISTORY SEALED AND PAGED, COSTS WHAT ANOTHER NODE'S DOES. Both answer their
/// own value; the stamped node's read takes at most four times an untouched
/// node's and a millisecond; and the read's column scans copy one version of
/// each node they pass, not the stamped node's history.
#[test]
fn a_projection_of_a_node_stamped_twenty_thousand_times_costs_what_another_nodes_does() {
    let dir = TmpDir::new();
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run_stmt(&g, &parse_any("CREATE INDEX l_k FOR (n:L) ON (n.k)").expect("parse"), BTreeMap::new())
        .expect("an index");
    write(
        &g,
        "UNWIND range(1, $n) AS i CREATE (:L {k: 'n' + toString(i), p: 'v' + toString(i), stamp: 0})",
        params(&[("n", Value::Int(NODES))]),
    );
    let cache = store.into_paged(dir.path(), 256 << 20).expect("into_paged");
    for t in 1..=STAMPS {
        write(&g, "MATCH (n:L {k: 'n1'}) SET n.stamp = $t", params(&[("t", Value::Int(t))]));
    }
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(store.tail_versions(), 0, "the premise: the stamps sealed");
    assert_eq!(store.resident_segment_count(), 0, "the premise: and paged");

    assert_eq!(project(&g, "n1"), vec![vec![Value::Str("v1".into())]], "the stamped node's value");
    assert_eq!(project(&g, "n2"), vec![vec![Value::Str("v2".into())]], "an untouched node's value");
    let untouched = median_us(&g, "n2");
    let stamped = median_us(&g, "n1");
    let (_, trace) = engram_observe::with_trace(|| project(&g, "n1"));
    let counters: BTreeMap<&str, u64> = trace.counters().iter().map(|(k, v)| (k.as_str(), *v)).collect();
    assert!(
        stamped <= 4 * untouched + 1_000,
        "the stamped node's projection took {stamped} us, an untouched node's {untouched} us; its read counted \
         {counters:?}"
    );
    let scans = counters.get("store.column scans").copied().unwrap_or(0);
    let copied = counters.get("store.span versions copied").copied().unwrap_or(0);
    assert!(scans > 0, "the premise: the projection reads the label's span as a column; it counted {counters:?}");
    assert!(
        copied <= 2 * scans * NODES as u64,
        "{scans} column scan(s) of a label of {NODES} nodes copied {copied} versions: more than one a node a source"
    );
}
