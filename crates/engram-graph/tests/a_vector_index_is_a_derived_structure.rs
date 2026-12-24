#![allow(non_snake_case)]
// Real threads: the concurrency test below needs a writer and readers at once.
#![allow(clippy::disallowed_methods)]
//! The vector index as a DERIVED STRUCTURE (the remediation plan's D3): a
//! published snapshot per index, caught up in O(delta) from the embedding
//! property's and the label's change logs, folded past a threshold, and
//! rebuilt only when a log can no longer cover it.
//!
//! `ann.rs` holds the arm, recall and determinism rules the index has always
//! had; this file holds what the rewrite promises beyond them:
//!
//! * a caught-up index answers exactly as a fresh build of the same data;
//! * a write that does not change the index (another property, the same
//!   embedding again, another label's node) is not a change and costs no
//!   rebuild — the old write hook re-queued the vector on ANY write to a
//!   labelled node;
//! * membership moves (a node gaining or losing the label) are caught up;
//! * pending changes are folded past a threshold, without changing an answer;
//! * the per-vector memory stays within the plan's budget;
//! * concurrent readers never see a torn answer while a writer runs;
//! * a transaction's index search answers from committed vectors;
//! * a dropped and recreated index is never answered from the old one.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, VectorArm, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded_vec(seed: u64, dim: usize) -> Vec<f64> {
    (0..dim)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(31).wrapping_add(i as u64));
            ((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().copied().map(Value::Float).collect::<Vec<_>>().into())
}

fn node(g: &Graph, label: &str, i: i64, e: &[f64]) -> u64 {
    let mut p = BTreeMap::new();
    p.insert("i".to_string(), Value::Int(i));
    p.insert("e".to_string(), list(e));
    g.create_node(&[label.to_string()], &p).expect("node")
}

/// `(i, score bits)` of each hit.
fn hits(g: &Graph, index: &str, k: usize, q: &[f64]) -> Vec<(i64, u64)> {
    g.vector_query(index, k, q)
        .expect("query")
        .0
        .iter()
        .map(|(n, s)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => (*i, s.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_caught_up_index_answers_exactly_as_a_fresh_build() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX kept FOR (v:V) ON v.e");
    let dim = 6;
    let mut ids = Vec::new();
    for i in 0..120 {
        ids.push(node(&g, "V", i, &seeded_vec(i as u64, dim)));
    }
    let q = seeded_vec(9_001, dim);
    let _ = hits(&g, "kept", 10, &q); // the index is built here
    // A stream of changes, each followed by a query, so every one is caught
    // up rather than rebuilt: inserts, re-embeddings, deletes, and label moves.
    for step in 0..60u64 {
        match step % 5 {
            0 => {
                ids.push(node(&g, "V", 1_000 + step as i64, &seeded_vec(50_000 + step, dim)));
            }
            1 => {
                let id = ids[(splitmix(step) % ids.len() as u64) as usize];
                g.set_prop(true, id, "e", &list(&seeded_vec(70_000 + step, dim)))
                    .expect("re-embed");
            }
            2 => {
                let id = ids.remove((splitmix(step) % ids.len() as u64) as usize);
                g.delete_node(id, true).expect("delete");
            }
            3 => {
                let id = ids[(splitmix(step) % ids.len() as u64) as usize];
                g.remove_labels(id, &["V".to_string()]).expect("leave");
            }
            _ => {
                let id = ids[(splitmix(step) % ids.len() as u64) as usize];
                g.add_labels(id, &["V".to_string()]).expect("join");
            }
        }
        let _ = hits(&g, "kept", 10, &q);
    }
    let (_, t) = engram_observe::with_trace(|| hits(&g, "kept", 10, &q));
    assert!(
        t.counters().get("graph.vector exact index cached").is_none(),
        "the maintained index was not rebuilt: {:?}",
        t.counters()
    );
    // A second index over the same label and property is built fresh.
    run(&g, "CREATE VECTOR INDEX fresh FOR (v:V) ON v.e");
    for seed in 0..25u64 {
        let q = seeded_vec(100_000 + seed, dim);
        assert_eq!(
            hits(&g, "kept", 15, &q),
            hits(&g, "fresh", 15, &q),
            "query {seed}: the caught-up index and a fresh build disagree"
        );
    }
}

#[test]
fn a_write_to_another_property_is_not_a_change() {
    // The old write hook re-queued a node's vector on ANY write to a node
    // carrying the label: `SET n.hits = n.hits + 1` cost a re-embedding.
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    let a = node(&g, "V", 1, &[1.0, 0.0]);
    let q = [1.0, 0.0];
    let _ = hits(&g, "vi", 5, &q);
    g.set_prop(true, a, "hits", &Value::Int(7)).expect("unrelated write");
    let (_, t) = engram_observe::with_trace(|| hits(&g, "vi", 5, &q));
    for c in [
        "graph.vector index incrementally maintained",
        "graph.vector exact index cached",
        "graph.vector ann index builds",
    ] {
        assert_eq!(t.counters().get(c), None, "{c}: {:?}", t.counters());
    }
}

#[test]
fn the_same_embedding_written_again_is_not_a_change() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    let a = node(&g, "V", 1, &[0.6, 0.8]);
    let q = [1.0, 0.0];
    let _ = hits(&g, "vi", 5, &q);
    g.set_prop(true, a, "e", &list(&[0.6, 0.8])).expect("same again");
    let (_, t) = engram_observe::with_trace(|| hits(&g, "vi", 5, &q));
    assert_eq!(
        t.counters().get("graph.vector index incrementally maintained"),
        None,
        "{:?}",
        t.counters()
    );
    assert!(t.counters().get("graph.vector index still current").is_some());
    assert_eq!(g.vector_index_stats("vi")[0].pending, 0);
}

#[test]
fn a_node_that_gains_the_label_is_found_and_one_that_loses_it_is_not() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    node(&g, "V", 1, &[0.0, 1.0]);
    let outsider = node(&g, "W", 2, &[1.0, 0.0]);
    let q = [1.0, 0.0];
    assert_eq!(hits(&g, "vi", 5, &q).iter().map(|h| h.0).collect::<Vec<_>>(), [1]);
    g.add_labels(outsider, &["V".to_string()]).expect("join");
    let (found, t) = engram_observe::with_trace(|| hits(&g, "vi", 5, &q));
    assert_eq!(found[0].0, 2, "the joiner is the best match");
    assert!(t.counters().get("graph.vector index incrementally maintained").is_some());
    assert!(t.counters().get("graph.vector exact index cached").is_none());
    g.remove_labels(outsider, &["V".to_string()]).expect("leave");
    assert_eq!(hits(&g, "vi", 5, &q).iter().map(|h| h.0).collect::<Vec<_>>(), [1]);
}

#[test]
fn pending_changes_are_folded_past_the_threshold_without_changing_the_answer() {
    let g = graph();
    // The exact arm for both indexes, so the comparison below may demand
    // identical answers: two HNSWs over one content are seeded by name.
    g.set_vector_exact_max(100_000);
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    node(&g, "V", 0, &[1.0, 0.0]);
    let q = [0.3, 0.7];
    let _ = hits(&g, "vi", 5, &q);
    // Past the fold minimum: 4,096 changes over a base of one.
    for i in 1..=4_200 {
        node(&g, "V", i, &seeded_vec(i as u64, 2));
    }
    run(&g, "CREATE VECTOR INDEX fresh FOR (v:V) ON v.e");
    let want = hits(&g, "fresh", 20, &q);
    let (got, t) = engram_observe::with_trace(|| hits(&g, "vi", 20, &q));
    assert!(
        t.counters().get("graph.vector index folded").is_some(),
        "{:?}",
        t.counters()
    );
    assert_eq!(got, want);
    let stats = g.vector_index_stats("vi");
    assert_eq!(stats[0].pending, 0, "folded into the base");
    assert_eq!(stats[0].live, 4_201);
}

#[test]
fn the_link_overhead_per_vector_fits_the_1024_dimension_budget() {
    // The plan's budget is 6 KB per vector at 1024 dimensions (about 21 KB
    // before). Vectors are f32, 4 KB at 1024-d, plus an 8-byte id, which
    // leaves 2,040 bytes for the graph. The links do not depend on the
    // dimension, so they are measured here at a size a debug build can build.
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    let dim = 16;
    let n = 1_500;
    for i in 0..n {
        node(&g, "V", i as i64, &seeded_vec(i as u64, dim));
    }
    g.set_vector_exact_max(10);
    let (_, plan) = g.vector_query("vi", 10, &seeded_vec(1, dim)).expect("build");
    assert!(matches!(plan.arm, VectorArm::Ann { rebuilt: true }));
    let s = &g.vector_index_stats("vi")[0];
    assert!(s.has_ann);
    let links_per_vector = (s.bytes - s.live * (dim * 4 + 8)) / s.live;
    let at_1024 = 1024 * 4 + 8 + links_per_vector;
    assert!(
        at_1024 <= 6 * 1024,
        "{links_per_vector} B of links per vector makes {at_1024} B at 1024-d"
    );
}

#[test]
fn readers_never_see_a_torn_answer_while_a_writer_runs() {
    let g = Arc::new(graph());
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    for i in 0..200 {
        node(&g, "V", i, &seeded_vec(i as u64, 8));
    }
    g.set_vector_exact_max(50);
    let q = seeded_vec(4_242, 8);
    let writer = {
        let g = Arc::clone(&g);
        let q = q.clone();
        std::thread::spawn(move || {
            for i in 0..300u64 {
                node(&g, "V", 10_000 + i as i64, &seeded_vec(20_000 + i, 8));
                if i % 3 == 0 {
                    node(&g, "V", 20_000 + i as i64, &q); // an exact match
                }
            }
        })
    };
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let g = Arc::clone(&g);
            let q = q.clone();
            std::thread::spawn(move || {
                for _ in 0..60 {
                    let (rows, _) = g.vector_query("vi", 10, &q).expect("query");
                    let scores: Vec<f64> = rows.iter().map(|r| r.1).collect();
                    assert!(scores.iter().all(|s| s.is_finite() && (0.0..=1.0).contains(s)));
                    assert!(scores.windows(2).all(|w| w[0] >= w[1]), "ranked: {scores:?}");
                    assert!(rows.len() <= 10);
                }
            })
        })
        .collect();
    writer.join().expect("writer");
    for r in readers {
        r.join().expect("reader");
    }
    // Once the writer is done, every exact match is found at the top.
    let top = hits(&g, "vi", 10, &q);
    assert_eq!(top.len(), 10);
    assert!(top.iter().all(|(i, _)| *i >= 20_000), "{top:?}");
}

#[test]
fn a_transactions_index_search_answers_from_committed_vectors() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    node(&g, "V", 1, &[0.0, 1.0]);
    let q = [1.0, 0.0];
    let txn = g.open_txn();
    let (txn, inside) = g.with_txn(txn, || {
        node(&g, "V", 2, &[1.0, 0.0]); // buffered, an exact match
        hits(&g, "vi", 5, &q)
    });
    assert_eq!(
        inside.iter().map(|h| h.0).collect::<Vec<_>>(),
        [1],
        "Neo4j's rule: an index search does not see the transaction's own writes"
    );
    g.commit_owned(txn).expect("commit");
    assert_eq!(hits(&g, "vi", 5, &q)[0].0, 2, "found once committed");
}

#[test]
fn a_rolled_back_embedding_never_reaches_the_index() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    node(&g, "V", 1, &[0.0, 1.0]);
    let q = [1.0, 0.0];
    let _ = hits(&g, "vi", 5, &q);
    let txn = g.open_txn();
    let (txn, _) = g.with_txn(txn, || node(&g, "V", 2, &[1.0, 0.0]));
    g.rollback_owned(txn);
    assert_eq!(hits(&g, "vi", 5, &q).iter().map(|h| h.0).collect::<Vec<_>>(), [1]);
}

#[test]
fn a_recreated_index_is_never_answered_from_the_old_one() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (a:A) ON a.e");
    node(&g, "A", 1, &[1.0, 0.0]);
    node(&g, "B", 2, &[1.0, 0.0]);
    let q = [1.0, 0.0];
    assert_eq!(hits(&g, "vi", 5, &q).iter().map(|h| h.0).collect::<Vec<_>>(), [1]);
    run(&g, "DROP INDEX vi");
    run(&g, "CREATE VECTOR INDEX vi FOR (b:B) ON b.e");
    assert_eq!(hits(&g, "vi", 5, &q).iter().map(|h| h.0).collect::<Vec<_>>(), [2]);
}

#[test]
fn the_maintenance_pass_catches_the_index_up_so_the_reader_does_not() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
    node(&g, "V", 1, &[0.0, 1.0]);
    let q = [1.0, 0.0];
    let _ = hits(&g, "vi", 5, &q);
    for i in 2..12 {
        node(&g, "V", i, &[1.0, i as f64 / 100.0]);
    }
    let report = g.refresh_stale_derived();
    assert_eq!(report.vectors_maintained, 1, "{}", report.describe());
    assert!(report.any());
    let (got, t) = engram_observe::with_trace(|| hits(&g, "vi", 5, &q));
    assert_eq!(
        t.counters().get("graph.vector index incrementally maintained"),
        None,
        "the reader found the index already current: {:?}",
        t.counters()
    );
    assert_eq!(got[0].0, 2, "and it holds the new rows");
    // Nothing new: the next pass has nothing to do.
    assert_eq!(g.refresh_stale_derived().vectors_maintained, 0);
}

#[test]
fn two_graphs_over_the_same_content_answer_identically_on_the_ann_arm() {
    let build = || {
        let g = graph();
        run(&g, "CREATE VECTOR INDEX vi FOR (v:V) ON v.e");
        for i in 0..400 {
            node(&g, "V", i, &seeded_vec(i as u64, 12));
        }
        g.set_vector_exact_max(20);
        g
    };
    let (a, b) = (build(), build());
    for seed in 0..10u64 {
        let q = seeded_vec(55_000 + seed, 12);
        assert_eq!(hits(&a, "vi", 10, &q), hits(&b, "vi", 10, &q));
    }
}

/// A refresh pass's work on vector indexes is metered against the share the
/// server hands it (`RefreshShare`), as its membership and adjacency work
/// is: a rebuild or a fold of a vector index takes one of the share's
/// rebuilds, and one with none left is put off to the next pass. Unmetered,
/// a tenant whose graphs' vector indexes were all behind rebuilt every one
/// of them in one pass, and past the server's maintenance threads another
/// tenant's pass waited behind them all.
#[test]
fn a_refresh_pass_rebuilds_no_more_vector_indexes_than_its_share_allows() {
    let g = graph();
    for (i, label) in ["A", "B", "C"].iter().enumerate() {
        run(&g, &format!("CREATE VECTOR INDEX v{label} FOR (n:{label}) ON n.e"));
        for k in 0..4 {
            node(&g, label, (i * 10 + k) as i64, &seeded_vec((i * 10 + k) as u64, 8));
        }
        let _ = hits(&g, &format!("v{label}"), 2, &seeded_vec(99, 8));
    }
    // Everything current; then a population past the exact arm's ceiling,
    // so every index wants its ANN graph built: a fold each.
    let _ = g.refresh_stale_derived();
    g.set_vector_exact_max(1);
    let share = engram_graph::RefreshShare {
        rows: 0,
        rebuilds: 1,
        catch_up_entries: usize::MAX,
    };
    let per_pass: Vec<usize> = (0..4)
        .map(|_| g.refresh_stale_derived_shared(share, &|| 0).vectors_maintained)
        .collect();
    assert_eq!(
        per_pass,
        vec![1, 1, 1, 0],
        "a pass with one rebuild to spend rebuilt or folded more than one vector index, or put one off for good"
    );
}
