//! A MERGE over a small label with no declared index walks the label; it
//! does not build the partition's index of its key.
//!
//! An undeclared key's index is the partition's, built on its first probe
//! from every node record. The streaming matcher's seed asks it only past the
//! seek's label floor; the materialising matcher's — the one MERGE, a writing
//! MATCH and a pattern comprehension bind through — asked it for any label.
//! An application's boot runs `MERGE (t:Oxlip {role: $role})
//! ON CREATE SET …` once per seed role, over three nodes, and on a loaded server,
//! right after a compaction's swap with the block cache cold, one took 93 s
//! of execute and wrote nothing: the partition's `role` index, built from
//! the whole store for a label of three.
//!
//! The control is a label past the floor, whose MERGE still asks the
//! partition's index: the counter that stays at zero here is the one that
//! moves there.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.range index builds";
const LEFT: &str = "interp.seed undeclared probe left for a label under the seek's floor";

/// Three templates, 4,000 users carrying a `role` too (what a partition-wide
/// `role` index would read), and 600 groups (past the seek's floor of 512)
/// each with a `role`.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for r in ["admin", "member", "viewer"] {
        let mut m = BTreeMap::new();
        m.insert("role".to_string(), Value::Str(r.into()));
        g.create_node(&["Oxlip".into()], &m).expect("template");
    }
    for i in 0..4_000i64 {
        let mut m = BTreeMap::new();
        m.insert("role".to_string(), Value::Str(format!("role-{}", i % 7)));
        g.create_node(&["User".into()], &m).expect("user");
    }
    for i in 0..600i64 {
        let mut m = BTreeMap::new();
        m.insert("role".to_string(), Value::Str(format!("group-{i}")));
        g.create_node(&["Group".into()], &m).expect("group");
    }
    g
}

fn traced(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, params.clone())
            .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn one(key: &str, v: Value) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert(key.to_string(), v);
    p
}

#[test]
fn the_seed_templates_merge_walks_its_three_nodes_and_builds_nothing() {
    let g = corpus();
    let merge = "MERGE (t:Oxlip {role: $role}) ON CREATE SET t.order = 1 RETURN t.role, t.order";

    // A template that is there: matched, nothing set, no index built.
    let (rows, c) = traced(&g, merge, &one("role", Value::Str("admin".into())));
    assert_eq!(rows, vec![vec![Value::Str("admin".into()), Value::Null]]);
    assert_eq!(count_of(&c, BUILT), 0, "the MERGE built an index for a label of three: {c:#?}");
    assert_eq!(count_of(&c, LEFT), 1, "{c:#?}");

    // One that is not: created once, then matched.
    let (rows, c) = traced(&g, merge, &one("role", Value::Str("owner".into())));
    assert_eq!(rows, vec![vec![Value::Str("owner".into()), Value::Int(1)]]);
    assert_eq!(count_of(&c, BUILT), 0, "{c:#?}");
    let (rows, _) = traced(&g, merge, &one("role", Value::Str("owner".into())));
    assert_eq!(rows, vec![vec![Value::Str("owner".into()), Value::Int(1)]]);
    let (n, _) = traced(&g, "MATCH (t:Oxlip) RETURN count(t)", &BTreeMap::new());
    assert_eq!(n, vec![vec![Value::Int(4)]], "a MERGE created a duplicate");
}

#[test]
fn a_merge_over_a_label_past_the_floor_still_asks_the_partitions_index() {
    let g = corpus();
    let merge = "MERGE (x:Group {role: $role}) RETURN x.role";
    let (rows, c) = traced(&g, merge, &one("role", Value::Str("group-17".into())));
    assert_eq!(rows, vec![vec![Value::Str("group-17".into())]]);
    assert_eq!(count_of(&c, LEFT), 0, "{c:#?}");
    assert!(count_of(&c, BUILT) >= 1, "the control built no index, so the counter shows nothing: {c:#?}");
    let (n, _) = traced(&g, "MATCH (x:Group) RETURN count(x)", &BTreeMap::new());
    assert_eq!(n, vec![vec![Value::Int(600)]]);
}

/// A writing MATCH whose far end is a small label with an undeclared key
/// keeps its written direction rather than build the partition's index to
/// ask whether it may turn round: 100 panels against 300 audiences, both
/// under the floor, the far end the larger, so turning round would first
/// ask the far end's seek (`end_seek_answers_within`, its cap a 64th of the
/// panels).
#[test]
fn a_writing_match_toward_a_small_labels_undeclared_key_builds_nothing() {
    let g = corpus();
    let mut audiences = Vec::new();
    for i in 0..300i64 {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), Value::Str(format!("audience-{i}")));
        audiences.push(g.create_node(&["Audience".into()], &m).expect("audience"));
    }
    for i in 0..100usize {
        let mut m = BTreeMap::new();
        m.insert("k".to_string(), Value::Int(i as i64));
        let p = g.create_node(&["Panel".into()], &m).expect("panel");
        g.create_rel(p, "SHOWN_TO", audiences[i % 50], &BTreeMap::new()).expect("shown to");
    }
    let write = "MATCH (p:Panel)-[:SHOWN_TO]->(a:Audience {name: $name}) SET p.seen = true RETURN count(p)";
    let (rows, c) = traced(&g, write, &one("name", Value::Str("audience-7".into())));
    assert_eq!(rows, vec![vec![Value::Int(2)]]);
    assert_eq!(count_of(&c, BUILT), 0, "the write built the partition's index to choose a direction: {c:#?}");
}
