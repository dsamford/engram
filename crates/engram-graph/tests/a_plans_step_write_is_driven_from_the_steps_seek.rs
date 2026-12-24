//! A writing MATCH is driven from its index-servable end, as a read is.
//!
//! An application's step write, `MATCH (p:Crocus)-[:SHADES]->
//! (s:Holly {id: $stepId}) SET p.updatedAt = $now`, ran 6.4 to 9.5 s on
//! A loaded server, all of it in execute (216,642 plans, 525,714 steps, Holly(id)
//! declared and online). A read of the same pattern is turned round by the
//! streaming matcher (`reverse_to_selective_end`) and seeks the step; a
//! writing MATCH binds its rows through the materialising matcher, which
//! turned a path round only for a bound end, so the write walked every plan
//! and tested each one's steps against the one the index names. Before the
//! fix this corpus's write walked all 2,000 plans' ids and materialised each.
//!
//! The steps outnumber the plans, as on a loaded server, so the larger-label guard's
//! probe is what lets the walk turn round. Each answer is checked against the
//! same statement with the selective anchor off, which keeps the written
//! direction and walks the plans: the control that shows the counters tell
//! the two plans apart.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PLANS: i64 = 2_000;
const STEPS_EACH: i64 = 3;

const TURNED: &str = "interp.materialising path driven from its index-servable end";
const WALKED: &str = "graph.label member ids walked";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

/// 2,000 plans, each with three steps; Holly(id) and two of the plan's
/// keys declared, as an application declares them.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX holly_id IF NOT EXISTS FOR (s:Holly) ON (s.id)");
    ddl(&g, "CREATE INDEX crocus_id IF NOT EXISTS FOR (p:Crocus) ON (p.id)");
    ddl(&g, "CREATE INDEX crocus_user IF NOT EXISTS FOR (p:Crocus) ON (p.userId)");
    for i in 0..PLANS {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Str(format!("plan-{i}")));
        m.insert("userId".to_string(), Value::Str(format!("user-{}", i % 50)));
        let p = g.create_node(&["Crocus".into()], &m).expect("plan");
        for k in 0..STEPS_EACH {
            let mut s = BTreeMap::new();
            s.insert("id".to_string(), Value::Str(format!("step-{i}-{k}")));
            let s = g.create_node(&["Holly".into()], &s).expect("step");
            g.create_rel(p, "SHADES", s, &BTreeMap::new()).expect("has step");
        }
    }
    // A read that builds the step index, as an application's reads have by the
    // time a write comes.
    traced(&g, "MATCH (s:Holly {id: 'step-0-0'}) RETURN count(s)");
    g
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let mut params = BTreeMap::new();
    params.insert("stepId".to_string(), Value::Str("step-777-1".to_string()));
    params.insert("now".to_string(), Value::Int(42));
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

/// The plans whose `updatedAt` a write set, by id.
fn updated(g: &Graph) -> Vec<Vec<Value>> {
    let (mut r, _) = traced(
        g,
        "MATCH (p:Crocus) WHERE p.updatedAt IS NOT NULL RETURN p.id, p.updatedAt",
    );
    r.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    r
}

#[test]
fn the_step_write_seeks_the_step_and_walks_back_one_edge() {
    let write = "MATCH (p:Crocus)-[:SHADES]->(s:Holly {id: $stepId}) SET p.updatedAt = $now";
    let want = vec![vec![Value::Str("plan-777".into()), Value::Int(42)]];

    let g = corpus();
    let (rows, c) = traced(&g, write);
    assert!(rows.is_empty(), "a write with no RETURN returns no rows: {rows:?}");
    assert_eq!(count_of(&c, TURNED), 1, "the write's path was not driven from the step's seek: {c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "the write walked the plans' ids: {c:#?}");
    assert_eq!(updated(&g), want);

    // The control: the written direction walks every plan.
    let oracle = corpus();
    oracle.set_selective_anchor(false);
    let (_, c) = traced(&oracle, write);
    oracle.set_selective_anchor(true);
    assert_eq!(count_of(&c, TURNED), 0);
    assert_eq!(count_of(&c, WALKED), PLANS as u64, "the control did not walk the plans: {c:#?}");
    assert_eq!(updated(&oracle), want, "the two directions set different plans");
}

#[test]
fn the_step_write_with_a_return_answers_as_the_written_direction_does() {
    let write = "MATCH (p:Crocus)-[:SHADES]->(s:Holly {id: $stepId}) \
                 SET p.updatedAt = $now RETURN p.id, s.id";
    let g = corpus();
    let (rows, c) = traced(&g, write);
    assert_eq!(count_of(&c, TURNED), 1, "{c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");

    let oracle = corpus();
    oracle.set_selective_anchor(false);
    let (want, _) = traced(&oracle, write);
    oracle.set_selective_anchor(true);
    assert_eq!(rows, want);
    assert_eq!(rows, vec![vec![Value::Str("plan-777".into()), Value::Str("step-777-1".into())]]);
}

/// A step the same statement created is found by the turned walk: the
/// committed index cannot know it, and the probe takes the transaction's own
/// writes as candidates.
#[test]
fn a_step_created_earlier_in_the_statement_is_found_from_its_seek() {
    let write = "CREATE (n:Crocus {id: 'plan-new'})-[:SHADES]->(:Holly {id: 'step-new'}) \
                 WITH n \
                 MATCH (p:Crocus)-[:SHADES]->(s:Holly {id: 'step-new'}) \
                 SET p.updatedAt = 7 RETURN p.id, s.id";
    let g = corpus();
    let (rows, c) = traced(&g, write);
    assert_eq!(count_of(&c, TURNED), 1, "{c:#?}");
    assert_eq!(rows, vec![vec![Value::Str("plan-new".into()), Value::Str("step-new".into())]]);
    assert_eq!(updated(&g), vec![vec![Value::Str("plan-new".into()), Value::Int(7)]]);
}

/// A MERGE keeps its written order: its absence is the data flow.
#[test]
fn a_merge_of_the_pattern_keeps_its_written_direction() {
    let merge = "MATCH (p:Crocus {id: 'plan-5'}) \
                 MERGE (p)-[:SHADES]->(s:Holly {id: 'step-5-0'}) RETURN s.id";
    let g = corpus();
    let (rows, c) = traced(&g, merge);
    assert_eq!(count_of(&c, TURNED), 0, "{c:#?}");
    assert_eq!(rows, vec![vec![Value::Str("step-5-0".into())]]);
    let (n, _) = traced(&g, "MATCH (s:Holly {id: 'step-5-0'}) RETURN count(s)");
    assert_eq!(n, vec![vec![Value::Int(1)]], "the MERGE created a step it matched");
}
