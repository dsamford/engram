//! A WRITING statement's MATCH is seeded by its `WHERE n.k = <value>` on a
//! declared key, as a read is (ledger L-2210).
//!
//! An application's exposure retraction, `MATCH (a:Garnet) WHERE
//! a.acornTone = $runId CALL {WITH a MATCH (a)-[v:OVERLOOKS]->(:Cowslip)
//! WHERE … DELETE v RETURN count(v) AS retracted} IN TRANSACTIONS OF 10 ROWS
//! RETURN sum(retracted)`, ran 7 to 24 s of execute on a loaded server, every slow
//! write of the 2 h reading, with Garnet(acornTone) declared and online.
//! A read of the same MATCH seeks the index; a writing statement binds its
//! rows through the per-row matcher, whose seed read only the inline map, so
//! the write walked and materialised all 361,435 K8sAssets. Written
//! `{acornTone: $runId}`, the same write sought the index.
//!
//! The matcher now carries such an equality into the node's map for the
//! match. The answers are held to the same write on a graph with no index,
//! which walks the label and applies the WHERE's `=`, and to the answer Cypher
//! gives: 1 equals 1.0, a null matches nothing, a list compares whole, NaN
//! equals nothing, a string never equals a number.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CARRIED: &str = "interp.matcher carried a WHERE equality into its pattern map";
const WALKED: &str = "graph.label member ids walked";
const DECLARED: &str = "interp.seed answered by a declared index";
const TURNED: &str = "interp.materialising path driven from its index-servable end";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn traced(
    g: &Graph,
    src: &str,
    params: &BTreeMap<String, Value>,
) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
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

fn param(k: &str, v: Value) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert(k.to_string(), v);
    p
}

fn props(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

// ── the retraction ─────────────────────────────────────────────────────

const ASSETS: i64 = 2_000;
const IN_RUN: i64 = 20;
const CVES: i64 = 30;

/// 2,000 assets, the first 20 of run r1; every asset holds three edges from
/// an older projection and the run's assets one more from r1 itself, which
/// the retraction keeps. Garnet(acornTone) declared when `indexed`.
fn exposure(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        ddl(&g, "CREATE INDEX garnet_exposure_run IF NOT EXISTS FOR (a:Garnet) ON (a.acornTone)");
    }
    let cves: Vec<u64> = (0..CVES)
        .map(|k| g.create_node(&["Cowslip".into()], &props(&[("k", Value::Int(k))])).expect("cve"))
        .collect();
    for i in 0..ASSETS {
        let run = if i < IN_RUN { "r1" } else { "old" };
        let a = g
            .create_node(
                &["Garnet".into()],
                &props(&[("i", Value::Int(i)), ("acornTone", Value::Str(run.into()))]),
            )
            .expect("asset");
        for j in 0..3 {
            let c = cves[((i + j * 7) % CVES) as usize];
            g.create_rel(a, "OVERLOOKS", c, &props(&[("acornBloom", Value::Str("old".into()))]))
                .expect("edge");
        }
        if i < IN_RUN {
            let c = cves[(i % CVES) as usize];
            g.create_rel(a, "OVERLOOKS", c, &props(&[("acornBloom", Value::Str("r1".into()))]))
                .expect("edge");
        }
    }
    // A read that builds the index, as an application's reads have by the time
    // the retraction comes.
    traced(&g, "MATCH (a:Garnet {acornTone: 'none'}) RETURN count(a)", &BTreeMap::new());
    g
}

const RETRACTION: &str = "MATCH (a:Garnet) WHERE a.acornTone = $runId \
    CALL {WITH a MATCH (a)-[v:OVERLOOKS]->(:Cowslip) \
    WHERE v.acornBloom IS NULL OR v.acornBloom <> $runId DELETE v RETURN count(v) AS retracted} \
    IN TRANSACTIONS OF 10 ROWS RETURN sum(retracted) AS r";

fn edges_left(g: &Graph) -> Vec<Vec<Value>> {
    traced(
        g,
        "MATCH (a:Garnet)-[v:OVERLOOKS]->(:Cowslip) \
         RETURN a.acornTone AS run, v.acornBloom AS projection, count(v) AS n ORDER BY run, projection",
        &BTreeMap::new(),
    )
    .0
}

#[test]
fn the_exposure_retraction_seeks_its_run_instead_of_walking_the_label() {
    let p = param("runId", Value::Str("r1".into()));
    let g = exposure(true);
    let (rows, c) = traced(&g, RETRACTION, &p);
    assert_eq!(rows, vec![vec![Value::Int(IN_RUN * 3)]]);
    assert_eq!(count_of(&c, CARRIED), 1, "the run's equality was not carried: {c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "the retraction walked the assets: {c:#?}");
    assert!(count_of(&c, DECLARED) >= 1, "no declared seek answered the start: {c:#?}");
    let full = count_of(&c, "graph.nodes materialised in full");
    assert!(full <= 4 * IN_RUN as u64, "{full} nodes materialised in full for {IN_RUN} assets: {c:#?}");

    // The control: no index, the label walked, the same edges deleted.
    let oracle = exposure(false);
    let (want, c) = traced(&oracle, RETRACTION, &p);
    assert_eq!(count_of(&c, CARRIED), 0);
    assert_eq!(count_of(&c, WALKED), ASSETS as u64, "the control did not walk the assets: {c:#?}");
    assert_eq!(rows, want);
    assert_eq!(edges_left(&g), edges_left(&oracle));
    assert_eq!(
        edges_left(&g),
        vec![
            vec![Value::Str("old".into()), Value::Str("old".into()), Value::Int((ASSETS - IN_RUN) * 3)],
            vec![Value::Str("r1".into()), Value::Str("r1".into()), Value::Int(IN_RUN)],
        ]
    );
}

// ── a hop's far end ────────────────────────────────────────────────────

const PLANS: i64 = 500;

fn plans(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        ddl(&g, "CREATE INDEX holly_id IF NOT EXISTS FOR (s:Holly) ON (s.id)");
    }
    for i in 0..PLANS {
        let p = g
            .create_node(&["Crocus".into()], &props(&[("id", Value::Str(format!("plan-{i}")))]))
            .expect("plan");
        for k in 0..3 {
            let s = g
                .create_node(&["Holly".into()], &props(&[("id", Value::Str(format!("step-{i}-{k}")))]))
                .expect("step");
            g.create_rel(p, "SHADES", s, &BTreeMap::new()).expect("has step");
        }
    }
    traced(&g, "MATCH (s:Holly {id: 'step-0-0'}) RETURN count(s)", &BTreeMap::new());
    g
}

#[test]
fn a_hop_ends_equality_drives_the_write_from_its_seek() {
    let write = "MATCH (p:Crocus)-[:SHADES]->(s:Holly) WHERE s.id = $stepId \
                 SET p.updatedAt = 42 RETURN p.id, s.id";
    let p = param("stepId", Value::Str("step-377-1".into()));
    let g = plans(true);
    let (rows, c) = traced(&g, write, &p);
    assert_eq!(rows, vec![vec![Value::Str("plan-377".into()), Value::Str("step-377-1".into())]]);
    assert_eq!(count_of(&c, CARRIED), 1, "{c:#?}");
    assert_eq!(count_of(&c, TURNED), 1, "the write was not driven from the step's seek: {c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "the write walked the plans: {c:#?}");

    let oracle = plans(false);
    let (want, c) = traced(&oracle, write, &p);
    assert_eq!(count_of(&c, CARRIED), 0);
    assert_eq!(count_of(&c, WALKED), PLANS as u64, "{c:#?}");
    assert_eq!(rows, want);
}

// ── `=` parity ─────────────────────────────────────────────────────────

/// One node a value, tagged; L(k) declared when `indexed`.
fn values(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        ddl(&g, "CREATE INDEX l_k IF NOT EXISTS FOR (a:L) ON (a.k)");
    }
    traced(
        &g,
        "CREATE (:L {tag: 'int1', k: 1}), (:L {tag: 'float1', k: 1.0}), (:L {tag: 'str1', k: '1'}), \
         (:L {tag: 'list', k: [1, 2]}), (:L {tag: 'nan', k: 0.0 / 0.0}), (:L {tag: 'two', k: 2}), \
         (:L {tag: 'none'}), (:Anchor {name: 'x', n: 2})",
        &BTreeMap::new(),
    );
    // Padding past the seek's 512-node floor, so a walk and a seek are told
    // apart.
    traced(&g, "UNWIND range(1, 600) AS i CREATE (:L {tag: 'pad', k: 1000 + i})", &BTreeMap::new());
    traced(&g, "MATCH (a:L {k: -1}) RETURN count(a)", &BTreeMap::new());
    g
}

fn tags(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.clone(),
            Value::Null => "null".to_string(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The write on the indexed graph and on the oracle: the same rows, the
/// carry taken (or not) as `carried` says, and the answer `want`.
fn parity(write: &str, p: &BTreeMap<String, Value>, carried: bool, want: &[&str]) {
    let g = values(true);
    let (rows, c) = traced(&g, write, p);
    let oracle = values(false);
    let (oracle_rows, oc) = traced(&oracle, write, p);
    assert_eq!(count_of(&oc, CARRIED), 0, "the oracle carried: `{write}` {p:?}");
    assert_eq!(rows, oracle_rows, "`{write}` with {p:?} answered apart from the WHERE");
    assert_eq!(tags(&rows), want, "`{write}` with {p:?}");
    assert_eq!(count_of(&c, CARRIED), u64::from(carried), "`{write}` with {p:?}: {c:#?}");
}

const SET_K: &str = "MATCH (a:L) WHERE a.k = $v SET a.seen = true RETURN a.tag ORDER BY a.tag";

#[test]
fn a_carried_equality_answers_as_the_where_does() {
    let nan = Value::Float(f64::NAN);
    let cases: Vec<(Value, Vec<&str>)> = vec![
        (Value::Int(1), vec!["float1", "int1"]),
        (Value::Float(1.0), vec!["float1", "int1"]),
        (Value::Str("1".into()), vec!["str1"]),
        (Value::List(vec![Value::Int(1), Value::Int(2)].into()), vec!["list"]),
        (Value::List(vec![Value::Int(1)].into()), vec![]),
        (nan, vec![]),
        (Value::Null, vec![]),
        (Value::Int(2), vec!["two"]),
        (Value::Int(3), vec![]),
    ];
    for (v, want) in cases {
        let p = param("v", v);
        parity(SET_K, &p, true, &want);
        // The read lane answers the same equality from its own seek.
        let (read, _) = traced(&values(true), "MATCH (a:L) WHERE a.k = $v RETURN a.tag ORDER BY a.tag", &p);
        assert_eq!(tags(&read), want, "the read lane with {p:?}");
    }
}

#[test]
fn a_seekable_value_is_answered_by_the_declared_index_without_the_walk() {
    for v in [Value::Int(1), Value::Float(1.0), Value::Str("1".into()), Value::Int(3)] {
        let g = values(true);
        let (_, c) = traced(&g, SET_K, &param("v", v.clone()));
        assert_eq!(count_of(&c, WALKED), 0, "{v:?} walked the label: {c:#?}");
        assert_eq!(count_of(&c, DECLARED), 1, "{v:?}: {c:#?}");
    }
    // A null matches nothing, and nothing is read for it.
    let g = values(true);
    let (rows, c) = traced(&g, SET_K, &param("v", Value::Null));
    assert!(rows.is_empty());
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
}

#[test]
fn an_optional_match_keeps_its_row_when_the_carried_equality_matches_nothing() {
    let write = "MATCH (x:Anchor) OPTIONAL MATCH (a:L) WHERE a.k = $v \
                 SET x.looked = true RETURN a.tag";
    parity(write, &param("v", Value::Int(999)), true, &["null"]);
    parity(write, &param("v", Value::Int(2)), true, &["two"]);
}

#[test]
fn only_a_top_level_equality_on_a_value_that_reads_nothing_is_carried() {
    let v2 = param("v", Value::Int(2));
    // under OR, NOT and XOR
    parity(
        "MATCH (a:L) WHERE a.k = $v OR a.k = 1 SET a.seen = true RETURN a.tag ORDER BY a.tag",
        &v2,
        false,
        &["float1", "int1", "two"],
    );
    parity(
        "MATCH (a:L) WHERE NOT (a.k = $v) AND a.tag STARTS WITH 't' SET a.seen = true RETURN a.tag",
        &v2,
        false,
        &[],
    );
    parity(
        "MATCH (a:L) WHERE (a.k = $v) XOR (a.tag = 'int1') SET a.seen = true RETURN a.tag ORDER BY a.tag",
        &v2,
        false,
        &["int1", "two"],
    );
    // an IN, even of one value
    parity("MATCH (a:L) WHERE a.k IN [$v] SET a.seen = true RETURN a.tag", &v2, false, &["two"]);
    // a value that reads a variable
    parity(
        "MATCH (x:Anchor) MATCH (a:L) WHERE a.k = x.n SET a.seen = true RETURN a.tag",
        &BTreeMap::new(),
        false,
        &["two"],
    );
    // a value drawn anew
    parity(
        "MATCH (a:L) WHERE a.k = toInteger(rand() * 0) + 2 SET a.seen = true RETURN a.tag",
        &BTreeMap::new(),
        false,
        &["two"],
    );
    // an equality beside another conjunct
    parity(
        "MATCH (a:L) WHERE a.k = $v AND a.tag = 'two' SET a.seen = true RETURN a.tag",
        &v2,
        true,
        &["two"],
    );
    // a key the map names is left alone: the WHERE tests both
    parity("MATCH (a:L {k: 1}) WHERE a.k = $v SET a.seen = true RETURN a.tag", &v2, false, &[]);
    // and both sides of the `=` are read
    parity("MATCH (a:L) WHERE $v = a.k SET a.seen = true RETURN a.tag", &v2, true, &["two"]);
}

fn outcome(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).map(|r| r.rows).map_err(|e| e.to_string())
}

/// A value that does not evaluate is left to the WHERE: over a declared
/// label with no member nothing is tested and nothing fails, and over one
/// with members the WHERE fails as it always did.
#[test]
fn a_value_that_does_not_evaluate_is_left_to_the_where() {
    let empty = "MATCH (a:M) WHERE a.k = $missing SET a.seen = true RETURN count(a)";
    let full = "MATCH (a:L) WHERE a.k = $missing SET a.seen = true RETURN count(a)";
    let g = values(true);
    ddl(&g, "CREATE INDEX m_k IF NOT EXISTS FOR (a:M) ON (a.k)");
    let oracle = values(false);
    let none = BTreeMap::new();
    assert_eq!(outcome(&g, empty, &none), outcome(&oracle, empty, &none));
    assert_eq!(outcome(&g, full, &none), outcome(&oracle, full, &none));
}

/// Under the seek's floor of 512 nodes a read walks the label for such an
/// equality, and so does the write: one rule in either lane.
#[test]
fn a_label_under_the_seek_floor_is_walked_as_a_read_walks_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX s_k IF NOT EXISTS FOR (a:S) ON (a.k)");
    traced(&g, "UNWIND range(1, 100) AS i CREATE (:S {k: i})", &BTreeMap::new());
    traced(&g, "MATCH (a:S {k: -1}) RETURN count(a)", &BTreeMap::new());
    let (rows, c) = traced(&g, "MATCH (a:S) WHERE a.k = $v SET a.seen = true RETURN a.k", &param("v", Value::Int(7)));
    assert_eq!(rows, vec![vec![Value::Int(7)]]);
    assert_eq!(count_of(&c, CARRIED), 0, "{c:#?}");
    assert_eq!(count_of(&c, WALKED), 100, "{c:#?}");
    let (_, c) = traced(&g, "MATCH (a:S) WHERE a.k = $v RETURN a.k", &param("v", Value::Int(7)));
    assert_eq!(count_of(&c, DECLARED), 0, "the read sought under the floor: {c:#?}");
}
