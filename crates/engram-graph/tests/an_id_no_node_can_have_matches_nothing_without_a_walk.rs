//! An identity equality whose value no node's id can be matches nothing, and
//! walks nothing, in the matcher a CALL body and a writing statement take
//! (ledger L-2332).
//!
//! A replay sends an application's statements with the parameters the
//! primary was given, so the retrieval's entity expansion (`UNWIND $eids AS
//! eid MATCH (n) WHERE elementId(n) = eid CALL { … } CALL { … }`, digest
//! `1fe8a05d070ce1c6`) reaches engram with Neo4j's element ids
//! (`4:<uuid>:N`). The per-row matcher read such a value as "no id here" and
//! enumerated every node for each one, so the statement walked a loaded server's
//! 9.7M nodes once per candidate and ran to a 30 s limit: 197
//! times in eight hours on build 1058, and every run of the digest before.
//! In process, twenty such ids over 42,000 nodes read 840,000 nodes in full
//! (8 s in debug) to answer no rows; engram's own ids took 23 ms.
//!
//! A null, or a string not of engram's node form (`n:` …), can equal no
//! node's `id()` (an integer) or `elementId()` (`n:<id>`), so the row has no
//! match. Another namespace's element id (`n:<ns>:<id>`, such as `n:1:7`)
//! is still left to the walk and the WHERE. Every answer here equals the statement
//! with its identity equality hidden from the seek, which walks.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NO_NODE: &str = "interp.matcher matched no node for an id equality's value no node can have";
const WALKED: &str = "interp.seed walked every node";
const SEEDED: &str = "interp.matcher seeded its start from an id equality";
const MATERIALISED: &str = "graph.nodes materialised in full";

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src, BTreeMap::new()).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Three thousand documents, each mentioning one of a hundred entities.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 99) AS i CREATE (:Entity {k: i})");
    run(&g, "UNWIND range(0, 2999) AS i MATCH (e:Entity {k: i % 100}) CREATE (:Doc {k: i})-[:DRIFTS_TO]->(e)");
    g
}

/// An application's expansion, as the replay sends it. `__EQ__` is the
/// identity equality, so the oracle can hide it from the seek.
const EXPANSION: &str = "UNWIND $eids AS eid
       MATCH (n) WHERE __EQ__
       CALL {
         WITH n
         MATCH (n)-[r1]-(hop1)
         WHERE type(r1) IN $relTypes
         WITH r1, hop1 LIMIT toInteger($degreeCap)
         RETURN collect(DISTINCT hop1) AS hop1s, count(DISTINCT hop1) AS hop1Count
       }
       CALL {
           WITH n, hop1s
           UNWIND hop1s AS h1
           MATCH (h1)-[r2]-(hop2)
           WHERE type(r2) IN $relTypes AND hop2 <> n
           WITH DISTINCT hop2 LIMIT toInteger($hop2Cap)
           RETURN count(hop2) AS hop2Count
         }
       RETURN eid, hop1Count, hop2Count ORDER BY eid";

const SOUGHT: &str = "elementId(n) = eid";
const HIDDEN: &str = "elementId(n) + '' = eid";

fn expansion_params(eids: Vec<Value>) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("eids".to_string(), Value::List(eids.into())),
        ("relTypes".to_string(), Value::List(vec![s("DRIFTS_TO"), s("ABOUT")].into())),
        ("degreeCap".to_string(), Value::Float(50.0)),
        ("hop2Cap".to_string(), Value::Float(200.0)),
    ])
}

fn own_ids(g: &Graph, n: usize) -> Vec<Value> {
    let rows = run(g, &format!("MATCH (d:Doc) WHERE d.k < {n} RETURN elementId(d) ORDER BY d.k"));
    rows.into_iter().map(|r| r[0].clone()).collect()
}

fn neo4j_ids(n: usize) -> Vec<Value> {
    (0..n).map(|i| s(&format!("4:0f3c2a1e-1234-4abc-9def-0123456789ab:{}", 100 + i))).collect()
}

/// Another engine's element ids match nothing and walk nothing; the answer
/// is the walk's.
#[test]
fn another_engines_element_ids_match_nothing_without_a_walk() {
    let g = estate();
    let p = expansion_params(neo4j_ids(8));
    let (rows, c) = counted(&g, &EXPANSION.replace("__EQ__", SOUGHT), p.clone());
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(count(&c, NO_NODE), 8, "{c:#?}");
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    assert_eq!(count(&c, MATERIALISED), 0, "{c:#?}");
    let (oracle, oc) = counted(&g, &EXPANSION.replace("__EQ__", HIDDEN), p);
    assert!(count(&oc, MATERIALISED) >= 8 * 3_100, "the oracle walks: {oc:#?}");
    assert_eq!(rows, oracle);
}

/// A list of engram's ids, another engine's, a null and another
/// namespace's element id answers the rows of engram's ids alone, seeking
/// those, matching nothing for the foreign ids and the null, and leaving
/// the other namespace's id to the walk.
#[test]
fn a_mixed_list_answers_its_own_ids_rows() {
    let g = estate();
    let own = own_ids(&g, 5);
    let mut eids = own.clone();
    eids.extend(neo4j_ids(3));
    eids.push(Value::Null);
    eids.push(s("n:1:7"));
    let p = expansion_params(eids);
    let (rows, c) = counted(&g, &EXPANSION.replace("__EQ__", SOUGHT), p.clone());
    assert_eq!(rows.len(), 5, "{rows:?}");
    for row in &rows {
        assert!(own.contains(&row[0]), "{row:?}");
        // One entity; the other 29 documents that mention it.
        assert_eq!(&row[1..], [Value::Int(1), Value::Int(29)], "{row:?}");
    }
    assert_eq!(count(&c, SEEDED), 5, "{c:#?}");
    assert_eq!(count(&c, NO_NODE), 4, "{c:#?}");
    assert_eq!(count(&c, WALKED), 1, "another namespace's id alone is walked: {c:#?}");
    assert_eq!(rows, counted(&g, &EXPANSION.replace("__EQ__", HIDDEN), p).0);
    // Engram's ids alone answer the same rows.
    assert_eq!(rows, counted(&g, &EXPANSION.replace("__EQ__", SOUGHT), expansion_params(own)).0);
}

/// A writing statement takes the same matcher: it writes the nodes its own
/// ids name, and nothing for the rest, without a walk.
#[test]
fn a_write_by_element_id_writes_only_what_its_ids_name() {
    for hidden in [false, true] {
        let g = estate();
        let mut eids = own_ids(&g, 3);
        eids.extend(neo4j_ids(4));
        eids.push(Value::Null);
        let eq = if hidden { HIDDEN } else { SOUGHT };
        let (rows, c) = counted(
            &g,
            &format!("UNWIND $eids AS eid MATCH (n) WHERE {eq} SET n.seen = true RETURN count(n) AS c"),
            BTreeMap::from([("eids".to_string(), Value::List(eids.into()))]),
        );
        assert_eq!(rows, [vec![Value::Int(3)]], "hidden {hidden}");
        assert_eq!(run(&g, "MATCH (n) WHERE n.seen RETURN count(n)"), [vec![Value::Int(3)]], "hidden {hidden}");
        if !hidden {
            assert_eq!(count(&c, NO_NODE), 5, "{c:#?}");
            assert_eq!(count(&c, WALKED), 0, "{c:#?}");
        }
    }
}

/// `id(n)` is an integer: a string no node's id can be, or a null, matches
/// nothing there too, in a body that writes and in an OPTIONAL MATCH, whose
/// row says it found nothing.
#[test]
fn an_id_equality_on_a_string_or_a_null_matches_nothing() {
    let g = estate();
    let p = || BTreeMap::from([("vs".to_string(), Value::List(vec![s("abc"), Value::Null].into()))]);
    let (rows, c) = counted(&g, "UNWIND $vs AS v MATCH (n) WHERE id(n) = v SET n.z = 1 RETURN count(n) AS c", p());
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!(count(&c, NO_NODE), 2, "{c:#?}");
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    assert_eq!(run(&g, "MATCH (n) WHERE n.z = 1 RETURN count(n)"), [vec![Value::Int(0)]]);
    let optional = "UNWIND $vs AS v OPTIONAL MATCH (n) WHERE __EQ__ SET n.z = 2 RETURN v, n IS NULL AS none ORDER BY v";
    let (rows, c) = counted(&g, &optional.replace("__EQ__", "id(n) = v"), p());
    assert_eq!(rows, [vec![s("abc"), Value::Bool(true)], vec![Value::Null, Value::Bool(true)]]);
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    assert_eq!(rows, counted(&g, &optional.replace("__EQ__", "id(n) + 0 = v"), p()).0);
}
