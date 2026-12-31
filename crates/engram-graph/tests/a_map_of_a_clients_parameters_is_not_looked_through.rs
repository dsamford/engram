//! What is made of a client's parameters alone holds no node: a clause that writes does not
//! look through it for what the statement wrote. What may hold one is looked through still.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query, with_a_clients_params};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LOOKED: &str = "interp.a value was looked through for what its statement wrote";
const ROWS: i64 = 20;

/// `$rows`: maps, each with a long list of numbers in it.
fn params() -> BTreeMap<String, Value> {
    let row = |i: i64| {
        let numbers: Vec<Value> = (0..1_024).map(|k| Value::Float(k as f64)).collect();
        let mut row: BTreeMap<String, Value> = (0..10).map(|k| (format!("p{k}"), Value::Int(i * 100 + k))).collect();
        row.insert("id".into(), Value::Int(i));
        row.insert("v".into(), Value::List(numbers.into()));
        Value::Map(row)
    };
    BTreeMap::from([("rows".to_string(), Value::List((0..ROWS).map(row).collect::<Vec<_>>().into()))])
}

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, u64) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, params));
    (r.unwrap_or_else(|e| panic!("{src}: {e:?}")).rows, c.get(LOOKED).copied().unwrap_or(0))
}

/// As the server runs a client's statement.
fn sent(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, u64) {
    with_a_clients_params(|| run(g, src, params))
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

#[test]
fn rows_of_parameters_are_written_without_a_look_through_them() {
    for src in [
        "UNWIND $rows AS row MERGE (n:L {id: row.id}) SET n.p0 = row.p0, n.p1 = row.p1, n.p2 = row.p2",
        "UNWIND $rows AS row MERGE (n:L {id: row.id}) SET n += row",
        "UNWIND $rows AS row MERGE (n:L {id: row.id}) ON CREATE SET n.p0 = row.p0 SET n.p1 = row.p1 SET n.p2 = row.p2 RETURN count(n) AS c",
        "UNWIND $rows AS row MERGE (n:L {id: row.id}) SET n.p0 = row.p0 WITH n, row MERGE (m:M {id: row.p1}) SET m.v = row.v",
        "UNWIND $rows AS row WITH row, row.v AS v, {id: row.id, of: row.p1} AS made MERGE (n:L {id: made.id}) SET n.v = v, n.of = made.of",
        "WITH $rows AS all_of UNWIND range(0, size(all_of) - 1) AS i WITH all_of[i] AS row MERGE (n:L {id: row.id}) SET n.p0 = row.p0",
        "FOREACH (row IN $rows | MERGE (n:L {id: row.id}) SET n.p0 = row.p0, n.p1 = row.p1)",
        "UNWIND $rows AS row CALL { WITH row MERGE (n:L {id: row.id}) SET n.p0 = row.p0 SET n.p1 = row.p1 } RETURN count(*) AS c",
        "UNWIND [$rows, $rows] AS some CALL { WITH some UNWIND some AS row MERGE (n:L {id: row.id}) SET n.p0 = row.p0 SET n.p1 = row.p1 }",
    ] {
        let g = graph();
        let (_, looked) = sent(&g, src, params());
        assert_eq!(looked, 0, "a client's rows were looked through for nodes: {src}");
        let made = run(&g, "MATCH (n:L) RETURN count(n) AS c", BTreeMap::new()).0;
        assert_eq!(made, [[Value::Int(ROWS)]], "{src}");
        // Not said to be a client's, they are looked through, and written the same.
        let g = graph();
        assert!(run(&g, src, params()).1 > 0, "the control: nothing would have been looked through: {src}");
        assert_eq!(run(&g, "MATCH (n:L) RETURN count(n) AS c", BTreeMap::new()).0, [[Value::Int(ROWS)]], "{src}");
    }
}

/// WHAT DOES HOLD A NODE is read anew beside a client's rows, under any name.
#[test]
fn what_may_hold_a_node_is_read_anew_beside_a_clients_rows() {
    let two = || BTreeMap::from([("rows".to_string(), Value::List(vec![Value::Int(1), Value::Int(1)].into()))]);
    for src in [
        "MATCH (n:N) WITH n, [n] AS ns UNWIND $rows AS row SET n.x = ns[0].x + row",
        "MATCH (n:N) UNWIND $rows AS row WITH n, row, [n] AS ns SET n.x = ns[0].x + row",
        "MATCH (n:N) UNWIND $rows AS row WITH n, {it: n, by: row} AS row SET n.x = row.it.x + row.by",
        "MATCH (n:N) UNWIND $rows AS row WITH n, $rows + [n] AS row SET n.x = last(row).x + 1",
        "MATCH (n:N) UNWIND $rows AS row WITH n, coalesce([n], row) AS row SET n.x = row[0].x + 1",
        "MATCH (n:N) WITH n, collect(n) AS ns UNWIND $rows AS row CALL { WITH ns, row UNWIND ns AS m SET m.x = m.x + row }",
        // A body's own name is not the row's.
        "UNWIND $rows AS row CALL { MATCH (row:N) WITH collect(row) AS row UNWIND [1] AS i UNWIND row AS m SET m.x = m.x + 1 }",
        "WITH $rows AS ns CALL { MATCH (n:N) WITH collect(n) AS ns UNWIND ns AS m SET m.x = m.x + 1 WITH ns UNWIND ns AS m SET m.x = m.x + 1 } RETURN 1 AS one",
        "MATCH (n:N) WITH n, [n] AS ns FOREACH (row IN $rows | SET n.x = ns[0].x + row)",
        // A FOREACH's name for its items may be one of the row's.
        "MATCH (n:N) WITH $rows AS x, [[n, n]] AS lists FOREACH (x IN lists | FOREACH (m IN x | SET m.x = m.x + 1))",
        "MATCH (n:N) WITH $rows AS x, [[n]] AS lists \
         FOREACH (x IN lists | FOREACH (i IN [1, 2] | FOREACH (m IN x | SET m.x = m.x + 1)))",
    ] {
        let g = graph();
        run(&g, "CREATE (:N {x: 0})", BTreeMap::new());
        sent(&g, src, two());
        let x = run(&g, "MATCH (n:N) RETURN n.x AS x", BTreeMap::new()).0;
        assert_eq!(x, [[Value::Int(2)]], "a node that a value held was not read anew: {src}");
    }
}

/// A CALLER OF THE ENGINE may hand it a node in a parameter, and is not taken for a client.
#[test]
fn a_node_in_a_callers_parameter_is_read_anew() {
    let g = graph();
    run(&g, "CREATE (:N {x: 0})", BTreeMap::new());
    let n = run(&g, "MATCH (n:N) RETURN n", BTreeMap::new()).0.remove(0).remove(0);
    let params = BTreeMap::from([("ns".to_string(), Value::List(vec![n].into()))]);
    let src = "WITH $ns AS ns MATCH (n:N) SET n.x = 2 RETURN ns[0].x AS x";
    assert_eq!(run(&g, src, params).0, [[Value::Int(2)]], "a node in a caller's parameter was not read anew");
}

/// WHAT ONE STATEMENT KNEW OF ITS NAMES IS NOT THE NEXT ONE'S, however it ended: a client's
/// statement fails in a body, before it and in its middle, and the next one on the thread has
/// a node under the name that held the client's rows.
#[test]
fn a_statement_that_failed_says_nothing_of_the_next_ones_names() {
    let rows = || BTreeMap::from([("rows".to_string(), Value::List(vec![Value::Int(1), Value::Int(0)].into()))]);
    for failing in [
        "WITH $rows AS ns CALL { WITH ns UNWIND ns AS i CREATE (:K {v: 1 / i}) }",
        "WITH $rows AS ns CALL { WITH ns WITH ns, 1 / ns[1] AS i CREATE (:K {v: i}) }",
        "WITH $rows AS ns UNWIND ns AS i CALL { WITH ns, i MATCH (n:N) SET n.y = 1 / i }",
        "WITH $rows AS ns FOREACH (i IN ns | CREATE (:K {v: 1 / i}))",
        "WITH $rows AS ns FOREACH (i IN [1 / ns[1]] | CREATE (:K {v: i}))",
    ] {
        let g = graph();
        run(&g, "CREATE (:N {x: 0})", BTreeMap::new());
        let q = parse_statement(failing).unwrap_or_else(|e| panic!("parse {failing}: {e}"));
        let failed = with_a_clients_params(|| run_query(&g, &q, rows()));
        assert!(failed.is_err(), "the fixture: {failing}: {failed:?}");
        for next in [
            "MATCH (n:N) WITH collect(n) AS ns UNWIND [1, 2] AS i CALL { WITH ns UNWIND ns AS m SET m.x = m.x + 1 }",
            "MATCH (n:N) WITH collect(n) AS ns UNWIND ns AS a SET a.x = a.x + 1 WITH ns UNWIND ns AS b SET b.x = b.x + 1",
        ] {
            run(&g, "MATCH (n:N) SET n.x = 0", BTreeMap::new());
            sent(&g, next, BTreeMap::new());
            let x = run(&g, "MATCH (n:N) RETURN n.x AS x", BTreeMap::new()).0;
            assert_eq!(x, [[Value::Int(2)]], "a name of a statement that failed was the next one's: {failing}, then {next}");
        }
    }
}
