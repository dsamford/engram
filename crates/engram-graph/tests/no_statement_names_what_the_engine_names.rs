#![allow(clippy::disallowed_methods)]
//! The engine names what a statement leaves without a name, each name
//! beginning with a NUL character or a U+0001, and no variable, alias or parameter of a
//! statement is one of them (ledger L-2764). A label, a type or a property key
//! that holds a NUL is stored and read as it was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect::<BTreeMap<_, _>>();
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Every place a statement takes a variable or an alias. `@` stands for a
/// quoted name.
const VARIABLES: &[&str] = &[
    // in a pattern
    "MATCH (@) RETURN 1 AS one",
    "MATCH (@:L {k: 1}) RETURN 1 AS one",
    "MATCH ()-[@:T]->() RETURN 1 AS one",
    "MATCH ()-[@]->() RETURN 1 AS one",
    "MATCH @ = ()-[:T]->() RETURN 1 AS one",
    "MATCH @ = shortestPath((a)-[:T*]->(b)) RETURN 1 AS one",
    "OPTIONAL MATCH (@) RETURN 1 AS one",
    "CREATE (@:L)",
    "CREATE (a)-[@:T]->(b)",
    "MERGE (@:L {k: 1})",
    "MERGE (n:L {k: 1}) ON CREATE SET @.k = 1",
    // in an expression
    "RETURN @",
    "RETURN @.k AS k",
    "RETURN @[0] AS k",
    "RETURN [1][@] AS k",
    "RETURN (@) AS k",
    "RETURN [@] AS l",
    "RETURN {k: @} AS m",
    "RETURN count(@) AS n",
    "RETURN count(DISTINCT @) AS n",
    "RETURN 1 + @ AS n",
    "RETURN CASE @ WHEN 1 THEN 2 END AS n",
    "RETURN CASE WHEN true THEN @ END AS n",
    "MATCH (n) WHERE @:L RETURN 1 AS one",
    "MATCH (n) WHERE @ IS NULL RETURN 1 AS one",
    // bound by an expression
    "RETURN [@ IN [1] | 1] AS l",
    "RETURN [@ IN [1]] AS l",
    "RETURN [@ IN [1] WHERE true] AS l",
    "RETURN [x IN [1] | @] AS l",
    "RETURN any(@ IN [1] WHERE true) AS b",
    "RETURN all(@ IN [1] WHERE true) AS b",
    "RETURN none(@ IN [1] WHERE true) AS b",
    "RETURN single(@ IN [1] WHERE true) AS b",
    "RETURN reduce(@ = 0, x IN [1] | 1) AS n",
    "RETURN reduce(a = 0, @ IN [1] | 1) AS n",
    // a projection of a map
    "MATCH (n) RETURN n {@} AS m",
    "MATCH (n) RETURN n {.k, @} AS m",
    "MATCH (n) RETURN @ {.k} AS m",
    // paths tried, and rolled back or kept
    "MATCH (n) RETURN [@ = (n)-[:T]->() | 1] AS l",
    "MATCH (n) RETURN [(n)-[:T]->(@) | 1] AS l",
    "MATCH (n) RETURN [(n)-[@:T]->() | 1] AS l",
    "MATCH (n) RETURN [(@), 1] AS l",
    "MATCH (n) RETURN [@ = 1] AS l",
    "MATCH (n) WHERE (@)-[:T]->() RETURN 1 AS one",
    "MATCH (n) WHERE (@) RETURN 1 AS one",
    "MATCH (n) WHERE exists((n)-[:T]->(@)) RETURN 1 AS one",
    "MATCH (n) WHERE EXISTS { (n)-[:T]->(@) } RETURN 1 AS one",
    "MATCH (n) WHERE EXISTS { MATCH (@) } RETURN 1 AS one",
    "MATCH (n) RETURN COUNT { (n)-[@:T]->() } AS c",
    // a clause's own
    "RETURN 1 AS @",
    "WITH 1 AS @ RETURN 1 AS one",
    "MATCH (n) WITH @ RETURN 1 AS one",
    "MATCH (n) RETURN n ORDER BY @",
    "UNWIND [1] AS @ RETURN 1 AS one",
    "MATCH (n) SET @.k = 1",
    "MATCH (n) SET @ += {k: 1}",
    "MATCH (n) SET @:L",
    "MATCH (n) REMOVE @.k",
    "MATCH (n) REMOVE @:L",
    "MATCH (n) DELETE @",
    "MATCH (n) DETACH DELETE @",
    "MATCH (n) FOREACH (@ IN [1] | SET n.k = 1)",
    "MATCH (n) CALL { WITH @ RETURN 1 AS one } RETURN one",
    "MATCH (n) CALL (@) { RETURN 1 AS one } RETURN one",
    "CALL db.labels() YIELD label AS @ RETURN 1 AS one",
    "CALL db.labels() YIELD @ RETURN 1 AS one",
    "MATCH (n:L) USING SCAN @:L RETURN 1 AS one",
    "MATCH (n:L) USING INDEX @:L(k) RETURN 1 AS one",
    "MATCH (n:L) USING JOIN ON @ RETURN 1 AS one",
    "MATCH (@:L) SEARCH @ IN (VECTOR INDEX i FOR $q LIMIT 2) RETURN 1 AS one",
    "MATCH (n:L) SEARCH n IN (VECTOR INDEX i FOR $q LIMIT 2) SCORE AS @ RETURN 1 AS one",
    // a schema command's
    "CREATE INDEX i FOR (@:L) ON (@.k)",
    "CREATE INDEX i FOR ()-[@:T]-() ON (@.k)",
    "CREATE CONSTRAINT c FOR (@:L) REQUIRE @.k IS UNIQUE",
    "SHOW INDEXES YIELD name AS @",
];

/// Every place a statement takes a name a graph may have stored.
const STORED: &[&str] = &[
    "MATCH (n:@) RETURN 1 AS one",
    "MATCH (n) WHERE n:@ RETURN 1 AS one",
    "MATCH (n) WHERE (n:@) RETURN 1 AS one",
    "MATCH ()-[:@]->() RETURN 1 AS one",
    "MATCH ()-[:T|@]->() RETURN 1 AS one",
    "MATCH (n) WHERE (n)-[:@]->() RETURN 1 AS one",
    "MATCH (n) RETURN [(n)-[:@]->(:@) | 1] AS l",
    "MATCH (n) RETURN [(n:@), 1] AS l",
    "MATCH (n {@: 1}) RETURN 1 AS one",
    "MATCH (n) RETURN n.@ AS k",
    "MATCH (n) RETURN [(n.@), 1] AS l",
    "MATCH (n) RETURN n {.@} AS m",
    "MATCH (n) RETURN n {@: 1} AS m",
    "RETURN {@: 1} AS m",
    "CREATE (n:@ {@: 1})",
    "MERGE (n:@ {@: 1})",
    "MATCH (n) SET n.@ = 1",
    "MATCH (n) SET n:@",
    "MATCH (n) REMOVE n.@",
    "MATCH (n) REMOVE n:@",
    "CREATE INDEX i FOR (n:@) ON (n.@)",
    "DROP INDEX @",
    "CREATE VECTOR INDEX i FOR (n:L) ON (n.k) OPTIONS {@: 1}",
    "CREATE VECTOR INDEX i FOR (n:L) ON (n.k) OPTIONS {indexConfig: {@: 1}}",
];

fn read(shape: &str, name: &str) -> Result<(), String> {
    let src = shape.replace('@', name);
    parse_any(&src).map(|_| ()).map_err(|e| e.to_string())
}

/// All of them asked, and what is wrong said together.
#[test]
fn a_variable_or_an_alias_that_holds_a_nul_is_a_syntax_error() {
    let mut wrong = Vec::new();
    for shape in VARIABLES {
        for name in ["`\0drawn0`", "`a\0b`", "`\u{1}map0`"] {
            match read(shape, name) {
                Ok(()) => wrong.push(format!("was read: {shape}   with {name:?}")),
                Err(e) if !e.contains("U+0000") => wrong.push(format!("refused for another reason: {shape}   with {name:?}: {e}")),
                Err(_) => {}
            }
        }
        // The control: the same shape with a quoted name that holds none.
        if let Err(e) = read(shape, "`a b`") {
            wrong.push(format!("the premise, a shape that is read: {shape}: {e}"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} places:\n{}", wrong.len(), VARIABLES.len(), wrong.join("\n"));
}

#[test]
fn a_name_a_graph_may_have_stored_is_read_however_it_is_spelled() {
    let mut wrong = Vec::new();
    for shape in STORED {
        for name in ["`a b`", "`\0drawn0`", "`a\0b`", "`\u{1}map0`"] {
            if let Err(e) = read(shape, name) {
                wrong.push(format!("refused: {shape}   with {name:?}: {e}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} places:\n{}", wrong.len(), wrong.join("\n"));
}

/// What is stored under such a name stays readable.
#[test]
fn a_label_a_type_and_a_property_key_may_hold_a_nul() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:`L\0`{`k\0`: 1})-[:`T\0`]->(:M)", &[]);
    assert_eq!(run(&g, "MATCH (n:`L\0`)-[:`T\0`]->(:M) WHERE n.`k\0` = 1 RETURN n.`k\0` AS k", &[]), [[Value::Int(1)]]);
    assert_eq!(run(&g, "RETURN {`k\0`: 2}.`k\0` AS k", &[]), [[Value::Int(2)]]);
}

/// Names that were the engine's own, and are any statement's.
#[test]
fn a_plain_name_is_the_statements_own() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (a:P {i: 1}), (b:P {i: 2}), (c:P {i: 3}) CREATE (a)-[:R]->(b), (b)-[:R]->(c), (a)-[:R]->(c)", &[]);
    // Three different relationships, in every order.
    let plain = "MATCH ()-[x:R]->(), ()-[:R]->(), ()-[:R]->() RETURN count(x) AS n";
    assert_eq!(run(&g, plain, &[]), [[Value::Int(6)]]);
    for name in ["__iso0", "__iso1", "__isox", "__pipe_anon_0"] {
        assert_eq!(run(&g, &plain.replace('x', name), &[]), [[Value::Int(6)]], "a relationship named {name}");
    }
    let sum = "MATCH (n:P) RETURN count(n) + $__agg0 AS n";
    assert_eq!(run(&g, sum, &[("__agg0", Value::Int(100))]), [[Value::Int(103)]]);
    // A parameter no statement can name changes nothing it answers.
    let count = "MATCH (a:P)-[:R]->(b:P) RETURN count(*) AS n";
    for name in ["__count_cap", "\0count_cap", "\0agg0"] {
        assert_eq!(run(&g, count, &[(name, Value::Int(1))]), [[Value::Int(3)]], "sent ${name:?}");
    }
}
