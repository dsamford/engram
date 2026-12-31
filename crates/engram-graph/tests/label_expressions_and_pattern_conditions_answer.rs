//! Label expressions and a WHERE inside a pattern, answered over a graph.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, q: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let r = run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    (r.columns, r.rows)
}

/// The names `q` answers, in order.
fn names(g: &Graph, q: &str) -> Vec<String> {
    let mut out: Vec<String> = rows(g, q)
        .1
        .into_iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.clone(),
            other => format!("{other:?}"),
        })
        .collect();
    out.sort();
    out
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        "CREATE (a:Oak {name: 'a', x: 1}), (b:Elm {name: 'b', x: 2}), (c:Oak:Elm {name: 'c', x: 3}), (d {name: 'd', x: 4}), \
         (a)-[:NEAR {w: 1}]->(b), (a)-[:ABOVE {w: 2}]->(c), (b)-[:NEAR {w: 3}]->(d)",
    );
    g
}

#[test]
fn a_nodes_labels_are_judged() {
    let g = graph();
    for (labels, want) in [
        ("Oak|Elm", vec!["a", "b", "c"]),
        ("Oak&Elm", vec!["c"]),
        ("!Oak", vec!["b", "d"]),
        ("%", vec!["a", "b", "c"]),
        ("!%", vec!["d"]),
        ("Oak&!Elm", vec!["a"]),
        ("!(Oak&Elm)&%", vec!["a", "b"]),
        ("Fir|Elm", vec!["b", "c"]),
    ] {
        assert_eq!(names(&g, &format!("MATCH (n:{labels}) RETURN n.name")), want, "{labels} in a pattern");
        assert_eq!(names(&g, &format!("MATCH (n) WHERE n:{labels} RETURN n.name")), want, "{labels} in a WHERE");
    }
}

#[test]
fn a_relationships_type_is_judged() {
    let g = graph();
    for (types, want) in [("!NEAR", vec!["c"]), ("%", vec!["b", "c", "d"]), ("%&!NEAR", vec!["c"]), ("!(NEAR|ABOVE)", vec![]), ("NEAR&ABOVE", vec![])] {
        let want: Vec<String> = want.into_iter().map(String::from).collect();
        assert_eq!(names(&g, &format!("MATCH ()-[:{types}]->(m) RETURN m.name")), want, "{types}");
    }
}

#[test]
fn a_condition_inside_a_pattern_is_asked() {
    let g = graph();
    assert_eq!(names(&g, "MATCH (n WHERE n.x > 2) RETURN n.name"), ["c", "d"]);
    assert_eq!(names(&g, "MATCH (n:Oak WHERE n.x > 1) RETURN n.name"), ["c"]);
    assert_eq!(names(&g, "MATCH ()-[r WHERE r.w >= 2]->(m) RETURN m.name"), ["c", "d"]);
    assert_eq!(names(&g, "MATCH (n) WHERE (n)-[:NEAR]->(:!Elm) RETURN n.name"), ["b"]);
    assert_eq!(names(&g, "MATCH (n) WHERE EXISTS { (n)-->(m:Oak|Fir WHERE m.x = 3) } RETURN n.name"), ["a"]);
    let (_, listed) = rows(&g, "MATCH (n {name: 'a'}) RETURN [(n)-->(m:!Oak) | m.name] AS ms");
    assert_eq!(listed, vec![vec![Value::List(vec![Value::Str("b".into())].into())]]);
}

/// AN OPTIONAL MATCH keeps its row where the condition fails: it is part of the
/// match and no filter after it.
#[test]
fn an_optional_match_keeps_its_row() {
    let g = graph();
    let (_, got) = rows(&g, "MATCH (n:Oak {name: 'a'}) OPTIONAL MATCH (n)-->(m:!% WHERE m.x > 9) RETURN n.name, m");
    assert_eq!(got, vec![vec![Value::Str("a".into()), Value::Null]]);
}

/// A HIDDEN NAME is in no result.
#[test]
fn a_star_shows_no_hidden_name() {
    let g = graph();
    let (columns, got) = rows(&g, "MATCH (n:Oak&!Elm)-[:!NEAR]->(:Oak|Fir) RETURN *");
    assert_eq!(columns, vec!["n".to_string()]);
    assert_eq!(got.len(), 1);
    let (columns, _) = rows(&g, "MATCH (n:Oak&!Elm)-[:!NEAR]->(:Oak|Fir) WITH * RETURN *");
    assert_eq!(columns, vec!["n".to_string()]);
}

/// A PATTERN PREDICATE NAMES NO NEW VARIABLE, one with a condition as one
/// without, in the same words; an EXISTS may.
#[test]
fn a_pattern_predicate_names_no_new_variable() {
    let g = graph();
    let refusal = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        run_query(&g, &stmt, BTreeMap::new()).expect_err(q).to_string()
    };
    let old = refusal("MATCH (a) WHERE (a)-->(z:Oak) RETURN a.name");
    assert!(old.contains("`z` not defined"), "{old}");
    for q in [
        "MATCH (a) WHERE (a)-->(z:!Oak) RETURN a.name",
        "MATCH (a) WHERE NOT (a)-->(z:Oak|Elm) RETURN a.name",
        "MATCH (a) WHERE (a)-->(z WHERE z.x = 1) RETURN a.name",
        "MATCH (a) RETURN (a)-->(z:!Oak) AS near",
        "MATCH (a) WHERE a.x = 1 OR exists((a)-->(z:!Oak)) RETURN a.name",
    ] {
        assert_eq!(refusal(q), old, "`{q}`");
    }
    assert!(refusal("MATCH (a) WHERE (a)-[z:!NEAR]->() RETURN a.name").contains("`z` not defined"));
    assert_eq!(names(&g, "MATCH (a) WHERE EXISTS { (a)-->(z:!Elm) } RETURN a.name"), ["b"]);
    assert_eq!(names(&g, "MATCH (a), (z) WHERE (a)-->(z:!Elm) RETURN a.name"), ["b"]);
}

/// A STORED NAME MAY HOLD ANY CHARACTER, a NUL among them, and is found by a
/// label expression as by a label alone: in a pattern and in a WHERE, asked
/// for, among several, and refused; a relationship's type the same.
#[test]
fn a_stored_name_with_a_nul_is_found_through_an_expression() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        "CREATE (:`L\u{0}` {name: 'nul'})-[:`T\u{0}`]->(:B {name: 'b'}), (:L {name: 'plain'})-[:T]->(:C {name: 'c'})",
    );
    for (labels, want) in [
        ("`L\u{0}`", vec!["nul"]),
        ("`L\u{0}`|B", vec!["b", "nul"]),
        ("!`L\u{0}`", vec!["b", "c", "plain"]),
        ("!(`L\u{0}`|B)&%", vec!["c", "plain"]),
        // A name is the whole of it: `L` is another label.
        ("L", vec!["plain"]),
    ] {
        assert_eq!(names(&g, &format!("MATCH (n:{labels}) RETURN n.name")), want, "{labels:?} in a pattern");
        assert_eq!(names(&g, &format!("MATCH (n) WHERE n:{labels} RETURN n.name")), want, "{labels:?} in a WHERE");
    }
    for (types, want) in [("`T\u{0}`", vec!["b"]), ("`T\u{0}`|T", vec!["b", "c"]), ("!`T\u{0}`", vec!["c"])] {
        assert_eq!(names(&g, &format!("MATCH ()-[:{types}]->(m) RETURN m.name")), want, "{types:?}");
    }
}
