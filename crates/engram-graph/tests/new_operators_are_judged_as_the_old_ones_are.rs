#![allow(clippy::disallowed_methods)]
//! `||` and Neo4j's extended simple CASE are other ways of writing operators
//! the engine already judged: over an encrypted property, over a node a
//! session sees in part, and beside an aggregate. Each is held here to what
//! the older form answers, or is refused by, in the same words.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// Three people, `salary` encrypted in the mode that answers no comparison and
/// `email` in the one that answers equality.
fn people() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut catalogue = ColumnCatalog::default();
    for (name, mode) in [("salary", Mode::Randomized), ("email", Mode::Searchable)] {
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        catalogue.columns.insert(
            name.to_string(),
            ColumnDef {
                mode,
                keys: vec![key],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
    }
    g.set_columns(catalogue).expect("columns");
    for (name, salary, email) in [("ann", "100", "ann@example.com"), ("bob", "250", "bob@example.com")] {
        let create = format!("CREATE (:P {{name: '{name}', salary: '{salary}', email: '{email}'}})");
        told(&g, &grants(&[], &[]), &create).unwrap_or_else(|e| panic!("{create}: {e}"));
    }
    g
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

fn told(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new())).expect("keys").0
}

/// The rows, or the refusal in full.
fn outcome(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<Vec<Vec<Value>>, String> {
    told(g, gr, q).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

/// AN ENCRYPTED PROPERTY AS EITHER OPERAND OF `||` is answered, or refused, as
/// it is as an operand of `+`: returned, compared, sorted by, written.
#[test]
fn two_bars_over_an_encrypted_property_are_judged_as_plus() {
    let g = people();
    for (session, gr) in [
        ("no right", grants(&[], &[])),
        ("the right to search", grants(&[], &["email"])),
        ("the right to decrypt", grants(&["salary", "email"], &["email"])),
    ] {
        for property in ["salary", "email"] {
            for (use_, q) in [
                ("returned, on the left", "MATCH (n:P) RETURN n.X OP '!' AS v"),
                ("returned, on the right", "MATCH (n:P) RETURN '!' OP n.X AS v"),
                ("compared", "MATCH (n:P) WHERE n.X OP '' = '100' RETURN n.name"),
                ("in a range", "MATCH (n:P) WHERE '' OP n.X > '1' RETURN n.name"),
                ("tested for null", "MATCH (n:P) WHERE (n.X OP '') IS NULL RETURN n.name"),
                ("sorted by", "MATCH (n:P) RETURN n.name ORDER BY n.X OP ''"),
                ("sorted by, on the right", "MATCH (n:P) RETURN n.name ORDER BY '' OP n.X"),
                ("sorted by, under a name", "MATCH (n:P) WITH n.name AS a, n.X OP '' AS v RETURN a ORDER BY v"),
                ("told apart", "MATCH (n:P) RETURN DISTINCT n.X OP '' AS v"),
                ("written elsewhere", "MATCH (n:P) SET n.copy = n.X OP ''"),
            ] {
                let q = q.replace("n.X", &format!("n.{property}"));
                let (bars, plus) = (q.replace("OP", "||"), q.replace("OP", "+"));
                assert_eq!(outcome(&g, &gr, &bars), outcome(&g, &gr, &plus), "{session}, {use_}: {bars}");
            }
        }
    }
    // And what `+` is held to is a refusal, so the two do not agree in vain.
    let all = grants(&["salary", "email"], &["email"]);
    for q in ["MATCH (n:P) RETURN n.name ORDER BY n.email || ''", "MATCH (n:P) RETURN n.name ORDER BY '' || n.email"] {
        let refusal = outcome(&g, &all, q).expect_err(q);
        assert!(refusal.contains("`email`") && refusal.contains("order-revealing"), "{q}: {refusal}");
    }
    let refusal = outcome(&g, &grants(&[], &[]), "MATCH (n:P) RETURN n.salary || '!' AS v").expect_err("no DECRYPT");
    assert!(refusal.contains("`salary`") && refusal.contains("DECRYPT"), "{refusal}");
}

/// A LIST OF NODES JOINED BY `||` holds each node as the session sees it.
#[test]
fn nodes_joined_by_two_bars_are_the_nodes_the_session_sees() {
    let g = people();
    let joined = "MATCH (n:P) WITH collect(n) AS a RETURN a || a AS both";
    let seen = |gr: &ColumnGrants| -> BTreeSet<String> {
        let rows = outcome(&g, gr, joined).unwrap_or_else(|e| panic!("{joined}: {e}"));
        let Value::List(nodes) = &rows[0][0] else {
            panic!("not a list: {rows:?}");
        };
        assert_eq!(nodes.len(), 4);
        nodes
            .iter()
            .flat_map(|n| match n {
                Value::Node { props, .. } => props.keys().cloned().collect::<Vec<_>>(),
                other => panic!("not a node: {other:?}"),
            })
            .collect()
    };
    let names = |xs: &[&str]| -> BTreeSet<String> { xs.iter().map(|x| x.to_string()).collect() };
    assert_eq!(seen(&grants(&[], &[])), names(&["name"]));
    assert_eq!(seen(&grants(&["email"], &[])), names(&["name", "email"]));
    for q in [
        "MATCH (n:P) WITH collect(n) AS a RETURN (a || a)[0].salary AS v",
        "MATCH (n:P) WITH collect(n) AS a UNWIND a || a AS m RETURN m.salary AS v",
        "MATCH (n:P) WITH collect(n) AS a RETURN [m IN a || a | m.salary] AS v",
    ] {
        let refusal = outcome(&g, &grants(&["email"], &[]), q).expect_err(q);
        assert!(refusal.contains("`salary`") && refusal.contains("DECRYPT"), "{q}: {refusal}");
    }
}

/// THE EXTENDED CASE OVER AN ENCRYPTED PROPERTY is refused in the words of the
/// searched CASE it stands for, in both modes and to every session, and answers
/// where that answers. So is it in the words of the plain comparison, but for a
/// type test: returned, that is a value, and a WHEN is a filter, which a
/// RANDOMIZED property answers in no form.
#[test]
fn an_extended_case_over_an_encrypted_property_is_judged_as_the_comparison() {
    let g = people();
    for gr in [grants(&[], &[]), grants(&[], &["email"]), grants(&["salary", "email"], &["email"])] {
        for property in ["salary", "email"] {
            for (test, plain) in [
                ("> '1'", "n.X > '1'"),
                ("<= '1'", "n.X <= '1'"),
                ("<> '100'", "n.X <> '100'"),
                ("= '100'", "n.X = '100'"),
                ("STARTS WITH 'a'", "n.X STARTS WITH 'a'"),
                ("ENDS WITH 'm'", "n.X ENDS WITH 'm'"),
                ("=~ 'a.*'", "n.X =~ 'a.*'"),
                ("IS NULL", "n.X IS NULL"),
                ("IS TYPED STRING", "n.X IS :: STRING"),
                ("'100', > '1'", "n.X = '100' OR n.X > '1'"),
            ] {
                let subject = format!("n.{property}");
                let case = format!("MATCH (n:P) RETURN CASE {subject} WHEN {test} THEN true ELSE false END AS v");
                let plain = plain.replace("n.X", &subject);
                let searched = format!("MATCH (n:P) RETURN CASE WHEN {plain} THEN true ELSE false END AS v");
                let judged = outcome(&g, &gr, &case);
                assert_eq!(judged, outcome(&g, &gr, &searched), "{case}");
                if !test.starts_with("IS TYPED") {
                    let plain = format!("MATCH (n:P) RETURN {plain} AS v");
                    assert_eq!(judged, outcome(&g, &gr, &plain), "{case}");
                }
            }
        }
    }
    let all = grants(&["salary", "email"], &["email"]);
    for (q, words) in [
        ("MATCH (n:P) RETURN CASE n.salary WHEN = '100' THEN 1 END AS v", ["`salary`", "RANDOMIZED"]),
        ("MATCH (n:P) RETURN CASE n.salary WHEN IS TYPED STRING THEN 1 END AS v", ["`salary`", "RANDOMIZED"]),
        ("MATCH (n:P) RETURN CASE n.email WHEN > 'b' THEN 1 END AS v", ["`email`", "order-revealing"]),
    ] {
        let refusal = outcome(&g, &all, q).expect_err(q);
        assert!(words.iter().all(|w| refusal.contains(w)), "{q}: {refusal}");
    }
}

/// `||` BESIDE AN AGGREGATE is the compound a `+` is, whatever its length.
#[test]
fn two_bars_beside_an_aggregate_are_the_compound_plus_is() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        run_query(&g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
    };
    run("CREATE (:Item {a: 'x', b: 'y'}), (:Item {a: 'x', b: 'y'})").expect("two items");
    for q in [
        "MATCH (n:Item) RETURN n.a OP toString(count(*)) AS v",
        "MATCH (n:Item) RETURN toString(count(*)) OP n.a AS v",
        "MATCH (n:Item) RETURN toString(count(*)) OP n.a OP n.b AS v",
        "MATCH (n:Item) RETURN n.a OP n.b OP toString(count(*)) AS v",
        "MATCH (n:Item) RETURN toString(count(*)) OP (n.a OP n.b) AS v",
        "MATCH (n:Item) RETURN [n.a OP n.b] AS k, count(*) AS c",
    ] {
        assert_eq!(run(&q.replace("OP", "||")), run(&q.replace("OP", "+")), "{q}");
    }
    let refusal = run("MATCH (n:Item) RETURN n.a || n.b || toString(count(*)) AS v").expect_err("ambiguous");
    assert!(refusal.contains("AmbiguousAggregationExpression"), "{refusal}");
    let refusal = run("MATCH (n:Item) DELETE n.a || n.b").expect_err("no value is deleted");
    assert!(refusal.contains("InvalidArgumentType"), "{refusal}");
}

/// AN UNALIASED COLUMN is named by what was written.
#[test]
fn a_column_of_two_bars_is_named_as_written() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let stmt = parse_statement("RETURN 'a' || 'b'").expect("parses");
    assert_eq!(run_query(&g, &stmt, BTreeMap::new()).expect("runs").columns, vec!["'a' || 'b'".to_string()]);
}
