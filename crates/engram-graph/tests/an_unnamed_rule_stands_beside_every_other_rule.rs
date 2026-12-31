#![allow(clippy::disallowed_methods)]
//! A constraint or index declared without a name is given one that says what it is, so that it
//! stands beside every other rule: a constraint's kind, whether it is over nodes or relationships,
//! its label or type, and its properties. A made-up name another rule holds is a refusal, `IF NOT
//! EXISTS` or not, unless an equivalent rule stands under any name. A rule stored under a name an
//! older version made up keeps it, is found by what it is, and is dropped by that name.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, SchemaRefusalCode, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) {
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
}

/// `q` in an explicit transaction, committed where its RUN is answered.
fn run_in_a_transaction(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let (txn, r) = g.with_txn(g.open_txn(), || run(g, q));
    if r.is_ok() {
        g.commit_owned(txn).unwrap_or_else(|e| panic!("`{q}`: its COMMIT: {e}"));
    } else {
        g.rollback_owned(txn);
    }
    r
}

type Run = fn(&Graph, &str) -> Result<Vec<Vec<Value>>, RunError>;
const MODES: [(&str, Run); 2] = [("autocommit", run), ("explicit", run_in_a_transaction)];

/// The names `SHOW {what}` lists.
fn shown(g: &Graph, what: &str) -> BTreeSet<String> {
    run(g, &format!("SHOW {what} YIELD name"))
        .unwrap_or_else(|e| panic!("SHOW {what}: {e}"))
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        })
        .collect()
}

fn names(of: &[&str]) -> BTreeSet<String> {
    of.iter().map(|s| s.to_string()).collect()
}

fn refused_as(r: Result<Vec<Vec<Value>>, RunError>) -> Option<SchemaRefusalCode> {
    match r {
        Err(RunError::Graph(GraphError::SchemaRefused(r))) => Some(r.code),
        _ => None,
    }
}

/// Rules that differ in one thing alone stand together, each under its own name and each enforced.
#[test]
fn rules_that_differ_in_one_thing_stand_together() {
    struct Pair {
        what: &'static str,
        declared: [&'static str; 2],
        named: [&'static str; 2],
        /// Written, and then one the second rule refuses.
        writes: &'static [&'static str],
        refused: &'static str,
    }
    for p in [
        Pair {
            what: "CONSTRAINTS",
            declared: [
                "CREATE CONSTRAINT IF NOT EXISTS FOR (p:Person) REQUIRE p.age IS UNIQUE",
                "CREATE CONSTRAINT IF NOT EXISTS FOR (p:Person) REQUIRE p.age IS NOT NULL",
            ],
            named: ["constraint_unique_node_Person_age", "constraint_exists_node_Person_age"],
            writes: &[],
            refused: "CREATE (:Person {name: 'ann'})",
        },
        Pair {
            what: "CONSTRAINTS",
            declared: [
                "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Link) REQUIRE n.since IS NOT NULL",
                "CREATE CONSTRAINT IF NOT EXISTS FOR ()-[r:Link]-() REQUIRE r.since IS NOT NULL",
            ],
            named: ["constraint_exists_node_Link_since", "constraint_exists_rel_Link_since"],
            writes: &[],
            refused: "CREATE (:End)-[:Link]->(:End)",
        },
        Pair {
            what: "CONSTRAINTS",
            declared: [
                "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Pane) REQUIRE (n.a, n.b) IS UNIQUE",
                "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Pane) REQUIRE n.a_b IS UNIQUE",
            ],
            named: ["constraint_unique_node_Pane_a_b", "constraint_unique_node_Pane_a_b_4_3"],
            writes: &["CREATE (:Pane {a_b: 1})"],
            refused: "CREATE (:Pane {a_b: 1})",
        },
        Pair {
            what: "INDEXES",
            declared: [
                "CREATE INDEX IF NOT EXISTS FOR ()-[r:KNOWS]-() ON (r.since)",
                "CREATE INDEX IF NOT EXISTS FOR ()-[r:KNOWS]-() ON (r.until)",
            ],
            named: ["rel_range_KNOWS_since", "rel_range_KNOWS_until"],
            writes: &[],
            refused: "",
        },
    ] {
        for (mode, run_it) in MODES {
            let g = graph();
            // Twice: declared again, each is nothing.
            for q in p.declared.iter().chain(&p.declared) {
                run_it(&g, q).unwrap_or_else(|e| panic!("{mode}: `{q}`: {e}"));
            }
            assert_eq!(shown(&g, p.what), names(&p.named), "{mode}: two unnamed rules stand: {:?}", p.declared);
            for q in p.writes {
                ok(&g, q);
            }
            if !p.refused.is_empty() {
                assert!(run(&g, p.refused).is_err(), "{mode}: `{}` breaks `{}`", p.refused, p.declared[1]);
            }
        }
    }
}

/// A made-up name that another rule holds is refused, and what is refused is not declared.
#[test]
fn a_made_up_name_another_rule_holds_is_refused() {
    use SchemaRefusalCode::{ConstraintWithNameAlreadyExists, IndexWithNameAlreadyExists};
    for (holds, stmt, code) in [
        (
            "CREATE CONSTRAINT constraint_unique_node_P_k FOR (q:Q) REQUIRE q.z IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:P) REQUIRE p.k IS UNIQUE",
            ConstraintWithNameAlreadyExists,
        ),
        (
            "CREATE INDEX constraint_unique_node_P_k FOR (q:Q) ON (q.z)",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:P) REQUIRE p.k IS UNIQUE",
            IndexWithNameAlreadyExists,
        ),
        (
            "CREATE CONSTRAINT range_P_k FOR (q:Q) REQUIRE q.z IS UNIQUE",
            "CREATE INDEX IF NOT EXISTS FOR (p:P) ON (p.k)",
            ConstraintWithNameAlreadyExists,
        ),
        // Two unnamed node indexes whose label and properties join to one name.
        (
            "CREATE INDEX IF NOT EXISTS FOR (p:P) ON (p.a, p.b)",
            "CREATE INDEX IF NOT EXISTS FOR (p:P) ON (p.a_b)",
            IndexWithNameAlreadyExists,
        ),
        (
            "CREATE TEXT INDEX IF NOT EXISTS FOR (p:P_a) ON (p.b)",
            "CREATE TEXT INDEX IF NOT EXISTS FOR (p:P) ON (p.a_b)",
            IndexWithNameAlreadyExists,
        ),
    ] {
        for (mode, run_it) in MODES {
            let g = graph();
            ok(&g, holds);
            let before = (shown(&g, "CONSTRAINTS"), shown(&g, "INDEXES"));
            let got = refused_as(run_it(&g, stmt));
            assert_eq!(got, Some(code), "{mode}: `{stmt}` where another rule holds its name");
            assert_eq!((shown(&g, "CONSTRAINTS"), shown(&g, "INDEXES")), before, "{mode}: `{stmt}` declared nothing");
        }
    }
}

/// An equivalent rule makes `IF NOT EXISTS` nothing whatever its name, a made-up name another rule
/// holds or not.
#[test]
fn an_equivalent_rule_is_found_whatever_its_name() {
    for (setup, stmt) in [
        (
            [
                "CREATE CONSTRAINT mine FOR (p:P) REQUIRE p.k IS UNIQUE",
                "CREATE CONSTRAINT constraint_unique_node_P_k FOR (q:Q) REQUIRE q.z IS UNIQUE",
            ],
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:P) REQUIRE p.k IS UNIQUE",
        ),
        (
            ["CREATE INDEX mine FOR (p:P) ON (p.k)", "CREATE INDEX range_P_k FOR (q:Q) ON (q.z)"],
            "CREATE INDEX IF NOT EXISTS FOR (p:P) ON (p.k)",
        ),
        (
            [
                "CREATE CONSTRAINT mine FOR (p:P) REQUIRE p.k IS UNIQUE",
                "CREATE CONSTRAINT range_P_k FOR (q:Q) REQUIRE q.z IS UNIQUE",
            ],
            "CREATE INDEX IF NOT EXISTS FOR (p:P) ON (p.k)",
        ),
    ] {
        for (mode, run_it) in MODES {
            let g = graph();
            for q in setup {
                ok(&g, q);
            }
            let before = (shown(&g, "CONSTRAINTS"), shown(&g, "INDEXES"));
            let r = run_it(&g, stmt);
            assert!(r.is_ok(), "{mode}: `{stmt}` where an equivalent rule stands: {r:?}");
            assert_eq!((shown(&g, "CONSTRAINTS"), shown(&g, "INDEXES")), before, "{mode}: `{stmt}` declared nothing");
        }
    }
}

/// Rules stored under the names an older version made up: declared again they are nothing, another
/// rule of the same label and property is made beside them, and they are dropped by those names.
#[test]
fn a_rule_under_an_older_made_up_name_goes_on_working() {
    for (mode, run_it) in MODES {
        let g = graph();
        ok(&g, "CREATE CONSTRAINT constraint_P_k FOR (p:P) REQUIRE p.k IS UNIQUE");
        ok(&g, "CREATE INDEX rel_range_T FOR ()-[r:T]-() ON (r.a)");
        for q in [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:P) REQUIRE p.k IS UNIQUE",
            "CREATE INDEX IF NOT EXISTS FOR ()-[r:T]-() ON (r.a)",
        ] {
            run_it(&g, q).unwrap_or_else(|e| panic!("{mode}: `{q}`: {e}"));
        }
        assert_eq!(shown(&g, "CONSTRAINTS"), names(&["constraint_P_k"]), "{mode}: declared again, nothing is made");
        assert_eq!(shown(&g, "INDEXES"), names(&["constraint_P_k", "rel_range_T"]), "{mode}: nor an index");

        for q in [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:P) REQUIRE p.k IS NOT NULL",
            "CREATE INDEX IF NOT EXISTS FOR ()-[r:T]-() ON (r.b)",
        ] {
            run_it(&g, q).unwrap_or_else(|e| panic!("{mode}: `{q}`: {e}"));
        }
        assert_eq!(shown(&g, "CONSTRAINTS"), names(&["constraint_P_k", "constraint_exists_node_P_k"]), "{mode}");
        assert_eq!(shown(&g, "INDEXES"), names(&["constraint_P_k", "rel_range_T", "rel_range_T_b"]), "{mode}");

        for q in ["DROP CONSTRAINT constraint_P_k", "DROP INDEX rel_range_T"] {
            run_it(&g, q).unwrap_or_else(|e| panic!("{mode}: `{q}`: {e}"));
        }
        assert_eq!(shown(&g, "CONSTRAINTS"), names(&["constraint_exists_node_P_k"]), "{mode}: dropped by its name");
        assert_eq!(shown(&g, "INDEXES"), names(&["rel_range_T_b"]), "{mode}: dropped by its name");
    }
}
