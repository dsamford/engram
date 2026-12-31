//! AN ARM OF A UNION IN A CALL'S BODY READS WHAT THE ARMS BEFORE IT WROTE.
//!
//! The arms run one after another over one outer row, in one transaction. Each
//! was seeded with that row as the first arm found it, so two arms that count
//! a node up left it counted up once, and an arm that asked for a label the
//! arm before it had set found none. By the row's own name of a node, and by
//! what a list, a map or a path of the row holds; in the statement's own
//! transaction and in batches.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn autocommit(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    let rows = r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit `{src}`: {e:?}"));
    rows
}

/// Two `:A` nodes counted 0, each with a relationship of its own.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    autocommit(&g, "UNWIND [1, 2] AS k CREATE (:A {k: k, n: 0})-[:T {n: 0}]->(:B {k: k})");
    g
}

const COUNTED: &str = "MATCH (a:A)-[t:T]->() RETURN a.n + t.n AS n ORDER BY a.k";
const BEHIND: [&str; 3] = ["", " IN TRANSACTIONS", " IN TRANSACTIONS OF 1 ROW"];

#[test]
fn an_arm_counts_on_from_the_arm_before_it() {
    let mut wrong: Vec<String> = Vec::new();
    // What comes before the CALL, what imports, and what each arm does.
    for (what, before, import, arm) in [
        ("a node", "MATCH (a:A)", "WITH a", "SET a.n = a.n + 1"),
        ("a relationship", "MATCH (:A)-[t:T]->()", "WITH t", "SET t.n = t.n + 1"),
        ("a list", "MATCH (a:A) WITH [a] AS l", "WITH l", "UNWIND l AS x SET x.n = x.n + 1"),
        ("a map", "MATCH (a:A) WITH {it: a} AS m", "WITH m", "WITH m, m.it AS x SET x.n = m.it.n + 1"),
        ("a path", "MATCH p = (:A)-[:T]->()", "WITH p", "UNWIND relationships(p) AS x SET x.n = x.n + 1"),
        ("a FOREACH's list", "MATCH (a:A) WITH [a] AS l", "WITH l", "FOREACH (x IN l | SET x.n = x.n + 1)"),
    ] {
        for behind in BEHIND {
            for arms in [2, 3] {
                let body: Vec<String> = (0..arms).map(|k| format!("{import} {arm} RETURN {k} AS r")).collect();
                let src = format!("{before} CALL {{ {} }}{behind} RETURN r", body.join(" UNION ALL "));
                let g = graph();
                let rows = autocommit(&g, &src).len();
                assert_eq!(rows, 2 * arms as usize, "{src}: a row for each arm of each row");
                let got = autocommit(&g, COUNTED);
                if got != vec![vec![Value::Int(arms)]; 2] {
                    wrong.push(format!("{what}, {arms} arms{behind}: {got:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "an arm wrote over what the arm before it wrote: {wrong:#?}");
}

#[test]
fn an_arm_that_reads_is_answered_what_the_arm_before_it_wrote() {
    let int = |ns: [i64; 2]| ns.map(|n| vec![Value::Int(n)]).to_vec();
    for behind in BEHIND {
        for (what, body, want) in [
            ("a property", "WITH a SET a.n = 7 RETURN 1 AS r UNION ALL WITH a RETURN a.n AS r", [1, 7]),
            ("a label tested", "WITH a SET a:Seen RETURN 1 AS r UNION ALL WITH a WHERE a:Seen RETURN 2 AS r", [1, 2]),
            ("a label said again", "WITH a SET a:Seen RETURN 1 AS r UNION ALL WITH a MATCH (a:Seen) RETURN 2 AS r", [1, 2]),
            ("a list of its own", "WITH a SET a.n = 7 RETURN 1 AS r UNION ALL WITH a WITH [a] AS l RETURN l[0].n AS r", [1, 7]),
        ] {
            let g = graph();
            let src = format!("MATCH (a:A {{k: 1}}) CALL {{ {body} }}{behind} RETURN r");
            assert_eq!(autocommit(&g, &src), int(want), "{what}{behind}: an arm did not read what the arm before it wrote");
        }
    }
}

/// The scoped form imports the same row; and the outer row goes on as every arm left it.
#[test]
fn the_scoped_form_and_the_clauses_after_read_the_same() {
    for behind in BEHIND {
        let g = graph();
        let src = format!(
            "MATCH (a:A {{k: 1}}) CALL (a) {{ SET a.n = a.n + 1 RETURN 1 AS r UNION SET a.n = a.n + 1 RETURN 2 AS r }}{behind} \
             RETURN r, a.n AS n ORDER BY r"
        );
        let two = Value::Int(2);
        assert_eq!(autocommit(&g, &src), vec![vec![Value::Int(1), two.clone()], vec![two.clone(), two.clone()]], "{src}");
    }
}
