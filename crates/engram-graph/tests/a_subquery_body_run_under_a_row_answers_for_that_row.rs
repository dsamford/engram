//! A subquery body that the pattern path does not take is run by the
//! statement runner under the outer row: its answer is the row's (ledger
//! L-2200).
//!
//! The runner offered the body to its recognisers first, and they read the
//! statement alone, never the seed row. A body one of them claimed was
//! answered as if nothing were bound: `EXISTS { MATCH (u:User {userId:
//! $id})-[:FLOWS_INTO]->(p) RETURN u }` was true of every project that had any
//! member, the row's `p` read as a new variable. Found by the end-set memo's
//! oracle (L-2172), which is such a body.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PASSED_OVER: &str = "interp.recognisers passed over for a seed that binds what the statement reads";

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// 200 projects and 4 users; user `u` is a member of the projects `p % 4 ==
/// u`, so every project has one member and user-1 has 50.
fn corpus(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        run_stmt(
            &g,
            &parse_any("CREATE INDEX user_userId FOR (u:User) ON (u.userId)").expect("parse"),
            BTreeMap::new(),
        )
        .expect("ddl");
    }
    let mut projects = Vec::new();
    for p in 0..200i64 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("proj-{p:04}")));
        projects.push(g.create_node(&["Aster".into()], &m).expect("project"));
    }
    for u in 0..4i64 {
        let mut m = BTreeMap::new();
        m.insert("userId".to_string(), s(&format!("user-{u}")));
        let user = g.create_node(&["User".into()], &m).expect("user");
        for p in 0..200i64 {
            if p % 4 == u {
                g.create_rel(user, "FLOWS_INTO", projects[p as usize], &BTreeMap::new()).expect("member");
            }
        }
    }
    g
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let mut params = BTreeMap::new();
    params.insert("userId".to_string(), s("user-1"));
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, params)
            .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count(n: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(n)]]
}

/// user-1's projects, read by a plain MATCH.
fn user_1s(g: &Graph) -> Vec<Vec<Value>> {
    traced(g, "MATCH (:User {userId: $userId})-[:FLOWS_INTO]->(p:Aster) RETURN p.id AS id ORDER BY id").0
}

#[test]
fn an_exists_body_with_a_return_is_true_only_of_the_rows_it_reaches() {
    for indexed in [false, true] {
        let g = corpus(indexed);
        let want = user_1s(&g);
        assert_eq!(want.len(), 50);
        for body in [
            "MATCH (u:User {userId: $userId})-[m:FLOWS_INTO]->(p) RETURN u",
            "MATCH (p)<-[m:FLOWS_INTO]-(u:User {userId: $userId}) RETURN u",
            "MATCH (u:User {userId: $userId})-[:FLOWS_INTO]->(p) RETURN u.userId",
            "MATCH (u:User {userId: $userId})-[m:FLOWS_INTO]->(p) RETURN p",
            "MATCH (u:User {userId: $userId})-[m:FLOWS_INTO]->(p) RETURN m, u",
            "MATCH (:User {userId: $userId})-[m:FLOWS_INTO]->(p) WHERE p.id IS NOT NULL RETURN m",
            "MATCH (u:User {userId: $userId}) MATCH (u)-[:FLOWS_INTO]->(p)",
        ] {
            let src = format!("MATCH (p:Aster) WHERE EXISTS {{ {body} }} RETURN p.id AS id ORDER BY id");
            let (rows, _) = traced(&g, &src);
            assert_eq!(rows, want, "indexed {indexed}: `{body}`");
        }
    }
}

#[test]
fn a_count_body_with_a_return_counts_the_rows_paths() {
    for indexed in [false, true] {
        let g = corpus(indexed);
        let (rows, c) = traced(
            &g,
            "MATCH (p:Aster) RETURN sum(COUNT { MATCH (u:User {userId: $userId})-[:FLOWS_INTO]->(p) RETURN u }) AS n",
        );
        assert_eq!(rows, count(50), "indexed {indexed}: {c:#?}");
    }
}

/// A body that reads nothing the row binds is still the recognisers' to
/// claim: the row's `p` is not among its names.
#[test]
fn a_body_reading_nothing_of_the_row_is_still_offered_to_the_recognisers() {
    let g = corpus(true);
    let (rows, c) = traced(
        &g,
        "MATCH (p:Aster) WHERE EXISTS { MATCH (u:User {userId: $userId}) RETURN u } RETURN count(p)",
    );
    assert_eq!(rows, count(200));
    assert_eq!(c.get(PASSED_OVER).copied().unwrap_or(0), 0, "{c:#?}");
    let (rows, _) = traced(
        &g,
        "MATCH (p:Aster) WHERE EXISTS { MATCH (u:User {userId: 'nobody'}) RETURN u } RETURN count(p)",
    );
    assert_eq!(rows, count(0));
}

/// A CALL body that imports the row's node answers for it, as it did.
#[test]
fn a_call_body_importing_the_row_answers_for_it() {
    let g = corpus(true);
    let (rows, _) = traced(
        &g,
        "MATCH (p:Aster) CALL { WITH p MATCH (u:User {userId: $userId})-[:FLOWS_INTO]->(p) RETURN u } RETURN count(*)",
    );
    assert_eq!(rows, count(50));
}
