//! What a statement does to its graph — the procedures it calls, whether it
//! deletes, whether it writes otherwise — read from its syntax at every
//! nesting (remediation plan H3). The server authorizes a statement by this,
//! so a call or a delete nested in a `CALL` body, a union arm, a `FOREACH` or
//! an `EXISTS` subquery must be seen exactly as one at the top.

use engram_cypher::{Effects, parse_any};

fn effects(q: &str) -> Effects {
    parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}")).effects()
}

fn procs(q: &str) -> Vec<String> {
    effects(q).procedures.into_iter().collect()
}

#[test]
fn every_procedure_call_is_found_however_deeply_it_is_nested() {
    for q in [
        "CALL db.labels()",
        "CALL db.labels() YIELD label RETURN label",
        "CALL { CALL db.labels() YIELD label RETURN label } RETURN label",
        "MATCH (n) CALL { WITH n CALL { CALL db.labels() YIELD label RETURN label } RETURN label } RETURN label",
        "RETURN 1 AS x UNION CALL db.labels() YIELD label RETURN label AS x",
        "MATCH (n) WHERE EXISTS { CALL db.labels() YIELD label RETURN label } RETURN n",
        "MATCH (n) RETURN COUNT { CALL db.labels() YIELD label RETURN label } AS c",
    ] {
        assert_eq!(procs(q), ["db.labels"], "{q}");
    }
    assert_eq!(procs("CALL db.labels() YIELD label CALL db.relationshipTypes() YIELD relationshipType RETURN 1"), [
        "db.labels",
        "db.relationshiptypes"
    ]);
    assert!(procs("MATCH (n) RETURN n").is_empty());
}

#[test]
fn a_delete_and_a_write_are_told_apart_wherever_they_are() {
    let d = |q: &str| {
        let e = effects(q);
        (e.deletes, e.writes)
    };
    assert_eq!(d("MATCH (n) DETACH DELETE n"), (true, false));
    assert_eq!(d("MATCH ()-[r]->() DELETE r"), (true, false));
    assert_eq!(d("MATCH (n) FOREACH (x IN [n] | DELETE x)"), (true, false));
    assert_eq!(d("CALL { MATCH (n) DELETE n RETURN count(*) AS c } RETURN c"), (true, false));
    assert_eq!(d("MATCH (n) SET n.x = 1"), (false, true));
    assert_eq!(d("MATCH (n) REMOVE n:L"), (false, true));
    assert_eq!(d("CREATE (:L)"), (false, true));
    assert_eq!(d("MERGE (:L {k: 1})"), (false, true));
    assert_eq!(d("MATCH (n) FOREACH (x IN [n] | SET x.y = 1)"), (false, true));
    assert_eq!(d("MATCH (n) SET n.x = 1 DELETE n"), (true, true));
    assert_eq!(d("MATCH (n) RETURN n"), (false, false));
}

#[test]
fn a_lone_call_is_a_call_and_nothing_else() {
    let lone = |q: &str| match parse_any(q).expect("parses") {
        engram_cypher::Stmt::Query(q) => q.lone_call().map(str::to_string),
        _ => None,
    };
    assert_eq!(lone("CALL engram.checkpoint()").as_deref(), Some("engram.checkpoint"));
    assert_eq!(lone("CALL engram.checkpoint() YIELD tail RETURN tail").as_deref(), Some("engram.checkpoint"));
    assert_eq!(lone("MATCH (n) CALL engram.checkpoint() YIELD tail RETURN tail"), None);
    assert_eq!(lone("CALL engram.checkpoint() YIELD tail MATCH (n) RETURN n, tail"), None);
    assert_eq!(lone("RETURN 1"), None);
}
