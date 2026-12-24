#![allow(non_snake_case)]
//! Fix 45: a top-level `type(r) IN [...]` / `type(r) = '…'` conjunct over an
//! UNTYPED hop folds into the hop's types before any path sees the
//! statement. `MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r)
//! IN ['FRIEND_OF', 'KNOWS', 'WORKS_WITH'] RETURN type(r), count(r)`
//! expanded a 38k-email seed's whole adjacency on the mirror — 6.8 s and
//! +771 MB against Neo4j's 127 ms.
//!
//! A parameter that holds the types folds as the literal does (ledger
//! L-2233): a driver passes a list as a parameter, and an application's entity
//! expansion, `MATCH (n)-[r1]-(hop1) WHERE type(r1) IN $relTypes`, read every
//! relationship of a hub for the twelve types it wanted.
//!
//! A disjunction of such tests over one relationship names the union of
//! their types and folds as one list does (ledger L-2297): an application's
//! prune of legacy conversation edges writes `type(r) IN $legacyEdges OR
//! type(r) = 'TRELLISES'`.
//!
//! Every folded spelling is checked against the hand-typed hop AND against
//! the general path (columnar paths off); the spellings that must not fold
//! are checked against the general path only.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FOLDED: &str = "interp.type filter folded into its hop";
const FOLDED_FROM_A_PARAMETER: &str = "interp.type filter folded into its hop from a parameter";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("u".to_string(), Value::Str("u1".to_string()));
    p.insert(
        "types".to_string(),
        Value::List((vec![Value::Str("KNOWS".into()), Value::Str("WORKS_WITH".into())]).into()),
    );
    p.insert("type".to_string(), Value::Str("KNOWS".into()));
    // What a parameter may hold that is no list of types.
    p.insert("mixed".to_string(), Value::List((vec![Value::Str("KNOWS".into()), Value::Int(7)]).into()));
    p.insert("with_null".to_string(), Value::List((vec![Value::Str("KNOWS".into()), Value::Null]).into()));
    p.insert("none".to_string(), Value::List(Vec::new().into()));
    p.insert("nothing".to_string(), Value::Null);
    p.insert("number".to_string(), Value::Int(7));
    p.insert(
        "many".to_string(),
        Value::List((0..65).map(|i| Value::Str(if i == 0 { "KNOWS".into() } else { format!("T{i}") })).collect::<Vec<_>>().into()),
    );
    p
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, params())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| rows(g, src));
    (r, trace.counters().clone())
}

fn general(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let r = rows(g, src);
    g.set_columnar_scans(true);
    r
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// 3,000 emails of one user (a DECLARED `userId` index seeds them), each
/// mentioning three entities; a few dozen FRIEND_OF / KNOWS / WORKS_WITH
/// edges to contacts, and SPROUTS_FROM edges — the untyped hop's adjacency is
/// dominated by the types the filter drops.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(
        &g,
        "CREATE INDEX udn_user FOR (n:Alder) ON (n.userId)",
    );
    let mut ents = Vec::new();
    for k in 0..30i64 {
        let mut e = BTreeMap::new();
        e.insert("name".to_string(), Value::Str(format!("ent-{k}")));
        ents.push(g.create_node(&["Entity".into()], &e).expect("entity"));
    }
    let mut contacts = Vec::new();
    for k in 0..25i64 {
        let mut c = BTreeMap::new();
        c.insert("name".to_string(), Value::Str(format!("contact-{k:02}")));
        contacts.push(
            g.create_node(&["Alder".into()], &c)
                .expect("contact"),
        );
    }
    for i in 0..3000i64 {
        let mut m = BTreeMap::new();
        m.insert("nodeType".to_string(), Value::Str("email".into()));
        m.insert(
            "userId".to_string(),
            Value::Str(if i % 5 == 4 { "u2".into() } else { "u1".into() }),
        );
        m.insert("nodeId".to_string(), Value::Str(format!("mail-{i:05}")));
        let n = g.create_node(&["Alder".into()], &m).expect("email");
        for j in 0..3usize {
            g.create_rel(
                n,
                "DRIFTS_TO",
                ents[(i as usize * 3 + j) % 30],
                &BTreeMap::new(),
            )
            .expect("mention");
        }
        if i % 40 == 0 {
            g.create_rel(
                n,
                "FRIEND_OF",
                contacts[(i / 40 % 25) as usize],
                &BTreeMap::new(),
            )
            .expect("friend");
        }
        if i % 53 == 0 {
            g.create_rel(
                n,
                "KNOWS",
                contacts[(i / 53 % 25) as usize],
                &BTreeMap::new(),
            )
            .expect("knows");
        }
        if i % 71 == 0 {
            g.create_rel(
                n,
                "WORKS_WITH",
                contacts[(i / 71 % 25) as usize],
                &BTreeMap::new(),
            )
            .expect("works");
        }
        if i % 7 == 0 {
            let mut a = BTreeMap::new();
            a.insert(
                "deadline".to_string(),
                Value::Str(format!("2026-10-{:02}", 1 + (i % 28))),
            );
            let ask = g.create_node(&["Saffron".into()], &a).expect("ask");
            g.create_rel(n, "SPROUTS_FROM", ask, &BTreeMap::new())
                .expect("has ask");
        }
    }
    g
}

fn check_folded(g: &Graph, written: &str, typed: &str) {
    let want_typed = rows(g, typed);
    let want_general = general(g, written);
    assert_eq!(
        want_typed, want_general,
        "the typed spelling and the general path agree: `{written}`"
    );
    let (got, c) = traced(g, written);
    assert_eq!(got, want_typed, "`{written}`");
    assert!(count_of(&c, FOLDED) > 0, "`{written}`: {c:?}");
}

#[test]
fn the_production_count_by_type_folds() {
    let g = corpus();
    check_folded(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN ['FRIEND_OF', 'KNOWS', 'WORKS_WITH'] RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
        "MATCH (n:Alder {userId: $u})-[r:FRIEND_OF|KNOWS|WORKS_WITH]->(t) RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
    );
}

#[test]
fn an_equality_a_reversed_equality_and_a_conjunction_beside_it_fold() {
    let g = corpus();
    check_folded(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) = 'KNOWS' AND t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
        "MATCH (n:Alder {userId: $u})-[r:KNOWS]->(t) WHERE t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
    );
    check_folded(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE 'WORKS_WITH' = type(r) RETURN count(*) AS c",
        "MATCH (n:Alder {userId: $u})-[r:WORKS_WITH]->(t) RETURN count(*) AS c",
    );
    // A duplicated type in the list is one type.
    check_folded(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN ['KNOWS', 'KNOWS', 'FRIEND_OF'] RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r:KNOWS|FRIEND_OF]->(t) RETURN count(r) AS c",
    );
}

/// A PARAMETER THAT HOLDS THE TYPES FOLDS AS THE LITERAL DOES: a list of
/// strings under `IN`, a string under `=` on either side, and in a `CALL {}`
/// body run under a row, as an application's entity expansion writes it.
#[test]
fn a_parameter_that_holds_the_types_folds() {
    let g = corpus();
    for (written, typed) in [
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $types RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS|WORKS_WITH]->(t) RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
        ),
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) = $type AND t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS]->(t) WHERE t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
        ),
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE $type = type(r) RETURN count(*) AS c",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS]->(t) RETURN count(*) AS c",
        ),
        (
            "MATCH (n:Alder {userId: $u}) CALL { WITH n MATCH (n)-[r]-(t) WHERE type(r) IN $types RETURN count(t) AS c } RETURN sum(c) AS c",
            "MATCH (n:Alder {userId: $u}) CALL { WITH n MATCH (n)-[r:KNOWS|WORKS_WITH]-(t) RETURN count(t) AS c } RETURN sum(c) AS c",
        ),
    ] {
        check_folded(&g, written, typed);
        let (_, c) = traced(&g, written);
        assert!(count_of(&c, FOLDED_FROM_A_PARAMETER) > 0, "`{written}`: {c:?}");
    }
    // A literal list is not counted as a parameter's.
    let (_, c) = traced(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN ['KNOWS'] RETURN count(r) AS c",
    );
    assert_eq!((count_of(&c, FOLDED), count_of(&c, FOLDED_FROM_A_PARAMETER)), (1, 0), "{c:?}");
}

/// CONTROL: the spellings whose complement is unbounded, a parameter that
/// holds no list of types (a list with a number or a null in it, an empty
/// list, null, a number or a list under `=`, a list past the bound), a disjunction
/// with an arm that is no type test, an
/// empty list and a var-length hop are left as written and still answer as
/// the general path does.
#[test]
fn the_unfoldable_spellings_are_left_as_written() {
    let g = corpus();
    for src in [
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE NOT type(r) IN ['DRIFTS_TO', 'SPROUTS_FROM'] RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) <> 'DRIFTS_TO' RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $mixed RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $with_null RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $none RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $nothing RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) = $nothing RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) = $number RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) = $types RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN $many RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE NOT type(r) IN $types RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) = 'KNOWS' OR t.name = 'ent-3') RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN [] RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r:DRIFTS_TO]->(t) WHERE type(r) IN ['DRIFTS_TO', 'KNOWS'] RETURN count(r) AS c",
    ] {
        let want = general(&g, src);
        let (got, c) = traced(&g, src);
        assert_eq!(got, want, "`{src}`");
        assert_eq!(count_of(&c, FOLDED), 0, "`{src}`: {c:?}");
    }
}

/// A DISJUNCTION OF TYPE TESTS OVER ONE RELATIONSHIP NAMES THE UNION OF
/// THEIR TYPES (ledger L-2297), and folds as one list does: a parameter's
/// list beside a literal, as an application's prune of legacy conversation
/// edges writes it (`type(r) IN $legacyEdges OR type(r) = 'TRELLISES'`),
/// three equalities, two lists that share a type, and the disjunction as the
/// whole WHERE. CONTROL: a disjunction over two relationships, one with an
/// arm that does not fold, and one with anything else in an arm are left
/// as written and answer as the general path does.
#[test]
fn a_disjunction_of_type_tests_over_one_relationship_folds_as_their_union() {
    let g = corpus();
    for (written, typed) in [
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) IN $types OR type(r) = 'FRIEND_OF') AND t.name IS NOT NULL RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS|WORKS_WITH|FRIEND_OF]->(t) WHERE t.name IS NOT NULL RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
        ),
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) = 'KNOWS' OR type(r) = 'FRIEND_OF' OR 'WORKS_WITH' = type(r)) AND t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS|FRIEND_OF|WORKS_WITH]->(t) WHERE t.name STARTS WITH 'contact-0' RETURN n.nodeId AS id, t.name AS name ORDER BY id, name LIMIT 20",
        ),
        (
            "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE type(r) IN ['KNOWS', 'DRIFTS_TO'] OR type(r) IN ['DRIFTS_TO', 'SPROUTS_FROM'] RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
            "MATCH (n:Alder {userId: $u})-[r:KNOWS|DRIFTS_TO|SPROUTS_FROM]->(t) RETURN type(r) AS relType, count(r) AS cnt ORDER BY relType",
        ),
        (
            "MATCH (n:Alder {userId: $u}) CALL { WITH n MATCH (n)-[r]-(t) WHERE type(r) IN $types OR type(r) = $type RETURN count(t) AS c } RETURN sum(c) AS c",
            "MATCH (n:Alder {userId: $u}) CALL { WITH n MATCH (n)-[r:KNOWS|WORKS_WITH]-(t) RETURN count(t) AS c } RETURN sum(c) AS c",
        ),
    ] {
        check_folded(&g, written, typed);
    }
    // A parameter in one arm is counted as a parameter's fold.
    let (_, c) = traced(
        &g,
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) IN $types OR type(r) = 'FRIEND_OF') RETURN count(r) AS c",
    );
    assert_eq!((count_of(&c, FOLDED), count_of(&c, FOLDED_FROM_A_PARAMETER)), (1, 1), "{c:?}");

    for src in [
        "MATCH (n:Alder {userId: $u})-[r]->(t)-[s]->(x) WHERE (type(r) = 'KNOWS' OR type(s) = 'KNOWS') RETURN count(*) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) = 'KNOWS' OR type(r) IN $mixed) RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) = 'KNOWS' OR type(r) <> 'DRIFTS_TO') RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) IN $types OR (type(r) = 'FRIEND_OF' AND t.name = 'ent-3')) RETURN count(r) AS c",
        "MATCH (n:Alder {userId: $u})-[r]->(t) WHERE (type(r) IN $types OR NOT type(r) IN ['DRIFTS_TO']) RETURN count(r) AS c",
    ] {
        let want = general(&g, src);
        let (got, c) = traced(&g, src);
        assert_eq!(got, want, "`{src}`");
        assert_eq!(count_of(&c, FOLDED), 0, "`{src}`: {c:?}");
    }
}
