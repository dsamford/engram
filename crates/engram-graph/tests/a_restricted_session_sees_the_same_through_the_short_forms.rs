//! Label expressions and a WHERE inside a pattern, in a session that sees part
//! of a graph. Each short form is held to the statement it stands for written
//! out: the same rows, or the same refusal word for word. And what a session
//! may not see is in none of them, which the same statements answer to a
//! session that may.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{AccessScope, Graph, Visibility, WriteScope, run_query, with_access, with_write_scope};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Scope = Option<Arc<AccessScope>>;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// The rows, or the refusal in full.
fn outcome(g: &Graph, s: &Scope, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    with_access(s.clone(), || run_query(g, &stmt, BTreeMap::new()))
        .map(|r| r.rows)
        .map_err(|e| format!("{e:?}"))
}

/// What is hidden from one session or another has `dark` in its name: a node
/// of `Secret` alone, one of `A` and `Secret`, and the ends of a `COVERT`
/// relationship alone. `p` is the property one session may not read.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE (:A {name: 'a1', p: 1}), (:A {name: 'a2', p: 2}), (:B {name: 'b1', p: 1}), ({name: 'plain', p: 1})",
        "CREATE (:Secret {name: 'dark label', p: 1}), (:A:Secret {name: 'dark both', p: 1})",
        "MATCH (a:A {name: 'a1'}), (b:B {name: 'b1'}) CREATE (a)-[:OPEN {w: 1}]->(b)",
        "MATCH (a:A {name: 'a2'}), (b:B {name: 'b1'}) CREATE (a)-[:COVERT {w: 2}]->(b)",
        "MATCH (a:A {name: 'a1'}), (s:Secret {name: 'dark label'}) CREATE (a)-[:OPEN {w: 3}]->(s)",
    ] {
        outcome(&g, &None, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

fn sessions() -> Vec<(&'static str, Scope)> {
    let only = |xs: &[&str]| Visibility {
        only: Some(set(xs)),
        hidden: BTreeSet::new(),
    };
    let hides = |xs: &[&str]| Visibility {
        only: None,
        hidden: set(xs),
    };
    let scope = |labels: Visibility, types: Visibility, denied: &[&str]| {
        Some(Arc::new(AccessScope {
            labels,
            types,
            denied_props: set(denied),
        }))
    };
    vec![
        ("sees all", None),
        ("a hidden label", scope(hides(&["Secret"]), Visibility::all(), &[])),
        ("only some labels", scope(only(&["A", "B"]), Visibility::all(), &[])),
        ("a hidden type", scope(Visibility::all(), hides(&["COVERT"]), &[])),
        ("a denied property", scope(Visibility::all(), Visibility::all(), &["p"])),
        ("all of these", scope(hides(&["Secret"]), hides(&["COVERT"]), &["p"])),
    ]
}

/// Each short form and what it stands for.
const FORMS: &[(&str, &str)] = &[
    ("MATCH (n:A|Secret) RETURN n.name AS v", "MATCH (n) WHERE n:A OR n:Secret RETURN n.name AS v"),
    ("MATCH (n:!Secret) RETURN n.name AS v", "MATCH (n) WHERE NOT n:Secret RETURN n.name AS v"),
    ("MATCH (n:A&!Secret) RETURN n.name AS v", "MATCH (n:A) WHERE NOT n:Secret RETURN n.name AS v"),
    ("MATCH (n:%) RETURN n.name AS v", "MATCH (n) WHERE size(labels(n)) > 0 RETURN n.name AS v"),
    ("MATCH (n:!%) RETURN n.name AS v", "MATCH (n) WHERE NOT size(labels(n)) > 0 RETURN n.name AS v"),
    ("MATCH (n:%) RETURN count(n) AS v", "MATCH (n) WHERE size(labels(n)) > 0 RETURN count(n) AS v"),
    ("MATCH (n:A|Secret) RETURN count(n) AS v", "MATCH (n) WHERE n:A OR n:Secret RETURN count(n) AS v"),
    ("MATCH (n:A WHERE n.p = 1) RETURN n.name AS v", "MATCH (n:A) WHERE n.p = 1 RETURN n.name AS v"),
    ("MATCH (n:A|Secret) RETURN n AS v", "MATCH (n) WHERE n:A OR n:Secret RETURN n AS v"),
    ("MATCH (n) WHERE n:A|Secret RETURN n.name AS v", "MATCH (n) WHERE n:A OR n:Secret RETURN n.name AS v"),
    ("MATCH (n) RETURN n:!Secret AS v, count(*) AS c", "MATCH (n) RETURN NOT n:Secret AS v, count(*) AS c"),
    ("MATCH (a)-[r:!COVERT]->(b) RETURN a.name AS v, b.name AS w", "MATCH (a)-[r]->(b) WHERE NOT r:COVERT RETURN a.name AS v, b.name AS w"),
    ("MATCH (a)-[r:!OPEN]->(b) RETURN a.name AS v, b.name AS w", "MATCH (a)-[r]->(b) WHERE NOT r:OPEN RETURN a.name AS v, b.name AS w"),
    ("MATCH (a)-[r:%]->(b) RETURN a.name AS v, b.name AS w", "MATCH (a)-[r]->(b) RETURN a.name AS v, b.name AS w"),
    ("MATCH (a)-[r:%]->(b) RETURN count(r) AS v", "MATCH (a)-[r]->(b) RETURN count(r) AS v"),
    ("MATCH (a)-[r WHERE r.w > 1]->(b) RETURN a.name AS v, b.name AS w", "MATCH (a)-[r]->(b) WHERE r.w > 1 RETURN a.name AS v, b.name AS w"),
    (
        "MATCH (a:A) WHERE (a)-[:OPEN]->(:Secret|B) RETURN a.name AS v",
        "MATCH (a:A) WHERE EXISTS { (a)-[:OPEN]->(z) WHERE z:Secret OR z:B } RETURN a.name AS v",
    ),
    (
        "MATCH (a:A) WHERE NOT (a)-->(:!B) RETURN a.name AS v",
        "MATCH (a:A) WHERE NOT EXISTS { (a)-->(z) WHERE NOT z:B } RETURN a.name AS v",
    ),
    (
        "MATCH (a:A) RETURN a.name AS v, [(a)-->(z:!B WHERE z.p = 1) | z.name] AS w",
        "MATCH (a:A) RETURN a.name AS v, [(a)-->(z) WHERE NOT z:B AND z.p = 1 | z.name] AS w",
    ),
    (
        "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-[:!OPEN]->() } AS w",
        "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-[r]->() WHERE NOT r:OPEN } AS w",
    ),
    (
        "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-->(z:Secret|B) } AS w",
        "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-->(z) WHERE z:Secret OR z:B } AS w",
    ),
    (
        "MATCH (a:B) OPTIONAL MATCH (a)<-[r:!OPEN]-(z:%) RETURN a.name AS v, z.name AS w",
        "MATCH (a:B) OPTIONAL MATCH (a)<-[r]-(z) WHERE NOT r:OPEN AND size(labels(z)) > 0 RETURN a.name AS v, z.name AS w",
    ),
    // A UNION in a subquery, what one session may not see in one arm alone.
    (
        "MATCH (a:A) WHERE EXISTS { MATCH (a)-->(z:Secret) RETURN 1 AS x UNION MATCH (a)-[:COVERT]->(z) RETURN 1 AS x } \
         RETURN a.name AS v",
        "MATCH (a:A) WHERE EXISTS { MATCH (a)-->(z:Secret) RETURN 1 AS x } OR EXISTS { MATCH (a)-[:COVERT]->(z) RETURN 1 AS x } \
         RETURN a.name AS v",
    ),
    (
        "MATCH (a:A) WHERE EXISTS { MATCH (a)-->(z:B) RETURN 1 AS x UNION MATCH (a)-->(z) WHERE z.p = 1 RETURN 1 AS x } \
         RETURN a.name AS v",
        "MATCH (a:A) WHERE EXISTS { MATCH (a)-->(z:B) RETURN 1 AS x } OR EXISTS { MATCH (a)-->(z) WHERE z.p = 1 RETURN 1 AS x } \
         RETURN a.name AS v",
    ),
    (
        "MATCH (a:A) RETURN a.name AS v, \
         COUNT { MATCH (a)-->(z:Secret) RETURN 1 AS x UNION ALL MATCH (a)-->(z:B) RETURN 1 AS x } AS w",
        "MATCH (a:A) RETURN a.name AS v, \
         COUNT { MATCH (a)-->(z:Secret) RETURN 1 AS x } + COUNT { MATCH (a)-->(z:B) RETURN 1 AS x } AS w",
    ),
];

#[test]
fn every_session_is_answered_as_by_the_form_written_out() {
    let g = graph();
    for (who, scope) in sessions() {
        for (short, whole) in FORMS {
            assert_eq!(outcome(&g, &scope, short), outcome(&g, &scope, whole), "{who}: `{short}`");
        }
    }
}

/// What a session is told, as text: a name, a count, a whole node.
fn told(g: &Graph, scope: &Scope, q: &str) -> String {
    format!("{:?}", outcome(g, scope, q))
}

/// NOTHING HIDDEN IS IN ANY ANSWER of the sessions it is hidden from.
#[test]
fn no_short_form_tells_a_session_what_is_hidden_from_it() {
    let g = graph();
    for (who, scope) in sessions() {
        if !["a hidden label", "only some labels", "all of these"].contains(&who) {
            continue;
        }
        for (short, _) in FORMS {
            let answer = told(&g, &scope, short);
            assert!(!answer.contains("dark label"), "{who}: `{short}`: {answer}");
        }
    }
}

/// THE CONTROL: a session with no scope is told another answer to each of
/// these than the session named. With the enforcer left out the two are one,
/// and this fails, where the equalities above would still hold.
#[test]
fn each_restriction_changes_an_answer() {
    let g = graph();
    let sessions: BTreeMap<&str, Scope> = sessions().into_iter().collect();
    for (who, q) in [
        ("a hidden label", "MATCH (n:A|Secret) RETURN n.name AS v"),
        ("a hidden label", "MATCH (n:%) RETURN count(n) AS v"),
        ("a hidden label", "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-->(z:Secret|B) } AS w"),
        ("only some labels", "MATCH (n:!A) RETURN n.name AS v"),
        ("a hidden type", "MATCH (a)-[r:!OPEN]->(b) RETURN a.name AS v, b.name AS w"),
        ("a hidden type", "MATCH (a)-[r:%]->(b) RETURN count(r) AS v"),
        ("a hidden type", "MATCH (a:A) RETURN a.name AS v, COUNT { (a)-[:!OPEN]->() } AS w"),
        ("a hidden label", "MATCH (a:A) RETURN a.name AS v, COUNT { MATCH (a)-->(z:Secret) RETURN 1 AS x UNION ALL MATCH (a)-->(z:B) RETURN 1 AS x } AS w"),
        ("a hidden type", "MATCH (a:A) WHERE EXISTS { MATCH (a)-[:COVERT]->(z) RETURN 1 AS x UNION MATCH (a)-->(z:Nothing) RETURN 1 AS x } RETURN a.name AS v"),
        ("a denied property", "MATCH (a:A) WHERE EXISTS { MATCH (a)-->(z:Nothing) RETURN 1 AS x UNION MATCH (a)-->(z) WHERE z.p = 1 RETURN 1 AS x } RETURN a.name AS v"),
        ("a denied property", "MATCH (n:A WHERE n.p = 1) RETURN n.name AS v"),
        ("a denied property", "MATCH (a:A) RETURN a.name AS v, [(a)-->(z:!B WHERE z.p = 1) | z.name] AS w"),
    ] {
        assert_ne!(told(&g, &sessions[who], q), told(&g, &None, q), "{who}: `{q}`");
    }
}

/// A SESSION THAT MAY WRITE NOTHING reads to a FINISH, and is refused an update
/// before one in the words it is refused the update alone.
#[test]
fn a_session_that_may_only_read_finishes_a_read_and_no_write() {
    let g = graph();
    let nothing = Visibility {
        only: Some(BTreeSet::new()),
        hidden: BTreeSet::new(),
    };
    let reads_alone = Arc::new(WriteScope {
        labels: nothing.clone(),
        types: nothing,
        may_delete: false,
        ..WriteScope::unrestricted()
    });
    let held = |q: &str| with_write_scope(Some(reads_alone.clone()), || outcome(&g, &None, q));
    assert_eq!(held("MATCH (n) FINISH"), Ok(Vec::new()));
    for update in [
        "MATCH (n:A) SET n.x = 1",
        "MATCH (n:A) REMOVE n.p",
        "MATCH (n:A) DETACH DELETE n",
        "CREATE (:A {name: 'new'})",
        "MERGE (n:A {name: 'new'})",
    ] {
        let refused = held(update).expect_err(update);
        assert_eq!(held(&format!("{update} FINISH")).expect_err(update), refused, "`{update}`");
    }
    // The control: it is this session that is refused.
    outcome(&g, &None, "MATCH (n:A) SET n.x = 1 FINISH").expect("a session that may write");
}
