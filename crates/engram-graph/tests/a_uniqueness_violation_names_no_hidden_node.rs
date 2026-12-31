//! Constraint errors name no hidden node (remediation plan M9). A uniqueness
//! refusal named the node or relationship already holding the value — `…
//! already exists on node 17` — so a session that may not see that entity
//! learned its id, and an id is what the parameter forgery the posture review
//! found (H2) started from. Under any scope, and under none, the refusal says
//! that a value already exists and names no entity. That the value exists is
//! still said — the constraint refuses the write because of it — as Neo4j
//! says it.
//!
//! And the constraint holds under a scope: its checks read the graph as it is,
//! not as the statement may see it. A scope that strips a property from what a
//! session reads stripped it from the entity the check compared against, and
//! the duplicate went in.
//!
//! No refusal a constraint makes names its label or properties, or says which
//! kind of constraint it is, to a session that may not read one of those
//! properties — the uniqueness refusal, nor the refusal of a write lacking a
//! property a `NOT NULL` or `NODE KEY` constraint requires.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn run(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new()))
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    run(g, s, src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn count(g: &Graph, src: &str) -> i64 {
    match ok(g, None, src).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{src}: {other:?}"),
        },
        other => panic!("{src}: {other:?}"),
    }
}

/// A refusal that says a value exists and names no entity: no id, and so no
/// digit — every name in these graphs is spelled without one.
fn names_no_entity(what: &str, e: &str) {
    assert!(e.contains("a value already exists"), "{what}: {e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "{what}: an id is named: {e}");
    assert!(!e.contains("on node") && !e.contains("on relationship"), "{what}: {e}");
}

/// A refusal to a session that is not shown the constraint: that one refused
/// the write, and nothing more.
fn says_only_that_it_was_refused(what: &str, e: &str) {
    assert!(e.ends_with("constraint violation: a constraint refused the write"), "{what}: {e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "{what}: an id is named: {e}");
}

/// ann and bob are people; spy is a person who is also a secret, and holds
/// the email and the payment reference a restricted session will try to
/// write again.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for ddl in [
        "CREATE CONSTRAINT person_email FOR (n:Person) REQUIRE n.email IS UNIQUE",
        "CREATE CONSTRAINT paid_ref FOR ()-[r:PAID]-() REQUIRE r.ref IS UNIQUE",
        "CREATE (ann:Person {name: 'ann', email: 'ann@x'}), (bob:Person {name: 'bob', email: 'bob@x'}), \
         (spy:Person:Secret {name: 'spy', email: 'spy@x'}), (spy)-[:PAID {ref: 'ref-spy'}]->(bob)",
    ] {
        ok(&g, None, ddl);
    }
    g
}

#[test]
fn a_uniqueness_violation_names_no_hidden_node() {
    let g = graph();
    let secret = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        ..AccessScope::default()
    });
    let people = Arc::new(AccessScope {
        labels: Visibility { only: Some(set(&["Person"])), hidden: set(&["Secret"]) },
        types: Visibility { only: Some(set(&["PAID"])), hidden: BTreeSet::new() },
        denied_props: BTreeSet::new(),
    });
    // The spy is not there for either session; its email and its payment's
    // reference are refused all the same, and nothing names it.
    for (who, s) in [("secret", &secret), ("people", &people)] {
        assert!(ok(&g, Some(s), "MATCH (n {email: 'spy@x'}) RETURN n").is_empty(), "{who} sees the spy");
        for (what, q) in [
            ("a created node", "CREATE (:Person {name: 'eve', email: 'spy@x'})"),
            ("a node set to it", "MATCH (n:Person {name: 'ann'}) SET n.email = 'spy@x'"),
            (
                "a created relationship",
                "MATCH (a:Person {name: 'ann'}), (b:Person {name: 'bob'}) CREATE (a)-[:PAID {ref: 'ref-spy'}]->(b)",
            ),
        ] {
            let e = run(&g, Some(s), q).err().unwrap_or_else(|| panic!("{who}: {what} was written"));
            names_no_entity(&format!("{who}: {what}"), &e);
        }
    }
    // Under no scope the refusal is the same: what it names does not depend
    // on who is asking.
    let e = run(&g, None, "CREATE (:Person {name: 'eve', email: 'ann@x'})").expect_err("a duplicate");
    names_no_entity("no scope", &e);
    assert!(e.contains("`Person`.(`email`)"), "the constraint's label and property are named: {e}");

    // The population walk (a constraint written before the marker rows)
    // refuses the same way.
    let store = Store::new();
    let legacy = Graph::new(store.clone(), Realm(7), Namespace(1));
    ok(&legacy, None, "CREATE (:Person:Secret {name: 'spy', email: 'spy@x'}), (:Person {name: 'ann', email: 'ann@x'})");
    let kv = KeyPrefix { realm: Realm(7), namespace: Namespace(1), kind: Kind::KV, partition: Partition(0) };
    store
        .put(
            &kv,
            b"con:legacy",
            StoredValue::Plain(br#"{"kind":"unique","label":"Person","props":["email"]}"#.to_vec()),
        )
        .expect("a constraint row without its marker rows");
    let legacy = Graph::new(store, Realm(7), Namespace(1));
    let e = run(&legacy, Some(&secret), "CREATE (:Person {name: 'eve', email: 'spy@x'})").expect_err("the walk holds");
    names_no_entity("the walk", &e);

    // Nor is a constraint created over a population a hidden node breaks: a
    // session that cannot see every node declares none (L-1109), before its
    // population is read, and names no node.
    let e = run(&g, Some(&secret), "CREATE CONSTRAINT person_nick FOR (n:Person) REQUIRE n.nick IS NOT NULL")
        .expect_err("no person has a nick");
    assert!(e.contains("`CREATE CONSTRAINT` is refused") && !e.contains("lacks"), "{e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "an id is named: {e}");

    // Nothing was written.
    assert_eq!(count(&g, "MATCH (n:Person {email: 'spy@x'}) RETURN count(n)"), 1);
    assert_eq!(count(&g, "MATCH ()-[r:PAID {ref: 'ref-spy'}]->() RETURN count(r)"), 1);
    assert_eq!(count(&legacy, "MATCH (n:Person {email: 'spy@x'}) RETURN count(n)"), 1);
    // The control: a value nobody holds is written by the same sessions.
    ok(&g, Some(&secret), "CREATE (:Person {name: 'eve', email: 'eve@x'})");
    ok(&g, Some(&people), "MATCH (a:Person {name: 'ann'}), (b:Person {name: 'bob'}) CREATE (a)-[:PAID {ref: 'ref-ann'}]->(b)");
}

/// A session that may not read `email` sets a label that puts a node under a
/// uniqueness constraint on it. The check compared the node's email with the
/// one already holding it — read through the session's scope, so without the
/// email — and let the duplicate in. So did a constraint created by that
/// session over a population already holding two; that session now declares
/// none over `email`, and with no scope the population still refuses it. A
/// scope that hides a label declares no constraint at all (L-1109): a
/// constraint is built over the population as it is stored, so a duplicate a
/// hidden node holds refused it, and the refusal told the session that a node
/// it cannot see holds a visible one's value.
#[test]
fn a_uniqueness_constraint_holds_under_a_scope_that_denies_its_property() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE CONSTRAINT customer_email FOR (n:Juniper) REQUIRE n.email IS UNIQUE",
        "CREATE (:Juniper {name: 'ann', email: 'x@x'}), (:Person {name: 'bob', email: 'x@x'}), \
         (:Lead {name: 'cy', email: 'y@x'}), (:Lead {name: 'dee', email: 'y@x'}), \
         (:Prospect {name: 'eli', email: 'z@x'}), (:Prospect:Secret {name: 'fay', email: 'z@x'})",
    ] {
        ok(&g, None, q);
    }
    let no_email = Arc::new(AccessScope { denied_props: set(&["email"]), ..AccessScope::default() });
    let e = run(&g, Some(&no_email), "MATCH (n:Person {name: 'bob'}) SET n:Juniper")
        .expect_err("bob's email is ann's: the constraint holds");
    says_only_that_it_was_refused("a label set", &e);
    assert!(!e.contains("email"), "the refusal names a property the session may not read: {e}");
    assert_eq!(count(&g, "MATCH (n:Juniper) RETURN count(n)"), 1, "bob is no customer");

    // Nor does it declare one over `email`: refused by name before the
    // population is read, so not for the duplicate it would find
    // (`schema_ddl_naming_a_denied_property_is_refused_before_it_reads_a_value`).
    let e = run(&g, Some(&no_email), "CREATE CONSTRAINT lead_email FOR (n:Lead) REQUIRE n.email IS UNIQUE")
        .expect_err("a constraint over a property the session may not read");
    assert!(e.contains("`email` is not readable by this session") && !e.contains("duplicate"), "{e}");
    assert!(ok(&g, None, "SHOW CONSTRAINTS").iter().all(|r| r[1] != Value::Str("lead_email".into())));
    // With no scope, the duplicate refuses it.
    let e = run(&g, None, "CREATE CONSTRAINT lead_email FOR (n:Lead) REQUIRE n.email IS UNIQUE")
        .expect_err("two leads share an email");
    assert!(e.contains("duplicate"), "{e}");
    assert!(ok(&g, None, "SHOW CONSTRAINTS").iter().all(|r| r[1] != Value::Str("lead_email".into())));
    // Declared under a scope that hides `Secret` and denies no property, it
    // is refused by name before its population is read: that population is
    // what is stored, and fay, hidden, holds eli's email, which its
    // "existing duplicate" told the session. With no scope, the duplicate
    // refuses it.
    let no_secrets = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        ..AccessScope::default()
    });
    let e = run(&g, Some(&no_secrets), "CREATE CONSTRAINT prospect_email FOR (n:Prospect) REQUIRE n.email IS UNIQUE")
        .expect_err("a session that cannot see every prospect");
    assert!(e.contains("`CREATE CONSTRAINT` is refused") && !e.contains("duplicate"), "{e}");
    assert!(ok(&g, None, "SHOW CONSTRAINTS").iter().all(|r| r[1] != Value::Str("prospect_email".into())));
    let e = run(&g, None, "CREATE CONSTRAINT prospect_email FOR (n:Prospect) REQUIRE n.email IS UNIQUE")
        .expect_err("a hidden prospect shares an email");
    assert!(e.contains("duplicate") && !e.chars().any(|c| c.is_ascii_digit()), "{e}");
    assert!(ok(&g, None, "SHOW CONSTRAINTS").iter().all(|r| r[1] != Value::Str("prospect_email".into())));
    // The control: a label that meets no duplicate is set.
    ok(&g, Some(&no_email), "MATCH (n:Lead {name: 'cy'}) SET n:Juniper");
    assert_eq!(count(&g, "MATCH (n:Juniper) RETURN count(n)"), 2);

    // The population walk (a constraint written before its marker rows)
    // holds the same way, and names nothing the session may not read.
    let store = Store::new();
    let legacy = Graph::new(store.clone(), Realm(7), Namespace(1));
    ok(&legacy, None, "CREATE (:Juniper {name: 'ann', email: 'x@x'}), (:Person {name: 'bob', email: 'x@x'})");
    let kv = KeyPrefix { realm: Realm(7), namespace: Namespace(1), kind: Kind::KV, partition: Partition(0) };
    store
        .put(
            &kv,
            b"con:legacy",
            StoredValue::Plain(br#"{"kind":"unique","label":"Juniper","props":["email"]}"#.to_vec()),
        )
        .expect("a constraint row without its marker rows");
    let legacy = Graph::new(store, Realm(7), Namespace(1));
    let e = run(&legacy, Some(&no_email), "MATCH (n:Person {name: 'bob'}) SET n:Juniper")
        .expect_err("bob's email is ann's: the walk holds");
    says_only_that_it_was_refused("the walk", &e);
    assert!(!e.contains("email"), "the refusal names a property the session may not read: {e}");
    assert_eq!(count(&legacy, "MATCH (n:Juniper) RETURN count(n)"), 1, "bob is no customer");
}

/// A write that leaves out a property a `NOT NULL` or `NODE KEY` constraint
/// requires is refused, and the refusal named the constraint's label and
/// properties — `Person`.`id`, `salary` is required — to a session that may
/// not read `salary`, whose `SHOW CONSTRAINTS` leaves that constraint out.
/// Under a scope that denies one of them it names neither; under none it
/// still names both.
#[test]
fn a_required_property_refusal_names_nothing_the_session_may_not_read() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE CONSTRAINT person_pay FOR (n:Person) REQUIRE (n.id, n.salary) IS NODE KEY",
        "CREATE CONSTRAINT customer_email FOR (n:Juniper) REQUIRE n.email IS NOT NULL",
        "CREATE CONSTRAINT paid_ref FOR ()-[r:PAID]-() REQUIRE r.payref IS NOT NULL",
        "CREATE (:Lead {name: 'bob'})",
    ] {
        ok(&g, None, q);
    }
    // None of these names is part of a word a refusal is made of.
    let denied = Arc::new(AccessScope { denied_props: set(&["salary", "email", "payref"]), ..AccessScope::default() });
    let writes = [
        ("a created node", "CREATE (:Person {id: 'x'})"),
        ("a label set", "MATCH (n:Lead {name: 'bob'}) SET n:Juniper"),
        ("a created relationship", "MATCH (a:Lead {name: 'bob'}) CREATE (a)-[:PAID]->(a)"),
    ];
    for (what, q) in writes {
        let e = run(&g, Some(&denied), q).err().unwrap_or_else(|| panic!("{what} was written"));
        says_only_that_it_was_refused(what, &e);
        for name in ["salary", "email", "payref", "Person", "Juniper", "PAID"] {
            assert!(!e.contains(name), "{what}: the refusal names `{name}`: {e}");
        }
    }
    // The constraints themselves are not listed to it.
    assert!(ok(&g, Some(&denied), "SHOW CONSTRAINTS").is_empty());
    // The control: with no scope, the same writes are refused naming both.
    for ((what, q), named) in writes.into_iter().zip(["`Person`.`id`, `salary`", "`Juniper`.`email`", "`PAID`.`payref`"]) {
        let e = run(&g, None, q).err().unwrap_or_else(|| panic!("{what} was written"));
        assert!(e.contains(&format!("{named} is required")), "{what}: {e}");
    }
    assert_eq!(count(&g, "MATCH (n) WHERE n:Person OR n:Juniper RETURN count(n)"), 0, "nothing was written");
}
