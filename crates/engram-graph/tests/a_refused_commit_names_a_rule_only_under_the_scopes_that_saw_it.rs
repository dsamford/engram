//! A commit runs under no session's scope. What its refusal says of a required property is decided
//! by the scopes the transaction's writes were made under: the rule is named where each of them is
//! shown it by `SHOW CONSTRAINTS`, and otherwise the refusal says that a constraint refused the
//! write, and nothing more.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Scope = Option<Arc<AccessScope>>;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// How many rows, or the error, of `q` under `scope`.
fn asked(g: &Graph, scope: &Scope, q: &str) -> Result<usize, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    with_access(scope.clone(), || run_stmt(g, &stmt, BTreeMap::new())).map(|r| r.rows.len()).map_err(|e| e.to_string())
}

fn only(labels: &[&str], denied: &[&str]) -> Scope {
    Some(Arc::new(AccessScope {
        labels: Visibility { only: Some(set(labels)), hidden: BTreeSet::new() },
        denied_props: set(denied),
        ..AccessScope::default()
    }))
}

/// Two people who are also under `Audit`'s rules, and one who is not and has no `page`.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE CONSTRAINT one FOR (a:Audit) REQUIRE a.code IS NOT NULL",
        "CREATE CONSTRAINT two FOR (a:Audit) REQUIRE (a.book, a.page) IS NODE KEY",
        "CREATE CONSTRAINT three FOR ()-[r:SEEN]-() REQUIRE r.at IS NOT NULL",
        "CREATE (:Person:Audit {name: 'ann', code: 1, book: 'b', page: 1})-[:SEEN {at: 1}]->\
         (:Person:Audit {name: 'bob', code: 2, book: 'b', page: 2})",
        "CREATE (:Person {name: 'cat', code: 3, book: 'b'})",
    ] {
        asked(&g, &None, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// Each of `writes` a statement of one transaction, under its own scope and answered; then what its
/// COMMIT, which runs under none, is refused with.
fn refused(g: &Graph, writes: &[(&Scope, &str)]) -> String {
    let mut txn = g.open_txn();
    for (scope, q) in writes {
        let (back, r) = g.with_txn(txn, || asked(g, scope, q));
        r.unwrap_or_else(|e| panic!("a statement was refused before its commit: `{q}`: {e}"));
        txn = back;
    }
    g.commit_owned(txn).expect_err("the commit would break a rule").to_string()
}

const NOTHING_NAMED: &str = "constraint violation: a constraint refused the write";

const NO_CODE: &str = "MATCH (n:Person {name: 'ann'}) SET n.code = null";
const NO_PAGE: &str = "MATCH (n:Person {name: 'ann'}) SET n.page = null";
const NO_AT: &str = "MATCH ()-[r:SEEN]->() SET r.at = null";
/// The same two rules broken by a statement that names no property of theirs.
const AUDITED: &str = "MATCH (n:Person {name: 'cat'}) SET n:Audit";
const UNDATED: &str = "MATCH (a:Person {name: 'ann'}), (b:Person {name: 'bob'}) CREATE (b)-[:SEEN]->(a)";

#[test]
fn a_commit_says_no_more_than_the_listing_said_to_its_writer() {
    let g = graph();
    let people = only(&["Person"], &[]);
    let no_page = only(&["Person", "Audit"], &["page", "at"]);
    let both = only(&["Person", "Audit"], &[]);
    for (scope, q, want) in [
        (&None, NO_CODE, "constraint violation: `Audit`.`code` is required"),
        (&None, NO_PAGE, "constraint violation: `Audit`.`book`, `page` is required"),
        (&None, NO_AT, "constraint violation: `SEEN`.`at` is required"),
        (&both, NO_CODE, "constraint violation: `Audit`.`code` is required"),
        (&both, NO_PAGE, "constraint violation: `Audit`.`book`, `page` is required"),
        (&both, AUDITED, "constraint violation: `Audit`.`book`, `page` is required"),
        (&both, UNDATED, "constraint violation: `SEEN`.`at` is required"),
        // The label not granted.
        (&people, NO_CODE, NOTHING_NAMED),
        (&people, NO_PAGE, NOTHING_NAMED),
        // One of a rule's properties denied: that rule alone is not named.
        (&no_page, NO_CODE, "constraint violation: `Audit`.`code` is required"),
        (&no_page, AUDITED, NOTHING_NAMED),
        (&no_page, UNDATED, NOTHING_NAMED),
    ] {
        assert_eq!(refused(&g, &[(scope, q)]), want, "a COMMIT, its writes under {scope:?}: `{q}`");
        // On its own, a statement is told the same.
        let alone = asked(&g, scope, q).expect_err("the constraint holds");
        assert_eq!(alone, want, "a statement on its own under {scope:?}: `{q}`");
    }
    // One that names a property denied to it is refused before it runs, and told nothing of a rule.
    for (q, denied) in [(NO_PAGE, "`page`"), (NO_AT, "`at`")] {
        let e = asked(&g, &no_page, q).expect_err("denied to it");
        let told = format!("{denied} is not readable by this session");
        assert!(e.contains(&told) && !e.contains("constraint"), "`{q}`: {e}");
    }
}

/// A scope narrowed, or widened, between two statements that each break the rule: one of the two
/// was not shown it. A statement that breaks none takes nothing away.
#[test]
fn a_rule_is_named_only_where_every_scope_it_was_broken_under_saw_it() {
    let g = graph();
    let (people, both) = (only(&["Person"], &[]), only(&["Person", "Audit"], &[]));
    let again = "MATCH (n:Person {name: 'bob'}) SET n.code = null";
    let harmless = "MATCH (n:Person {name: 'bob'}) SET n.seen = true";
    let named = "constraint violation: `Audit`.`code` is required";
    for (writes, want) in [
        ([(&both, NO_CODE), (&people, again)], NOTHING_NAMED),
        ([(&people, NO_CODE), (&None, again)], NOTHING_NAMED),
        ([(&None, NO_CODE), (&both, again)], named),
        ([(&both, NO_CODE), (&people, harmless)], named),
    ] {
        assert_eq!(refused(&g, &writes), want, "the writes: {writes:?}");
    }
}

/// Past eight scopes none is told apart, and nothing is named, though each of them saw the rule.
#[test]
fn a_transaction_written_under_many_scopes_names_nothing() {
    let g = graph();
    let scopes: Vec<Scope> = (0..9).map(|i| only(&["Person", "Audit"], &[&format!("other{i}")])).collect();
    let writes: Vec<(&Scope, &str)> = scopes.iter().map(|s| (s, NO_CODE)).collect();
    assert_eq!(refused(&g, &writes[..8]), "constraint violation: `Audit`.`code` is required", "eight scopes");
    assert_eq!(refused(&g, &writes), NOTHING_NAMED, "nine scopes");
}
