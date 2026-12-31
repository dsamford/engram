//! `SHOW INDEXES` and `SHOW CONSTRAINTS` held to the session's scope
//! (remediation plan M8). The catalogue listing named every index and
//! constraint in the graph, so a session that may not see `Secret` nodes, a
//! `COVERT` relationship or anyone's `salary` read those names from it all
//! the same. An entry naming a label or relationship type the session cannot
//! see, or a property it may not read, is left out, as the entity or the
//! property is left out of what a query returns.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn run(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new()))
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// Each kind of index and constraint, over something every session sees and
/// over something one of the scopes below hides: the `Secret` label, the
/// `COVERT` relationship type, the `salary` property.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for ddl in [
        "CREATE INDEX ix_person_name FOR (n:Person) ON (n.name)",
        // Over the code and one more property: one over the code alone is
        // the schema of `c_secret_code` below, whose constraint a range index
        // of another name would refuse (ledger L-2185).
        "CREATE INDEX ix_secret_code FOR (n:Secret) ON (n.code, n.bio)",
        "CREATE INDEX ix_person_salary FOR (n:Person) ON (n.salary)",
        "CREATE INDEX ix_knows_since FOR ()-[r:KNOWS]-() ON (r.since)",
        "CREATE INDEX ix_covert_since FOR ()-[r:COVERT]-() ON (r.since)",
        "CREATE FULLTEXT INDEX ix_full_bio FOR (n:Person) ON EACH [n.bio]",
        "CREATE FULLTEXT INDEX ix_full_files FOR (n:Person|Secret) ON EACH [n.bio]",
        "CREATE FULLTEXT INDEX ix_full_pay FOR (n:Person) ON EACH [n.bio, n.salary]",
        "CREATE VECTOR INDEX ix_vec_person FOR (n:Person) ON (n.embedding)",
        "CREATE VECTOR INDEX ix_vec_secret FOR (n:Secret) ON (n.embedding)",
        "CREATE TRIGRAM INDEX ix_tri_name FOR (n:Person) ON (n.name)",
        "CREATE TRIGRAM INDEX ix_tri_salary FOR (n:Person) ON (n.salary)",
        "CREATE CONSTRAINT c_person_id FOR (n:Person) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT c_secret_code FOR (n:Secret) REQUIRE n.code IS UNIQUE",
        "CREATE CONSTRAINT c_person_pay FOR (n:Person) REQUIRE (n.id, n.salary) IS NODE KEY",
        "CREATE CONSTRAINT c_knows_since FOR ()-[r:KNOWS]-() REQUIRE r.since IS NOT NULL",
        "CREATE CONSTRAINT c_covert_since FOR ()-[r:COVERT]-() REQUIRE r.since IS NOT NULL",
    ] {
        run(&g, None, ddl);
    }
    g
}

/// The names a listing answers, in its order.
fn names(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        // `id`, which is null, stands first.
        .map(|r| match &r[1] {
            Value::Str(s) => s.clone(),
            other => panic!("a name column holding {other:?}"),
        })
        .collect()
}

/// Every string anywhere in the listing, so a hidden name is found in any
/// column.
fn strings(rows: &[Vec<Value>]) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Str(s) => out.push(s.clone()),
            Value::List(xs) => xs.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    rows.iter().flatten().for_each(|v| walk(v, &mut out));
    out
}

#[test]
fn show_indexes_names_nothing_the_session_cannot_see() {
    let g = graph();
    // The uniqueness and key constraints' own indexes are listed among the
    // indexes, named as their constraints, as Neo4j lists them.
    let all_indexes = [
        "c_person_id",
        "c_person_pay",
        "c_secret_code",
        "ix_covert_since",
        "ix_full_bio",
        "ix_full_files",
        "ix_full_pay",
        "ix_knows_since",
        "ix_person_name",
        "ix_person_salary",
        "ix_secret_code",
        "ix_tri_name",
        "ix_tri_salary",
        "ix_vec_person",
        "ix_vec_secret",
    ];
    let all_constraints = ["c_covert_since", "c_knows_since", "c_person_id", "c_person_pay", "c_secret_code"];

    // The control: with no scope, and with one that restricts nothing,
    // everything is listed.
    let open = Arc::new(AccessScope::unrestricted());
    for s in [None, Some(&open)] {
        assert_eq!(names(&run(&g, s, "SHOW INDEXES")), all_indexes);
        assert_eq!(names(&run(&g, s, "SHOW CONSTRAINTS")), all_constraints);
    }

    // A session denied the `Secret` label, the `COVERT` type and `salary`.
    let denied = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        denied_props: set(&["salary"]),
    });
    let indexes = run(&g, Some(&denied), "SHOW INDEXES YIELD *");
    assert_eq!(
        names(&indexes),
        ["c_person_id", "ix_full_bio", "ix_knows_since", "ix_person_name", "ix_tri_name", "ix_vec_person"],
        "an index over a hidden label, among several labels too, a hidden type or a denied property, \
         among several properties too, is not listed"
    );
    let constraints = run(&g, Some(&denied), "SHOW CONSTRAINTS YIELD *");
    assert_eq!(names(&constraints), ["c_knows_since", "c_person_id"]);
    for listing in [&indexes, &constraints] {
        // Inside a text too: the statement that would make a rule names all it is over.
        for hidden in ["Secret", "COVERT", "salary"] {
            assert!(!strings(listing).iter().any(|s| s.contains(hidden)), "`{hidden}` is named: {listing:?}");
        }
    }

    // A session granted only people and who knows whom: every other label
    // and type is one it cannot see.
    let people = Arc::new(AccessScope {
        labels: Visibility { only: Some(set(&["Person"])), hidden: BTreeSet::new() },
        types: Visibility { only: Some(set(&["KNOWS"])), hidden: BTreeSet::new() },
        denied_props: BTreeSet::new(),
    });
    assert_eq!(
        names(&run(&g, Some(&people), "SHOW INDEXES")),
        [
            "c_person_id",
            "c_person_pay",
            "ix_full_bio",
            "ix_full_pay",
            "ix_knows_since",
            "ix_person_name",
            "ix_person_salary",
            "ix_tri_name",
            "ix_tri_salary",
            "ix_vec_person",
        ]
    );
    assert_eq!(names(&run(&g, Some(&people), "SHOW CONSTRAINTS")), ["c_knows_since", "c_person_id", "c_person_pay"]);

    // A scope that only denies a property hides only what names it.
    let salary = Arc::new(AccessScope { denied_props: set(&["salary"]), ..AccessScope::default() });
    assert_eq!(
        names(&run(&g, Some(&salary), "SHOW INDEXES")),
        [
            "c_person_id",
            "c_secret_code",
            "ix_covert_since",
            "ix_full_bio",
            "ix_full_files",
            "ix_knows_since",
            "ix_person_name",
            "ix_secret_code",
            "ix_tri_name",
            "ix_vec_person",
            "ix_vec_secret",
        ]
    );
    assert_eq!(
        names(&run(&g, Some(&salary), "SHOW CONSTRAINTS")),
        ["c_covert_since", "c_knows_since", "c_person_id", "c_secret_code"]
    );
}

/// A vector index is listed by the filter columns it holds as well as by the
/// property it is over, and a SPARSE index by its label, its property and its
/// filter columns: each is a column the index reads and the listing names.
/// Over a column a session may read, one is listed to it.
#[test]
fn show_indexes_hides_a_vector_filter_column_and_a_sparse_index_the_session_cannot_see() {
    let g = graph();
    for ddl in [
        "CREATE VECTOR INDEX ix_vec_pay FOR (n:Person) ON (n.embedding) WITH [n.salary]",
        "CREATE VECTOR INDEX ix_vec_named FOR (n:Person) ON (n.embedding) WITH [n.name]",
        "CREATE SPARSE INDEX ix_sparse_secret FOR (n:Secret) ON (n.s)",
        "CREATE SPARSE INDEX ix_sparse_pay FOR (n:Person) ON (n.s) WITH [n.salary]",
        "CREATE SPARSE INDEX ix_sparse_wage FOR (n:Person) ON (n.salary)",
        "CREATE SPARSE INDEX ix_sparse_named FOR (n:Person) ON (n.s) WITH [n.name]",
    ] {
        run(&g, None, ddl);
    }
    let declared = ["ix_sparse_named", "ix_sparse_pay", "ix_sparse_secret", "ix_sparse_wage", "ix_vec_named", "ix_vec_pay"];
    let listed = |s: Option<&Arc<AccessScope>>| -> Vec<String> {
        names(&run(&g, s, "SHOW INDEXES")).into_iter().filter(|n| declared.contains(&n.as_str())).collect()
    };
    // The control: with no scope, each is listed.
    assert_eq!(listed(None), declared);

    // Denied `salary` and the `Secret` label: only the two over what it sees.
    let denied = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility::all(),
        denied_props: set(&["salary"]),
    });
    assert_eq!(
        listed(Some(&denied)),
        ["ix_sparse_named", "ix_vec_named"],
        "a vector index whose filter column is denied, a sparse index over a hidden label, over a denied \
         property or with a denied filter column, is not listed"
    );
    let indexes = run(&g, Some(&denied), "SHOW INDEXES YIELD *");
    for hidden in ["Secret", "salary"] {
        assert!(!strings(&indexes).iter().any(|s| s.contains(hidden)), "`{hidden}` is named: {indexes:?}");
    }
    // Each hides by what it holds alone: denied `salary`, the sparse index
    // over `Secret` is listed; hiding `Secret`, every index over a person is.
    let salary = Arc::new(AccessScope { denied_props: set(&["salary"]), ..AccessScope::default() });
    assert_eq!(listed(Some(&salary)), ["ix_sparse_named", "ix_sparse_secret", "ix_vec_named"]);
    let secret = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        ..AccessScope::default()
    });
    assert_eq!(listed(Some(&secret)), ["ix_sparse_named", "ix_sparse_pay", "ix_sparse_wage", "ix_vec_named", "ix_vec_pay"]);
}
