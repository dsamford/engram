//! Schema statements are held to the read scope (security milestone §4.5: a
//! denied property in an index position is refused by name). A session that
//! may not read `email`, or see a `Secret` node, could still declare an index
//! or a constraint over it, and the declaration read the population: "existing
//! duplicate `email` blocks …" told it that two people share an email, and an
//! existence constraint's refusal that someone has none. Now a `CREATE INDEX`
//! of any kind — its `WITH` filter columns included — or a `CREATE
//! CONSTRAINT` naming a property the scope denies, or a label or relationship
//! type it hides, is refused by name before anything is read: the same
//! refusal whether the graph is empty, clean or holds the duplicate, and
//! nothing is declared. A session the scope does not stop declares them as
//! before.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, RunError, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn run(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new())).map(|r| r.rows)
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    run(g, s, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

/// The three populations a declaration could answer about: none at all, one
/// that satisfies every constraint below, and one that breaks each — two
/// people sharing an email, one with none, two secrets sharing a code, a
/// covert relationship with no date, values no vector or sparse index takes.
fn graphs() -> [(&'static str, Graph); 3] {
    let empty = Graph::new(Store::new(), Realm(7), Namespace(1));
    let clean = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(
        &clean,
        None,
        "CREATE (a:Person {name: 'ann', email: 'ann@x', bio: 'rides', look: [1.0, 0.0], \
           terms: engram.sparse([1], [1.0])}), \
         (b:Person {name: 'bob', email: 'bob@x', bio: 'walks', look: [0.0, 1.0], terms: engram.sparse([2], [1.0])}), \
         (s:Secret {code: 'k', bio: 'hides', look: [1.0, 1.0], terms: engram.sparse([3], [1.0])}), \
         (a)-[:PAID {email: 'ann@x'}]->(b), (s)-[:COVERT {since: 'then', e: [1.0, 0.0]}]->(a), \
         (:Payroll {x: 'p'}), (a)-[:KNOWS {x: 'k'}]->(b)",
    );
    let dirty = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(
        &dirty,
        None,
        "CREATE (a:Person {name: 'ann', email: 'dup@x', bio: 'rides', look: 'not a vector', terms: 'not sparse'}), \
         (b:Person {name: 'bob', email: 'dup@x', bio: 'walks', look: [0.0, 1.0, 2.0]}), (:Person {name: 'cy'}), \
         (s:Secret {code: 'k'}), (:Secret {code: 'k', look: 'flat'}), \
         (a)-[:PAID {email: 'dup@x'}]->(b), (b)-[:PAID {email: 'dup@x'}]->(a), (s)-[:COVERT {e: 'flat'}]->(a), \
         (:Payroll {x: 'p'}), (:Payroll {x: 'p'}), (a)-[:KNOWS {x: 'k'}]->(b), (b)-[:KNOWS {x: 'k'}]->(a)",
    );
    [("an empty graph", empty), ("a clean graph", clean), ("a graph holding duplicates", dirty)]
}

/// Every form of declaration, over `email`.
const OVER_EMAIL: &[&str] = &[
    "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE",
    "CREATE CONSTRAINT c_email IF NOT EXISTS FOR (n:Person) REQUIRE n.email IS UNIQUE",
    "CREATE CONSTRAINT c_has_email FOR (n:Person) REQUIRE n.email IS NOT NULL",
    "CREATE CONSTRAINT c_key FOR (n:Person) REQUIRE (n.name, n.email) IS NODE KEY",
    "CREATE CONSTRAINT c_paid FOR ()-[r:PAID]-() REQUIRE r.email IS UNIQUE",
    "CREATE INDEX FOR (n:Person) ON (n.email)",
    "CREATE INDEX ix_pair FOR (n:Person) ON (n.name, n.email)",
    "CREATE INDEX ix_paid FOR ()-[r:PAID]-() ON (r.email)",
    "CREATE TRIGRAM INDEX tri FOR (n:Person) ON (n.email)",
    "CREATE FULLTEXT INDEX ft FOR (n:Person) ON EACH [n.bio, n.email]",
    "CREATE VECTOR INDEX vec FOR (n:Person) ON (n.email)",
    "CREATE VECTOR INDEX vec_by_email FOR (n:Person) ON (n.look) WITH [n.email]",
    "CREATE SPARSE INDEX sp FOR (n:Person) ON (n.email)",
    "CREATE SPARSE INDEX sp_by_email FOR (n:Person) ON (n.terms) WITH [n.email]",
];

/// Every form of declaration, over the `Secret` label or the `COVERT` type.
const OVER_SECRETS: &[(&str, &str)] = &[
    ("Secret", "CREATE CONSTRAINT c_code FOR (n:Secret) REQUIRE n.code IS UNIQUE"),
    ("Secret", "CREATE CONSTRAINT c_has_code FOR (n:Secret) REQUIRE n.code IS NOT NULL"),
    ("COVERT", "CREATE CONSTRAINT c_since FOR ()-[r:COVERT]-() REQUIRE r.since IS NOT NULL"),
    ("Secret", "CREATE INDEX FOR (n:Secret) ON (n.code)"),
    ("COVERT", "CREATE INDEX ix_since FOR ()-[r:COVERT]-() ON (r.since)"),
    ("Secret", "CREATE FULLTEXT INDEX ft_files FOR (n:Person|Secret) ON EACH [n.bio]"),
    ("Secret", "CREATE VECTOR INDEX vec_secret FOR (n:Secret) ON (n.look)"),
    ("COVERT", "CREATE VECTOR INDEX vec_covert FOR ()-[r:COVERT]-() ON r.e"),
    ("Secret", "CREATE SPARSE INDEX sp_secret FOR (n:Secret) ON (n.terms)"),
    ("Secret", "CREATE TRIGRAM INDEX tri_secret FOR (n:Secret) ON (n.bio)"),
];

/// `q` is refused by name, before it reads anything: forbidden, naming
/// `named`, and the same refusal over every population, naming no value of
/// any. Nothing is declared.
fn refused_alike(who: &str, s: &Arc<AccessScope>, q: &str, named: &str) {
    let mut seen: Option<String> = None;
    for (population, g) in graphs() {
        let m = match run(&g, Some(s), q) {
            Err(RunError::Forbidden(m)) => m,
            other => panic!("{who}: `{q}` over {population}: {other:?}"),
        };
        assert!(m.contains(&format!("`{named}`")), "{who}: `{q}` refuses `{named}` by name: {m}");
        for value in ["dup@x", "ann@x", "bob@x", "flat", "not a vector"] {
            assert!(!m.contains(value), "{who}: `{q}` names the value {value}: {m}");
        }
        assert!(!m.contains("duplicate") && !m.contains("lacks"), "{who}: `{q}` answers about the data: {m}");
        match &seen {
            None => seen = Some(m),
            Some(first) => assert_eq!(&m, first, "{who}: `{q}` is refused differently over {population}"),
        }
        assert!(ok(&g, None, "SHOW INDEXES").is_empty(), "{who}: `{q}` declared an index over {population}");
        assert!(ok(&g, None, "SHOW CONSTRAINTS").is_empty(), "{who}: `{q}` declared a constraint over {population}");
    }
}

#[test]
fn schema_ddl_naming_a_denied_property_is_refused_before_it_reads_a_value() {
    let no_email = Arc::new(AccessScope { denied_props: set(&["email"]), ..AccessScope::default() });
    for q in OVER_EMAIL {
        refused_alike("denied `email`", &no_email, q, "email");
    }

    // A label or relationship type the session cannot see: hidden by a deny,
    // or not among the only ones it was granted.
    let no_secrets = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        denied_props: BTreeSet::new(),
    });
    for (named, q) in OVER_SECRETS {
        refused_alike("hidden `Secret` and `COVERT`", &no_secrets, q, named);
    }
    let people = Arc::new(AccessScope {
        labels: Visibility { only: Some(set(&["Person"])), hidden: BTreeSet::new() },
        types: Visibility { only: Some(set(&["PAID"])), hidden: BTreeSet::new() },
        denied_props: BTreeSet::new(),
    });
    for (named, q) in [
        ("Payroll", "CREATE CONSTRAINT c_x FOR (n:Payroll) REQUIRE n.x IS UNIQUE"),
        ("Payroll", "CREATE INDEX ix_x FOR (n:Payroll) ON (n.x)"),
        ("KNOWS", "CREATE CONSTRAINT c_knows FOR ()-[r:KNOWS]-() REQUIRE r.x IS UNIQUE"),
        ("Secret", "CREATE FULLTEXT INDEX ft_files FOR (n:Person|Secret) ON EACH [n.bio]"),
    ] {
        refused_alike("only people and payments", &people, q, named);
    }
}

#[test]
fn an_unrestricted_schema_holder_still_creates_the_index() {
    let open = Arc::new(AccessScope::unrestricted());
    // A scope that denies another property stops none of these. One that
    // hides another label or type sees only some of the rows, and declares
    // no constraint at all
    // (`a_row_restricted_sessions_create_constraint_is_refused_by_name_before_the_build`).
    let other = Arc::new(AccessScope { denied_props: set(&["salary"]), ..AccessScope::default() });
    for (who, s) in [("no scope", None), ("an unrestricted scope", Some(&open)), ("a scope over another property", Some(&other))] {
        let [_, (_, clean), (_, dirty)] = graphs();
        // Each index over its constraint's property and one more: a
        // constraint over a schema a range index of another name already
        // covers is refused, as Neo4j refuses it (ledger L-2185).
        for q in [
            "CREATE INDEX ix_email FOR (n:Person) ON (n.email, n.name)",
            "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE",
            "CREATE INDEX ix_code FOR (n:Secret) ON (n.code, n.bio)",
            "CREATE CONSTRAINT c_code FOR (n:Secret) REQUIRE n.code IS UNIQUE",
            "CREATE CONSTRAINT c_since FOR ()-[r:COVERT]-() REQUIRE r.since IS NOT NULL",
            "CREATE FULLTEXT INDEX ft_files FOR (n:Person|Secret) ON EACH [n.bio, n.email]",
            "CREATE VECTOR INDEX vec_by_email FOR (n:Person) ON (n.look) WITH [n.email]",
        ] {
            ok(&clean, s, q);
        }
        let indexes: Vec<Value> = ok(&clean, s, "SHOW INDEXES YIELD name RETURN name").into_iter().map(|r| r[0].clone()).collect();
        for n in ["ix_email", "ix_code", "ft_files", "vec_by_email"] {
            assert!(indexes.contains(&Value::Str(n.into())), "{who}: `{n}` is not listed: {indexes:?}");
        }
        let constraints: Vec<Value> =
            ok(&clean, s, "SHOW CONSTRAINTS YIELD name RETURN name").into_iter().map(|r| r[0].clone()).collect();
        for n in ["c_email", "c_code", "c_since"] {
            assert!(constraints.contains(&Value::Str(n.into())), "{who}: `{n}` is not listed: {constraints:?}");
        }
        // The population is still checked for it: a duplicate refuses the
        // constraint, which is then not declared.
        let e = run(&dirty, s, "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE")
            .expect_err("two people share an email");
        assert!(e.to_string().contains("duplicate"), "{who}: {e}");
        assert!(ok(&dirty, None, "SHOW CONSTRAINTS").is_empty(), "{who}");
    }

    // A scope that hides other names — a label, a relationship type — and
    // denies another property stops none of the indexes either. Its
    // constraints are refused by name, the same over a clean graph and one
    // holding the duplicate, before either is read, and none is declared.
    let hiding = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Payroll"]) },
        types: Visibility { only: None, hidden: set(&["KNOWS"]) },
        denied_props: set(&["salary"]),
    });
    let who = "a scope hiding other names";
    let [_, (_, clean), (_, dirty)] = graphs();
    for q in [
        "CREATE INDEX ix_email FOR (n:Person) ON (n.email, n.name)",
        "CREATE INDEX ix_code FOR (n:Secret) ON (n.code, n.bio)",
        "CREATE FULLTEXT INDEX ft_files FOR (n:Person|Secret) ON EACH [n.bio, n.email]",
        "CREATE VECTOR INDEX vec_by_email FOR (n:Person) ON (n.look) WITH [n.email]",
    ] {
        ok(&clean, Some(&hiding), q);
    }
    let indexes: Vec<Value> =
        ok(&clean, Some(&hiding), "SHOW INDEXES YIELD name RETURN name").into_iter().map(|r| r[0].clone()).collect();
    for n in ["ix_email", "ix_code", "ft_files", "vec_by_email"] {
        assert!(indexes.contains(&Value::Str(n.into())), "{who}: `{n}` is not listed: {indexes:?}");
    }
    for q in [
        "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE",
        "CREATE CONSTRAINT c_code FOR (n:Secret) REQUIRE n.code IS UNIQUE",
        "CREATE CONSTRAINT c_since FOR ()-[r:COVERT]-() REQUIRE r.since IS NOT NULL",
    ] {
        let mut seen: Option<String> = None;
        for (population, g) in [("a clean graph", &clean), ("a graph holding duplicates", &dirty)] {
            let m = match run(g, Some(&hiding), q) {
                Err(RunError::Forbidden(m)) => m,
                other => panic!("{who}: `{q}` over {population} was not refused by name: {other:?}"),
            };
            assert!(m.contains("`CREATE CONSTRAINT`"), "{who}: `{q}` refuses the constraint by name: {m}");
            assert!(!m.contains("duplicate") && !m.contains("lacks"), "{who}: `{q}` answers about the data: {m}");
            match &seen {
                None => seen = Some(m),
                Some(first) => assert_eq!(&m, first, "{who}: `{q}` is refused differently over {population}"),
            }
            assert!(ok(g, None, "SHOW CONSTRAINTS").is_empty(), "{who}: `{q}` declared a constraint over {population}");
        }
    }
}

/// A session that sees only part of the graph declares no constraint, over
/// any label (L-1109). A constraint's build reads the population as it is
/// stored, the nodes and relationships the session cannot see among them, and
/// its answer — "existing duplicate", "an existing node lacks", or the
/// constraint declared — told the session something about them: a session
/// hiding `Secret` learnt that a secret person shared a visible one's email.
/// Refused by name before the build, the same over every population, and
/// nothing is declared. Its indexes are still declared: an index's build
/// answers nothing about the values it reads.
#[test]
fn a_row_restricted_sessions_create_constraint_is_refused_by_name_before_the_build() {
    // Every visible person is unique and holds an email. In the second graph a
    // secret person shares ann's email; in the third one holds none; in the
    // fourth a payment from a secret person repeats ann's reference.
    let visible = "CREATE (a:Person {name: 'ann', email: 'ann@x', ref: 'r1'}), \
                   (b:Person {name: 'bob', email: 'bob@x', ref: 'r2'}), (a)-[:PAID {ref: 'r1'}]->(b)";
    let populations = [
        ("visible rows only", ""),
        ("a hidden duplicate", "CREATE (:Person:Secret {name: 'spy', email: 'ann@x', ref: 'r9'})"),
        ("a hidden node lacking it", "CREATE (:Person:Secret {name: 'spy', ref: 'r8'})"),
        (
            "a hidden relationship's duplicate",
            "MATCH (b:Person {name: 'bob'}) CREATE (:Person:Secret {name: 'spy', email: 'spy@x', ref: 'r7'})-[:PAID {ref: 'r1'}]->(b)",
        ),
    ];
    let no_secrets = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        ..AccessScope::default()
    });
    let people = Arc::new(AccessScope {
        labels: Visibility { only: Some(set(&["Person"])), hidden: BTreeSet::new() },
        ..AccessScope::default()
    });
    let no_covert = Arc::new(AccessScope {
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        ..AccessScope::default()
    });
    for (who, s) in [("hidden `Secret`", &no_secrets), ("only people", &people), ("hidden `COVERT`", &no_covert)] {
        for q in [
            "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE",
            "CREATE CONSTRAINT c_email IF NOT EXISTS FOR (n:Person) REQUIRE n.email IS UNIQUE",
            "CREATE CONSTRAINT c_has_email FOR (n:Person) REQUIRE n.email IS NOT NULL",
            "CREATE CONSTRAINT c_key FOR (n:Person) REQUIRE (n.name, n.email) IS NODE KEY",
            "CREATE CONSTRAINT c_paid FOR ()-[r:PAID]-() REQUIRE r.ref IS UNIQUE",
        ] {
            let mut seen: Option<String> = None;
            for (population, hidden) in populations {
                let g = Graph::new(Store::new(), Realm(7), Namespace(1));
                ok(&g, None, visible);
                if !hidden.is_empty() {
                    ok(&g, None, hidden);
                }
                let m = match run(&g, Some(s), q) {
                    Err(RunError::Forbidden(m)) => m,
                    other => panic!("{who}: `{q}` over {population} was not refused by name: {other:?}"),
                };
                assert!(m.contains("`CREATE CONSTRAINT`"), "{who}: `{q}` refuses the constraint by name: {m}");
                assert!(!m.contains("duplicate") && !m.contains("lacks"), "{who}: `{q}` answers about the data: {m}");
                match &seen {
                    None => seen = Some(m),
                    Some(first) => assert_eq!(&m, first, "{who}: `{q}` is refused differently over {population}"),
                }
                assert!(ok(&g, None, "SHOW CONSTRAINTS").is_empty(), "{who}: `{q}` declared a constraint over {population}");
            }
        }
        // Its indexes over what it sees are still declared, and a constraint
        // it cannot see is still dropped as one that does not exist.
        let g = Graph::new(Store::new(), Realm(7), Namespace(1));
        ok(&g, None, visible);
        ok(&g, Some(s), "CREATE INDEX ix_email FOR (n:Person) ON (n.email, n.name)");
        ok(&g, None, "CREATE CONSTRAINT c_email FOR (n:Person) REQUIRE n.email IS UNIQUE");
        ok(&g, Some(s), "DROP CONSTRAINT c_email");
        assert!(ok(&g, None, "SHOW CONSTRAINTS").is_empty(), "{who}: a constraint over what it sees is dropped");
    }
}
