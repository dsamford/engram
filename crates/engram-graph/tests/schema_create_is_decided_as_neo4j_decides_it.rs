#![allow(clippy::disallowed_methods)]
//! `CREATE CONSTRAINT` and `CREATE INDEX` [`IF NOT EXISTS`] are decided as
//! Neo4j 5.26.27 decides them (ledger L-2376), measured on a throwaway Neo4j
//! (lschema/schemaeq.out, schemaeq-cross.out, schemaeq-more.out and
//! schemaeq-txn.out; the key constraint rows, K1 and K2, are from Neo4j's
//! manual, as its Community edition declares none): an equivalent rule under
//! another name makes `IF NOT EXISTS` nothing and refuses the plain form, a
//! range index already over a uniqueness constraint's schema refuses the
//! constraint `IF NOT EXISTS` too, and indexes and constraints share one
//! namespace of names. Every refusal carries Neo4j's Schema code, and is
//! raised at the statement's RUN, in autocommit and in an explicit transaction
//! alike; a no-op counts nothing.
//!
//! The production case: A loaded server holds an application's Pollen rule as
//! `pollen_agent_id`, a catalogue restored from Neo4j's SHOW CONSTRAINTS
//! and SHOW INDEXES (a constraint and an index row of one name), and the
//! application's boot runs `CREATE CONSTRAINT pollen_id IF NOT EXISTS` over
//! it in a managed transaction. engram refused it at the COMMIT, and the
//! durable follower stopped behind it; Neo4j commits it as nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, Graph, GraphError, RunError, SchemaRefusalCode, StatementCounts, Visibility, run_stmt,
    run_stmt_counted, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"));
}

fn said(c: &StatementCounts) -> String {
    c.entries().iter().filter(|(_, n)| *n > 0).map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(" ")
}

/// The names `SHOW {what}` lists.
fn shown(g: &Graph, what: &str) -> BTreeSet<String> {
    run_stmt(g, &parse_any(&format!("SHOW {what} YIELD name")).expect("parses"), BTreeMap::new())
        .expect("show")
        .rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        })
        .collect()
}

fn catalogue(g: &Graph) -> (BTreeSet<String>, BTreeSet<String>) {
    (shown(g, "CONSTRAINTS"), shown(g, "INDEXES"))
}

/// What a create did: made (its counts), nothing, or refused with a code.
#[derive(Debug, PartialEq)]
enum Did {
    Made(String),
    Nothing,
    Refused(SchemaRefusalCode, String),
}

fn did(r: Result<StatementCounts, RunError>, q: &str) -> Did {
    match r {
        Ok(c) if c.is_empty() => Did::Nothing,
        Ok(c) => Did::Made(said(&c)),
        Err(RunError::Graph(GraphError::SchemaRefused(r))) => Did::Refused(r.code, r.message),
        Err(e) => panic!("`{q}`: not a schema refusal: {e:?}"),
    }
}

/// `q` as its own statement, outside any transaction.
fn autocommit(g: &Graph, q: &str) -> Did {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    did(run_stmt_counted(g, &stmt, BTreeMap::new()).map(|(_, c)| c), q)
}

/// `q` in an explicit transaction: what its RUN did, then its COMMIT, which
/// must commit whatever the RUN made (every refusal is the RUN's).
fn explicit(g: &Graph, q: &str) -> Did {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
    let at_run = did(r.map(|(_, c)| c), q);
    if matches!(at_run, Did::Refused(..)) {
        g.rollback_owned(txn);
    } else {
        g.commit_owned(txn).unwrap_or_else(|e| panic!("`{q}`: the COMMIT, after its RUN {at_run:?}: {e}"));
    }
    at_run
}

/// One measured row: what stands, the statement, and what Neo4j did.
struct Row {
    what: &'static str,
    setup: &'static [&'static str],
    stmt: &'static str,
    neo4j: Expect,
}

enum Expect {
    Made(&'static str),
    Nothing,
    Refused(SchemaRefusalCode, &'static str),
}

const UNIQ: &str = "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.p IS UNIQUE";
const RANGE: &str = "CREATE INDEX a FOR (n:L) ON (n.p)";

const ROWS: &[Row] = &[
    Row {
        what: "E1 an equivalent constraint under another name, IF NOT EXISTS",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E2 the same, plain",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT b FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintAlreadyExists,
            "Constraint already exists: Constraint( name='a', type='UNIQUENESS', schema=(:L {p}) )",
        ),
    },
    Row {
        what: "E3 an equivalent range index under another name, IF NOT EXISTS",
        setup: &[RANGE],
        stmt: "CREATE INDEX b IF NOT EXISTS FOR (n:L) ON (n.p)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E4 the same, plain",
        setup: &[RANGE],
        stmt: "CREATE INDEX b FOR (n:L) ON (n.p)",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexAlreadyExists, "There already exists an index (:L {p})."),
    },
    Row {
        what: "E5 a range index over the schema, then a uniqueness constraint IF NOT EXISTS",
        setup: &[RANGE],
        stmt: "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::IndexAlreadyExists,
            "There already exists an index (:L {p}). A constraint cannot be created until the index has been dropped.",
        ),
    },
    Row {
        what: "E5b the same, plain",
        setup: &[RANGE],
        stmt: "CREATE CONSTRAINT b FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::IndexAlreadyExists,
            "There already exists an index (:L {p}). A constraint cannot be created until the index has been dropped.",
        ),
    },
    Row {
        what: "E6 a uniqueness constraint, then a range index over its schema IF NOT EXISTS",
        setup: &[UNIQ],
        stmt: "CREATE INDEX b IF NOT EXISTS FOR (n:L) ON (n.p)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E6b the same, plain",
        setup: &[UNIQ],
        stmt: "CREATE INDEX b FOR (n:L) ON (n.p)",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintAlreadyExists,
            "There is a uniqueness constraint on (:L {p}), so an index is already created that matches this.",
        ),
    },
    Row {
        what: "E7 the name a constraint's on another property, IF NOT EXISTS",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT a IF NOT EXISTS FOR (n:L) REQUIRE n.q IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E7b the same, plain",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.q IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintWithNameAlreadyExists,
            "There already exists a constraint called 'a'.",
        ),
    },
    Row {
        what: "E8 the name an index's on another property, IF NOT EXISTS",
        setup: &[RANGE],
        stmt: "CREATE INDEX a IF NOT EXISTS FOR (n:L) ON (n.q)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "X3 the same, plain",
        setup: &[RANGE],
        stmt: "CREATE INDEX a FOR (n:L) ON (n.q)",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexWithNameAlreadyExists, "There already exists an index called 'a'."),
    },
    Row {
        what: "E9 a range index, then a TEXT index over the same schema: another type is not equivalent",
        setup: &[RANGE],
        stmt: "CREATE TEXT INDEX b IF NOT EXISTS FOR (n:L) ON (n.p)",
        neo4j: Expect::Made("indexes-added=1"),
    },
    Row {
        what: "E10 an equivalent relationship range index under another name, IF NOT EXISTS",
        setup: &["CREATE INDEX a FOR ()-[r:T]-() ON (r.p)"],
        stmt: "CREATE INDEX b IF NOT EXISTS FOR ()-[r:T]-() ON (r.p)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E10b the same, plain",
        setup: &["CREATE INDEX a FOR ()-[r:T]-() ON (r.p)"],
        stmt: "CREATE INDEX b FOR ()-[r:T]-() ON (r.p)",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexAlreadyExists, "There already exists an index ()-[:T {p}]-()."),
    },
    Row {
        what: "E13 a TEXT index, then an equivalent TEXT index under another name, IF NOT EXISTS",
        setup: &["CREATE TEXT INDEX a FOR (n:L) ON (n.p)"],
        stmt: "CREATE TEXT INDEX b IF NOT EXISTS FOR (n:L) ON (n.p)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E13b the same, plain",
        setup: &["CREATE TEXT INDEX a FOR (n:L) ON (n.p)"],
        stmt: "CREATE TEXT INDEX b FOR (n:L) ON (n.p)",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexAlreadyExists, "There already exists an index (:L {p})."),
    },
    Row {
        what: "E14 a TEXT index over the schema is no range index: a uniqueness constraint is made beside it",
        setup: &["CREATE TEXT INDEX a FOR (n:L) ON (n.p)"],
        stmt: "CREATE CONSTRAINT b FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Made("constraints-added=1"),
    },
    Row {
        what: "E15 an equivalent relationship uniqueness constraint under another name, IF NOT EXISTS",
        setup: &["CREATE CONSTRAINT a FOR ()-[r:T]-() REQUIRE r.p IS UNIQUE"],
        stmt: "CREATE CONSTRAINT b IF NOT EXISTS FOR ()-[r:T]-() REQUIRE r.p IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E15b the same, plain: the type written as Neo4j's message writes it",
        setup: &["CREATE CONSTRAINT a FOR ()-[r:T]-() REQUIRE r.p IS UNIQUE"],
        stmt: "CREATE CONSTRAINT b FOR ()-[r:T]-() REQUIRE r.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintAlreadyExists,
            "Constraint already exists: Constraint( name='a', type='RELATIONSHIP UNIQUENESS', schema=()-[:T {p}]-() )",
        ),
    },
    Row {
        what: "E11 an application's Pollen rule under a loaded server's name",
        setup: &["CREATE CONSTRAINT pollen_agent_id FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE"],
        stmt: "CREATE CONSTRAINT pollen_id IF NOT EXISTS FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "E11 over a catalogue restored as a loaded server's: the constraint and its own index row of one name",
        setup: &[
            "CREATE INDEX pollen_agent_id FOR (a:Pollen) ON (a.cedar_burl)",
            "CREATE CONSTRAINT pollen_agent_id FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE",
        ],
        stmt: "CREATE CONSTRAINT pollen_id IF NOT EXISTS FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "X1 the name an index's, a constraint IF NOT EXISTS",
        setup: &[RANGE],
        stmt: "CREATE CONSTRAINT a IF NOT EXISTS FOR (n:L) REQUIRE n.q IS UNIQUE",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexWithNameAlreadyExists, "There already exists an index called 'a'."),
    },
    Row {
        what: "X1b the same, plain",
        setup: &[RANGE],
        stmt: "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.q IS UNIQUE",
        neo4j: Expect::Refused(SchemaRefusalCode::IndexWithNameAlreadyExists, "There already exists an index called 'a'."),
    },
    Row {
        what: "X2 the name a constraint's, an index IF NOT EXISTS",
        setup: &[UNIQ],
        stmt: "CREATE INDEX a IF NOT EXISTS FOR (n:L) ON (n.q)",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "X2b the same, plain",
        setup: &[UNIQ],
        stmt: "CREATE INDEX a FOR (n:L) ON (n.q)",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintWithNameAlreadyExists,
            "There already exists a constraint called 'a'.",
        ),
    },
    Row {
        what: "X4 the same constraint under the same name, IF NOT EXISTS",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT a IF NOT EXISTS FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Nothing,
    },
    Row {
        what: "X4b the same, plain",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists,
            "An equivalent constraint already exists, 'Constraint( name='a', type='UNIQUENESS', schema=(:L {p}) )'.",
        ),
    },
    Row {
        what: "X5b the same index under the same name, plain",
        setup: &[RANGE],
        stmt: "CREATE INDEX a FOR (n:L) ON (n.p)",
        neo4j: Expect::Refused(
            SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists,
            "An equivalent index already exists, 'Index( name='a', type='RANGE', schema=(:L {p}) )'.",
        ),
    },
    Row {
        what: "X6 a composite's properties in another order are another schema",
        setup: &["CREATE INDEX a FOR (n:L) ON (n.p, n.q)"],
        stmt: "CREATE INDEX b IF NOT EXISTS FOR (n:L) ON (n.q, n.p)",
        neo4j: Expect::Made("indexes-added=1"),
    },
    Row {
        what: "X7 an existence constraint beside a uniqueness one is another kind",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:L) REQUIRE n.p IS NOT NULL",
        neo4j: Expect::Made("constraints-added=1"),
    },
    Row {
        what: "K1 a key constraint over a uniqueness constraint's schema, IF NOT EXISTS (Neo4j's manual)",
        setup: &[UNIQ],
        stmt: "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:L) REQUIRE n.p IS NODE KEY",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintAlreadyExists,
            "Constraint already exists: Constraint( name='a', type='UNIQUENESS', schema=(:L {p}) )",
        ),
    },
    Row {
        what: "K2 a uniqueness constraint over a key constraint's schema, plain (Neo4j's manual)",
        setup: &["CREATE CONSTRAINT a FOR (n:L) REQUIRE n.p IS NODE KEY"],
        stmt: "CREATE CONSTRAINT b FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Refused(
            SchemaRefusalCode::ConstraintAlreadyExists,
            "Constraint already exists: Constraint( name='a', type='NODE KEY', schema=(:L {p}) )",
        ),
    },
    Row {
        what: "a constraint over an index row of its own name and schema is declared over it",
        setup: &[RANGE],
        stmt: "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.p IS UNIQUE",
        neo4j: Expect::Made("constraints-added=1"),
    },
];

/// Every measured row, in autocommit and in an explicit transaction: the
/// outcome and its code and message, refused at the RUN, the counts, and the
/// catalogue after: unchanged but for the one rule made.
#[test]
fn every_measured_row_is_answered_as_neo4j_answers_it() {
    for row in ROWS {
        for (mode, run) in [("autocommit", autocommit as fn(&Graph, &str) -> Did), ("explicit", explicit)] {
            let g = graph();
            for s in row.setup {
                ddl(&g, s);
            }
            let (cons, idx) = catalogue(&g);
            let got = run(&g, row.stmt);
            let (cons_after, idx_after) = catalogue(&g);
            let at = format!("{} ({mode}): `{}`", row.what, row.stmt);
            match row.neo4j {
                Expect::Nothing => {
                    assert_eq!(got, Did::Nothing, "{at}");
                    assert_eq!((&cons_after, &idx_after), (&cons, &idx), "{at}: nothing changed");
                }
                Expect::Refused(code, message) => {
                    assert_eq!(got, Did::Refused(code, message.to_string()), "{at}");
                    assert_eq!((&cons_after, &idx_after), (&cons, &idx), "{at}: nothing declared");
                }
                Expect::Made(counts) => {
                    assert_eq!(got, Did::Made(counts.to_string()), "{at}");
                    let added: BTreeSet<String> = cons_after
                        .difference(&cons)
                        .chain(idx_after.difference(&idx))
                        .cloned()
                        .collect();
                    assert!(cons.is_subset(&cons_after) && idx.is_subset(&idx_after), "{at}: nothing went");
                    assert!(added.len() == 1, "{at}: one rule made: {added:?}");
                }
            }
        }
    }
}

/// A transaction's create sees the transaction's own earlier schema
/// statements, as Neo4j's transaction state shows them to it.
#[test]
fn a_create_sees_its_transactions_earlier_schema_statements() {
    let g = graph();
    let inside = |txn, q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (txn, r) = g.with_txn(txn, || run_stmt_counted(&g, &stmt, BTreeMap::new()));
        (txn, did(r.map(|(_, c)| c), q))
    };

    // An index made earlier in it: an equivalent is nothing under IF NOT
    // EXISTS, and a uniqueness constraint over its schema is refused.
    let (txn, d) = inside(g.open_txn(), "CREATE INDEX i FOR (n:S) ON (n.p)");
    assert_eq!(d, Did::Made("indexes-added=1".into()));
    let (txn, d) = inside(txn, "CREATE INDEX j IF NOT EXISTS FOR (n:S) ON (n.p)");
    assert_eq!(d, Did::Nothing, "an equivalent of its own earlier index");
    let (txn, d) = inside(txn, "CREATE CONSTRAINT c FOR (n:S) REQUIRE n.p IS UNIQUE");
    assert!(matches!(d, Did::Refused(SchemaRefusalCode::IndexAlreadyExists, _)), "{d:?}");
    // Nor is its own index row one a constraint of its name is declared over:
    // the exception is a catalogue's committed row.
    let (txn, d) = inside(txn, "CREATE CONSTRAINT i FOR (n:S) REQUIRE n.p IS UNIQUE");
    assert!(matches!(d, Did::Refused(SchemaRefusalCode::IndexWithNameAlreadyExists, _)), "{d:?}");
    g.rollback_owned(txn);

    // A constraint made earlier in it holds its name across the namespace.
    let (txn, _) = inside(g.open_txn(), "CREATE CONSTRAINT c FOR (n:S) REQUIRE n.p IS UNIQUE");
    let (txn, d) = inside(txn, "CREATE INDEX c FOR (n:Z) ON (n.k)");
    assert!(matches!(d, Did::Refused(SchemaRefusalCode::ConstraintWithNameAlreadyExists, _)), "{d:?}");
    g.rollback_owned(txn);

    // E12: the equivalent no-op beside a real create, both committed.
    ddl(&g, "CREATE CONSTRAINT a FOR (n:E) REQUIRE n.p IS UNIQUE");
    let (txn, d) = inside(g.open_txn(), "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:E) REQUIRE n.p IS UNIQUE");
    assert_eq!(d, Did::Nothing);
    let (txn, d) = inside(txn, "CREATE INDEX c IF NOT EXISTS FOR (n:F) ON (n.p)");
    assert_eq!(d, Did::Made("indexes-added=1".into()));
    g.commit_owned(txn).expect("both commit");
    let (cons, idx) = catalogue(&g);
    assert!(cons.contains("a") && !cons.contains("b") && idx.contains("c"), "{cons:?} {idx:?}");

    // An index dropped earlier in it lets an equivalent be made: the COMMIT
    // applies its statements in order.
    ddl(&g, "CREATE INDEX old FOR (n:G) ON (n.p)");
    let (txn, _) = inside(g.open_txn(), "DROP INDEX old");
    let (txn, d) = inside(txn, "CREATE INDEX new FOR (n:G) ON (n.p)");
    assert_eq!(d, Did::Made("indexes-added=1".into()));
    g.commit_owned(txn).expect("the drop, then the create");
    let idx = shown(&g, "INDEXES");
    assert!(idx.contains("new") && !idx.contains("old"), "{idx:?}");

    // A constraint dropped earlier in it, and an equivalent made under a new
    // name: a rename. Neo4j refuses this create until the drop is committed
    // (lschema T5, Neo.DatabaseError.Statement.ExecutionFailed); engram makes
    // it. The COMMIT builds the new one while the old still stands, then drops
    // the old: one stands after.
    ddl(&g, "CREATE CONSTRAINT d FOR (n:D) REQUIRE n.p IS UNIQUE");
    let (txn, _) = inside(g.open_txn(), "DROP CONSTRAINT d");
    let (txn, d) = inside(txn, "CREATE CONSTRAINT e FOR (n:D) REQUIRE n.p IS UNIQUE");
    assert_eq!(d, Did::Made("constraints-added=1".into()), "the rename's create");
    g.commit_owned(txn).expect("the rename commits");
    let cons = shown(&g, "CONSTRAINTS");
    assert!(cons.contains("e") && !cons.contains("d"), "{cons:?}");
    ddl(&g, "CREATE (:D {p: 1})");
    let dup = run_stmt(&g, &parse_any("CREATE (:D {p: 1})").expect("parses"), BTreeMap::new());
    assert!(matches!(dup, Err(RunError::Graph(GraphError::ConstraintViolation(_)))), "the new one holds: {dup:?}");

    // A range index dropped earlier in it, and a uniqueness constraint over its
    // schema: made, and the index gone after.
    ddl(&g, "CREATE INDEX hi FOR (n:H) ON (n.p)");
    let (txn, _) = inside(g.open_txn(), "DROP INDEX hi");
    let (txn, d) = inside(txn, "CREATE CONSTRAINT hc FOR (n:H) REQUIRE n.p IS UNIQUE");
    assert_eq!(d, Did::Made("constraints-added=1".into()));
    g.commit_owned(txn).expect("the drop and the constraint commit");
    let (cons, idx) = catalogue(&g);
    assert!(cons.contains("hc") && idx.contains("hc") && !idx.contains("hi"), "{cons:?} {idx:?}");

    // An index dropped earlier in it and made again under its name (lschema
    // T11): the COMMIT deletes the row, then writes it, and the one index
    // stands after.
    ddl(&g, "CREATE INDEX ji FOR (n:J) ON (n.p)");
    let (txn, _) = inside(g.open_txn(), "DROP INDEX ji");
    let (txn, d) = inside(txn, "CREATE INDEX ji FOR (n:J) ON (n.p)");
    assert_eq!(d, Did::Made("indexes-added=1".into()));
    g.commit_owned(txn).expect("the drop, then the create of its name");
    assert!(shown(&g, "INDEXES").contains("ji"));

    // A constraint dropped earlier in it, then a range index over its schema
    // (T12), and one under its name on another property (T15): each made, as
    // Neo4j makes them, and the constraint gone with its own index row.
    ddl(&g, "CREATE CONSTRAINT kc FOR (n:K) REQUIRE n.p IS UNIQUE");
    let (txn, _) = inside(g.open_txn(), "DROP CONSTRAINT kc");
    let (txn, d) = inside(txn, "CREATE INDEX ki FOR (n:K) ON (n.p)");
    assert_eq!(d, Did::Made("indexes-added=1".into()), "a range index over the dropped constraint's schema");
    g.commit_owned(txn).expect("the drop, then the index over its schema");
    let (cons, idx) = catalogue(&g);
    assert!(!cons.contains("kc") && !idx.contains("kc") && idx.contains("ki"), "{cons:?} {idx:?}");
    ddl(&g, "CREATE CONSTRAINT mc FOR (n:M) REQUIRE n.p IS UNIQUE");
    let (txn, _) = inside(g.open_txn(), "DROP CONSTRAINT mc");
    let (txn, d) = inside(txn, "CREATE INDEX mc FOR (n:M) ON (n.q)");
    assert_eq!(d, Did::Made("indexes-added=1".into()), "an index under the dropped constraint's name");
    g.commit_owned(txn).expect("the drop, then the index of its name");
    let (cons, idx) = catalogue(&g);
    assert!(!cons.contains("mc") && idx.contains("mc"), "{cons:?} {idx:?}");
    let listed = run_stmt(&g, &parse_any("SHOW INDEXES YIELD name, properties").expect("parses"), BTreeMap::new())
        .expect("show")
        .rows;
    let mc = format!("{:?}", listed.iter().find(|r| matches!(r.first(), Some(Value::Str(n)) if n == "mc")));
    assert!(mc.contains("\"q\"") && !mc.contains("\"p\""), "the new one, on q: {mc}");

    // The same name made again after its drop is refused as it runs: its
    // build at the COMMIT would meet the constraint of its name, which the
    // drop removes only after. Neo4j refuses it too where the rule is the same
    // (lschema T7), and makes it where it is another (T8): ledger L-2384.
    let (txn, _) = inside(g.open_txn(), "DROP CONSTRAINT e");
    let stmt = parse_any("CREATE CONSTRAINT e FOR (n:D) REQUIRE n.q IS UNIQUE").expect("parses");
    let (txn, r) = g.with_txn(txn, || run_stmt_counted(&g, &stmt, BTreeMap::new()));
    match r {
        Err(RunError::Graph(GraphError::SchemaConflict(why))) => assert!(why.contains("commit the drop first"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
    g.rollback_owned(txn);
    assert!(shown(&g, "CONSTRAINTS").contains("e"));
}

/// An equivalent rule another transaction commits between a statement's RUN
/// and its COMMIT: the COMMIT decides again. Under IF NOT EXISTS it makes
/// nothing, its RUN's count standing (Neo4j's schema lock would have kept the
/// two apart, so there is no answer of its to match); the plain form is
/// refused with the code its RUN would have had. Nothing of it stands.
#[test]
fn an_equivalent_rule_committed_between_run_and_commit() {
    let g = graph();
    let run_in = |q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt_counted(&g, &stmt, BTreeMap::new()));
        (txn, did(r.map(|(_, c)| c), q))
    };
    for (mine, ours, theirs, made, code) in [
        (
            "rb",
            "CREATE CONSTRAINT rb{n}{ine} FOR (n:R{n}) REQUIRE n.p IS UNIQUE",
            "CREATE CONSTRAINT ra{n} FOR (n:R{n}) REQUIRE n.p IS UNIQUE",
            "constraints-added=1",
            SchemaRefusalCode::ConstraintAlreadyExists,
        ),
        (
            "qb",
            "CREATE INDEX qb{n}{ine} FOR (n:Q{n}) ON (n.p)",
            "CREATE INDEX qa{n} FOR (n:Q{n}) ON (n.p)",
            "indexes-added=1",
            SchemaRefusalCode::IndexAlreadyExists,
        ),
    ] {
        for (n, ine) in [(1, " IF NOT EXISTS"), (2, "")] {
            let ours = ours.replace("{ine}", ine).replace("{n}", &n.to_string());
            let theirs = theirs.replace("{n}", &n.to_string());
            let mine = format!("{mine}{n}");
            let (txn, d) = run_in(&ours);
            assert_eq!(d, Did::Made(made.into()), "{mine}: RUN reports the create it decided");
            ddl(&g, &theirs);
            let r = g.commit_owned(txn);
            if ine.is_empty() {
                match r {
                    Err(GraphError::SchemaRefused(r)) => assert_eq!(r.code, code, "{mine}"),
                    other => panic!("{mine}: the plain form is refused at its COMMIT: {other:?}"),
                }
            } else {
                r.unwrap_or_else(|e| panic!("{mine}: IF NOT EXISTS commits as nothing: {e}"));
            }
            let (cons, idx) = catalogue(&g);
            assert!(!cons.contains(&mine) && !idx.contains(&mine), "{mine}: nothing of it stands: {cons:?} {idx:?}");
        }
    }
}

/// A constraint another transaction's COMMIT holds built and undecided, under
/// another name, is waited out by an equivalent create: it may yet be
/// undone, and then the create is the one that stands.
#[test]
fn an_equivalent_constraint_another_commit_has_not_decided_is_waited_out() {
    let g = Arc::new(graph());
    let stmt = parse_any("CREATE CONSTRAINT held FOR (n:Kq) REQUIRE n.id IS UNIQUE").expect("parses");
    let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(&g, &stmt, BTreeMap::new()));
    r.expect("queued");
    let a = g.prepare_schema_commit(txn).expect("A prepares: held built, undecided");
    let (done, finished) = mpsc::channel();
    let gb = Arc::clone(&g);
    let b = std::thread::spawn(move || {
        ddl(&gb, "CREATE CONSTRAINT mine IF NOT EXISTS FOR (n:Kq) REQUIRE n.id IS UNIQUE");
        let _ = done.send(());
    });
    assert!(finished.recv_timeout(Duration::from_millis(400)).is_err(), "B answered before A decided");
    g.rollback_owned(a);
    b.join().expect("B's thread");
    let cons = shown(&g, "CONSTRAINTS");
    assert!(cons.contains("mine") && !cons.contains("held"), "with A undone, B's stands: {cons:?}");
}

/// A COMMIT adopts only the index row its RUN found (ledger L-2376): a
/// constraint whose name was free as it ran, where another session then made
/// an index of that name over the same schema, is refused at its COMMIT,
/// and the other session's index is left the plain index it is.
#[test]
fn a_commit_never_adopts_an_index_written_after_its_run() {
    let g = graph();
    let stmt = parse_any("CREATE CONSTRAINT ad FOR (n:Ad) REQUIRE n.p IS UNIQUE").expect("parses");
    let (txn, r) = g.with_txn(g.open_txn(), || run_stmt_counted(&g, &stmt, BTreeMap::new()));
    assert_eq!(did(r.map(|(_, c)| c), "the constraint"), Did::Made("constraints-added=1".into()));
    ddl(&g, "CREATE INDEX ad FOR (n:Ad) ON (n.p)");
    match g.commit_owned(txn) {
        Err(GraphError::SchemaRefused(r)) => {
            assert_eq!(r.code, SchemaRefusalCode::IndexWithNameAlreadyExists, "{r:?}")
        }
        other => panic!("the COMMIT adopted another's index: {other:?}"),
    }
    let (cons, idx) = catalogue(&g);
    assert!(!cons.contains("ad") && idx.contains("ad"), "{cons:?} {idx:?}");
    ddl(&g, "DROP INDEX ad");
    assert!(!shown(&g, "INDEXES").contains("ad"), "the index is plain, and drops alone");
}

/// A create whose name stands is decided from the rules of that name alone:
/// an application's start, running its IF NOT EXISTS again over every rule it
/// made, never reads the whole catalogue. Only a free name does.
#[test]
fn a_create_whose_name_stands_never_reads_the_whole_catalogue() {
    const SCANNED: &str = "graph.a schema create read the whole catalogue: its name was free";
    let g = graph();
    for i in 0..6 {
        ddl(&g, &format!("CREATE CONSTRAINT boot{i} FOR (n:Boot{i}) REQUIRE n.p IS UNIQUE"));
        ddl(&g, &format!("CREATE INDEX boot_idx{i} FOR (n:Boot{i}) ON (n.q)"));
    }
    let scanned = |q: String| {
        let (d, c) = engram_observe::with_counters(|| autocommit(&g, &q));
        let n = c.into_iter().filter(|(k, _)| *k == SCANNED).map(|(_, v)| v).sum::<u64>();
        (d, n)
    };
    for i in 0..6 {
        let (d, n) = scanned(format!("CREATE CONSTRAINT boot{i} IF NOT EXISTS FOR (n:Boot{i}) REQUIRE n.p IS UNIQUE"));
        assert_eq!((d, n), (Did::Nothing, 0), "constraint boot{i}");
        let (d, n) = scanned(format!("CREATE INDEX boot_idx{i} IF NOT EXISTS FOR (n:Boot{i}) ON (n.q)"));
        assert_eq!((d, n), (Did::Nothing, 0), "index boot_idx{i}");
    }
    // A free name reads it, once: here an equivalent under another name.
    let (d, n) = scanned("CREATE CONSTRAINT boot0_renamed IF NOT EXISTS FOR (n:Boot0) REQUIRE n.p IS UNIQUE".into());
    assert_eq!((d, n), (Did::Nothing, 1));
}

/// Equivalent creates race through one graph: the schema fence holds every
/// declaration from its decision to its write, so a competitor that starts
/// while the first is deciding waits, and is decided after the first has made
/// its rule. Made deterministic by two hooks: the declare hook, inside the
/// first's fence before its decision, starts the competitor; the commit-record
/// hook, inside the commit of the first's row, with the fence still held,
/// finds it still waiting. A fence let go between the decision and the write
/// lets the competitor decide meanwhile, and make a second rule. An index's
/// row is written by the graph's own autocommit, which runs no commit-record
/// hook, so where the first is an index only its decision is the seam.
#[test]
fn an_equivalent_create_waits_for_the_one_deciding_and_is_decided_after_it() {
    for (first, second, write_seam) in [
        ("CREATE CONSTRAINT ra FOR (n:Race) REQUIRE n.p IS UNIQUE", "CREATE CONSTRAINT rb IF NOT EXISTS FOR (n:Race) REQUIRE n.p IS UNIQUE", true),
        ("CREATE CONSTRAINT ra FOR (n:Race) REQUIRE n.p IS UNIQUE", "CREATE CONSTRAINT rb FOR (n:Race) REQUIRE n.p IS UNIQUE", true),
        ("CREATE INDEX ra FOR (n:Race) ON (n.p)", "CREATE INDEX rb IF NOT EXISTS FOR (n:Race) ON (n.p)", false),
        ("CREATE CONSTRAINT ra FOR (n:Race) REQUIRE n.p IS UNIQUE", "CREATE INDEX rb FOR (n:Race) ON (n.p)", true),
    ] {
        use std::sync::atomic::{AtomicBool, Ordering};
        let g = Arc::new(graph());
        let finished = Arc::new(AtomicBool::new(false));
        let checked = Arc::new(AtomicBool::new(false));
        let blocked = Arc::new(AtomicBool::new(false));
        let competitor: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<Did>>>> = Arc::default();
        let (gh, slot, second_q, fin) = (Arc::clone(&g), Arc::clone(&competitor), second.to_string(), Arc::clone(&finished));
        g.set_schema_declare_hook_for_test(Some(Arc::new(move |_: &Graph| {
            let (gc, fin_c, q) = (Arc::clone(&gh), Arc::clone(&fin), second_q.clone());
            let handle = std::thread::spawn(move || {
                let d = autocommit(&gc, &q);
                fin_c.store(true, Ordering::SeqCst);
                d
            });
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        })));
        let (fin, chk, blk) = (Arc::clone(&finished), Arc::clone(&checked), Arc::clone(&blocked));
        if write_seam {
            g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
                // The first's row is committed and visible; its fence is held.
                std::thread::sleep(Duration::from_millis(300));
                blk.store(!fin.load(Ordering::SeqCst), Ordering::SeqCst);
                chk.store(true, Ordering::SeqCst);
            })));
        }
        let made = autocommit(&g, first);
        assert!(matches!(made, Did::Made(_)), "`{first}`: {made:?}");
        let handle = competitor.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the declare hook ran");
        let theirs = handle.join().expect("the competitor");
        if write_seam {
            assert!(checked.load(Ordering::SeqCst), "the commit-record hook ran at the first's write");
            assert!(blocked.load(Ordering::SeqCst), "`{second}` got past its fence before `{first}` had written");
        }
        assert!(
            matches!(theirs, Did::Nothing | Did::Refused(SchemaRefusalCode::ConstraintAlreadyExists, _)),
            "`{second}` after `{first}`: {theirs:?}"
        );
        let (cons, idx) = catalogue(&g);
        assert!(!cons.contains("rb") && !idx.contains("rb"), "`{second}` made nothing: {cons:?} {idx:?}");
    }
}

/// The same race between two explicit transactions: one COMMIT holds its
/// constraint built and undecided, and the other's equivalent create, queued
/// undecided at its RUN, is decided at its own COMMIT once the first has
/// committed: nothing, and one rule stands.
#[test]
fn an_equivalent_create_in_a_transaction_waits_for_another_commit_and_makes_nothing() {
    let g = Arc::new(graph());
    let queue = |q: &str| {
        let stmt = parse_any(q).expect("parses");
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt_counted(&g, &stmt, BTreeMap::new()));
        (txn, did(r.map(|(_, c)| c), q))
    };
    let (a, d) = queue("CREATE CONSTRAINT ea FOR (n:Ex) REQUIRE n.p IS UNIQUE");
    assert_eq!(d, Did::Made("constraints-added=1".into()));
    let a = g.prepare_schema_commit(a).expect("A prepares: ea built, undecided");
    let (b, d) = queue("CREATE CONSTRAINT eb IF NOT EXISTS FOR (n:Ex) REQUIRE n.p IS UNIQUE");
    assert_eq!(d, Did::Nothing, "queued undecided behind A's equivalent: no count at its RUN");
    let (done, finished) = std::sync::mpsc::channel();
    let gb = Arc::clone(&g);
    let waiter = std::thread::spawn(move || {
        let r = gb.commit_owned(b);
        let _ = done.send(());
        r
    });
    assert!(finished.recv_timeout(Duration::from_millis(400)).is_err(), "B decided before A did");
    g.commit_owned(a).expect("A commits");
    waiter.join().expect("B's thread").expect("B commits as nothing");
    let cons = shown(&g, "CONSTRAINTS");
    assert!(cons.contains("ea") && !cons.contains("eb"), "{cons:?}");
}

/// A name a rule the statement's scope hides already holds is refused saying
/// only that the name is taken: neither the rule's kind nor, by a no-op under
/// IF NOT EXISTS that only one kind would answer, which kind it is
/// (remediation plan M8). An index's IF NOT EXISTS is nothing over either
/// kind, so it tells no kind and stays nothing. And a drop of the hidden rule
/// earlier in the same transaction, which leaves it in place, never frees its
/// name for a create after it.
#[test]
fn a_name_a_hidden_rule_holds_is_refused_without_saying_which_kind() {
    let g = graph();
    // Two rules on the property the scope denies, on two labels: a range index
    // over a uniqueness constraint's schema would refuse the constraint (E5).
    ddl(&g, "CREATE INDEX secret_idx FOR (n:Acct) ON (n.secret)");
    ddl(&g, "CREATE CONSTRAINT secret_con FOR (n:Vault) REQUIRE n.secret IS UNIQUE");
    let scope = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::new() },
        types: Visibility { only: None, hidden: BTreeSet::new() },
        denied_props: ["secret".to_string()].into_iter().collect(),
    });
    let scoped = |q: &str| with_access(Some(Arc::clone(&scope)), || autocommit(&g, q));
    for hidden in ["secret_idx", "secret_con"] {
        let neutral = format!("There already exists an index or a constraint called '{hidden}'.");
        for (q, code) in [
            (format!("CREATE CONSTRAINT {hidden} FOR (n:Shown) REQUIRE n.q IS UNIQUE"), SchemaRefusalCode::ConstraintWithNameAlreadyExists),
            (
                format!("CREATE CONSTRAINT {hidden} IF NOT EXISTS FOR (n:Shown) REQUIRE n.q IS UNIQUE"),
                SchemaRefusalCode::ConstraintWithNameAlreadyExists,
            ),
            (format!("CREATE INDEX {hidden} FOR (n:Shown) ON (n.q)"), SchemaRefusalCode::IndexWithNameAlreadyExists),
        ] {
            assert_eq!(scoped(&q), Did::Refused(code, neutral.clone()), "`{q}` under the scope");
        }
        let q = format!("CREATE INDEX {hidden} IF NOT EXISTS FOR (n:Shown) ON (n.q)");
        assert_eq!(scoped(&q), Did::Nothing, "`{q}`: nothing, over either kind");

        // Dropped earlier in the same transaction under the same scope: the
        // drop finds nothing it may see and leaves the rule, and the create
        // after it is refused at its RUN, the hidden rule untouched.
        let (txn, r) = with_access(Some(Arc::clone(&scope)), || {
            let kind = if hidden == "secret_idx" { "INDEX" } else { "CONSTRAINT" };
            let drop = parse_any(&format!("DROP {kind} {hidden} IF EXISTS")).expect("parses");
            let create = parse_any(&format!("CREATE INDEX {hidden} FOR (n:Shown) ON (n.q)")).expect("parses");
            let (txn, r) = g.with_txn(g.open_txn(), || run_stmt_counted(&g, &drop, BTreeMap::new()));
            r.expect("the drop queues");
            g.with_txn(txn, || run_stmt_counted(&g, &create, BTreeMap::new()))
        });
        assert_eq!(
            did(r.map(|(_, c)| c), "the create after the drop"),
            Did::Refused(SchemaRefusalCode::IndexWithNameAlreadyExists, neutral.clone())
        );
        g.rollback_owned(txn);
    }
    let (cons, idx) = catalogue(&g);
    assert!(idx.contains("secret_idx") && cons.contains("secret_con"), "both stand: {cons:?} {idx:?}");
    // Unscoped, Neo4j's own answer.
    assert_eq!(
        autocommit(&g, "CREATE CONSTRAINT secret_idx FOR (n:Shown) REQUIRE n.q IS UNIQUE"),
        Did::Refused(
            SchemaRefusalCode::IndexWithNameAlreadyExists,
            "There already exists an index called 'secret_idx'.".into()
        )
    );
}

/// A constraint's drop takes its own index row with it: a catalogue restored
/// from Neo4j's SHOW INDEXES writes one, and left, it stood as a plain range
/// index over the schema, which a constraint made after it would then be
/// refused over (E5), and which a rename in one transaction left beside the
/// new constraint.
#[test]
fn a_constraints_drop_takes_its_own_index_row_with_it() {
    let g = graph();
    let restore = |name: &str, label: &str| {
        ddl(&g, &format!("CREATE INDEX {name} FOR (n:{label}) ON (n.cedar_burl)"));
        ddl(&g, &format!("CREATE CONSTRAINT {name} FOR (n:{label}) REQUIRE n.cedar_burl IS UNIQUE"));
    };
    // Autocommit.
    restore("ta_old", "TaskA");
    ddl(&g, "DROP CONSTRAINT ta_old");
    let (cons, idx) = catalogue(&g);
    assert!(!cons.contains("ta_old") && !idx.contains("ta_old"), "{cons:?} {idx:?}");
    assert_eq!(
        autocommit(&g, "CREATE CONSTRAINT ta_new FOR (n:TaskA) REQUIRE n.cedar_burl IS UNIQUE"),
        Did::Made("constraints-added=1".into()),
        "no plain index is left over the schema"
    );
    // A rename in one transaction, as an application's names would be put back.
    restore("tb_old", "TaskB");
    let inside = |txn, q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (txn, r) = g.with_txn(txn, || run_stmt_counted(&g, &stmt, BTreeMap::new()));
        (txn, did(r.map(|(_, c)| c), q))
    };
    let (txn, _) = inside(g.open_txn(), "DROP CONSTRAINT tb_old");
    let (txn, d) = inside(txn, "CREATE CONSTRAINT tb_new FOR (n:TaskB) REQUIRE n.cedar_burl IS UNIQUE");
    assert_eq!(d, Did::Made("constraints-added=1".into()));
    g.commit_owned(txn).expect("the rename commits");
    let (cons, idx) = catalogue(&g);
    assert!(cons.contains("tb_new") && !cons.contains("tb_old"), "{cons:?}");
    assert!(idx.contains("tb_new") && !idx.contains("tb_old"), "no plain index left beside it: {idx:?}");
}

/// An index dropped earlier in a transaction, and a constraint made under its
/// name over its schema in the same transaction: refused as it runs. The
/// constraint would be built at the COMMIT over the index row the drop
/// removes only after, and own it, and the drop would then be refused.
#[test]
fn a_constraint_under_a_name_its_transaction_dropped_as_an_index_is_refused_as_it_runs() {
    let g = graph();
    ddl(&g, "CREATE INDEX x FOR (n:Xi) ON (n.p)");
    let drop = parse_any("DROP INDEX x").expect("parses");
    let create = parse_any("CREATE CONSTRAINT x FOR (n:Xi) REQUIRE n.p IS UNIQUE").expect("parses");
    let (txn, r) = g.with_txn(g.open_txn(), || run_stmt_counted(&g, &drop, BTreeMap::new()));
    r.expect("the drop queues");
    let (txn, r) = g.with_txn(txn, || run_stmt_counted(&g, &create, BTreeMap::new()));
    match r {
        Err(RunError::Graph(GraphError::SchemaConflict(why))) => assert!(why.contains("commit the drop first"), "{why}"),
        other => panic!("not refused as it ran: {:?}", other.map(|(_, c)| c)),
    }
    g.rollback_owned(txn);
    assert!(shown(&g, "INDEXES").contains("x"));
}
