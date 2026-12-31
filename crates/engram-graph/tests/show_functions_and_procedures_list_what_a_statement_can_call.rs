//! `SHOW FUNCTIONS` and `SHOW PROCEDURES`: Neo4j's columns, over what the
//! engine has, with the tail every `SHOW` takes, and to a session no procedure
//! it may not call.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, QueryResult, RunError, Visibility, run_stmt, with_access, with_callable};
use engram_key::{Namespace, Realm};
use engram_proc::{CATALOG, ProcType, ProcedureSignature, PropertyReads};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

#[track_caller]
fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn texts(r: &QueryResult, column: usize) -> Vec<String> {
    r.rows
        .iter()
        .map(|row| match &row[column] {
            Value::Str(s) => s.clone(),
            other => panic!("no text: {other:?}"),
        })
        .collect()
}

#[test]
fn each_answers_a_few_columns_and_all_of_them_where_they_are_asked_for() {
    let g = graph();
    assert_eq!(run(&g, "SHOW FUNCTIONS").columns, ["name", "category", "description"]);
    assert_eq!(run(&g, "SHOW PROCEDURES").columns, ["name", "description", "mode", "worksOnSystem"]);
    assert_eq!(
        run(&g, "SHOW FUNCTIONS YIELD *").columns,
        [
            "name",
            "category",
            "description",
            "signature",
            "isBuiltIn",
            "argumentDescription",
            "returnDescription",
            "aggregating",
            "rolesExecution",
            "rolesBoostedExecution",
            "isDeprecated",
            "deprecatedBy",
        ]
    );
    assert_eq!(
        run(&g, "SHOW PROCEDURES YIELD *").columns,
        [
            "name",
            "description",
            "mode",
            "worksOnSystem",
            "signature",
            "argumentDescription",
            "returnDescription",
            "admin",
            "rolesExecution",
            "rolesBoostedExecution",
            "isDeprecated",
            "deprecatedBy",
            "option",
        ]
    );
}

#[test]
fn a_tail_chooses_among_them() {
    let g = graph();
    let r = run(&g, "SHOW FUNCTIONS WHERE name = 'substring'");
    assert_eq!((r.columns.len(), texts(&r, 0)), (3, vec!["substring".to_string()]));
    let r = run(&g, "SHOW FUNCTIONS YIELD name, aggregating AS a WHERE a RETURN name ORDER BY name LIMIT 2");
    assert_eq!(texts(&r, 0), ["avg", "collect"]);
    let r = run(&g, "SHOW PROCEDURES YIELD name, signature, mode WHERE name = 'db.labels' RETURN signature, mode");
    assert_eq!(r.rows, [[s("db.labels() :: (label :: STRING)"), s("READ")]]);
    let r = run(&g, "SHOW PROCEDURES YIELD name, signature WHERE name = 'db.cdc.query' RETURN signature");
    assert_eq!(
        texts(&r, 0),
        ["db.cdc.query(from :: STRING, [selectors :: LIST<ANY>], [options :: MAP]) :: (id :: STRING, txId :: STRING, \
          seq :: INTEGER, metadata :: MAP, event :: MAP)"]
    );
    let r = run(
        &g,
        "SHOW FUNCTIONS YIELD name, argumentDescription AS a, returnDescription AS r WHERE name = 'left' \
         RETURN [x IN a | x.name + ' ' + x.type] AS takes, r",
    );
    assert_eq!(r.rows, [[Value::List(vec![s("original STRING"), s("length INTEGER")].into()), s("STRING")]]);
    // What follows and is no tail is refused, and not passed over.
    let said = try_run(&g, "SHOW FUNCTIONS YIELD name RETURN").expect_err("no tail").to_string();
    assert!(said.contains("FUNCTIONS"), "{said}");
}

/// The procedures listed are those a CALL finds, every one, to a session that
/// may call them all, `EXECUTABLE` or not, and a function of a
/// user's is none.
#[test]
fn the_listing_is_what_the_engine_has() {
    let g = graph();
    let listed: BTreeSet<String> = texts(&run(&g, "SHOW PROCEDURES"), 0).iter().map(|n| n.to_lowercase()).collect();
    let called: BTreeSet<String> = engram_proc::names().map(str::to_string).collect();
    assert_eq!(listed, called, "the procedures listed are not the ones a CALL finds");
    let all = texts(&run(&g, "SHOW FUNCTIONS"), 0);
    assert_eq!(texts(&run(&g, "SHOW BUILT IN FUNCTIONS"), 0), all);
    assert_eq!(texts(&run(&g, "SHOW FUNCTIONS EXECUTABLE BY CURRENT USER"), 0), all);
    assert!(run(&g, "SHOW USER DEFINED FUNCTIONS").rows.is_empty());
    let every = run(&g, "SHOW PROCEDURES").rows;
    assert_eq!(run(&g, "SHOW PROCEDURES EXECUTABLE BY CURRENT USER").rows, every);
}

/// The names `SHOW PROCEDURES` lists, in lower case.
fn listed(g: &Graph) -> BTreeSet<String> {
    texts(&run(g, "SHOW PROCEDURES YIELD name"), 0).iter().map(|n| n.to_lowercase()).collect()
}

/// Whether a call of `p` is refused for the scope it runs under, whatever it is
/// handed: by one of the two sentences the engine has for that.
fn the_scope_refuses(g: &Graph, p: &ProcedureSignature) -> bool {
    let given: Vec<&str> = (0..p.required_args())
        .map(|i| match p.args[i].ty {
            _ if p.properties == PropertyReads::InnerStatement(i) => "'RETURN 1 AS one'",
            // What a merge looks for is a map written out.
            ProcType::Map if p.properties == PropertyReads::AsItsClause => "{}",
            // And its label or type a name: a null is refused for being none,
            // before a scope is asked.
            ProcType::List if p.name.starts_with("apoc.merge.") => "['Crate']",
            ProcType::Str if p.name.starts_with("apoc.merge.") => "'HOLDS'",
            _ => "null",
        })
        .collect();
    match try_run(g, &format!("CALL {}({})", p.display, given.join(", "))) {
        Err(RunError::Forbidden(why)) => {
            why.contains("may read any property of the graph")
                || why.contains("to a session that sees only some labels or relationship types")
        }
        _ => false,
    }
}

/// A session held to a scope is told of the procedures a call would get past
/// that scope, each one, and of no other. Of the functions it is told of all.
#[test]
fn a_session_held_to_a_scope_is_told_of_no_procedure_it_is_refused() {
    let g = graph();
    let functions = run(&g, "SHOW FUNCTIONS YIELD *").rows;
    let hides_a_label = AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::from(["Quay".to_string()]) },
        ..AccessScope::default()
    };
    let hides_a_type = AccessScope {
        types: Visibility { only: Some(BTreeSet::new()), hidden: BTreeSet::new() },
        ..AccessScope::default()
    };
    let hides_a_property = AccessScope { denied_props: BTreeSet::from(["name".to_string()]), ..AccessScope::default() };
    for (what, scope, not_told) in [
        ("a label is hidden", hides_a_label, "db.labels"),
        ("a type is hidden", hides_a_type, "engram.vector.search"),
        ("a property is hidden", hides_a_property, "db.cdc.query"),
    ] {
        with_access(Some(Arc::new(scope)), || {
            let told = listed(&g);
            for p in CATALOG {
                assert_eq!(
                    told.contains(p.name),
                    !the_scope_refuses(&g, p),
                    "where {what}, whether `{}` is listed is not whether the scope lets it be called",
                    p.name
                );
            }
            assert!(!told.contains(not_told), "where {what}, `{not_told}` is listed: a procedure refused is told of");
            assert!(
                told.contains("engram.export.nodes"),
                "where {what}, a procedure that is held as it runs is not told of"
            );
            assert_eq!(run(&g, "SHOW FUNCTIONS YIELD *").rows, functions, "where {what}, other functions are listed");
        });
    }
}

/// A session whose rights let it call a few is told of those, in a count too,
/// and what was named for it is gone with its statement.
#[test]
fn a_session_is_told_of_the_procedures_its_rights_let_it_call() {
    let g = graph();
    let few = BTreeSet::from(["db.labels", "dbms.components"]);
    with_callable(Some(Arc::new(few)), || {
        assert_eq!(
            listed(&g).into_iter().collect::<Vec<_>>(),
            ["db.labels", "dbms.components"],
            "a procedure refused is told of"
        );
        let n = run(&g, "SHOW PROCEDURES YIELD name RETURN count(*) AS n").rows;
        assert_eq!(n, [[Value::Int(2)]], "a procedure refused is counted");
    });
    assert_eq!(listed(&g).len(), CATALOG.len(), "what one session may call was left for the next");
}
