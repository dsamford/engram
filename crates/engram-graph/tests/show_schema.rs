#![allow(non_snake_case)]
//! `SHOW INDEXES` / `SHOW CONSTRAINTS` (R-5): the catalogue listings, in
//! Neo4j's column vocabulary — tools key on those exact column names.
//!
//! SHOW is the one schema command that ANSWERS rather than mutates. Its
//! `YIELD … WHERE … RETURN …` tail runs over the listing's rows as the WITH it
//! is shaped like; a tail that does not parse as one still refuses rather than
//! answer with the projection silently ignored. `SHOW VECTOR INDEXES` (and each
//! other type) narrows the listing.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn l(items: &[&str]) -> Value {
    Value::List(items.iter().map(|i| s(i)).collect::<Vec<_>>().into())
}

#[test]
fn show_indexes_lists_every_kind_with_its_scope() {
    let g = graph();
    run(&g, "CREATE INDEX ix_node FOR (n:Person) ON (n.name)");
    // The relationship scope must survive storage — CREATE used to discard
    // it, which both misreported the index here and let the node planner
    // consult it.
    run(&g, "CREATE INDEX ix_rel FOR ()-[r:KNOWS]-() ON (r.since)");
    run(
        &g,
        "CREATE VECTOR INDEX ix_vec FOR (n:Doc) ON (n.embedding)",
    );
    run(
        &g,
        "CREATE FULLTEXT INDEX ix_full FOR (n:Doc|Post) ON EACH [n.title, n.body]",
    );
    let res = run(&g, "SHOW INDEXES");
    assert_eq!(
        res.columns,
        [
            "id",
            "name",
            "state",
            "populationPercent",
            "type",
            "entityType",
            "labelsOrTypes",
            "properties",
            "indexProvider",
            "owningConstraint",
            "lastRead",
            "readCount"
        ]
        .map(String::from)
        .to_vec()
    );
    // Name-ordered, one row per stored index. The other columns are asserted in
    // `what_a_listing_says_makes_an_index_makes_it_again.rs`.
    let told: Vec<Vec<Value>> = res
        .rows
        .iter()
        .map(|r| [1, 4, 5, 6, 7, 2].map(|at| r[at].clone()).to_vec())
        .collect();
    assert_eq!(
        told,
        vec![
            vec![
                s("ix_full"),
                s("FULLTEXT"),
                s("NODE"),
                l(&["Doc", "Post"]),
                l(&["title", "body"]),
                s("ONLINE"),
            ],
            vec![
                s("ix_node"),
                s("RANGE"),
                s("NODE"),
                l(&["Person"]),
                l(&["name"]),
                s("ONLINE"),
            ],
            vec![
                s("ix_rel"),
                s("RANGE"),
                s("RELATIONSHIP"),
                l(&["KNOWS"]),
                l(&["since"]),
                s("ONLINE"),
            ],
            vec![
                s("ix_vec"),
                s("VECTOR"),
                s("NODE"),
                l(&["Doc"]),
                l(&["embedding"]),
                s("ONLINE"),
            ],
        ]
    );
}

#[test]
fn show_constraints_names_kind_and_scope() {
    let g = graph();
    run(
        &g,
        "CREATE CONSTRAINT c_key FOR (n:Account) REQUIRE (n.realm, n.id) IS NODE KEY",
    );
    run(
        &g,
        "CREATE CONSTRAINT c_notnull_rel FOR ()-[r:KNOWS]-() REQUIRE r.since IS NOT NULL",
    );
    run(
        &g,
        "CREATE CONSTRAINT c_unique FOR (n:Person) REQUIRE n.id IS UNIQUE",
    );
    let res = run(&g, "SHOW CONSTRAINTS");
    assert_eq!(
        res.columns,
        [
            "id",
            "name",
            "type",
            "entityType",
            "labelsOrTypes",
            "properties",
            "ownedIndex",
            "propertyType"
        ]
        .map(String::from)
        .to_vec()
    );
    let res = run(
        &g,
        "SHOW CONSTRAINTS YIELD name, type, entityType, labelsOrTypes, properties, ownedIndex, propertyType, options",
    );
    // A uniqueness or key constraint owns the index `SHOW INDEXES` lists
    // under its name, a range index; an existence constraint owns none.
    let range = || {
        let mut m = std::collections::BTreeMap::new();
        m.insert("indexProvider".to_string(), s("range-1.0"));
        m.insert("indexConfig".to_string(), Value::Map(std::collections::BTreeMap::new()));
        Value::Map(m)
    };
    assert_eq!(
        res.rows,
        vec![
            vec![
                s("c_key"),
                s("NODE_KEY"),
                s("NODE"),
                l(&["Account"]),
                l(&["realm", "id"]),
                s("c_key"),
                Value::Null,
                range(),
            ],
            vec![
                s("c_notnull_rel"),
                s("RELATIONSHIP_PROPERTY_EXISTENCE"),
                s("RELATIONSHIP"),
                l(&["KNOWS"]),
                l(&["since"]),
                Value::Null,
                Value::Null,
                Value::Null,
            ],
            vec![
                s("c_unique"),
                s("UNIQUENESS"),
                s("NODE"),
                l(&["Person"]),
                l(&["id"]),
                s("c_unique"),
                Value::Null,
                range(),
            ],
        ]
    );
    // Each constraint's owned index is the index that names it its owner.
    let owned = run(&g, "SHOW CONSTRAINTS YIELD name, ownedIndex WHERE ownedIndex IS NOT NULL RETURN name, ownedIndex");
    let owners = run(&g, "SHOW INDEXES YIELD name, owningConstraint WHERE owningConstraint IS NOT NULL RETURN owningConstraint, name");
    assert_eq!(owned.rows, owners.rows);
    assert_eq!(owned.rows.len(), 2);
}

#[test]
fn an_empty_catalogue_answers_zero_rows_not_an_error() {
    let g = graph();
    let idx = run(&g, "SHOW INDEXES");
    assert_eq!(idx.columns.len(), 12, "the columns without a YIELD");
    assert!(idx.rows.is_empty());
    let con = run(&g, "SHOW CONSTRAINTS");
    assert_eq!(con.columns.len(), 8, "the columns without a YIELD");
    assert!(con.rows.is_empty());
}

#[test]
fn a_dropped_index_leaves_the_listing() {
    let g = graph();
    run(&g, "CREATE INDEX ix FOR (n:Person) ON (n.name)");
    assert_eq!(run(&g, "SHOW INDEXES").rows.len(), 1);
    run(&g, "DROP INDEX ix");
    assert!(run(&g, "SHOW INDEXES").rows.is_empty());
}

#[test]
fn lowercase_show_answers_too() {
    let g = graph();
    run(&g, "CREATE INDEX ix FOR (n:Person) ON (n.name)");
    assert_eq!(run(&g, "show indexes").rows.len(), 1);
}

#[test]
fn an_unimplemented_subject_still_refuses_by_name() {
    let g = graph();
    let err = try_run(&g, "SHOW ALIASES").expect_err("must refuse");
    let msg = format!("{err:?}");
    assert!(msg.contains("ALIASES"), "names the subject: {msg}");
}

#[test]
fn an_unparsed_tail_refuses_rather_than_answering() {
    let g = graph();
    run(&g, "CREATE INDEX ix FOR (n:Person) ON (n.name)");
    // `YIELD name RETURN` does not parse as a tail; answering the full table
    // here would silently ignore the caller's projection.
    let err = try_run(&g, "SHOW INDEXES YIELD name RETURN").expect_err("must refuse the tail");
    let msg = format!("{err:?}");
    assert!(msg.contains("INDEXES"), "names the subject: {msg}");
}

fn catalogue(g: &Graph) {
    run(g, "CREATE INDEX ix_node FOR (n:Person) ON (n.name)");
    run(g, "CREATE INDEX ix_pair FOR (n:Person) ON (n.first, n.last)");
    run(g, "CREATE INDEX ix_rel FOR ()-[r:KNOWS]-() ON (r.since)");
    run(g, "CREATE VECTOR INDEX ix_vec FOR (n:Doc) ON n.embedding WITH [n.year]");
    run(g, "CREATE FULLTEXT INDEX ix_full FOR (n:Doc|Post) ON EACH [n.title, n.body]");
    run(g, "CREATE INDEX campaign_checkpoint_campaign FOR (c:CampaignCheckpoint) ON (c.campaignId)");
}

#[test]
fn SHOW_type_INDEXES_narrows_the_listing() {
    let g = graph();
    catalogue(&g);
    let names = |src: &str| -> Vec<Value> { run(&g, src).rows.into_iter().map(|r| r[1].clone()).collect() };
    assert_eq!(names("SHOW VECTOR INDEXES"), vec![s("ix_vec")]);
    assert_eq!(names("SHOW FULLTEXT INDEXES"), vec![s("ix_full")]);
    assert_eq!(names("SHOW RANGE INDEXES").len(), 4);
    assert_eq!(names("SHOW ALL INDEXES").len(), 6);
    assert!(names("SHOW POINT INDEXES").is_empty());
    assert_eq!(names("show vector index"), vec![s("ix_vec")], "INDEX and lower case too");
    assert_eq!(run(&g, "SHOW VECTOR INDEXES").columns.len(), 12);
    assert_eq!(run(&g, "SHOW VECTOR INDEXES YIELD *").columns.len(), 16);
    // Neo4j's population percentage: population is synchronous here.
    let r = run(&g, "SHOW INDEXES YIELD name, state, populationPercent WHERE name = 'ix_vec' RETURN state, populationPercent");
    assert_eq!(r.rows, vec![vec![Value::Str("ONLINE".into()), Value::Float(100.0)]]);
}

#[test]
fn an_applications_catalogue_statements_answer_as_on_neo4j() {
    // The statements an application's mirror loader sends.
    let g = graph();
    catalogue(&g);
    let r = run(
        &g,
        "SHOW INDEXES YIELD name, type, entityType, labelsOrTypes, properties
         WHERE type = 'RANGE' AND entityType = 'NODE' AND size(labelsOrTypes) = 1
         RETURN name, labelsOrTypes[0] AS label, properties AS props ORDER BY name",
    );
    assert_eq!(r.columns, ["name", "label", "props"].map(String::from).to_vec());
    assert_eq!(
        r.rows,
        vec![
            vec![s("campaign_checkpoint_campaign"), s("CampaignCheckpoint"), l(&["campaignId"])],
            vec![s("ix_node"), s("Person"), l(&["name"])],
            vec![s("ix_pair"), s("Person"), l(&["first", "last"])],
        ]
    );
    let r = run(
        &g,
        "SHOW INDEXES YIELD type, entityType, labelsOrTypes
         WHERE NOT (type = 'RANGE' AND entityType = 'NODE' AND size(labelsOrTypes) = 1)
         RETURN count(*)",
    );
    assert_eq!(r.rows, vec![vec![Value::Int(3)]], "the rel range, the vector and the fulltext");
    // The checkpoint verifier's and the schema audit's.
    let r = run(
        &g,
        "SHOW INDEXES YIELD name, state
         WHERE name = 'campaign_checkpoint_campaign'
         RETURN name, state",
    );
    assert_eq!(r.rows, vec![vec![s("campaign_checkpoint_campaign"), s("ONLINE")]]);
    let r = run(&g, "SHOW INDEXES YIELD name RETURN name");
    assert_eq!(r.rows.len(), 6);
}

#[test]
fn a_YIELD_alone_or_a_bare_WHERE_is_the_result() {
    let g = graph();
    catalogue(&g);
    // YIELD without RETURN: the yielded columns, renamed, in YIELD order.
    let r = run(&g, "SHOW INDEXES YIELD name AS n, type ORDER BY n DESC LIMIT 2");
    assert_eq!(r.columns, ["n", "type"].map(String::from).to_vec());
    assert_eq!(r.rows, vec![vec![s("ix_vec"), s("VECTOR")], vec![s("ix_rel"), s("RANGE")]]);
    // YIELD *: every column, in the listing's order, those a bare SHOW answers first.
    let all = run(&g, "SHOW INDEXES");
    let star = run(&g, "SHOW INDEXES YIELD *");
    assert_eq!(star.columns[..12], all.columns);
    assert_eq!(star.columns[12..], ["trackedSince", "options", "failureMessage", "createStatement"]);
    assert_eq!(star.rows.iter().map(|r| r[..12].to_vec()).collect::<Vec<_>>(), all.rows);
    // A bare WHERE filters the default listing.
    let r = run(&g, "SHOW INDEXES WHERE type = 'FULLTEXT'");
    assert_eq!(r.columns, all.columns);
    assert_eq!(r.rows.len(), 1);
    // The constraints listing takes a tail too.
    run(&g, "CREATE CONSTRAINT c_unique FOR (n:Person) REQUIRE n.id IS UNIQUE");
    let r = run(&g, "SHOW CONSTRAINTS YIELD name, type WHERE type = 'UNIQUENESS' RETURN name");
    assert_eq!(r.rows, vec![vec![s("c_unique")]]);
}

#[test]
fn a_column_the_listing_does_not_have_is_refused_by_name() {
    let g = graph();
    catalogue(&g);
    let err = try_run(&g, "SHOW INDEXES YIELD name, firstRead").expect_err("refused");
    let msg = format!("{err}");
    assert!(msg.contains("firstRead"), "{msg}");
}

/// A SHOW listing's tail reshapes the listing and reaches nothing of the
/// graph (the rev 275 review's blocker): a tail that matches, calls, writes,
/// or reads the graph through an expression would run past every judgement a
/// SHOW gets as the read-only listing it is. The parser refuses one by its
/// reason; the engine refuses one however the statement was built; a tail
/// that only reshapes the listing answers.
#[test]
fn a_show_tail_reshapes_the_listing_and_reaches_nothing_else() {
    let g = graph();
    run(&g, "CREATE INDEX person_name FOR (n:Person) ON (n.name)");
    run(&g, "CREATE (:Secret {k: 1})");
    let reaching = [
        "SHOW INDEXES YIELD name LIMIT 1 MATCH (n:Secret) RETURN n",
        "SHOW INDEXES YIELD name LIMIT 1 OPTIONAL MATCH (n:Secret) RETURN n",
        "SHOW INDEXES YIELD name LIMIT 1 CALL db.labels() YIELD label RETURN label",
        "SHOW INDEXES YIELD name LIMIT 1 CALL engram.checkpoint() YIELD flushed RETURN flushed",
        "SHOW INDEXES YIELD name LIMIT 1 CALL { MATCH (n:Secret) RETURN n } RETURN n",
        "SHOW INDEXES YIELD name LIMIT 1 CREATE (:X) RETURN 1 AS x",
        "SHOW INDEXES YIELD name LIMIT 1 MERGE (:X) RETURN 1 AS x",
        "SHOW INDEXES YIELD name LIMIT 1 WITH name MATCH (n:Secret) SET n.k = 2",
        "SHOW INDEXES YIELD name LIMIT 1 WITH name MATCH (n:Secret) DETACH DELETE n",
        "SHOW INDEXES YIELD name LIMIT 1 FOREACH (i IN [1] | CREATE (:X))",
        "SHOW INDEXES YIELD name WITH count(*) AS c MATCH (n:Secret) RETURN n",
        "SHOW INDEXES YIELD name UNWIND [1] AS i MATCH (n:Secret) RETURN n",
        "SHOW INDEXES YIELD name RETURN [(a:Secret)-->(b) | b] AS x",
        "SHOW INDEXES YIELD name RETURN EXISTS { MATCH (n:Secret) } AS x",
        "SHOW INDEXES YIELD name RETURN COUNT { MATCH (n:Secret) } AS x",
        "SHOW INDEXES YIELD name WITH name WHERE EXISTS { MATCH (n:Secret) } RETURN name",
        "SHOW INDEXES YIELD name WHERE COUNT { MATCH (n:Secret) } > 0",
        "SHOW INDEXES YIELD name ORDER BY COUNT { MATCH (n:Secret) }",
        "SHOW INDEXES YIELD name RETURN name ORDER BY COUNT { MATCH (n:Secret) }",
        "SHOW INDEXES WHERE EXISTS { MATCH (n:Secret) }",
        "SHOW CONSTRAINTS YIELD name LIMIT 1 MATCH (n:Secret) RETURN n",
        // Every place the rule looks for a subquery (the review of rev 276).
        "SHOW INDEXES YIELD name LIMIT COUNT { MATCH (n:Secret) }",
        "SHOW INDEXES YIELD name SKIP COUNT { MATCH (n:Secret) }",
        "SHOW INDEXES YIELD name UNWIND [(a:Secret)-->(b) | b] AS x RETURN x",
        "SHOW INDEXES YIELD name WITH COUNT { MATCH (n:Secret) } AS c RETURN c",
        "SHOW INDEXES YIELD name WITH name SKIP COUNT { MATCH (n:Secret) } RETURN name",
        "SHOW INDEXES YIELD name WITH name LIMIT COUNT { MATCH (n:Secret) } RETURN name",
        "SHOW INDEXES YIELD name RETURN name LIMIT COUNT { MATCH (n:Secret) }",
        "SHOW INDEXES YIELD name RETURN name SKIP COUNT { MATCH (n:Secret) }",
        // And clauses the blocker named, refused by the rule's catch-all.
        "SHOW INDEXES YIELD name LIMIT 1 USE NAMESPACE 2 MATCH (d) RETURN d",
        "SHOW INDEXES YIELD name LIMIT 1 MATCH (m) SEARCH m IN (VECTOR INDEX mi FOR [1.0] LIMIT 1) RETURN m",
        "SHOW INDEXES YIELD name LIMIT 1 CALL engram.snapshot.release('p') YIELD released RETURN released",
    ];
    for q in reaching {
        match parse_any(q) {
            Err(e) => assert!(e.to_string().contains("SHOW tail"), "{q}: refused, but not by its reason: {e}"),
            Ok(stmt) => panic!("{q} parsed: {stmt:?}"),
        }
    }
    // The refusal points at the tail, not at the end of the statement, where
    // it read as a truncated one.
    let q = "SHOW INDEXES YIELD name LIMIT 1 MATCH (n:Secret) RETURN n";
    let e = parse_any(q).expect_err("refused").to_string();
    let at = q.find("YIELD").expect("a tail");
    assert!(e.contains(&format!("at byte {at}")) && !e.contains("Eof"), "{e}");

    // However the statement was built, the engine refuses such a tail before
    // it runs, and nothing of `Secret` comes back.
    let Ok(engram_cypher::stmt::Stmt::Schema(engram_cypher::stmt::SchemaCmd::Show {
        subject,
        kind,
        tail,
        then: Some(mut built),
    })) = parse_any("SHOW INDEXES YIELD name")
    else {
        panic!("a SHOW with a tail")
    };
    let Ok(engram_cypher::stmt::Stmt::Query(engram_cypher::stmt::Query::Single(q))) =
        parse_any("MATCH (n:Secret) RETURN n.k AS name")
    else {
        panic!("a query")
    };
    built.rest = q.clauses;
    let stmt = engram_cypher::stmt::Stmt::Schema(engram_cypher::stmt::SchemaCmd::Show {
        subject,
        kind,
        tail,
        then: Some(built),
    });
    match run_stmt(&g, &stmt, BTreeMap::new()) {
        Err(e) => assert!(e.to_string().contains("SHOW tail"), "refused, but not by its reason: {e}"),
        Ok(r) => panic!("a built tail that matches ran: {:?}", r.rows),
    }

    // A tail that only reshapes the listing answers.
    assert_eq!(
        run(
            &g,
            "SHOW INDEXES YIELD name, type WHERE type = 'RANGE' WITH collect(name) AS names \
             UNWIND names AS n RETURN n, size(names) AS of ORDER BY n"
        )
        .rows,
        vec![vec![s("person_name"), Value::Int(1)]]
    );
    assert_eq!(
        run(&g, "SHOW INDEXES YIELD name WHERE name STARTS WITH 'person' RETURN toUpper(name) AS up").rows,
        vec![vec![s("PERSON_NAME")]]
    );
}
