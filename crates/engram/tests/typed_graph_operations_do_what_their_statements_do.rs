//! The typed graph operations — create a node, follow a relationship, seek
//! an index, run an algorithm — do what the statements they stand for do,
//! and a name passed to one is only ever a name.
//!
//! # What this guards
//!
//! Each typed call builds a statement: the labels, types and property keys
//! it is given are quoted into the text, and the values are passed as
//! parameters. A name that was not quoted properly would be Cypher
//! injection by API — a label that closes the pattern and deletes the
//! graph — so the hostile names are tried here against a graph that has
//! something in it to lose.

use engram::graph::Direction;
use engram::{Database, Error, ErrorCode, Options, Param, Params};

fn db() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens")
}

#[test]
fn nodes_are_created_read_changed_and_deleted() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();

    let ada = g.create_node(&["Person", "Tamarind"], [("name", "Ada"), ("field", "maths")])?;
    let node = g.node(ada)?.expect("the node exists");
    let view = node.view().as_node().expect("a node");
    assert_eq!(view.id(), ada);
    assert!(view.has_label("Person") && view.has_label("Tamarind"));
    assert_eq!(view.get("name").and_then(|v| v.as_str()), Some("Ada"));

    // Set keeps the others; a null removes.
    assert!(g.set_node_properties(
        ada,
        Params::new().with("born", 1815).with("field", Param::Null)
    )?);
    let node = g.node(ada)?.expect("still there");
    let view = node.view().as_node().expect("a node");
    assert_eq!(view.get("born").and_then(|v| v.as_int()), Some(1815));
    assert_eq!(
        view.get("name").and_then(|v| v.as_str()),
        Some("Ada"),
        "set keeps what it was not given"
    );
    assert!(
        view.get("field").is_none(),
        "a property set to null is removed"
    );

    // Replace keeps nothing else.
    assert!(g.replace_node_properties(ada, [("only", 1)])?);
    let node = g.node(ada)?.expect("still there");
    let view = node.view().as_node().expect("a node");
    assert_eq!(view.properties().len(), 1);

    assert!(g.add_labels(ada, &["Pioneer"])?);
    assert!(g.remove_labels(ada, &["Tamarind"])?);
    let node = g.node(ada)?.expect("still there");
    let view = node.view().as_node().expect("a node");
    assert!(view.has_label("Pioneer") && !view.has_label("Tamarind"));

    assert_eq!(g.count_nodes(Some("Person"))?, 1);
    assert!(g.delete_node(ada, false)?);
    assert!(g.node(ada)?.is_none());
    assert!(
        !g.delete_node(ada, false)?,
        "deleting what is not there says so"
    );
    assert!(
        !g.set_node_properties(ada, [("x", 1)])?,
        "and so does changing it"
    );
    assert_eq!(g.count_nodes(None)?, 0);
    db.close()?;
    Ok(())
}

#[test]
fn relationships_are_created_followed_and_deleted() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();
    let ada = g.create_node(&["Person"], [("name", "Ada")])?;
    let note = g.create_node(&["Note"], [("title", "G")])?;
    let other = g.create_node(&["Note"], [("title", "H")])?;

    let wrote = g.create_relationship(ada, "WROTE", note, [("year", 1843)])?;
    g.create_relationship(ada, "READ", other, ())?;

    let rel = g.relationship(wrote)?.expect("the relationship exists");
    let view = rel.view().as_relationship().expect("a relationship");
    assert_eq!(
        (view.start(), view.end(), view.rel_type()),
        (ada, note, "WROTE")
    );
    assert_eq!(view.get("year").and_then(|v| v.as_int()), Some(1843));

    let out = g.neighbors(ada, Direction::Outgoing, None)?;
    assert_eq!(out.len(), 2);
    let only = g.neighbors(ada, Direction::Outgoing, Some("WROTE"))?;
    assert_eq!(only.len(), 1);
    let m = only
        .iter()
        .next()
        .and_then(|r| r.by_name("m"))
        .and_then(|v| v.as_node())
        .expect("the note");
    assert_eq!(m.id(), note);
    assert_eq!(g.neighbors(note, Direction::Incoming, None)?.len(), 1);
    assert_eq!(g.neighbors(note, Direction::Outgoing, None)?.len(), 0);
    assert_eq!(g.neighbors(ada, Direction::Both, None)?.len(), 2);

    assert!(g.set_relationship_properties(wrote, [("edition", 2)])?);
    assert_eq!(g.count_relationships(Some("WROTE"))?, 1);
    assert_eq!(g.count_relationships(None)?, 2);

    // A node that still has relationships is refused without detach.
    let e = g.delete_node(ada, false).expect_err("still connected");
    assert_eq!(e.code(), ErrorCode::ConstraintViolation);
    assert!(g.delete_relationship(wrote)?);
    assert!(!g.delete_relationship(wrote)?);
    assert!(g.delete_node(ada, true)?, "detach takes the rest with it");
    assert_eq!(g.count_relationships(None)?, 0);

    // A relationship to a node that is not there is refused, by name.
    let e = g
        .create_relationship(note, "MIGRATES_TO", 9_999_999, ())
        .expect_err("no such node");
    assert_eq!(e.code(), ErrorCode::ExecutionFailed);
    db.close()?;
    Ok(())
}

/// What a statement is refused for, as a program tells it by the code.
#[test]
fn a_refused_statement_has_the_code_of_its_cause() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    s.run("CREATE (:Crate {name: 'a'})-[:ON]->(:Pallet)", ())?;
    for (q, code) in [
        ("MATCH (c:Crate) DELETE c", ErrorCode::ConstraintViolation),
        ("MATCH (c:Crate) SET c.name = {a: 1}", ErrorCode::Type),
        ("MATCH (c:Crate) RETURN abs(c.name)", ErrorCode::Type),
        ("MATCH (c:Crate) RETURN 1 / size(split(c.name, 'a')[0])", ErrorCode::Argument),
        ("MATCH (c:Crate) RETURN c.name =~ '('", ErrorCode::Semantic),
        ("RETURN nobodysFunction(1)", ErrorCode::Syntax),
        ("CALL nobodys.procedure()", ErrorCode::NotSupported),
        ("DROP INDEX nobodys_index", ErrorCode::ExecutionFailed),
        ("DROP CONSTRAINT nobodys_rule", ErrorCode::ExecutionFailed),
    ] {
        let e = s.run(q, ()).expect_err(q);
        assert_eq!(e.code(), code, "`{q}`: {e}");
        assert!(!e.code().is_retryable(), "`{q}` is to be run again");
    }
    drop(s);
    db.close()?;
    Ok(())
}

#[test]
fn many_nodes_are_created_by_one_statement_and_found_again() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();
    g.create_index("item_n", "Item", &["n"])?;
    let rows: Vec<Params> = (0..200)
        .map(|i| Params::new().with("n", i).with("even", i % 2 == 0))
        .collect();
    let ids = g.create_nodes(&["Item"], rows)?;
    assert_eq!(ids.len(), 200);
    assert_eq!(g.count_nodes(Some("Item"))?, 200);

    let hit = g.find_nodes("Item", "n", 137)?;
    assert_eq!(hit.len(), 1);
    assert_eq!(
        hit.iter()
            .next()
            .and_then(|r| r.get(0))
            .and_then(|v| v.as_node())
            .and_then(|n| n.get("n"))
            .and_then(|v| v.as_int()),
        Some(137)
    );
    assert_eq!(g.find_nodes_in_range("Item", "n", 10, 20)?.len(), 10);
    assert_eq!(g.nodes_with_label("Item")?.len(), 200);

    let indexes = g.indexes()?;
    assert!(
        indexes
            .iter()
            .any(|r| r.values().any(|v| v.as_str() == Some("item_n"))),
        "the index is listed: {:?}",
        indexes.columns()
    );
    g.drop_index("item_n")?;
    assert!(g.labels()?.contains(&"Item".to_string()));
    assert!(g.property_keys()?.contains(&"even".to_string()));
    db.close()?;
    Ok(())
}

#[test]
fn a_unique_constraint_refuses_the_second_of_a_kind() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();
    g.create_unique_constraint("one_email", "Account", "email")?;
    g.create_node(&["Account"], [("email", "ada@example.org")])?;
    let e = g
        .create_node(&["Account"], [("email", "ada@example.org")])
        .expect_err("the constraint refuses a duplicate");
    assert_eq!(e.code(), ErrorCode::ConstraintViolation);
    assert_eq!(g.count_nodes(Some("Account"))?, 1);
    assert!(!g.constraints()?.is_empty());
    g.drop_constraint("one_email")?;
    g.create_node(&["Account"], [("email", "ada@example.org")])?;
    assert_eq!(g.count_nodes(Some("Account"))?, 2);
    db.close()?;
    Ok(())
}

#[test]
fn typed_operations_in_a_transaction_are_published_with_it() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    let a = tx.graph().create_node(&["T"], [("n", 1)])?;
    let b = tx.graph().create_node(&["T"], [("n", 2)])?;
    tx.graph().create_relationship(a, "NEXT", b, ())?;
    assert_eq!(tx.graph().count_nodes(Some("T"))?, 2, "its own writes");
    drop(tx);
    assert_eq!(
        s.graph().count_nodes(Some("T"))?,
        0,
        "rolled back with the transaction"
    );

    let mut tx = s.begin()?;
    tx.graph().create_node(&["T"], [("n", 1)])?;
    tx.commit()?;
    assert_eq!(s.graph().count_nodes(Some("T"))?, 1);
    db.close()?;
    Ok(())
}

#[test]
fn a_name_is_only_ever_a_name_whatever_it_contains() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();
    for i in 0..5 {
        g.create_node(&["Precious"], [("n", i)])?;
    }
    // Each of these, unquoted, would end the pattern and run what follows.
    let hostile = [
        "X) DETACH DELETE n WITH 1 AS x MATCH (n",
        "X {a: 1}) MATCH (m) DETACH DELETE m //",
        "a b; MATCH (n) DETACH DELETE n",
    ];
    for name in hostile {
        let id = g.create_node(&[name], [("k", 1)])?;
        let node = g.node(id)?.expect("created under that very label");
        assert!(
            node.view().as_node().expect("a node").has_label(name),
            "the label is the whole string, verbatim"
        );
        assert_eq!(g.count_nodes(Some(name))?, 1);
        g.find_nodes(name, name, 1)?;
        let other = g.create_node(&["Precious"], ())?;
        g.create_relationship(id, name, other, ())?;
        assert_eq!(g.neighbors(id, Direction::Outgoing, Some(name))?.len(), 1);
        assert!(g.delete_node(other, true)?);
    }
    assert_eq!(
        g.count_nodes(Some("Precious"))?,
        5,
        "nothing a name said was run"
    );

    let e = g.create_node(&[""], ()).expect_err("an empty name");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    // A backtick is doubled, which the lexer reads as one backtick of the
    // name (ledger L-2387): such a name is a name, whole, and what follows the
    // backtick never runs.
    for name in ["X`) DETACH DELETE n //", "`", "a`b"] {
        let id = g.create_node(&[name], [(name, 7)])?;
        let node = g.node(id)?.expect("created under that very label");
        assert!(node.view().as_node().expect("a node").has_label(name), "the label is `{name}`, whole");
        assert_eq!(g.count_nodes(Some(name))?, 1, "{name}");
        assert_eq!(g.find_nodes(name, name, 7)?.len(), 1, "found by the key `{name}`");
        assert!(g.delete_node(id, true)?);
    }
    let e = g
        .call(
            "db.labels() YIELD label MATCH (n) DETACH DELETE n //",
            vec![],
        )
        .expect_err("not a procedure name");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert_eq!(g.count_nodes(Some("Precious"))?, 5);
    db.close()?;
    Ok(())
}

#[test]
fn an_algorithm_is_run_by_its_name_and_mode() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut g = s.graph();
    let ids = g.create_nodes(&["V"], (0..6).map(|i| Params::new().with("n", i)).collect())?;
    // Two components: 0-1-2 and 3-4-5.
    for (a, b) in [(0, 1), (1, 2), (3, 4), (4, 5)] {
        g.create_relationship(ids[a], "E", ids[b], ())?;
    }
    let stats = g.algorithm("wcc", "stats", ())?;
    assert_eq!(stats.len(), 1, "one summary row");
    let stream = g.algorithm("wcc", "stream", ())?;
    assert_eq!(stream.len(), 6, "one row per node");
    let components: std::collections::BTreeSet<i64> = stream
        .iter()
        .filter_map(|r| r.by_name("componentId").and_then(|v| v.as_int()))
        .collect();
    assert_eq!(components.len(), 2, "two components");

    let e = g
        .algorithm("noSuchAlgorithm", "stream", ())
        .expect_err("no such procedure");
    assert_eq!(e.code(), ErrorCode::NotSupported);
    db.close()?;
    Ok(())
}
