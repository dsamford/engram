//! The typed graph operations — create a node, follow a relationship, seek,
//! search, call — do through the C ABI what the statements they stand for
//! do, inside a transaction as well as outside one.
//!
//! # What this guards
//!
//! Each of these functions is a statement the library writes for the
//! caller. Three things can go wrong in the writing, and each is checked
//! against the graph afterwards, with Cypher, rather than against the
//! function's own return value:
//!
//! * **A name becomes syntax.** A label or a property key is text the
//!   caller chose. It must reach the statement quoted, so that
//!   `a) DETACH DELETE (n) //` is a strange label and not a second clause.
//! * **A value becomes text.** Properties are parameters. A string with a
//!   quote in it is stored as that string.
//! * **A transaction is bypassed.** The session's transaction is a state,
//!   not a handle the operation is called on — so an operation that ran "on
//!   the session" could run OUTSIDE the transaction the session is in, and
//!   be published while the transaction around it is rolled back.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;
use engram_cypher::Value;

/// An encoded list of strings.
fn strings(items: &[&str]) -> Vec<u8> {
    let w = Writer::new();
    w.list(items.len());
    for item in items {
        w.string(item);
    }
    w.finish()
}

fn create_node(session: u64, labels: &[&str], properties: &[u8]) -> Result<u64, Failure> {
    let labels = strings(labels);
    let mut id = u64::MAX;
    // SAFETY: the labels and the properties are live slices, and `id` is a
    // local.
    checked(|e| unsafe {
        engram_graph_node_create(
            session,
            labels.as_ptr(),
            labels.len(),
            properties.as_ptr(),
            properties.len(),
            &mut id,
            e,
        )
    })
    .map(|()| id)
}

fn create_relationship(session: u64, start: u64, rel_type: &str, end: u64, properties: &[u8]) -> Result<u64, Failure> {
    let mut id = u64::MAX;
    // SAFETY: the type and the properties are live, and `id` is a local.
    checked(|e| unsafe {
        engram_graph_relationship_create(
            session,
            start,
            rel_type.as_ptr(),
            rel_type.len(),
            end,
            properties.as_ptr(),
            properties.len(),
            &mut id,
            e,
        )
    })
    .map(|()| id)
}

fn count_nodes(session: u64, label: &str) -> u64 {
    let mut n = u64::MAX;
    // SAFETY: the label is a live `&str`, and `n` is a local.
    checked(|e| unsafe { engram_graph_count_nodes(session, label.as_ptr(), label.len(), &mut n, e) })
        .expect("a count");
    n
}

fn count_relationships(session: u64, rel_type: &str) -> u64 {
    let mut n = u64::MAX;
    // SAFETY: the type is a live `&str`, and `n` is a local.
    checked(|e| unsafe { engram_graph_count_relationships(session, rel_type.as_ptr(), rel_type.len(), &mut n, e) })
        .expect("a count");
    n
}

/// Call a typed operation that answers with a result handle.
fn result_of(call: impl FnOnce(*mut u64, *mut u64) -> i32) -> Result<u64, Failure> {
    let mut result = 0u64;
    checked(|e| call(&mut result, e)).map(|()| result)
}

/// Call a typed operation that answers "was there one".
fn found(call: impl FnOnce(*mut i32, *mut u64) -> i32) -> Result<bool, Failure> {
    let mut found = -1i32;
    checked(|e| call(&mut found, e)).map(|()| found == 1)
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

#[test]
fn typed_graph_operations_do_what_their_statements_do() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let check = session(db).expect("a second session, to look with");

    // ── Nodes ───────────────────────────────────────────────────────────
    let props = Writer::new();
    props.map(3).string("name").string("Ada").string("born").int(1815).string("quote").string("it's \"quoted\"");
    let ada = create_node(s, &["Person", "Admin"], &props.finish()).expect("a node");
    let charles = create_node(s, &["Person"], &[]).expect("a node with no properties");
    assert_ne!(ada, charles);
    assert_eq!(
        query(check, "MATCH (p:Person:Admin) RETURN id(p), p.name, p.born, p.quote"),
        vec![vec![Value::Int(ada as i64), text("Ada"), Value::Int(1815), text("it's \"quoted\"")]],
        "the node is what was asked for, value for value"
    );

    // A label that is a statement in disguise is a label.
    let hostile = "a) DETACH DELETE (n) //";
    let odd = create_node(s, &[hostile], &[]).expect("a strange label is still a label");
    assert_eq!(count_nodes(s, ""), 3, "the hostile label deleted something");
    // One with a backtick in it — the character that ENDS a quoted name. It
    // is doubled, which the lexer reads as one backtick of the name (ledger
    // L-2387), so the name is made whole. What must never happen is that the
    // rest of the name RUNS.
    let escaping = "a`) DETACH DELETE (n) //";
    let escaped = create_node(s, &[escaping], &[]).expect("a name with a backtick in it is a name");
    assert_eq!(count_nodes(s, ""), 4, "a name with a backtick in it ran as a statement");
    assert_eq!(count_nodes(s, escaping), 1, "the label is the whole name");
    // Its node gone again, so the counts below are the three they were.
    assert!(found(|f, e| unsafe { engram_graph_node_delete(s, escaped, 0, f, e) }).expect("delete"));
    assert_eq!(count_nodes(s, hostile), 1);
    assert_eq!(count_nodes(s, "Person"), 2);
    assert_eq!(count_nodes(s, "Nobody"), 0);

    // The node, read back as a result of one row — and of none.
    // SAFETY (here and below): the closures pass pointers to locals.
    let node = rows(result_of(|r, e| unsafe { engram_graph_node_get(s, ada, r, e) }).expect("the node"));
    match node.as_slice() {
        [row] => match row.as_slice() {
            [Value::Node { id, labels, props }] => {
                assert_eq!(*id, ada);
                assert_eq!(labels.len(), 2);
                assert_eq!(props.get("born"), Some(&Value::Int(1815)));
            }
            other => panic!("not a node: {other:?}"),
        },
        other => panic!("not one row: {other:?}"),
    }
    assert!(rows(result_of(|r, e| unsafe { engram_graph_node_get(s, 999, r, e) }).expect("no such node")).is_empty());

    // Properties merged: the others are kept, and a null removes one.
    let merge = Writer::new();
    merge.map(2).string("born").null().string("died").int(1852);
    let merge = merge.finish();
    assert!(found(|f, e| unsafe { engram_graph_node_set_properties(s, ada, merge.as_ptr(), merge.len(), f, e) })
        .expect("set"));
    assert_eq!(
        query(check, "MATCH (p:Admin) RETURN p.name, p.born, p.died"),
        vec![vec![text("Ada"), Value::Null, Value::Int(1852)]]
    );
    assert!(!found(|f, e| unsafe { engram_graph_node_set_properties(s, 999, merge.as_ptr(), merge.len(), f, e) })
        .expect("no such node is an answer, not an error"));

    // Labels added and removed.
    let label = strings(&["Countess"]);
    assert!(found(|f, e| unsafe { engram_graph_node_add_labels(s, ada, label.as_ptr(), label.len(), f, e) })
        .expect("add"));
    assert_eq!(count_nodes(s, "Countess"), 1);
    assert!(found(|f, e| unsafe { engram_graph_node_remove_labels(s, ada, label.as_ptr(), label.len(), f, e) })
        .expect("remove"));
    assert_eq!(count_nodes(s, "Countess"), 0);
    assert!(!found(|f, e| unsafe { engram_graph_node_add_labels(s, 999, label.as_ptr(), label.len(), f, e) })
        .expect("no such node"));

    // ── Relationships ───────────────────────────────────────────────────
    let since = Writer::new();
    since.map(1).string("since").int(1833);
    let knows = create_relationship(s, ada, "KNOWS", charles, &since.finish()).expect("a relationship");
    let wrote = create_relationship(s, ada, "WROTE TO", charles, &[]).expect("a type with a space");
    assert_eq!(count_relationships(s, ""), 2);
    assert_eq!(count_relationships(s, "KNOWS"), 1);
    assert_eq!(
        query(check, "MATCH (a)-[r:KNOWS]->(b) RETURN id(a), id(b), r.since"),
        vec![vec![Value::Int(ada as i64), Value::Int(charles as i64), Value::Int(1833)]]
    );
    let missing = create_relationship(s, ada, "KNOWS", 999, &[]).expect_err("no such end");
    assert_eq!(missing.code, code(ErrorCode::ExecutionFailed));
    assert_eq!(count_relationships(s, "KNOWS"), 1, "a refused create created something");

    let rel = rows(result_of(|r, e| unsafe { engram_graph_relationship_get(s, knows, r, e) }).expect("the rel"));
    assert!(
        matches!(rel.as_slice(), [row] if matches!(row.as_slice(), [Value::Rel { src, dst, rel_type, .. }] if *src == ada && *dst == charles && rel_type == "KNOWS")),
        "{rel:?}"
    );

    // Neighbours, each way.
    let neighbors = |id: u64, direction: i32, rel_type: &str| {
        rows(
            result_of(|r, e| unsafe { engram_graph_neighbors(s, id, direction, rel_type.as_ptr(), rel_type.len(), r, e) })
                .expect("neighbours"),
        )
    };
    assert_eq!(neighbors(ada, ENGRAM_DIRECTION_OUTGOING, "").len(), 2);
    assert_eq!(neighbors(ada, ENGRAM_DIRECTION_OUTGOING, "KNOWS").len(), 1);
    assert_eq!(neighbors(ada, ENGRAM_DIRECTION_INCOMING, "").len(), 0);
    assert_eq!(neighbors(charles, ENGRAM_DIRECTION_INCOMING, "").len(), 2);
    assert_eq!(neighbors(charles, ENGRAM_DIRECTION_BOTH, "WROTE TO").len(), 1);
    let refused = result_of(|r, e| unsafe { engram_graph_neighbors(s, ada, 7, ptr::null(), 0, r, e) })
        .expect_err("no such direction");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));

    // ── Seek ────────────────────────────────────────────────────────────
    let value = Writer::new();
    value.string("Ada");
    let value = value.finish();
    let by_name = rows(
        result_of(|r, e| unsafe {
            engram_graph_find_nodes(s, "Person".as_ptr(), 6, "name".as_ptr(), 4, value.as_ptr(), value.len(), r, e)
        })
        .expect("a seek"),
    );
    assert!(matches!(by_name.as_slice(), [row] if matches!(row.as_slice(), [Value::Node { id, .. }] if *id == ada)));

    // ── A procedure ─────────────────────────────────────────────────────
    let labels = rows(result_of(|r, e| unsafe { engram_graph_call(s, "db.labels".as_ptr(), 9, ptr::null(), 0, r, e) })
        .expect("a call"));
    let mut names: Vec<String> = labels
        .iter()
        .map(|row| match &row[0] {
            Value::Str(l) => l.clone(),
            other => panic!("a label is {other:?}"),
        })
        .collect();
    // The label with a backtick in it, where the engine took it, may still
    // be listed after its one node is gone: it is not what is checked here.
    names.retain(|name| name != escaping);
    names.sort();
    assert_eq!(names, ["Admin", "Person", hostile]);
    let injected = "db.labels() YIELD label MATCH (n) DETACH DELETE n //";
    let refused = result_of(|r, e| unsafe { engram_graph_call(s, injected.as_ptr(), injected.len(), ptr::null(), 0, r, e) })
        .expect_err("a procedure's name is held to the shape of one");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    assert_eq!(count_nodes(s, ""), 3);

    // ── Search ──────────────────────────────────────────────────────────
    exec(s, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.e").expect("a vector index");
    exec(s, "CREATE (:Doc {t: 'east', e: [1.0, 0.0]}), (:Doc {t: 'north', e: [0.0, 1.0]}), (:Doc {t: 'north-east', e: [0.7, 0.7]})")
        .expect("three documents");
    let query_vector = [0.0f32, 1.0];
    let nearest = rows(
        result_of(|r, e| unsafe {
            engram_graph_vector_search(s, "emb".as_ptr(), 3, query_vector.as_ptr(), query_vector.len(), 2, r, e)
        })
        .expect("a vector search"),
    );
    let titles: Vec<Value> = nearest
        .iter()
        .map(|row| match &row[0] {
            Value::Node { props, .. } => props.get("t").cloned().unwrap_or(Value::Null),
            other => panic!("a search returns nodes: {other:?}"),
        })
        .collect();
    assert_eq!(titles, [text("north"), text("north-east")], "nearest first");

    exec(s, "CREATE FULLTEXT INDEX words FOR (d:Doc) ON EACH [d.t]").expect("a full-text index");
    let matched = rows(
        result_of(|r, e| unsafe { engram_graph_fulltext_search(s, "words".as_ptr(), 5, "east".as_ptr(), 4, r, e) })
            .expect("a full-text search"),
    );
    assert!(!matched.is_empty(), "the word is in two documents");

    // ── Inside a transaction ────────────────────────────────────────────
    // SAFETY: the bookmark is empty.
    checked(|e| unsafe { engram_session_begin(s, 0, ptr::null(), 0, e) }).expect("a transaction");
    let draft = create_node(s, &["Draft"], &[]).expect("a node in the transaction");
    create_relationship(s, draft, "DRAFTED", ada, &[]).expect("a relationship in it");
    assert_eq!(count_nodes(s, "Draft"), 1, "the transaction sees its own writes");
    assert_eq!(
        count(check, "MATCH (d:Draft) RETURN count(d)"),
        0,
        "a typed operation ran outside the transaction its session is in"
    );
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_session_rollback(s, e) }).expect("rolled back");
    assert_eq!(count_nodes(s, "Draft"), 0, "the rollback did not take the typed operation's write with it");
    assert_eq!(count_relationships(s, "DRAFTED"), 0);

    // ── Deleting ────────────────────────────────────────────────────────
    assert!(found(|f, e| unsafe { engram_graph_relationship_delete(s, wrote, f, e) }).expect("delete"));
    assert!(!found(|f, e| unsafe { engram_graph_relationship_delete(s, wrote, f, e) }).expect("already gone"));
    let attached = found(|f, e| unsafe { engram_graph_node_delete(s, ada, 0, f, e) }).expect_err("it has a relationship");
    assert_eq!(attached.code, code(ErrorCode::ConstraintViolation));
    assert!(found(|f, e| unsafe { engram_graph_node_delete(s, ada, 1, f, e) }).expect("detached"));
    assert_eq!(count_relationships(s, ""), 0);
    assert!(found(|f, e| unsafe { engram_graph_node_delete(s, odd, 0, f, e) }).expect("delete"));
    assert!(!found(|f, e| unsafe { engram_graph_node_delete(s, odd, 0, f, e) }).expect("already gone"));
    let refused = found(|f, e| unsafe { engram_graph_node_delete(s, charles, 2, f, e) }).expect_err("2 is no boolean");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    assert_eq!(count_nodes(s, "Person"), 1);

    assert_eq!(close_session(s), 0);
    assert_eq!(close_session(check), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
