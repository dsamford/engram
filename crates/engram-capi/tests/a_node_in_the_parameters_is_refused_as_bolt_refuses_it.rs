//! A node, a relationship or a path in a statement's parameters is refused —
//! with the status and the message a Bolt server answers the same parameters
//! with — and the statement is not run.
//!
//! # What this guards
//!
//! A node in a parameter is an entity whose id, labels and endpoints the
//! CALLER chose. Handed to the engine as an entity, nothing the engine did
//! bounds it: `endNode($r)` fetches whatever node the id names, past what
//! the session may read. Over Bolt the server refuses such a parameter at
//! the decoder, at any depth. An embedding that decoded parameters with a
//! more permissive decoder would be a way around authorization for exactly
//! the callers authorization exists for.
//!
//! "The same decoder" is the claim, so it is tested against the listener:
//! the same parameters are sent over a TLS session to it (through the test
//! harness, the database opened with the test authority's `[tls]`) and
//! through the C ABI, and the two refusals must be the same status and the
//! same words. The node used is a real one — its bytes are what the library
//! itself handed out a moment before, which is how a binding would come to
//! pass one back.
//!
//! The statement is a write, so "not run" can be seen.

#![allow(unsafe_code)]

mod common;

use std::sync::Arc;

use common::bolt::{Answer, Wire};
use common::*;
use engram_cypher::Value;

/// The bytes of a map of one entry: `key`, and a value already encoded.
fn map_of(key: &str, encoded: &[u8]) -> Vec<u8> {
    assert!(key.len() < 16);
    let mut out = vec![0xA1, 0x80 | key.len() as u8];
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(encoded);
    out
}

/// The one value a statement returns, as the bytes the library hands out.
fn encoded(session: u64, statement: &str, encoding: u32) -> Vec<u8> {
    let result = run(session, statement).expect("the statement runs");
    set_encoding(result, encoding).expect("an encoding");
    assert!(next_row(result).expect("a row"));
    let mut error = 0u64;
    // SAFETY: the out-pointers are `bytes_of`'s locals and `error`.
    let raw = bytes_of(|at, len| unsafe { engram_read_raw(result, at, len, &mut error) }).expect("a value");
    free_result(result);
    raw
}

#[test]
fn a_node_in_the_parameters_is_refused_as_bolt_refuses_it() {
    let db = open_memory_over_tls();
    let s = session(db).expect("a session");
    exec(s, "CREATE (:Person {name: 'Ada'})-[:KNOWS]->(:Person {name: 'Charles'})").expect("set up");
    let (server, address) = serve(db, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect("the database is served");
    let mut wire = Wire::connect(&address);

    let ada = Value::Node {
        id: 1,
        labels: vec!["Person".into()],
        props: [("name".to_string(), Value::Str("Ada".into()))].into_iter().collect(),
    };
    let knows = Value::Rel {
        id: 1,
        src: 1,
        dst: 2,
        rel_type: "KNOWS".into(),
        props: Default::default(),
    };
    let write = "CREATE (:Smuggled) RETURN $who";

    // (what it is, the statement that returns it, the same value for the
    // wire)
    let entities = [
        ("a node", "MATCH (n:Person {name: 'Ada'}) RETURN n", ada.clone()),
        ("a relationship", "MATCH ()-[r:KNOWS]->() RETURN r", knows),
        (
            "a node inside a list inside a map",
            "MATCH (n:Person {name: 'Ada'}) RETURN {deep: [1, n]}",
            Value::Map(
                [("deep".to_string(), Value::List(Arc::new(vec![Value::Int(1), ada])))]
                    .into_iter()
                    .collect(),
            ),
        ),
    ];
    for (what, returns_it, on_the_wire) in entities {
        // In both encodings: an entity is the same structure in each.
        for encoding in [ENGRAM_ENC_FULL, ENGRAM_ENC_COMPAT] {
            let params = map_of("who", &encoded(s, returns_it, encoding));
            let refused = run_with(s, write, &params, 0).expect_err(what);
            assert_eq!(refused.code, code(ErrorCode::Type), "{what}: {refused:?}");
            assert_eq!(refused.category, ENGRAM_CATEGORY_CLIENT);

            let Answer::Failure { status, message } = wire.run(
                write,
                Value::Map([("who".to_string(), on_the_wire.clone())].into_iter().collect()),
            ) else {
                panic!("the wire took {what} as a parameter");
            };
            assert_eq!(refused.neo4j, status, "{what}: the status a driver is sent");
            assert_eq!(refused.message, message, "{what}: the words a driver is sent");
            assert!(message.contains("cannot be passed as a parameter"), "{message}");
        }
    }

    // A path, in the full encoding, is a structure of Engram's own: it is no
    // parameter either, and is refused by the same rule.
    let path = encoded(s, "MATCH p = (:Person)-[:KNOWS]->(:Person) RETURN p", ENGRAM_ENC_FULL);
    assert_eq!(path[..2], [0xB1, 0xE0], "the full encoding's path structure");
    let refused = run_with(s, write, &map_of("who", &path), 0).expect_err("a path");
    assert_eq!(refused.code, code(ErrorCode::Type));
    assert_eq!(refused.neo4j, "Neo.ClientError.Statement.TypeError");

    // The typed operations take the same bytes through the same decoder.
    let node = encoded(s, "MATCH (n:Person {name: 'Ada'}) RETURN n", ENGRAM_ENC_FULL);
    let properties = map_of("friend", &node);
    let mut id = 0u64;
    // SAFETY: the properties are a live slice, and `id` is a local.
    let refused = checked(|e| unsafe {
        engram_graph_node_create(s, std::ptr::null(), 0, properties.as_ptr(), properties.len(), &mut id, e)
    })
    .expect_err("a node as a property");
    assert_eq!(refused.code, code(ErrorCode::Type));

    // Nothing ran: not one of the refused statements wrote its node.
    assert_eq!(count(s, "MATCH (x:Smuggled) RETURN count(x)"), 0, "a refused statement ran");
    assert_eq!(count(s, "MATCH (n) RETURN count(n)"), 2);

    // What IS a parameter still is: the entity's id, and its properties.
    let params = Writer::new();
    params.map(2).string("id").int(1).string("name").string("Ada");
    let found = rows(run_with(s, "MATCH (n) WHERE id(n) = $id AND n.name = $name RETURN n.name", &params.finish(), 0).expect("by id"));
    assert_eq!(found, vec![vec![Value::Str("Ada".into())]]);

    drop(wire);
    // SAFETY: the calls take a handle, and null where the header allows it.
    unsafe {
        checked(|e| engram_server_shutdown(server, 5_000, std::ptr::null_mut(), e)).expect("the listener stops");
        assert_eq!(engram_server_free(server), 0);
    }
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
