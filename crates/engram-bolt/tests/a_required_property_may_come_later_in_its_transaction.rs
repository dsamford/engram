//! Over Bolt: a statement of a transaction may leave a required property missing where a later one
//! gives it. The COMMIT of one that is still missing is refused with Neo4j's code for a broken
//! constraint, names the rule, and publishes nothing. A statement on its own is refused at its RUN.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const RESET: u8 = 0x0F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`, as (tag, fields).
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Pack>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, fields } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push((tag, fields));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"))
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn ok(r: &[(u8, Vec<Pack>)], what: &str) {
    assert!(r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
}

fn str_at<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// The first FAILURE in `r`: its code, its classification and its message.
fn failure(r: &[(u8, Vec<Pack>)], what: &str) -> (String, String, String) {
    let (_, fields) = r.iter().find(|(t, _)| *t == FAILURE).unwrap_or_else(|| panic!("{what} must fail: {r:?}"));
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a FAILURE carries a metadata map");
    };
    assert_eq!(str_at(m, "neo4j_code"), str_at(m, "code"), "one code under both names");
    let Some(Value::Map(diag)) = m.get("diagnostic_record") else {
        panic!("a 6.0 FAILURE carries a diagnostic record: {m:?}");
    };
    (
        str_at(m, "code").to_string(),
        str_at(diag, "_classification").to_string(),
        str_at(m, "message").to_string(),
    )
}

fn count(s: &mut BoltServer, q: &str) -> i64 {
    let r = run(s, q);
    let (_, fields) = r.iter().find(|(t, _)| *t == RECORD).unwrap_or_else(|| panic!("a record: {r:?}"));
    let Some(Pack::Value(Value::List(row))) = fields.first() else {
        panic!("a record row");
    };
    match row[0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

fn graph() -> Arc<Graph> {
    Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)))
}

const RULE: &str = "CREATE CONSTRAINT person_name FOR (n:Person) REQUIRE n.name IS NOT NULL";
const CODE: &str = "Neo.ClientError.Schema.ConstraintValidationFailed";
const PEOPLE: &str = "MATCH (n:Person) RETURN count(n)";

#[test]
fn a_required_property_given_by_a_later_statement_commits() {
    let mut s = session(&graph());
    ok(&run(&mut s, RULE), "the rule");
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(&run(&mut s, "CREATE (n:Person {k: 1})"), "a RUN that leaves the property missing");
    assert_eq!(count(&mut s, PEOPLE), 1, "the transaction sees what it made");
    ok(&run(&mut s, "MATCH (n:Person {k: 1}) SET n.name = 'Ada'"), "the RUN that gives it");
    ok(&ctl(&mut s, COMMIT), "the COMMIT");
    assert_eq!(count(&mut s, PEOPLE), 1);
}

#[test]
fn a_commit_that_leaves_a_required_property_missing_is_refused_whole() {
    let mut s = session(&graph());
    ok(&run(&mut s, RULE), "the rule");
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(&run(&mut s, "CREATE (:Other {k: 1})"), "a write that breaks nothing");
    ok(&run(&mut s, "CREATE (n:Person {k: 1})"), "a RUN that leaves the property missing");
    let (code, class, message) = failure(&ctl(&mut s, COMMIT), "the COMMIT");
    assert_eq!((code.as_str(), class.as_str()), (CODE, "CLIENT_ERROR"), "{message}");
    assert_eq!(
        message,
        "the transaction would break a constraint and nothing was published: constraint violation: \
         `Person`.`name` is required"
    );
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(count(&mut s, "MATCH (n) RETURN count(n)"), 0, "a refused COMMIT published something");
}

#[test]
fn a_statement_on_its_own_is_asked_at_its_end_and_refused_at_its_run() {
    let mut s = session(&graph());
    ok(&run(&mut s, RULE), "the rule");
    ok(&run(&mut s, "CREATE (n:Person) SET n.name = 'Ada' RETURN n.name"), "one that gives it");
    let r = run(&mut s, "CREATE (n:Person) RETURN 1");
    assert!(r.iter().all(|(t, _)| *t != RECORD), "rows of a statement that was refused: {r:?}");
    let (code, _, message) = failure(&r, "one that does not");
    assert_eq!(code, CODE, "{message}");
    assert!(message.ends_with("constraint violation: `Person`.`name` is required"), "{message}");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(count(&mut s, PEOPLE), 1);
}
