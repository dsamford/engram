//! A statement that names a parameter its client did not send is refused
//! before any of it runs (ledger L-2288).
//!
//! The evaluator raises a missing parameter where it evaluates one and
//! nowhere else. So a statement sent without a parameter it names was
//! answered whenever no row reached the parameter: `MATCH (n:L) WHERE n.x =
//! $missing RETURN count(n)` answered 0 over a label with no member, `RETURN
//! CASE WHEN false THEN $missing ELSE 1 END` answered 1, and a write whose
//! missing parameter stood behind a filter no row passed wrote what stood
//! before it. A client that forgot a parameter was told nothing.
//!
//! Neo4j 5.26.27 refuses each of the seven statements below with
//! `Neo.ClientError.Statement.ParameterMissing`, "Expected parameter(s):
//! missing"; names every missing parameter once, in the order the statement
//! first names them (`RETURN $b AS x, $a AS y, $b AS z`: "b, a"; with `a`
//! sent: "b"); refuses a PROFILE the same; and answers an EXPLAIN with its
//! plan (the library session's measurements, 2026-11-12, read-only,
//! constants only; the status from the driver's log of the FAILURE). A
//! session does now: by the statement's text, after its syntax and its
//! authorization and before anything of it runs.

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

const PARAMETER_MISSING: &str = "Neo.ClientError.Statement.ParameterMissing";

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

fn map(of: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(of.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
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
        let r = replies(&s.feed(&msg(tag, vec![map(&[])])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![map(&[])])).expect("feed"))
}

/// RUN `q` with `params` and PULL every record, pipelined as a driver
/// sends them: every reply.
fn run(s: &mut BoltServer, q: &str, params: &[(&str, Value)]) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), map(params), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

/// The rows of one RUN, each a list of its values.
fn rows(r: &[(u8, Vec<Pack>)], what: &str) -> Vec<Vec<Value>> {
    assert!(r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
    r.iter()
        .filter(|(t, _)| *t == RECORD)
        .map(|(_, f)| match f.first() {
            Some(Pack::Value(Value::List(row))) => row.to_vec(),
            other => panic!("{what}: a record that is no list: {other:?}"),
        })
        .collect()
}

/// The code and the message of the FAILURE among `r`.
fn failure(r: &[(u8, Vec<Pack>)], what: &str) -> (String, String) {
    let (_, fields) = r.iter().find(|(t, _)| *t == FAILURE).unwrap_or_else(|| panic!("{what} was not refused: {r:?}"));
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("{what}: a FAILURE carries a metadata map");
    };
    let at = |k: &str| match m.get(k) {
        Some(Value::Str(s)) => s.clone(),
        other => panic!("{what}: {k} is {other:?}"),
    };
    assert_eq!(at("neo4j_code"), at("code"), "{what}: one code under both names");
    (at("code"), at("message"))
}

/// Refused for `names`, and the session goes on once it is RESET.
fn refused_for(s: &mut BoltServer, q: &str, params: &[(&str, Value)], names: &str) {
    let r = run(s, q, params);
    let (code, message) = failure(&r, q);
    assert_eq!(code, PARAMETER_MISSING, "`{q}`: {message}");
    assert_eq!(message, format!("Expected parameter(s): {names}"), "`{q}`");
    assert!(!r.iter().any(|(t, _)| *t == RECORD), "`{q}`: a record was sent before the refusal: {r:?}");
    assert_eq!(ctl(s, RESET)[0].0, SUCCESS, "`{q}`: the session goes on");
}

fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = session(&g);
    rows(
        &run(&mut s, "UNWIND range(1, 5) AS i CREATE (:Job {k: i, status: 'done', x: i})", &[]),
        "the estate",
    );
    g
}

/// The seven statements measured on Neo4j, each naming `$missing` where no
/// run evaluates it but the first.
const MEASURED: [&str; 7] = [
    "RETURN $missing AS v",
    "MATCH (n:NoSuchLabelAtAll) WHERE n.x = $missing RETURN count(n) AS c",
    "MATCH (n:Job) WHERE n.status = 'no-such-status' AND n.x = $missing RETURN count(n) AS c",
    "MATCH (n:Job) WHERE n.x = $missing AND n.status = 'no-such-status' RETURN count(n) AS c",
    "MATCH (n:Job {status: 'no-such-status'}) RETURN n.x = $missing AS v",
    "UNWIND [] AS i RETURN $missing AS v",
    "RETURN CASE WHEN false THEN $missing ELSE 1 END AS v",
];

/// EACH OF THE SEVEN IS REFUSED, AS NEO4J REFUSES IT, and answers once the
/// parameter is sent. FAILING FIRST: without the check six of them answer
/// (a count of 0, no row, or 1), and the first is refused by the evaluator
/// with another status.
#[test]
fn a_parameter_the_statement_names_and_was_not_sent_is_refused_wherever_it_stands() {
    let g = graph();
    let mut s = session(&g);
    for q in MEASURED {
        refused_for(&mut s, q, &[], "missing");
        // Another parameter sent in its place is not the one it names.
        refused_for(&mut s, q, &[("other", Value::Int(1))], "missing");
    }
    let sent = [("missing", Value::Int(3))];
    let answers: [Vec<Vec<Value>>; 7] = [
        vec![vec![Value::Int(3)]],
        vec![vec![Value::Int(0)]],
        vec![vec![Value::Int(0)]],
        vec![vec![Value::Int(0)]],
        vec![],
        vec![],
        vec![vec![Value::Int(1)]],
    ];
    for (q, want) in MEASURED.into_iter().zip(answers) {
        assert_eq!(rows(&run(&mut s, q, &sent), q), want, "`{q}`");
    }
}

/// NOTHING OF A REFUSED STATEMENT RUNS: a write whose missing parameter
/// stands behind a filter no row passes wrote what stood before the filter.
/// Refused, it writes nothing, in a transaction of its own and in the
/// client's.
#[test]
fn a_write_that_names_a_parameter_it_was_not_sent_writes_nothing() {
    let g = graph();
    let mut s = session(&g);
    let write = "CREATE (:Made {v: 1}) WITH 1 AS one WHERE false RETURN $missing AS v";
    let made = "MATCH (m:Made) RETURN count(m) AS n";
    refused_for(&mut s, write, &[], "missing");
    assert_eq!(rows(&run(&mut s, made, &[]), made), [[Value::Int(0)]], "the refused statement wrote");

    // In the client's transaction the statement is refused the same, and
    // what the transaction wrote before it is the client's to roll back or
    // not: here it is RESET, which rolls it back.
    assert_eq!(ctl(&mut s, BEGIN)[0].0, SUCCESS);
    rows(&run(&mut s, "CREATE (:Made {v: 0})", &[]), "the transaction's own write");
    refused_for(&mut s, write, &[], "missing");
    assert_eq!(rows(&run(&mut s, made, &[]), made), [[Value::Int(0)]], "a write of a refused transaction stands");

    // Sent its parameter, the same statement writes, and answers no row.
    assert_eq!(ctl(&mut s, BEGIN)[0].0, SUCCESS);
    assert_eq!(rows(&run(&mut s, write, &[("missing", Value::Null)]), write), Vec::<Vec<Value>>::new());
    assert_eq!(ctl(&mut s, COMMIT)[0].0, SUCCESS);
    assert_eq!(rows(&run(&mut s, made, &[]), made), [[Value::Int(1)]]);
}

/// THE REFUSAL NAMES EVERY PARAMETER THAT IS MISSING, each once, in the
/// order the statement first names them, and none that was sent. A
/// parameter sent as null is sent; one sent and not named is no fault.
#[test]
fn the_refusal_names_each_missing_parameter_once_and_none_that_was_sent() {
    let g = graph();
    let mut s = session(&g);
    let q = "RETURN $b AS x, $a AS y, $b AS z, $c AS w";
    refused_for(&mut s, q, &[], "b, a, c");
    refused_for(&mut s, q, &[("a", Value::Int(1))], "b, c");
    refused_for(&mut s, q, &[("a", Value::Int(1)), ("b", Value::Null)], "c");
    let all = [("a", Value::Int(1)), ("b", Value::Null), ("c", Value::Int(3)), ("unused", Value::Int(9))];
    assert_eq!(
        rows(&run(&mut s, q, &all), q),
        [[Value::Null, Value::Int(1), Value::Null, Value::Int(3)]],
        "sent as null is sent, and a parameter no statement names is no fault"
    );
    // A name is the whole of it: `$a` sent is not `$ab` or `$A`.
    refused_for(&mut s, "RETURN $ab AS x, $A AS y, $a AS z", &[("a", Value::Int(1))], "ab, A");
}

/// WHAT IS NOT A PARAMETER IS NOT ASKED FOR: a `$name` inside a string, a
/// comment or a backtick identifier is text, as the statement's own tokens
/// have it.
#[test]
fn a_dollar_name_in_a_string_a_comment_or_an_identifier_is_no_parameter() {
    let g = graph();
    let mut s = session(&g);
    let q = "RETURN '$in_a_string' AS s, \"$in_another\" AS t, 'it\\'s $escaped' AS u // $in_a_comment\n /* $in_a_block */";
    assert_eq!(
        rows(&run(&mut s, q, &[]), q),
        [[Value::Str("$in_a_string".into()), Value::Str("$in_another".into()), Value::Str("it's $escaped".into())]]
    );
    let q = "RETURN 1 AS `$a_column`";
    assert_eq!(rows(&run(&mut s, q, &[]), q), [[Value::Int(1)]]);
    // And beside them a parameter is still one.
    refused_for(&mut s, "RETURN '$text' AS s, $real AS r // $comment", &[], "real");
    // A statement of no parameter at all, with parameters sent or not.
    assert_eq!(rows(&run(&mut s, "RETURN 1 AS one", &[("extra", Value::Int(1))]), "no parameter"), [[Value::Int(1)]]);
}

/// A STATEMENT THAT DOES NOT PARSE IS REFUSED FOR ITS SYNTAX, whatever it
/// names: the syntax is read first.
#[test]
fn a_statement_that_does_not_parse_is_refused_for_its_syntax_first() {
    let g = graph();
    let mut s = session(&g);
    let r = run(&mut s, "MATCH (n RETURN $missing", &[]);
    let (code, _) = failure(&r, "a syntax error");
    assert_eq!(code, "Neo.ClientError.Statement.SyntaxError");
    assert_eq!(ctl(&mut s, RESET)[0].0, SUCCESS);
}

/// PROFILE RUNS ITS STATEMENT, AND IS REFUSED AS IT IS; EXPLAIN RUNS
/// NOTHING, AND IS DESCRIBED WITHOUT ITS PARAMETERS.
#[test]
fn a_profile_is_refused_as_its_statement_is_and_an_explain_is_described() {
    let g = graph();
    let mut s = session(&g);
    refused_for(&mut s, "PROFILE MATCH (n:Job) WHERE n.x = $missing RETURN count(n) AS c", &[], "missing");
    let r = run(&mut s, "EXPLAIN MATCH (n:Job) WHERE n.x = $missing RETURN count(n) AS c", &[]);
    assert!(r.iter().all(|(t, _)| *t == SUCCESS), "an EXPLAIN without its parameters: {r:?}");
}
