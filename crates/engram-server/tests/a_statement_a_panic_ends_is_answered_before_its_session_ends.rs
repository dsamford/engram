#![allow(clippy::disallowed_methods)]
//! A statement that ends in a panic is answered a FAILURE before its
//! session ends (ledger L-2268).
//!
//! The worker caught a statement's panic and dropped its session, and the
//! client was told nothing: its connection closed. A driver's managed
//! transaction reads a lost connection as a reason to run the work again,
//! so a statement that panics by what it reads was run again on every
//! retry, and one whose write had been published before the panic could be
//! applied twice. The client is now answered `Neo.DatabaseError.General.
//! UnknownError`, which no driver runs again, with a message that names
//! nothing of the panic; the session ends once that answer is on its way,
//! what it had open is rolled back, and the server goes on serving.
//!
//! The panic is made at a seam a MERGE reaches between its match and its
//! create (`Graph::set_merge_race_hook_for_test`), on the worker's thread,
//! inside the statement. The server is configured as production is: TLS,
//! no development profile.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::CONNECTION_PANICS;
use engram_server::host::{Connection, Host, HostOptions, Refused};
use engram_store::Store;
use engram_test_tls::pki;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// What the test's panic says: on the server's standard error, and in no
/// answer.
const PANIC_TEXT: &str = "a panic the test made between a MERGE's match and its create";
const CODE: &str = "Neo.DatabaseError.General.UnknownError";

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// RUN `query` and PULL everything, as one send.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// Whether `reply` begins with a FAILURE message.
fn is_failure(reply: &[u8]) -> bool {
    reply.len() > 4 && reply[2..4] == [0xB1, 0x7F]
}

/// Whether `reply` holds a RECORD of the one small integer `n`.
fn record_of(reply: &[u8], n: u8) -> bool {
    reply.windows(4).any(|w| w == [0xB1, 0x71, 0x91, n])
}

/// A connection logged on, as a driver's is.
fn open(host: &Host) -> Connection {
    let c = host.connect().expect("an in-process connection");
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("a-panic-is-answered-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        c.send(bytes).expect("sent");
        assert!(!c.recv_timeout(Duration::from_secs(60)).expect("answered").is_empty());
    }
    c
}

fn ask(c: &Connection, bytes: Vec<u8>) -> Result<Vec<u8>, Refused> {
    c.send(bytes)?;
    c.recv_timeout(Duration::from_secs(60))
}

/// The next MERGE of `g`'s that finds nothing panics before it creates.
fn arm(g: &Graph) {
    g.set_merge_race_hook_for_test(Some(Arc::new(|_: &Graph| panic!("{PANIC_TEXT}"))));
}

/// The answer to a statement a panic ended: a FAILURE with the code no
/// driver retries, naming nothing of the panic; and then the session is
/// gone.
fn answered_and_ended(c: &Connection, reply: Result<Vec<u8>, Refused>, what: &str) {
    let reply = reply.unwrap_or_else(|e| {
        panic!("{what}: a statement a panic ended was answered nothing, and its connection closed: {e:?}")
    });
    assert!(is_failure(&reply), "{what}: the answer is a FAILURE: {reply:02x?}");
    assert!(holds(&reply, CODE), "{what}: it carries {CODE}");
    assert!(holds(&reply, "engram_server_connection_panics_total"), "{what}: it names the operator's counter");
    assert!(!holds(&reply, PANIC_TEXT), "{what}: the panic's own text reached the client");
    assert!(!holds(&reply, "panicked") && !holds(&reply, ".rs"), "{what}: internals reached the client");
    // Nothing more is answered on it.
    let after = c.recv_timeout(Duration::from_secs(30));
    assert!(matches!(after, Err(Refused::ConnectionClosed)), "{what}: the session ended: {after:?}");
    let again = ask(c, run("RETURN 1"));
    assert!(again.is_err(), "{what}: the ended session answered a later statement: {again:?}");
}

#[test]
fn a_statement_a_panic_ends_is_answered_a_failure_and_then_its_session_ends() {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        ..ServerConfig::default()
    };
    let store = Store::new();
    let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the server boots");
    let made = "MATCH (n:Made) RETURN count(n)";

    let c = open(&host);
    assert!(record_of(&ask(&c, run("CREATE (:Seed {k: 1}) RETURN 1")).expect("answered"), 1));
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    let panics = CONNECTION_PANICS.load(Relaxed);

    // A statement of its own transaction.
    arm(&g);
    let reply = ask(&c, run("MERGE (n:Made {k: 7}) RETURN n.k"));
    answered_and_ended(&c, reply, "an auto-commit MERGE");
    assert_eq!(CONNECTION_PANICS.load(Relaxed) - panics, 1, "the panic is counted, once");

    // The server serves on, on the same worker; the statement wrote nothing;
    // and the same statement, the seam spent, is answered.
    let d = open(&host);
    assert!(record_of(&ask(&d, run(made)).expect("answered"), 0), "the statement a panic ended wrote nothing");
    assert!(record_of(&ask(&d, run("MERGE (n:Made {k: 7}) RETURN n.k")).expect("answered"), 7));
    assert!(record_of(&ask(&d, run(made)).expect("answered"), 1));

    // Inside an explicit transaction that has written: answered the same,
    // and what the transaction wrote is rolled back with its session.
    assert!(!ask(&d, msg(0x11, vec![map(&[])])).expect("BEGIN answered").is_empty());
    assert!(record_of(&ask(&d, run("CREATE (n:Made {k: 9}) RETURN 1")).expect("answered"), 1));
    arm(&g);
    let reply = ask(&d, run("MERGE (n:Made {k: 8}) RETURN n.k"));
    answered_and_ended(&d, reply, "a MERGE in an explicit transaction");
    assert_eq!(CONNECTION_PANICS.load(Relaxed) - panics, 2);
    let e = open(&host);
    assert!(
        record_of(&ask(&e, run(made)).expect("answered"), 1),
        "the transaction a panic ended left a write behind, or lost the one committed before it"
    );

    drop((c, d, e, g));
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
}
