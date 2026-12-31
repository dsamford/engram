//! `[diagnostics] type_check = "refuse"`: a statement whose types Neo4j's
//! compiler would refuse is refused before anything of it runs, with the code
//! Neo4j gives a syntax error. One it would take, and one the check cannot
//! settle, answers as it does without the check.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::client::failure_code;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

const SYNTAX_ERROR: &str = "Neo.ClientError.Statement.SyntaxError";

/// A server, stopped when it is dropped: authentication off and the harness's TLS, with `type_check` as given.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn with(type_check: &str) -> Served {
        let text = format!("{}\n[diagnostics]\ntype_check = \"{type_check}\"\n", pki().unauthenticated_config());
        let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
        let cfg = ServerConfig { security: Some(Arc::new(sec)), workers: 2, ..ServerConfig::default() };
        let host = Host::start(
            move || (Store::new(), Realm(1), Namespace(1)),
            cfg,
            HostOptions { stop_poll: Duration::from_millis(25), ..HostOptions::default() },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }

    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// One record of one field.
fn one(v: Value) -> Vec<Value> {
    vec![Value::List(vec![v].into())]
}

/// Neo4j refuses it before it runs (a Float the statement fixes, at a slice bound). It would write first.
const WRITES_AND_NEO4J_REFUSES: &str = "CREATE (:Duty {k: 1}) WITH 1.7 AS x RETURN [7, 8, 9][x ..] AS r";
const TASKS: &str = "MATCH (t:Duty) RETURN count(t) AS n";

#[test]
fn a_statement_whose_types_cannot_fit_is_refused_and_runs_nothing() {
    let server = Served::with("refuse");
    let mut c = server.connect();
    // Twice: the second is answered from the verdict kept.
    for _ in 0..2 {
        match c.query(WRITES_AND_NEO4J_REFUSES) {
            Ok(rows) => panic!("a statement Neo4j refuses for its types ran: {rows:?}"),
            Err(e) => {
                assert_eq!(failure_code(&e), Some(SYNTAX_ERROR), "{e}");
                let said = e.to_string();
                assert!(said.contains("Type mismatch at a slice bound") && said.contains("FLOAT"), "{said}");
                assert!(!said.contains("1.7"), "the refusal carries a value: {said}");
            }
        }
    }
    assert_eq!(c.query(TASKS).expect("counted"), one(Value::Int(0)), "nothing of it ran");

    // A parameter is typed by its value: a String does not fit, an Integer
    // does, and a Float is never refused for its type.
    let from = |v: Value| BTreeMap::from([("p".to_string(), v)]);
    let text = "RETURN [7, 8, 9][$p ..] AS r";
    let refused = c.query_with(text, from(Value::Str("not-a-number".into()))).expect_err("a String is no slice bound");
    assert_eq!(failure_code(&refused), Some(SYNTAX_ERROR), "{refused}");
    assert!(refused.to_string().contains("Type mismatch"), "refused, and not for its type: {refused}");
    assert!(!refused.to_string().contains("not-a-number"), "the refusal carries a parameter's value: {refused}");
    let tail = one(Value::List(vec![Value::Int(8), Value::Int(9)].into()));
    assert_eq!(c.query_with(text, from(Value::Int(1))).expect("an Integer fits"), tail);
    assert_eq!(c.query_with(text, from(Value::Float(1.7))).expect("a Float passes"), tail);
    // A property's type is not known before it is read.
    c.query("CREATE (:Duty {k: 'a'})").expect("written");
    assert_eq!(c.query(TASKS).expect("counted"), one(Value::Int(1)));
    assert_eq!(c.query("MATCH (t:Duty) RETURN toUpper(t.k) AS r").expect("passes"), one(Value::Str("A".into())));
}

/// Switched off, the same statement runs.
#[test]
fn without_the_check_it_runs() {
    let server = Served::with("off");
    let mut c = server.connect();
    let tail = one(Value::List(vec![Value::Int(8), Value::Int(9)].into()));
    assert_eq!(c.query(WRITES_AND_NEO4J_REFUSES).expect("it runs"), tail);
    assert_eq!(c.query(TASKS).expect("counted"), one(Value::Int(1)));
}
