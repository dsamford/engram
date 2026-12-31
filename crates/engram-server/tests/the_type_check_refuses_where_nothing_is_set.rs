//! A server whose configuration says nothing of `[diagnostics] type_check`
//! refuses a statement whose types cannot fit, before anything of it runs.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::client::failure_code;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::{DiagnosticSettings, SecurityConfig, TypeCheckMode};
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

const SYNTAX_ERROR: &str = "Neo.ClientError.Statement.SyntaxError";

/// A server, stopped when it is dropped: authentication off and the harness's TLS, with `more` as the rest of its
/// configuration, which may be nothing.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn configured(more: &str) -> Served {
        let text = format!("{}\n{more}", pki().unauthenticated_config());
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

/// A configuration that says nothing of the check has it refuse, with a
/// `[diagnostics]` section or without one.
#[test]
fn with_nothing_set_it_is_refused() {
    for more in ["", "[diagnostics]\nslow_statement_ms = 1000\n"] {
        let server = Served::configured(more);
        let mut c = server.connect();
        match c.query(WRITES_AND_NEO4J_REFUSES) {
            Ok(rows) => panic!("the default lets it run, with {more:?}: {rows:?}"),
            Err(e) => {
                assert_eq!(failure_code(&e), Some(SYNTAX_ERROR), "with {more:?}: {e}");
                assert!(e.to_string().contains("Type mismatch at a slice bound"), "with {more:?}: {e}");
            }
        }
        assert_eq!(c.query(TASKS).expect("counted"), one(Value::Int(0)), "nothing of it ran");
    }
    // A server with no configuration file has the same default.
    assert_eq!(DiagnosticSettings::from_variables(|_| false).type_check, TypeCheckMode::Refuse);
}
