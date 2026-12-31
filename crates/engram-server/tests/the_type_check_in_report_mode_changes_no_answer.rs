//! `[diagnostics] type_check = "report"` (ledger L-2366) gives each statement the verdict Neo4j's compiler would give
//! it, counts and names in the log one it would refuse, and changes nothing a client sees: the statement answers what
//! it answers with the check off. The line names it by its digest, never by its text or a literal of it. A value other
//! than "off" or "report" refuses the configuration.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// Every line written while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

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

/// The counter `prefix` names, from the metrics as they read now.
fn metric(prefix: &str) -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no metric {prefix}"))
}

/// Neo4j refuses it before it runs (the Float is fixed by the statement, at a slice bound); engram answers it.
const NEO4J_REFUSES: &str = "WITH 1.7 AS x RETURN [7, 8, 9][x ..] AS r";
/// Neo4j compiles it.
const NEO4J_COMPILES: &str = "WITH 1 AS x RETURN [7, 8, 9][x ..] AS r";

#[test]
fn report_mode_counts_and_names_what_neo4j_refuses_and_answers_as_off_does() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let off = {
        let server = Served::with("off");
        let mut c = server.connect();
        (c.query(NEO4J_REFUSES).expect("answered with the check off"), c.query(NEO4J_COMPILES).expect("answered"))
    };
    let counted = metric("engram_bolt_type_check_would_refuse_total");
    let report = {
        let server = Served::with("report");
        let mut c = server.connect();
        let a = c.query(NEO4J_REFUSES).expect("answered in report mode");
        let b = c.query(NEO4J_COMPILES).expect("answered in report mode");
        // Run again: counted again, every execution.
        c.query(NEO4J_REFUSES).expect("answered in report mode, again");
        (a, b)
    };
    engram_observe::log::set_sink(was);
    assert_eq!(report, off, "report mode changed an answer");
    assert_eq!(metric("engram_bolt_type_check_would_refuse_total") - counted, 2, "each execution is counted once");
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let named: Vec<&String> = lines.iter().filter(|l| l.contains("type check (report)")).collect();
    assert_eq!(named.len(), 1, "the statement is named once a minute, not once an execution: {named:#?}");
    let line = named[0];
    assert!(line.contains("at a slice bound") && line.contains("FLOAT"), "the line names the site and type: {line}");
    assert!(!line.contains("1.7") && !line.contains("WITH"), "the line carries the statement's text: {line}");
}

#[test]
fn a_type_check_other_than_off_or_report_refuses_the_configuration() {
    for good in ["off", "report", "refuse"] {
        let text = format!("{}\n[diagnostics]\ntype_check = \"{good}\"\n", pki().unauthenticated_config());
        assert!(SecurityConfig::parse(&text).is_ok(), "type_check = {good:?} is taken");
    }
    for bad in ["enforce", "Report", "on", ""] {
        let text = format!("{}\n[diagnostics]\ntype_check = \"{bad}\"\n", pki().unauthenticated_config());
        let refused = SecurityConfig::parse(&text).err().unwrap_or_else(|| panic!("type_check = {bad:?} was taken"));
        assert!(format!("{refused:?}").contains("diagnostics.type_check is"), "refused for something else: {refused:?}");
    }
}
