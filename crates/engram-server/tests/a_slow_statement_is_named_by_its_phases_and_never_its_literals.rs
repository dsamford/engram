//! Where a statement's time goes (ledger L-2189).
//!
//! A loaded server's dual-write follower measured engram's writes at a p99 of
//! 8.6 s and nothing in the server could say which part of a statement took
//! it. Every statement is now timed in seven phases by whether it reads or
//! writes, the counters are on the metrics, and a statement whose total
//! reaches `[diagnostics] slow_statement_ms` is named on one line by its
//! phases and its shape — never its literals.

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

/// The log sink and the slow line's once-a-second rate are the process's:
/// the tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Every line written while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A server, stopped when it is dropped: authentication off and the
/// harness's TLS, as a deployment's, with `slow_statement_ms` as given.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn with_slow_statement_ms(ms: u64) -> Served {
        let text = format!("{}\n[diagnostics]\nslow_statement_ms = {ms}\n", pki().unauthenticated_config());
        let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            workers: 2,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (Store::new(), Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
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

/// A write whose literal must never reach the log, slow enough to pass a
/// threshold of a millisecond on any machine.
const SLOW_WRITE: &str = "UNWIND range(1, 20000) AS i CREATE (:Slow {secret: 'swordfish-4711', i: i})";

/// A STATEMENT PAST THE THRESHOLD IS NAMED ON ONE LINE: its total, every
/// phase, its commit's attempts, whether it wrote, its realm and namespace,
/// and its shape and digest — the literal it carried replaced. And the
/// counters move for the kind it was: a write, then a read.
#[test]
fn a_slow_statement_is_named_by_its_phases_its_kind_and_its_shape() {
    let _serial = serial();
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let server = Served::with_slow_statement_ms(1);
    let writes = metric("engram_statements_timed_total{kind=\"write\"}");
    let reads = metric("engram_statements_timed_total{kind=\"read\"}");
    let commits = metric("engram_statement_phase_micros_total{kind=\"write\",phase=\"commit\"}");
    // Past the once-a-second rate of any line before this test's.
    std::thread::sleep(Duration::from_millis(1_100));
    let mut c = server.connect();
    c.run(SLOW_WRITE).expect("the write");
    c.run("MATCH (n:Slow) RETURN count(n)").expect("the read");
    drop(c);
    drop(server);
    engram_observe::log::set_sink(was);
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let slow: Vec<&String> = lines.iter().filter(|l| l.contains("slow statement")).collect();
    let line = slow
        .iter()
        .find(|l| l.contains("UNWIND"))
        .unwrap_or_else(|| panic!("the write was not named on a slow line: {slow:#?}"));
    for part in [
        "ms: queue ",
        " ms, behind its session ",
        " ms, parse ",
        " ms, execute ",
        " ms, commit ",
        "attempt(s)",
        "durable ",
        "write in realm 1 namespace 1; ended: answered",
        "CREATE (:Slow",
    ] {
        assert!(line.contains(part), "the slow line lacks {part:?}: {line}");
    }
    assert!(
        !lines.iter().any(|l| l.contains("swordfish-4711")),
        "a statement's literal reached the log: {line}"
    );
    assert!(metric("engram_statements_timed_total{kind=\"write\"}") > writes, "the write was not timed as a write");
    assert!(metric("engram_statements_timed_total{kind=\"read\"}") > reads, "the read was not timed as a read");
    assert!(
        metric("engram_statement_phase_micros_total{kind=\"write\",phase=\"commit\"}") > commits,
        "the write's commit was not timed"
    );
    assert!(metric("engram_statements_slow_total{kind=\"write\"}") >= 1);
}

/// WHAT A SLOW STATEMENT BUILT IS ON ITS LINE (ledger L-2710): the first seek
/// of a property no index declares waits for the index, and its line says so
/// with the time, after how it ended and before its shape. A statement that
/// built nothing has a line as it was.
#[test]
fn a_slow_statements_line_says_what_it_built_or_waited_for() {
    let _serial = serial();
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let server = Served::with_slow_statement_ms(1);
    let mut c = server.connect();
    c.run(SLOW_WRITE).expect("the write");
    // Past the once-a-second rate of the lines before.
    std::thread::sleep(Duration::from_millis(1_100));
    c.run("MATCH (n:Slow {i: 77}) RETURN n.i").expect("the seek");
    std::thread::sleep(Duration::from_millis(1_100));
    c.run("UNWIND range(1, 200000) AS i RETURN sum(i)").expect("a statement that reads nothing");
    drop(c);
    drop(server);
    engram_observe::log::set_sink(was);
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let of = |what: &str| -> String {
        lines
            .iter()
            .find(|l| l.contains("slow statement") && l.contains(what))
            .unwrap_or_else(|| panic!("no slow line of {what:?}: {lines:#?}"))
            .clone()
    };
    let seek = of("MATCH (n:Slow");
    let part = "; built or waited for undeclared range index ";
    let (Some(ended), Some(built), Some(shape)) = (seek.find("; ended: answered"), seek.find(part), seek.find(": MATCH")) else {
        panic!("the seek's line does not say what it built: {seek}");
    };
    assert!(ended < built && built < shape, "the part is not between how it ended and its shape: {seek}");
    let ms: u64 = seek[built + part.len()..].split(' ').next().and_then(|n| n.parse().ok()).expect("its time");
    assert!(ms >= 1, "{seek}");
    assert!(!of("sum(").contains("built or waited"), "a statement that built nothing says it did: {}", of("sum("));
}

/// `slow_statement_ms = 0` names no statement, and every statement is still
/// timed.
#[test]
fn a_threshold_of_zero_names_no_statement_and_still_times_them() {
    let _serial = serial();
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let server = Served::with_slow_statement_ms(0);
    let writes = metric("engram_statements_timed_total{kind=\"write\"}");
    std::thread::sleep(Duration::from_millis(1_100));
    let mut c = server.connect();
    c.run(SLOW_WRITE).expect("the write");
    drop(c);
    drop(server);
    engram_observe::log::set_sink(was);
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        !lines.iter().any(|l| l.contains("slow statement")),
        "a statement was named with slow_statement_ms = 0"
    );
    assert!(metric("engram_statements_timed_total{kind=\"write\"}") > writes, "the write was not timed");
}
