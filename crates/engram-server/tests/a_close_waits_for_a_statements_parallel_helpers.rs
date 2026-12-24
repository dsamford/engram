//! A close waits for a statement's parallel helpers as it waits for the
//! statement. The helpers run inside a scope of the statement's own thread,
//! which ends only once they have, and the close waits for that thread by
//! the name it registered when it started; a helper's own name enters into
//! none of it.
//!
//! One engine worker, a query width of four, and a statement whose morsels
//! run long on helpers. The close is asked while helpers are seen running:
//! it waits, the statement is answered in full, and no helper is left. A
//! helper is counted among the process's threads named as a statement
//! thread is (`engine-`, `lane-`, `standby-`), which an unnamed helper is,
//! taking its spawner's name, or named `helper`; less the statement threads
//! the database registered. On a platform with no `/proc` the helpers cannot
//! be seen, and the close is asked half-way through the statement instead.
//!
//! It prints `CLOSE-OUTCOME waited` or `CLOSE-OUTCOME did not wait`, with
//! the helpers seen running as the close was asked. This file is its own
//! binary, so the process-wide width it sets reaches no other test.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// The names a statement thread's name begins with, and a helper's.
const STATEMENT_NAMES: [&str; 3] = ["engine-", "lane-", "standby-"];
const HELPER_NAME: &str = "helper";

/// Every driving row expands to the hub and back out to every row: rows
/// squared, each reading two properties, split across the helpers. A `max`
/// folds where its rows are made, so no row is held.
const SPLIT: &str = "MATCH (a:P) WITH a ORDER BY a.i MATCH (a)-[:R]->(h)<-[:R]-(o) RETURN max(a.i - o.i)";

/// The most rows the statement is grown to.
const MOST_ROWS: i64 = 8_000;

/// The one integer `rows` holds: a record's first field, or the record.
fn the_integer(rows: &[Value]) -> Option<i64> {
    match rows.first()? {
        Value::Int(n) => Some(*n),
        Value::List(row) => match row.first()? {
            Value::Int(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// One engine worker and no standby worker, no row budget, authentication
/// off and the harness's TLS, as a deployment's; and the port it serves.
fn start() -> (Host, u16) {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        standby_workers: Some(0),
        row_budget: None,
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
    let _served = host.serve(listener).expect("serve");
    (host, port)
}

fn connect(port: u16) -> Client {
    engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect")
}

/// The helpers running now: the process's threads named as a statement
/// thread is, or `helper`, less the statement threads `host` registered.
/// `None` where the process's threads cannot be listed.
fn helpers(host: &Host) -> Option<usize> {
    let tasks = std::fs::read_dir("/proc/self/task").ok()?;
    let on_statements = tasks
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok())
        .filter(|name| {
            let name = name.trim_end();
            name == HELPER_NAME || STATEMENT_NAMES.iter().any(|p| name.starts_with(p))
        })
        .count();
    let registered = host
        .control()
        .thread_names()
        .iter()
        .filter(|name| STATEMENT_NAMES.iter().any(|p| name.starts_with(p)))
        .count();
    Some(on_statements.saturating_sub(registered))
}

/// Add rows `from` to `to`, each with its relationship to the hub.
fn add_rows(c: &mut Client, from: i64, to: i64) {
    c.run(&format!("MATCH (h:Item) UNWIND range({from}, {to}) AS i CREATE (:P {{i: i}})-[:R]->(h)"))
        .expect("the rows are written");
}

/// The statement, run on a connection of its own on a thread of the test's.
fn run_split(port: u16) -> std::thread::JoinHandle<std::io::Result<Vec<Value>>> {
    let mut c = connect(port);
    std::thread::spawn(move || c.query(SPLIT))
}

#[test]
fn a_close_asked_while_a_statements_helpers_run_waits_for_them() {
    engram_server::set_query_parallelism(4);
    let (host, port) = start();
    let mut c = connect(port);
    c.run("CREATE (:Item {k: 0})").expect("the hub");
    // Rows enough for the statement to run a second and a half alone, or
    // the most it is grown to.
    let mut m: i64 = 1_500;
    add_rows(&mut c, 1, m);
    let mut seen_alone = 0usize;
    let took = loop {
        let started = Instant::now();
        let runner = run_split(port);
        while !runner.is_finished() {
            seen_alone = seen_alone.max(helpers(&host).unwrap_or(0));
            std::thread::sleep(Duration::from_millis(2));
        }
        let rows = runner.join().expect("the statement's thread").expect("the statement");
        let took = started.elapsed();
        assert_eq!(the_integer(&rows), Some(m - 1), "the statement's answer over {m} rows: {rows:?}");
        if took >= Duration::from_millis(1_500) || m >= MOST_ROWS {
            break took;
        }
        // Rows grow the time as their square: aim a fifth past the mark, by
        // at least 500 rows, and never past the most.
        let grown = ((m as f64) * (1.5 / took.as_secs_f64().max(0.01)).sqrt() * 1.2) as i64;
        let next = (m + (grown - m).max(500)).min(MOST_ROWS);
        add_rows(&mut c, m + 1, next);
        m = next;
    };
    let observable = helpers(&host).is_some();
    assert!(
        !observable || seen_alone > 0,
        "the statement over {m} rows ran {took:?} and no helper was seen: it never ran in parallel, so this \
         test settles nothing"
    );

    // The statement again, and the close asked while its helpers run.
    let runner = run_split(port);
    let asked_after = Instant::now();
    let mut at_the_close = 0usize;
    while !runner.is_finished() {
        match helpers(&host) {
            Some(n) if n > 0 => {
                at_the_close = n;
                break;
            }
            None if asked_after.elapsed() >= took / 2 => break,
            _ => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    assert!(
        !runner.is_finished(),
        "the statement ended before the close was asked: no helper was seen running in {:?}",
        asked_after.elapsed()
    );
    let closing = Instant::now();
    let report = host.shutdown(Duration::from_secs(120));
    let closed_in = closing.elapsed();
    let answered = runner.join().expect("the statement's thread");
    let left = helpers(&host).unwrap_or(0);
    let in_full = answered.as_ref().is_ok_and(|rows| the_integer(rows) == Some(m - 1));
    let waited = in_full && report.complete() && left == 0;
    println!(
        "CLOSE-OUTCOME {}: helpers seen at the close {at_the_close} (observable: {observable}), rows {m}, the \
         statement alone {took:?}, the close took {closed_in:?}, the statement answered {}, report complete {}, \
         helpers left {left}",
        if waited { "waited" } else { "did not wait" },
        match &answered {
            Ok(_) if in_full => "in full".to_string(),
            Ok(rows) => format!("wrongly: {rows:?}"),
            Err(e) => format!("with an error: {e}"),
        },
        report.complete(),
    );
    assert!(waited, "the close did not wait for the statement's helpers: {report:?}");
}
