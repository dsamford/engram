//! A server that is stopped and continued keeps its connections, and the
//! statements running on them (ledger L-2241).
//!
//! A connection's reader waits in a socket read that has a timeout. On Linux
//! such a read answers `EINTR` when its process is stopped and continued,
//! with no signal handler anywhere (signal(7)): a debugger's stop does it,
//! and so does `SIGSTOP` followed by `SIGCONT`. The reader took every error
//! but its timeout for the peer's going, so a server that was stopped and
//! continued closed every connection it had and stopped every statement
//! running on them. Found by sampling a server's stacks under gdb: each
//! sample ended the client's statement.
//!
//! Here the server is this process's own, so the process stops itself: `kill`
//! is run as a child, which a stop of its parent does not stop, and which
//! sends the continue. The server serves TLS with authentication off, as
//! every server test's does.

#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

fn start() -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

fn connect(served: &Served) -> Client {
    for _ in 0..100 {
        if let Ok(c) = engram_test_tls::connect(served.addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

/// Stop this process, and continue it 300 ms later. The continue is sent
/// whatever became of the stop.
fn stop_and_continue() {
    let pid = std::process::id();
    let sent = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("kill -STOP {pid}; sleep 0.3; kill -CONT {pid}"))
        .status()
        .expect("sh runs kill");
    assert!(sent.success(), "the continue was not sent: {sent:?}");
}

fn one(v: i64) -> Vec<Value> {
    vec![Value::List(vec![Value::Int(v)].into())]
}

#[test]
fn a_server_stopped_and_continued_keeps_its_connections_and_their_statements() {
    let served = start();
    let mut quiet = connect(&served);
    assert_eq!(quiet.query("RETURN 1").expect("before the stop"), one(1));

    // A CONNECTION WAITING FOR ITS CLIENT, its reader in its read.
    std::thread::sleep(Duration::from_millis(100));
    stop_and_continue();
    assert_eq!(
        quiet
            .query("RETURN 2")
            .expect("a connection that was only waiting was closed by a stop and a continue of its server"),
        one(2)
    );

    // A STATEMENT RUNNING, its connection's reader in its read meanwhile.
    // Stopped twice while it runs; whenever the stops land, it is answered.
    let mut busy = connect(&served);
    let running = std::thread::spawn(move || {
        busy.query("UNWIND range(1, 400000) AS i WITH toString(i) AS s RETURN count(DISTINCT s)")
            .map(|rows| (rows, busy))
    });
    std::thread::sleep(Duration::from_millis(50));
    stop_and_continue();
    stop_and_continue();
    let (rows, mut busy) = running
        .join()
        .expect("the client's thread")
        .expect("a statement running across a stop and a continue of its server was stopped");
    assert_eq!(rows, one(400_000));
    assert_eq!(busy.query("RETURN 3").expect("its connection afterwards"), one(3));

    // And a connection made afterwards is served.
    let mut later = connect(&served);
    assert_eq!(later.query("RETURN 4").expect("a new connection"), one(4));
    drop((quiet, busy, later));
    drop(served);
}
