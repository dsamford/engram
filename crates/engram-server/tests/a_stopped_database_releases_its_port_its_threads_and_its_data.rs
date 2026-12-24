#![allow(clippy::disallowed_methods)]
//! A database that is closed is CLOSED: its port is free, none of its
//! threads is left, and the same data directory opens again in the same
//! process and holds what was written.
//!
//! # What this guards
//!
//! The server was written to run until its process ended. `run_server*`
//! never returned, every thread was detached, and the only stop was a
//! signal handler that called `process::exit`. An application that embeds
//! the database cannot live with any of that: it has to close a database,
//! release its directory, and carry on — or open it again.
//!
//! [`engram_server::host::Host`] is the same boot held as a value. These
//! tests are what "it can be stopped" has to mean before anything is built
//! on it:
//!
//! * the listener's port is released (a second bind of the same port works);
//! * every thread the database started has been joined — the report names
//!   any that has not, and here none may be;
//! * a statement acknowledged before the close is there after a reopen of
//!   the same directory, in the same process;
//! * a connection attempt after the close is refused, never hung.
//!
//! The database serves TLS, as a deployment does, so its certificate
//! reloader is among the threads the close must join.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Client, nothing_listens_at, pki};

/// A directory of this test's own, removed when it drops.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-host-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config() -> ServerConfig {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    ServerConfig {
        workers: 2,
        security: Some(Arc::new(sec)),
        // The test's own readers must not wait out an idle timeout.
        read_timeout: None,
        ..ServerConfig::default()
    }
}

/// A driver's opening: the magic and its four version proposals, Bolt 5.4
/// first.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn options() -> HostOptions {
    HostOptions {
        // A quiet connection is noticed within this of a stop.
        stop_poll: Duration::from_millis(25),
        ..HostOptions::default()
    }
}

fn in_memory() -> Host {
    Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        config(),
        options(),
    )
    .expect("the host boots")
}

fn serve(host: &Host) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let served = host.serve(listener).expect("serve");
    assert!(served.tls(), "the listener serves TLS");
    served.local_addr()
}

fn count(client: &mut Client, cypher: &str) -> i64 {
    // The client hands back each record's first field as it decoded it: the
    // record's own list of values.
    match client.query(cypher).expect("the query runs").first() {
        Some(Value::Int(n)) => *n,
        Some(Value::List(row)) => match row.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("expected one integer, got {other:?}"),
        },
        other => panic!("expected one integer, got {other:?}"),
    }
}

#[test]
fn a_shutdown_releases_the_port_and_joins_every_thread() {
    let host = in_memory();
    let addr = serve(&host);
    {
        let mut c = engram_test_tls::connect(addr).expect("connect");
        c.run("CREATE (:Person {name: 'Ada'})").expect("create");
        assert_eq!(count(&mut c, "MATCH (p:Person) RETURN count(p)"), 1);
    }
    let report = host.shutdown(Duration::from_secs(10));
    assert!(
        report.complete(),
        "every thread is joined and the WAL is synced: {report:?}"
    );
    assert_eq!(
        host.control().thread_names(),
        Vec::<String>::new(),
        "no thread the database started is left"
    );
    // The port is free: the same address binds again, at once.
    let again = TcpListener::bind(addr);
    assert!(
        again.is_ok(),
        "the listener's port is released by the stop: {again:?}"
    );
}

#[test]
fn a_connection_after_the_close_is_refused_not_hung() {
    let host = in_memory();
    let addr = serve(&host);
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.complete(), "{report:?}");
    assert!(nothing_listens_at(addr, Duration::from_millis(500)), "nothing listens after the close");
    assert!(
        host.connect().is_err(),
        "and an in-process connection is refused"
    );
}

#[test]
fn a_client_connected_at_the_close_is_disconnected_and_does_not_hold_it_up() {
    let host = in_memory();
    let addr = serve(&host);
    // A client that connects, logs on, and then says nothing: its reader is
    // blocked in `read` when the stop comes.
    let mut idle = engram_test_tls::connect(addr).expect("connect");
    assert_eq!(count(&mut idle, "RETURN 1"), 1);
    let started = std::time::Instant::now();
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.complete(), "{report:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a quiet client does not hold the stop for its grace period: {:?}",
        started.elapsed()
    );
    assert!(
        idle.query("RETURN 1").is_err(),
        "the client finds its connection closed"
    );
}

#[test]
fn the_same_directory_opens_again_in_the_same_process_and_holds_what_was_written() {
    let dir = TmpDir::new("reopen");
    let wal = dir.0.join("engram.wal");
    let open = |wal: PathBuf| {
        Host::start(
            move || {
                (
                    Store::open_wal(&wal).expect("the WAL opens"),
                    Realm(1),
                    Namespace(1),
                )
            },
            config(),
            options(),
        )
        .expect("the host boots")
    };

    let first = open(wal.clone());
    let addr = serve(&first);
    {
        let mut c = engram_test_tls::connect(addr).expect("connect");
        for i in 0..25 {
            c.run(&format!("CREATE (:Entry {{n: {i}}})"))
                .expect("create");
        }
        assert_eq!(count(&mut c, "MATCH (e:Entry) RETURN count(e)"), 25);
    }
    assert!(first.shutdown(Duration::from_secs(10)).complete());
    drop(first);

    // The same process, the same file: nothing of the first database is
    // still holding it, and everything acknowledged is there.
    let second = open(wal);
    let addr = serve(&second);
    {
        let mut c = engram_test_tls::connect(addr).expect("connect to the reopened database");
        assert_eq!(
            count(&mut c, "MATCH (e:Entry) RETURN count(e)"),
            25,
            "every acknowledged write survived the close and the reopen"
        );
        c.run("CREATE (:Entry {n: 25})")
            .expect("it still takes writes");
    }
    assert!(second.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn one_listeners_stop_leaves_the_database_and_its_other_listener_serving() {
    let host = in_memory();
    let a = host
        .serve(TcpListener::bind("127.0.0.1:0").expect("bind"))
        .expect("serve");
    let b = host
        .serve(TcpListener::bind("127.0.0.1:0").expect("bind"))
        .expect("serve");
    let mut on_b = engram_test_tls::connect(b.local_addr()).expect("connect to b");
    on_b.run("CREATE (:Kept)").expect("create");

    assert!(
        a.shutdown(Duration::from_secs(5)),
        "the first listener stops"
    );
    assert!(!a.accepting());
    assert!(nothing_listens_at(a.local_addr(), Duration::from_millis(500)), "its port is released");
    assert!(b.accepting(), "the other listener is untouched");
    assert_eq!(
        count(&mut on_b, "MATCH (k:Kept) RETURN count(k)"),
        1,
        "and a connection on it goes on being served"
    );
    let mut fresh = engram_test_tls::connect(b.local_addr()).expect("a new connection to b");
    assert_eq!(count(&mut fresh, "MATCH (k:Kept) RETURN count(k)"), 1);
    drop((on_b, fresh));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A close of a host that served no socket is not held up by a thread that
/// waits for work of its own: it is over well inside the poll a reader
/// blocked on a quiet socket looks for a stop by. The thread that answers
/// the connections the accept loop refuses waited on a condition of its
/// own, which a stop did not wake, so every close waited out that poll for
/// it, a host with no listener too: half a second under the default, and
/// here, with the poll at a minute, more than the close's whole grace
/// (ledger L-1672). The host is used in-process first, as an embedding uses
/// one, which also lets the threads its boot started reach their waits.
#[test]
fn a_close_of_a_host_that_served_no_socket_does_not_wait_out_a_quiet_sockets_poll() {
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        config(),
        HostOptions {
            stop_poll: Duration::from_secs(60),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    {
        let c = host.connect().expect("an in-process connection");
        c.send(DRIVER_HANDSHAKE.to_vec()).expect("the Bolt handshake");
        let version = c.recv_timeout(Duration::from_secs(10)).expect("the Bolt version");
        assert_eq!(version.len(), 4, "the Bolt version");
    }
    let started = std::time::Instant::now();
    let report = host.shutdown(Duration::from_secs(10));
    let took = started.elapsed();
    assert!(report.complete(), "a thread outlived the close: {report:?}");
    assert!(
        took < Duration::from_secs(5),
        "the close took {took:?} with nothing served: it waited for a thread's poll, not for its work"
    );
}

#[test]
fn a_second_shutdown_answers_as_the_first_did() {
    let host = in_memory();
    let first = host.shutdown(Duration::from_secs(10));
    let second = host.shutdown(Duration::from_secs(10));
    assert!(first.complete());
    assert_eq!(first, second);
}

/// A database stopped and still held has closed its segment files. An
/// embedder that drives a `Host` and keeps it after its shutdown — to read
/// its report, or because a handle outlived the close — held every paged
/// segment's file open until the `Host` was dropped, and on Windows the
/// directory could not be moved or deleted meanwhile (ledger L-1577). The
/// library's close let go of them (the follow-up L-1310); the stop does.
#[test]
fn a_stopped_database_still_held_has_let_go_of_its_segment_files() {
    let dir = TmpDir::new("held-after-stop");
    let files = dir.0.join("paged");
    std::fs::create_dir_all(&files).expect("dir");
    let store = Store::new();
    {
        let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
        for i in 0..50 {
            let props = [("n".to_string(), Value::Int(i))].into_iter().collect();
            g.create_node(&["Entry".to_string()], &props).expect("a node");
        }
    }
    store.into_paged(&files, 64 << 10).expect("the store's rows written to segment files");
    assert!(store.segment_count() > 0, "the fixture: the store is read from segment files");
    let host = Host::start(move || (store, Realm(1), Namespace(1)), config(), options()).expect("the host boots");
    let addr = serve(&host);
    {
        let mut c = engram_test_tls::connect(addr).expect("connect");
        assert_eq!(count(&mut c, "MATCH (e:Entry) RETURN count(e)"), 50);
    }
    assert!(host.shutdown(Duration::from_secs(10)).complete());
    // Held, and stopped: nothing of its files is open.
    let moved = dir.0.join("moved");
    let renamed = std::fs::rename(&files, &moved);
    assert!(renamed.is_ok(), "a stopped database still held kept its directory's files open: {renamed:?}");
    assert_eq!(
        host.store().let_go_of_files(),
        0,
        "a stopped database still held kept segment files open"
    );
}
