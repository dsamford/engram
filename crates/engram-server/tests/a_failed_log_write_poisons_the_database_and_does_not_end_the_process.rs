#![allow(clippy::disallowed_methods)]
//! When the write-ahead log refuses a write, a database whose policy is to
//! poison stops answering: every session is refused with the reason, the
//! process goes on, and a reopen of the directory holds exactly what was
//! acknowledged before the failure.
//!
//! # What this guards
//!
//! The server binary ends its process on a durability failure, which is
//! right for a process whose supervisor restarts it and fatal for a program
//! that embeds the database. An embedded database is POISONED instead.
//!
//! The failure this had before it was built on: a refused append is a panic
//! on the worker, which the worker catches as "this connection panicked",
//! drops the connection, and carries on. The log is fail-stop, so no later
//! write was ever acknowledged, but READS went on being answered from a
//! database that could no longer make anything durable, and nothing told
//! the program its database was dead. The worker now asks the store whether
//! the panic was the log, and poisons the database if it was.
//!
//! The failure is the real one: the store is told its durability is lost,
//! which latches the log exactly as a write the disk refused does, and the
//! next write statement meets it.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::control::FatalPolicy;
use engram_server::host::{Host, HostOptions, Refused};
use engram_store::Store;
use engram_test_tls::{Client, pki};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-poison-{tag}-{}-{}",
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

/// A database over the log at `wal`, with authentication off and the
/// harness's TLS, as a deployment's is configured.
fn open(wal: PathBuf, fatal: FatalPolicy) -> Host {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    Host::start(
        move || {
            (
                Store::open_wal(&wal).expect("the WAL opens"),
                Realm(1),
                Namespace(1),
            )
        },
        ServerConfig {
            workers: 2,
            security: Some(Arc::new(sec)),
            read_timeout: None,
            ..ServerConfig::default()
        },
        HostOptions {
            fatal,
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots")
}

/// `host` served on loopback, over TLS.
fn serve(host: &Host) -> SocketAddr {
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(served.tls(), "the listener serves TLS");
    served.local_addr()
}

fn count(client: &mut Client, cypher: &str) -> i64 {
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
fn a_write_the_log_refuses_poisons_the_database_and_a_reopen_holds_what_was_acknowledged() {
    let dir = TmpDir::new("write");
    let wal = dir.0.join("engram.wal");
    let host = open(wal.clone(), FatalPolicy::Poison);
    let addr = serve(&host);

    let mut writer = engram_test_tls::connect(addr).expect("connect");
    for i in 0..10 {
        writer
            .run(&format!("CREATE (:Kept {{n: {i}}})"))
            .expect("an acknowledged write");
    }
    let mut reader = engram_test_tls::connect(addr).expect("a second client");
    assert_eq!(count(&mut reader, "MATCH (k:Kept) RETURN count(k)"), 10);
    assert!(host.poisoned().is_none());

    // The disk goes. Nothing has noticed yet: the database is not poisoned
    // by the declaration, only by the write that meets it.
    assert!(
        host.store()
            .declare_durability_lost("injected: the volume is gone")
    );
    assert!(
        host.poisoned().is_none(),
        "poisoned by the failed write, not before it"
    );

    // The write that meets it is refused: its client is disconnected with
    // nothing acknowledged.
    assert!(
        writer.run("CREATE (:Lost {n: 1})").is_err(),
        "a write the log refused was acknowledged"
    );

    // The database is poisoned, with the reason, and this process is still
    // here to say so.
    let why = host
        .poisoned()
        .expect("the failed write poisoned the database");
    assert!(
        why.contains("the volume is gone"),
        "the reason is kept: {why}"
    );

    // READS are refused too: a database that can make nothing durable
    // vouches for nothing.
    assert!(
        reader.query("MATCH (k:Kept) RETURN count(k)").is_err(),
        "a poisoned database answered a read"
    );
    // New connections: over the wire, and in-process with the reason.
    if let Ok(mut c) = engram_test_tls::connect(addr) {
        assert!(
            c.query("RETURN 1").is_err(),
            "a poisoned database took a new client"
        );
    }
    match host.connect() {
        Err(Refused::Poisoned(why)) => assert!(why.contains("the volume is gone"), "{why}"),
        Err(other) => panic!("refused, but not as poisoned: {other:?}"),
        Ok(_) => panic!("a poisoned database opened a session"),
    }

    // It closes: every thread joins, though its closing sync is refused.
    let report = host.shutdown(Duration::from_secs(10));
    assert!(
        report.still_running.is_empty(),
        "left running: {:?}",
        report.still_running
    );
    assert!(!report.synced, "a failed log does not claim a closing sync");
    drop(host);

    // The reopen: everything acknowledged, and nothing that was not.
    let again = open(wal, FatalPolicy::Poison);
    let addr = serve(&again);
    let mut c = engram_test_tls::connect(addr).expect("connect to the reopened database");
    assert_eq!(count(&mut c, "MATCH (k:Kept) RETURN count(k)"), 10);
    assert_eq!(count(&mut c, "MATCH (l:Lost) RETURN count(l)"), 0);
    c.run("CREATE (:Kept {n: 10})")
        .expect("the reopened database takes writes");
    assert_eq!(count(&mut c, "MATCH (k:Kept) RETURN count(k)"), 11);
    drop(c);
    assert!(again.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn an_in_memory_store_has_no_log_to_lose() {
    // Nothing to refuse: the declaration says so, and the database goes on.
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig::default(),
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    assert!(!host.store().declare_durability_lost("nothing to lose"));
    assert!(host.store().durability_lost().is_none());
    assert!(host.poisoned().is_none());
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn a_poisoning_fails_the_log_whoever_poisons_and_the_close_vouches_for_nothing() {
    // The flusher poisons the database when a sync is refused, and a sync
    // is not a write: the log itself has not failed. Left like that, the
    // close would try the sync again, the disk might take it this time —
    // for pages the kernel dropped the first time — and the close would
    // report a clean sync over a database that had withheld its answers.
    // So the poisoning itself fails the log, and the close of a poisoned
    // database is never reported synced.
    let dir = TmpDir::new("hook");
    let host = open(dir.0.join("engram.wal"), FatalPolicy::Poison);
    assert!(host.store().durability_lost().is_none());

    // What the flusher does, and nothing else: no declaration first.
    host.control().fatal("the flusher's sync was refused");
    assert!(host.poisoned().is_some());
    assert_eq!(
        host.store().durability_lost().as_deref(),
        Some("the flusher's sync was refused"),
        "the database is poisoned and its log still takes a sync"
    );

    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "{:?}", report.still_running);
    assert!(!report.synced, "the close of a poisoned database reported a clean sync");
}

#[test]
fn a_closed_database_holds_nothing_that_can_write_its_log() {
    // A handle to a closed database can outlive the close, and the store
    // lives as long as the handle does. What it still held of the log would
    // be written when it dropped — into a directory another database may
    // have opened by then.
    let dir = TmpDir::new("abandon");
    let host = open(dir.0.join("engram.wal"), FatalPolicy::Poison);
    let store = host.store().clone();
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.complete(), "{report:?}");
    assert!(
        store.durability_lost().is_some(),
        "the close let go of the directory and its store still takes writes to the log"
    );
    drop(host);

    // The directory opens again while the old store is still alive.
    let again = open(dir.0.join("engram.wal"), FatalPolicy::Poison);
    drop(store);
    assert!(again.shutdown(Duration::from_secs(10)).complete());
}
