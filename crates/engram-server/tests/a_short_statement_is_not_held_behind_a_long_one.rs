//! One long statement does not hold every statement behind it (ledger L-2189
//! step 2).
//!
//! A statement holds its worker until it ends. Under a loaded server,
//! reads that execute in under a millisecond waited a p99 of 100-250 ms and a
//! p99.9 of 10-30 s behind five workers held by statements of seconds. A
//! standby worker is now called to the queue while a turn has run past
//! `standby_after_us` with a session waiting and no worker idle, and stands
//! down after a turn that leaves nothing waiting.
//!
//! One engine worker, so the long statement holds it: with no standby worker
//! (the control) a short statement waits for the long one; with one, it is
//! answered while the long one still runs.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// The counters are the process's: the tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A server of one engine worker and `standby` standby workers, stopped
/// when it is dropped: authentication off and the harness's TLS, as a
/// deployment's.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn with_standby(standby: usize) -> Served {
        let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            workers: 1,
            standby_workers: Some(standby),
            standby_after_us: 3_000,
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

/// A read that runs on its worker, and nothing else, for as long as `n`
/// rows take.
fn long_read(n: u64) -> String {
    format!("UNWIND range(1, {n}) AS i WITH i WHERE i = -1 RETURN count(i)")
}

/// Rows enough for the long read to run at least `at_least` here, alone: as
/// fast a build as this one, or as slow.
fn rows_for(server: &Served, at_least: Duration) -> u64 {
    let mut c = server.connect();
    let mut n = 200_000u64;
    loop {
        let t = Instant::now();
        c.run(&long_read(n)).expect("the long read");
        let took = t.elapsed();
        if took >= at_least || n >= 2_000_000_000 {
            return n;
        }
        let scale = (at_least.as_secs_f64() / took.as_secs_f64().max(0.001)).clamp(2.0, 50.0);
        n = ((n as f64) * scale * 1.2) as u64;
    }
}

/// The long read on its own connection, from another thread; then, once it
/// has run `after`, the short statement on another connection. What the long
/// one took, and how long the short one waited for its answer.
fn short_beside_long(server: &Served, rows: u64, after: Duration) -> (Duration, Duration) {
    let mut long = server.connect();
    let mut short = server.connect();
    short.run("RETURN 1").expect("the short connection is ready");
    let started = Instant::now();
    let runner = std::thread::spawn(move || {
        let t = Instant::now();
        long.run(&long_read(rows)).expect("the long read");
        t.elapsed()
    });
    std::thread::sleep(after.saturating_sub(started.elapsed()));
    let t = Instant::now();
    short.run("RETURN 1").expect("the short statement");
    let waited = t.elapsed();
    let took = runner.join().expect("the long read's thread");
    (took, waited)
}

/// THE CONTROL: with no standby worker, the short statement waits for the
/// long one, which holds the only worker.
#[test]
fn with_no_standby_worker_a_short_statement_waits_for_the_long_one() {
    let _serial = serial();
    let server = Served::with_standby(0);
    let rows = rows_for(&server, Duration::from_millis(1_500));
    let (took, waited) = short_beside_long(&server, rows, Duration::from_millis(300));
    assert!(took >= Duration::from_millis(1_000), "the premise: the long read took {took:?}");
    assert!(
        waited >= took / 2,
        "with no standby worker the short statement still waited only {waited:?} beside a long read of {took:?}"
    );
}

/// A STANDBY WORKER ANSWERS THE SHORT STATEMENT while the long one holds the
/// only engine worker, and stands down once nothing waits.
#[test]
fn a_standby_worker_answers_a_short_statement_while_a_long_one_holds_the_only_worker() {
    let _serial = serial();
    let server = Served::with_standby(1);
    let rows = rows_for(&server, Duration::from_millis(1_500));
    let calls = metric("engram_server_standby_calls_total");
    let served = metric("engram_server_turns_served_by_a_standby_total");
    let (took, waited) = short_beside_long(&server, rows, Duration::from_millis(300));
    assert!(took >= Duration::from_millis(1_000), "the premise: the long read took {took:?}");
    assert!(
        waited < took / 4,
        "the short statement waited {waited:?} beside a long read of {took:?}: no standby worker answered it"
    );
    assert!(metric("engram_server_standby_calls_total") > calls, "no standby worker was called");
    assert!(metric("engram_server_turns_served_by_a_standby_total") > served, "no turn was served by one");
    // Nothing waits now: the standby worker stands down after its turn.
    let deadline = Instant::now() + Duration::from_secs(5);
    while metric("engram_server_standby_workers_on_duty") > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(metric("engram_server_standby_workers_on_duty"), 0, "the standby worker stayed on duty");
}
