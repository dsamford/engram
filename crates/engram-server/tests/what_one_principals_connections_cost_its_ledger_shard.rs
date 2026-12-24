#![allow(clippy::disallowed_methods)]
//! What one principal's many connections cost on its result-ledger shard
//! (ledger L-1245).
//!
//! The result ledger is sharded by principal, so two principals rarely meet
//! on one lock. A service identity with a pool of connections is one
//! principal, though: every connection of the pool takes that one shard's
//! lock when a statement's stream opens and again when it ends. The lock is
//! held briefly and allocates nothing; whether it shows is what this asks.
//!
//! One server, two arms that differ in the logins alone: `C` connections all
//! logged on as one account (**one principal**), and `C` connections each
//! logged on as an account of its own (**C principals**), every account in
//! the same realm under the same role. Each connection runs `RETURN 1` and
//! its PULL `PER_CLIENT` times, all of them at once; a sample is every
//! statement's latency and the statements a second over the sample's wall
//! time. At 16 and 32 connections, rounds interleaved with their order
//! alternating, medians of the rounds with their ranges.
//!
//! Arm identity, before anything is timed: the statement limiter's
//! principals (`Host::limiter_tracked`) count one after the one-principal
//! arm's connections have each run a statement, and `C` after the other's.
//! Every limit is raised past what a sample reaches, so no statement is
//! refused, and each sample asserts that every statement was answered.
//!
//! The server serves TLS with the test authority's certificate, and every
//! connection reaches it through the shared harness.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Client, pki};

const ROUNDS: usize = 7;
const PER_CLIENT: usize = 400;
const CLIENTS: [usize; 2] = [16, 32];

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-ledger-shard-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn account(i: usize) -> String {
    format!("svc{i}")
}

/// Realm 1, read by accounts `svc0` to `svc{n-1}` under one role, every
/// limit raised past reach, served over TLS.
fn host(secrets: &Secrets, n: usize) -> Host {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let file = secrets.0.join("pw.phc");
    std::fs::write(&file, format!("{phc}\n")).expect("write");
    let verifier = format!("file:{}", file.display()).replace('\\', "/");
    let big = 1_000_000_000_000u64;
    let mut text = format!(
        "{}\n[limits]\nstatements_per_second = {big}\nstatement_burst = {big}\nrows_per_second = {big}\n\
         rows_burst = {big}\nrealm_statements_per_second = {big}\nrealm_statement_burst = {big}\n\
         realm_rows_per_second = {big}\nrealm_rows_burst = {big}\nconcurrent_statements = 1000000\n\
         realm_concurrent_statements = 1000000\nconnections_per_principal = 1000\nrealm_connection_percent = 100\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        pki().tls_section()
    );
    for i in 0..n {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{}\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n",
            account(i)
        ));
    }
    let cfg = ServerConfig {
        security: Some(Arc::new(SecurityConfig::parse(&text).expect("the test configuration parses"))),
        ..ServerConfig::default()
    };
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the host boots")
}

/// `c` connections, all as `svc0` (`many` false) or each as an account of
/// its own.
fn connections(addr: std::net::SocketAddr, c: usize, many: bool) -> Vec<Client> {
    (0..c)
        .map(|i| {
            let who = account(if many { i } else { 0 });
            engram_test_tls::connect_with_credentials(addr, &who, "pw").unwrap_or_else(|e| panic!("{who} logs on: {e}"))
        })
        .collect()
}

/// Every connection runs `RETURN 1` `PER_CLIENT` times at once: every
/// statement's latency, µs, and the statements a second.
fn sample(clients: &mut [Client]) -> (Vec<f64>, f64) {
    let barrier = Barrier::new(clients.len() + 1);
    std::thread::scope(|s| {
        let runs: Vec<_> = clients
            .iter_mut()
            .map(|c| {
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    (0..PER_CLIENT)
                        .map(|_| {
                            let t = Instant::now();
                            assert_eq!(c.run("RETURN 1 AS one").expect("a statement"), 1, "its one row");
                            t.elapsed().as_secs_f64() * 1e6
                        })
                        .collect::<Vec<f64>>()
                })
            })
            .collect();
        barrier.wait();
        let t = Instant::now();
        let all: Vec<f64> = runs.into_iter().flat_map(|r| r.join().expect("a client")).collect();
        let rate = all.len() as f64 / t.elapsed().as_secs_f64();
        (all, rate)
    })
}

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

fn median(v: &[f64]) -> String {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    format!("{:.1} ({:.1}-{:.1})", v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_one_principals_connections_cost_its_ledger_shard() {
    let most = *CLIENTS.iter().max().expect("a count");
    let secrets = Secrets::new();
    let host = host(&secrets, most);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let served = host.serve(listener).expect("serve");
    let addr = served.local_addr();

    // Arm identity: the one-principal arm's connections are one principal
    // to the server, the other arm's are as many as there are connections.
    for mut c in connections(addr, most, false) {
        c.run("RETURN 1").expect("a statement");
    }
    assert_eq!(host.limiter_tracked(), Some(1), "the one-principal arm's connections were not one principal");
    for mut c in connections(addr, most, true) {
        c.run("RETURN 1").expect("a statement");
    }
    assert_eq!(host.limiter_tracked(), Some(most), "the other arm's connections were not a principal each");

    println!(
        "L-1245: RETURN 1 on C connections at once, {PER_CLIENT} each, one principal against C principals of one \
         realm; {ROUNDS} rounds interleaved, medians of the samples (range):"
    );
    for &c in &CLIENTS {
        let mut arms = [connections(addr, c, false), connections(addr, c, true)];
        for a in arms.iter_mut() {
            sample(a);
        }
        let mut got: [(Vec<f64>, Vec<f64>, Vec<f64>); 2] = Default::default();
        for round in 0..ROUNDS {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for i in order {
                let (us, rate) = sample(&mut arms[i]);
                assert_eq!(us.len(), c * PER_CLIENT, "every statement was answered");
                got[i].0.push(quantile(&us, 0.5));
                got[i].1.push(quantile(&us, 0.99));
                got[i].2.push(rate);
            }
        }
        for (i, name) in ["one principal", "C principals"].iter().enumerate() {
            println!(
                "  C = {c:>2}, {name:<13}  p50 {} µs   p99 {} µs   {} statements/s",
                median(&got[i].0),
                median(&got[i].1),
                median(&got[i].2)
            );
        }
    }
    drop(served);
    let report = host.shutdown(std::time::Duration::from_secs(30));
    assert!(report.complete(), "the database closed: {report:?}");
}
