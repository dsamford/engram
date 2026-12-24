#![allow(clippy::disallowed_methods)]
//! What a statement's registration costs (remediation plan V12, the
//! `[R2/H11-workers]` follow-up): `StatementRegistry::begin_at` on the place
//! a session keeps for its connection, as the server registers each
//! statement, and the drop that ends it, at 1, 8 and 16 threads, each thread
//! a session of its own on a connection the registry opened. One binary,
//! arms interleaved — their order
//! alternating by round — and medians of seven with ranges, each sample the
//! mean time a thread took per statement over `PER_SAMPLE` statements:
//!
//! - **anonymous**: a session that did not authenticate, which registers no
//!   standing;
//! - **authenticated**: a session that did, registering its policy's own
//!   standing — its issuer and subject, when it authenticated and when its
//!   credential expires — shared, as the server registers it;
//! - **copied**: the same, registering a copy of the standing made for the
//!   statement: what each statement's start paid before the policy held its
//!   standing in an `Arc`, and one allocation more.
//!
//! The differences are what carrying the standing costs a statement, shared
//! and copied. The issuer and subject are as long as a real provider's: an
//! issuer URL and a UUID subject.
//!
//! Arm identity is checked on every sample, each way: an anonymous
//! statement's handle names no principal; an authenticated one's holds its
//! session's own standing; a copied one's names its session's principal
//! from a standing that is not the session's.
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

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use engram_authz::{PolicySnapshot, Principal, PrincipalParts, SessionPolicy, Standing};
use engram_bolt::{StatementRegistry, StatementStart};
use engram_key::Realm;

const ROUNDS: usize = 7;
const PER_SAMPLE: usize = 100_000;
const ISSUER: &str = "https://login.example.com/realms/tenant-acme";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Arm {
    Anonymous,
    Authenticated,
    Copied,
}

/// A session's policy, compiled for `subject` of [`ISSUER`].
fn policy(subject: &str) -> SessionPolicy {
    let p = Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: ISSUER.into(),
        realms: [Realm(1)].into_iter().collect(),
        authenticated_at_ms: 1_000,
        expires_at_ms: Some(u64::MAX / 2),
        ..PrincipalParts::default()
    });
    SessionPolicy::compile(&p, &PolicySnapshot::new(), 1_000).expect("compiles")
}

/// The server's clock: monotonic milliseconds, read through the registry's
/// injected closure as the server's is.
fn registry() -> Arc<StatementRegistry> {
    let start = Instant::now();
    Arc::new(StatementRegistry::new(
        30_000,
        Arc::new(move || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)),
    ))
}

/// One sample: `threads` sessions each beginning and ending `PER_SAMPLE`
/// statements at once. The mean nanoseconds a thread took per statement.
fn sample(r: &Arc<StatementRegistry>, threads: usize, arm: Arm) -> f64 {
    let go = Barrier::new(threads);
    let total_ns = AtomicU64::new(0);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (go, total_ns) = (&go, &total_ns);
            s.spawn(move || {
                let subject = format!("3f0c5e2a-7d41-4c8e-9b1a-{t:012}");
                let policy = policy(&subject);
                // The connection, opened as the server opens it, and the
                // place its session keeps from one statement to the next.
                let connection = t as u64 + 1;
                r.open(connection);
                let mut place = None;
                let start = || StatementStart {
                    connection,
                    realm: Realm(1),
                    standing: match arm {
                        Arm::Anonymous => None,
                        Arm::Authenticated => Some(Arc::clone(policy.standing())),
                        Arm::Copied => Some(Arc::new(Standing::clone(policy.standing()))),
                    },
                    tx_deadline: None,
                    resets_handled: 0,
                };
                // Arm identity, each way, on this thread's first statement:
                // whether it names a principal, and whether by the session's
                // own standing.
                let first = r.begin_at(&mut place, start());
                let seen = first
                    .with_handle(|h| {
                        let named = h.principal().map(|(i, s)| (i.to_string(), s.to_string()));
                        (named, h.standing().is_some_and(|s| Arc::ptr_eq(&s, policy.standing())))
                    })
                    .expect("registered");
                let principal = Some((ISSUER.to_string(), subject.clone()));
                match arm {
                    Arm::Anonymous => assert_eq!(seen, (None, false), "an anonymous statement named a principal"),
                    Arm::Authenticated => {
                        assert_eq!(seen, (principal, true), "an authenticated statement did not share its session's standing");
                    }
                    Arm::Copied => assert_eq!(seen, (principal, false), "a copied standing was the session's own"),
                }
                drop(first);
                go.wait();
                let t0 = Instant::now();
                for _ in 0..PER_SAMPLE {
                    let running = r.begin_at(&mut place, start());
                    std::hint::black_box(&running);
                    drop(running);
                }
                let ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                total_ns.fetch_add(ns, Ordering::Relaxed);
                r.forget(connection);
            });
        }
    });
    assert_eq!(r.running(), 0, "a statement stayed registered");
    total_ns.load(Ordering::Relaxed) as f64 / (threads * PER_SAMPLE) as f64
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_statements_registration_costs() {
    let arms = [Arm::Anonymous, Arm::Authenticated, Arm::Copied];
    println!("A statement's registration, begin and end, ns per statement per thread, median of {ROUNDS} [range]:");
    for threads in [1usize, 8, 16] {
        let r = registry();
        for arm in arms {
            let _ = sample(&r, threads, arm);
        }
        let mut by_arm: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        for round in 0..ROUNDS {
            let mut order: Vec<usize> = (0..arms.len()).collect();
            if round % 2 == 1 {
                order.reverse();
            }
            for i in order {
                by_arm[i].push(sample(&r, threads, arms[i]));
            }
        }
        let base = by_arm[0].clone();
        for (i, arm) in arms.iter().enumerate() {
            let (m, lo, hi) = median(by_arm[i].clone());
            let deltas: Vec<f64> = by_arm[i].iter().zip(&base).map(|(a, b)| a - b).collect();
            let (d, dlo, dhi) = median(deltas);
            println!(
                "  {threads:>2} thread(s), {:<13} {m:>7.1} ns [{lo:.1} .. {hi:.1}]  vs anonymous, per round {d:+.1} ns [{dlo:+.1} .. {dhi:+.1}]",
                format!("{arm:?}").to_lowercase()
            );
        }
    }
}
