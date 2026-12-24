#![allow(clippy::disallowed_methods)]
//! What a refused LOGON costs its reply, with audit aggregation (remediation
//! plan M28) against the per-record path before it (§4, RP7: the denial path
//! no worse than before M28), and what a locked account's LOGON costs since
//! it is verified against the decoy (M7; ledger L-240, L-384). One binary,
//! two servers in the process — `audit_aggregation` on, the default, and
//! off, the lever that takes every record on its own and uncharged — arms
//! interleaved, their order alternating by round, a first round dropped,
//! and medians of seven with ranges.
//!
//! Every account's password is stretched at the server's own argon2 costs
//! ([`engram_authz::authn::LOCAL_KDF`]), as `engram-server --hash-password` makes a
//! verifier, so the decoy, which takes the strongest configured verifier's
//! costs, costs what a deployment's does. One failure locks an account
//! (`lockout_failures = 1`). Four refusals, each LOGON on a connection of
//! its own, timed from its send to its FAILURE:
//!
//! - **a wrong password**: an account's own verifier, which the failure then
//!   locks;
//! - **a locked account's right password**: one of those accounts, refused
//!   after the decoy is verified, as an unknown name is, so the refusal does
//!   not tell a locked account from one that does not exist. Before L-240 a
//!   locked account's LOGON was refused on the worker at no cost;
//! - **an unknown name**: the decoy;
//! - **a throttled LOGON, repeated**: one locked account's right password,
//!   `REPEATS` times from one source. Past the login throttle's free
//!   failures it is refused at once, before anything is verified, and each
//!   refusal is a record its reply waits on where aggregation is off, and a
//!   repetition counted into its interval's where it is on.
//!
//! Each LOGON of the first three comes from a loopback address of its own
//! (127.1.x.y), so the throttle, which holds a source back after three
//! failures there and a password's name after three anywhere, refuses none
//! of them first: each is verified, which is the cost those three price.
//!
//! Arm identity, asserted on every sample: each LOGON of the first three is
//! refused as unauthorised and taken by the authentication pool
//! (`counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL`), and is its
//! interval's first, a record in both arms — the trail counts no repetition
//! (`REPEATS_COUNTED`) and makes a record of each (`RECORDS`). The throttled
//! sample tells the lever both ways: on, the trail counted every refusal but
//! its kind's first (one for the throttled refusals, one for those the decoy
//! refused, each again should the counting's interval end inside the
//! sample); off, it counted none and made a record of each.
//! `DURABLE_REFUSED` moves in no sample: no refusal's record is refused.
//! Nor does `SHARE_REFUSED`, but in the on arm's throttled burst: there each
//! connection's lazy session records, opened and closed, are charged to the
//! source's part of the unauthenticated share, and past half of it they are
//! dropped (ledger L-923, L-939), which is printed beside the figures.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`,
//! once with each server built first (`ENGRAM_BUILD_ORDER=on-first`, the
//! default, and `off-first`; ledger L-1181).

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "support/audit_wire.rs"]
mod audit_wire;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;

use audit_wire::{
    Counted, Dirs, RATE_LIMITED, Shape, UNAUTHORIZED, compare, config_with, median, refused_logon_from, serve,
};
use engram_server::counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL;

const ROUNDS: usize = 7;
/// The LOGONs of each verified shape in one sample.
const PER_SAMPLE: usize = 20;
/// The throttled shape's LOGONs in one sample.
const REPEATS: usize = 100;

/// One arm: its server, and the accounts its samples have not used yet.
struct Arm {
    name: &'static str,
    on: bool,
    addr: SocketAddr,
    /// The next unused account's number.
    fresh: usize,
    _dirs: Dirs,
}

/// The accounts a server needs: `PER_SAMPLE` a sample to lock, and one a
/// sample to throttle, for every round and the one dropped.
const ACCOUNTS: usize = (ROUNDS + 1) * (PER_SAMPLE + 1);

fn arm(name: &'static str, on: bool) -> Arm {
    let dirs = Dirs::new(name);
    let accounts: Vec<String> = (0..ACCOUNTS).map(|i| format!("lou{i}")).collect();
    let sec = config_with(&dirs, &accounts, "lockout_failures = 1", engram_authz::authn::LOCAL_KDF);
    let addr = serve(sec, on);
    Arm {
        name,
        on,
        addr,
        fresh: 0,
        _dirs: dirs,
    }
}

/// A loopback address no LOGON has come from yet, in 127.1.0.0/16.
fn fresh_source(next: &mut u32) -> IpAddr {
    let n = *next;
    *next += 1;
    assert!(n < 250 * 250, "out of loopback sources");
    IpAddr::V4(Ipv4Addr::new(127, 1, (n / 250) as u8, (n % 250 + 1) as u8))
}

fn pool_taken() -> u64 {
    LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL.load(Ordering::Relaxed)
}

/// `n` refused LOGONs, `logon(i)` naming the account and password of the
/// i-th, each from a fresh source, each verified and refused as
/// unauthorised, each its interval's first: their times.
fn verified_refusals(
    a: &Arm,
    sources: &mut u32,
    what: &str,
    n: usize,
    logon: impl Fn(usize) -> (String, String),
) -> Vec<f64> {
    let (before, taken) = (Counted::now(), pool_taken());
    let us: Vec<f64> = (0..n)
        .map(|i| {
            let (who, password) = logon(i);
            let (us, code) = refused_logon_from(a.addr, fresh_source(sources), &who, &password);
            assert_eq!(code, UNAUTHORIZED, "arm {}, {what}: {who}'s LOGON", a.name);
            us
        })
        .collect();
    let moved = before.moved();
    assert_eq!(
        pool_taken() - taken,
        n as u64,
        "arm {}, {what}: a LOGON was refused before the pool verified it",
        a.name
    );
    assert!(
        moved.repeats == 0 && moved.records >= n as u64,
        "arm {}, {what}: {moved:?} — a refused LOGON from a source of its own was not a record of its own",
        a.name
    );
    assert_eq!((moved.share_refused, moved.durable_refused), (0, 0), "arm {}, {what}", a.name);
    us
}

/// What one sample of every shape measured: each shape's times, and the
/// lazy session records the throttled burst's share dropped.
struct Sampled {
    us: [Vec<f64>; 4],
    dropped: u64,
}

/// One sample of every shape on arm `a`: the wrong passwords, the locked
/// accounts' right ones, the unknown names, and the throttled repetition, in
/// that order (the second needs the accounts the first locked).
fn sample(a: &mut Arm, sources: &mut u32, unknown: &mut usize) -> Sampled {
    let first = a.fresh;
    a.fresh += PER_SAMPLE + 1;
    let wrong = verified_refusals(a, sources, "a wrong password", PER_SAMPLE, |i| {
        (format!("lou{}", first + i), "wrong".to_string())
    });
    let locked = verified_refusals(a, sources, "a locked account's right password", PER_SAMPLE, |i| {
        (format!("lou{}", first + i), "pw".to_string())
    });
    let next = *unknown;
    *unknown += PER_SAMPLE;
    let nobody = verified_refusals(a, sources, "an unknown name", PER_SAMPLE, |i| {
        (format!("nobody{}", next + i), "pw".to_string())
    });

    // One account, locked, then its right password over and over from one
    // source: the throttle's free failures go to the decoy, and the rest are
    // refused at once, until its block lapses and one more is verified.
    let who = format!("lou{}", first + PER_SAMPLE);
    let source = fresh_source(sources);
    let (_, code) = refused_logon_from(a.addr, source, &who, "wrong");
    assert_eq!(code, UNAUTHORIZED, "arm {}: {who}'s wrong password", a.name);
    let (before, taken) = (Counted::now(), pool_taken());
    let mut throttled = Vec::new();
    for _ in 0..REPEATS {
        let (us, code) = refused_logon_from(a.addr, source, &who, "pw");
        match code.as_str() {
            RATE_LIMITED => throttled.push(us),
            UNAUTHORIZED => {}
            other => panic!("arm {}: {who}'s LOGON refused as {other}", a.name),
        }
    }
    let moved = before.moved();
    let verified = pool_taken() - taken;
    let n = throttled.len() as u64;
    assert_eq!(
        n + verified,
        REPEATS as u64,
        "arm {}: of {REPEATS} LOGONs at a locked account, {n} were throttled and {verified} verified",
        a.name
    );
    assert!(n >= REPEATS as u64 / 2, "arm {}: only {n} of {REPEATS} LOGONs were throttled", a.name);
    if a.on {
        // A first of each kind — the throttled refusal's and the verified
        // one's — and of each again should the counting's interval end
        // inside the sample; every other counted. Each connection's lazy
        // session records are records too, so what the trail made is not
        // bounded above here.
        assert!(
            moved.repeats + 4 >= REPEATS as u64,
            "arm {}: {moved:?} — the repeated refusals were not counted",
            a.name
        );
    } else {
        assert!(
            moved.repeats == 0 && moved.records >= REPEATS as u64,
            "arm {}: {moved:?} — the lever did not reach the trail",
            a.name
        );
    }
    // No refusal's record was refused. Where aggregation is on, the burst's
    // connections' lazy session records are charged to its source's part of
    // the unauthenticated share, and past half of it they are dropped and
    // counted as refused by it (ledger L-923, L-939); where it is off they
    // are uncharged, and none is.
    assert_eq!(moved.durable_refused, 0, "arm {}, throttled: a refused LOGON's record was refused", a.name);
    if !a.on {
        assert_eq!(moved.share_refused, 0, "arm {}, throttled: a record was charged to a share", a.name);
    }
    Sampled {
        us: [wrong, locked, nobody, throttled],
        dropped: moved.share_refused,
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_refused_logon_costs_its_reply() {
    // Built in the order ENGRAM_BUILD_ORDER says (L-1181), held on then off.
    let mut arms = audit_wire::built_in_order(|on| arm(if on { "on" } else { "off" }, on));
    let mut sources = 0u32;
    let mut unknown = 0usize;
    let mut shapes: [[Shape; 4]; 2] = Default::default();
    // The decoy against an account's own verifier, per sample: the locked
    // account's p50 less the wrong password's, and less the unknown name's.
    let mut decoy_less: [[Vec<f64>; 2]; 2] = Default::default();
    let mut dropped: [Vec<f64>; 2] = Default::default();
    for round in 0..=ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let Sampled { us: got, dropped: lost } = sample(&mut arms[i], &mut sources, &mut unknown);
            // The first round warms both arms and is dropped.
            if round == 0 {
                continue;
            }
            dropped[i].push(lost as f64);
            let p50 = |v: &[f64]| audit_wire::quantile(v, 0.5);
            decoy_less[i][0].push(p50(&got[1]) - p50(&got[0]));
            decoy_less[i][1].push(p50(&got[1]) - p50(&got[2]));
            for (k, us) in got.iter().enumerate() {
                shapes[i][k].add(us);
            }
        }
    }
    let (kib, passes) = (engram_authz::authn::LOCAL_KDF.0, engram_authz::authn::LOCAL_KDF.1);
    println!(
        "RP7 — a refused LOGON's reply, aggregation on against off, each LOGON a connection of its own, verifiers \
         at {kib} KiB and {passes} passes, median of {ROUNDS} [range]:"
    );
    for (k, what) in [
        format!("a wrong password, {PER_SAMPLE} a sample (its verifier)"),
        format!("a locked account's right password, {PER_SAMPLE} a sample (the decoy; L-240)"),
        format!("an unknown name, {PER_SAMPLE} a sample (the decoy)"),
        "a throttled LOGON, repeated from one source (budget: no worse than off)".to_string(),
    ]
    .iter()
    .enumerate()
    {
        compare(what, &shapes[0][k], &shapes[1][k]);
    }
    for (i, name) in ["on", "off"].iter().enumerate() {
        let f = |v: &[f64]| {
            let (m, lo, hi) = median(v);
            format!("{m:+.1} us [{lo:+.1} .. {hi:+.1}]")
        };
        let (m, lo, hi) = median(&dropped[i]);
        println!(
            "  {name}: a locked account's p50 less a wrong password's {}, less an unknown name's {} (M7: the same \
             work); the throttled burst's lazy session records its share dropped {m:.0} [{lo:.0} .. {hi:.0}] of {}",
            f(&decoy_less[i][0]),
            f(&decoy_less[i][1]),
            2 * REPEATS
        );
    }
}
