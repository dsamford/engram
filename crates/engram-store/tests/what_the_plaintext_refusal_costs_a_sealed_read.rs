#![allow(clippy::disallowed_methods)]
//! What the plaintext refusal costs a sealed read (remediation plan §4, RP8,
//! from M20), as a same-binary A/B against P3's own shape.
//!
//! RP8's budget is "within P3's noise: one branch per read". The refusal is
//! taken where a block of a sealed store's file is decoded — once per version
//! the block holds, when a read misses the block cache — so it is paid where
//! P3 is: a paged read of a sealed store behind a cache far smaller than its
//! data, every block faulted in, its hash checked and its entries decoded.
//!
//! # The arms
//!
//! One binary; this crate's own tests build with `plaintext-refusal-lever`,
//! whose lever is pulled per thread ([`with_plaintext_refusal`]):
//!
//! - **plain**: a store that seals nothing, P3's other arm, read the same way;
//! - **sealed**: a store sealed at rest, every block decoded refusing a value
//!   in the clear, as a serving build decodes it;
//! - **sealed, no refusal**: the same store's same files, decoded without it.
//!
//! The two sealed arms read one store, so they differ in the refusal and
//! nothing else; the plain arm shows P3's cost and the run's noise beside it.
//! Arm identity is asserted both ways by counters before anything is timed:
//! the sealed arm's decodes count [`REFUSING`], the no-refusal arm's
//! [`NOT_REFUSING`], each never the other's, and the plain arm's neither.
//! [`the_refusal_arms_are_told_apart_by_their_counters`] asserts it in the
//! ordinary suite.
//!
//! # The shapes and the rounds
//!
//! 100,000 values of 96 bytes behind a 1 MiB block cache: point gets at a
//! stride that visits the blocks out of order (P3's "random paged read"),
//! and a scan of every value. Seven rounds by default
//! (`ENGRAM_MEASURE_SAMPLES` sets another), each building its two stores
//! afresh; within a round the arms run in an order that rotates. Medians with
//! their ranges.
//!
//! A measurement, not a gate:
//!
//! ```text
//! cargo test --release -p engram-store --test what_the_plaintext_refusal_costs_a_sealed_read \
//!   -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::levers::{NOT_REFUSING, REFUSING, with_plaintext_refusal};
use engram_store::{AtRest, Store, StoredValue};

const N: u32 = 100_000;
const SAMPLES: usize = 7;
const CACHE: usize = 1 << 20;

fn at_rest() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [2; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    )
}

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// A ~100-byte record-shaped value.
fn value(i: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(100);
    for k in 0..12u32 {
        v.extend_from_slice(&(i ^ k.wrapping_mul(0x9E37_79B9)).to_le_bytes());
        v.extend_from_slice(&k.to_le_bytes());
    }
    v
}

/// `n` values in a store — sealed at rest when `ar` is given — sealed into
/// segments and paged from `dir` behind a 1 MiB cache.
fn paged(n: u32, ar: Option<&Arc<AtRest>>, dir: &Path) -> Store {
    let store = match ar {
        Some(ar) => Store::with_at_rest(Arc::clone(ar)),
        None => Store::new(),
    };
    for i in 0..n {
        store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
    }
    store.seal();
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("dir");
    store.into_paged(dir, CACHE).expect("paged");
    store
}

/// Point gets at a stride that visits the blocks out of order, so a small
/// cache misses: nanoseconds per get.
fn gets(store: &Store, n: u32) -> f64 {
    let t = Instant::now();
    let mut hit = 0u32;
    for j in 0..n {
        let i = j.wrapping_mul(7919) % n;
        if store.get(&px(), &i.to_be_bytes()).is_some() {
            hit += 1;
        }
    }
    assert_eq!(hit, n, "every value is read back");
    t.elapsed().as_nanos() as f64 / f64::from(n)
}

/// A scan of every value: nanoseconds per value.
fn scan(store: &Store, n: u32) -> f64 {
    let t = Instant::now();
    let rows = store.scan(&px());
    assert_eq!(rows.len(), n as usize, "every value is scanned");
    std::hint::black_box(rows);
    t.elapsed().as_nanos() as f64 / f64::from(n)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("engram-rp8-{tag}-{}", std::process::id()))
}

/// The arms, by name: which store each reads, and whether it refuses.
const ARMS: [(&str, bool, bool); 3] = [("plain", false, true), ("sealed", true, true), ("sealed, no refusal", true, false)];

/// What `read` fired under a trace in each arm, by counter: (refusing, not).
/// Each arm reads a store of `n` values paged for it alone, so its reads
/// miss a cache no other arm warmed.
fn fired(n: u32, ar: &Arc<AtRest>, read: impl Fn(&Store)) -> Vec<(u64, u64)> {
    ARMS.iter()
        .enumerate()
        .map(|(i, (_, seals, refusing))| {
            let dir = scratch(&format!("identity-{i}"));
            let store = paged(n, seals.then_some(ar), &dir);
            let ((), t) = engram_observe::with_trace(|| with_plaintext_refusal(*refusing, || read(&store)));
            drop(store);
            let _ = std::fs::remove_dir_all(&dir);
            let c = |k: &str| t.counters().get(k).copied().unwrap_or(0);
            (c(REFUSING), c(NOT_REFUSING))
        })
        .collect()
}

fn assert_told_apart(what: &str, fired: &[(u64, u64)]) {
    let (plain, sealed, without) = (fired[0], fired[1], fired[2]);
    assert_eq!(plain, (0, 0), "{what}: the plain arm decoded a sealed store's block");
    assert!(sealed.0 > 0 && sealed.1 == 0, "{what}: the sealed arm counted {sealed:?}");
    assert!(without.1 > 0 && without.0 == 0, "{what}: the arm without the refusal counted {without:?}");
}

/// The three arms, told apart by what their decodes count, both ways, on a
/// store small enough for the ordinary suite; and the two sealed arms read
/// the same values.
#[test]
fn the_refusal_arms_are_told_apart_by_their_counters() {
    let ar = at_rest();
    assert_told_apart("point gets", &fired(2_000, &ar, |s| {
        gets(s, 2_000);
    }));
    assert_told_apart("a scan", &fired(2_000, &ar, |s| {
        scan(s, 2_000);
    }));
    let (pd, sd) = (scratch("same-plain"), scratch("same-sealed"));
    let (plain, sealed) = (paged(2_000, None, &pd), paged(2_000, Some(&ar), &sd));
    let read = |refusing: bool| with_plaintext_refusal(refusing, || sealed.scan(&px()));
    let (refused, not) = (read(true), read(false));
    assert_eq!(refused, not, "the sealed arms read the same values");
    assert_eq!(refused, plain.scan(&px()), "and the plain arm reads them too");
    drop((plain, sealed));
    let _ = (std::fs::remove_dir_all(&pd), std::fs::remove_dir_all(&sd));
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_plaintext_refusal_costs_a_sealed_read() {
    let ar = at_rest();
    let samples = samples();
    let mut times: BTreeMap<(&str, usize), Vec<f64>> = BTreeMap::new();
    for round in 0..samples {
        let (pd, sd) = (scratch(&format!("{round}-plain")), scratch(&format!("{round}-sealed")));
        if round == 0 {
            assert_told_apart("point gets", &fired(N, &ar, |s| {
                gets(s, N);
            }));
            assert_told_apart("a scan", &fired(N, &ar, |s| {
                scan(s, N);
            }));
        }
        let (plain, sealed) = (paged(N, None, &pd), paged(N, Some(&ar), &sd));
        for (shape, read) in [("paged get", gets as fn(&Store, u32) -> f64), ("paged scan", scan)] {
            for k in 0..ARMS.len() {
                let arm = (round + k) % ARMS.len();
                let (_, seals, refusing) = ARMS[arm];
                let store = if seals { &sealed } else { &plain };
                let ns = with_plaintext_refusal(refusing, || read(store, N));
                times.entry((shape, arm)).or_default().push(ns);
            }
        }
        drop((plain, sealed));
        let _ = (std::fs::remove_dir_all(&pd), std::fs::remove_dir_all(&sd));
    }
    println!("{N} values of 96 bytes behind a {} KiB cache, {samples} rounds, medians [range]:", CACHE >> 10);
    for shape in ["paged get", "paged scan"] {
        let m: Vec<(f64, f64, f64)> = (0..ARMS.len()).map(|arm| median(times[&(shape, arm)].clone())).collect();
        for (arm, (med, lo, hi)) in m.iter().enumerate() {
            println!("{shape:<11} {:<19} {med:>8.1} ns [{lo:.1}-{hi:.1}]", ARMS[arm].0);
        }
        let (plain, sealed, without) = (m[0].0, m[1].0, m[2].0);
        println!(
            "{shape:<11} P3 (sealed against plain) {:+.1}%; RP8 (the refusal against none) {:+.2} ns, {:+.2}%; \
             the sealed arm's own range {:.1}% of its median",
            (sealed / plain - 1.0) * 100.0,
            sealed - without,
            (sealed / without - 1.0) * 100.0,
            (m[1].2 - m[1].1) / sealed * 100.0,
        );
    }
}
