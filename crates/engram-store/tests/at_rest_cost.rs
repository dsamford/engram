#![allow(clippy::disallowed_methods)]
//! What encryption at rest costs, measured (security milestone §8.1, P2/P3/P8):
//! the same workload on a store that seals and one that does not, in ONE
//! binary, rounds interleaved, medians reported with their range.
//!
//! Ignored by default — it is a measurement, not a gate. Run it in release:
//!
//! ```text
//! cargo test --release -p engram-store --test at_rest_cost -- --ignored --nocapture
//! ```
//!
//! Three shapes, each isolating one cost:
//! - **writes** to an in-memory log, so no fsync hides the seal: the WAL
//!   payload is sealed per put either way the log is backed;
//! - **resident reads**, which must cost nothing — memory holds plaintext;
//! - **paged reads** behind a cache far smaller than the data, so blocks fault
//!   in and are opened as they come off disk.
//!
//! And one arm of writers ([`what_sealing_costs_a_write_at_eight_writers`],
//! P5): puts at one writer and at eight, with the store sealing at rest
//! against one that does not. A writer's first seal takes its shard's nonce
//! stream from the key ring; from then on it counts within that stream, so
//! steady-state sealing takes no shared stream counter at all. Arm identity
//! is the key ring's count of streams handed out and the store's count of
//! values sealed, each writer tracing its own thread: a warm-up that hands
//! out streams only where the store seals, then a traced steady phase that
//! hands out none in either arm and seals every value only where the store
//! seals. The timed phase follows, untraced, on the same threads, so each
//! writer keeps the sealer its warm-up took. Its ordinary run:
//!
//! ```text
//! cargo test --release -p engram-store --test at_rest_cost -- --ignored --exact \
//!   what_sealing_costs_a_write_at_eight_writers --nocapture
//! ```

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::time::Instant;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

const N: u32 = 100_000;
const ROUNDS: usize = 5;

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

fn writes(store: &Store) -> f64 {
    let t = Instant::now();
    for i in 0..N {
        store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
    }
    t.elapsed().as_nanos() as f64 / f64::from(N)
}

fn reads(store: &Store) -> f64 {
    // A stride that visits blocks out of order, so a small cache misses.
    let t = Instant::now();
    let mut hit = 0u64;
    for j in 0..N {
        let i = (j.wrapping_mul(7919)) % N;
        if store.get(&px(), &i.to_be_bytes()).is_some() {
            hit += 1;
        }
    }
    assert_eq!(hit, u64::from(N));
    t.elapsed().as_nanos() as f64 / f64::from(N)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn report(what: &str, off: Vec<f64>, on: Vec<f64>) {
    let (mo, lo, ho) = median(off);
    let (mn, ln, hn) = median(on);
    println!(
        "{what:<14} off {mo:>8.0} ns [{lo:.0}–{ho:.0}]   on {mn:>8.0} ns [{ln:.0}–{hn:.0}]   delta {:+.1}%",
        (mn / mo - 1.0) * 100.0
    );
}

#[test]
#[ignore]
fn what_encryption_at_rest_costs() {
    let ar = at_rest();
    let (mut w_off, mut w_on, mut r_off, mut r_on, mut p_off, mut p_on) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let root = std::env::temp_dir().join(format!("engram-atrest-cost-{}", std::process::id()));
    for round in 0..ROUNDS {
        // Interleaved, alternating which arm goes first.
        let arms: [(bool, &str); 2] = if round % 2 == 0 {
            [(false, "off"), (true, "on")]
        } else {
            [(true, "on"), (false, "off")]
        };
        for (on, tag) in arms {
            let store = if on { Store::with_at_rest(Arc::clone(&ar)) } else { Store::new() };
            let w = writes(&store);
            store.seal();
            let r = reads(&store);
            let dir = root.join(format!("{round}-{tag}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("dir");
            store.into_paged(&dir, 1 << 20).expect("paged");
            let p = reads(&store);
            let _ = std::fs::remove_dir_all(&dir);
            if on {
                w_on.push(w);
                r_on.push(r);
                p_on.push(p);
            } else {
                w_off.push(w);
                r_off.push(r);
                p_off.push(p);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    println!("{N} values of 96 bytes, {ROUNDS} interleaved rounds, medians [range]:");
    report("put", w_off, w_on);
    report("resident get", r_off, r_on);
    report("paged get", p_off, p_on);
}

/// The key ring's count of nonce streams handed to sealers: what P5 says
/// steady-state sealing never takes.
const STREAMS: &str = "keyring.nonce streams handed out";
/// The store's count of values sealed at rest.
const SEALED: &str = "store.values sealed at rest";

/// Seven samples per arm by default (`ENGRAM_MEASURE_SAMPLES` sets another).
const SAMPLES: usize = 7;
/// Puts each writer makes before anything is counted: its first seal takes
/// its shard's stream.
const WARM: u32 = 64;
/// Puts each writer makes in the traced steady phase.
const TRACED: u32 = 256;
/// Puts each writer makes in the timed steady phase.
const TIMED: u32 = 50_000;

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

/// Writer `w`'s puts `from..to`, each a key of its own.
fn puts(store: &Store, w: u32, from: u32, to: u32) {
    for i in from..to {
        let key = (u64::from(w) << 32 | u64::from(i)).to_be_bytes();
        store.put(&px(), &key, StoredValue::Plain(value(i))).expect("put");
    }
}

/// What one sample of the writers' arm measured: the wall nanoseconds per
/// writer's put in the timed phase, and the counters every writer's warm-up
/// and traced steady phase fired.
struct Sample {
    wall_ns: f64,
    warm: BTreeMap<String, u64>,
    steady: BTreeMap<String, u64>,
}

fn add(into: &mut BTreeMap<String, u64>, from: &BTreeMap<String, u64>) {
    for (k, v) in from {
        *into.entry(k.clone()).or_insert(0) += v;
    }
}

/// `writers` threads putting into a fresh store, sealing at rest when `on`
/// under a key ring of its own, started together for the timed phase.
fn writers_sample(on: bool, writers: u32) -> Sample {
    let store = if on { Store::with_at_rest(at_rest()) } else { Store::new() };
    let ready = Barrier::new(writers as usize + 1);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..writers)
            .map(|w| {
                let (store, ready) = (&store, &ready);
                s.spawn(move || {
                    let ((), warm) = engram_observe::with_trace(|| puts(store, w, 0, WARM));
                    let ((), steady) = engram_observe::with_trace(|| puts(store, w, WARM, WARM + TRACED));
                    ready.wait();
                    puts(store, w, WARM + TRACED, WARM + TRACED + TIMED);
                    (warm.counters().clone(), steady.counters().clone())
                })
            })
            .collect();
        ready.wait();
        let t = Instant::now();
        let (mut warm, mut steady) = (BTreeMap::new(), BTreeMap::new());
        for h in handles {
            let (w, st) = h.join().expect("a writer");
            add(&mut warm, &w);
            add(&mut steady, &st);
        }
        Sample { wall_ns: t.elapsed().as_nanos() as f64 / f64::from(TIMED), warm, steady }
    })
}

/// Arm identity on one sample, both ways: streams are handed out only where
/// the store seals, and only before the steady phase; every value of the
/// steady phase is sealed where the store seals, and none where it does not.
/// Answers the streams the warm-up took.
fn assert_arm(on: bool, writers: u32, s: &Sample) -> u64 {
    let count = |c: &BTreeMap<String, u64>, name: &str| c.get(name).copied().unwrap_or(0);
    let (warm, steady, sealed) = (count(&s.warm, STREAMS), count(&s.steady, STREAMS), count(&s.steady, SEALED));
    let arm = format!("{} writer(s), at rest {}", writers, if on { "on" } else { "off" });
    assert_eq!(steady, 0, "{arm}: the steady phase took {steady} nonce streams");
    if on {
        // One stream per shard a writer maps to: two writers may share one.
        assert!((1..=u64::from(writers)).contains(&warm), "{arm}: the warm-up took {warm} nonce streams");
        assert_eq!(sealed, u64::from(writers * TRACED), "{arm}: the traced steady phase sealed {sealed} values");
    } else {
        assert_eq!((warm, sealed), (0, 0), "{arm}: a store that does not seal took streams or sealed values");
    }
    warm
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_sealing_costs_a_write_at_eight_writers() {
    let samples = samples();
    let arms: [(bool, u32); 4] = [(false, 1), (true, 1), (false, 8), (true, 8)];
    let mut wall: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
    let mut taken: Vec<Vec<u64>> = vec![Vec::new(); arms.len()];
    for s in 0..samples {
        // The arms in a rotating order.
        for k in 0..arms.len() {
            let i = (s + k) % arms.len();
            let (on, writers) = arms[i];
            let sample = writers_sample(on, writers);
            taken[i].push(assert_arm(on, writers, &sample));
            wall[i].push(sample.wall_ns);
        }
    }
    println!(
        "{samples} samples per arm, the arms in a rotating order; each writer {WARM} warm-up puts, \
         {TRACED} traced and {TIMED} timed, of ~100-byte values; medians [range]:"
    );
    for pair in [0, 2] {
        let writers = arms[pair].1;
        let (mo, lo, ho) = median(wall[pair].clone());
        let (mn, ln, hn) = median(wall[pair + 1].clone());
        println!(
            "{writers} writer(s)  off {mo:>8.0} ns [{lo:.0}–{ho:.0}]   on {mn:>8.0} ns [{ln:.0}–{hn:.0}]   \
             delta {:+.1}%   (wall ns per writer's put; {:.0} and {:.0} ns per put across the writers)",
            (mn / mo - 1.0) * 100.0,
            mo / f64::from(writers),
            mn / f64::from(writers),
        );
        let streams = &taken[pair + 1];
        println!(
            "{writers} writer(s)  nonce streams handed out: on, in each warm-up {}..{}, in each steady phase 0; \
             off, none; values sealed in the traced steady phase: on {}, off 0",
            streams.iter().min().unwrap_or(&0),
            streams.iter().max().unwrap_or(&0),
            writers * TRACED,
        );
    }
}
