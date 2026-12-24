#![allow(clippy::disallowed_methods)]
//! What key-cache pressure costs the two cases of M26 the tenancy keys arm
//! does not time (ledger L-1120): a graph's open and a writer's first seal,
//! each missing a key another tenant's work evicted.
//!
//! The keys arm times reads that open sealed values. A graph's open asks the
//! key ring for its namespace's own key twice, for the hasher its schema
//! names are keyed by and for the MAC its structure files carry
//! (`AtRest::name_hasher`, `AtRest::structure_mac`); a writer's first value
//! in a namespace makes the sealer its shard keeps for the namespace, from
//! the key derived from the realm's generation and the namespace's own key
//! (`AtRest`'s sealers, one per namespace on each writer shard). Both keep
//! every graph open and write nothing timed, so neither is reached there.
//!
//! One binary, two arms of the same store, rounds interleaved with their
//! order alternating, medians with ranges:
//!
//! - **roomy**: a key ring that holds every live key (the default 1,024);
//! - **pressed**: one at the fewest keys a server takes (64), below the live
//!   keys of [`REALMS`] realms of [`NAMESPACES`] namespaces each.
//!
//! Each round builds each arm's store afresh and writes one value into every
//! namespace, in realm order, on this thread. Then, untimed passes first:
//!
//! - **a graph's open**: each namespace in turn, its hasher and its MAC
//!   fetched, timed as one;
//! - **a first seal**: on a writer thread of its own, so its shard holds no
//!   sealer, one value written into each namespace in turn, each its first
//!   seal there, timed.
//!
//! Arm identity, both ways, from traced passes over the same namespaces in
//! the same order after the timed ones: the pressed arm's opens unwrap keys
//! the ring had let go (`keyring.keys unwrapped`) and evict others
//! (`keyring.resident keys evicted`), its first seals derive keys the ring
//! had let go (`keyring.namespace keys derived`); the roomy arm's do neither.
//! A writer thread proves its shard was fresh by its first put into a
//! namespace this thread had written: that put takes a nonce stream
//! (`keyring.nonce streams handed out`), which a shard holding the
//! namespace's sealer would not.
//!
//! A measurement, not a gate:
//!
//! ```text
//! cargo test --release -p engram-store \
//!   --test what_key_cache_pressure_costs_a_graph_open_and_a_first_seal -- --ignored --nocapture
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
use std::sync::Arc;
use std::time::Instant;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

/// Tenants, and the namespaces each writes: 40 × (1 + 2 × 4) = 360 live keys,
/// past the pressed ring's 64.
const REALMS: u32 = 40;
const NAMESPACES: u32 = 4;
/// The pressed ring's cap: the fewest keys a server takes
/// (`engram_server::config::MIN_RESIDENT_KEYS`).
const PRESSED: usize = 64;
const ROUNDS: usize = 7;

const UNWRAPPED: &str = "keyring.keys unwrapped";
const EVICTED: &str = "keyring.resident keys evicted";
const DERIVED: &str = "keyring.namespace keys derived";
const STREAMS: &str = "keyring.nonce streams handed out";

fn store(max_resident: usize) -> (Store, Arc<AtRest>) {
    let rng = Arc::new(SystemKeyRng::new());
    let at_rest = AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [2; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig { max_resident, ..KeyRingConfig::default() },
        )),
        Arc::new(|| 1),
    );
    (Store::with_at_rest(Arc::clone(&at_rest)), at_rest)
}

fn px(realm: u32, ns: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(ns),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// Every namespace, realm by realm.
fn graphs() -> Vec<(u32, u32)> {
    (1..=REALMS).flat_map(|r| (1..=NAMESPACES).map(move |ns| (r, ns))).collect()
}

fn put(store: &Store, (r, ns): (u32, u32), key: u32) {
    store.put(&px(r, ns), &key.to_be_bytes(), StoredValue::Plain(vec![7; 96])).expect("put");
}

/// Each graph's open, timed, ns.
fn opens(at_rest: &AtRest, order: &[(u32, u32)]) -> Vec<f64> {
    order
        .iter()
        .map(|&(r, ns)| {
            let t = Instant::now();
            let h = at_rest.name_hasher(Realm(r), Namespace(ns)).expect("the hasher");
            let m = at_rest.structure_mac(Realm(r), Namespace(ns)).expect("the MAC");
            let ns_taken = t.elapsed().as_nanos() as f64;
            std::hint::black_box((h, m));
            ns_taken
        })
        .collect()
}

/// On a writer thread whose shard holds no sealer of this store's: proved
/// by a put into `(1, 1)`, which takes a nonce stream only on such a shard.
/// A thread is given a shard in turn, sixteen of them, so one can land on a
/// shard an earlier writer of this store used; it then hands back nothing,
/// and the next thread is tried. Then each graph's first seal, timed (ns) or
/// traced.
fn first_seals(store: &Store, order: &[(u32, u32)], key: u32, traced: bool) -> (Vec<f64>, BTreeMap<String, u64>) {
    for _ in 0..32 {
        if let Some(done) = first_seals_on_a_thread(store, order, key, traced) {
            return done;
        }
    }
    panic!("no writer thread of 32 found a shard holding no sealer of this store's: its seals would not be first");
}

fn first_seals_on_a_thread(
    store: &Store,
    order: &[(u32, u32)],
    key: u32,
    traced: bool,
) -> Option<(Vec<f64>, BTreeMap<String, u64>)> {
    std::thread::scope(|s| {
        s.spawn(|| {
            let ((), fresh) = engram_observe::with_trace(|| put(store, (1, 1), key));
            if fresh.counters().get(STREAMS).copied().unwrap_or(0) == 0 {
                return None;
            }
            Some(if traced {
                let ((), trace) = engram_observe::with_trace(|| {
                    for &g in order {
                        put(store, g, key);
                    }
                });
                (Vec::new(), trace.counters().clone())
            } else {
                let timed = order
                    .iter()
                    .map(|&g| {
                        let t = Instant::now();
                        put(store, g, key);
                        t.elapsed().as_nanos() as f64
                    })
                    .collect();
                (timed, BTreeMap::new())
            })
        })
        .join()
        .expect("the writer")
    })
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// One round of one arm: (opens' median ns, first seals' median ns), its
/// identity asserted.
fn round(arm: &str, max_resident: usize) -> (f64, f64) {
    let (store, at_rest) = store(max_resident);
    let all = graphs();
    for &g in &all {
        put(&store, g, 0);
    }
    // (1, 1) proves each writer's shard fresh, so it is not timed.
    let order: Vec<(u32, u32)> = all.into_iter().filter(|g| *g != (1, 1)).collect();
    let open = median(opens(&at_rest, &order)).0;
    let seal = median(first_seals(&store, &order, 1, false).0).0;
    // The identity, from the same passes again, traced.
    let ((), opened) = engram_observe::with_trace(|| {
        std::hint::black_box(opens(&at_rest, &order));
    });
    let (_, sealed) = first_seals(&store, &order, 2, true);
    let opened = opened.counters();
    let (unwrapped, evicted, derived) = (count(opened, UNWRAPPED), count(opened, EVICTED), count(&sealed, DERIVED));
    if max_resident == PRESSED {
        assert!(
            unwrapped > 0 && evicted > 0 && derived > 0,
            "the {arm} arm pressed nothing: its opens unwrapped {unwrapped} and evicted {evicted}, its first seals \
             derived {derived}"
        );
    } else {
        assert!(
            unwrapped == 0 && evicted == 0 && derived == 0,
            "the {arm} arm missed keys: its opens unwrapped {unwrapped} and evicted {evicted}, its first seals \
             derived {derived}"
        );
    }
    assert!(at_rest.ring().resident().len() <= max_resident, "the {arm} ring held past its cap");
    (open, seal)
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_key_cache_pressure_costs_a_graph_open_and_a_first_seal() {
    let arms = [("roomy", KeyRingConfig::default().max_resident), ("pressed", PRESSED)];
    let mut got: [(Vec<f64>, Vec<f64>); 2] = Default::default();
    for r in 0..ROUNDS {
        let order: [usize; 2] = if r % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let (open, seal) = round(arms[i].0, arms[i].1);
            got[i].0.push(open);
            got[i].1.push(seal);
        }
    }
    println!(
        "M26 (L-1120): {REALMS} realms of {NAMESPACES} namespaces, {} graphs, the ring at {} (roomy) and {PRESSED} \
         (pressed) keys; {ROUNDS} rounds interleaved, each round's per-graph median, then their median [range]:",
        REALMS * NAMESPACES - 1,
        arms[0].1
    );
    for (what, pick) in [("a graph's open (hasher + MAC)", 0usize), ("a writer's first seal (one put)", 1)] {
        let col = |i: usize| if pick == 0 { got[i].0.clone() } else { got[i].1.clone() };
        let (rm, rl, rh) = median(col(0));
        let (pm, pl, ph) = median(col(1));
        println!(
            "  {what:<34} roomy {rm:>8.0} ns [{rl:.0}-{rh:.0}]   pressed {pm:>8.0} ns [{pl:.0}-{ph:.0}]   \
             pressed - roomy {:+.0} ns",
            pm - rm
        );
    }
}
