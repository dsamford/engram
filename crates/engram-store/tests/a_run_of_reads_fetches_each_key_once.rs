#![allow(clippy::disallowed_methods)]
//! A run of sealed reads — a scan, a gather, a span walk, the replay of a
//! log — asks the key ring once for each key it meets, not once for each
//! value it opens (remediation plan V5): one opener is carried through the
//! run and keeps the keys it has fetched. The key view is still asked for
//! every value, and a destruction recorded in the middle of a run is still
//! met by the rest of it (the ring's key-change count tells the opener to ask
//! again).
//!
//! A lookup is counted as the ring counts one: a cache hit, an unwrap or a
//! derivation.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{AtRest, LogOpener, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-runkeys-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at_rest() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1_000),
    )
}

fn px(ns: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(ns),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn value(i: u32) -> Vec<u8> {
    format!("the value of row {i}, sealed at rest").into_bytes()
}

/// What the ring was asked for: hits, unwraps and derivations.
fn lookups(t: &Trace) -> u64 {
    ["keyring.cache hits", "keyring.keys unwrapped", "keyring.namespace keys derived"]
        .iter()
        .map(|c| t.counters().get(*c).copied().unwrap_or(0))
        .sum()
}

fn opened(t: &Trace) -> u64 {
    t.counters().get("store.values opened at rest").copied().unwrap_or(0)
}

/// A hundred rows of one namespace, under one key, in a paged segment whose
/// blocks hold them sealed: a scan opens each and asks the ring once.
#[test]
fn a_block_of_one_namespace_fetches_its_key_once() {
    let store = Store::with_at_rest(at_rest());
    for i in 0..100u32 {
        store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
    }
    let d = Dir::new("block");
    store.into_paged(&d.0, 1 << 20).expect("paged");
    let (rows, t) = with_trace(|| store.scan(&px(1)));
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[7].1, value(7));
    assert_eq!(opened(&t), 100, "the scan opened every row it returned");
    assert_eq!(
        lookups(&t),
        1,
        "a scan of a hundred rows of one namespace under one key asked the key ring {} times",
        lookups(&t)
    );
}

/// A run meets values under several keys, interleaved — two namespaces and
/// two generations in the replay of a log, two generations in a gather and a
/// span walk — and asks the ring for each of them once.
#[test]
fn a_run_of_reads_fetches_each_key_once() {
    let ar = at_rest();
    let d = Dir::new("run");
    let wal = d.0.join("engram.wal");
    {
        let (store, _cache) =
            Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("open");
        // The even rows of namespace 1 under its first generation, the odd
        // ones under its second; namespace 2's rows between namespace 1's.
        for i in (0..100u32).step_by(2) {
            store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
        }
        ar.rotate(Realm(1)).expect("rotate");
        for i in (1..100u32).step_by(2) {
            store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
            store.put(&px(2), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
        }
    }

    // The replay of the log, as the store opens: namespace 2's records
    // between namespace 1's, under three keys in all.
    let (_reopened, t) = with_trace(|| {
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("reopen")
    });
    assert_eq!(opened(&t), 150, "the replay opened every record");
    assert_eq!(lookups(&t), 3, "the replay of a log under three keys asked the key ring {} times", lookups(&t));

    // Paged segments seal under the generation current when they are
    // written: the even rows in one under a generation, the odd ones in a
    // newer one under the next, so a read in key order meets the two keys in
    // turn.
    let paged = Dir::new("paged");
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&paged.0, 1 << 20, &paged.0.join("engram.wal"), Some(Arc::clone(&ar)))
            .expect("open");
    for parity in [0u32, 1] {
        for i in (parity..100u32).step_by(2) {
            store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
        }
        store.seal();
        store.spill_sealed_into(&paged.0, &cache).expect("spill");
        ar.rotate(Realm(1)).expect("rotate");
    }
    let (got, t) = with_trace(|| {
        let mut got = Vec::new();
        store.get_many_with(&px(1), (0..100u32).map(u32::to_be_bytes), |i, b| got.push((i, b.to_vec())));
        got
    });
    assert_eq!(got.len(), 100);
    assert!(got.iter().all(|(i, b)| *b == value(*i as u32)));
    assert_eq!(opened(&t), 100);
    assert_eq!(
        lookups(&t),
        2,
        "a gather of a hundred rows under two keys, interleaved, asked the key ring {} times",
        lookups(&t)
    );

    let (n, t) = with_trace(|| {
        let mut n = 0u32;
        store.for_each_span(&px(1), &[], u64::MAX, &mut |_, v| {
            assert!(v.starts_with(b"the value of row"));
            n += 1;
            true
        });
        n
    });
    assert_eq!(n, 100);
    assert_eq!(
        lookups(&t),
        2,
        "a span walk of a hundred rows under two keys, interleaved, asked the key ring {} times",
        lookups(&t)
    );
}

/// A change feed's read of the log is a run too: its entries, opened through
/// one [`LogOpener`], ask the ring once for each key they meet — two
/// namespaces' entries, interleaved, two keys.
#[test]
fn a_run_of_log_entries_fetches_each_key_once() {
    let store = Store::with_at_rest(at_rest());
    for i in 0..50u32 {
        store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
        store.put(&px(2), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
    }
    let entries = store.log_tail(0);
    let (values, t) = with_trace(|| {
        let mut run = LogOpener::default();
        entries
            .iter()
            .filter_map(|e| store.log_entry_opened_in(e, &mut run).expect("opens").and_then(|(_, v)| v))
            .collect::<Vec<_>>()
    });
    assert_eq!(values.len(), 100, "the run opened every entry");
    assert!(values.iter().all(|v| v.starts_with(b"the value of row")));
    assert_eq!(
        lookups(&t),
        2,
        "a run of a hundred log entries of two namespaces, interleaved, asked the key ring {} times",
        lookups(&t)
    );
}

/// What a run keeps is no licence past a destruction: a shred recorded in
/// the middle of a span walk refuses the rest of it, as it refuses a running
/// statement — the ring's key-change count moved, and the opener asks again.
#[test]
fn a_shred_recorded_in_the_middle_of_a_run_refuses_the_rest_of_it() {
    let ar = at_rest();
    let store = Store::with_at_rest(Arc::clone(&ar));
    for i in 0..100u32 {
        store.put(&px(1), &i.to_be_bytes(), StoredValue::Plain(value(i))).expect("put");
    }
    let d = Dir::new("shred");
    store.into_paged(&d.0, 1 << 20).expect("paged");
    let mut n = 0u32;
    store.for_each_span(&px(1), &[], u64::MAX, &mut |_, _| {
        n += 1;
        if n == 10 {
            ar.shred(Realm(1)).expect("shred");
        }
        true
    });
    assert_eq!(n, 10, "a span walk opened {} rows after its realm's shred was recorded", n - 10);
}
