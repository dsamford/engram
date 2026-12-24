#![allow(clippy::disallowed_methods)]
//! Decrypt at the consumer (security milestone §6.4, security plan P8,
//! remediation plan V6): ciphertext flows through the span merge unopened,
//! and a value is opened when the merge hands its row to the visitor. A read
//! that stops early therefore opens no value past its stop, and a version
//! shadowed by a newer one is never opened at all: values opened never
//! exceed rows visited.
//!
//! The state is the one SF10 #3 reproduced, where span reads materialised
//! whole ranges and ignored an early stop: several paged segments, sealed at
//! rest, whose rows interleave, some shadowing others, and a live tail beside
//! them. A paged segment's range is still materialised for the merge, and if
//! opening sat there every discarded row would pay an AEAD open. A single
//! paged segment with no tail is walked by a stream of its own, and is held
//! to the same rule.
//!
//! An open is counted as the store counts one (`store.values opened at
//! rest`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-p8-{tag}-{}-{}",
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
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1_000),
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

/// Bodies sort as the rows are numbered.
fn body(i: u32) -> [u8; 4] {
    i.to_be_bytes()
}

fn value(i: u32, from: &str) -> Vec<u8> {
    format!("row {i}, written {from}").into_bytes()
}

fn opened(t: &Trace) -> u64 {
    t.counters().get("store.values opened at rest").copied().unwrap_or(0)
}

/// Rows segments hold.
const ROWS: u32 = 300;
/// Rows only the live tail holds, after the segments'.
const TAIL_ONLY: u32 = 20;

/// Where row `i` is read from in the store [`interleaved`] builds: the
/// source holding its newest version.
fn newest(i: u32) -> &'static str {
    if i >= ROWS || i.is_multiple_of(50) {
        "in the tail"
    } else if i.is_multiple_of(30) {
        "into the third segment"
    } else {
        match i % 3 {
            0 => "into the first segment",
            1 => "into the second segment",
            _ => "into the third segment",
        }
    }
}

/// Three paged segments sealed at rest, whose rows interleave — the first
/// holds every third row, the second the next, the third the rest and a
/// newer version of every tenth of the first's — and a live tail holding
/// rows of its own and a newer version of every fiftieth row.
fn interleaved(d: &Dir) -> Store {
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest())).expect("open");
    for (seg, from) in ["into the first segment", "into the second segment", "into the third segment"]
        .into_iter()
        .enumerate()
    {
        let seg = seg as u32;
        for i in (seg..ROWS).step_by(3) {
            store.put(&px(), &body(i), StoredValue::Plain(value(i, from))).expect("put");
        }
        if seg == 2 {
            for i in (0..ROWS).step_by(30) {
                store.put(&px(), &body(i), StoredValue::Plain(value(i, from))).expect("put");
            }
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
    }
    for i in (0..ROWS).step_by(50).chain(ROWS..ROWS + TAIL_ONLY) {
        store.put(&px(), &body(i), StoredValue::Plain(value(i, "in the tail"))).expect("put");
    }
    assert_eq!(store.segment_count(), 3, "the store holds three segments");
    assert_eq!(store.resident_segment_count(), 0, "every segment is paged, its values sealed at rest");
    store
}

/// A span read of `store` whose visitor stops after `k` rows: the rows it
/// was handed, what the read says it visited, and the trace.
fn stopping_after(store: &Store, k: usize) -> (Vec<(u32, Vec<u8>)>, u64, Trace) {
    let ((rows, visited), t) = with_trace(|| {
        let mut rows = Vec::new();
        let visited = store.for_each_span(&px(), &[], u64::MAX, &mut |b, v| {
            rows.push((u32::from_be_bytes(b.try_into().expect("a row's body")), v.to_vec()));
            rows.len() < k
        });
        (rows, visited)
    });
    (rows, visited, t)
}

#[test]
fn an_early_stopping_span_read_opens_no_value_it_does_not_return() {
    let d = Dir::new("merge");
    let store = interleaved(&d);
    let span = (ROWS + TAIL_ONLY) as usize;

    // Stopped after ten rows: the first ten, each from its newest source,
    // and no value opened but theirs.
    let (rows, visited, t) = stopping_after(&store, 10);
    assert_eq!(rows.len(), 10, "the visitor was handed rows after it stopped the read");
    assert_eq!(visited, 10);
    for (i, v) in &rows {
        assert_eq!(*v, value(*i, newest(*i)), "row {i} was not read from its newest version");
    }
    let from_segments = rows.iter().filter(|(i, _)| newest(*i) != "in the tail").count() as u64;
    eprintln!(
        "[P8] three sealed segments and a live tail, {span} rows, stopped after 10: {visited} visited, \
         {from_segments} of them from segments, {} opened",
        opened(&t)
    );
    assert!(from_segments > 0, "the read returned no row from a sealed segment, so it opened nothing to count");
    assert!(
        opened(&t) <= visited,
        "a span read stopped after {visited} rows of {span} opened {} values: it opened values it never returned",
        opened(&t)
    );
    assert_eq!(
        opened(&t),
        from_segments,
        "a span read stopped after {visited} rows opened {} values, and returned {from_segments} from a sealed segment",
        opened(&t)
    );

    // Stopped after one row: one open at most, whatever the span holds.
    let (rows, _, t) = stopping_after(&store, 1);
    assert_eq!(rows.len(), 1);
    assert!(opened(&t) <= 1, "a span read stopped after one row of {span} opened {} values", opened(&t));

    // Read to the end: each row opened once, from its newest version, and a
    // version a newer one shadows — in a newer segment or in the tail — is
    // never opened. The tail holds its rows in the clear, as memory does.
    let (rows, visited, t) = stopping_after(&store, usize::MAX);
    assert_eq!(rows.len(), span, "the span holds every row once");
    assert_eq!(visited, span as u64);
    let from_segments = rows.iter().filter(|(i, _)| newest(*i) != "in the tail").count() as u64;
    eprintln!(
        "[P8] three sealed segments and a live tail, {span} rows, read to the end: {visited} visited, \
         {from_segments} of them from segments, {} opened",
        opened(&t)
    );
    assert_eq!(
        opened(&t),
        from_segments,
        "a span read of {span} rows, {from_segments} of them from sealed segments, opened {} values: \
         a shadowed version was opened, or a row twice",
        opened(&t)
    );
}

/// A single paged segment with no tail is walked by a stream of its own,
/// block by block, rather than by the merge: its early stop opens nothing
/// past the stop either.
#[test]
fn an_early_stopping_walk_of_one_paged_segment_opens_no_value_it_does_not_return() {
    let d = Dir::new("stream");
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(at_rest())).expect("open");
    for i in 0..ROWS {
        store.put(&px(), &body(i), StoredValue::Plain(value(i, "into the segment"))).expect("put");
    }
    store.seal();
    store.spill_sealed_into(&d.0, &cache).expect("spill");
    assert_eq!(store.segment_count(), 1);
    assert_eq!(store.resident_segment_count(), 0);

    let (rows, visited, t) = stopping_after(&store, 10);
    eprintln!("[P8] one sealed segment, {ROWS} rows, stopped after 10: {visited} visited, {} opened", opened(&t));
    assert_eq!(rows.len(), 10, "the visitor was handed rows after it stopped the walk");
    assert_eq!(visited, 10);
    assert!(rows.iter().all(|(i, v)| *v == value(*i, "into the segment")));
    assert_eq!(
        opened(&t),
        10,
        "a walk of one segment stopped after 10 rows of {ROWS} opened {} values",
        opened(&t)
    );

    let (rows, _, t) = stopping_after(&store, usize::MAX);
    assert_eq!(rows.len(), ROWS as usize);
    assert_eq!(opened(&t), u64::from(ROWS), "a walk of {ROWS} sealed rows opened {} values", opened(&t));
}
