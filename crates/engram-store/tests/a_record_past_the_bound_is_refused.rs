//! A put that would log more than the store's bound for one value is refused
//! by name before anything of it is logged or published, at each of the four
//! puts; the bound is lowered only; and a record the store already holds past
//! it is read, compacted and replayed as before (ledger L-2402). The bound
//! runs at 1 MiB through its lever: nothing here allocates near 1 GiB.

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{MAX_RECORD_BYTES, Store, StoreError, StoredValue};

const BOUND: usize = 1 << 20;
const BODY: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 7];

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// A value whose put logs `bytes`: `4 + body + value`.
fn logging(bytes: usize, fill: u8) -> StoredValue {
    StoredValue::Plain(vec![fill; bytes - 4 - BODY.len()])
}

fn counted(trace: &engram_observe::Trace, what: &str) -> u64 {
    trace.counters().get(what).copied().unwrap_or(0)
}

fn refused<T: std::fmt::Debug>(r: Result<T, StoreError>, bytes: usize, bound: usize) {
    match r {
        Err(e @ StoreError::RecordTooLarge { .. }) => {
            assert_eq!(e, StoreError::RecordTooLarge { bytes, bound });
            assert!(e.to_string().contains("past the store's bound"), "{e}");
        }
        other => panic!("a put of {bytes} bytes under a bound of {bound} was not refused by name: {other:?}"),
    }
}

#[test]
fn the_bound_is_lowered_only() {
    let s = Store::new();
    assert_eq!(s.max_record_bytes(), MAX_RECORD_BYTES);
    s.set_max_record_bytes(usize::MAX);
    assert_eq!(s.max_record_bytes(), MAX_RECORD_BYTES, "a caller raised the bound");
    s.set_max_record_bytes(BOUND);
    assert_eq!(s.max_record_bytes(), BOUND);
}

#[test]
fn each_put_past_the_bound_is_refused_by_name_and_leaves_nothing() {
    let s = Store::new();
    s.set_max_record_bytes(BOUND);
    let p = prefix();
    let log = s.log_len();
    let metric = engram_store::RECORDS_REFUSED_PAST_BOUND.load(std::sync::atomic::Ordering::Relaxed);
    let ((), trace) = engram_observe::with_trace(|| {
        refused(s.put(&p, BODY, logging(BOUND + 1, 1)), BOUND + 1, BOUND);
        refused(s.put_unlogged(&p, BODY, logging(BOUND + 1, 2)), BOUND + 1, BOUND);
        let mut t = s.begin();
        refused(t.put(&p, BODY, logging(BOUND + 1, 3)), BOUND + 1, BOUND);
        refused(t.put_volatile(&p, BODY, logging(BOUND + 1, 4)), BOUND + 1, BOUND);
        drop(t);
    });
    assert_eq!(counted(&trace, "store.a record past the bound was refused"), 4);
    assert!(
        engram_store::RECORDS_REFUSED_PAST_BOUND.load(std::sync::atomic::Ordering::Relaxed) >= metric + 4,
        "the metric did not count the refusals"
    );
    assert_eq!(s.log_len(), log, "a refused put was logged");
    assert_eq!(s.get(&p, BODY), None, "a refused put was published");
    // At the bound, each is taken.
    s.put(&p, BODY, logging(BOUND, 5)).expect("a put at the bound");
    assert_eq!(s.get(&p, BODY).map(|v| v.len()), Some(BOUND - 4 - BODY.len()));
    s.put_unlogged(&p, BODY, logging(BOUND, 6)).expect("an unlogged put at the bound");
    let mut t = s.begin();
    t.put(&p, BODY, logging(BOUND, 7)).expect("a transaction's put at the bound");
    t.commit().expect("commit");
    assert_eq!(s.get(&p, BODY).and_then(|v| v.first().copied()), Some(7));
}

/// A record written under a higher bound stays what it was under a lower
/// one: read, sealed and compacted, replayed by a reopen and compacted again.
/// Only a new put of it is refused.
#[test]
fn a_record_already_past_the_bound_is_read_compacted_and_replayed() {
    let dir = std::env::temp_dir().join(format!("engram-record-bound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("engram.wal");
    let p = prefix();
    let StoredValue::Plain(big) = logging(2 * BOUND, 9) else {
        unreachable!()
    };
    {
        let s = Store::open_wal(&path).expect("open");
        s.set_max_record_bytes(2 * BOUND);
        s.put(&p, BODY, StoredValue::Plain(big.clone())).expect("a put under the bound of its day");
        s.set_max_record_bytes(BOUND);
        assert_eq!(s.get(&p, BODY).as_deref(), Some(&big[..]));
        s.seal();
        s.compact_all();
        assert_eq!(s.get(&p, BODY).as_deref(), Some(&big[..]), "compacted");
        refused(s.put(&p, BODY, StoredValue::Plain(big.clone())), 2 * BOUND, BOUND);
    }
    let s = Store::open_wal(&path).expect("reopen");
    s.set_max_record_bytes(BOUND);
    assert_eq!(s.get(&p, BODY).as_deref(), Some(&big[..]), "replayed");
    s.seal();
    s.compact_all();
    assert_eq!(s.get(&p, BODY).as_deref(), Some(&big[..]), "replayed and compacted");
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
