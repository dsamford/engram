#![allow(clippy::disallowed_methods)]
//! A restart keeps whose records a checkpoint released (ledger L-1713).
//!
//! A log tells a change feed whose records it released from memory, so a
//! release that took only another tenant's records refuses no position of
//! this tenant's (ledger L-1575). A log reopened from a checkpointed file
//! could not say whose records lay below the file's first record, and
//! counted them every tenant's: after a restart a tenant's position from
//! before the file was refused, a tenant that lost nothing included. A
//! checkpoint now writes, beside the file it rotated, each tenant's newest
//! commit timestamp below the file, bound to the file's anchor and tagged —
//! MACed with the log's beacon key in a store that seals at rest — and the
//! open of that file reads them.
//!
//! The controls: the tenant whose records went after the position is still
//! refused, a tenant's position before its own released records is refused,
//! and stamps not of the file, not whole, or hashed where a MAC is required
//! are passed over, so every tenant's position before the file is refused
//! as before.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{ReleaseStamps, Unattributed, Wal, release_stamps_path};
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-release-stamps-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    fn wal(&self) -> PathBuf {
        self.0.join("engram.wal")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The tenant that writes first, and whose position is after every record
/// of its own.
const QUIET: (Realm, Namespace) = (Realm(8), Namespace(1));
/// The tenant that writes after that position.
const BUSY: (Realm, Namespace) = (Realm(7), Namespace(1));

fn at((realm, namespace): (Realm, Namespace)) -> KeyPrefix {
    KeyPrefix {
        realm,
        namespace,
        kind: Kind::NODE,
        partition: Partition(0),
    }
}

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

type Opened = (Store, Arc<engram_store::paged::BlockCache>);

fn open(d: &Dir, at_rest: Option<&Arc<AtRest>>) -> Opened {
    Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.wal(), at_rest.cloned()).expect("open the paged directory")
}

fn settle(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
}

/// The quiet tenant's ten records, its position after them, the busy
/// tenant's ten after that, and a checkpoint that takes every one of them
/// out of the file and out of memory. Returns the quiet tenant's position
/// and the store's clock before its records.
fn released(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>) -> (u64, u64) {
    let before = store.now_ts();
    for i in 0..10u32 {
        store.put(&at(QUIET), &i.to_be_bytes(), StoredValue::Plain(b"quiet".to_vec())).expect("put");
    }
    let position = store.now_ts();
    for i in 0..10u32 {
        store.put(&at(BUSY), &i.to_be_bytes(), StoredValue::Plain(b"busy".to_vec())).expect("put");
    }
    settle(store, dir, cache);
    // The premise, in the same life of the store: released by tenant.
    assert!(!store.log_released_after(QUIET.0, QUIET.1, position, u64::MAX), "the premise: in one life it is answered");
    assert!(store.log_released_after(BUSY.0, BUSY.1, position, u64::MAX), "the premise: the busy tenant's went after it");
    (position, before)
}

#[test]
fn a_tenants_position_after_its_released_records_is_answered_after_a_restart() {
    for sealed in [false, true] {
        let what = if sealed { "sealed" } else { "plain" };
        let d = Dir::new(what);
        let ar = sealed.then(|| AtRest::new(ring(), Arc::new(|| 1_000)));
        let (store, cache) = open(&d, ar.as_ref());
        let (position, before) = released(&store, &d.0, &cache);
        drop((store, cache));

        let (reopened, _cache) = open(&d, ar.as_ref());
        assert!(
            !reopened.log_released_after(QUIET.0, QUIET.1, position, u64::MAX),
            "{what}: after a restart a tenant's position after every record of its own below the file is refused"
        );
        assert!(
            reopened.log_released_after(BUSY.0, BUSY.1, position, u64::MAX),
            "{what}: after a restart the busy tenant's position before records that went is answered"
        );
        assert!(
            reopened.log_released_after(QUIET.0, QUIET.1, before, u64::MAX),
            "{what}: after a restart the quiet tenant's position before its own records that went is answered"
        );
    }
}

/// The change feed's window kept in memory across the checkpoint
/// (`--keep-full-log`, `--cdc-retain` on a paged server): records below the
/// file that memory still holds were never released from it, and the stamps
/// take their tenants from memory too. Kept whole, and kept in part — the
/// quiet tenant's records released, the busy tenant's held — a restart
/// refuses each tenant's position before its records below the file, and
/// answers the quiet tenant's after its own. A tenant left out of the stamps
/// would have its positions answered short.
#[test]
fn a_restart_keeps_whose_records_the_window_held_below_the_file() {
    for (what, whole) in [("the whole window kept", true), ("part of it kept", false)] {
        for sealed in [false, true] {
            let what = format!("{what}, {}", if sealed { "sealed" } else { "plain" });
            let d = Dir::new("kept");
            let ar = sealed.then(|| AtRest::new(ring(), Arc::new(|| 1_000)));
            let (store, cache) = open(&d, ar.as_ref());
            let before = store.now_ts();
            for i in 0..10u32 {
                store.put(&at(QUIET), &i.to_be_bytes(), StoredValue::Plain(b"quiet".to_vec())).expect("put");
            }
            let position = store.now_ts();
            let busy_from = store.log_len();
            for i in 0..10u32 {
                store.put(&at(BUSY), &i.to_be_bytes(), StoredValue::Plain(b"busy".to_vec())).expect("put");
            }
            store.set_log_kept_at_checkpoint(if whole { u64::MAX } else { store.log_len() - busy_from });
            settle(&store, &d.0, &cache);
            // The premise: memory holds the busy tenant's records below the
            // file, every one of them, and — kept in part — none of the quiet
            // tenant's.
            let file_from = Wal::read_anchor(&d.wal()).expect("the file's anchor").first_seq;
            assert!(file_from > busy_from, "{what}: the premise: the file begins past the busy tenant's records");
            if whole {
                assert_eq!(store.log_earliest(), 0, "{what}: the premise: the window holds every record");
            } else {
                assert_eq!(store.log_earliest(), busy_from, "{what}: the premise: the window holds the busy tenant's alone");
            }
            drop((store, cache));

            let (reopened, _cache) = open(&d, ar.as_ref());
            assert!(
                reopened.log_released_after(BUSY.0, BUSY.1, position, u64::MAX),
                "{what}: after a restart the busy tenant's position before its records below the file, which memory \
                 held, is answered short"
            );
            assert!(
                !reopened.log_released_after(QUIET.0, QUIET.1, position, u64::MAX),
                "{what}: after a restart the quiet tenant's position after every record of its own is refused"
            );
            assert!(
                reopened.log_released_after(QUIET.0, QUIET.1, before, u64::MAX),
                "{what}: after a restart the quiet tenant's position before its own records is answered short"
            );
        }
    }
}

/// A tenant whose realm was shredded is left out of the stamps the next
/// checkpoint writes, and its release is forgotten in memory: its number is
/// retired and no feed of it is served again, and kept, every tenant that
/// ever wrote would stay in the stamps file, and in the copy of them each
/// checkpoint takes under the log latch, for good. The tenant still serving
/// keeps its stamp.
#[test]
fn a_shredded_realms_tenant_is_left_out_of_the_stamps() {
    let d = Dir::new("retired");
    let (store, cache) = open(&d, None);
    let (position, _) = released(&store, &d.0, &cache);
    let stamped = |d: &Dir| {
        let anchor = Wal::read_anchor(&d.wal()).expect("the file's anchor");
        ReleaseStamps::read(&d.wal(), anchor, None).expect("the stamps of the file")
    };
    assert!(stamped(&d).by_tenant.contains_key(&BUSY), "the premise: the busy tenant is stamped");
    store.drop_realm_rows(BUSY.0);
    store.put(&at(QUIET), &99u32.to_be_bytes(), StoredValue::Plain(b"later".to_vec())).expect("put");
    settle(&store, &d.0, &cache);
    let stamps = stamped(&d);
    assert!(!stamps.by_tenant.contains_key(&BUSY), "a shredded realm's tenant is still stamped: {stamps:?}");
    assert!(stamps.by_tenant.contains_key(&QUIET), "the tenant still serving lost its stamp: {stamps:?}");
    assert!(
        !store.log_released_after(BUSY.0, BUSY.1, position, u64::MAX),
        "the shredded realm's release is still kept in memory"
    );
    assert!(
        store.log_released_after(QUIET.0, QUIET.1, position, u64::MAX),
        "the tenant still serving lost the release of its record after the position"
    );
}

/// Stamps passed over: not of the file, altered, or — in a store that seals
/// at rest — hashed rather than MACed, as a writer without the keys would
/// write them. Each leaves every position before the file refused.
#[test]
fn stamps_not_of_the_file_or_not_whole_or_not_keyed_are_passed_over() {
    type Spoil = fn(&Dir);
    let spoils: [(&str, bool, Spoil); 4] = [
        ("altered", false, |d| {
            let p = release_stamps_path(&d.wal());
            let mut b = std::fs::read(&p).expect("the stamps were written");
            let i = b.len() / 2;
            b[i] ^= 1;
            std::fs::write(&p, b).expect("write");
        }),
        ("cut short", false, |d| {
            let p = release_stamps_path(&d.wal());
            let b = std::fs::read(&p).expect("the stamps were written");
            std::fs::write(&p, &b[..b.len() - 1]).expect("write");
        }),
        ("of another file", false, |d| {
            let anchor = Wal::read_anchor(&d.wal()).expect("the file's anchor");
            let mut other = anchor;
            other.first_seq += 1;
            let forged = ReleaseStamps {
                anchor: other,
                by_tenant: Default::default(),
                unattributed: Unattributed::None,
            };
            forged.write(&d.wal(), None).expect("write");
        }),
        ("hashed where a MAC is required", true, |d| {
            // What a writer without the keys can write: this file's anchor,
            // and a busy tenant that lost nothing.
            let anchor = Wal::read_anchor(&d.wal()).expect("the file's anchor");
            let forged = ReleaseStamps {
                anchor,
                by_tenant: Default::default(),
                unattributed: Unattributed::None,
            };
            forged.write(&d.wal(), None).expect("write");
        }),
    ];
    for (what, sealed, spoil) in spoils {
        let d = Dir::new("spoiled");
        let ar = sealed.then(|| AtRest::new(ring(), Arc::new(|| 1_000)));
        let (store, cache) = open(&d, ar.as_ref());
        let (position, _) = released(&store, &d.0, &cache);
        drop((store, cache));
        spoil(&d);

        let (reopened, _cache) = open(&d, ar.as_ref());
        assert!(
            reopened.log_released_after(BUSY.0, BUSY.1, position, u64::MAX),
            "{what}: stamps that cannot be trusted were read, and a position before records that went is answered"
        );
        assert!(
            reopened.log_released_after(QUIET.0, QUIET.1, position, u64::MAX),
            "{what}: stamps that cannot be trusted were read"
        );
    }
}
