#![allow(clippy::disallowed_methods)]
//! A store's open says what it did with each range-index sidecar in its
//! directory (ledger L-2225).
//!
//! A file the open does not load is one no graph can adopt, or refuse, at
//! its warm: the index is built again. Each way a file was not loaded was
//! counted only by `counted!`, which a serving build records nowhere. On
//! A loaded server three starts running adopted none of the 502 label indexes
//! persisted before them and refused none, built all of them again, and
//! nothing said whether the open had loaded a single file.
//!
//! Here a directory holds one file a store loads and one of each kind it
//! does not; the open's report names each, and its text is what a server's
//! start prints.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, IndexDef, IndexSidecarsAtOpen, PropertyId, RangeIndex, Record, Store, StoredValue, scoped_index_sidecar_name};

const PROP: PropertyId = PropertyId(7);
const TOKEN: u32 = 7;
const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-idx-open-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn group() -> KeyPrefix {
    KeyPrefix { realm: REALM, namespace: NS, kind: Kind::NODE, partition: Partition(1) }
}

/// An index over three rows of a store, as a warm would have built it.
fn an_index() -> (Store, RangeIndex) {
    let s = Store::new();
    for (i, body) in [&b"a"[..], b"b", b"c"].into_iter().enumerate() {
        let mut value = vec![Tag::INT64.byte()];
        value.extend_from_slice(&(i as i64).to_le_bytes());
        let mut r = Record::new();
        r.set(PROP, value);
        s.put(&group(), body, StoredValue::Plain(r.encode())).expect("row");
    }
    let idx = RangeIndex::build(&s, &group(), IndexDef::new(TOKEN, PROP), s.now_ts());
    (s, idx)
}

fn ring(key: u8) -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [key; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1_000),
    )
}

/// ONE FILE LOADED, AND EACH OTHER NAMED BY WHY IT WAS NOT, in a store that
/// does not seal: a file bound to its name is loaded; a copy of it under
/// another label's name, a file of no magic, one whose image fails its
/// check, and one named with no coordinate are each counted for their
/// reason. The file loaded is stamped above the clock this directory opens
/// at — its index was built in another store — so it is served from memory
/// and counted with how far above it is; an open without its log leaves it
/// in the directory (ledger L-2225).
#[test]
fn an_open_counts_the_sidecars_it_loaded_and_each_it_did_not_by_reason() {
    let d = TmpDir::new("clear");
    let (s, idx) = an_index();
    Store::write_scoped_index_sidecar(d.path(), REALM, NS, 3, TOKEN, &idx, &[], None, &s.bulk_write()).expect("the file");
    let good = d.path().join(scoped_index_sidecar_name(REALM, NS, 3, TOKEN));
    let bytes = std::fs::read(&good).expect("read it back");
    // Under another label's name: bound to the name it was written under.
    std::fs::write(d.path().join(scoped_index_sidecar_name(REALM, NS, 4, TOKEN)), &bytes).expect("a copy");
    // No magic at all.
    std::fs::write(d.path().join(scoped_index_sidecar_name(REALM, NS, 5, TOKEN)), b"not a sidecar").expect("garbage");
    // Its image cut short: the file's own check fails.
    std::fs::write(d.path().join(scoped_index_sidecar_name(REALM, NS, 6, TOKEN)), &bytes[..bytes.len() - 9]).expect("cut");
    // Named by an earlier build, with no coordinate.
    std::fs::write(d.path().join("idx-7.idx"), &bytes).expect("legacy");

    let (store, _cache) = Store::open_paged_dir(d.path(), 1 << 20).expect("open");
    let said = store.index_sidecars_at_open();
    let ahead_by = idx.as_of() - store.clock_at_open().expect("opened from a directory");
    assert!(ahead_by > 0, "the premise: the file is stamped above the clock its store opened at");
    assert_eq!(
        said,
        IndexSidecarsAtOpen {
            found: 5,
            loaded: 1,
            other_name: 1,
            unbound: 1,
            unreadable: 1,
            legacy: 1,
            ahead_of_the_store: 1,
            ahead_by,
            ..IndexSidecarsAtOpen::default()
        },
        "{said}"
    );
    assert_eq!(
        said.to_string(),
        format!(
            "1 of 5 loaded; not loaded: 1 bound to another name or set, 1 unreadable or failing its own check, 1 in the \
             clear with no binding, 1 named with no coordinate, removed; 1 stamped above the store's clock at its open, \
             the furthest by {ahead_by}, 0 removed from the directory"
        )
    );
    assert!(store.persisted_scoped_index_with_set(REALM, NS, 3, TOKEN).is_some(), "the file loaded is served");
    // An open without its log removes nothing: it is no writable open.
    assert_eq!(store.remove_index_files_ahead_of_its_clock(), 0, "an open without its log removed a file");
    assert!(good.exists(), "an open without its log removed a file stamped above its clock");
    assert!(store.persisted_scoped_index_with_set(REALM, NS, 4, TOKEN).is_none(), "a file under another name is served");
    // A store opened from no directory found none.
    assert_eq!(Store::new().index_sidecars_at_open(), IndexSidecarsAtOpen::default());
    assert_eq!(IndexSidecarsAtOpen::default().to_string(), "0 of 0 loaded");
}

/// A FILE AN EARLIER BUILD WROTE IS NOT LOADED, IS KEPT, AND IS SAID (ledger
/// L-2565): the index it persisted may lack a node of its label, and nothing
/// in it says so. In the clear and sealed, under each mark an earlier build
/// wrote; the same bytes behind this build's mark are loaded.
#[test]
fn a_sidecar_of_an_earlier_format_is_not_loaded_and_is_counted() {
    let keys = ring(6);
    for (sealed, now, earlier) in [
        (false, b"ENGRIDYP", [b"ENGRIDWP", b"ENGRIDVP", b"ENGRIDVN", b"ENGRIDXN"]),
        (true, b"ENGRIDYQ", [b"ENGRIDWQ", b"ENGRIDVQ", b"ENGRIDVS", b"ENGRIDXS"]),
    ] {
        let d = TmpDir::new(if sealed { "earlier-sealed" } else { "earlier-clear" });
        let (s, idx) = an_index();
        let with = || sealed.then(|| Arc::clone(&keys));
        Store::write_scoped_index_sidecar(d.path(), REALM, NS, 3, TOKEN, &idx, &[], with().as_deref(), &s.bulk_write())
            .expect("write");
        let path = d.path().join(scoped_index_sidecar_name(REALM, NS, 3, TOKEN));
        let bytes = std::fs::read(&path).expect("read");
        assert!(bytes.starts_with(now), "the mark this build writes");
        let (store, _cache) = Store::open_paged_dir_with(d.path(), 1 << 20, with()).expect("open");
        assert_eq!(store.index_sidecars_at_open().loaded, 1, "the premise: the file as written is loaded");
        drop(store);
        for mark in earlier {
            let mut old = mark.to_vec();
            old.extend_from_slice(&bytes[8..]);
            std::fs::write(&path, &old).expect("an earlier build's file");
            let (store, _cache) = Store::open_paged_dir_with(d.path(), 1 << 20, with()).expect("open");
            let said = store.index_sidecars_at_open();
            assert_eq!((said.found, said.loaded, said.earlier_format), (1, 0, 1), "{said}");
            assert_eq!(
                said.to_string(),
                "0 of 1 loaded; not loaded: 1 of an earlier format, which may lack a node: built again from the records"
            );
            assert!(store.persisted_scoped_index_with_set(REALM, NS, 3, TOKEN).is_none(), "it is served");
            assert_eq!(
                engram_store::scoped_index_sidecar_set(d.path(), REALM, NS, 3, TOKEN),
                None,
                "a persist would take it for a file a start adopts"
            );
            assert!(path.exists(), "kept until a persist replaces it");
        }
    }
}

/// A SEALED FILE THIS STORE'S KEYS DO NOT OPEN IS SAID, WITH WHY: written
/// under one key ring and opened under another, it is not loaded, and the
/// report carries the first refusal. Under the ring that sealed it, it is
/// loaded; and a file in the clear found by a store that seals is refused.
#[test]
fn a_sealed_sidecar_the_stores_keys_do_not_open_is_counted_with_its_reason() {
    let d = TmpDir::new("sealed");
    let (s, idx) = an_index();
    let wrote = ring(6);
    Store::write_scoped_index_sidecar(d.path(), REALM, NS, 3, TOKEN, &idx, &[], Some(&wrote), &s.bulk_write()).expect("sealed");

    let (store, _cache) = Store::open_paged_dir_with(d.path(), 1 << 20, Some(Arc::clone(&wrote))).expect("open");
    let said = store.index_sidecars_at_open();
    assert_eq!((said.found, said.loaded, said.sealed_unopened), (1, 1, 0), "under the ring that sealed it: {said}");
    drop(store);

    let (store, _cache) = Store::open_paged_dir_with(d.path(), 1 << 20, Some(ring(9))).expect("open");
    let said = store.index_sidecars_at_open();
    assert_eq!((said.found, said.loaded, said.sealed_unopened), (1, 0, 1), "under another ring: {said}");
    assert!(said.sealed_unopened_why.is_some(), "the refusal is not said: {said}");
    assert!(
        said.to_string().starts_with("0 of 1 loaded; not loaded: 1 sealed and not opened with this store's keys (the first: "),
        "{said}"
    );
    drop(store);

    // In the clear beside it, in a store that seals: refused and removed.
    Store::write_scoped_index_sidecar(d.path(), REALM, NS, 4, TOKEN, &idx, &[], None, &s.bulk_write()).expect("in the clear");
    let (store, _cache) = Store::open_paged_dir_with(d.path(), 1 << 20, Some(wrote)).expect("open");
    let said = store.index_sidecars_at_open();
    assert_eq!((said.found, said.loaded, said.in_the_clear), (2, 1, 1), "{said}");
}
