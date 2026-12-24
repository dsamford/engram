#![allow(clippy::disallowed_methods)]
//! A range-index sidecar is published by a rename, and a rename can reach the
//! disk before the bytes it names: a power loss between the two leaves the
//! sidecar's name over a file that is short or holes. So its temporary is
//! synced before the rename, as a spilled segment's is, and the directory
//! after it (remediation plan M18). A crash between the sync and the rename
//! publishes nothing: the file under the name is the one before, whole, and
//! adopted at the next open.

use std::path::PathBuf;

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{EventTag, Trace, with_crash_at, with_trace};
use engram_store::{IndexDef, PropertyId, RangeIndex, Record, Store, StoredValue, index_sidecar_name};

const PROP: PropertyId = PropertyId(7);
const TOKEN: u32 = 7;
const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

/// What write_index_sidecar counts once its temporary is on the disk.
const SYNCED: &str = "store.index sidecar temporary synced";
/// The window between that sync and the rename that publishes the file.
const BEFORE_RENAME: &str = "store.between_index_sidecar_sync_and_rename";
/// What engram-log counts each time it makes a rename in a directory durable.
const DIRECTORY_SYNCED: &str = "log.parent directory synced";

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-idx-sync-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn group() -> KeyPrefix {
    KeyPrefix {
        realm: REALM,
        namespace: NS,
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn put_row(s: &Store, body: &[u8], v: i64) {
    let mut value = vec![Tag::INT64.byte()];
    value.extend_from_slice(&v.to_le_bytes());
    let mut r = Record::new();
    r.set(PROP, value);
    s.put(&group(), body, StoredValue::Plain(r.encode())).expect("row");
}

fn index(s: &Store) -> RangeIndex {
    RangeIndex::build(s, &group(), IndexDef::new(TOKEN, PROP), s.now_ts())
}

/// Where in `trace` the event `name` of kind `tag` first is.
fn at(trace: &Trace, tag: EventTag, name: &str) -> Option<usize> {
    trace.events().iter().position(|e| e.tag == tag && e.name == name)
}

#[test]
fn a_range_index_sidecar_is_synced_before_it_is_renamed() {
    let d = TmpDir::new("order");
    let s = Store::new();
    for (i, body) in [&b"a"[..], b"b", b"c"].into_iter().enumerate() {
        put_row(&s, body, i as i64);
    }
    let first = index(&s);

    // The order a durable publication takes: the bytes synced, then the
    // rename, then the directory that holds the name.
    let (written, trace) = with_trace(|| Store::write_index_sidecar(&d.0, REALM, NS, TOKEN, &first, &[], None, &s.bulk_write()));
    written.expect("the sidecar is written");
    let synced = at(&trace, EventTag::Count, SYNCED).unwrap_or_else(|| {
        panic!(
            "write_index_sidecar renamed its temporary without syncing it: a power loss can publish a torn \
             file under the sidecar's name"
        )
    });
    let window = at(&trace, EventTag::CrashPointPassed, BEFORE_RENAME)
        .unwrap_or_else(|| panic!("nothing marks the window between the temporary's sync and its rename ({BEFORE_RENAME})"));
    assert!(synced < window, "the temporary was synced after the point that precedes its rename");
    assert!(
        trace.events()[window..].iter().any(|e| e.tag == EventTag::Count && e.name == DIRECTORY_SYNCED),
        "the directory was not synced after the rename"
    );

    // A crash between the sync and the rename: the name still holds the
    // sidecar before it, byte for byte.
    let path = d.0.join(index_sidecar_name(REALM, NS, TOKEN));
    let published = std::fs::read(&path).expect("the published sidecar");
    put_row(&s, b"d", 3);
    let second = index(&s);
    assert_ne!(second.as_of(), first.as_of(), "the second index is of a later snapshot");
    let crashed = with_crash_at(BEFORE_RENAME, || Store::write_index_sidecar(&d.0, REALM, NS, TOKEN, &second, &[], None, &s.bulk_write()));
    assert!(crashed.is_err(), "the crash between the sync and the rename fired");
    assert_eq!(std::fs::read(&path).expect("the sidecar after the crash"), published, "the crash published a file");
    let left = std::fs::read(path.with_extension("idxtmp")).expect("the temporary the crash left");

    // What the next open finds under the name is whole, and adopted.
    {
        let (reopened, _cache) = Store::open_paged_dir(&d.0, 1 << 20).expect("open");
        let adopted = reopened.persisted_index(REALM, NS, TOKEN).expect("the sidecar before the crash is adopted");
        assert_eq!(adopted.as_of(), first.as_of(), "the adopted sidecar is the one before the crash");
        assert_eq!(adopted.len(), first.len());
    }

    // And the temporary was whole when the crash came: the same write, run to
    // its end, publishes exactly its bytes.
    Store::write_index_sidecar(&d.0, REALM, NS, TOKEN, &second, &[], None, &s.bulk_write()).expect("the write again");
    assert_eq!(std::fs::read(&path).expect("the second sidecar"), left, "the temporary was not whole at the crash");
    let (reopened, _cache) = Store::open_paged_dir(&d.0, 1 << 20).expect("open");
    let adopted = reopened.persisted_index(REALM, NS, TOKEN).expect("the second sidecar is adopted");
    assert_eq!(adopted.as_of(), second.as_of());
}
