#![allow(clippy::disallowed_methods)]
//! The release stamps a checkpoint writes beside the file it rotated (ledger
//! L-1713) hold one line for each tenant whose records lay below the file,
//! and the owner's scale direction (item 48) asks that a per-tenant structure
//! be tested at ten thousand tenants. Ten thousand tenants each write a
//! record, a checkpoint releases every one of them, and the stamps are
//! written, read back as an open of the file reads them, and seed a log
//! reopened at the file's anchor: each tenant's position before its record is
//! refused, after it answered, and a tenant that had nothing below the file is
//! answered. The file is sixteen bytes a tenant over a fixed frame.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, ReleaseStamps, RoutingHeader, Unattributed, Wal, release_stamps_path};

const TENANTS: u32 = 10_000;

/// Tenant `t`: a hundred namespaces in each of a hundred realms.
fn tenant(t: u32) -> (Realm, Namespace) {
    (Realm(1 + t / 100), Namespace(1 + t % 100))
}

fn node((realm, namespace): (Realm, Namespace), ts: u64) -> RoutingHeader {
    RoutingHeader {
        continues: false,
        realm,
        namespace,
        kind: Kind::NODE,
        partition: Partition(0),
        op: Op::Put,
        commit_ts: ts,
    }
}

#[test]
fn the_release_stamps_of_ten_thousand_tenants_round_trip_and_seed_the_reopened_log() {
    let dir = std::env::temp_dir().join(format!("engram-stamps-10k-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("engram.wal");
    let mut log = CommitLog::new();
    let (_, wal) = Wal::open(&path).expect("open");
    log.attach_sink(wal);
    // Tenant t's record at t + 1, then a tenant that writes only after the
    // checkpoint's boundary.
    for t in 0..TENANTS {
        log.append(node(tenant(t), u64::from(t) + 1), vec![1, 2, 3]);
    }
    let quiet = (Realm(500), Namespace(1));
    log.append(node(quiet, u64::from(TENANTS) + 1), vec![4]);
    log.sync().expect("sync");
    let boundary = u64::from(TENANTS);
    log.rotate_sink_below_keeping(boundary, boundary).expect("checkpoint");

    let stamps = log.release_stamps().expect("a log with a file has stamps");
    assert_eq!(stamps.by_tenant.len(), TENANTS as usize, "a tenant below the file is missing from the stamps");
    assert_eq!(stamps.unattributed, Unattributed::None);
    stamps.write(&path, None).expect("the stamps are written");
    let size = std::fs::metadata(release_stamps_path(&path)).expect("the stamps file").len();
    // Magic, version, anchor, the unattributed records' word, the count, a
    // line a tenant, the tag's kind and the tag.
    let frame = 8 + 4 + 8 + 32 + 1 + 8 + 4 + 1 + 32;
    assert_eq!(size, frame + 16 * u64::from(TENANTS), "the stamps are not sixteen bytes a tenant");

    // What an open of the file does: its anchor, the stamps of that anchor,
    // and a log seeded there.
    let (anchor, entries, _wal) = Wal::open_anchored(&path).expect("the file opens");
    assert_eq!(anchor.first_seq, boundary);
    assert_eq!(entries.len(), 1, "the file holds the quiet tenant's record alone");
    let read = ReleaseStamps::read(&path, anchor, None).expect("the stamps of the file are read back whole");
    assert_eq!(read, stamps, "the stamps read back are not the stamps written");
    let mut reopened = CommitLog::new();
    reopened.seed_anchor_released(anchor, Some(read));
    let mut wrong = Vec::new();
    for t in 0..TENANTS {
        let (realm, ns) = tenant(t);
        let ts = u64::from(t) + 1;
        if !reopened.released_after(realm, ns, ts - 1, u64::MAX) {
            wrong.push(format!("tenant {}/{}: a position before its released record is answered", realm.0, ns.0));
        }
        if reopened.released_after(realm, ns, ts, u64::MAX) {
            wrong.push(format!("tenant {}/{}: a position after its released record is refused", realm.0, ns.0));
        }
    }
    assert!(wrong.is_empty(), "{} of {TENANTS} tenants seeded wrong, the first: {:?}", wrong.len(), wrong.first());
    assert!(
        !reopened.released_after(quiet.0, quiet.1, 0, u64::MAX),
        "a tenant with nothing below the file is refused after the open"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
