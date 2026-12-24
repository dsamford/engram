#![allow(clippy::disallowed_methods)]
//! A stop that ends the process the moment it returns — a console close,
//! logoff or shutdown on Windows — closes every audit trail the process
//! started, and a trail whose own stop is already under way is one of them:
//! the database's, which an orderly stop takes out of the process's list as
//! it asks it to stop. Reported closed before that stop's beacon is out, the
//! process exits 0 and cuts the beacon off; on a stalled disk the window is
//! the whole of the stop's ten seconds.
//!
//! One test in its own process: closing every trail reaches every trail the
//! process holds, and no other test's.

use std::path::{Path, PathBuf};
use std::time::Duration;

use engram_audit::{AuditEvent, BeaconStore, FileBeacons};
use engram_key::Realm;
use engram_server::audit::{self, AuditHandle, BootReport};
use engram_server::config::SecurityConfig;

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A trail over `root/<tag>`, its beacons on a path of their own, three
/// records durable on it and none beaconed yet; and where its chain and its
/// beacons are.
fn trail_with_records(root: &Path, tag: &str) -> (AuditHandle, PathBuf, PathBuf) {
    let at = root.join(tag);
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(at.join(d)).expect("dir");
    }
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        lit(&at.join("conf/keystore")),
        lit(&at.join("conf/unlock")),
        lit(&at.join("audit")),
        lit(&at.join("beacons/beacons")),
    );
    let sec = SecurityConfig::parse(&text).expect("parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let trail = audit::start(&sec.audit, &sec.audit_place().expect("the trail has a place"), ring, boot)
        .expect("the trail");
    for i in 0..3 {
        trail
            .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
    }
    let (wal, beacons) = (at.join("audit/audit.wal"), at.join("beacons/beacons"));
    assert!(attested(&beacons) < chain_len(&wal), "the trail's last records were attested before any stop");
    (trail, wal, beacons)
}

/// The records the chain on disk holds — read, never opened for writing.
fn chain_len(wal: &Path) -> u64 {
    let scan = engram_log::Wal::scan_file(wal).expect("read the chain");
    scan.anchor.first_seq + scan.entries.len() as u64
}

/// The records the latest beacon attests.
fn attested(beacons: &Path) -> u64 {
    FileBeacons::new(beacons)
        .latest()
        .expect("read the beacons")
        .expect("a beacon")
        .len
}

/// The database's own stop is under way, held at its last pass as a
/// stalled disk holds it, when every trail is closed: the close waits for
/// that stop's beacon, and says the trail is closed only once it is out —
/// or, if it is not out within the close's bound, that it was not
/// confirmed, so the process exits 1 rather than 0.
#[test]
fn closing_every_trail_waits_for_a_stop_already_under_way() {
    let root = std::env::temp_dir().join(format!("engram-srv-under-way-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);

    // A stop under way that ends within the close's bound.
    let (trail, wal, beacons) = trail_with_records(&root, "ends");
    let stalled = trail.pause();
    let orderly = {
        let trail = trail.clone();
        std::thread::spawn(move || trail.stop(Duration::from_secs(10)))
    };
    // The orderly stop takes the trail out of the process's list and asks
    // it to stop; the trail is held before its last pass.
    std::thread::sleep(Duration::from_millis(300));
    let console = std::thread::spawn(move || {
        let closed = audit::close_every_trail(Duration::from_secs(10));
        (closed, attested(&beacons), chain_len(&wal))
    });
    std::thread::sleep(Duration::from_millis(300));
    drop(stalled);
    let (closed, attested_then, len_then) = console.join().expect("the console's stop");
    let _ = orderly.join().expect("the orderly stop");
    assert!(closed.is_ok(), "the stop under way was not confirmed: {closed:?}");
    assert_eq!(
        attested_then, len_then,
        "every trail was reported closed ({closed:?}) while a stop under way had yet to publish its beacon"
    );

    // A stop under way that does not end within the close's bound.
    let (trail, _, _) = trail_with_records(&root, "stalls");
    let stalled = trail.pause();
    let orderly = {
        let trail = trail.clone();
        std::thread::spawn(move || trail.stop(Duration::from_secs(10)))
    };
    std::thread::sleep(Duration::from_millis(300));
    let closed = audit::close_every_trail(Duration::from_millis(300));
    drop(stalled);
    let _ = orderly.join().expect("the orderly stop");
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        closed.is_err(),
        "every trail was reported closed and beaconed while a stop under way was still held: {closed:?}"
    );
}
