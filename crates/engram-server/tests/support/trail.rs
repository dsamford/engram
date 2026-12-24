//! An audit trail of its own, started as a server starts one — its keystore,
//! chain and beacons in a scratch directory — for the measurements that
//! drive the trail directly (remediation plan V12): what its counting and
//! its shares cost a record, and what they do while its disk is slow.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_audit::{AuditEvent, SchemaName, StatementDigest};
use engram_crypto::KeyRing;
use engram_server::audit::{self, AuditHandle, BootReport};
use engram_server::config::SecurityConfig;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A trail's directories, removed on drop.
pub struct Dir(std::path::PathBuf);

impl Dir {
    pub fn new(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-v12-trail-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dir(root)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A trail in `d` whose channel holds `queue` records — `None`, the default
/// a configuration gets (4,096).
pub fn trail(d: &Dir, queue: Option<usize>) -> AuditHandle {
    trail_and_ring(d, queue).0
}

/// [`trail`], and the key ring it records: each key the ring makes or
/// unwraps is a record on it.
pub fn trail_and_ring(d: &Dir, queue: Option<usize>) -> (AuditHandle, Arc<KeyRing>) {
    trail_configured(d, queue, "")
}

/// [`trail_and_ring`], with `audit` added to its `[audit]` section: a line
/// such as `beacon_every = 1000000`.
pub fn trail_configured(d: &Dir, queue: Option<usize>, audit: &str) -> (AuditHandle, Arc<KeyRing>) {
    let lit = |rel: &str| format!("'{}'", d.0.join(rel).display());
    let queue = queue.map_or(String::new(), |q| format!("queue = {q}\n"));
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n{queue}{audit}",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
    ))
    .expect("the test configuration parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let trail = audit::start(&sec.audit, &sec.audit_place().expect("a place"), Arc::clone(&ring), boot)
        .expect("the trail");
    (trail, ring)
}

/// A denied write of graph `realm`/1, as a session's denial is recorded.
pub fn denied(realm: u32) -> AuditEvent {
    AuditEvent::denied("WRITE", SchemaName(format!("{realm}/1")), StatementDigest([7; 32]))
}

/// A read of an audited column of graph `realm`/1 that returned one value.
pub fn column_read(realm: u32) -> AuditEvent {
    AuditEvent::DataAccess {
        property: SchemaName(format!("{realm}/1/salary")),
        rows: 1,
        statement: StatementDigest([3; 32]),
    }
}
