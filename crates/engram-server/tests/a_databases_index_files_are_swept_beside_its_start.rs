#![allow(clippy::disallowed_methods)]
//! What a crash left of a database's index files goes at the next start, with
//! nobody opening the database: beside the start, which waits for no sweep of
//! a database.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use engram_authz::AUTHZ_NS;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::databases::{Databases, NewDatabase};
use engram_server::host::{Host, HostOptions};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The file of a range index over a property no graph here has.
fn left_by_a_crash(dir: &Path, number: Namespace) -> PathBuf {
    let file = dir.join(engram_store::index_sidecar_name(Realm(1), number, 4_000));
    std::fs::write(&file, b"of an index that was dropped").expect("write");
    file
}

#[test]
fn a_start_removes_what_no_index_of_a_database_owns() {
    let d = Dir(std::env::temp_dir().join(format!("engram-srv-database-files-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).expect("dir");
    let (store, cache) = Store::open_paged_dir(&d.0, 8 << 20).expect("open paged");
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    let new = NewDatabase {
        realm: Realm(1),
        home: Namespace(1),
        name: "harbor",
        now_ms: 1_000,
    };
    let made = Databases::default().make(&store, &registry, &cap, new, &mut |b| {
        b.fill(3);
        Ok(())
    });
    let harbor = made.expect("made").number;
    let file = left_by_a_crash(&d.0, harbor);

    let cfg = ServerConfig {
        paged_dir: Some(d.0.clone()),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the start");
    let deadline = Instant::now() + Duration::from_secs(20);
    while file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!file.exists(), "a start leaves what a crash left of a database's index files");
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "{report:?}");
}
