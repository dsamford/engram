#![allow(clippy::disallowed_methods)]
//! `audit_aggregation = false` — the arm audit aggregation (remediation plan
//! M28) is measured against (§4, RP7) — is a measurement's alone. With it,
//! every refusal a client repeats is a record of its own and no record is
//! charged to a share, so a flood of failed logins or denials, which anyone
//! who reaches the port may send, fills the trail's queue and refuses every
//! tenant. So a production configuration refuses it by name, as it refuses
//! `audit.full_policy = "fail_open"`; and anywhere else, set by name, it
//! reaches the trail — no repetition is counted, and no record charged to a
//! share, the key ring's among them — and is said at boot and on the trail's
//! configuration record as the weakened default it is. A default boot says
//! nothing of it, and counts.

#[path = "support/audit_wire.rs"]
mod audit_wire;
#[path = "support/trail.rs"]
mod trail;

use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use audit_wire::{Counted, DENIED, Dirs, FORBIDDEN, Reply, close, config, run_n, session};
use engram_audit::{AuditEvent, KeyRingCipher, open_entry};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::audit::counters;
use engram_server::config::{KeySettings, SecurityConfig};
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

/// The trail's counters are the process's: one test reads them at a time.
static COUNTERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The weakened default's line begins so.
const ARM: &str = "audit_aggregation = false";

/// `cfg` with audit aggregation set by name, as the library's
/// `Options::set`, its environment and the C library set it.
fn aggregation(mut cfg: ServerConfig, on: &str) -> ServerConfig {
    engram_server::levers::set(&mut cfg, "audit_aggregation", on).expect("audit_aggregation is a lever by name");
    cfg
}

fn boot(cfg: ServerConfig) -> std::io::Result<Host> {
    Host::start(|| (Store::new(), Realm(7), Namespace(1)), cfg, HostOptions::default())
}

/// The `weakened` list of every configuration record on the chain in
/// `audit_dir`, opened under the audit key of `keys`.
fn recorded(audit_dir: &Path, keys: &KeySettings) -> Vec<Vec<String>> {
    let ring = engram_server::audit::open_ring(keys, None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&audit_dir.join("audit.wal")).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            AuditEvent::Config { weakened, .. } => Some(weakened),
            _ => None,
        })
        .collect()
}

/// A production configuration whose keystore is split, as its ceremony
/// makes one, refuses audit aggregation off by the setting's name, before
/// its trail is opened. With aggregation on, the same configuration is not
/// refused for it: it boots, or is refused for what this machine lacks (its
/// beacons on another filesystem from its chain).
#[test]
fn a_production_profile_refuses_the_audit_aggregation_arm() {
    let d = Dirs::new("production");
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    engram_keystore::Keystore::create_split(
        &d.p("conf/keystore"),
        &d.p("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let p = |rel: &str| d.p(rel).display().to_string().replace('\\', "/");
    let sec = Arc::new(
        SecurityConfig::parse(&format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n\
             [keys]\nkeystore = '{}'\nunlock_shares = ['file:{}', 'file:{}']\n\n\
             [audit]\ndir = '{}'\nbeacons = '{}'\n",
            p("conf/keystore"),
            p("shares/share-1"),
            p("shares/share-3"),
            p("audit"),
            p("beacons/beacons"),
        ))
        .expect("a production configuration with split unlock parses"),
    );
    let production = || ServerConfig {
        security: Some(Arc::clone(&sec)),
        ..ServerConfig::default()
    };
    let refused = match boot(aggregation(production(), "false")) {
        Ok(host) => {
            host.shutdown(Duration::from_secs(10));
            panic!("a production database booted with audit aggregation off");
        }
        Err(e) => e.to_string(),
    };
    assert!(
        refused.contains(&format!("profile = \"production\" refuses {ARM}")),
        "the refusal does not name {ARM}: {refused}"
    );
    assert!(!d.p("audit/audit.wal").exists(), "the trail was opened before {ARM} was refused");
    match boot(aggregation(production(), "true")) {
        Ok(host) => {
            host.shutdown(Duration::from_secs(10));
        }
        Err(e) => assert!(
            !e.to_string().contains("audit_aggregation"),
            "a production boot with aggregation on was refused for it: {e}"
        ),
    }
}

/// Set by name, audit aggregation off reaches the trail a boot opens: a
/// principal's repeated denial is a record each time and none is counted.
/// The boot says so, and the trail's configuration record carries the same
/// line. A default boot says nothing of it, and counts the repetitions — so
/// the off arm's count of none is the lever's doing, not the denial's.
#[test]
fn the_audit_aggregation_arm_set_by_name_reaches_the_trail_and_is_on_the_record() {
    let _one = COUNTERS.lock().unwrap_or_else(|e| e.into_inner());
    const DENIALS: usize = 4;
    for on in ["true", "false"] {
        let d = Dirs::new(if on == "true" { "aggregating" } else { "arm" });
        let sec = config(&d, &["eve".to_string()]);
        let keys = sec.keys.clone().expect("keys");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            ..ServerConfig::default()
        };
        let host = boot(aggregation(cfg, on)).expect("the database boots");
        let said: Vec<String> = host.weakened().iter().filter(|w| w.starts_with(ARM)).cloned().collect();
        let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("served on loopback");
        assert!(served.tls(), "the listener serves TLS, as a deployment's does");
        let mut eve: engram_test_tls::Stream = session(served.local_addr(), "eve");
        let before = Counted::now();
        run_n(&mut eve, DENIED, DENIALS, &Reply::Failed(FORBIDDEN.into()));
        let moved = before.moved();
        close(eve);
        let closed = host.shutdown(Duration::from_secs(10));
        assert_eq!(closed.audit_beaconed, Some(true), "the trail was closed: {closed:?}");
        let records = recorded(&d.p("audit"), &keys);
        let boot_record: Vec<String> = records
            .first()
            .expect("the chain holds the boot's configuration record")
            .iter()
            .filter(|w| w.starts_with(ARM))
            .cloned()
            .collect();
        if on == "true" {
            assert!(said.is_empty(), "a default boot said {said:#?}");
            assert!(boot_record.is_empty(), "a default boot recorded {boot_record:#?}");
            assert!(
                moved.repeats + 1 >= DENIALS as u64,
                "with aggregation on, eve's repeated denial was not counted: {moved:?}"
            );
        } else {
            assert_eq!(said.len(), 1, "the boot did not say {ARM}");
            assert!(said[0].contains("refuse every tenant's records"), "the line says what it weakens: {}", said[0]);
            assert_eq!(boot_record, said, "the trail's configuration record is not what the boot said");
            assert_eq!(moved.repeats, 0, "{ARM}, set by name, did not reach the trail: {moved:?}");
            assert!(moved.records >= DENIALS as u64, "each denial was not a record of its own: {moved:?}");
        }
    }
}

/// With aggregation off, a key the key ring makes is a record charged to no
/// share, as every other record then is. Ten column keys of realm 5 are made
/// while the trail is stalled, on a channel of 16: charged, realm 5's share
/// takes a key record only while it holds less than half its due, and drops
/// the rest; uncharged, the channel takes all ten.
#[test]
fn with_audit_aggregation_off_a_key_record_is_charged_to_no_share() {
    let _one = COUNTERS.lock().unwrap_or_else(|e| e.into_inner());
    const KEYS: usize = 10;
    for on in [true, false] {
        let d = trail::Dir::new("keys");
        let (a, ring) = trail::trail_and_ring(&d, Some(16));
        a.aggregate(on);
        let before = (
            counters::SHARE_REFUSED.load(Ordering::Relaxed),
            counters::LAZY_DROPPED.load(Ordering::Relaxed),
        );
        {
            let _stalled = a.pause();
            for _ in 0..KEYS {
                ring.create_column_key(Realm(5), 0).expect("a column key");
            }
        }
        let refused = counters::SHARE_REFUSED.load(Ordering::Relaxed) - before.0;
        let dropped = counters::LAZY_DROPPED.load(Ordering::Relaxed) - before.1;
        a.close();
        if on {
            assert!(
                refused > 0 && dropped > 0,
                "with aggregation on, realm 5's share never held back a key record \
                 ({refused} refused, {dropped} dropped): nothing was tested"
            );
        } else {
            assert_eq!(
                (refused, dropped),
                (0, 0),
                "with aggregation off, realm 5's key records were charged to its share"
            );
        }
    }
}
