#![allow(clippy::disallowed_methods)]
//! `engram_audit_exports_out` is the export targets out past
//! `export_outage_secs` now (remediation plan M34): a gauge, which an outage
//! raises as it passes its threshold and lowers as it ends — its target
//! delivering again, or its trail stopping. A gauge that only rose would go
//! on reporting a target out long after it was back.
//!
//! The gauge is the process's, so this binary holds the one test that moves
//! it.

use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use engram_audit::AuditEvent;
use engram_key::Realm;
use engram_server::audit;
use engram_server::config::SecurityConfig;

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-srv-gauge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs { root }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.p("export/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A trail exporting JSON Lines, and syslog to `addr`, out for a second
/// before it is an outage.
fn start(d: &Dirs, addr: SocketAddr) -> audit::AuditHandle {
    let lit = |rel: &str| format!("'{}'", d.p(rel).display());
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\nexport_outage_secs = 1\n\
         dir = {}\nbeacons = {}\nbeacon_every = 1000\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\
         [[audit.export]]\nkind = \"syslog\"\naddress = \"{addr}\"\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
        lit("export/audit.jsonl"),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keys");
    let boot = audit::BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let a = audit::start(&sec.audit, &sec.audit_place().expect("a place"), ring, boot).expect("boot");
    a.durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    a
}

/// The first export line `want` accepts, within a minute.
fn wait_for(d: &Dirs, want: impl Fn(&str) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !d.lines().iter().any(|l| want(l)) {
        assert!(Instant::now() < deadline, "not in the export: {:#?}", d.lines());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn gauge() -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix("engram_audit_exports_out ")?.trim().parse().ok())
        .expect("the targets out are exported")
}

fn closed_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr")
}

#[test]
fn a_target_out_leaves_the_gauge_once_it_delivers_or_its_trail_stops() {
    let outage = |l: &str| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":false");
    let recovery = |l: &str| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":true");
    let before = gauge();

    // Out, then delivering again.
    let d = Dirs::new("recovers");
    let addr = closed_port();
    let a = start(&d, addr);
    wait_for(&d, outage);
    assert_eq!(gauge(), before + 1, "a target out past its threshold is not on the gauge");
    let deadline = Instant::now() + Duration::from_secs(30);
    let collector = loop {
        match TcpListener::bind(addr) {
            Ok(l) => break l,
            Err(e) => {
                assert!(Instant::now() < deadline, "the collector's port {addr} cannot be listened on again: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = collector.accept() {
            let mut sink = [0u8; 4096];
            while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
        }
    });
    wait_for(&d, recovery);
    assert_eq!(gauge(), before, "a target delivering again is still on the gauge");
    a.close();
    assert_eq!(gauge(), before, "a trail that stopped after its target recovered took it off the gauge twice");
    drop(d);

    // Out, and its trail stopped while it is.
    let d = Dirs::new("stops");
    let a = start(&d, closed_port());
    wait_for(&d, outage);
    assert_eq!(gauge(), before + 1, "a target out past its threshold is not on the gauge");
    a.close();
    assert_eq!(gauge(), before, "a trail that stopped left its target out on the gauge");
}
