#![allow(clippy::disallowed_methods)]
//! A stopped server beacons its audit chain first: records cut from the end
//! of the chain after that beacon are caught at the next boot, however the
//! server was stopped — a Kubernetes pod stop or `systemctl stop` (SIGTERM),
//! or Ctrl-C (SIGINT) — and not only when an embedding closes its trail.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, BeaconStore, FileBeacons};
use engram_key::Realm;
use engram_server::audit::{self, BootReport};
use engram_server::config::SecurityConfig;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-stop-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs { root }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// `[keys]` + `[audit]` over `d` at the default beacon cadence — no
/// `beacon_every` — exporting JSON Lines, and the harness's `[tls]`, as a
/// deployment serves.
fn config_text(d: &Dirs) -> String {
    format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        engram_test_tls::pki().tls_section(),
    )
}

fn start(sec: &SecurityConfig) -> Result<audit::AuditHandle, String> {
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None)?;
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    audit::start(&sec.audit, &sec.audit_place().expect("the trail has a place"), ring, boot)
}

/// The entries the latest beacon attests.
fn beaconed(d: &Dirs) -> u64 {
    FileBeacons::new(d.p("beacons/beacons"))
        .latest()
        .expect("read the beacons")
        .expect("a beacon")
        .len
}

/// Cut the chain's last record, at a record boundary: a chain that verifies.
fn cut_the_last_record(d: &Dirs) {
    let (anchor, entries, mut w) = engram_log::Wal::open_anchored(&d.p("audit/audit.wal")).expect("read the chain");
    assert!(!entries.is_empty(), "the chain holds no record to cut");
    w.rotate(anchor, &entries[..entries.len() - 1]).expect("cut the last record");
}

fn refuses_the_boot(sec: &SecurityConfig) {
    match start(sec) {
        Err(e) => assert!(e.contains("truncated"), "{e}"),
        Ok(_) => panic!("booted over a chain cut after the stop's beacon"),
    }
}

/// The stop closes a trail however many handles on it are alive: the key
/// rotation thread and every connection hold one for the life of the
/// process, so waiting for the last of them to drop is waiting forever. The
/// trail makes what was queued durable, beacons it, and stops; a record
/// offered after that is refused at once, never left waiting.
#[test]
fn a_stop_beacons_a_trail_that_other_handles_still_hold() {
    let d = Dirs::new("held");
    let sec = SecurityConfig::parse(&config_text(&d)).expect("parses");
    let a = start(&sec).expect("boot");
    let held = a.clone();
    for i in 0..3 {
        a.durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
    }
    assert_eq!(beaconed(&d), 0, "at the default cadence only the creation beacon is out");
    match audit::close_every_trail(Duration::from_secs(10)) {
        Ok(n) => assert!(n >= 1, "no trail was closed"),
        Err(e) => panic!("the stop did not beacon its trail: {e}"),
    }
    assert_eq!(beaconed(&d), 4, "the stop's beacon does not attest the configuration's record and three more");
    let offered = Instant::now();
    assert!(
        held.durable(Realm(3), None, Some(9), AuditEvent::tls_refused(), Duration::from_secs(5)).is_err(),
        "a stopped trail took a record"
    );
    assert!(offered.elapsed() < Duration::from_secs(1), "a stopped trail parked its caller");
    drop(held);
    a.close();
    cut_the_last_record(&d);
    refuses_the_boot(&sec);
}

/// The shipped binary, stopped by SIGTERM as a pod stop or `systemctl stop`
/// stops it: it closes its trail, publishing the shutdown beacon, and exits
/// cleanly — so cutting the record it wrote at boot is caught at the next.
/// (Windows has no SIGTERM to send, and a console Ctrl-C cannot be sent to a
/// child without a console of its own; the stop it runs is the one above.)
#[cfg(unix)]
#[test]
fn a_terminated_server_publishes_a_shutdown_beacon() {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let d = Dirs::new("sigterm");
    let text = config_text(&d);
    std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--config")
        .arg(d.p("conf/engram.toml"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the server");
    let mut stderr = child.stderr.take().expect("stderr");
    let said = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    // The configuration's record is the trail's first: once it is exported,
    // the trail is running.
    let deadline = Instant::now() + Duration::from_secs(90);
    while !std::fs::read_to_string(d.p("export/audit.jsonl")).unwrap_or_default().contains("\"event\":\"config\"") {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("the server exited ({status}) before its trail started:\n{}", said.join().unwrap_or_default());
        }
        assert!(Instant::now() < deadline, "the server's trail never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(beaconed(&d), 0, "at the default cadence only the creation beacon is out");

    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success(), "kill -TERM failed: {sent}");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("the server did not stop within 30 s of SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let said = said.join().unwrap_or_default();
    assert!(status.success(), "the server did not stop cleanly on SIGTERM: {status}\n{said}");
    assert_eq!(beaconed(&d), 1, "the stop published no beacon for the boot's record:\n{said}");
    cut_the_last_record(&d);
    refuses_the_boot(&SecurityConfig::parse(&text).expect("parses"));
}
