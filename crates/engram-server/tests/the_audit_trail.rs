#![allow(clippy::disallowed_methods)]
//! The server's audit trail (security milestone §5.1), end to end: the
//! keystore it creates on first boot, the configuration it records first, the
//! chain it continues across restarts and refuses to start over when cut
//! short, the exports it writes, and what it records from real connections.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, BeaconCheck, BeaconStore, FileBeacons, Party, verify_file};
use engram_key::{Namespace, Realm};
use engram_log::ChainVerify;
use engram_server::audit::{self, BootReport};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-audit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "data"] {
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

/// `[keys]` + `[audit]` over `d`, exporting JSON Lines, plus `extra`.
fn config(d: &Dirs, beacon_every: u64, extra: &str) -> SecurityConfig {
    SecurityConfig::parse(&config_text(d, beacon_every, extra)).expect("the test configuration parses")
}

fn config_text(d: &Dirs, beacon_every: u64, extra: &str) -> String {
    format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\
         beacon_every = {beacon_every}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n{extra}",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    )
}

fn boot(sec: &SecurityConfig) -> BootReport {
    BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: vec!["a weakening, said out loud".into()],
    }
}

fn start(sec: &SecurityConfig) -> Result<audit::AuditHandle, String> {
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None)?;
    audit::start(&sec.audit, &sec.audit_place().expect("the trail has a place"), ring, boot(sec))
}

fn export_lines(d: &Dirs) -> Vec<String> {
    std::fs::read_to_string(d.p("export/audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn wait_for(d: &Dirs, what: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let lines = export_lines(d);
        if lines.iter().any(|l| l.contains(what)) {
            return lines;
        }
        assert!(Instant::now() < deadline, "no {what} in the export: {lines:#?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A RECORD WRITTEN AFTER THE LAST EXPORT IS EXPORTED AS THE TRAIL CLOSES
/// (ledger L-2552). The trail's files are held in their export step, the
/// pass before them having answered a first record; a late record is offered
/// meanwhile, and the files let go. The export runs without it, and the late
/// record is found and written before the subject table's step, in a run of
/// the files that began past the export. The trail is then closed with
/// nothing more to write: the close exports what no run exported, and the
/// late record is in the export. Exported only where the close's own pass
/// wrote, it was left out for good.
#[test]
fn a_record_written_after_the_last_export_is_exported_as_the_trail_closes() {
    type Ticket = Arc<Mutex<Option<std::sync::mpsc::Receiver<Result<u64, String>>>>>;
    type Steps = Arc<Mutex<Vec<(&'static str, bool)>>>;
    let d = Dirs::new("late-export");
    let sec = config(&d, 1000, "");
    let a = start(&sec).expect("boot");
    wait_for(&d, "\"event\":\"config\"");
    let (first, late): (Ticket, Ticket) = (Arc::default(), Arc::default());
    let (held, go) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let steps: Steps = Arc::default();
    {
        let (first, late, held, go, steps) =
            (Arc::clone(&first), Arc::clone(&late), Arc::clone(&held), Arc::clone(&go), Arc::clone(&steps));
        let (first_answered, late_answered) = (AtomicBool::new(false), AtomicBool::new(false));
        // Runs on the trail's thread as each step of its files begins, once
        // it has looked for a waiting record: the first export after the
        // first record's answer waits for `go`; every step after it is
        // noted, with whether the late record was answered by then.
        a.delay_files(move |step| {
            let answered = |t: &Ticket, seen: &AtomicBool| {
                if !seen.load(Ordering::SeqCst) {
                    let got = t.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|r| r.try_recv().is_ok());
                    seen.store(got, Ordering::SeqCst);
                }
                seen.load(Ordering::SeqCst)
            };
            if go.load(Ordering::SeqCst) {
                let now = answered(&late, &late_answered);
                steps.lock().unwrap_or_else(|e| e.into_inner()).push((step, now));
                return Duration::ZERO;
            }
            if step == "export" && answered(&first, &first_answered) && !held.swap(true, Ordering::SeqCst) {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !go.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            Duration::ZERO
        });
    }
    {
        // Paused, so its ticket is in place before the trail can answer it.
        let _paused = a.pause();
        let ticket = a.ticketed(Realm(3), None, Some(4_241), AuditEvent::tls_refused()).expect("the trail takes it");
        *first.lock().unwrap_or_else(|e| e.into_inner()) = Some(ticket);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !held.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the fixture: the trail's files never reached their export after the first record");
        std::thread::sleep(Duration::from_millis(1));
    }
    let ticket = a.ticketed(Realm(3), None, Some(4_242), AuditEvent::tls_refused()).expect("the trail takes it");
    *late.lock().unwrap_or_else(|e| e.into_inner()) = Some(ticket);
    go.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !steps.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(_, answered)| *answered) {
        assert!(Instant::now() < deadline, "the fixture: no step of the trail's files began after the late record's answer");
        std::thread::sleep(Duration::from_millis(1));
    }
    a.close();
    // Read after the close: the export the close makes is not a step noted.
    let seen = steps.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let lines = export_lines(&d);
    assert!(
        lines.iter().any(|l| l.contains("\"connection\":4242")),
        "a record written after the last export was left out of the export at the trail's close: no \
         \"connection\":4242 in {lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("\"connection\":4241")),
        "the fixture: the first record is not in the export: {lines:#?}"
    );
    assert_eq!(
        seen.first(),
        Some(&("table", true)),
        "the fixture: the late record was not written before the subject table's step, each step after the hold and \
         whether it was answered by then: {seen:?}"
    );
    // A trail left idle for a second runs its files again from the export,
    // which would export the late record with nothing of the close's.
    assert!(
        !seen.iter().any(|(step, _)| *step == "export"),
        "the fixture: the trail exported once more before its close, so the close's own export was not judged: {seen:?}"
    );
}

#[test]
fn the_effective_configuration_is_the_first_record_of_every_boot_and_the_chain_continues() {
    let d = Dirs::new("boot");
    let sec = config(&d, 1, "");
    assert!(!d.p("conf/keystore").exists());
    let a = start(&sec).expect("first boot");
    assert!(d.p("conf/keystore").exists(), "the keystore is created on first boot");
    assert!(d.p("conf/unlock").exists(), "and its unlock file, in the configuration directory");
    a.close();
    let a = start(&sec).expect("second boot opens the same keystore");
    a.close();
    let lines = wait_for(&d, "\"seq\":1,");
    let configs: Vec<&String> = lines.iter().filter(|l| l.contains("\"event\":\"config\"")).collect();
    assert_eq!(configs.len(), 2, "one per boot, exported once each: {lines:#?}");
    assert!(configs[0].starts_with("{\"seq\":0,"));
    assert!(configs[1].starts_with("{\"seq\":1,"), "the chain continued");
    assert!(configs[0].contains(&format!("\"digest\":\"{}\"", sec.digest())));
    assert!(configs[0].contains("a weakening, said out loud"));
    let (v, check) = verify_file(&d.p("audit/audit.wal"), &FileBeacons::new(d.p("beacons/beacons")))
        .expect("verify");
    assert!(matches!(v, ChainVerify::Intact { len: 2, .. }), "{v:?}");
    assert_eq!(check, BeaconCheck::Consistent);
}

#[test]
fn a_truncated_audit_chain_refuses_the_boot() {
    let d = Dirs::new("trunc");
    let sec = config(&d, 1, "");
    let a = start(&sec).expect("boot");
    for i in 0..5 {
        a.durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
    }
    a.close();
    let wal = d.p("audit/audit.wal");
    let len = engram_log::Wal::logical_len(&wal).expect("logical length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open");
    f.set_len(len - 30).expect("cut the chain short");
    drop(f);
    match start(&sec) {
        Err(e) => assert!(e.contains("truncated"), "{e}"),
        Ok(_) => panic!("started over a chain its beacon says was longer"),
    }
}

#[test]
fn no_subject_reaches_the_audit_directory_in_plaintext() {
    let d = Dirs::new("plain");
    let sec = config(&d, 1, "");
    let a = start(&sec).expect("boot");
    a.durable(
        Realm(3),
        Some((Realm(3), "https://idp.example", "alice@corp.example")),
        Some(1),
        AuditEvent::auth_failed("basic", "the credentials did not verify"),
        Duration::from_secs(5),
    )
    .expect("durable");
    a.close();
    // Every file the trail wrote, its subject table's segments in their
    // directory among them.
    let mut files = Vec::new();
    let mut dirs = vec![d.p("audit")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir") {
            let p = entry.expect("entry").path();
            if p.is_dir() { dirs.push(p) } else { files.push(p) }
        }
    }
    assert!(
        files.iter().any(|p| p.extension().is_some_and(|e| e == "seg")),
        "the premise: the trail wrote no segment of its subject table: {files:?}"
    );
    for p in files {
        let bytes = std::fs::read(&p).expect("read");
        for needle in [&b"alice"[..], b"corp.example", b"idp.example"] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{} holds {:?} in plaintext",
                p.display(),
                String::from_utf8_lossy(needle)
            );
        }
    }
    // The export resolves the subject (the configured mode), from the sealed
    // table, across the restart that reloaded it.
    let a = start(&sec).expect("reboot");
    a.close();
    let lines = export_lines(&d);
    assert!(
        lines.iter().any(|l| l.contains("\"subject\":\"alice@corp.example\"")),
        "{lines:#?}"
    );
}

#[test]
fn unlock_material_on_the_datas_filesystem_refuses_the_boot() {
    let d = Dirs::new("coloc");
    let sec = config(&d, 1, "");
    let e = audit::open_ring(sec.keys.as_ref().expect("keys"), Some(&d.p("data")))
        .err()
        .expect("refused");
    assert!(e.contains("same filesystem"), "{e}");
}

#[test]
fn an_audit_stream_reaches_a_syslog_collector_octet_counted() {
    let d = Dirs::new("syslog");
    let collector = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = collector.local_addr().expect("addr");
    let sec = config(
        &d,
        1,
        &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{addr}\"\n"),
    );
    let a = start(&sec).expect("boot");
    a.durable(Realm(3), None, Some(9), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    let (mut s, _) = collector.accept().expect("the exporter connects");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    while frames.len() < 2 {
        let mut chunk = [0u8; 4096];
        let n = s.read(&mut chunk).expect("read");
        assert!(n > 0, "the collector's stream ended early");
        buf.extend_from_slice(&chunk[..n]);
        while let Some(sp) = buf.iter().position(|b| *b == b' ') {
            let len: usize = std::str::from_utf8(&buf[..sp]).expect("utf8").parse().expect("octet count");
            if buf.len() < sp + 1 + len {
                break;
            }
            frames.push(String::from_utf8(buf[sp + 1..sp + 1 + len].to_vec()).expect("utf8"));
            buf.drain(..sp + 1 + len);
        }
    }
    assert!(frames[0].starts_with("<109>1 ") && frames[0].contains("\"event\":\"config\""), "{}", frames[0]);
    assert!(frames[1].starts_with("<108>1 ") && frames[1].contains("\"event\":\"tls_refused\""), "{}", frames[1]);
    a.close();
}

/// A real listener with the audit trail on, serving TLS as a deployment
/// does: sessions are recorded as they open and close, with the transport
/// they came over.
#[test]
fn a_session_is_recorded_as_it_opens_and_closes() {
    let d = Dirs::new("session");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(config(&d, 1, &pki().tls_section()))),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    wait_for(&d, "\"event\":\"config\"");
    {
        let mut s = engram_test_tls::stream(addr).expect("connect");
        s.write_all(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .expect("handshake");
        let mut v = [0u8; 4];
        s.read_exact(&mut v).expect("version");
    }
    let lines = wait_for(&d, "\"event\":\"session_closed\"");
    let opened = lines.iter().find(|l| l.contains("session_opened")).expect("opened");
    assert!(opened.contains("\"tls\":true") && opened.contains("\"connection\":"), "{opened}");
}

/// A trail that cannot take a record says so at once — it never parks the
/// caller — and takes records again once it has drained onto disk.
#[test]
fn a_full_trail_refuses_records_at_once_and_takes_them_again_once_drained() {
    let d = Dirs::new("full");
    let text = config_text(&d, 1000, "").replace("[audit]
", "[audit]
queue = 2
");
    let sec = SecurityConfig::parse(&text).expect("parses");
    let a = start(&sec).expect("boot");
    assert!(a.available());
    let mut taken = Vec::new();
    let refused_at = {
        let _stalled = a.pause();
        let mut refused = None;
        for i in 0..16 {
            let started = Instant::now();
            match a.ticketed(Realm(3), None, Some(i), AuditEvent::tls_refused()) {
                Ok(t) => taken.push(t),
                Err(_) => {
                    assert!(started.elapsed() < Duration::from_secs(1), "the refusal parked its caller");
                    refused = Some(i);
                    break;
                }
            }
        }
        assert!(!a.available(), "a trail that refused a record reported itself available");
        refused.expect("a stalled trail with a queue of two took sixteen records")
    };
    assert!(refused_at >= 2, "refused before the queue was full: {refused_at}");
    for t in taken {
        assert!(matches!(t.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))), "a taken record is made durable");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !a.available() {
        assert!(Instant::now() < deadline, "the drained trail never took records again");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(a.ticketed(Realm(3), None, Some(99), AuditEvent::tls_refused()).is_ok());
    a.close();
}

/// The configuration with the default beacon cadence: no `beacon_every`.
fn default_cadence(d: &Dirs) -> SecurityConfig {
    let text = config_text(d, 0, "").replace("beacon_every = 0\n", "");
    assert!(!text.contains("beacon_every"), "{text}");
    SecurityConfig::parse(&text).expect("parses")
}

/// Boot, take `n` durable records, and shut the trail down cleanly.
fn boot_and_record(sec: &SecurityConfig, n: u64) {
    let a = start(sec).expect("boot");
    for i in 0..n {
        a.durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
    }
    a.close();
}

/// The chain's records, read keylessly, and the byte offset of each.
fn records(wal: &Path) -> (engram_log::WalAnchor, Vec<engram_log::Entry>, Vec<usize>) {
    let (anchor, entries, _) = engram_log::Wal::open_anchored(wal).expect("read the chain");
    let mut at = engram_log::WAL_HEADER_LEN;
    let offsets = entries
        .iter()
        .map(|e| {
            let here = at;
            at += 8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32;
            here
        })
        .collect();
    (anchor, entries, offsets)
}

/// One byte of one record in the middle of the chain is flipped. That is not
/// a torn tail, and nothing after it may be discarded: the boot refuses,
/// naming the record and its offset and the command that sets the chain
/// aside — and neither the verifier nor the refused boot changes a byte.
#[test]
fn a_bit_flipped_audit_record_refuses_the_boot_and_the_verifier_changes_no_byte() {
    let d = Dirs::new("flip");
    let sec = default_cadence(&d);
    boot_and_record(&sec, 6);
    let wal = d.p("audit/audit.wal");
    let (_, _, offsets) = records(&wal);
    let at = offsets[2] + 8 + engram_log::HEADER_LEN + 4 + 5;
    let mut bytes = std::fs::read(&wal).expect("read");
    bytes[at] ^= 0x01;
    std::fs::write(&wal, &bytes).expect("flip one bit");

    let (v, _) = verify_file(&wal, &FileBeacons::new(d.p("beacons/beacons"))).expect("verify");
    assert!(matches!(v, ChainVerify::Broken { seq: 2 }), "the verifier did not report the break: {v:?}");
    assert!(std::fs::read(&wal).expect("read") == bytes, "the verifier changed the chain");
    match start(&sec) {
        Err(e) => {
            assert!(e.contains("record 2") && e.contains(&format!("byte {}", offsets[2])), "{e}");
            assert!(e.contains("audit quarantine"), "the refusal names no way forward: {e}");
        }
        Ok(_) => panic!("booted over a chain with a flipped byte in its middle"),
    }
    assert!(std::fs::read(&wal).expect("read") == bytes, "the refused boot changed the chain");
}

/// With the default cadence a short-lived trail never reaches a count
/// beacon; its clean shutdown publishes one, so records cut after it — at a
/// record boundary, a chain that verifies — are caught.
#[test]
fn a_chain_cut_after_its_last_beacon_refuses_the_boot() {
    let d = Dirs::new("cut");
    let sec = default_cadence(&d);
    boot_and_record(&sec, 5);
    let wal = d.p("audit/audit.wal");
    let (anchor, entries, _) = records(&wal);
    assert_eq!(entries.len(), 6, "the configuration record and five more");
    {
        let (_, _, mut w) = engram_log::Wal::open_anchored(&wal).expect("open");
        w.rotate(anchor, &entries[..4]).expect("cut the last two records");
    }
    match start(&sec) {
        Err(e) => assert!(e.contains("truncated"), "{e}"),
        Ok(_) => panic!("booted over a chain cut after its last beacon"),
    }
}

/// A chain with records and no beacon at all is a chain whose evidence of
/// its own length was deleted: the boot refuses, rather than treating it as
/// a trail that never published one.
#[test]
fn a_deleted_beacon_file_refuses_the_boot_over_a_non_empty_chain() {
    let d = Dirs::new("nobeacon");
    let sec = config(&d, 1, "");
    boot_and_record(&sec, 3);
    std::fs::remove_file(d.p("beacons/beacons")).expect("delete the beacons");
    match start(&sec) {
        Err(e) => assert!(e.contains("no beacon"), "{e}"),
        Ok(_) => panic!("booted over a non-empty chain with no beacon"),
    }
}

fn server_bin() -> PathBuf {
    let mut p = std::env::current_exe().expect("current exe");
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join(format!("engram-server{}", std::env::consts::EXE_SUFFIX))
}

fn cli(args: &[&str]) -> (i32, String) {
    let out = std::process::Command::new(server_bin()).args(args).output().expect("run engram-server");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

/// The operator's way forward from a refused boot: `audit verify` says what
/// is wrong and changes nothing; `audit quarantine` moves the chain aside,
/// byte for byte, and starts a new one whose first record names it and the
/// last hash that verified. The server then boots, and the new chain verifies.
#[test]
fn a_broken_chain_is_quarantined_and_the_new_chain_names_it() {
    let d = Dirs::new("quarantine");
    let text = config_text(&d, 1, "");
    std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
    let sec = SecurityConfig::parse(&text).expect("parses");
    boot_and_record(&sec, 4);
    let wal = d.p("audit/audit.wal");
    let (_, entries, offsets) = records(&wal);
    let mut bytes = std::fs::read(&wal).expect("read");
    bytes[offsets[3] + 8 + engram_log::HEADER_LEN + 4 + 2] ^= 0x10;
    std::fs::write(&wal, &bytes).expect("flip");
    assert!(start(&sec).is_err(), "booted over a broken chain");

    let audit_dir = d.p("audit").display().to_string();
    let conf = d.p("conf/engram.toml").display().to_string();
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("record 3"), "{report}");
    assert!(std::fs::read(&wal).expect("read") == bytes, "verify changed the chain");

    let (code, report) = cli(&["audit", "quarantine", &audit_dir, "--config", &conf]);
    assert_eq!(code, 0, "{report}");
    let moved: Vec<PathBuf> = std::fs::read_dir(d.p("audit"))
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("audit.wal.quarantined-")))
        .collect();
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert!(std::fs::read(&moved[0]).expect("read") == bytes, "the quarantined chain is not the one refused");

    let a = start(&sec).expect("the server boots on the new chain");
    a.close();
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
    assert_eq!(code, 0, "{report}");
    let last_good: String = entries[2].hash.iter().map(|b| format!("{b:02x}")).collect();
    let lines = wait_for(&d, "\"event\":\"quarantined\"");
    let q = lines.iter().find(|l| l.contains("\"event\":\"quarantined\"")).expect("the quarantine record");
    let name = moved[0].file_name().expect("name").to_string_lossy().to_string();
    assert!(q.contains(&name), "the record does not name the quarantined file: {q}");
    assert!(q.contains(&last_good), "the record does not name the last good hash: {q}");
    assert!(q.contains("\"broken_seq\":3"), "{q}");
}

/// Under `fail_open` — a weakened default — a full trail counts what it
/// could not take and the caller proceeds.
#[test]
fn a_fail_open_trail_never_refuses_and_never_reports_itself_unavailable() {
    let d = Dirs::new("open");
    let text = config_text(&d, 1000, "")
        .replace("[audit]
", "[audit]
queue = 1
full_policy = \"fail_open\"
");
    let sec = SecurityConfig::parse(&text).expect("parses");
    let a = start(&sec).expect("boot");
    {
        let _stalled = a.pause();
        for i in 0..8 {
            assert!(a.ticketed(Realm(3), None, Some(i), AuditEvent::tls_refused()).is_ok());
        }
        assert!(a.available());
    }
    a.close();
}

/// A beacon file whose last complete line is not a beacon the server wrote —
/// a line that is no beacon at all, or one whose MAC does not authenticate —
/// refuses the boot, and the refusal names `audit quarantine`. That command
/// must then be a way on: `audit verify` reports what it found, `audit
/// quarantine` sets those beacons aside with the chain, and the server boots
/// over the new chain. Nothing is edited by hand.
#[test]
fn an_unreadable_or_forged_beacon_file_is_quarantined_and_the_server_boots_again() {
    for (tag, forged) in [("garbage", false), ("forged", true)] {
        let d = Dirs::new(&format!("beacon-{tag}"));
        let text = config_text(&d, 1, "");
        std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
        let sec = SecurityConfig::parse(&text).expect("parses");
        boot_and_record(&sec, 3);
        let wal = d.p("audit/audit.wal");
        let (_, entries, _) = records(&wal);
        let line = if forged {
            let head: String = entries.last().expect("records").hash.iter().map(|b| format!("{b:02x}")).collect();
            format!("{} {head} {}\n", entries.len(), "ab".repeat(32))
        } else {
            "garbage line\n".to_string()
        };
        std::fs::OpenOptions::new()
            .append(true)
            .open(d.p("beacons/beacons"))
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .expect("append to the beacons");
        match start(&sec) {
            Err(e) => assert!(e.contains("audit quarantine"), "{tag}: the refusal names no way forward: {e}"),
            Ok(_) => panic!("{tag}: booted over a beacon file whose last line is not the server's"),
        }

        let audit_dir = d.p("audit").display().to_string();
        let conf = d.p("conf/engram.toml").display().to_string();
        let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
        assert_eq!(code, 1, "{tag}: {report}");
        assert!(report.contains("the chain does NOT stand"), "{tag}: verify printed no report: {report}");
        let (code, report) = cli(&["audit", "quarantine", &audit_dir, "--config", &conf]);
        assert_eq!(code, 0, "{tag}: {report}");
        let aside: Vec<PathBuf> = std::fs::read_dir(d.p("beacons"))
            .expect("dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("beacons.quarantined-")))
            .collect();
        assert_eq!(aside.len(), 1, "{tag}: the beacons were not set aside: {aside:?}");
        assert!(
            std::fs::read_to_string(&aside[0]).expect("read").ends_with(&line),
            "{tag}: the beacons set aside are not the ones refused"
        );
        let a = start(&sec).unwrap_or_else(|e| panic!("{tag}: the server does not boot on the new chain: {e}"));
        a.close();
        let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
        assert_eq!(code, 0, "{tag}: {report}");
    }
}

/// Beacons on the chain's own filesystem are lost with it: a disk that loses
/// both loses the evidence of its own loss. A boot over such a trail prints
/// that as a weakened default, and the configuration's audit record names it
/// (remediation plan M33).
#[test]
fn beacons_beside_the_chain_are_on_the_configuration_record() {
    let d = Dirs::new("beside");
    let text = config_text(&d, 1, &pki().tls_section())
        .replace(&lit(&d.p("beacons/beacons")), &lit(&d.p("audit/audit.beacons")));
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    assert_eq!(sec.audit_place().expect("a place").beacons, d.p("audit/audit.beacons"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let lines = wait_for(&d, "\"event\":\"config\"");
    let record = lines.iter().find(|l| l.contains("\"event\":\"config\"")).expect("the configuration record");
    let (_, weakened) = record.split_once("\"weakened\":[").expect("the record's weakened list");
    assert!(
        weakened.contains("audit.beacons ") && weakened.contains("shares a filesystem with the audit chain"),
        "the configuration's record does not name beacons beside the chain: {record}"
    );
}

/// A lazy event the trail has no room for is dropped, never waited for — and
/// the loss is on the record (remediation plan M34): the first record the
/// trail writes after it says how many were dropped, and the last record that
/// was durable when the first of them was. A dropped event takes no sequence
/// number, so without it a loss was a gap no collector could see.
///
/// The trail is stalled with a queue of one and offered more sessions than it
/// can hold: its thread holds one or none of them and the queue one, and the
/// rest are dropped. However many it held, every session offered is either on
/// the chain or counted on the one record that reports the loss — the first
/// written after the boot's configuration, which is record 0.
#[test]
fn a_dropped_lazy_event_is_reported_in_the_next_record() {
    const OFFERED: u64 = 8;
    let d = Dirs::new("dropped");
    let text = config_text(&d, 1000, "").replace("[audit]\n", "[audit]\nqueue = 1\n");
    let sec = SecurityConfig::parse(&text).expect("parses");
    let a = start(&sec).expect("boot");
    {
        let _stalled = a.pause();
        for i in 0..OFFERED {
            a.lazy(Realm(3), Some(100 + i), AuditEvent::session_opened(false));
        }
    }
    a.durable(Realm(3), None, Some(999), AuditEvent::tls_refused(), Duration::from_secs(10))
        .expect("the drained trail takes a durable record");
    a.close();
    let lines = wait_for(&d, "\"event\":\"tls_refused\"");
    let taken = lines.iter().filter(|l| l.contains("\"event\":\"session_opened\"")).count() as u64;
    assert!((1..=2).contains(&taken), "a stalled trail with a queue of one took {taken} sessions: {lines:#?}");
    let reporting: Vec<&String> = lines.iter().filter(|l| l.contains("\"dropped\":")).collect();
    assert_eq!(reporting.len(), 1, "one record reports the loss, once: {lines:#?}");
    let report = reporting[0];
    assert!(
        report.starts_with("{\"seq\":1,") && report.contains("\"event\":\"session_opened\""),
        "the loss is not on the first record written after it: {report}"
    );
    assert!(
        report.contains(&format!("\"dropped\":{},\"dropped_since\":0,", OFFERED - taken)),
        "every session offered is on the chain or counted as dropped since the configuration's record: {report}"
    );
}

/// Under `fail_open` a record the trail has no room for is not refused: its
/// caller goes on without it. That is a loss as a dropped lazy event is, and
/// on the record as one is (remediation plan M34): the next record the trail
/// writes reports it.
///
/// The trail is stalled with a queue of one and offered more records than it
/// can hold, by every way a record is offered and waited for. Every one is
/// either on the chain or counted on the one record that reports the loss.
#[test]
fn under_fail_open_a_record_the_trail_had_no_room_for_is_reported_in_the_next_record() {
    const TICKETED: u64 = 6;
    let d = Dirs::new("open-dropped");
    let text = config_text(&d, 1000, "")
        .replace("[audit]\n", "[audit]\nqueue = 1\nfull_policy = \"fail_open\"\n");
    let sec = SecurityConfig::parse(&text).expect("parses");
    let a = start(&sec).expect("boot");
    let share = engram_bolt::Charge::once(engram_bolt::AuditShare::Realm(Realm(3)));
    {
        let _stalled = a.pause();
        for i in 0..TICKETED {
            a.ticketed(Realm(3), None, Some(100 + i), AuditEvent::tls_refused()).expect("fail_open refuses nothing");
        }
        let waited = a.durable(Realm(3), None, Some(200), AuditEvent::tls_refused(), Duration::from_millis(50));
        assert_eq!(waited, Ok(u64::MAX), "under fail_open the caller goes on without its record");
        a.ticketed_charged(share, Realm(3), None, Some(201), AuditEvent::tls_refused())
            .expect("fail_open refuses nothing")
            .expect("a record of its own");
        let charged = a.durable_charged(share, Realm(3), None, Some(202), AuditEvent::tls_refused(), Duration::from_millis(50));
        assert_eq!(charged, Ok(None), "under fail_open the caller goes on without its record");
    }
    a.durable(Realm(3), None, Some(999), AuditEvent::session_opened(false), Duration::from_secs(10))
        .expect("the drained trail takes a durable record");
    a.close();
    let lines = wait_for(&d, "\"event\":\"session_opened\"");
    let taken = lines.iter().filter(|l| l.contains("\"event\":\"tls_refused\"")).count() as u64;
    let all = TICKETED + 3;
    assert!((1..=2).contains(&taken), "a stalled trail with a queue of one took {taken} records: {lines:#?}");
    let reporting: Vec<&String> = lines.iter().filter(|l| l.contains("\"dropped\":")).collect();
    assert_eq!(reporting.len(), 1, "one record reports the loss, once: {lines:#?}");
    let report = reporting[0];
    let counted = format!("\"dropped\":{},\"dropped_since\":0", all - taken);
    assert!(
        report.starts_with("{\"seq\":1,") && (report.contains(&format!("{counted},")) || report.ends_with(&format!("{counted}}}"))),
        "every record offered is on the chain or counted as dropped since the configuration's record: {lines:#?}"
    );
}

/// `[[audit.export]]` to a syslog collector at `addr` beside the JSON Lines,
/// out for a second before it is an outage.
fn outage_config(d: &Dirs, addr: SocketAddr) -> SecurityConfig {
    outage_config_with(d, addr, "")
}

/// [`outage_config`], with `extra` in the syslog target's table.
fn outage_config_with(d: &Dirs, addr: SocketAddr, extra: &str) -> SecurityConfig {
    let text = config_text(d, 1000, &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{addr}\"\n{extra}"))
        .replace("[audit]\n", "[audit]\nexport_outage_secs = 1\n");
    SecurityConfig::parse(&text).expect("parses")
}

/// A collector on `listener` that hands every connection it takes to
/// `take`, until it is dropped.
struct Collector {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Collector {
    fn new(listener: TcpListener, mut take: impl FnMut(TcpStream) + Send + 'static) -> Collector {
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => take(s),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Collector {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn is_outage(l: &str) -> bool {
    l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":false")
}

fn is_recovery(l: &str) -> bool {
    l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":true")
}

/// Records written every tenth of a second, so the sender keeps connecting,
/// until the export holds a line `want` accepts or `within` passes: the
/// export as it then stands.
fn feed_until(a: &audit::AuditHandle, d: &Dirs, within: Duration, want: impl Fn(&str) -> bool) -> Vec<String> {
    let deadline = Instant::now() + within;
    let mut i = 1_000;
    loop {
        i += 1;
        a.durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
            .expect("durable");
        let lines = export_lines(d);
        if lines.iter().any(|l| want(l)) || Instant::now() >= deadline {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A collector that takes each connection and closes it — one at its session
/// limit, a proxy with nothing behind it — delivers nothing, whatever a fresh
/// connection takes into its buffers before it goes. It is out, and stays
/// out however often the sender connects again (remediation plan M34): no
/// connection it takes stays up long enough to count as delivering.
#[test]
fn a_collector_that_closes_every_connection_it_takes_is_out_and_never_recovers() {
    let d = Dirs::new("outage-closing");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let _collector = Collector::new(listener, drop);
    let a = start(&outage_config(&d, addr)).expect("boot");
    let lines = feed_until(&a, &d, Duration::from_secs(60), is_outage);
    let out = lines.iter().find(|l| is_outage(l)).unwrap_or_else(|| {
        panic!("a collector that closes every connection was never recorded out: {lines:#?}")
    });
    assert!(out.contains("\"export_target\":1,"), "{out}");
    let lines = feed_until(&a, &d, Duration::from_secs(6), is_recovery);
    a.close();
    assert!(
        !lines.iter().any(|l| is_recovery(l)),
        "a collector that closes every connection was recorded as delivering again: {lines:#?}"
    );
}

/// A TLS collector that takes the connection and never answers the handshake
/// is out once the handshake has waited ten seconds — rather than holding the
/// sender for good, with nothing on the record and the outage never counted
/// (remediation plan M34) — out from when the handshake began, and out while
/// it never answers.
#[test]
fn a_tls_collector_that_never_answers_its_handshake_is_out() {
    let d = Dirs::new("outage-tls");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let held = Arc::new(Mutex::new(Vec::new()));
    let holding = Arc::clone(&held);
    let _collector = Collector::new(listener, move |s| holding.lock().expect("lock").push(s));
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("a certificate");
    std::fs::write(d.p("conf/ca.pem"), ca.cert.pem()).expect("write the authority");
    let sec = outage_config_with(&d, addr, &format!("tls = true\nca = {}\n", lit(&d.p("conf/ca.pem"))));
    let a = start(&sec).expect("boot");
    a.durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    let out = wait_for_line(&d, is_outage);
    assert!(out.contains("\"export_target\":1,"), "{out}");
    assert!(!held.lock().expect("lock").is_empty(), "the collector took no connection: the outage is not its silence");
    // Out from when the handshake began, not from when it gave up.
    let (_, ms) = out.split_once("\"out_ms\":").expect("how long it has been out");
    let ms: u64 = ms.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number");
    assert!(ms >= 9_000, "the outage is timed from the handshake's failure, not its start: {out}");
    let lines = feed_until(&a, &d, Duration::from_secs(4), is_recovery);
    a.close();
    assert!(
        !lines.iter().any(|l| is_recovery(l)),
        "a collector that never answered its handshake was recorded as delivering again: {lines:#?}"
    );
}

/// An address nothing listens on, which a collector can listen on later.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr")
}

/// The first export line `want` accepts, within a minute: a refused connect
/// to loopback takes a second or two on Windows, and the outage must then
/// last past its threshold.
fn wait_for_line(d: &Dirs, want: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(l) = export_lines(d).into_iter().find(|l| want(l)) {
            return l;
        }
        assert!(Instant::now() < deadline, "not in the export: {:#?}", export_lines(d));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A metric's value in the exposition, or `None` when it is not there.
fn metric(name: &str) -> Option<u64> {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
}

/// A syslog collector that is down for longer than `export_outage_secs` is on
/// the record (remediation plan M34): the trail writes an outage record naming
/// the target, by its place among the exports, and how long it has been out —
/// once, however long the outage lasts — and a record when it delivers again.
/// Lines kept in the syslog backlog never reached the chain's own record of
/// the outage, which was nowhere else.
#[test]
fn an_export_outage_past_its_threshold_is_audited() {
    let d = Dirs::new("outage");
    let addr = closed_port();
    let sec = outage_config(&d, addr);
    let a = start(&sec).expect("boot");
    a.durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    let out = wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\""));
    assert!(
        out.contains("\"export_target\":1,") && out.contains("\"recovered\":false"),
        "the outage record names the syslog target, second of the exports: {out}"
    );
    let (_, ms) = out.split_once("\"out_ms\":").expect("how long it has been out");
    let ms: u64 = ms.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number");
    assert!(ms >= 1000, "recorded as an outage before its threshold: {out}");

    // The collector comes up: the backlog is delivered, and the trail says
    // the target delivers again.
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
    let back = wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":true"));
    assert!(back.contains("\"export_target\":1,"), "{back}");
    a.close();
    let lines = export_lines(&d);
    assert_eq!(
        lines.iter().filter(|l| l.contains("\"event\":\"export_outage\"")).count(),
        2,
        "one record as the outage passed its threshold and one as it ended: {lines:#?}"
    );
}

/// The same outage, on `/metrics`: `engram_audit_export_outages_total`
/// counts the outages that passed their threshold, and
/// `engram_audit_exports_out` is the targets out past it now.
#[test]
fn an_export_outage_past_its_threshold_is_counted_in_a_metric() {
    let d = Dirs::new("outage-metric");
    let before = metric("engram_audit_export_outages_total").expect("the outage counter is exported");
    let sec = outage_config(&d, closed_port());
    let a = start(&sec).expect("boot");
    a.durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\""));
    let after = metric("engram_audit_export_outages_total").expect("the outage counter is exported");
    assert!(after > before, "the outage was recorded and not counted: {before} -> {after}");
    let out = metric("engram_audit_exports_out").expect("the targets out are exported");
    assert!(out >= 1, "a target out past its threshold is not among the targets out: {out}");
    a.close();
}

/// `export_outage_secs` is bounded, from a second to a day, and a value
/// outside that is refused naming the setting and its bounds. It is part of
/// the recorded configuration once set, and a file that does not set it
/// keeps its digest.
#[test]
fn an_export_outage_threshold_out_of_bounds_is_refused_by_name() {
    let d = Dirs::new("outage-bounds");
    let with = |secs: &str| config_text(&d, 1, "").replace("[audit]\n", &format!("[audit]\nexport_outage_secs = {secs}\n"));
    for bad in ["0", "86401"] {
        let refused = match SecurityConfig::parse(&with(bad)) {
            Ok(_) => panic!("an export_outage_secs of {bad} was taken"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&format!("audit.export_outage_secs = {bad}")) && refused.contains("between 1 and 86400"),
            "the refusal names the setting and its bounds: {refused}"
        );
    }
    let unset = config(&d, 1, "");
    assert_eq!(unset.audit.export_outage_secs, 300, "five minutes unless set");
    let default = SecurityConfig::parse(&with("300")).expect("parses");
    let set = SecurityConfig::parse(&with("60")).expect("parses");
    assert_eq!(set.audit.export_outage_secs, 60);
    assert_eq!(unset.digest(), default.digest(), "setting the default changes nothing recorded");
    assert_ne!(unset.digest(), set.digest(), "the threshold is part of the recorded configuration");
}

/// `rotation_interval_secs` is bounded, from a second to a day, and a value
/// outside that is refused naming the setting and its bounds. It is an hour
/// unless set, part of the recorded configuration once set to another, and a
/// file that does not set it keeps its digest.
#[test]
fn a_rotation_interval_out_of_bounds_is_refused_by_name() {
    let d = Dirs::new("rotation-bounds");
    let with = |secs: &str| config_text(&d, 1, "").replace("[audit]\n", &format!("[audit]\nrotation_interval_secs = {secs}\n"));
    for bad in ["0", "86401"] {
        let refused = match SecurityConfig::parse(&with(bad)) {
            Ok(_) => panic!("a rotation_interval_secs of {bad} was taken"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&format!("audit.rotation_interval_secs = {bad}")) && refused.contains("between 1 and 86400"),
            "the refusal names the setting and its bounds: {refused}"
        );
    }
    let unset = config(&d, 1, "");
    assert_eq!(unset.audit.rotation_interval_secs, 3600, "an hour unless set");
    let default = SecurityConfig::parse(&with("3600")).expect("parses");
    let set = SecurityConfig::parse(&with("60")).expect("parses");
    assert_eq!(set.audit.rotation_interval_secs, 60);
    for bound in ["1", "86400"] {
        SecurityConfig::parse(&with(bound)).expect("a bound is taken");
    }
    assert_eq!(unset.digest(), default.digest(), "setting the default changes nothing recorded");
    assert_ne!(unset.digest(), set.digest(), "the interval is part of the recorded configuration");
}

/// `beacon_interval_secs` is how long a trail that has advanced may go
/// without a beacon. It is bounded, from a second to an hour, and a value
/// outside that is refused naming the setting and its bounds. The trail
/// keeps to it: given a second, a quiet trail's records are attested within
/// a few, long before the default minute would have come. It is part of the
/// recorded configuration once set, and a file that does not set it keeps
/// its digest.
#[test]
fn the_beacon_interval_is_configurable_and_bounded() {
    let d = Dirs::new("interval");
    let with = |secs: &str| config_text(&d, 1000, "").replace("[audit]\n", &format!("[audit]\nbeacon_interval_secs = {secs}\n"));
    for bad in ["0", "3601"] {
        let refused = match SecurityConfig::parse(&with(bad)) {
            Ok(_) => panic!("a beacon_interval_secs of {bad} was taken"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&format!("audit.beacon_interval_secs = {bad}")) && refused.contains("between 1 and 3600"),
            "the refusal names the setting and its bounds: {refused}"
        );
    }
    let unset = config(&d, 1000, "");
    let default = SecurityConfig::parse(&with("60")).expect("parses");
    let set = SecurityConfig::parse(&with("1")).expect("parses");
    assert_eq!(unset.digest(), default.digest(), "setting the default changes nothing recorded");
    assert_ne!(unset.digest(), set.digest(), "the interval is part of the recorded configuration");

    // A record, and then nothing: no count beacon comes at a thousand
    // records, and no stop's beacon, so only the clock attests it.
    let a = start(&set).expect("boot");
    a.durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(5))
        .expect("durable");
    let beacons = FileBeacons::new(d.p("beacons/beacons"));
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let attested = beacons.latest().expect("read the beacons").map_or(0, |b| b.len);
        if attested >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a trail given a beacon every second attested {attested} of its 2 records in fifteen seconds"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    a.close();
}

/// A chain deleted from under its beacons is a chain cut to nothing: the boot
/// refuses it as truncated, names `audit quarantine`, and changes nothing —
/// it creates no new chain in the old one's place, and the beacons are as
/// they were.
#[test]
fn a_missing_chain_with_beacons_refuses_the_boot() {
    let d = Dirs::new("missing-boot");
    let sec = config(&d, 1, "");
    boot_and_record(&sec, 3);
    let wal = d.p("audit/audit.wal");
    let beacons = std::fs::read(d.p("beacons/beacons")).expect("the beacons");
    std::fs::remove_file(&wal).expect("delete the chain");
    match start(&sec) {
        Err(e) => {
            assert!(e.contains("truncated"), "refused, but not as a chain cut short: {e}");
            assert!(e.contains("audit quarantine"), "the refusal names no way forward: {e}");
        }
        Ok(_) => panic!("booted over a deleted chain whose beacons attest four records"),
    }
    assert!(!wal.exists(), "the refused boot started a new chain in the deleted one's place");
    assert!(std::fs::read(d.p("beacons/beacons")).expect("the beacons") == beacons, "the refused boot changed the beacons");
}

/// The way forward from a deleted chain is the one from any other refusal:
/// `audit verify` says the chain is missing, rather than failing to read it,
/// and `audit quarantine` takes it, with nothing to set aside. The new chain
/// resumes above the highest beacon, so no attested or exported sequence
/// number is used twice, and continues from the head that beacon attests —
/// with no export cursor left, so the beacon alone says where. Its first
/// record says the chain was missing. The server then boots over it. A `DIR`
/// that is not there at all is not a chain deleted from it: verify refuses
/// it by name, as a usage error, rather than calling it tampered with.
#[test]
fn quarantining_a_missing_chain_resumes_above_its_last_beacon() {
    let d = Dirs::new("missing-quarantine");
    let text = config_text(&d, 1, "");
    std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
    let sec = SecurityConfig::parse(&text).expect("parses");
    boot_and_record(&sec, 4);
    let latest = FileBeacons::new(d.p("beacons/beacons")).latest().expect("read").expect("a beacon");
    assert_eq!(latest.len, 5, "the configuration record and four more");
    let head: String = latest.head.iter().map(|b| format!("{b:02x}")).collect();
    let wal = d.p("audit/audit.wal");
    std::fs::remove_file(&wal).expect("delete the chain");

    let audit_dir = d.p("audit").display().to_string();
    let conf = d.p("conf/engram.toml").display().to_string();
    let beacons = d.p("beacons/beacons").display().to_string();
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
    assert!(report.contains("MISSING"), "verify does not say the chain is missing: {report}");
    assert!(report.contains("TRUNCATED") && report.contains("audit quarantine"), "{report}");
    assert_eq!(code, 1, "{report}");

    let nowhere = d.p("no/such/dir").display().to_string();
    for flags in [["--config", conf.as_str()], ["--beacons", beacons.as_str()]] {
        let (code, report) = cli(&["audit", "verify", &nowhere, flags[0], flags[1]]);
        assert!(
            report.contains("not a directory") && !report.contains("MISSING") && !report.contains("audit quarantine"),
            "verify {} took a DIR that is not there for a deleted chain: {report}",
            flags[0]
        );
        assert_eq!(code, 2, "verify {} of a DIR that is not there: {report}", flags[0]);
    }

    // The exporter's cursor would put the floor at 5 by itself.
    let cursors: Vec<PathBuf> = std::fs::read_dir(d.p("audit"))
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().is_some_and(|n| {
            let n = n.to_string_lossy();
            n.starts_with("export-") && n.ends_with(".cursor")
        }))
        .collect();
    assert!(!cursors.is_empty(), "the export left no cursor in the trail's directory");
    for c in &cursors {
        std::fs::remove_file(c).expect("delete the export cursor");
    }
    let (code, report) = cli(&["audit", "quarantine", &audit_dir, "--config", &conf]);
    assert_eq!(code, 0, "{report}");
    assert!(report.contains("was missing"), "the quarantine does not say the chain was missing: {report}");
    assert!(report.contains("resumes at record 5"), "{report}");
    assert!(
        report.contains(&format!("continuing from {head}")),
        "the new chain does not continue from the head the last beacon attests ({head}): {report}"
    );
    let aside = std::fs::read_dir(d.p("audit"))
        .expect("dir")
        .filter(|e| e.as_ref().is_ok_and(|e| e.file_name().to_string_lossy().contains("quarantined")))
        .count();
    assert_eq!(aside, 0, "a missing chain left something set aside");
    assert!(!d.p("audit/audit.wal.quarantine").exists(), "the staged chain's name was left beside it");

    let a = start(&sec).expect("the server boots on the new chain");
    a.close();
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
    assert_eq!(code, 0, "{report}");
    let lines = wait_for(&d, "\"event\":\"quarantined\"");
    let q = lines.iter().find(|l| l.contains("\"event\":\"quarantined\"")).expect("the quarantine record");
    assert!(q.starts_with("{\"seq\":5,"), "the new chain does not resume above its last beacon: {q}");
    assert!(q.contains("\"missing\":true") && q.contains("\"resumes_at\":5"), "{q}");
    assert!(!q.contains("broken_seq"), "{q}");
}

/// Which missing chains the quarantine takes is the boot's own judgement of
/// them. Beside beacons that do not stand — a last line that is not a beacon,
/// or a beacon that does not authenticate — the boot refuses, though no
/// authentic beacon attests a record, so the quarantine takes the chain and
/// sets those beacons aside. Beside no beacon file, or beacons that stand and
/// attest no record, the boot starts a chain over it, so the quarantine
/// refuses it and changes nothing.
#[test]
fn a_missing_chain_is_quarantined_only_where_the_boot_would_refuse_it() {
    for tag in ["garbage", "forged", "none", "creation"] {
        let d = Dirs::new(&format!("missing-{tag}"));
        let text = config_text(&d, 1, "");
        std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
        let sec = SecurityConfig::parse(&text).expect("parses");
        boot_and_record(&sec, 0);
        let wal = d.p("audit/audit.wal");
        std::fs::remove_file(&wal).expect("delete the chain");
        let beacons = d.p("beacons/beacons");
        let all = std::fs::read_to_string(&beacons).expect("the beacons");
        let creation = all.lines().next().expect("a creation beacon").to_string();
        assert!(creation.starts_with("0 "), "{tag}: the first beacon attests no record: {creation}");
        let left = match tag {
            "garbage" => Some("garbage line\n".to_string()),
            "forged" => Some(format!("3 {} {}\n", "cd".repeat(32), "ab".repeat(32))),
            "creation" => Some(format!("{creation}\n")),
            _ => None,
        };
        match &left {
            Some(l) => std::fs::write(&beacons, l).expect("replace the beacons"),
            None => std::fs::remove_file(&beacons).expect("delete the beacons"),
        }
        let audit_dir = d.p("audit").display().to_string();
        let conf = d.p("conf/engram.toml").display().to_string();
        if matches!(tag, "garbage" | "forged") {
            assert!(start(&sec).is_err(), "{tag}: booted over a missing chain beside beacons that do not stand");
            let (code, report) = cli(&["audit", "quarantine", &audit_dir, "--config", &conf]);
            assert_eq!(code, 0, "{tag}: {report}");
            assert!(report.contains("was missing") && report.contains("were moved to"), "{tag}: {report}");
        } else {
            let (code, report) = cli(&["audit", "quarantine", &audit_dir, "--config", &conf]);
            assert_eq!(code, 1, "{tag}: {report}");
            assert!(report.contains("nothing to quarantine"), "{tag}: {report}");
            assert!(!wal.exists(), "{tag}: the refused quarantine started a chain");
            assert_eq!(std::fs::read_to_string(&beacons).ok(), left, "{tag}: the refused quarantine changed the beacons");
        }
        let a = start(&sec).unwrap_or_else(|e| panic!("{tag}: the server does not boot: {e}"));
        a.close();
    }
}

/// Without the audit key a beacon is compared, not authenticated: a forger's
/// beacon for a cut chain would compare as consistent. So `audit verify` with
/// `--beacons` alone exits 3 over a chain that stands — not 0, which only a
/// verification under the key gives — and 1 over one that does not, as with
/// the key.
#[test]
fn keyless_audit_verify_exits_with_its_own_code() {
    let d = Dirs::new("keyless");
    let text = config_text(&d, 1, "");
    std::fs::write(d.p("conf/engram.toml"), &text).expect("write the configuration");
    let sec = SecurityConfig::parse(&text).expect("parses");
    boot_and_record(&sec, 2);
    let audit_dir = d.p("audit").display().to_string();
    let beacons = d.p("beacons/beacons").display().to_string();
    let conf = d.p("conf/engram.toml").display().to_string();

    let (code, report) = cli(&["audit", "verify", &audit_dir, "--beacons", &beacons]);
    assert!(report.contains("NOT authenticated"), "{report}");
    assert_eq!(code, 3, "a keyless verification of a chain that stands: {report}");
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--config", &conf]);
    assert_eq!(code, 0, "a verification under the audit key: {report}");

    let wal = d.p("audit/audit.wal");
    let len = engram_log::Wal::logical_len(&wal).expect("logical length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open");
    f.set_len(len - 30).expect("cut the chain short");
    drop(f);
    let (code, report) = cli(&["audit", "verify", &audit_dir, "--beacons", &beacons]);
    assert_eq!(code, 1, "a keyless verification of a chain that does not stand: {report}");
}

// ─── Who a login claimed, and where it came from (remediation plan M31) ────

const HANDSHAKE: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const THROTTLED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";

/// `config_text` with authentication on and one local account, alice, served
/// over TLS as a deployment is: a LOGON is checked, and a failed one
/// recorded.
fn authenticating(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), phc).expect("write the verifier");
    let verifier = format!("file:{}", d.p("conf/alice.phc").display()).replace('\\', "/");
    let text = config_text(
        d,
        1,
        &format!(
            "\n[[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = []\n\n{}",
            pki().tls_section()
        ),
    )
    .replace("[auth]\nmode = \"off\"\n\n", "");
    SecurityConfig::parse(&text).expect("the authenticating configuration parses")
}

/// A server over `sec` on a loopback port of its own, once its trail has
/// recorded its configuration.
fn serve(d: &Dirs, sec: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    wait_for(d, "\"event\":\"config\"");
    addr
}

fn bolt(tag: u8, fields: &[(&str, &str)]) -> Vec<u8> {
    let extras = engram_cypher::Value::Map(
        fields.iter().map(|(k, v)| (k.to_string(), engram_cypher::Value::Str((*v).into()))).collect(),
    );
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &[engram_bolt::Pack::Value(extras)], &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

/// One reply: its tag, and its failure code if it is a failure.
fn bolt_reply(s: &mut Stream) -> (u8, Option<String>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(engram_bolt::Pack::Struct { tag, fields }) = engram_bolt::Decoder::new(&payload).decode() else {
                panic!("an undecodable reply");
            };
            let code = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(engram_cypher::Value::Map(m))) => match m.get("code") {
                    Some(engram_cypher::Value::Str(c)) => Some(c.clone()),
                    _ => None,
                },
                _ => None,
            };
            return (tag, code);
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A password LOGON as `principal`, on a connection of its own: the code its
/// refusal was answered with.
fn refused_logon(addr: SocketAddr, principal: &str, password: &str) -> String {
    let mut s = engram_test_tls::stream(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&bolt(0x01, &[])).expect("hello");
    assert_eq!(bolt_reply(&mut s).0, 0x70, "HELLO");
    s.write_all(&bolt(0x6A, &[("scheme", "basic"), ("principal", principal), ("credentials", password)]))
        .expect("logon");
    let (tag, code) = bolt_reply(&mut s);
    assert_eq!(tag, 0x7F, "{principal}'s LOGON was not refused");
    code.expect("a refusal with no code")
}

/// The exported records of `event`, once there are at least `n`.
fn exported(d: &Dirs, event: &str, n: usize) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let records: Vec<serde_json::Value> = export_lines(d)
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|r| r["event"] == event)
            .collect();
        if records.len() >= n {
            return records;
        }
        assert!(Instant::now() < deadline, "{} {event} records exported, not {n}: {records:#?}", records.len());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A pseudonym, as the export writes one: 32 hex digits.
fn is_pseudonym(v: &serde_json::Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Whether any file of the trail's directory holds `needle` as it stands.
fn in_the_clear(d: &Dirs, needle: &str) -> Option<PathBuf> {
    std::fs::read_dir(d.p("audit")).expect("the trail's directory").find_map(|e| {
        let p = e.expect("entry").path();
        let bytes = std::fs::read(&p).ok()?;
        bytes.windows(needle.len()).any(|w| w == needle.as_bytes()).then_some(p)
    })
}

/// A failed login said what failed and nothing of who tried or from where:
/// the scheme and the reason, never the address it came from or the
/// principal its credential claimed, so a password-spraying run left no
/// trace of its source or its targets. Both are on the record now, each as a
/// pseudonym the subject table holds — the same one for every failure from
/// that address claiming that principal, and resolved by the export as an
/// actor is — and neither is anywhere in the trail's directory in the clear.
#[test]
fn a_failed_login_record_names_its_source_and_claimed_principal_pseudonymously() {
    let d = Dirs::new("who");
    let addr = serve(&d, authenticating(&d));
    // Failures until the throttle bites: a failed login and a throttled one,
    // the first of each kind a record of its own.
    let deadline = Instant::now() + Duration::from_secs(40);
    while refused_logon(addr, "mallory", "guess") != THROTTLED {
        assert!(Instant::now() < deadline, "mallory was never throttled");
    }
    let failed = exported(&d, "auth_failed", 1).remove(0);
    let throttled = exported(&d, "login_throttled", 1).remove(0);
    for r in [&failed, &throttled] {
        assert!(is_pseudonym(&r["source"]), "no pseudonymous source: {r}");
        assert!(is_pseudonym(&r["claimed"]), "no pseudonymous claimed principal: {r}");
        assert_eq!(r["source_address"], "127.0.0.1", "the export does not resolve the source: {r}");
        assert_eq!(r["claimed_issuer"], "local", "the export does not resolve the claimed principal: {r}");
        assert_eq!(r["claimed_subject"], "mallory", "the export does not resolve the claimed principal: {r}");
    }
    assert_eq!(failed["source"], throttled["source"], "one address, two pseudonyms:\n{failed}\n{throttled}");
    assert_eq!(failed["claimed"], throttled["claimed"], "one claimed principal, two pseudonyms:\n{failed}\n{throttled}");
    assert_ne!(failed["source"], failed["claimed"], "a source and a principal share a pseudonym: {failed}");
    for needle in ["mallory", "127.0.0.1"] {
        if let Some(p) = in_the_clear(&d, needle) {
            panic!("{} holds {needle:?} in the clear", p.display());
        }
    }
}

/// A session's opening record said how it came — a socket, in-process or
/// forwarded — and not from where. It names its source now, as a failed
/// login does: a pseudonym, the same for every session from that address,
/// that the export resolves and the trail's directory never holds in the
/// clear.
#[test]
fn a_session_record_names_its_source_pseudonymously() {
    let d = Dirs::new("from");
    let addr = serve(&d, config(&d, 1, &pki().tls_section()));
    for _ in 0..2 {
        let mut s = engram_test_tls::stream(addr).expect("connect");
        s.write_all(&HANDSHAKE).expect("handshake");
        let mut v = [0u8; 4];
        s.read_exact(&mut v).expect("version");
    }
    let opened = exported(&d, "session_opened", 2);
    for r in &opened {
        assert!(is_pseudonym(&r["source"]), "no pseudonymous source: {r}");
        assert_eq!(r["source_address"], "127.0.0.1", "the export does not resolve the source: {r}");
    }
    assert_eq!(opened[0]["source"], opened[1]["source"], "one address, two pseudonyms: {opened:#?}");
    if let Some(p) = in_the_clear(&d, "127.0.0.1") {
        panic!("{} holds the peer's address in the clear", p.display());
    }
}

/// A failed login repeated within its minute is counted into one record that
/// carries the latest repetition — which named nothing of where it came from
/// or whom it claimed. It names both now, the latest's: three failures from
/// three addresses of one /64, one source counted as one, are a record of the
/// first and a count that names the third.
#[test]
fn a_counted_failed_login_record_names_its_latest_source_and_claimed_principal() {
    let d = Dirs::new("counted");
    let a = start(&config(&d, 1, "")).expect("boot");
    for (i, address) in ["2001:db8::1", "2001:db8::2", "2001:db8::3"].into_iter().enumerate() {
        let charge = engram_bolt::Charge {
            share: engram_bolt::AuditShare::unauthenticated(address),
            repeats: engram_bolt::Repeats::BySource(address),
        };
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source(address)), Some(Party::claimed("local", "mallory")));
        a.durable_charged(charge, Realm(0), None, Some(i as u64), failed, Duration::from_secs(5))
            .expect("taken, or counted");
    }
    // A stop writes the count, and exports it.
    assert!(a.stop(Duration::from_secs(10)), "the trail stopped without its beacon");
    a.close();
    let records = exported(&d, "auth_failed", 2);
    let (first, counted) = (&records[0], &records[1]);
    assert_eq!(first["source_address"], "2001:db8::1", "{first}");
    assert_eq!(counted["count"], 2, "the second and third are not one count: {counted}");
    assert_eq!(counted["connection"], 2, "the count does not carry its latest repetition: {counted}");
    assert!(is_pseudonym(&counted["source"]), "the count names no source: {counted}");
    assert!(is_pseudonym(&counted["claimed"]), "the count names no claimed principal: {counted}");
    assert_eq!(counted["source_address"], "2001:db8::3", "the count does not name its latest source: {counted}");
    assert_ne!(counted["source"], first["source"], "two addresses, one pseudonym:\n{first}\n{counted}");
    assert_eq!(counted["claimed"], first["claimed"], "one claimed principal, two pseudonyms:\n{first}\n{counted}");
    assert_eq!(counted["claimed_subject"], "mallory", "{counted}");
}

/// A trail whose every handle drops, unasked to stop, still writes the
/// counts it was keeping — and a count names its latest repetition's source
/// and claim, which may be minted only as it is written: another address of
/// the /64 it counts, and another principal, since a source's claims past
/// the first few are counted together (remediation plan M31). The trail
/// saved its subject table after every pass but not after that last write,
/// so those pseudonyms never resolved again. They resolve after a restart
/// now, from the table on disk alone.
#[test]
fn the_counts_a_trail_writes_as_its_last_handle_drops_still_resolve_after_a_restart() {
    // Failed logins from one /64, each from another address and claiming
    // another principal: the first few claims counted apart, each its own
    // first, and the rest together, in one count.
    const FAILURES: u64 = 12;
    let d = Dirs::new("lastcount");
    let sec = config(&d, 1, "");
    let a = start(&sec).expect("boot");
    for i in 0..FAILURES {
        let address = format!("2001:db8::{:x}", i + 1);
        let charge = engram_bolt::Charge {
            share: engram_bolt::AuditShare::unauthenticated(&address),
            repeats: engram_bolt::Repeats::BySource(&address),
        };
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(Some(Party::source(&address)), Some(Party::claimed("local", &format!("user-{i}"))));
        a.durable_charged(charge, Realm(0), None, Some(i), failed, Duration::from_secs(5))
            .expect("taken, or counted");
    }
    // No stop: the trail ends because nothing holds it.
    a.close();
    // Exported afresh from the chain's start by the next boot, which knows
    // only what the table on disk holds.
    std::fs::remove_file(d.p("export/audit.jsonl")).expect("the first boot's export");
    let _ = std::fs::remove_file(d.p("audit/export-0.cursor"));
    let a = start(&sec).expect("second boot");
    let deadline = Instant::now() + Duration::from_secs(10);
    let records = loop {
        let records = exported(&d, "auth_failed", 2);
        if records.iter().any(|r| r["count"].is_u64()) {
            break records;
        }
        assert!(Instant::now() < deadline, "no count was exported: {records:#?}");
        std::thread::sleep(Duration::from_millis(50));
    };
    a.close();
    let counts: Vec<&serde_json::Value> = records.iter().filter(|r| r["count"].is_u64()).collect();
    assert_eq!(counts.len(), 1, "the claims past those counted apart are not one count: {records:#?}");
    let (counted, firsts) = (counts[0], records.len() as u64 - 1);
    assert!(firsts < FAILURES - 1, "every claim but the last was a record of its own: {records:#?}");
    assert_eq!(counted["count"], FAILURES - firsts, "{counted}");
    assert_eq!(counted["source_address"], "2001:db8::c", "the count's source does not resolve after a restart: {counted}");
    assert_eq!(
        counted["claimed_subject"],
        format!("user-{}", FAILURES - 1),
        "the count's claim does not resolve after a restart: {counted}"
    );
}

/// `export_subjects = "pseudonymous"` under `[audit]` keeps who and where
/// inside the server: a failed login's record is exported with its source
/// and its claimed principal as pseudonyms, and with no address, issuer or
/// subject beside them. The default, `"resolved"`, names them, as
/// `a_failed_login_record_names_its_source_and_claimed_principal_pseudonymously`
/// shows.
#[test]
fn a_pseudonymous_export_names_no_address_and_no_subject() {
    let d = Dirs::new("pseudonymous");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), phc).expect("write the verifier");
    let verifier = format!("file:{}", d.p("conf/alice.phc").display()).replace('\\', "/");
    let text = config_text(
        &d,
        1,
        &format!(
            "\n[[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = []\n\n{}",
            pki().tls_section()
        ),
    )
    .replace("[auth]\nmode = \"off\"\n\n", "")
    .replace("beacon_every = 1\n", "beacon_every = 1\nexport_subjects = \"pseudonymous\"\n");
    assert!(text.contains("export_subjects = \"pseudonymous\""), "the setting is not in the file: {text}");
    let addr = serve(&d, SecurityConfig::parse(&text).expect("the configuration parses"));
    assert_eq!(refused_logon(addr, "mallory", "guess"), "Neo.ClientError.Security.Unauthorized");
    let failed = exported(&d, "auth_failed", 1).remove(0);
    assert!(is_pseudonym(&failed["source"]), "no pseudonymous source: {failed}");
    assert!(is_pseudonym(&failed["claimed"]), "no pseudonymous claimed principal: {failed}");
    for field in ["source_address", "claimed_issuer", "claimed_subject"] {
        assert!(failed.get(field).is_none(), "a pseudonymous export resolved `{field}`: {failed}");
    }
    let line = failed.to_string();
    for needle in ["mallory", "127.0.0.1"] {
        assert!(!line.contains(needle), "a pseudonymous export carries {needle:?}: {line}");
    }
}

/// Every key the key ring makes, and every key it unwraps because it did
/// not hold it, is on the trail: a `key` record whose op is `create` or
/// `unwrap`, filed under the realm whose key it is. A tenant's first write
/// makes its realm's first generation and its namespace's own key, and
/// unwraps each from the row it was written to as it first uses it; with
/// both let go from memory, its next write unwraps them again, and makes
/// nothing. Each record names the connection whose statement caused it, the
/// one its session's opening names: who caused a key to be used is the
/// question after a breach.
#[test]
fn a_key_creation_and_a_tenant_key_unwrap_are_audited() {
    let d = Dirs::new("keys");
    let sec = config(&d, 1, &pki().tls_section());
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = engram_store::AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    wait_for(&d, "\"event\":\"config\"");
    // Realm 7's key records with `op`: the generation's, and with
    // `namespace` the namespace's own key's — once the export holds both.
    let records = |op: &str| -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (generation, namespace): (Vec<serde_json::Value>, Vec<serde_json::Value>) = exported(&d, "key", 0)
                .into_iter()
                .filter(|r| r["op"] == op && r["key_realm"] == 7)
                .partition(|r| r.get("namespace").is_none());
            if !generation.is_empty() && !namespace.is_empty() {
                return (generation, namespace);
            }
            assert!(
                Instant::now() < deadline,
                "no {op} of realm 7's generation and its namespace's key in the export: {:#?}",
                export_lines(&d)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    let mut client = engram_test_tls::connect(addr).expect("connect");
    client.run("CREATE (:Payslip {v: 1})").expect("the first write");
    let opened = exported(&d, "session_opened", 1);
    assert_eq!(opened.len(), 1, "one session: {opened:#?}");
    let connection = opened[0]["connection"].clone();
    assert!(connection.is_u64(), "the session's opening names its connection: {}", opened[0]);
    let (generation, namespace) = records("create");
    assert_eq!(generation.len(), 1, "one generation made: {generation:#?}");
    assert_eq!(generation[0]["epoch"], 1, "{}", generation[0]);
    assert_eq!(generation[0]["realm"], 7, "filed under the realm whose key it is: {}", generation[0]);
    assert_eq!(generation[0]["class"], "key", "{}", generation[0]);
    assert_eq!(namespace.len(), 1, "one namespace key made: {namespace:#?}");
    assert_eq!(namespace[0]["namespace"], 1, "{}", namespace[0]);
    for made in [&generation[0], &namespace[0]] {
        assert_eq!(made["connection"], connection, "a key made by the first write names its connection: {made}");
    }
    let (generation, namespace) = records("unwrap");
    let before = (generation.len(), namespace.len());

    at_rest.ring().evict(Realm(7));
    at_rest.keys_changed();
    client.run("CREATE (:Payslip {v: 2})").expect("the second write");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (generation, namespace) = records("unwrap");
        if generation.len() > before.0 && namespace.len() > before.1 {
            assert!(generation.iter().all(|r| r["epoch"] == 1 && r["realm"] == 7), "{generation:#?}");
            assert!(namespace.iter().all(|r| r["namespace"] == 1 && r["realm"] == 7), "{namespace:#?}");
            for unwrapped in generation[before.0..].iter().chain(&namespace[before.1..]) {
                assert_eq!(
                    unwrapped["connection"], connection,
                    "a key the second write unwrapped names the connection that wrote: {unwrapped}"
                );
            }
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the keys let go were not unwrapped on the record: {:#?}",
            export_lines(&d)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let (generation, namespace) = records("create");
    assert_eq!((generation.len(), namespace.len()), (1, 1), "the second write made no key");
}

/// Every line this binary's trails log, from the first test that asks; each
/// still reaches stderr.
fn logged() -> &'static Arc<Lines> {
    static LINES: std::sync::OnceLock<Arc<Lines>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Arc::new(Lines(Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        eprintln!("{line}");
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A record its caller waits for that the trail refuses is named on the
/// server's log — which record, and why it was refused — so a statement
/// refused as the audit trail being unavailable can be explained after the
/// fact: the refusal its client is told names neither, and nothing else
/// did. A trail stalled with a queue of one has no room for a third record.
#[test]
fn a_waited_record_the_trail_refuses_is_named_on_the_servers_log() {
    let lines = logged();
    let d = Dirs::new("refusal-named");
    let text = config_text(&d, 1000, "").replace("[audit]\n", "[audit]\nqueue = 1\n");
    let sec = SecurityConfig::parse(&text).expect("parses");
    let a = start(&sec).expect("boot");
    {
        let _stalled = a.pause();
        let held: Vec<_> = (0..2).filter_map(|i| a.ticketed(Realm(3), None, Some(i), AuditEvent::tls_refused()).ok()).collect();
        let refused = a.durable(Realm(3), None, Some(9), AuditEvent::privileged("TRACE"), Duration::from_millis(50));
        assert!(refused.is_err(), "the fixture: a stalled trail with a queue of one took a third record");
        drop(held);
    }
    a.close();
    // Refused for want of room, or taken and not durable in time: which,
    // turns on whether the stalled thread had taken the first record.
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        said.iter().any(|l| l.contains("the audit trail refused a record its caller waited for (privileged TRACE)")
            && (l.contains("no room for it") || l.contains("not durable within 50 ms"))
            && l.contains("its caller was refused")),
        "the refused record is not named on the log, with why: {said:#?}"
    );
}

/// A record taken as a ticket and waited on apart — an administrative
/// statement's, whose change follows its record — is named on the server's
/// log when it is not durable in time, as a record its caller waits on
/// directly is: its command, and that it was taken and not durable within
/// the wait. That wait is the one the embedded facade's
/// `AuditUnavailable` came from, unexplained.
#[test]
fn a_ticketed_record_not_durable_in_time_is_named_on_the_servers_log() {
    let lines = logged();
    let d = Dirs::new("late-named");
    let a = start(&config(&d, 1000, "")).expect("boot");
    {
        let _stalled = a.pause();
        let share = engram_bolt::Charge::once(engram_bolt::AuditShare::Realm(Realm(3)));
        let event = AuditEvent::ddl("CREATE ROLE", engram_audit::StatementDigest([0; 32]));
        let ticket = a
            .ticketed_charged(share, Realm(3), None, Some(1), event)
            .expect("the fixture: a stalled trail with room took the record")
            .expect("the fixture: the record is one of its own, not a repetition counted");
        let late = a.await_durable(ticket, Duration::from_millis(50), "ddl CREATE ROLE");
        assert!(late.is_err(), "the fixture: a stalled trail made a record durable within 50 ms");
    }
    a.close();
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        said.iter().any(|l| l.contains("the audit trail refused a record its caller waited for (ddl CREATE ROLE)")
            && l.contains("taken, and not durable within 50 ms")
            && l.contains("its caller was refused")),
        "the record waited on apart is not named on the log, with why: {said:#?}"
    );
}
