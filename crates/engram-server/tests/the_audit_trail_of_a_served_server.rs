#![allow(clippy::disallowed_methods)]
//! The audit trail's settings at work in a served server (ledger L-1722,
//! remediation plan G7): each test boots a server as a deployment configures
//! one — `[tls]` set, sessions that authenticate, a keystore, an audit trail
//! exporting JSON Lines — serves it on loopback, and drives it the way a
//! client does, over TLS through the shared harness, before it looks at what
//! the setting made of the trail: its beacons, its refusals, its exports and
//! the next boot.
//!
//! `the_audit_trail.rs` holds the same settings to the trail's own handle,
//! with no server booted; these hold them to the server that reads them from
//! its configuration.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, BeaconStore, FileBeacons};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::audit;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Authority, Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A server's directories — its keystore, chain, beacons and export —
/// removed on drop.
struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-served-trail-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets"] {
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

/// The configuration of a server over `d`: authentication on, with one local
/// account, `alice`, who reads realm 1; a keystore; an audit trail with
/// `audit` added to its `[audit]` section, exporting JSON Lines, and the
/// further `[[audit.export]]` tables `exports`; and the harness's `[tls]`.
fn config(d: &Dirs, audit: &str, exports: &str) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/alice.phc"), format!("{phc}\n")).expect("write the verifier");
    let text = format!(
        "[auth]\nadmin_step_up = false\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n{audit}\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{exports}\n\
         {}\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        pki().tls_section(),
        d.p("secrets/alice.phc").display(),
    );
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A booted server, served on a loopback port of its own.
struct Served {
    host: Host,
    _handle: ServerHandle,
    addr: SocketAddr,
}

impl Served {
    /// Stop it, as a deployment's stop does: its trail made durable and
    /// beaconed, its key table released.
    fn stop(self) {
        let report = self.host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "the server did not stop: {:?}", report.still_running);
    }
}

/// How long this file's servers hold a reply for the audit record it
/// follows, unless a test stalls the trail on purpose: longer than a loaded
/// runner's disk takes to make a record durable, shorter than a test's own
/// deadlines (ledger L-2198). The server's own bound is two seconds, and
/// under the Windows engram-server suite's load alice's LOGON record was not
/// durable within it, so her reply was withheld from tests that do not stall
/// the trail.
const PATIENT: Duration = Duration::from_secs(30);

/// Boots one server at a time, each reading the hold it was given as it
/// starts ([`engram_graph::interp::set_audit_hold_wait_for_test`]).
static BOOTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The server `sec` configures, its replies held for their audit records at
/// most `hold` (`None`: the server's own bound), or why it would not boot.
fn boot_holding(sec: SecurityConfig, hold: Option<Duration>) -> Result<Host, String> {
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    let _one = BOOTING.lock().unwrap_or_else(|e| e.into_inner());
    engram_graph::interp::set_audit_hold_wait_for_test(hold);
    let booted =
        Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).map_err(|e| e.to_string());
    engram_graph::interp::set_audit_hold_wait_for_test(None);
    booted
}

/// The server `sec` configures, holding its replies [`PATIENT`]ly, or why it
/// would not boot.
fn boot(sec: SecurityConfig) -> Result<Host, String> {
    boot_holding(sec, Some(PATIENT))
}

/// The server `sec` configures, booted and served, holding its replies
/// [`PATIENT`]ly.
fn serve(sec: SecurityConfig) -> Served {
    serve_holding(sec, Some(PATIENT))
}

/// The server `sec` configures, booted and served, holding its replies at
/// most `hold` (`None`: the server's own bound, for a test that stalls the
/// trail to show what the hold does).
fn serve_holding(sec: SecurityConfig, hold: Option<Duration>) -> Served {
    let host = boot_holding(sec, hold).unwrap_or_else(|e| panic!("the server boots: {e}"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve on loopback");
    Served {
        host,
        _handle: handle,
        addr,
    }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message's tag and its failure code, if it is a failure; `None`
/// when the connection ends first.
fn reply(sock: &mut impl Read) -> Option<(u8, Option<String>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let code = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => match m.get("code") {
                    Some(Value::Str(c)) => Some(c.clone()),
                    _ => None,
                },
                _ => None,
            };
            return Some((tag, code));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// How a LOGON was answered.
#[derive(Debug, PartialEq, Eq)]
enum Logon {
    /// It succeeded, on this session.
    LoggedOn,
    /// It was refused, with this code.
    Refused(String),
    /// The connection ended before an answer: under `fail_closed`, a reply
    /// whose record was not durable in time is withheld and its connection
    /// closed.
    Closed,
}

/// A LOGON as `alice` on a TLS connection of its own, through the shared
/// harness: how it was answered, and how long after it was sent.
fn log_on(addr: SocketAddr) -> (Logon, Duration, Option<Stream>) {
    let mut sock = engram_test_tls::stream(addr).unwrap_or_else(|e| panic!("the TLS handshake: {e}"));
    sock.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("the Bolt handshake");
    let mut v = [0u8; 4];
    if sock.read_exact(&mut v).is_err() {
        return (Logon::Closed, Duration::ZERO, None);
    }
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("HELLO");
    match reply(&mut sock) {
        Some((0x70, _)) => {}
        Some((_, code)) => return (Logon::Refused(code.unwrap_or_default()), Duration::ZERO, None),
        None => return (Logon::Closed, Duration::ZERO, None),
    }
    let sent = Instant::now();
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])],
    ))
    .expect("LOGON");
    let answer = reply(&mut sock);
    let took = sent.elapsed();
    match answer {
        Some((0x70, _)) => (Logon::LoggedOn, took, Some(sock)),
        Some((_, code)) => (Logon::Refused(code.unwrap_or_default()), took, None),
        None => (Logon::Closed, took, None),
    }
}

/// A session of `alice`'s, logged on: what a client opens.
fn session(addr: SocketAddr) -> Stream {
    match log_on(addr) {
        (Logon::LoggedOn, _, Some(sock)) => sock,
        (other, ..) => panic!("alice's LOGON: {other:?}"),
    }
}

// ─── What the trail holds ───────────────────────────────────────────────────

fn export_lines(d: &Dirs) -> Vec<String> {
    std::fs::read_to_string(d.p("export/audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The first export line `want` accepts, within a minute: a refused connect
/// to loopback takes a second or two on Windows, and an outage must then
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

/// How many of the chain's records the latest beacon attests, 0 before any.
fn attested(d: &Dirs) -> u64 {
    FileBeacons::new(d.p("beacons/beacons")).latest().expect("read the beacons").map_or(0, |b| b.len)
}

/// Whether the latest beacon comes to attest `n` records within `within`.
fn attests_within(d: &Dirs, n: u64, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if attested(d) >= n {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    attested(d) >= n
}

const LOGGED_ON: &str = "\"event\":\"auth_succeeded\"";

// ─── The beacons ────────────────────────────────────────────────────────────

/// `[audit] beacons`: the file the server publishes its chain's length to.
/// A served server's chain with records in it, and its beacon file deleted
/// while it was down, refuses the next boot: the evidence of the chain's
/// length is gone, and the boot does not take a chain with none for a trail
/// that never published one.
#[test]
fn a_served_trail_whose_beacon_file_was_deleted_refuses_the_next_boot() {
    let d = Dirs::new("beacons");
    let served = serve(config(&d, "beacon_every = 1\n", ""));
    drop(session(served.addr));
    wait_for_line(&d, |l| l.contains(LOGGED_ON));
    served.stop();
    assert!(attested(&d) >= 2, "the stop beaconed nothing past the configuration's record");
    std::fs::remove_file(d.p("beacons/beacons")).expect("delete the beacons");
    match boot(config(&d, "beacon_every = 1\n", "")) {
        Err(e) => assert!(e.contains("no beacon"), "refused, but not for its beacons: {e}"),
        Ok(_) => panic!("a server booted over a non-empty chain whose beacon file was deleted"),
    }
}

/// `[audit] beacon_every`: how many records go between two beacons. Told
/// one, a served server attests every record its sessions made while it
/// serves, the LOGON's among them; at the default cadence it has attested
/// nothing yet past the chain's creation, so a chain cut after its last
/// record would be caught only at its stop.
#[test]
fn a_served_trail_beacons_as_often_as_it_is_told() {
    for (cadence, every_record) in [("beacon_every = 1\n", true), ("", false)] {
        let d = Dirs::new("beacon-every");
        let served = serve(config(&d, cadence, ""));
        drop(session(served.addr));
        let logged = wait_for_line(&d, |l| l.contains(LOGGED_ON));
        let seq: u64 = logged
            .strip_prefix("{\"seq\":")
            .and_then(|r| r.split(',').next())
            .and_then(|n| n.parse().ok())
            .expect("the record's place on the chain");
        if every_record {
            assert!(
                attests_within(&d, seq + 1, Duration::from_secs(10)),
                "told to beacon every record, the served trail attests {} of the {} up to its LOGON's",
                attested(&d),
                seq + 1
            );
        } else {
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(attested(&d), 0, "at the default cadence the served trail beaconed before its hundredth record");
        }
        served.stop();
    }
}

/// `[audit] beacon_interval_secs`: the longest a record goes unattested. A
/// served server told to beacon each second, and only every thousand
/// records, attests its session's records on the clock alone.
#[test]
fn a_served_trail_beacons_on_the_interval_it_is_given() {
    let d = Dirs::new("beacon-interval");
    let served = serve(config(&d, "beacon_every = 1000\nbeacon_interval_secs = 1\n", ""));
    drop(session(served.addr));
    wait_for_line(&d, |l| l.contains(LOGGED_ON));
    assert!(
        attests_within(&d, 2, Duration::from_secs(15)),
        "a served trail given a beacon every second attested {} of its records in fifteen seconds",
        attested(&d)
    );
    served.stop();
}

// ─── A trail with no room ───────────────────────────────────────────────────

/// `[audit] queue`: the records the trail holds before its disk takes them.
/// With its disk stalled and a queue of two, a served server's LOGONs fill
/// it — each it takes is withheld past the hold and its connection closed,
/// as `fail_closed` withholds a reply whose record is late — and the next is
/// refused at once, by name, rather than parked behind the stall; once the
/// stall ends and the trail has drained, it logs a client on again. The
/// refusal is that of the share the LOGON's record is charged to, which
/// leaves the trail reporting itself available, as a share's refusal does.
/// A connection's opening, which nobody waits for, never takes the last room
/// of the share its client's LOGON asks for room in: it did, and while the
/// trail's sync was slower than the handshake every LOGON after the drain
/// was refused (L-1936).
#[test]
fn a_served_trail_with_no_room_refuses_a_logon_at_once_and_takes_them_again_once_drained() {
    let d = Dirs::new("queue");
    let served = serve_holding(config(&d, "queue = 2\n", ""), None);
    drop(session(served.addr));
    let trail = served.host.audit_trail().expect("the server keeps an audit trail");
    let mut answered = Vec::new();
    {
        let _stalled = trail.pause();
        for _ in 0..8 {
            let (logon, took, _) = log_on(served.addr);
            let refused = matches!(&logon, Logon::Refused(_)) && took < Duration::from_secs(1);
            answered.push((logon, took));
            if refused {
                break;
            }
        }
    }
    let (last, took) = answered.last().expect("a LOGON");
    assert_eq!(
        last,
        &Logon::Refused(engram_bolt::session::AUDIT_UNAVAILABLE.to_string()),
        "eight LOGONs on a stalled trail with a queue of two, none refused at once by name: {answered:?}"
    );
    assert!(*took < Duration::from_secs(1), "the refusal parked its LOGON: {took:?}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if log_on(served.addr).0 == Logon::LoggedOn {
            break;
        }
        assert!(Instant::now() < deadline, "the drained trail never logged a client on again");
        std::thread::sleep(Duration::from_millis(100));
    }
    served.stop();
}

/// `[audit] full_policy`: what a trail with no room does. `fail_open`, with
/// a queue of one and its disk stalled, a served server logs every client
/// on and never reports its trail unavailable: the records it had no room
/// for are lost and said so in the next, never a refusal.
#[test]
fn a_served_fail_open_trail_logs_clients_on_while_its_disk_is_stalled() {
    let d = Dirs::new("fail-open");
    let served = serve_holding(config(&d, "queue = 1\nfull_policy = \"fail_open\"\n", ""), None);
    drop(session(served.addr));
    let trail = served.host.audit_trail().expect("the server keeps an audit trail");
    {
        let _stalled = trail.pause();
        for n in 0..4 {
            let (logon, took, _) = log_on(served.addr);
            assert_eq!(logon, Logon::LoggedOn, "LOGON {n} on a stalled fail-open trail, after {took:?}");
        }
        assert!(trail.available(), "a fail-open trail reported itself unavailable");
    }
    served.stop();
}

/// A LOGON while the trail's disk is slower than the server's hold (ledger
/// L-2198): its record is made durable three seconds after it is taken, as a
/// disk the rest of a loaded suite keeps busy made alice's. A server holding
/// at its own two seconds withholds the reply and closes the connection, as
/// `fail_closed` must; one this file's harness boots holds it
/// [`PATIENT`]ly and logs her on once the record is durable.
#[test]
fn a_logon_whose_record_is_durable_after_the_servers_hold_is_withheld_and_the_harness_waits_for_it() {
    for (hold, want) in [(None, Logon::Closed), (Some(PATIENT), Logon::LoggedOn)] {
        let d = Dirs::new(if hold.is_some() { "patient" } else { "bound" });
        let served = serve_holding(config(&d, "", ""), hold);
        drop(session(served.addr));
        let trail = served.host.audit_trail().expect("the server keeps an audit trail");
        let addr = served.addr;
        let answered = {
            let _slow = trail.pause();
            let logon = std::thread::spawn(move || log_on(addr));
            std::thread::sleep(Duration::from_secs(3));
            logon
        };
        let (logon, took, _) = answered.join().expect("the LOGON's thread");
        assert_eq!(logon, want, "a LOGON whose record was durable after 3 s, the hold {hold:?}: after {took:?}");
        if hold.is_some() {
            assert!(took >= Duration::from_secs(2), "the record was durable before the trail resumed: {took:?}");
        }
        served.stop();
    }
}

// ─── The exports ────────────────────────────────────────────────────────────

/// An address nothing listens on.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr")
}

/// `[audit] export_outage_secs`: how long an export may be out before the
/// trail records the outage. A served server whose syslog collector is
/// down puts the outage on its own record once it has lasted past it,
/// naming the target by its place among the exports.
#[test]
fn a_served_trails_export_outage_past_its_threshold_is_audited() {
    let d = Dirs::new("outage");
    let target = closed_port();
    let served = serve(config(
        &d,
        "export_outage_secs = 1\n",
        &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{target}\"\n"),
    ));
    drop(session(served.addr));
    let out = wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\""));
    assert!(
        out.contains("\"export_target\":1,") && out.contains("\"recovered\":false"),
        "the outage record names the syslog target, second of the exports: {out}"
    );
    let (_, ms) = out.split_once("\"out_ms\":").expect("how long it has been out");
    let ms: u64 = ms.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number");
    assert!(ms >= 1000, "recorded as an outage before its threshold: {out}");
    served.stop();
}

/// Records enough to take more than a mebibyte of a chain's file.
const UNSENT: u64 = 10_000;

/// A metric's value in the exposition, or `None` when it is not there.
fn metric(name: &str) -> Option<u64> {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
}

/// The chain a server that ran under `sec` left: [`UNSENT`] records, written
/// by the trail itself, which a client would take as many connections to make.
fn a_chain_left_by_an_earlier_run(sec: &SecurityConfig) {
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the key ring");
    let place = sec.audit_place().expect("the trail has a place");
    let boot = audit::BootReport {
        source: "the earlier run".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let trail = audit::start(&sec.audit, &place, ring, boot).expect("the trail starts");
    for some in 0..UNSENT / 500 {
        let taken: Vec<_> = (0..500)
            .map(|i| trail.ticketed(Realm(3), None, Some(some * 500 + i), AuditEvent::tls_refused()).expect("taken"))
            .collect();
        for t in taken {
            t.recv_timeout(PATIENT).expect("an answer").expect("durable");
        }
    }
    trail.close();
}

/// Wait until `f`, for a minute at most.
fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < deadline, "waited a minute in vain: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `[audit] export_unsent_max_mb`: how much of the chain may wait past its
/// retention for an export target that was not sent it. A server finds more
/// than a mebibyte of records on its chain, all past a retention of no days,
/// that its syslog collector, which is down, was never sent. Given one
/// mebibyte, it lets the oldest go and names them and the collector on the
/// chain, which its other export carries. At the default, 64 MiB at least, it
/// keeps them all and names none.
#[test]
fn a_served_trail_keeps_what_an_export_was_not_sent_up_to_the_bound_it_is_given() {
    let lost = |d: &Dirs| export_lines(d).into_iter().find(|l| l.contains("\"event\":\"export_lost\""));
    for (bound, lets_go) in [("export_unsent_max_mb = 1\n", true), ("", false)] {
        let d = Dirs::new("unsent");
        let down = format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{}\"\n", closed_port());
        // The earlier run keeps its records for a year.
        a_chain_left_by_an_earlier_run(&config(&d, "", &down));
        let served = serve(config(&d, &format!("retention_days = 0\nrotation_interval_secs = 1\n{bound}"), &down));
        drop(session(served.addr));
        if lets_go {
            until("given a mebibyte, the trail names what it let go of", || lost(&d).is_some());
            let line = lost(&d).expect("just found");
            let (_, below) = line
                .split_once("\"export_target\":1,\"from\":0,\"below\":")
                .unwrap_or_else(|| panic!("the collector, second of the exports, and its first record are not named: {line}"));
            let below: u64 =
                below.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number");
            assert!((1..UNSENT).contains(&below), "not the oldest of the records, and not all of them: {line}");
        } else {
            // A rotation has judged them: only this server's chain, of this
            // process's, keeps more than a mebibyte for an export.
            until("a rotation keeps more than a mebibyte", || {
                metric("engram_audit_export_unsent_bytes").is_some_and(|n| n > 1 << 20)
            });
            // What that rotation wrote is exported before a later LOGON.
            let logons = || export_lines(&d).iter().filter(|l| l.contains(LOGGED_ON)).count();
            let before = logons();
            drop(session(served.addr));
            until("a later LOGON is exported", || logons() > before);
            assert_eq!(lost(&d), None, "at the default bound the trail let go of what an export was not sent");
        }
        served.stop();
    }
}

/// `[[audit.export]] kind` and `address`: a served server streams its trail
/// to a syslog collector, each record an octet-counted RFC 5424 frame, its
/// boot's configuration first and its sessions' records after it.
#[test]
fn a_served_trail_streams_to_a_syslog_collector_octet_counted() {
    let d = Dirs::new("syslog");
    let collector = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = collector.local_addr().expect("addr");
    let served = serve(config(&d, "", &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{at}\"\n")));
    drop(session(served.addr));
    let (mut s, _) = collector.accept().expect("the exporter connects");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut frames: Vec<String> = Vec::new();
    let mut buf = Vec::new();
    while !frames.iter().any(|f| f.contains(LOGGED_ON)) {
        let mut chunk = [0u8; 4096];
        let n = s.read(&mut chunk).expect("read");
        assert!(n > 0, "the collector's stream ended before the LOGON's record: {frames:#?}");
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
    assert!(
        frames.iter().all(|f| f.starts_with('<') && f.contains(">1 ")),
        "a frame that is no RFC 5424 message: {frames:#?}"
    );
    served.stop();
}

/// A collector on `listener` that keeps every connection it takes and says
/// nothing on any, until it is dropped.
struct Silent {
    stop: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Silent {
    fn new(listener: TcpListener) -> Silent {
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Mutex::new(Vec::new()));
        let (stopping, holding) = (Arc::clone(&stop), Arc::clone(&held));
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => holding.lock().unwrap_or_else(|e| e.into_inner()).push(s),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Silent {
            stop,
            held,
            thread: Some(thread),
        }
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `[[audit.export]] tls`: a served server's syslog export over TLS, to a
/// collector that takes the connection and never answers its handshake, is
/// out, and the trail says so, timed from the handshake's failure. The
/// collector presents no certificate, so what `ca` decides is held by
/// [`a_served_trails_tls_collector_is_trusted_only_under_the_authority_its_ca_names`].
#[test]
fn a_served_trails_tls_collector_that_never_answers_its_handshake_is_out() {
    let d = Dirs::new("outage-tls");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = listener.local_addr().expect("addr");
    let silent = Silent::new(listener);
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("a certificate");
    std::fs::write(d.p("conf/ca.pem"), ca.cert.pem()).expect("write the authority");
    let served = serve(config(
        &d,
        "export_outage_secs = 1\n",
        &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{at}\"\ntls = true\nca = {}\n", lit(&d.p("conf/ca.pem"))),
    ));
    drop(session(served.addr));
    let out = wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":false"));
    assert!(out.contains("\"export_target\":1,"), "{out}");
    assert!(
        !silent.held.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
        "the collector took no connection: the outage is not its silence"
    );
    let (_, ms) = out.split_once("\"out_ms\":").expect("how long it has been out");
    let ms: u64 = ms.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number");
    assert!(ms >= 9_000, "the outage is timed from the handshake's failure, not its start: {out}");
    served.stop();
}

/// A syslog collector over TLS on `listener`, presenting the loopback
/// certificate `presents` issued: it completes the handshake of each
/// connection it takes, one at a time, keeps what each sends, and counts the
/// handshakes that fail, until it is dropped.
struct TlsCollector {
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<u8>>>,
    refused: Arc<AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TlsCollector {
    fn new(listener: TcpListener, presents: Authority) -> TlsCollector {
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        let refused = Arc::new(AtomicU64::new(0));
        let (stopping, keeping, counting) = (Arc::clone(&stop), Arc::clone(&received), Arc::clone(&refused));
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let sock = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                };
                sock.set_nonblocking(false).expect("blocking");
                let Ok(mut tls) = presents.accept(sock) else {
                    counting.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                tls.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
                let mut chunk = [0u8; 4096];
                while !stopping.load(Ordering::Relaxed) {
                    match tls.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => keeping.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&chunk[..n]),
                        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                        Err(_) => break,
                    }
                }
            }
        });
        TlsCollector {
            stop,
            received,
            refused,
            thread: Some(thread),
        }
    }

    /// The octet-counted frames received so far, each whole.
    fn frames(&self) -> Vec<String> {
        frames_of(&self.received.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The octet-counted frames `buf` holds, each whole.
fn frames_of(buf: &[u8]) -> Vec<String> {
    let mut frames = Vec::new();
    let mut at = 0;
    while let Some(sp) = buf[at..].iter().position(|b| *b == b' ') {
        let len: usize = std::str::from_utf8(&buf[at..at + sp]).expect("utf8").parse().expect("octet count");
        let start = at + sp + 1;
        if buf.len() < start + len {
            break;
        }
        frames.push(String::from_utf8(buf[start..start + len].to_vec()).expect("utf8"));
        at = start + len;
    }
    frames
}

impl Drop for TlsCollector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `[[audit.export]] ca`: the authority a served server's syslog export over
/// TLS verifies its collector against, and the only one. A collector whose
/// certificate that authority issued completes the handshake and receives
/// the trail, its sessions' records among it, and the export is never out;
/// one whose certificate another authority issued is refused at the
/// handshake, receives nothing, and the trail records the export out.
#[test]
fn a_served_trails_tls_collector_is_trusted_only_under_the_authority_its_ca_names() {
    for trusted in [true, false] {
        let d = Dirs::new(if trusted { "ca-named" } else { "ca-other" });
        let named = Authority::new("the trail's collectors");
        let ca = named.ca_file();
        let presents = if trusted {
            named
        } else {
            Authority::new("an authority the trail does not name")
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = listener.local_addr().expect("addr");
        let collector = TlsCollector::new(listener, presents);
        let served = serve(config(
            &d,
            "export_outage_secs = 1\n",
            &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{at}\"\ntls = true\nca = {}\n", lit(&ca)),
        ));
        drop(session(served.addr));
        if trusted {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !collector.frames().iter().any(|f| f.contains(LOGGED_ON)) {
                assert!(
                    Instant::now() < deadline,
                    "a collector the named authority issued for never received the LOGON's record over TLS: {} \
                     handshake(s) refused, frames {:#?}",
                    collector.refused.load(Ordering::Relaxed),
                    collector.frames()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            let frames = collector.frames();
            assert!(frames[0].starts_with("<109>1 ") && frames[0].contains("\"event\":\"config\""), "{}", frames[0]);
            assert_eq!(
                collector.refused.load(Ordering::Relaxed),
                0,
                "a handshake with the named authority's collector failed"
            );
            assert!(
                !export_lines(&d).iter().any(|l| l.contains("\"event\":\"export_outage\"")),
                "the export to a collector the named authority issued for was recorded out: {:#?}",
                export_lines(&d)
            );
        } else {
            let out =
                wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":false"));
            assert!(out.contains("\"export_target\":1,"), "{out}");
            assert!(
                collector.refused.load(Ordering::Relaxed) > 0,
                "the collector of another authority saw no handshake refused: the outage is not the authority's"
            );
            assert!(
                collector.frames().is_empty(),
                "a collector of an authority `ca` does not name received the trail: {:#?}",
                collector.frames()
            );
        }
        served.stop();
    }
}

/// The public key of one of the intermediates RUSTSEC-2026-0382 names, as
/// webpki lists it (`EMOVTLSCAG3B.spki.der`): a P-384 key's
/// SubjectPublicKeyInfo, whose contents webpki's file holds without the outer
/// SEQUENCE header (`30 76`), which is put back here. Public data, as any
/// certificate carrying it shows it; the embedding provider's, the identity
/// providers' and OpenBao's clients' tests hold the same key.
const DISTRUSTED_SPKI: [u8; 120] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x73, 0x89, 0x7a, 0xa0, 0xeb, 0x3c, 0xfd, 0xca, 0x8b, 0x12, 0x40, 0x2f,
    0xfa, 0xf0, 0xab, 0xc4, 0xe1, 0x21, 0x2b, 0xaf, 0x8d, 0xee, 0x77, 0x8a, 0xc9, 0xee, 0x2d, 0x6d, 0xb8, 0x3f,
    0xac, 0x28, 0x0c, 0x5e, 0x05, 0x63, 0x8a, 0xe7, 0xa2, 0xac, 0xd7, 0x1c, 0x32, 0x2a, 0x8e, 0x36, 0x1c, 0xde,
    0xb9, 0xf6, 0x9c, 0x43, 0x02, 0xb9, 0xdd, 0x8d, 0x73, 0xd1, 0xcc, 0x6c, 0xaa, 0xb2, 0xcc, 0x0a, 0xee, 0x4e,
    0x21, 0x6c, 0xe9, 0x79, 0xdd, 0x51, 0x8a, 0x4a, 0xf4, 0xb6, 0x26, 0xe5, 0x68, 0x4c, 0xdd, 0x65, 0x80, 0x37,
    0xed, 0x0c, 0x85, 0x4e, 0x4c, 0xc1, 0x2f, 0x4c, 0xf8, 0x64, 0x6d, 0x0d,
];

/// A syslog collector over TLS on `listener`, presenting `cert` and signing
/// its handshakes with `signer`, whichever key `cert` holds: it completes the
/// handshake of each connection it takes, one at a time, keeps what each
/// sends, and counts the handshakes that complete and those that fail, until
/// it is dropped.
struct StandIn {
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<u8>>>,
    completed: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StandIn {
    fn new(listener: TcpListener, cert: rustls::pki_types::CertificateDer<'static>, signer: &rcgen::KeyPair) -> StandIn {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        use rustls::sign::{CertifiedKey, SingleCertAndKey};
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivateKeyDer::from_pem_slice(signer.serialize_pem().as_bytes()).expect("the signer's key");
        let signing = provider.key_provider.load_private_key(key).expect("a signing key");
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                .expect("the ring provider offers these versions")
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![cert], signing)))),
        );
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        let completed = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let (stopping, keeping, done, refused) =
            (Arc::clone(&stop), Arc::clone(&received), Arc::clone(&completed), Arc::clone(&failed));
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let mut sock = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                };
                sock.set_nonblocking(false).expect("blocking");
                sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
                let Ok(mut tls) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                    continue;
                };
                let mut up = true;
                while up && tls.is_handshaking() {
                    up = tls.complete_io(&mut sock).is_ok();
                }
                if !up {
                    refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                done.fetch_add(1, Ordering::Relaxed);
                sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
                let mut stream = rustls::StreamOwned::new(tls, sock);
                let mut chunk = [0u8; 4096];
                while !stopping.load(Ordering::Relaxed) {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => keeping.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&chunk[..n]),
                        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                        Err(_) => break,
                    }
                }
            }
        });
        StandIn {
            stop,
            received,
            completed,
            failed,
            thread: Some(thread),
        }
    }

    /// The octet-counted frames received so far, each whole.
    fn frames(&self) -> Vec<String> {
        frames_of(&self.received.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The operator's log, as a test reads it.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// `[[audit.export]] tls` (ledger L-1888): a collector whose certificate the
/// authority `ca` names issued over a public key webpki distrusts
/// (RUSTSEC-2026-0382) is refused at the handshake, for that key, receives
/// nothing, and the operator's log says so, in words, once: the trail's
/// `export_outage` record says only that the export is out. The same
/// authority's certificate over a key the collector holds, beside it,
/// receives the trail and nothing is told: the refusal is the key's, not the
/// authority's. A real path through the listed intermediate needs its private
/// key to sign the leaf; this one needs none, since webpki asks its list of
/// every certificate on the path before it checks a signature, and the sender
/// checks the chain before the handshake's signature over it: the stand-in
/// signs its handshake with a P-384 key of its own, and a sender that did not
/// ask the list would refuse it all the same, for that signature, in other
/// words.
#[test]
fn a_served_trails_tls_collector_whose_certificate_holds_a_distrusted_key_is_refused_by_name() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("the authority's parameters");
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
    p.distinguished_name.push(rcgen::DnType::CommonName, "the trail's collectors");
    let ca = rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().expect("a key")).expect("the authority");
    let leaf = |key: &dyn rcgen::PublicKeyData| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("the collector's parameters");
        p.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().expect("an address"))];
        p.distinguished_name.push(rcgen::DnType::CommonName, "siem");
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        p.signed_by(&key, &ca).expect("the authority signs the collector's certificate").der().clone()
    };
    for distrusted in [false, true] {
        let d = Dirs::new(if distrusted { "distrusted-key" } else { "own-key" });
        std::fs::write(d.p("conf/ca.pem"), ca.pem()).expect("write the authority");
        let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
        let cert = if distrusted {
            leaf(&rcgen::SubjectPublicKeyInfo::from_der(&DISTRUSTED_SPKI).expect("the distrusted key parses"))
        } else {
            leaf(&signer)
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = listener.local_addr().expect("addr").to_string();
        let collector = StandIn::new(listener, cert, &signer);
        let served = serve(config(
            &d,
            "export_outage_secs = 1\n",
            &format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{at}\"\ntls = true\nca = {}\n", lit(&d.p("conf/ca.pem"))),
        ));
        drop(session(served.addr));
        let told = || -> Vec<String> {
            lines.0.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|l| l.contains(&at)).cloned().collect()
        };
        if distrusted {
            let out =
                wait_for_line(&d, |l| l.contains("\"event\":\"export_outage\"") && l.contains("\"recovered\":false"));
            assert!(out.contains("\"export_target\":1,"), "{out}");
            // Refused more than once, and told once.
            let deadline = Instant::now() + Duration::from_secs(30);
            while collector.failed.load(Ordering::Relaxed) < 3 {
                assert!(Instant::now() < deadline, "the sender did not try the collector again");
                std::thread::sleep(Duration::from_millis(20));
            }
            let told = told();
            assert!(
                told.len() == 1
                    && told[0].contains("[engram-server] audit export")
                    && told[0].contains("a certificate on its chain holds a distrusted public key"),
                "the operator's log was not told once, in words, why the collector was refused: {told:?}"
            );
            assert_eq!(collector.completed.load(Ordering::Relaxed), 0, "a handshake over the distrusted key completed");
            assert!(collector.frames().is_empty(), "the collector received the trail: {:#?}", collector.frames());
        } else {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !collector.frames().iter().any(|f| f.contains(LOGGED_ON)) {
                assert!(
                    Instant::now() < deadline,
                    "the control: a collector the named authority issued for never received the LOGON's record: {} \
                     handshake(s) refused, told {:?}",
                    collector.failed.load(Ordering::Relaxed),
                    told()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(collector.failed.load(Ordering::Relaxed), 0, "the control's handshake failed");
            assert!(told().is_empty(), "the operator's log was told of the control's collector: {:?}", told());
        }
        served.stop();
    }
    engram_observe::log::set_sink(was);
}
