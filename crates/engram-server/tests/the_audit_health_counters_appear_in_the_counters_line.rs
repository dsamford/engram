#![allow(clippy::disallowed_methods)]
//! The periodic counters line carries the audit trail's health, the
//! watchdog's stops and releases, the scheduler's share counters and the
//! adjacency entry budget's (remediation plan M34).
//!
//! The line is what an operator without a Prometheus scraper reads, and it
//! named the store's, the graph's and the protocol's counters and none of the
//! audit trail's: a trail dropping its lazy events, refusing durable ones or
//! losing its export said so only on `/metrics`, which off loopback is refused
//! unless plaintext is allowed. Here the shipped binary is booted with the
//! line printed every second, an audited refusal is driven, and the line
//! printed after it must name every one of those counters, with the trail's
//! record count moved.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::pki;

/// The audit trail's health counters, as the line names them.
const AUDIT: [&str; 12] = [
    "audit_records",
    "audit_lazy_dropped",
    "audit_durable_refused",
    "audit_export_dropped",
    "audit_share_refused",
    "audit_repeats_counted",
    "audit_hold_timeouts",
    "audit_withheld",
    "audit_export_outages",
    "audit_exports_out",
    "audit_export_lost",
    "audit_export_unsent_bytes",
];

/// What a record a held reply waits on waited behind (ledger L-2552): the
/// trail's longest sync and beacon, the longest a record waited for its
/// answer and a held batch for its release, the trail's own files put off
/// for a waiting record, and the rotations made past their ceiling with one
/// waiting.
const AUDIT_WAITS: [&str; 7] = [
    "audit_sync_max_ms",
    "audit_slow_syncs",
    "audit_beacon_max_ms",
    "audit_answered_age_max_ms",
    "audit_hold_wait_max_ms",
    "audit_files_put_off",
    "audit_rotations_forced",
];

/// The worker share's counters and the adjacency entry budget's.
const SCHEDULER_AND_BUDGET: [&str; 4] = [
    "turns_held_at_share",
    "turns_with_a_worker_idle",
    "adj_retired_over_budget",
    "adj_not_adopted_over_budget",
];

/// What the watchdog, a RESET and a disconnect stopped, and the unpulled
/// results the watchdog released.
const STOPS: [&str; 4] = [
    "stopped_by_watchdog",
    "stopped_by_reset",
    "stopped_by_disconnect",
    "results_released_by_watchdog",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-counters-line-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        std::fs::create_dir_all(root.join("conf")).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shipped binary over a data directory — so it keeps the default audit
/// trail — with one local account, printing its counters line every second,
/// and serving TLS, as a deployment does.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(d: &Scratch) -> Server {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
        let config = d.p("conf/engram.toml");
        std::fs::write(
            &config,
            format!(
                "[[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n\
                 [[auth.role]]\nname = \"reader\"\n\
                 [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
                d.p("conf/alice.phc").display(),
                pki().tls_section()
            ),
        )
        .expect("write the configuration");
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(d.p("data"))
            .arg("--config")
            .arg(&config)
            .env("ENGRAM_STATS_SECS", "1")
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let line = s.next_line(Duration::from_secs(90), |l| l.contains("listening on"));
        s.addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        s
    }

    /// The next line `want` accepts, within `within`.
    fn next_line(&mut self, within: Duration, want: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + within;
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    self.said.push(l.clone());
                    if want(&l) {
                        return l;
                    }
                }
                Err(_) => {
                    let _ = self.child.kill();
                    panic!("the server never said what was waited for:\n{}", self.said.join("\n"));
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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

fn map(pairs: &[(&str, &str)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), Value::Str((*v).into()))).collect(),
    ))
}

/// The next message's tag, or `None` when the connection ends first.
fn read_tag(sock: &mut impl Read) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A LOGON with the wrong password: a refusal the trail records, durably,
/// before the client is told.
fn refused_logon(addr: SocketAddr) {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), Some(0x70), "the server answers HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", "basic"), ("principal", "alice"), ("credentials", "not the password")])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut sock), Some(0x7F), "a wrong password is refused");
}

/// The `name=value` pairs of a counters line.
fn fields(line: &str) -> BTreeMap<String, String> {
    let (_, body) = line.split_once(" counters: ").expect("a counters line");
    body.split_whitespace()
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Boot, drive one audited refusal, and return the first counters line that
/// shows the trail has made a record durable since the boot — printed after
/// the refusal was recorded — or the first that does not name the trail's
/// records at all, for the caller to say what it lacks.
fn line_after_an_audited_refusal(tag: &str) -> BTreeMap<String, String> {
    let d = Scratch::new(tag);
    let mut server = Server::start(&d);
    refused_logon(server.addr);
    let line = server.next_line(Duration::from_secs(60), |l| {
        l.contains(" counters: ")
            && fields(l).get("audit_records").is_none_or(|v| v.parse::<u64>().is_ok_and(|n| n >= 1))
    });
    fields(&line)
}

fn assert_named(line: &BTreeMap<String, String>, names: &[&str]) {
    let missing: Vec<&&str> = names.iter().filter(|n| !line.contains_key(**n)).collect();
    assert!(missing.is_empty(), "the counters line does not name {missing:?}: {line:?}");
    for n in names {
        assert!(
            line[*n].parse::<u64>().is_ok(),
            "the counters line's {n} is not a count: {:?}",
            line[*n]
        );
    }
}

#[test]
fn the_audit_health_counters_appear_in_the_counters_line() {
    let line = line_after_an_audited_refusal("audit");
    assert_named(&line, &AUDIT);
    assert_named(&line, &AUDIT_WAITS);
    assert_named(&line, &SCHEDULER_AND_BUDGET);
    // The refusal's record and the session's opening were made durable; a
    // trail that dropped or refused nothing says so.
    assert_eq!(line["audit_durable_refused"], "0", "{line:?}");
    assert_eq!(line["audit_exports_out"], "0", "{line:?}");
}

#[test]
fn results_released_by_the_watchdog_appear_in_the_counters_line() {
    let line = line_after_an_audited_refusal("stops");
    assert_named(&line, &STOPS);
}
