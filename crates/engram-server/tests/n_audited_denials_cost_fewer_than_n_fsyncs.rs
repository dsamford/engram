#![allow(clippy::disallowed_methods)]
//! Audit-before-ack, counted (security plan P6, remediation plan V4): a
//! denial is durable before its failure reaches the client, and denials made
//! together share the fsync that makes them durable. The audit thread drains
//! everything queued, appends it and syncs once, so N audited events cost one
//! fsync a batch, not one each. Latency cannot tell that apart from a record
//! acknowledged without its fsync; counting the fsyncs can.
//!
//! The server runs in this process, over data held in memory, so the audit
//! chain is the only write-ahead log here and `engram_log::FSYNCS`, which
//! every real `Wal::sync` moves, counts the chain's fsyncs alone. The audit
//! thread counts its batches (`audit::counters::BATCHES`). A beacon costs
//! the chain an fsync of its own, so the beacons published in the window are
//! counted from their file, and the trail is set to publish none by count.
//! The clock's beacon comes at most once a `BEACON_INTERVAL_MS`, so a window
//! of seconds holds at most one: more is a beacon, and its fsync, a record.
//! The bound is the plan's own: fewer fsyncs than denials.
//!
//! The denials are made by as many principals, so the repeat counting of
//! remediation plan M28, which folds one actor's repetitions of one refusal
//! into a record, folds none of them: each is a record of its own, durable
//! before its reply.
//!
//! The sessions are TLS sessions, as a deployment's are. A completed
//! handshake puts nothing on the trail, and every one is made before the
//! window opens.
//!
//! One test in this file: it reads process-wide counters.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use engram_audit::BEACON_INTERVAL_MS;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_log::FSYNCS;
use engram_server::audit::counters::{BATCHES, RECORDS};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The denials made at once, each by a principal of its own.
const N: usize = 64;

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A session logged on as `principal`.
fn session(addr: SocketAddr, principal: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut s = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut s), 0x70, "HELLO");
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str(principal.into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut s), 0x70, "{principal}'s LOGON");
    s
}

/// What the window is measured in: the chain's fsyncs, the audit thread's
/// batches, the beacons published and the records made durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counts {
    fsyncs: u64,
    batches: u64,
    beacons: u64,
    records: u64,
}

impl Counts {
    fn now(beacons: &Path) -> Counts {
        Counts {
            fsyncs: FSYNCS.load(Ordering::Acquire),
            batches: BATCHES.load(Ordering::Acquire),
            beacons: std::fs::read_to_string(beacons)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64,
            records: RECORDS.load(Ordering::Acquire),
        }
    }

    /// The counts once nothing moves them: every record offered so far is
    /// durable, and its batch, fsync and any beacon are counted.
    fn settled(beacons: &Path) -> Counts {
        let mut last = Counts::now(beacons);
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = Counts::now(beacons);
            if now == last {
                return now;
            }
            last = now;
        }
    }
}

#[test]
fn n_audited_denials_cost_fewer_than_n_fsyncs() {
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-p6-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["conf", "audit", "beacons", "export"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
    }
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(root.join("conf/reader.phc"), phc).expect("write");
    let verifier = format!("file:{}", root.join("conf/reader.phc").display()).replace('\\', "/");
    // N readers of realm 1, each a principal of its own.
    let readers: String = (0..N)
        .map(|i| {
            format!(
                "[[auth.local]]\nsubject = \"reader-{i}\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n"
            )
        })
        .collect();
    let beacons = root.join("beacons/beacons");
    // A sealed trail under the keystore's audit key. No beacon by count:
    // one every hundred records would land in the window and cost an fsync
    // of its own, which the clock's beacon still may, and is counted.
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nbeacon_every = 1000000\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         {readers}\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        lit(&root.join("conf/keystore")),
        lit(&root.join("conf/unlock")),
        lit(&root.join("audit")),
        lit(&beacons),
        lit(&root.join("export/audit.jsonl")),
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });

    // Every session logged on, one after another, before the window opens:
    // their records are durable, and their batches counted, before it.
    let sessions: Vec<Stream> = (0..N).map(|i| session(addr, &format!("reader-{i}"))).collect();
    // Started before the first count is read, so the window it measures holds
    // every clock beacon that can be counted in it.
    let opened = Instant::now();
    let before = Counts::settled(&beacons);

    // Every reader writes at once, and each write is denied: its record is
    // durable before its FAILURE arrives.
    let go = Arc::new(Barrier::new(N));
    let threads: Vec<_> = sessions
        .into_iter()
        .enumerate()
        .map(|(i, mut s)| {
            let go = Arc::clone(&go);
            std::thread::spawn(move || {
                let mut b = msg(
                    0x10,
                    vec![Pack::Value(Value::Str(format!("CREATE (:Secret{i})"))), map(&[]), map(&[])],
                );
                b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
                go.wait();
                s.write_all(&b).expect("run");
                assert_eq!(read_tag(&mut s), 0x7F, "reader-{i}'s write was not denied");
                assert_eq!(read_tag(&mut s), 0x7E, "PULL after the failure is IGNORED");
                s
            })
        })
        .collect();
    let sessions: Vec<Stream> = threads.into_iter().map(|t| t.join().expect("a session")).collect();
    let after = Counts::settled(&beacons);
    let window = opened.elapsed();

    let records = after.records - before.records;
    let fsyncs = after.fsyncs - before.fsyncs;
    let batches = after.batches - before.batches;
    let beaconed = after.beacons - before.beacons;
    eprintln!(
        "[P6] {N} concurrent audited denials: {records} records in {batches} batch(es), {fsyncs} fsync(s) \
         ({beaconed} for beacons), {:.1} denials per fsync",
        N as f64 / fsyncs.max(1) as f64
    );
    assert_eq!(
        records, N as u64,
        "{N} denials by {N} principals made {records} records durable: each is a record of its own"
    );
    assert_eq!(
        fsyncs,
        batches + beaconed,
        "{N} audited denials cost {fsyncs} fsyncs in {batches} batches and {beaconed} beacons: a batch \
         costs one fsync however many records it holds, and more is a record synced on its own"
    );
    assert!(
        batches < N as u64,
        "{N} denials made at once took {batches} batches: the audit thread synced each record on its own \
         instead of draining what was queued"
    );
    // The fsyncs excused above as beacons' are bounded too: the trail
    // publishes none by count here, and the clock's at most once an interval.
    let clock_beacons = 1 + window.as_millis() as u64 / BEACON_INTERVAL_MS;
    assert!(
        beaconed <= clock_beacons,
        "{N} audited denials published {beaconed} beacons in {window:?}, where the clock's comes at most \
         {clock_beacons} time(s) and none comes by count: a beacon, and its fsync, was published for each record"
    );
    assert!(
        fsyncs < N as u64,
        "{N} audited denials cost {fsyncs} fsyncs, not fewer than {N}: the records were synced one by one"
    );

    // Every denial is on the chain, as a record of its own: the export,
    // written from the chain once a batch is durable, holds one for each
    // principal, none of them a count of several.
    let deadline = Instant::now() + Duration::from_secs(10);
    let denied: Vec<String> = loop {
        let text = std::fs::read_to_string(root.join("export/audit.jsonl")).unwrap_or_default();
        let denied: Vec<String> = text
            .lines()
            .filter(|l| l.contains("\"event\":\"denied\""))
            .map(str::to_string)
            .collect();
        if denied.len() >= N || Instant::now() > deadline {
            break denied;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(denied.len(), N, "the chain holds {} of the {N} denials", denied.len());
    assert!(
        denied.iter().all(|l| !l.contains("\"count\":")),
        "a denial was folded into a count of several: {denied:?}"
    );
    let actors: std::collections::BTreeSet<&str> = denied
        .iter()
        .filter_map(|l| l.split("\"actor\":\"").nth(1).and_then(|r| r.split('"').next()))
        .collect();
    assert_eq!(actors.len(), N, "the {N} denials name {} actors", actors.len());
    drop(sessions);
    let _ = std::fs::remove_dir_all(&root);
}
