//! A graph that rests has its derived sidecar written while ANOTHER graph on
//! the same store is being written.
//!
//! # What this guards
//!
//! The maintenance thread re-stamps a graph's derived sidecar only when the
//! graph is settled (its sealed set unmoved) and idle (nothing of its own
//! committed across a whole tick): the serialise is O(graph), and a write of
//! the graph's while it runs makes it a file written to be thrown away. Both
//! are each graph's own (remediation plan NEW-5, from M39). Judged by the
//! store's commit clock, which every tenant's write moves, a tenant writing in
//! every tick held every other tenant's sidecar back for as long as it wrote.
//!
//! Here namespace 2 writes in every tick while namespace 1, the default graph,
//! its derived base published and current, rests. Namespace 1's sidecar must be
//! asked for, started and on disk while namespace 2 is still writing. Both are
//! graphs of one realm, the server's configuration declaring namespace 2 beside
//! the default. `a_store_being_written_is_not_persisted_until_it_rests` is the
//! other half: a graph that writes itself is held back.
//!
//! # Why it is a file of its own
//!
//! It reads process-wide counters, and a server started by another test in
//! the same process would move them. One server, one process.
//!
//! # The conditions
//!
//! * NO SEAL lands (the default 65,536 versions a seal is far above what the
//!   writer reaches), so each graph's sealed set holds still: settled;
//! * the tick is long against a statement (half a second against about a
//!   millisecond), so the writer commits in every tick;
//! * compaction is off: a compaction persists the bases it emits by a path of
//!   its own, and this is about the tick's.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::counters::DERIVED_SIDECAR_WRITES_STARTED;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::DERIVED_SIDECAR_ASKS;
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// How long namespace 1's sidecar may take to appear once it rests: many
/// ticks.
const PATIENCE: Duration = Duration::from_secs(30);

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-dsneighbour-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A paged server over `dir` serving the default graph and namespace 2 of
/// its realm, with authentication off and the harness's TLS, as a
/// deployment's is configured.
fn serve(dir: &Path) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let text = format!(
        "{}
[[namespace]]
realm = 1
namespace = 2
",
        pki().unauthenticated_config()
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 2,
        compact_after_segments: usize::MAX,
        maintenance_tick: Duration::from_millis(500),
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        ..engram_server::ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(20));
        if engram_test_tls::connect(addr).is_ok() {
            return addr;
        }
    }
    panic!("server never came up");
}

/// The derived sidecar of `(1, ns)`, if it is on disk: named
/// coordinate-first, the realm then the namespace as eight hex digits each.
fn sidecar_of(dir: &Path, ns: u32) -> bool {
    let name = format!("derived-{:08x}{ns:08x}", 1);
    std::fs::read_dir(dir.join("paged")).is_ok_and(|rd| {
        rd.filter_map(|e| e.ok()).any(|e| {
            e.path().extension().is_some_and(|x| x == "dsc")
                && e.file_name().to_string_lossy().starts_with(&name)
        })
    })
}

// ─── Wire, for a session on namespace 2 ─────────────────────────────────────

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

fn read_one(sock: &mut Stream) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a reply's chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn expect_success(sock: &mut Stream, what: &str) {
    let (tag, fields) = read_one(sock);
    assert_eq!(tag, SUCCESS, "{what}: {fields:?}");
}

/// A session on the graph `(1, ns)`, which its HELLO names.
fn session_on(addr: SocketAddr, ns: i64) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("the version");
    sock.write_all(&msg(
        HELLO,
        vec![map(&[
            ("user_agent", Value::Str("neighbour-test/1".into())),
            ("realm", Value::Int(1)),
            ("namespace", Value::Int(ns)),
        ])],
    ))
    .expect("hello");
    expect_success(&mut sock, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    expect_success(&mut sock, "LOGON");
    sock
}

fn run(sock: &mut Stream, query: &str) {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
    expect_success(sock, query);
    loop {
        match read_one(sock) {
            (RECORD, _) => {}
            (SUCCESS, _) => return,
            (tag, fields) => panic!("{query}: 0x{tag:02X} {fields:?}"),
        }
    }
}

#[test]
fn a_resting_graph_is_persisted_while_its_neighbour_writes() {
    let dir = scratch("neighbour");
    let addr = serve(&dir);

    // Namespace 2 writes from now until the end: nodes of a label nothing
    // reads, in every tick.
    let writing = Arc::new(AtomicBool::new(true));
    let written = Arc::new(AtomicU64::new(0));
    let writer = {
        let (writing, written) = (Arc::clone(&writing), Arc::clone(&written));
        std::thread::spawn(move || {
            let mut sock = session_on(addr, 2);
            let mut i = 0u64;
            while writing.load(Ordering::Relaxed) {
                run(&mut sock, &format!("CREATE (:Q {{k: {i}}})"));
                i += 1;
                written.store(i, Ordering::Relaxed);
            }
        })
    };
    while written.load(Ordering::Relaxed) < 10 {
        std::thread::sleep(Duration::from_millis(10));
    }

    // Namespace 1, the default graph: a derived structure to persist — the
    // membership of P, published by a read and current from then on, since
    // nothing below writes a P — and then it rests.
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for i in 0..50 {
        c.run(&format!("CREATE (:P {{k: {i}}})")).expect("create");
    }
    c.run("MATCH (n:P {k: 1}) RETURN n").expect("read");
    assert!(!sidecar_of(&dir, 1), "the premise: namespace 1 has no sidecar before it rests");
    let asks0 = DERIVED_SIDECAR_ASKS.load(Ordering::Relaxed);
    let started0 = DERIVED_SIDECAR_WRITES_STARTED.load(Ordering::Relaxed);

    let deadline = Instant::now() + PATIENCE;
    while !sidecar_of(&dir, 1) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let wrote = sidecar_of(&dir, 1);
    let at_the_file = written.load(Ordering::Relaxed);
    // The neighbour was still writing when the file landed: it commits on.
    let still = Instant::now() + Duration::from_secs(5);
    while written.load(Ordering::Relaxed) == at_the_file && Instant::now() < still {
        std::thread::sleep(Duration::from_millis(10));
    }
    let after = written.load(Ordering::Relaxed);
    writing.store(false, Ordering::Relaxed);
    writer.join().expect("the neighbour's writer");
    let asked = DERIVED_SIDECAR_ASKS.load(Ordering::Relaxed) - asks0;
    let started = DERIVED_SIDECAR_WRITES_STARTED.load(Ordering::Relaxed) - started0;
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        wrote,
        "namespace 1 rested for {PATIENCE:?} and its sidecar was never written while namespace 2 wrote \
         ({at_the_file} statements): another graph's commits held it back (asked {asked}, started {started})"
    );
    assert!(asked >= 1, "the re-stamp was never asked for while the neighbour wrote");
    assert!(started >= 1, "and never started");
    assert!(after > at_the_file, "the premise: namespace 2 was still writing when namespace 1's file landed");
}
