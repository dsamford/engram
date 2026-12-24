#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! An idle server writes its vector indexes' sidecars though no tick found
//! its tail still (ledger L-2449).
//!
//! A vector index's base was written beside the store at a quiescent tick
//! alone: one that finds the write tail holding versions, unchanged since the
//! tick before. A tail sealed before two ticks read it unchanged, by the
//! flusher at its threshold or by a storage pass, left an idle server no such
//! tick, so every vector index built since went unwritten until a later write
//! held still, and a start after a crash built it again. The settled tick an
//! idle store reaches with its tail empty wrote the declared range indexes
//! only. A test of a namespace's drop waited out its bound for the vector
//! sidecars this way.
//!
//! Here the flusher seals the tail at every commit (`seal_after_versions` 1),
//! and the indexes are built by reads once the writes' tail is sealed, so no
//! tick finds it holding versions from then on, which the maintenance's
//! counts of the ticks that did say: the declared range index's sidecar, the
//! control, is written at a settled tick as it was, and the vector index's
//! must be written beside it while the server stays idle; and at the ticks
//! after it, nothing committed, neither written again nor its definitions
//! read.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::{MAINT_QUIESCENT_SEALS, MAINT_SMALL_TAILS_LEFT};
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const SUCCESS: u8 = 0x70;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

/// The maintenance tick here: 40 of them pass in a second.
const TICK: Duration = Duration::from_millis(25);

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

/// RUN `query` and PULL everything, as one send.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The messages in `bytes`, a reply's chunks, de-chunked: each one's tag and
/// payload.
fn messages(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let (mut out, mut payload, mut at) = (Vec::new(), Vec::new(), 0);
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if payload.len() >= 2 {
                out.push((payload[1], std::mem::take(&mut payload)));
            }
            continue;
        }
        let end = (at + size).min(bytes.len());
        payload.extend_from_slice(&bytes[at..end]);
        at = end;
    }
    out
}

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-idle-vec-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// The finished sidecars of graph 1/1 in `dir`, by name: none a write has
/// not finished.
fn sidecars(dir: &Path) -> Vec<String> {
    let coord = format!("{:08x}{:08x}", 1u32, 1u32);
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(&coord) && !n.contains("tmp"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Each vector-index sidecar of graph 1/1 in `dir`, with when it was last
/// written.
fn vector_sidecars(dir: &Path) -> Vec<(String, SystemTime)> {
    sidecars(dir)
        .into_iter()
        .filter(|n| n.starts_with("vec-"))
        .map(|n| {
            let at = std::fs::metadata(dir.join(&n)).and_then(|m| m.modified()).expect("the sidecar's time");
            (n, at)
        })
        .collect()
}

/// The ticks that found the tail holding versions unchanged since the tick
/// before: each seals it, or leaves it as too small to seal.
fn quiescent_ticks() -> u64 {
    MAINT_QUIESCENT_SEALS.load(Ordering::Relaxed) + MAINT_SMALL_TAILS_LEFT.load(Ordering::Relaxed)
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool, said: impl Fn() -> String) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}: {}", said());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_idle_server_writes_its_vector_index_sidecars_though_no_tick_found_its_tail_still() {
    let dir = scratch("sealed");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let store = Store::new();
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        // The flusher seals the tail at every commit, so no tick finds it
        // holding versions and none is quiescent.
        seal_after_versions: 1,
        maintenance_tick: TICK,
        paged_dir: Some(paged.clone()),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(16 << 20)),
        ..ServerConfig::default()
    };
    let host = Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the server boots");
    let c = host.connect().expect("an in-process connection");
    // Send `bytes` and read until `summaries` summaries have come back.
    let ask = |bytes: Vec<u8>, summaries: usize, what: &str| {
        c.send(bytes).expect("sent");
        let mut got = Vec::new();
        loop {
            got.extend(c.recv_timeout(Duration::from_secs(60)).expect("answered"));
            let m = messages(&got);
            if let Some((_, p)) = m.iter().find(|(t, _)| *t == FAILURE) {
                panic!("{what} failed: {}", String::from_utf8_lossy(p));
            }
            if m.iter().filter(|(t, _)| matches!(*t, SUCCESS | IGNORED)).count() >= summaries {
                return;
            }
        }
    };
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("sent");
    assert_eq!(c.recv_timeout(Duration::from_secs(60)).expect("answered").len(), 4, "the version");
    ask(msg(0x01, vec![map(&[("user_agent", Value::Str("idle-vec-test/1".into()))])]), 1, "HELLO");
    ask(msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]), 1, "LOGON");
    for q in [
        "CREATE INDEX t_v FOR (n:T) ON (n.v)",
        "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.e",
        "UNWIND range(0, 199) AS i CREATE (:T {v: i})",
        "UNWIND range(0, 39) AS i CREATE (:Doc {i: i, e: [toFloat(i % 7), toFloat(i % 5), 1.0, toFloat(i % 3)]})",
    ] {
        ask(run(q), 2, q);
    }
    // The premise, from here: the last write's commit sealed, the tail is
    // empty, and nothing writes after it, so no tick can find it holding
    // versions. A tick that did while the writes landed wrote no vector
    // index: none was built yet.
    wait_until(
        "the write tail sealed empty",
        Duration::from_secs(10),
        || store.tail_versions() == 0,
        || format!("{} version(s) in it", store.tail_versions()),
    );
    let quiescent = quiescent_ticks();
    // Each index built by a read, as a statement builds it.
    for q in [
        "MATCH (n:T) WHERE n.v > 10 RETURN count(n)",
        "CALL db.index.vector.queryNodes('emb', 3, [1.0, 2.0, 1.0, 0.0]) YIELD node RETURN count(node)",
    ] {
        ask(run(q), 2, q);
    }
    // The control, the range index's sidecar, and the vector index's beside
    // it, while the server stays idle.
    wait_until(
        "the range index's and the vector index's sidecars on disk",
        Duration::from_secs(30),
        || {
            let files = sidecars(&paged);
            files.iter().any(|f| f.starts_with("idx-")) && files.iter().any(|f| f.starts_with("vec-"))
        },
        || {
            format!(
                "graph 1/1's finished sidecars {:?}, tail {}, ticks that found it holding versions unchanged {}",
                sidecars(&paged),
                store.tail_versions(),
                quiescent_ticks() - quiescent
            )
        },
    );
    wait_until(
        "the settled tick's pass through the vector indexes",
        Duration::from_secs(10),
        || host.vector_sidecar_passes() >= 1,
        || "no pass counted".to_string(),
    );
    // Written once: the ticks after it, nothing committed, neither write it
    // again nor read the indexes' definitions.
    std::thread::sleep(TICK * 4);
    let (written, passes) = (vector_sidecars(&paged), host.vector_sidecar_passes());
    std::thread::sleep(TICK * 40);
    assert_eq!(vector_sidecars(&paged), written, "the vector index's sidecar was written again with nothing committed");
    assert_eq!(
        host.vector_sidecar_passes(),
        passes,
        "an idle tick read the vector indexes' definitions again with nothing committed"
    );
    // The premise, held to the end: no tick found the tail holding versions.
    assert_eq!(store.tail_versions(), 0, "the tail stayed empty");
    assert_eq!(quiescent_ticks(), quiescent, "a tick found the tail holding versions unchanged");
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
}
