#![allow(clippy::disallowed_methods)]
//! A start answers before it writes the derived file it owes (ledger
//! L-2654).
//!
//! A start that adopted a file of derived bases named for a sealed set that
//! no longer stands — it sealed what it replayed — owes the file for the set
//! it stands on (ledger L-2006). It wrote it before its server listened: on
//! a live store, 68.8 s of a start that already took 302 s to warm. The
//! maintenance thread writes it now, once the boot has ended, as a settled
//! tick writes its file. Held here: when the host's start returns, ready to
//! answer, the file on disk is still the one the start adopted, and a
//! statement is answered; the file for the set it stands on is written
//! after.
//!
//! The server is configured as a deployment is: TLS, no development profile.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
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
fn run_and_pull(query: &str) -> Vec<u8> {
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
    p.push(format!("engram-start-owes-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// The tail sealed and spilled, and the log checkpointed behind the spill.
fn seal_and_spill(store: &Store, dir: &Path, cache: &Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// The bytes of the graph's derived sidecar in `dir`.
fn derived_file(dir: &Path) -> Vec<u8> {
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("derived-") && n.ends_with(".dsc"))
        })
        .collect();
    assert_eq!(found.len(), 1, "one derived sidecar: {found:?}");
    std::fs::read(&found[0]).expect("read the sidecar")
}

/// A START ANSWERS BEFORE IT WRITES THE DERIVED FILE IT OWES. A process
/// writes, persists its bases at its stop, writes more and is killed; what
/// the next start replays is sealed, so the file it adopts names an older
/// set, and it owes the file for its own. When the host's start returns the
/// file is the adopted one and a statement is answered; the maintenance
/// thread writes the owed file after.
///
/// Every write made off the thread that boots the server is held by the
/// store's write pacer until the test has looked at the file, so a write the
/// maintenance thread began as the boot ended cannot finish first. A write
/// of the boot's own, on its thread, is not held: the file a start wrote
/// before it answered is on disk when it returns.
#[test]
fn a_start_answers_before_it_writes_the_derived_file_it_owes() {
    let dir = scratch("order");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let wal = paged.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("open");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        run(&g, "UNWIND range(0, 99) AS i CREATE (:P {id: i})");
        run(&g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id > 0 CREATE (a)-[:R]->(b)");
        let _ = g.warm();
        seal_and_spill(&store, &paged, &cache);
        assert!(g.persist_derived_at_stop(&paged, 0), "the premise: the stop persists the bases");
        run(&g, "UNWIND range(100, 119) AS i CREATE (:P {id: i})");
        store.sync_pending().expect("the log made durable");
        // Killed: no checkpoint.
    }
    let adopted_file = derived_file(&paged);
    // What the start replays, sealed, as a start seals it: its set is
    // another than the one the file names.
    let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("reopen");
    seal_and_spill(&store, &paged, &cache);
    let hold = Arc::new(AtomicBool::new(true));
    {
        let hold = Arc::clone(&hold);
        let booting = std::thread::current().id();
        store.set_write_pacer(Some(Arc::new(move |_bytes: u64| {
            if std::thread::current().id() == booting {
                return;
            }
            // Bounded, so a test that fails cannot hang its server's stop.
            let began = Instant::now();
            while hold.load(Ordering::Acquire) && began.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(5));
            }
        })));
    }
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        // Long enough that no settled tick can come between the boot's end
        // and the look below.
        maintenance_tick: Duration::from_millis(1000),
        paged_dir: Some(paged.clone()),
        paged_spill_cache: Some(cache),
        warm_caches: true,
        persist_indexes_at_seal: false,
        // No pacer of the server's in place of the test's.
        background_write_mb_per_sec: 0,
        ..ServerConfig::default()
    };
    let host =
        Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    // Ready to answer: the file is still the one the start adopted.
    let at_answering = derived_file(&paged);
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    let owed_then = g.owes_a_start_persist();
    let c = host.connect().expect("an in-process connection");
    // Send `bytes` and read until `summaries` summaries have come back: no
    // failure among them.
    let ask = |bytes: Vec<u8>, summaries: usize, what: &str| -> bool {
        c.send(bytes).expect("sent");
        let mut got = Vec::new();
        loop {
            got.extend(c.recv_timeout(Duration::from_secs(60)).expect("answered"));
            let m = messages(&got);
            if m.iter().any(|(t, _)| *t == FAILURE) {
                eprintln!("{what} failed: {:?}", m.iter().map(|(_, p)| String::from_utf8_lossy(p)).collect::<Vec<_>>());
                return false;
            }
            if m.iter().filter(|(t, _)| matches!(*t, SUCCESS | IGNORED)).count() >= summaries {
                return true;
            }
        }
    };
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("sent");
    assert_eq!(c.recv_timeout(Duration::from_secs(60)).expect("answered").len(), 4, "the version");
    let answered = ask(msg(0x01, vec![map(&[("user_agent", Value::Str("start-owes-test/1".into()))])]), 1, "HELLO")
        && ask(msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]), 1, "LOGON")
        && ask(run_and_pull("MATCH (p:P) RETURN count(p) AS n"), 2, "the count");
    let still_the_adopted_file = derived_file(&paged) == adopted_file;
    // Written after: the maintenance thread's, once the graph is idle.
    hold.store(false, Ordering::Release);
    let began = Instant::now();
    let mut written = false;
    while began.elapsed() < Duration::from_secs(60) {
        if derived_file(&paged) != adopted_file {
            written = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let owed_after = g.owes_a_start_persist();
    drop(g);
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    assert_eq!(
        at_answering, adopted_file,
        "the start wrote the derived file it owed before it answered: its first statement waited on the file"
    );
    assert!(owed_then, "the premise: the start adopted a file named for an older set, and owes its own");
    assert!(answered, "the started server answered no statement");
    assert!(still_the_adopted_file, "the owed file was written while its write was held");
    assert!(written, "the derived file the start owed was not written after it began answering");
    assert!(!owed_after, "the start's file is still owed once written");
}
