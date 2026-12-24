#![allow(clippy::disallowed_methods)]
//! A start listens before it rebuilds its working set (ledger L-2657).
//!
//! A start rebuilt the property columns its last process held and asked for
//! before it listened, and answered nothing until they were gathered. It
//! rebuilds every column of its working set once it listens now, on a thread
//! of its own, while statements are answered. Held here: when the host's
//! start returns, ready to answer, no column has been gathered; once a
//! connection is made, the warm gathers the one the working set names and is
//! held between its parts, where a statement over that column is answered
//! right; let go, the warm keeps the column, once, and a statement is
//! answered from it.
//!
//! The server is configured as a deployment is: TLS, no development profile.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, MergeRaceHook, run_stmt};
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
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

/// The items, numbered from 1.
const ITEMS: i64 = 3_000;

/// The statement over the working set's column.
const THE_MOST: &str = "MATCH (n:Item) RETURN max(n.p) AS m";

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

/// The first value of the first record in `bytes`, a reply's chunks.
fn first_value(bytes: &[u8]) -> Option<Value> {
    let (_, payload) = messages(bytes).into_iter().find(|(t, _)| *t == RECORD)?;
    let Ok(Pack::Struct { fields, .. }) = Decoder::new(&payload).decode() else {
        return None;
    };
    match fields.into_iter().next()?.into_value().ok()? {
        Value::List(values) => values.first().cloned(),
        _ => None,
    }
}

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-listens-first-{}-{tag}", std::process::id()));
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

/// Whether `done` holds within 30 s, looked at every 10 ms.
fn within_30_s(done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(30) {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    done()
}

/// The property columns the warm has kept in this process.
fn warm_keeps() -> u64 {
    engram_graph::counters::WARM_PROP_COLUMNS.load(Ordering::Relaxed)
}

/// A START LISTENS BEFORE IT REBUILDS ITS WORKING SET. The run before left
/// the items and a working set naming their column. When the host's start
/// returns no column has been gathered; the first connection lets the warm
/// begin, and its gathering is held between its parts while a statement over
/// the column is answered; let go, the warm keeps the column once, and the
/// statement is answered from it.
#[test]
fn a_start_listens_before_it_rebuilds_its_working_set() {
    let dir = scratch("order");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let wal = paged.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("open");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        run(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{p: i}})"));
        seal_and_spill(&store, &paged, &cache);
        store.sync_pending().expect("the log made durable");
    }
    // The working set the run before named, as a build that did not seal it
    // wrote it: the items' column, held and asked for.
    std::fs::write(paged.join("warmset.tsv"), "Item\tp\t0\n").expect("the working set the run before named");
    let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("reopen");
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        paged_dir: Some(paged.clone()),
        paged_spill_cache: Some(cache),
        warm_caches: true,
        ..ServerConfig::default()
    };
    let host =
        Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    // Ready to answer, and nothing served yet.
    let kept_at_start = warm_keeps();
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    // The warm's gathering held between its parts until the test lets it go.
    let (gathering, let_go) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let hook: MergeRaceHook = {
        let (gathering, let_go) = (Arc::clone(&gathering), Arc::clone(&let_go));
        Arc::new(move |_: &Graph| {
            gathering.store(true, Ordering::Release);
            // Bounded, so a test that fails cannot hang its server's stop.
            let began = Instant::now();
            while !let_go.load(Ordering::Acquire) && began.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };
    g.set_column_gather_hook_for_test(false, Some(hook));
    let c = host.connect().expect("an in-process connection");
    let held_in_its_gathering = within_30_s(|| gathering.load(Ordering::Acquire));
    if !held_in_its_gathering {
        // Nothing to hold: a statement's own gathering passes the hook by.
        let_go.store(true, Ordering::Release);
    }
    // Send `bytes` and read until `summaries` summaries have come back: the
    // reply, where no failure is among them.
    let ask = |bytes: Vec<u8>, summaries: usize, what: &str| -> Option<Vec<u8>> {
        c.send(bytes).expect("sent");
        let mut got = Vec::new();
        loop {
            got.extend(c.recv_timeout(Duration::from_secs(60)).expect("answered"));
            let m = messages(&got);
            if m.iter().any(|(t, _)| *t == FAILURE) {
                eprintln!("{what} failed: {:?}", m.iter().map(|(_, p)| String::from_utf8_lossy(p)).collect::<Vec<_>>());
                return None;
            }
            if m.iter().filter(|(t, _)| matches!(*t, SUCCESS | IGNORED)).count() >= summaries {
                return Some(got);
            }
        }
    };
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("sent");
    assert_eq!(c.recv_timeout(Duration::from_secs(60)).expect("answered").len(), 4, "the version");
    let logged_on = ask(msg(0x01, vec![map(&[("user_agent", Value::Str("listens-first-test/1".into()))])]), 1, "HELLO")
        .is_some()
        && ask(msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]), 1, "LOGON").is_some();
    let in_the_gathering = ask(run_and_pull(THE_MOST), 2, "the statement while the column was gathered")
        .and_then(|reply| first_value(&reply));
    let kept_in_the_gathering = warm_keeps();
    let_go.store(true, Ordering::Release);
    let kept = within_30_s(|| warm_keeps() > kept_at_start);
    let from_the_column =
        ask(run_and_pull(THE_MOST), 2, "the statement once the column was kept").and_then(|reply| first_value(&reply));
    let kept_in_all = warm_keeps();
    drop(g);
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    assert_eq!(kept_at_start, 0, "a column of the working set was gathered before the server listened");
    assert!(logged_on, "the started server did not log a session on");
    assert!(held_in_its_gathering, "the warm did not gather the working set's column once the server was connected to");
    assert_eq!(
        in_the_gathering,
        Some(Value::Int(ITEMS)),
        "a statement over the column the warm was gathering was answered wrong"
    );
    assert_eq!(kept_in_the_gathering, 0, "the warm kept the column while it was held in its gathering");
    assert!(kept, "the warm did not keep the working set's column once let go");
    assert_eq!(from_the_column, Some(Value::Int(ITEMS)), "a statement over the kept column was answered wrong");
    assert_eq!(kept_in_all, 1, "the working set's column was gathered and kept more than once");
}
