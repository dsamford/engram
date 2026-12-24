#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A paged store's write tail is sealed under a trickle of writes (ledger
//! L-2102).
//!
//! The flusher seals the tail once it holds `seal_after_versions` (65,536 by
//! default), and the maintenance thread sealed a tail that stood still for a
//! whole tick: a finished load's last part. A trickle of writes too few to
//! reach the threshold, that never stops for a tick, reached neither: on
//! A loaded server the replay wrote some thousands of versions an hour, every tick
//! of it, and the tail never sealed in any a build run (`seals=0` beside
//! thousands of fsyncs), holding every version written since the server
//! started — read beside every span walk and column read over the node
//! partition, and keeping those from the lock-free single-segment stream.
//! The maintenance thread now seals a tail that has held versions for
//! [`engram_server::TAIL_SEAL_AGE_TICKS`] ticks, and counts its seals
//! (`maint_seals`), those of that age apart
//! ([`engram_server::counters::MAINT_AGE_SEALS`]): a tail that stood still
//! for one tick between two writes — a stalled sync, a busy host — is sealed
//! as it always was, and told apart.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::MAINT_AGE_SEALS;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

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

/// RUN `query` and PULL everything, as one send.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The maintenance tick here: 60 of them pass in 1.2 s.
const TICK: Duration = Duration::from_millis(20);

/// A gap between two writes well inside a tick, so the tail never stands
/// still for one.
const GAP: Duration = Duration::from_millis(4);

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-trickle-seal-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A PAGED TAIL UNDER A TRICKLE OF WRITES IS SEALED. A paged server whose
/// tail is written to every few milliseconds — never still for a tick, and
/// far short of the flusher's threshold — seals it once it has held
/// versions for its age in ticks, and says so on its counters; the writes
/// go on landing in the fresh tail. The age seal is counted apart from the
/// seal of a tail that stood still for a tick (the review of L-2102): a gap
/// between two writes longer than a tick seals the tail that way too, and a
/// test counting both passed without the age seal.
#[test]
fn a_paged_tail_under_a_trickle_of_writes_is_sealed() {
    let dir = scratch("trickle");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let store = Store::new();
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        maintenance_tick: TICK,
        paged_dir: Some(paged),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(16 << 20)),
        ..ServerConfig::default()
    };
    let host = Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the server boots");
    let c = host.connect().expect("an in-process connection");
    let ask = |bytes: Vec<u8>| {
        c.send(bytes).expect("sent");
        c.recv_timeout(Duration::from_secs(60)).expect("answered")
    };
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("trickle-seal-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        assert!(!ask(bytes).is_empty());
    }
    let before = MAINT_AGE_SEALS.load(Ordering::Relaxed);
    // Ten seconds of trickle at most: the age is 60 ticks, 1.2 s.
    let until = Instant::now() + Duration::from_secs(10);
    let mut writes = 0u64;
    let mut sealed_at = None;
    while Instant::now() < until {
        ask(run(&format!("CREATE (:T {{i: {writes}}})")));
        writes += 1;
        if MAINT_AGE_SEALS.load(Ordering::Relaxed) > before {
            sealed_at = Some(store.tail_versions());
            break;
        }
        std::thread::sleep(GAP);
    }
    let tail = store.tail_versions();
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    let after = sealed_at.unwrap_or_else(|| {
        panic!(
            "a paged tail written to every {} ms for ten seconds, {writes} write(s), was never sealed for its age: it \
             holds {tail} version(s), short of the flusher's threshold",
            GAP.as_millis()
        )
    });
    assert!(tail < 65_536, "the premise: the tail stayed short of the flusher's threshold, {tail} version(s)");
    assert!(after < 16, "the seal emptied the tail: {after} version(s) left in it as the seal was counted");
}
