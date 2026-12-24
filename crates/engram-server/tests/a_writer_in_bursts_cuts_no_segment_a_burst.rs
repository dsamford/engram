#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A writer that writes in bursts cuts no segment a burst (ledger L-2161).
//!
//! The maintenance thread sealed a paged store's write tail at every tick
//! that found it standing still, so a writer that writes in bursts — a few
//! writes, then a pause of a tick or more — cut a tiny segment a burst. On
//! a loaded server (`--compact-after 32`) about 25 segments
//! were sealed in ten minutes, and the segment count started a full
//! compaction of the whole 26.9 GB store about three minutes after each one
//! ended: about 70% of the time compacting, about 45 MB/s of rewrite on the
//! store's network volume, and every cache miss queued behind it.
//!
//! A still tail is now sealed at once only when it is worth a segment —
//! [`engram_server::QUIESCENT_SEAL_FLOOR_VERSIONS`] or more — or the store
//! holds fewer than [`engram_server::QUIESCENT_SEAL_FEW_SEGMENTS`] segments,
//! a finished load's last part; a small one is left to the age seal
//! ([`engram_server::TAIL_SEAL_AGE_TICKS`]), and the ticks that leave one are
//! counted ([`engram_server::counters::MAINT_SMALL_TAILS_LEFT`]).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::MAINT_SMALL_TAILS_LEFT;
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

/// The maintenance tick here: its age seal comes after 60 of them, 1.2 s.
const TICK: Duration = Duration::from_millis(20);

/// The pause after each burst: five ticks, so each burst's tail stands still
/// for a tick or more.
const PAUSE: Duration = Duration::from_millis(100);

/// The bursts the test counts segments over, and the writes in each.
const BURSTS: usize = 12;
const WRITES: usize = 3;

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-burst-seal-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A WRITER IN BURSTS CUTS NO SEGMENT A BURST. A paged server whose store
/// already holds a few segments is written to in twelve bursts of three
/// writes, each followed by a pause of five ticks, so each burst's tail
/// stands still for a tick or more. Over the bursts, about a second and a
/// half, at most one segment an age — 1.2 s here — is sealed, and the still
/// ticks that left a small tail are counted; sealed at every still tick, the
/// bursts cut a segment each.
#[test]
fn a_writer_in_bursts_cuts_at_most_one_segment_an_age_not_one_a_burst() {
    let dir = scratch("bursts");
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
        // No compaction folds the segments the bursts cut.
        compact_after_segments: 10_000,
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
        msg(0x01, vec![map(&[("user_agent", Value::Str("burst-seal-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        assert!(!ask(bytes).is_empty());
    }
    let mut i = 0u64;
    let mut burst = |ask: &dyn Fn(Vec<u8>) -> Vec<u8>| {
        for _ in 0..WRITES {
            ask(run(&format!("CREATE (:B {{i: {i}}})")));
            i += 1;
        }
        std::thread::sleep(PAUSE);
    };
    // A store past the few segments a still tail of any size is sealed
    // beside: bursts until it holds them, each sealed while they are few.
    let began = Instant::now();
    while store.segment_count() < engram_server::QUIESCENT_SEAL_FEW_SEGMENTS {
        assert!(
            began.elapsed() < Duration::from_secs(30),
            "the fixture: the store reached {} segment(s) in 30 s of bursts",
            store.segment_count()
        );
        burst(&ask);
    }
    let segments = store.segment_count();
    let left = MAINT_SMALL_TAILS_LEFT.load(Ordering::Relaxed);
    let watched = Instant::now();
    for _ in 0..BURSTS {
        burst(&ask);
    }
    let took = watched.elapsed();
    let cut = store.segment_count().saturating_sub(segments);
    let left = MAINT_SMALL_TAILS_LEFT.load(Ordering::Relaxed) - left;
    let ages = took.as_secs_f64() / (TICK.as_secs_f64() * f64::from(engram_server::TAIL_SEAL_AGE_TICKS));
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    // One segment an age the bursts took, and one more for the age begun
    // before them.
    let most = ages.ceil() as usize + 1;
    assert!(
        cut <= most,
        "{BURSTS} bursts of {WRITES} writes over {took:?} ({ages:.1} ages of the tail) cut {cut} segment(s) beside \
         {segments}: a segment a burst, where at most {most} were due"
    );
    assert!(left > 0, "no still tick was counted as leaving a small tail to the age seal");
}
