// Real threads and a real clock: a close racing a paced compaction is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A close is never held behind the write pace.
//!
//! A paged compaction is paced (`background_write_mb_per_sec`), and paced, an
//! SF10 compaction runs for minutes. A close waits its grace for the workers
//! and a few seconds more for every thread, then reports what is still
//! running, and a database whose compaction thread is still running keeps its
//! directory's lock. So the pace gives way to a stop: once a close begins, the
//! compaction writes the rest at the volume's rate and the close completes.
//!
//! A test of its own, in a process of its own: the counters it reads are
//! process-wide.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::{COMPACTION_PACED_BYTES, Store};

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

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The pace: 1 MB/s, the slowest the setting takes.
const RATE: u64 = 1_000_000;
/// The close's grace for the workers.
const GRACE: Duration = Duration::from_secs(1);
/// Paced bytes that say THE compaction is in flight: the merge of the two
/// big segments, whose first chunk alone is several MB. A short compaction
/// of a small segment paces a few KB.
const MIN_IN_FLIGHT: u64 = 1_000_000;

#[test]
fn a_close_during_a_paced_compaction_finishes() {
    let dir = Scratch(std::env::temp_dir().join(format!("engram-close-paced-compaction-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let paged = dir.0.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            // Each of the two statements below seals into one big segment, and
            // a compaction merges the two: one big paced write, not a run of
            // small ones the close could land between. A small segment can
            // seal beside them and be compacted first; the wait below is for
            // the big merge.
            seal_after_versions: 10_000,
            compact_after_segments: 2,
            maintenance_tick: Duration::from_millis(25),
            background_compaction: true,
            background_write_mb_per_sec: 1,
            paged_dir: Some(paged),
            paged_spill_cache: Some(engram_store::paged::BlockCache::new(8 << 20)),
            ..ServerConfig::default()
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    let c = host.connect().expect("an in-process connection");
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("paced-compaction-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        c.send(bytes).expect("sent");
        assert!(!c.recv_timeout(Duration::from_secs(10)).expect("answered").is_empty());
    }
    let pad = "x".repeat(200);
    for batch in 0..2 {
        c.send(run(&format!(
            "UNWIND range(1, 25000) AS i CREATE (:Big {{batch: {batch}, i: i, pad: '{pad}'}})"
        )))
        .expect("sent");
        c.recv_timeout(Duration::from_secs(120)).expect("answered");
    }

    // Wait for the big merge to be writing, at its pace. A first paced byte
    // is not enough: a short compaction can pace a few KB and finish before
    // the close, which then finds nothing left to give way (seen once, on
    // Linux: "paged-compacted in 1047 ms: 99 version(s) retired", and 0 bytes
    // left at the close).
    let deadline = Instant::now() + Duration::from_secs(120);
    while COMPACTION_PACED_BYTES.load(Ordering::Relaxed) < MIN_IN_FLIGHT {
        assert!(Instant::now() < deadline, "the big paced compaction never began");
        std::thread::sleep(Duration::from_millis(20));
    }

    let at_close = COMPACTION_PACED_BYTES.load(Ordering::Relaxed);
    let t = Instant::now();
    let report = host.shutdown(GRACE);
    let took = t.elapsed();
    let rest = COMPACTION_PACED_BYTES.load(Ordering::Relaxed) - at_close;

    assert!(report.still_running.is_empty(), "the close left the compaction running: {report:?}");
    assert!(took < GRACE + Duration::from_secs(4), "the close took {took:?}");
    // The canary: the compaction still had more to write than the close's
    // whole wait (its grace, then up to 5 s for every thread) covers at the
    // pace, so a close that completed did so because the pace gave way.
    let wait = (GRACE + Duration::from_secs(5)).as_secs();
    assert!(
        rest > RATE * wait,
        "the compaction had only {rest} bytes left at the close: the fixture must leave more than {} for the test to mean anything",
        RATE * wait
    );
}
