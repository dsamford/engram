// Real threads and a real clock: what the maintenance thread starts while a
// close waits is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The maintenance thread and a close (the library session's v0.3 review,
//! finding #6).
//!
//! A close waits a grace for the statements the workers were given, and the
//! maintenance thread went on through it as though nothing had been asked:
//! a seal in the grace could start a new background compaction, which then
//! outlived the close, and the close reported a writer still running — a
//! database whose directory its caller must not release. Once a close has
//! begun, no compaction begins.
//!
//! A test of its own, in a process of its own: the compaction counter it
//! reads is process-wide.

use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::counters::PAGED_COMPACTIONS;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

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

#[test]
fn a_seal_in_a_closes_grace_starts_no_compaction() {
    let dir = Scratch(std::env::temp_dir().join(format!("engram-no-compaction-at-close-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let paged = dir.0.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            // A seal every 64 versions, and a background compaction once two
            // segments are sealed.
            seal_after_versions: 64,
            compact_after_segments: 2,
            maintenance_tick: Duration::from_millis(25),
            background_compaction: true,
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
        msg(0x01, vec![map(&[("user_agent", Value::Str("compaction-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        c.send(bytes).expect("sent");
        assert!(!c.recv_timeout(Duration::from_secs(10)).expect("answered").is_empty());
    }
    std::thread::sleep(Duration::from_millis(200));
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);

    // The close has begun — a stop asked, the workers not yet told — and a
    // statement given to them in its grace seals segment after segment.
    host.control().stop();
    for batch in 0..4 {
        c.send(run(&format!("UNWIND range(1, 200) AS i CREATE (:Sealed {{batch: {batch}, i: i}})")))
            .expect("sent");
        c.recv_timeout(Duration::from_secs(30)).expect("answered");
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        PAGED_COMPACTIONS.load(Ordering::Relaxed),
        before,
        "a compaction began in the grace of a close"
    );
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "{report:?}");
}
