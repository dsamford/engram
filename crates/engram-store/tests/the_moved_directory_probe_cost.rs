#![allow(clippy::disallowed_methods)]
//! What the moved-directory probe costs the boot of a plaintext directory
//! (remediation plan L6, the review of L-098), measured: the probe as it read
//! the write-ahead log — the whole file in memory, every record's hash
//! checked — against the probe as it walks it, each record's header and
//! payload's first word alone ([`engram_store::sealed_at_rest_evidence`]).
//! The read and the store's own open, which the boot runs after the probe
//! anyway, are measured beside them for scale. One binary, the arms
//! interleaved and their order turned each round, medians with ranges.
//!
//! Every unmarked directory that holds data is probed at its boot, so every
//! boot of a plaintext directory is, and in --data-dir mode its log is its
//! whole history. Warm cache: the arms read a file the round before read.
//!
//! Ignored by default — it is a measurement, not a gate. Run it in release:
//!
//! ```text
//! cargo test --release -p engram-store --test the_moved_directory_probe_cost -- --ignored --nocapture
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, RoutingHeader, Wal};
use engram_store::{AtRest, Store, StoredValue};

/// Records in the plaintext log: about 170 MiB of it.
const N: u64 = 1_000_000;
const ROUNDS: usize = 7;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("engram-probe-cost-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// A store's plaintext log of `n` puts of ~100-byte values, as a server
/// without encryption leaves one in --data-dir mode: `body_len | body |
/// value` payloads, the at-rest flag clear. Appended through the log
/// directly, synced once, so building it costs no fsync per record.
fn plaintext_log(wal: &Path, n: u64) {
    let (_, sink) = Wal::open(wal).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(sink);
    for i in 0..n {
        let body = i.to_be_bytes();
        let mut payload = Vec::with_capacity(4 + body.len() + 100);
        payload.extend_from_slice(&(body.len() as u32).to_be_bytes());
        payload.extend_from_slice(&body);
        for k in 0..25u32 {
            payload.extend_from_slice(&(i as u32 ^ k.wrapping_mul(0x9E37_79B9)).to_le_bytes());
        }
        let header = RoutingHeader {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
            op: Op::Put,
            commit_ts: i + 1,
            continues: false,
        };
        log.append(header, payload);
    }
    log.sync().expect("sync");
}

/// The probe's log half as it was: the log read whole, every hash checked,
/// then searched for the first record a sealing store wrote.
fn probe_by_read(wal: &Path) -> Option<u64> {
    let (_, entries) = Wal::read(wal).ok()?;
    entries.iter().find(|e| Store::log_entry_sealed(e)).map(|e| e.seq)
}

fn median_and_range(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement, not a gate: run in release with --ignored --nocapture"]
fn what_the_moved_directory_probe_costs_a_plaintext_boot() {
    // Each arm's identity: on a log a sealing store wrote, both probes find
    // the same sign; on the plaintext log, neither finds any, and the read
    // holds every record.
    let sealed = dir("sealed");
    {
        let rng = Arc::new(SystemKeyRng::new());
        let ar = AtRest::new(
            Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
                Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            )),
            Arc::new(|| 1),
        );
        let px = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        let s = Store::open_wal_with(&sealed.join(engram_log::WAL_FILE), Some(ar)).expect("open sealed");
        s.put(&px, b"k", StoredValue::Plain(b"sealed at rest".to_vec())).expect("put");
    }
    let by_read = probe_by_read(&sealed.join(engram_log::WAL_FILE));
    let walked = engram_store::sealed_at_rest_evidence(&sealed);
    assert!(by_read.is_some(), "the read finds a sealing store's log");
    assert!(
        walked.as_deref().is_some_and(|w| w.contains(&format!("(record {})", by_read.expect("some")))),
        "the walk finds the same record: {walked:?}"
    );
    let _ = std::fs::remove_dir_all(&sealed);

    let plain = dir("plain");
    let wal = plain.join(engram_log::WAL_FILE);
    let t = Instant::now();
    plaintext_log(&wal, N);
    let mib = std::fs::metadata(&wal).expect("meta").len() as f64 / f64::from(1u32 << 20);
    eprintln!("built a plaintext log of {N} records, {mib:.0} MiB, in {:.1} s", t.elapsed().as_secs_f64());
    assert_eq!(Wal::read(&wal).expect("read").1.len() as u64, N, "the read holds every record");
    assert_eq!(engram_store::sealed_at_rest_evidence(&plain), None, "the plaintext log shows no sign");

    // Arms: 0 the probe as it read, 1 the probe as it walks, 2 the boot's
    // `holds_data` read of the log's logical length, 3 the store's open.
    let names = [
        "probe, log read whole and hashed (before)",
        "probe, log walked (after)",
        "holds_data: Wal::logical_len",
        "the store's open: Store::open_wal",
    ];
    let mut ms: [Vec<f64>; 4] = Default::default();
    for round in 0..ROUNDS {
        for k in 0..4 {
            let arm = (round + k) % 4;
            let t = Instant::now();
            match arm {
                0 => assert_eq!(probe_by_read(&wal), None),
                1 => assert_eq!(engram_store::sealed_at_rest_evidence(&plain), None),
                2 => assert!(Wal::logical_len(&wal).is_some_and(|n| n > engram_log::WAL_HEADER_LEN as u64)),
                _ => drop(Store::open_wal(&wal).expect("the store opens its log")),
            }
            ms[arm].push(t.elapsed().as_secs_f64() * 1e3);
        }
    }
    for (name, v) in names.iter().zip(ms) {
        let (med, lo, hi) = median_and_range(v);
        eprintln!("{name}: median {med:.0} ms (range {lo:.0}-{hi:.0}), over {ROUNDS} rounds");
    }
    let _ = std::fs::remove_dir_all(&plain);
}
