#![allow(clippy::disallowed_methods)]
//! Whether a write-ahead log holds a complete commit — what a boot asks of
//! every data directory, to tell a fresh one from one that holds data — is
//! told from the log's start, as far as its first complete commit
//! ([`Wal::holds_a_commit`]). It was told by reading the whole file into
//! memory and hashing every record ([`Wal::logical_len`]), 912 ms of a 7.2 s
//! boot on a 170 MiB log. It answers as that did, on every shape a log
//! takes: no record, a commit cut short, a record torn or not chained, a
//! rotated log, commits after the first, and a commit cut short after one.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, RoutingHeader, WAL_HEADER_LEN, Wal, WalAnchor};

fn header(ts: u64, continues: bool) -> RoutingHeader {
    RoutingHeader {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
        op: Op::Put,
        commit_ts: ts,
        continues,
    }
}

/// A log of `records`, `(commit_ts, continues)` each, from `anchor`.
fn log(dir: &std::path::Path, name: &str, anchor: Option<WalAnchor>, records: &[(u64, bool)]) -> std::path::PathBuf {
    let path = dir.join(name);
    let (_, mut sink) = Wal::open(&path).expect("open");
    let mut log = CommitLog::new();
    if let Some(a) = anchor {
        sink.rotate(a, &[]).expect("rotate");
        log.seed_anchor(a);
    }
    log.attach_sink(sink);
    for (ts, continues) in records {
        log.append(header(*ts, *continues), format!("record at {ts}").into_bytes());
    }
    log.sync().expect("sync");
    path
}

/// What `logical_len` said.
fn by_reading_it_whole(path: &std::path::Path) -> Option<bool> {
    Wal::logical_len(path).map(|n| n > WAL_HEADER_LEN as u64)
}

#[test]
fn a_log_holding_a_commit_is_told_from_its_first() {
    let dir = std::env::temp_dir().join(format!("engram-holds-a-commit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let rotated = WalAnchor { first_seq: 7, prev_hash: [9; 32] };
    let mut cases = vec![
        ("no record", log(&dir, "none.wal", None, &[]), false),
        ("one commit", log(&dir, "one.wal", None, &[(1, false)]), true),
        ("a commit of three", log(&dir, "three.wal", None, &[(1, true), (1, true), (1, false)]), true),
        ("a commit cut short", log(&dir, "cut.wal", None, &[(1, true), (1, true)]), false),
        ("a commit, then one cut short", log(&dir, "then-cut.wal", None, &[(1, false), (2, true)]), true),
        ("one cut short, then a commit", log(&dir, "cut-then.wal", None, &[(1, true), (2, false)]), true),
        (
            "a commit, and records of its timestamp cut short",
            log(&dir, "same-ts.wal", None, &[(1, false), (1, true)]),
            false,
        ),
        ("a beacon's timestamp after a commit", log(&dir, "beacon.wal", None, &[(1, false), (1, false), (2, false)]), true),
        ("rotated", log(&dir, "rotated.wal", Some(rotated), &[(5, false)]), true),
        ("rotated, cut short", log(&dir, "rotated-cut.wal", Some(rotated), &[(5, true)]), false),
        ("many commits", log(&dir, "many.wal", None, &(1..=10_000).map(|t| (t, false)).collect::<Vec<_>>()), true),
    ];
    // A record torn, and one whose hash does not chain: the prefix ends
    // before it.
    let torn = dir.join("torn.wal");
    let whole = std::fs::read(log(&dir, "torn-src.wal", None, &[(1, false)])).expect("read");
    let end = Wal::logical_len(&dir.join("torn-src.wal")).expect("a log") as usize;
    std::fs::write(&torn, &whole[..end - 5]).expect("write");
    cases.push(("its one record torn", torn, false));
    let flipped = dir.join("flipped.wal");
    let mut bytes = whole[..end].to_vec();
    bytes[end - 1] ^= 1;
    std::fs::write(&flipped, &bytes).expect("write");
    cases.push(("its one record's hash flipped", flipped, false));
    for (what, path, holds) in &cases {
        assert_eq!(Wal::holds_a_commit(path), Some(*holds), "{what}");
        assert_eq!(Wal::holds_a_commit(path), by_reading_it_whole(path), "{what}: answered otherwise than the whole read");
    }
    assert_eq!(Wal::holds_a_commit(&dir.join("absent.wal")), None, "an absent file");
    let _ = std::fs::remove_dir_all(&dir);
}

/// What telling a log holds a commit costs a boot, on a plaintext log of a
/// million records, about 170 MiB of it: the whole read and every hash
/// checked (`logical_len`), against the read to the first commit's end
/// (`holds_a_commit`). One binary, the arms interleaved and their order
/// turned each round, medians with ranges. Warm cache. A measurement, not a
/// gate: run in release with `--ignored --nocapture`.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_telling_a_log_holds_a_commit_costs() {
    let dir = std::env::temp_dir().join(format!("engram-holds-a-commit-cost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("engram.wal");
    {
        let (_, sink) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(sink);
        for i in 0..1_000_000u64 {
            let mut payload = Vec::with_capacity(112);
            payload.extend_from_slice(&8u32.to_be_bytes());
            payload.extend_from_slice(&i.to_be_bytes());
            for k in 0..25u32 {
                payload.extend_from_slice(&(i as u32 ^ k.wrapping_mul(0x9E37_79B9)).to_le_bytes());
            }
            log.append(header(i + 1, false), payload);
        }
        log.sync().expect("sync");
    }
    let mb = std::fs::metadata(&path).expect("meta").len() as f64 / (1 << 20) as f64;
    assert_eq!(Wal::holds_a_commit(&path), Some(true));
    assert_eq!(by_reading_it_whole(&path), Some(true));
    let time = |f: &dyn Fn() -> Option<bool>| {
        let t = std::time::Instant::now();
        assert_eq!(f(), Some(true));
        t.elapsed().as_secs_f64() * 1e3
    };
    let (mut whole, mut first) = (Vec::new(), Vec::new());
    for r in 0..8 {
        let arms: [&dyn Fn() -> Option<bool>; 2] = [&|| by_reading_it_whole(&path), &|| Wal::holds_a_commit(&path)];
        let order = if r % 2 == 0 { [0, 1] } else { [1, 0] };
        for a in order {
            let ms = time(arms[a]);
            if r > 0 {
                if a == 0 { whole.push(ms) } else { first.push(ms) }
            }
        }
    }
    let median = |mut v: Vec<f64>| {
        v.sort_by(|a, b| a.total_cmp(b));
        (v[v.len() / 2], v[0], v[v.len() - 1])
    };
    let ((wm, wlo, whi), (fm, flo, fhi)) = (median(whole), median(first));
    println!(
        "a log of 1,000,000 records, {mb:.0} MiB: read whole and hashed {wm:.1} ms ({wlo:.1}-{whi:.1}); \
         read to its first commit {fm:.3} ms ({flo:.3}-{fhi:.3})"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
