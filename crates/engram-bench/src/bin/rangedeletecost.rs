#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `rangedeletecost [--keys N] [--filler N] [--segments N] [--runs N]` — what
//! one point read costs that a commit's validation makes, under the commit
//! latch, of a row another transaction deleted under one of its range reads
//! (ledger L-2522): `RANGE_DELETE_POINT_READ_NS` in engram-store, which the
//! cap on those reads per commit is derived from, measured on the allocator
//! the server runs on.
//!
//! The read the cap bounds is of a key made and deleted after the range was
//! read: it refuses nothing, and it holds no version at the read point, so
//! it looks in the write tail and then in every sealed segment, newest
//! first, before it answers. It is timed through
//! `Store::point_versions_at`, which reads as the validation reads.
//!
//! It builds, under the system temporary directory, a paged directory of
//! `--filler` rows (200,000) sealed into `--segments` segments (16), then
//! `--keys` keys (4,096) put and deleted after the read point, and times a
//! read of every one of them at the point, in three cases:
//!
//! - `place=tail cache=cached`: the keys' versions in the write tail, the
//!   segments' blocks read first;
//! - `place=sealed cache=cached`: the keys' versions sealed into a segment
//!   of their own and spilled, the store opened again with a block cache
//!   that holds it, its blocks read first;
//! - `place=sealed cache=uncached`: the same, opened again before each run
//!   with a block cache of a megabyte, read cold (the operating system's
//!   page cache is left as it is).
//!
//! Each case runs `--runs` times (5), and prints one line, the medians of its
//! runs:
//!
//! ```text
//! rangedeletecost place=tail cache=cached keys=4096 filler=200000 segments=16 runs=5 point_read_ns=<n> reads_us=<n>
//! ```
//!
//! `RANGE_DELETE_POINT_READ_NS` is the largest `point_read_ns` of the three.
//! Built for the server's target, so the figures are the server's
//! allocator's (musl and mimalloc), and run on the build pod:
//!
//! ```text
//! cargo build --release --target x86_64-unknown-linux-musl -p engram-bench --bin rangedeletecost
//! target/x86_64-unknown-linux-musl/release/rangedeletecost --runs 5
//! ```

// THE ALLOCATOR THE SERVER RUNS ON. The reads allocate nothing of their own,
// but the store they read was built in this process, its blocks and its
// cache placed by this allocator; musl-only, as in `engram-server` and
// `rangecatchupcost`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::paged::BlockCache;
use engram_store::{Store, StoredValue};

/// A block cache that holds the whole store, and one that holds little of it.
const CACHED: usize = 1 << 30;
const UNCACHED: usize = 1 << 20;

/// Rows put by one transaction.
const BATCH: u64 = 4_096;

/// The partition every row is under.
const PREFIX: KeyPrefix = KeyPrefix {
    realm: Realm(1),
    namespace: Namespace(1),
    kind: Kind::KV,
    partition: Partition(1),
};

struct Args {
    keys: u64,
    filler: u64,
    segments: u64,
    runs: usize,
}

impl Args {
    fn parse() -> Args {
        let mut args = Args {
            keys: 4_096,
            filler: 200_000,
            segments: 16,
            runs: 5,
        };
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            let mut value = |what: &str| -> u64 {
                it.next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("{what} takes a whole number"))
            };
            match a.as_str() {
                "--keys" => args.keys = value("--keys"),
                "--filler" => args.filler = value("--filler"),
                "--segments" => args.segments = value("--segments"),
                "--runs" => args.runs = usize::try_from(value("--runs")).unwrap_or(5),
                other => panic!(
                    "unknown argument `{other}`: rangedeletecost [--keys N] [--filler N] [--segments N] [--runs N]"
                ),
            }
        }
        assert!(args.keys >= 1, "--keys must be at least 1");
        assert!(args.segments >= 1, "--segments must be at least 1");
        assert!(args.filler >= args.segments, "--filler must be at least --segments: a row to each segment");
        assert!(args.runs >= 1, "--runs must be at least 1");
        args
    }
}

/// A directory under the system temporary directory, this process's own,
/// removed with it.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-rangedeletecost-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("make the working directory");
        TmpDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path, cache_bytes: usize) -> (Store, Arc<BlockCache>) {
    engram_graph::Graph::give_the_store_its_keys();
    Store::open_paged_dir_with_wal(dir, cache_bytes, &dir.join("engram.wal"))
        .unwrap_or_else(|e| panic!("open the paged directory {}: {e}", dir.display()))
}

/// What a checkpoint does: the tail sealed, spilled to a file, and the log
/// checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        match store.checkpoint_wal(upto) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// The body of the `i`th filler row, and of the `i`th key deleted.
fn filler_body(i: u64) -> Vec<u8> {
    format!("row:{i:010}").into_bytes()
}
fn deleted_body(i: u64) -> Vec<u8> {
    format!("gone:{i:010}").into_bytes()
}

/// The logical key of `body`, as the store composes it: the key with its
/// commit stamp left off.
fn logical_key(body: &[u8]) -> Vec<u8> {
    let mut k = engram_key::encode_key(&PREFIX, body, 0);
    k.truncate(k.len() - engram_key::COMMIT_TS_LEN);
    k
}

/// `bodies` put, by transactions of `BATCH` rows, or deleted where
/// `delete`.
fn write(store: &Store, bodies: impl Iterator<Item = Vec<u8>>, delete: bool) {
    let mut t = store.begin();
    let mut held = 0u64;
    for body in bodies {
        if delete {
            t.delete(&PREFIX, &body);
        } else {
            t.put(&PREFIX, &body, StoredValue::Plain(vec![7u8; 64])).expect("put");
        }
        held += 1;
        if held == BATCH {
            t.commit().expect("commit");
            t = store.begin();
            held = 0;
        }
    }
    t.commit().expect("commit");
}

/// A paged directory of `args.filler` rows in `args.segments` segments, and
/// the read point after them: the clock before any key read was made.
fn filled(dir: &Path, args: &Args) -> (Store, Arc<BlockCache>, u64) {
    let (store, cache) = open(dir, CACHED);
    let per = args.filler / args.segments;
    for s in 0..args.segments {
        let to = if s + 1 == args.segments { args.filler } else { (s + 1) * per };
        write(&store, (s * per..to).map(filler_body), false);
        settle(&store, dir, &cache);
    }
    let point = store.now_ts();
    (store, cache, point)
}

/// The nanoseconds the point reads of `keys` at `point` take. No key may
/// hold a version there: a read that found one stopped short of the places
/// it is timed through.
fn timed(store: &Store, keys: &[Vec<u8>], point: u64) -> f64 {
    let started = Instant::now();
    let found = store.point_versions_at(keys, point);
    let ns = started.elapsed().as_secs_f64() * 1e9;
    assert_eq!(found, 0, "a key held a version at the read point: it was made before it");
    ns
}

/// The median of `v`.
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn print(place: &str, cache: &str, args: &Args, runs: Vec<f64>) {
    let reads = median(runs);
    println!(
        "rangedeletecost place={place} cache={cache} keys={} filler={} segments={} runs={} point_read_ns={:.0} \
         reads_us={:.1}",
        args.keys,
        args.filler,
        args.segments,
        args.runs,
        reads / args.keys as f64,
        reads / 1e3,
    );
}

fn main() {
    let args = Args::parse();
    let keys: Vec<Vec<u8>> = (0..args.keys).map(|i| logical_key(&deleted_body(i))).collect();

    // The keys' versions in the write tail, over the segments.
    {
        let dir = TmpDir::new("tail");
        let (store, _cache, point) = filled(dir.path(), &args);
        write(&store, (0..args.keys).map(deleted_body), false);
        write(&store, (0..args.keys).map(deleted_body), true);
        timed(&store, &keys, point);
        let runs = (0..args.runs).map(|_| timed(&store, &keys, point)).collect();
        print("tail", "cached", &args, runs);
    }

    // The keys' versions sealed into a segment of their own and spilled.
    let dir = TmpDir::new("sealed");
    let point = {
        let (store, cache, point) = filled(dir.path(), &args);
        write(&store, (0..args.keys).map(deleted_body), false);
        write(&store, (0..args.keys).map(deleted_body), true);
        settle(&store, dir.path(), &cache);
        store.sync_pending().expect("the commits are durable");
        point
    };
    {
        let (store, _cache) = open(dir.path(), CACHED);
        timed(&store, &keys, point);
        let runs = (0..args.runs).map(|_| timed(&store, &keys, point)).collect();
        print("sealed", "cached", &args, runs);
    }
    let runs = (0..args.runs)
        .map(|_| {
            let (store, _cache) = open(dir.path(), UNCACHED);
            timed(&store, &keys, point)
        })
        .collect();
    print("sealed", "uncached", &args, runs);
}
