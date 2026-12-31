#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `rangecatchupcost [--members N] [--written N] [--runs N]` — the two costs
//! a range-index file of an older set's catch-up is bounded by (ledger
//! L-2225, `engram_graph::range_sidecar_catch_up_bound`), measured on the
//! allocator the server runs on: what a build of a label's declared index
//! spends on each member of the label, `T_BUILD`
//! (`engram_graph::RANGE_SIDECAR_BUILD_NS_PER_MEMBER`), and what an
//! adoption's catch-up spends on each node id it reads again at its point,
//! `T_REREAD` (`engram_graph::RANGE_SIDECAR_REREAD_NS_PER_ID`).
//!
//! It builds, under the system temporary directory, a paged directory of
//! `--members` pallets (100,000 by default) under a declared index over
//! `weight`, persists the index, gives `--written` of them (10,000) a colour
//! and checkpoints that, so a start adopts the file over the set it records,
//! caught up over those ids; and a second directory with one pallet given a
//! colour. Each over narrow records (the indexed property and the pallet's
//! number) and wide ones (thirty strings of forty characters besides), with
//! a block cache that holds the store and whose blocks are read first
//! (`cached`), and one of a megabyte read cold (`uncached`; the operating
//! system's page cache is left as it is).
//!
//! Each run starts the store again and times the first seek of `weight`:
//! `T_REREAD` is the adoption caught up over `--written` ids less the one
//! caught up over one id, per id more; `T_BUILD` is the same start with the
//! file removed, which builds the index, per member. Each case runs
//! `--runs` times (5), and prints one line, the medians of its runs:
//!
//! ```text
//! rangecatchupcost records=narrow cache=cached members=100000 written=10000 runs=5 t_build_ns_per_member=<n> t_reread_ns_per_id=<n> build_ms=<n> reread_written_ms=<n> reread_one_ms=<n>
//! ```
//!
//! Built for the server's target, so the figures are the server's
//! allocator's (musl and mimalloc), and run on the build pod:
//!
//! ```text
//! cargo build --release --target x86_64-unknown-linux-musl -p engram-bench --bin rangecatchupcost
//! target/x86_64-unknown-linux-musl/release/rangecatchupcost --runs 5
//! ```

// THE ALLOCATOR THE SERVER RUNS ON. The builds and the catch-ups allocate
// what they read in this process; on musl without the server's allocator
// both would be timed on musl's malloc (engram-bench's Cargo.toml), and
// neither figure would be the server's. musl-only, as in `engram-server`
// and `checkpointcost`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const GRAPH: (Realm, Namespace) = (Realm(1), Namespace(1));

/// A block cache that holds the whole store, and one that holds little of it.
const CACHED: usize = 1 << 30;
const UNCACHED: usize = 1 << 20;

/// The two cache cases: the cache's bytes, whether every pallet's record is
/// read before the timed seek, and the case's name.
const CASES: [(usize, bool, &str); 2] = [(CACHED, true, "cached"), (UNCACHED, false, "uncached")];

/// Pallets created by one statement, and sealed into one segment.
const STEP: u64 = 25_000;

struct Args {
    members: u64,
    written: u64,
    runs: usize,
}

impl Args {
    fn parse() -> Args {
        let mut args = Args {
            members: 100_000,
            written: 10_000,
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
                "--members" => args.members = value("--members"),
                "--written" => args.written = value("--written"),
                "--runs" => args.runs = usize::try_from(value("--runs")).unwrap_or(5),
                other => panic!("unknown argument `{other}`: rangecatchupcost [--members N] [--written N] [--runs N]"),
            }
        }
        assert!(args.written >= 2, "--written must be at least 2: the cost per id is a difference against one");
        assert!(args.written <= args.members, "--written must be at most --members");
        assert!(args.runs >= 1, "--runs must be at least 1");
        args
    }
}

/// A directory under the system temporary directory, this process's own,
/// removed with it.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-rangecatchupcost-{tag}-{}", std::process::id()));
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

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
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

/// The properties each pallet carries beside its number and weight: none
/// for a narrow record, thirty strings of forty characters for a wide one.
fn extra(wide: bool) -> String {
    if !wide {
        return String::new();
    }
    (0..30)
        .map(|f| format!(", f{f}: 'pallet-field-{f:02}-' + toString(i) + '-0123456789abcdef'"))
        .collect()
}

/// A directory of `members` pallets, narrow or wide, whose declared index
/// over `weight` was persisted, then `written` of them given a colour and
/// checkpointed: a start adopts the file over the set it records, caught up
/// over `written` ids.
fn directory(dir: &Path, wide: bool, members: u64, written: u64) {
    let (store, cache) = open(dir, CACHED);
    let g = Graph::new(store.clone(), GRAPH.0, GRAPH.1);
    run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
    let mut from = 1;
    while from <= members {
        let to = (from + STEP - 1).min(members);
        run(&g, &format!("UNWIND range({from}, {to}) AS i CREATE (:Pallet {{n: i, weight: i{}}})", extra(wide)));
        settle(&store, dir, &cache);
        from = to + 1;
    }
    let persisted = g.persist_indexes_behind(dir).expect("persist the declared index");
    assert_eq!(persisted, 1, "the declared index was not persisted");
    run(&g, &format!("MATCH (p:Pallet) WHERE p.n <= {written} SET p.colour = 'red'"));
    settle(&store, dir, &cache);
    store.sync_pending().expect("the commits are durable");
}

/// The adoptions over an older set, the ids their catch-ups read again, and
/// every adoption of a range-index file, as the process counts them.
fn counted() -> (u64, u64, u64) {
    (
        engram_graph::counters::RANGE_SIDECARS_ADOPTED_OLDER.load(Relaxed),
        engram_graph::counters::RANGE_SIDECARS_CAUGHT_UP_IDS.load(Relaxed),
        engram_graph::counters::RANGE_SIDECARS_ADOPTED.load(Relaxed),
    )
}

/// The milliseconds the first seek of `weight` takes on a start over `dir`
/// with a block cache of `cache_bytes`, and what it did: the adoptions over
/// an older set, the ids read again, and the adoptions of any arm. With
/// `warm`, every pallet's record is read first, on another handle, so its
/// blocks are in the cache.
fn first_seek(dir: &Path, cache_bytes: usize, warm: bool) -> (f64, (u64, u64, u64)) {
    let (store, _cache) = open(dir, cache_bytes);
    if warm {
        let reader = Graph::new(store.clone(), GRAPH.0, GRAPH.1);
        run(&reader, "MATCH (p:Pallet) WHERE p.colour = 'none' RETURN count(p)");
    }
    let g = Graph::new(store, GRAPH.0, GRAPH.1);
    let before = counted();
    let started = Instant::now();
    run(&g, "MATCH (p:Pallet) WHERE p.weight = 7 RETURN p.n");
    let ms = started.elapsed().as_secs_f64() * 1e3;
    let after = counted();
    (ms, (after.0 - before.0, after.1 - before.1, after.2 - before.2))
}

/// [`first_seek`] that must adopt the file over the set it records, caught
/// up over `written` ids: its milliseconds and the ids it read again.
fn adopted(dir: &Path, cache_bytes: usize, warm: bool, written: u64) -> (f64, u64) {
    let (ms, (older, ids, _)) = first_seek(dir, cache_bytes, warm);
    assert_eq!(
        older,
        1,
        "the file was not adopted over the set it records (a catch-up of {written} ids past its bound refuses it: \
         ask for fewer with --written)"
    );
    (ms, ids)
}

/// The median of `v`.
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn main() {
    let args = Args::parse();
    eprintln!(
        "[rangecatchupcost] the constants: T_BUILD {} ns per member, T_REREAD {} ns per id; the bound for {} \
         members: {} ids",
        engram_graph::RANGE_SIDECAR_BUILD_NS_PER_MEMBER,
        engram_graph::RANGE_SIDECAR_REREAD_NS_PER_ID,
        args.members,
        engram_graph::range_sidecar_catch_up_bound(usize::try_from(args.members).unwrap_or(usize::MAX))
    );
    for wide in [false, true] {
        let records = if wide { "wide" } else { "narrow" };
        let many = TmpDir::new(&format!("{records}-written"));
        directory(many.path(), wide, args.members, args.written);
        let one = TmpDir::new(&format!("{records}-one"));
        directory(one.path(), wide, args.members, 1);
        // Per case: T_REREAD per run, and the two seeks it is the slope of.
        let mut reread: Vec<(Vec<f64>, Vec<f64>, Vec<f64>)> = Vec::new();
        for (cache_bytes, warm, _) in CASES {
            let (mut per_id, mut many_ms, mut one_ms) = (Vec::new(), Vec::new(), Vec::new());
            for _ in 0..args.runs {
                let (t_many, ids_many) = adopted(many.path(), cache_bytes, warm, args.written);
                let (t_one, ids_one) = adopted(one.path(), cache_bytes, warm, 1);
                let more = ids_many.saturating_sub(ids_one).max(1);
                per_id.push((t_many - t_one) * 1e6 / more as f64);
                many_ms.push(t_many);
                one_ms.push(t_one);
            }
            reread.push((per_id, many_ms, one_ms));
        }
        // The same start with no file: a build of the index.
        for (label, token) in engram_store::scoped_index_sidecars(one.path(), GRAPH.0, GRAPH.1) {
            let name = engram_store::scoped_index_sidecar_name(GRAPH.0, GRAPH.1, label, token);
            std::fs::remove_file(one.path().join(name)).expect("remove the file, so a start builds the index");
        }
        for ((cache_bytes, warm, cache), (per_id, many_ms, one_ms)) in CASES.into_iter().zip(reread) {
            let (mut per_member, mut build_ms) = (Vec::new(), Vec::new());
            for _ in 0..args.runs {
                let (t_build, (_, _, taken)) = first_seek(one.path(), cache_bytes, warm);
                assert_eq!(taken, 0, "a start with the file removed adopted an index");
                per_member.push(t_build * 1e6 / args.members as f64);
                build_ms.push(t_build);
            }
            println!(
                "rangecatchupcost records={records} cache={cache} members={} written={} runs={} \
                 t_build_ns_per_member={:.0} t_reread_ns_per_id={:.0} build_ms={:.1} reread_written_ms={:.1} \
                 reread_one_ms={:.1}",
                args.members,
                args.written,
                args.runs,
                median(per_member),
                median(per_id),
                median(build_ms),
                median(many_ms),
                median(one_ms),
            );
        }
    }
}
