#![allow(clippy::disallowed_methods)]
//! A partition-wide range sidecar an earlier build wrote is retired once
//! each declared label over its property has a file of its own (ledger
//! L-1958, L-1972).
//!
//! The candidate's quiescent and settled persists wrote one file per declared
//! property, over every node carrying it (`idx-<coordinate>-<token>.idx`).
//! This build writes one per declared label and property, and nothing
//! retired the old ones: the sweep at an open keeps a partition-wide file for
//! every declared property in the clear, and only a `DROP INDEX`, an
//! `ENCRYPT` or a shred removed one. Every open loaded each into memory, and
//! on a store that takes no writes — a loaded server under its read-only shadow, or
//! a reopen with no writes — a graph that never commits held every one for
//! the life of the process, beside the label's index its warm took from it
//! and the label's file, in no figure the memory line names: for a property
//! like `id` on millions of nodes, hundreds of megabytes each.
//!
//! Now the settled tick's persist, once every declared label over a property
//! has its file for the graph's sealed set, removes the property's
//! partition-wide file and lets go of the index the store loaded from it. A
//! property one of whose labels has no file yet keeps it: the warm takes that
//! label's index from it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

#[path = "support/governor_sample.rs"]
mod governor_sample;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

/// Rows of `:Item` where its build must not fit a megabyte: its peak is
/// about 1.2 MB.
const MANY_ITEMS: usize = 11_000;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling and sampled memory, set for one test and put back.
struct Ceiling {
    /// The governor's figures, put back before the lock is let go of: fields
    /// drop in their order, so this one is first (ledger L-2017).
    _taken: governor_sample::Taken,
    _held: std::sync::MutexGuard<'static, ()>,
    was: u64,
}

impl Ceiling {
    fn set(ceiling_mb: u64, sampled_mb: u64) -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let taken = governor_sample::Taken::now();
        let was = MEMORY_MAX_MB.load(Relaxed);
        MEMORY_MAX_MB.store(ceiling_mb, Relaxed);
        governor_sample::sample(sampled_mb, 0);
        Ceiling { _taken: taken, _held: held, was }
    }

    /// A sample of `mb`, taken as the governor takes one.
    fn sampled(&self, mb: u64) {
        governor_sample::sample(mb, 0);
    }

    fn ceiling(&self, mb: u64) {
        MEMORY_MAX_MB.store(mb, Relaxed);
    }
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was, Relaxed);
    }
}

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-partition-wide-retired-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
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

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// What a server's tick does before it persists: the tail sealed, spilled to
/// a file, and the log checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// The partition-wide range-index sidecars of `MINE` in `dir`.
fn partition_wide_files(dir: &Path) -> Vec<u32> {
    engram_store::index_sidecar_tokens(dir, MINE.0, MINE.1)
}

/// Whether the store holds the partition-wide index of `prop` in memory.
fn partition_wide_loaded(store: &Store, g: &Graph, prop: &str) -> bool {
    g.prop_token_peek(prop)
        .is_some_and(|t| store.persisted_index_with_set(MINE.0, MINE.1, t).is_some())
}

/// A store an earlier build left: two declared labels over `code`, `items`
/// of `:Item` and 300 of `:Fjord`, and the partition-wide file of `code` its
/// persist wrote.
fn left_by_an_earlier_build(dir: &Path, items: usize) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(&g, "CREATE INDEX part_code FOR (n:Fjord) ON (n.code)");
    run(&g, &format!("UNWIND range(1, {items}) AS i CREATE (:Item {{code: i}})"));
    run(&g, "UNWIND range(1, 300) AS i CREATE (:Fjord {code: i})");
    settle(&store, dir, &cache);
    assert_eq!(g.persist_indexes(dir, &["code"]).expect("persist"), 1, "the premise: the partition-wide file written");
}

/// Reopened with no writes, the store holds no partition-wide index once its
/// warm and its first settled tick have run, its directory holds no
/// partition-wide file, and the next open loads none — while each declared
/// label's file is written and adopted.
#[test]
fn a_partition_wide_sidecar_is_retired_once_every_declared_labels_file_is_written() {
    let dir = TmpDir::new("retired");
    let ceiling = Ceiling::set(0, 0);
    left_by_an_earlier_build(dir.path(), 500);
    {
        let (store, _cache) = open(dir.path());
        let g = Graph::new(store.clone(), MINE.0, MINE.1);
        assert!(partition_wide_loaded(&store, &g, "code"), "the premise: the open loaded the partition-wide file");
        let _ = g.warm();
        // The first settled tick: the persist, then the let-go of what no
        // adoption can take.
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 2, "the premise: each label's file written");
        g.let_go_of_persisted_indexes_past_adoption();
        assert!(
            !partition_wide_loaded(&store, &g, "code"),
            "a graph that never commits held the partition-wide index an earlier build persisted for the life of the \
             process, beside the label's indexes and the label's files"
        );
        assert_eq!(
            partition_wide_files(dir.path()),
            Vec::<u32>::new(),
            "the partition-wide file stays on disk, loaded at every open, once each declared label has its own"
        );
        // The next tick writes nothing and the labels' indexes still serve.
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 0);
        assert!(
            g.index_probe_eq_scoped("code", &engram_cypher::Value::Int(7), None, Some("Fjord"))
                .expect("a seek")
                .is_some_and(|ids| ids.len() == 1),
            "the label's index no longer serves"
        );
    }
    let (store, _cache) = open(dir.path());
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    assert!(!partition_wide_loaded(&store, &g, "code"), "the next open loaded a partition-wide index");
    for label in ["Item", "Fjord"] {
        let (Some(l), Some(t)) = (g.label_token_peek(label), g.prop_token_peek("code")) else {
            panic!("the tokens of `{label}` and `code`");
        };
        assert!(
            store.persisted_scoped_index_with_set(MINE.0, MINE.1, l, t).is_some(),
            "the next open did not load `:{label}`'s file"
        );
    }
    drop(ceiling);
}

/// A property one of whose declared labels has no file of its own keeps its
/// partition-wide file, which the warm takes that label's index from, and
/// it is retired once that label's file is written too.
#[test]
fn a_partition_wide_sidecar_stays_while_a_declared_label_over_its_property_has_no_file() {
    let dir = TmpDir::new("kept");
    let ceiling = Ceiling::set(0, 0);
    left_by_an_earlier_build(dir.path(), MANY_ITEMS);
    let (store, _cache) = open(dir.path());
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    // A megabyte under the line builds are held to: `:Fjord`'s index, taken
    // from the partition-wide one, fits, and `:Item`'s does not.
    ceiling.ceiling(100);
    ceiling.sampled(79);
    assert_eq!(
        g.persist_indexes_behind(dir.path()).expect("persist"),
        1,
        "the premise: `:Fjord`'s file written and `:Item`'s build declined"
    );
    assert!(
        partition_wide_loaded(&store, &g, "code") && !partition_wide_files(dir.path()).is_empty(),
        "a partition-wide file was retired while a declared label over its property had no file of its own"
    );
    // Room appears: `:Item`'s file is written, and the partition-wide one goes.
    ceiling.sampled(0);
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: `:Item`'s file written");
    assert!(
        !partition_wide_loaded(&store, &g, "code") && partition_wide_files(dir.path()).is_empty(),
        "the partition-wide file stayed once every declared label over its property had its own"
    );
    drop(ceiling);
}
